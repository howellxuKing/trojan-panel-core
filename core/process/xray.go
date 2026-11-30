package process

import (
	"errors"
	"os"
	"os/exec"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sirupsen/logrus"
	"trojan-panel-core/model/constant"
	"trojan-panel-core/util"
)

// One Xray process serves every Xray inbound. The panel's api port
// (node port + 30000) still identifies the node, but it is no longer a
// process key and Xray does not listen on it.
//
// The old StartXray waited like this:
//
//	done := make(chan error) // unbuffered
//	go func() {
//	    done <- cmd.Wait()
//	    select {
//	    case err := <-done: // same goroutine; nothing else receives
//	    }
//	}()
//
// The send blocks forever, releaseProcess never runs, the cmdMap entry stays,
// and GetXrayState keeps reporting the node online after the process is gone.
// Nothing started Xray again. Wait now runs in its own goroutine and only
// signals completion by closing a channel. A real exit schedules a restart.
// A crash no longer deletes the node config file.

const xrayStopTimeout = 5 * time.Second

type xrayProc struct {
	mu          sync.Mutex
	cmd         *exec.Cmd
	exited      chan struct{}
	inbounds    map[uint]struct{}
	config      string
	epoch       uint64
	keepAlive   bool
	holdRestart bool
	starts      int
	backoff     time.Duration
	minBackoff  time.Duration
	maxBackoff  time.Duration
	verify      time.Duration
	newCmd      func(configPath string) (*exec.Cmd, error)
	onReady     func()
	running     atomic.Bool
}

func newXrayProc(command func(configPath string) (*exec.Cmd, error)) *xrayProc {
	return &xrayProc{
		inbounds:   map[uint]struct{}{},
		newCmd:     command,
		verify:     500 * time.Millisecond,
		minBackoff: time.Second,
		maxBackoff: 30 * time.Second,
		backoff:    time.Second,
	}
}

var sharedXray = newXrayProc(defaultXrayCommand)

func defaultXrayCommand(configPath string) (*exec.Cmd, error) {
	binary, err := util.GetBinaryFile(constant.Xray)
	if err != nil {
		return nil, err
	}
	if _, err = os.Stat(configPath); err != nil {
		logrus.Errorf("xray config missing path: %s err: %v", configPath, err)
		return nil, errors.New(constant.ConfigFileNotExist)
	}
	return exec.Command(binary, "-c", configPath), nil
}

type XrayProcess struct{}

func NewXrayProcess() *XrayProcess {
	return &XrayProcess{}
}

// ReloadSharedXray restarts the single Xray process with configPath.
// ports are the node api ports whose inbounds are in that config.
// An error means the new process exited during startup, so the caller can
// restore the previous config without leaving two processes behind.
func ReloadSharedXray(configPath string, ports []uint) error {
	return sharedXray.Reload(configPath, ports)
}

// StopSharedXray stops the shared process and does not start it again.
func StopSharedXray() error {
	return sharedXray.Stop()
}

// KeepSharedXrayAlive schedules a restart when inbounds are configured but
// the process is down. Used after a failed boot.
func KeepSharedXrayAlive() {
	sharedXray.keepTrying()
}

func XrayIsRunning() bool {
	return sharedXray.running.Load()
}

func XrayInboundPorts() []uint {
	return sharedXray.inboundPorts()
}

func GetXrayState(apiPort uint) bool {
	return sharedXray.running.Load() && sharedXray.hasInbound(apiPort)
}

func SetXrayReadyHook(fn func()) {
	sharedXray.mu.Lock()
	sharedXray.onReady = fn
	sharedXray.mu.Unlock()
}

func (p *xrayProc) Reload(configPath string, ports []uint) error {
	p.mu.Lock()
	p.config = configPath
	p.setInboundsLocked(ports)
	p.epoch++
	p.keepAlive = len(ports) > 0
	p.holdRestart = true
	exited := p.exited
	p.killLocked()
	p.mu.Unlock()

	if err := waitExited(exited); err != nil {
		return err
	}
	if len(ports) == 0 {
		p.mu.Lock()
		p.cmd = nil
		p.running.Store(false)
		p.mu.Unlock()
		return nil
	}

	p.mu.Lock()
	err := p.startChildLocked(true)
	p.mu.Unlock()
	if err != nil {
		return err
	}
	if err = p.waitHealthy(); err != nil {
		return err
	}
	p.mu.Lock()
	if p.running.Load() {
		p.holdRestart = false
		p.backoff = p.minBackoff
	}
	p.mu.Unlock()
	return nil
}

func (p *xrayProc) Stop() error {
	p.mu.Lock()
	p.inbounds = map[uint]struct{}{}
	p.keepAlive = false
	p.holdRestart = true
	p.epoch++
	exited := p.exited
	p.killLocked()
	p.mu.Unlock()

	err := waitExited(exited)
	p.mu.Lock()
	p.cmd = nil
	p.running.Store(false)
	p.mu.Unlock()
	return err
}

func (p *xrayProc) keepTrying() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.inbounds) == 0 {
		return
	}
	p.keepAlive = true
	p.holdRestart = false
	if p.cmd == nil {
		delay := p.takeBackoffLocked()
		epoch := p.epoch
		go p.restartAfter(epoch, delay)
	}
}

func (p *xrayProc) startChildLocked(hold bool) error {
	if p.config == "" {
		return errors.New(constant.ConfigFileNotExist)
	}
	cmd, err := p.newCmd(p.config)
	if err != nil {
		return err
	}
	if err = cmd.Start(); err != nil {
		logrus.Errorf("start xray error err: %v", err)
		return err
	}
	exited := make(chan struct{})
	p.cmd = cmd
	p.exited = exited
	p.holdRestart = hold
	p.running.Store(true)
	p.starts++
	epoch := p.epoch
	go p.watch(cmd, exited, epoch)
	go p.markHealthy(cmd, epoch)
	return nil
}

func (p *xrayProc) watch(cmd *exec.Cmd, exited chan struct{}, epoch uint64) {
	waitErr := cmd.Wait()
	var delay time.Duration
	restart := false
	p.mu.Lock()
	if waitErr != nil && p.epoch == epoch && p.keepAlive {
		logrus.Warnf("xray process exited: %v", waitErr)
	}
	p.running.Store(false)
	if p.cmd == cmd {
		p.cmd = nil
	}
	if p.keepAlive && !p.holdRestart && p.epoch == epoch && len(p.inbounds) > 0 {
		restart = true
		delay = p.takeBackoffLocked()
	}
	p.mu.Unlock()
	close(exited)
	if restart {
		go p.restartAfter(epoch, delay)
	}
}

func (p *xrayProc) markHealthy(cmd *exec.Cmd, epoch uint64) {
	p.mu.Lock()
	verify := p.verify
	p.mu.Unlock()
	time.Sleep(verify)

	p.mu.Lock()
	ready := p.cmd == cmd && p.epoch == epoch && p.running.Load()
	var callback func()
	if ready {
		p.holdRestart = false
		p.backoff = p.minBackoff
		callback = p.onReady
	}
	p.mu.Unlock()
	if callback != nil {
		go callback()
	}
}

func (p *xrayProc) restartAfter(epoch uint64, delay time.Duration) {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	<-timer.C

	p.mu.Lock()
	defer p.mu.Unlock()
	if p.epoch != epoch || !p.keepAlive || p.holdRestart || p.cmd != nil || len(p.inbounds) == 0 {
		return
	}
	if err := p.startChildLocked(false); err != nil {
		logrus.Errorf("xray restart failed: %v", err)
		go p.restartAfter(epoch, p.takeBackoffLocked())
	}
}

func (p *xrayProc) waitHealthy() error {
	p.mu.Lock()
	verify := p.verify
	p.mu.Unlock()
	deadline := time.Now().Add(verify)
	for {
		if !p.running.Load() {
			return errors.New(constant.XrayStartError)
		}
		if !time.Now().Before(deadline) {
			return nil
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func (p *xrayProc) killLocked() {
	if p.cmd != nil && p.cmd.Process != nil {
		if err := p.cmd.Process.Kill(); err != nil {
			logrus.Warnf("xray process kill err: %v", err)
		}
	}
}

func (p *xrayProc) takeBackoffLocked() time.Duration {
	delay := p.backoff
	if delay < p.minBackoff {
		delay = p.minBackoff
	}
	next := delay * 2
	if next > p.maxBackoff {
		next = p.maxBackoff
	}
	p.backoff = next
	return delay
}

func (p *xrayProc) setInboundsLocked(ports []uint) {
	next := make(map[uint]struct{}, len(ports))
	for _, port := range ports {
		next[port] = struct{}{}
	}
	p.inbounds = next
}

func (p *xrayProc) hasInbound(apiPort uint) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	_, ok := p.inbounds[apiPort]
	return ok
}

func (p *xrayProc) inboundPorts() []uint {
	p.mu.Lock()
	defer p.mu.Unlock()
	ports := make([]uint, 0, len(p.inbounds))
	for port := range p.inbounds {
		ports = append(ports, port)
	}
	sort.Slice(ports, func(i, j int) bool { return ports[i] < ports[j] })
	return ports
}

func waitExited(exited chan struct{}) error {
	if exited == nil {
		return nil
	}
	select {
	case <-exited:
		return nil
	case <-time.After(xrayStopTimeout):
		return errors.New(constant.ProcessStopError)
	}
}

// SetXrayCommandForTest replaces the command used to spawn Xray.
// nil restores the real Xray binary.
func SetXrayCommandForTest(fn func(configPath string) (*exec.Cmd, error)) {
	sharedXray.mu.Lock()
	defer sharedXray.mu.Unlock()
	if fn == nil {
		sharedXray.newCmd = defaultXrayCommand
		return
	}
	sharedXray.newCmd = fn
}

// SetXrayTimingForTest sets how long a process must stay up before it is
// treated as healthy, and the restart backoff bounds.
func SetXrayTimingForTest(verify, minBackoff, maxBackoff time.Duration) {
	sharedXray.mu.Lock()
	defer sharedXray.mu.Unlock()
	sharedXray.verify = verify
	sharedXray.minBackoff = minBackoff
	sharedXray.maxBackoff = maxBackoff
	sharedXray.backoff = minBackoff
}

// ResetXrayProcessForTest stops the shared process and clears test counters.
func ResetXrayProcessForTest() {
	_ = sharedXray.Stop()
	sharedXray.mu.Lock()
	sharedXray.starts = 0
	sharedXray.backoff = sharedXray.minBackoff
	sharedXray.mu.Unlock()
}

// XrayPID returns the live shared process id, or 0 when Xray is not running.
func XrayPID() int {
	sharedXray.mu.Lock()
	defer sharedXray.mu.Unlock()
	if sharedXray.cmd == nil || sharedXray.cmd.Process == nil || !sharedXray.running.Load() {
		return 0
	}
	return sharedXray.cmd.Process.Pid
}

// XrayStartCount is how many times the shared process has been started
// since the last reset.
func XrayStartCount() int {
	sharedXray.mu.Lock()
	defer sharedXray.mu.Unlock()
	return sharedXray.starts
}
