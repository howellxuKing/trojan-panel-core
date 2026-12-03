package process

import (
	"errors"
	"os"
	"os/exec"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sirupsen/logrus"
	"trojan-panel-core/model/constant"
	"trojan-panel-core/util"
)

// Trojan-Go, Hysteria, Hysteria2 and NaiveProxy each run one process per
// config file. They used to be started from those files at boot, but the
// watcher after cmd.Start was:
//
//	done := make(chan error) // unbuffered
//	go func() {
//	    done <- cmd.Wait()
//	    select {
//	    case err := <-done: // same goroutine, so this send never completes
//	        releaseProcess() // also deleted the config file
//	    case <-ctx.Done():
//	        releaseProcess()
//	    }
//	}()
//
// After a real exit the send blocks forever. releaseProcess never runs, the
// cmdMap entry stays, and nothing starts the process again. ListUsers keeps
// dialing the dead API port. A crash also used to be the path that deleted
// the node config. Wait now only reports the exit, the config file stays,
// and a dead process is started again until Stop.

type commandFunc func(configPath string) (*exec.Cmd, error)

type readyFunc struct {
	fn func(apiPort uint)
}

type fleet struct {
	mu         sync.Mutex
	binaryType int
	cmdMap     *sync.Map
	nodes      map[uint]*child
	newCmd     atomic.Value // commandFunc
	readyHook  atomic.Value // *readyFunc
	verify     atomic.Int64
	minBackoff atomic.Int64
	maxBackoff atomic.Int64
}

type child struct {
	fleet       *fleet
	apiPort     uint
	mu          sync.Mutex
	config      string
	cmd         *exec.Cmd
	exited      chan struct{}
	epoch       uint64
	keepAlive   bool
	holdRestart bool
	backoff     time.Duration
	starts      int
	running     atomic.Bool
}

func newFleet(binaryType int, cmdMap *sync.Map) *fleet {
	f := &fleet{
		binaryType: binaryType,
		cmdMap:     cmdMap,
		nodes:      map[uint]*child{},
	}
	f.setTiming(500*time.Millisecond, time.Second, 30*time.Second)
	f.setCommand(nil)
	return f
}

func (f *fleet) name() string {
	switch f.binaryType {
	case constant.TrojanGo:
		return "trojan-go"
	case constant.Hysteria:
		return "hysteria"
	case constant.Hysteria2:
		return "hysteria2"
	case constant.NaiveProxy:
		return "naiveproxy"
	default:
		return "node"
	}
}

func (f *fleet) startError() error {
	switch f.binaryType {
	case constant.TrojanGo:
		return errors.New(constant.TrojanGoStartError)
	case constant.Hysteria:
		return errors.New(constant.HysteriaStartError)
	case constant.Hysteria2:
		return errors.New(constant.Hysteria2StartError)
	case constant.NaiveProxy:
		return errors.New(constant.NaiveProxyStartError)
	default:
		return errors.New(constant.NodeTypeNotExist)
	}
}

func (f *fleet) setTiming(verify, minBackoff, maxBackoff time.Duration) {
	f.verify.Store(int64(verify))
	f.minBackoff.Store(int64(minBackoff))
	f.maxBackoff.Store(int64(maxBackoff))
}

func (f *fleet) setCommand(fn commandFunc) {
	if fn == nil {
		kind := f.binaryType
		fn = func(configPath string) (*exec.Cmd, error) {
			return defaultNodeCommand(kind, configPath)
		}
	}
	f.newCmd.Store(fn)
}

func (f *fleet) command() commandFunc {
	return f.newCmd.Load().(commandFunc)
}

func (f *fleet) setReady(fn func(uint)) {
	f.readyHook.Store(&readyFunc{fn: fn})
}

func (f *fleet) ready() func(uint) {
	value := f.readyHook.Load()
	if value == nil {
		return nil
	}
	return value.(*readyFunc).fn
}

func (f *fleet) child(apiPort uint) *child {
	f.mu.Lock()
	defer f.mu.Unlock()
	c, ok := f.nodes[apiPort]
	if !ok {
		c = &child{fleet: f, apiPort: apiPort}
		f.nodes[apiPort] = c
	}
	return c
}

func (f *fleet) existing(apiPort uint) *child {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.nodes[apiPort]
}

// Start launches the node process for an existing config file. A process that
// exits is started again. Stop ends that supervision.
func (f *fleet) Start(apiPort uint) error {
	configPath, err := util.GetConfigFile(f.binaryType, apiPort)
	if err != nil {
		return err
	}
	return f.startConfig(apiPort, configPath)
}

func (f *fleet) startConfig(apiPort uint, configPath string) error {
	c := f.child(apiPort)
	c.mu.Lock()
	c.config = configPath
	c.keepAlive = true
	if c.running.Load() && c.cmd != nil && c.cmd.Process != nil {
		c.mu.Unlock()
		return nil
	}
	c.epoch++
	c.holdRestart = true
	if c.backoff == 0 {
		c.backoff = time.Duration(f.minBackoff.Load())
	}
	err := c.startChildLocked(true)
	exited := c.exited
	c.mu.Unlock()
	if err != nil {
		c.keepTrying()
		return f.startError()
	}
	if err = c.waitHealthy(); err != nil {
		// The watcher must finish before a retry is armed, or both schedule one.
		_ = waitExited(exited)
		c.keepTrying()
		return err
	}
	c.mu.Lock()
	alive := c.running.Load()
	if alive {
		c.holdRestart = false
		c.backoff = time.Duration(f.minBackoff.Load())
	}
	c.mu.Unlock()
	if alive {
		return nil
	}
	_ = waitExited(exited)
	c.keepTrying()
	return f.startError()
}

// Stop kills the node process. removeFile deletes its config and is how a
// node is removed. The process is not started again either way; Start is a
// new request.
func (f *fleet) Stop(apiPort uint, removeFile bool) error {
	c := f.existing(apiPort)
	var err error
	if c != nil {
		c.mu.Lock()
		c.keepAlive = false
		c.holdRestart = true
		c.epoch++
		exited := c.exited
		c.killLocked()
		c.mu.Unlock()
		err = waitExited(exited)
		c.mu.Lock()
		c.cmd = nil
		c.running.Store(false)
		c.mu.Unlock()
	}
	f.cmdMap.Delete(apiPort)
	if err != nil {
		return err
	}
	if removeFile {
		path, pathErr := util.GetConfigFilePath(f.binaryType, apiPort)
		if pathErr != nil {
			return pathErr
		}
		if rmErr := util.RemoveFile(path); rmErr != nil {
			return rmErr
		}
	}
	return nil
}

func (f *fleet) running(apiPort uint) bool {
	c := f.existing(apiPort)
	if c == nil {
		return false
	}
	return c.running.Load()
}

func (c *child) startChildLocked(hold bool) error {
	cmd, err := c.fleet.command()(c.config)
	if err != nil {
		logrus.Errorf("start %s apiPort %d err: %v", c.fleet.name(), c.apiPort, err)
		return err
	}
	if err = cmd.Start(); err != nil {
		logrus.Errorf("start %s apiPort %d err: %v", c.fleet.name(), c.apiPort, err)
		return err
	}
	exited := make(chan struct{})
	c.cmd = cmd
	c.exited = exited
	c.holdRestart = hold
	c.running.Store(true)
	c.starts++
	c.fleet.cmdMap.Store(c.apiPort, cmd)
	epoch := c.epoch
	go c.watch(cmd, exited, epoch)
	go c.markHealthy(cmd, epoch)
	return nil
}

func (c *child) watch(cmd *exec.Cmd, exited chan struct{}, epoch uint64) {
	waitErr := cmd.Wait()
	var delay time.Duration
	restart := false
	c.mu.Lock()
	if waitErr != nil && c.epoch == epoch && c.keepAlive {
		logrus.Warnf("%s apiPort %d exited: %v", c.fleet.name(), c.apiPort, waitErr)
	}
	c.running.Store(false)
	if c.cmd == cmd {
		c.cmd = nil
	}
	if current, ok := c.fleet.cmdMap.Load(c.apiPort); ok && current == cmd {
		c.fleet.cmdMap.Delete(c.apiPort)
	}
	if c.keepAlive && !c.holdRestart && c.epoch == epoch {
		restart = true
		delay = c.takeBackoffLocked()
	}
	c.mu.Unlock()
	close(exited)
	if restart {
		go c.restartAfter(epoch, delay)
	}
}

func (c *child) markHealthy(cmd *exec.Cmd, epoch uint64) {
	time.Sleep(time.Duration(c.fleet.verify.Load()))
	c.mu.Lock()
	ready := c.cmd == cmd && c.epoch == epoch && c.running.Load()
	var callback func(uint)
	if ready {
		c.holdRestart = false
		c.backoff = time.Duration(c.fleet.minBackoff.Load())
		callback = c.fleet.ready()
	}
	port := c.apiPort
	c.mu.Unlock()
	if callback != nil {
		go callback(port)
	}
}

func (c *child) restartAfter(epoch uint64, delay time.Duration) {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	<-timer.C

	c.mu.Lock()
	defer c.mu.Unlock()
	if c.epoch != epoch || !c.keepAlive || c.holdRestart || c.cmd != nil || c.config == "" {
		return
	}
	if err := c.startChildLocked(false); err != nil {
		logrus.Errorf("%s apiPort %d restart failed: %v", c.fleet.name(), c.apiPort, err)
		go c.restartAfter(epoch, c.takeBackoffLocked())
	}
}

func (c *child) keepTrying() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.keepAlive {
		return
	}
	c.holdRestart = false
	if c.cmd == nil {
		go c.restartAfter(c.epoch, c.takeBackoffLocked())
	}
}

func (c *child) waitHealthy() error {
	verify := time.Duration(c.fleet.verify.Load())
	deadline := time.Now().Add(verify)
	for {
		if !c.running.Load() {
			return c.fleet.startError()
		}
		if !time.Now().Before(deadline) {
			return nil
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func (c *child) killLocked() {
	if c.cmd != nil && c.cmd.Process != nil {
		if err := c.cmd.Process.Kill(); err != nil {
			logrus.Warnf("%s apiPort %d kill err: %v", c.fleet.name(), c.apiPort, err)
		}
	}
}

func (c *child) takeBackoffLocked() time.Duration {
	min := time.Duration(c.fleet.minBackoff.Load())
	max := time.Duration(c.fleet.maxBackoff.Load())
	delay := c.backoff
	if delay < min {
		delay = min
	}
	next := delay * 2
	if next > max || next < delay {
		next = max
	}
	c.backoff = next
	return delay
}

func (f *fleet) pid(apiPort uint) int {
	c := f.existing(apiPort)
	if c == nil {
		return 0
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.cmd == nil || c.cmd.Process == nil || !c.running.Load() {
		return 0
	}
	return c.cmd.Process.Pid
}

func (f *fleet) startCount(apiPort uint) int {
	c := f.existing(apiPort)
	if c == nil {
		return 0
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.starts
}

func (f *fleet) reset() {
	f.mu.Lock()
	nodes := f.nodes
	f.nodes = map[uint]*child{}
	f.mu.Unlock()
	for port, c := range nodes {
		c.mu.Lock()
		c.keepAlive = false
		c.holdRestart = true
		c.epoch++
		exited := c.exited
		c.killLocked()
		c.mu.Unlock()
		_ = waitExited(exited)
		f.cmdMap.Delete(port)
		c.running.Store(false)
	}
	f.setCommand(nil)
	f.setTiming(500*time.Millisecond, time.Second, 30*time.Second)
	f.setReady(nil)
}

func defaultNodeCommand(binaryType int, configPath string) (*exec.Cmd, error) {
	if _, err := os.Stat(configPath); err != nil {
		logrus.Errorf("%s config missing path: %s err: %v", nodeTypeName(binaryType), configPath, err)
		return nil, errors.New(constant.ConfigFileNotExist)
	}
	binary, err := util.GetBinaryFile(binaryType)
	if err != nil {
		return nil, err
	}
	return exec.Command(binary, nodeCommandArgs(binaryType, configPath)...), nil
}

func nodeTypeName(binaryType int) string {
	switch binaryType {
	case constant.TrojanGo:
		return "trojan-go"
	case constant.Hysteria:
		return "hysteria"
	case constant.Hysteria2:
		return "hysteria2"
	case constant.NaiveProxy:
		return "naiveproxy"
	default:
		return "node"
	}
}

// nodeCommandArgs is the historical argv for each node binary.
func nodeCommandArgs(binaryType int, configPath string) []string {
	switch binaryType {
	case constant.TrojanGo:
		return []string{"-config", configPath}
	case constant.Hysteria, constant.Hysteria2:
		return []string{"-c", configPath, "server"}
	case constant.NaiveProxy:
		return []string{"run", "--config", configPath}
	default:
		return nil
	}
}

func configDir(binaryType int) (string, error) {
	switch binaryType {
	case constant.TrojanGo:
		return constant.TrojanGoPath, nil
	case constant.Hysteria:
		return constant.HysteriaPath, nil
	case constant.Hysteria2:
		return constant.Hysteria2Path, nil
	case constant.NaiveProxy:
		return constant.NaiveProxyPath, nil
	default:
		return "", errors.New(constant.NodeTypeNotExist)
	}
}

func fleetByType(binaryType int) *fleet {
	switch binaryType {
	case constant.TrojanGo:
		return trojanGoFleet
	case constant.Hysteria:
		return hysteriaFleet
	case constant.Hysteria2:
		return hysteria2Fleet
	case constant.NaiveProxy:
		return naiveProxyFleet
	default:
		return nil
	}
}

// StartConfiguredNodes starts every config-* file for one node type. One port
// that exits during startup does not skip the others, and each failed port
// keeps being retried. A missing config directory means there is nothing to start.
func StartConfiguredNodes(binaryType int) error {
	f := fleetByType(binaryType)
	if f == nil {
		return errors.New(constant.NodeTypeNotExist)
	}
	dir, err := configDir(binaryType)
	if err != nil {
		return err
	}
	ports, err := util.GetConfigApiPorts(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	var first error
	for _, apiPort := range ports {
		if err = f.Start(apiPort); err != nil {
			logrus.Errorf("%s apiPort %d failed to stay up, supervisor will keep trying: %v", f.name(), apiPort, err)
			if first == nil {
				first = err
			}
		}
	}
	return first
}

// SetNodeReadyHook runs after a node process has stayed up. It is used to
// push accounts back into processes that keep users in memory.
func SetNodeReadyHook(binaryType int, fn func(apiPort uint)) {
	f := fleetByType(binaryType)
	if f == nil {
		return
	}
	f.setReady(fn)
}

// SetNodeCommandForTest replaces the command used to spawn one node type.
// nil restores the real binary.
func SetNodeCommandForTest(binaryType int, fn func(configPath string) (*exec.Cmd, error)) {
	f := fleetByType(binaryType)
	if f == nil {
		return
	}
	f.setCommand(fn)
}

// SetNodeTimingForTest sets how long a process must stay up before it is
// treated as healthy, and the restart backoff bounds.
func SetNodeTimingForTest(binaryType int, verify, minBackoff, maxBackoff time.Duration) {
	f := fleetByType(binaryType)
	if f == nil {
		return
	}
	f.setTiming(verify, minBackoff, maxBackoff)
}

// ResetNodeProcessForTest stops supervised processes for one node type.
func ResetNodeProcessForTest(binaryType int) {
	f := fleetByType(binaryType)
	if f == nil {
		return
	}
	f.reset()
}
