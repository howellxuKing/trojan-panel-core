package process

import (
	"os/exec"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

func TestReloadReturnsWhenProcessExitsImmediately(t *testing.T) {
	proc := newXrayProc(func(string) (*exec.Cmd, error) {
		return exec.Command("/bin/sh", "-c", "exit 1"), nil
	})
	proc.verify = 200 * time.Millisecond
	proc.minBackoff = time.Hour
	proc.maxBackoff = time.Hour
	proc.backoff = time.Hour
	t.Cleanup(func() { _ = proc.Stop() })

	done := make(chan error, 1)
	go func() {
		done <- proc.Reload("ignored", []uint{30443})
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("expected startup error after the process exited")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Reload blocked after the process exited")
	}
}

func TestProcessExitRestartsOneProcess(t *testing.T) {
	var starts atomic.Int32
	proc := newXrayProc(func(string) (*exec.Cmd, error) {
		starts.Add(1)
		// Survives the healthy check, then exits so supervision must start it again.
		return exec.Command("/bin/sh", "-c", "sleep 0.2; exit 1"), nil
	})
	proc.verify = 40 * time.Millisecond
	proc.minBackoff = 30 * time.Millisecond
	proc.maxBackoff = 80 * time.Millisecond
	proc.backoff = 30 * time.Millisecond
	t.Cleanup(func() { _ = proc.Stop() })

	if err := proc.Reload("ignored", []uint{30443, 30444}); err != nil {
		t.Fatalf("reload: %v", err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for starts.Load() < 2 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if starts.Load() < 2 {
		t.Fatalf("expected a restart after exit, starts=%d", starts.Load())
	}
	if !proc.hasInbound(30443) || !proc.hasInbound(30444) {
		t.Fatal("restart dropped configured inbounds")
	}
	_ = proc.Stop()
	time.Sleep(50 * time.Millisecond)
	if proc.running.Load() {
		t.Fatal("process still marked running after stop")
	}
}

func TestReloadDoesNotLeakProcess(t *testing.T) {
	proc := newXrayProc(func(string) (*exec.Cmd, error) {
		return exec.Command("/bin/sleep", "30"), nil
	})
	proc.verify = 40 * time.Millisecond
	proc.minBackoff = time.Hour
	proc.backoff = time.Hour
	proc.maxBackoff = time.Hour
	t.Cleanup(func() { _ = proc.Stop() })

	if err := proc.Reload("ignored", []uint{30443}); err != nil {
		t.Fatalf("first reload: %v", err)
	}
	first := proc.pid()
	if first == 0 {
		t.Fatal("first process has no pid")
	}
	if err := proc.Reload("ignored", []uint{30443, 30444}); err != nil {
		t.Fatalf("second reload: %v", err)
	}
	second := proc.pid()
	if second == 0 || second == first {
		t.Fatalf("expected a replacement process, first=%d second=%d", first, second)
	}
	if pidAlive(first) {
		t.Fatalf("old process %d is still alive", first)
	}
	if !pidAlive(second) {
		t.Fatalf("replacement process %d is not alive", second)
	}
	if proc.starts != 2 {
		t.Fatalf("starts=%d, want 2", proc.starts)
	}
}

func TestStateIsFalseWhenProcessDies(t *testing.T) {
	proc := newXrayProc(func(string) (*exec.Cmd, error) {
		return exec.Command("/bin/sleep", "30"), nil
	})
	proc.verify = 30 * time.Millisecond
	proc.minBackoff = 400 * time.Millisecond
	proc.maxBackoff = 400 * time.Millisecond
	proc.backoff = 400 * time.Millisecond
	t.Cleanup(func() { _ = proc.Stop() })

	if err := proc.Reload("ignored", []uint{30443}); err != nil {
		t.Fatalf("reload: %v", err)
	}
	pid := proc.pid()
	if pid == 0 || !proc.running.Load() || !proc.hasInbound(30443) {
		t.Fatal("node should be online while the process is running")
	}
	if err := syscall.Kill(pid, syscall.SIGKILL); err != nil {
		t.Fatalf("kill: %v", err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for proc.running.Load() && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if proc.running.Load() {
		t.Fatal("state stayed online after the process was killed")
	}
	if !proc.hasInbound(30443) {
		t.Fatal("configured inbound was dropped when the process died")
	}
}

func (p *xrayProc) pid() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.cmd == nil || p.cmd.Process == nil || !p.running.Load() {
		return 0
	}
	return p.cmd.Process.Pid
}

func pidAlive(pid int) bool {
	return syscall.Kill(pid, 0) == nil
}
