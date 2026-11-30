package xray

import (
	"bytes"
	"os"
	"os/exec"
	"sync"
	"syscall"
	"testing"
	"time"

	"trojan-panel-core/core/process"
	"trojan-panel-core/model/dto"
)

func TestAddDeleteUpdateUsesOneProcessAndLiveState(t *testing.T) {
	dir := t.TempDir()
	oldDir := xrayConfigDir
	xrayConfigDir = dir
	var mu sync.Mutex
	var cmds []*exec.Cmd
	process.SetXrayTimingForTest(40*time.Millisecond, 40*time.Millisecond, 200*time.Millisecond)
	process.SetXrayCommandForTest(func(configPath string) (*exec.Cmd, error) {
		data, err := os.ReadFile(configPath)
		if err != nil {
			return nil, err
		}
		var cmd *exec.Cmd
		if bytes.Contains(data, []byte("BADNODE")) {
			cmd = exec.Command("/bin/sh", "-c", "exit 1")
		} else {
			cmd = exec.Command("/bin/sleep", "30")
		}
		mu.Lock()
		cmds = append(cmds, cmd)
		mu.Unlock()
		return cmd, nil
	})
	t.Cleanup(func() {
		process.ResetXrayProcessForTest()
		process.SetXrayCommandForTest(nil)
		process.SetXrayTimingForTest(500*time.Millisecond, time.Second, 30*time.Second)
		xrayConfigDir = oldDir
	})

	if err := StartXray(testNode(30443, 443, "vless", `{"network":"tcp","security":"none"}`)); err != nil {
		t.Fatal(err)
	}
	if err := StartXray(testNode(30444, 444, "vless", `{"network":"tcp","security":"none"}`)); err != nil {
		t.Fatal(err)
	}
	if process.XrayStartCount() != 2 {
		t.Fatalf("starts=%d, want one start per successful reload", process.XrayStartCount())
	}
	if live := liveCmds(&mu, cmds); live != 1 {
		t.Fatalf("live processes=%d, want 1", live)
	}
	if !process.GetXrayState(30443) || !process.GetXrayState(30444) {
		t.Fatal("both inbounds should be online")
	}
	shared, err := os.ReadFile(sharedConfigPath(dir))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(shared, []byte(`"port": 443`)) || !bytes.Contains(shared, []byte(`"port": 444`)) {
		t.Fatal("shared config is missing one of the node ports")
	}
	if !bytes.Contains(shared, []byte(`"tag": "in-30443"`)) || !bytes.Contains(shared, []byte(`"tag": "in-30444"`)) {
		t.Fatal("shared config did not assign unique inbound tags")
	}

	// Update is the panel's RemoveNode followed by AddNode.
	if err = StopXray(30444, true); err != nil {
		t.Fatal(err)
	}
	if process.GetXrayState(30444) {
		t.Fatal("deleted inbound still reports online")
	}
	if !process.GetXrayState(30443) {
		t.Fatal("remaining inbound went offline")
	}
	if _, err = os.Stat(dir + "/config-30444-vless.json"); !os.IsNotExist(err) {
		t.Fatalf("deleted node file still present: %v", err)
	}
	if err = StartXray(dto.XrayConfigDto{
		ApiPort:        30444,
		Port:           8443,
		Protocol:       "vless",
		Settings:       `{"clients":[],"decryption":"none"}`,
		StreamSettings: `{"network":"tcp","security":"none"}`,
		Tag:            "user",
		Sniffing:       `{"enabled":true,"destOverride":["http","tls"]}`,
	}); err != nil {
		t.Fatal(err)
	}
	updated, err := os.ReadFile(sharedConfigPath(dir))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(updated, []byte(`"port": 8443`)) || bytes.Contains(updated, []byte(`"port": 444`)) {
		t.Fatal("update did not replace the inbound port")
	}
	if live := liveCmds(&mu, cmds); live != 1 {
		t.Fatalf("live processes after update=%d, want 1", live)
	}

	pid := process.XrayPID()
	nodeFile := dir + "/config-30443-vless.json"
	if _, err = os.Stat(nodeFile); err != nil {
		t.Fatal(err)
	}
	if err = syscall.Kill(pid, syscall.SIGKILL); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, 2*time.Second, func() bool { return !process.GetXrayState(30443) })
	waitUntil(t, 2*time.Second, func() bool {
		return process.GetXrayState(30443) && process.XrayPID() != 0 && process.XrayPID() != pid
	})
	if _, err = os.Stat(nodeFile); err != nil {
		t.Fatal("crash deleted the node config, so it cannot be restarted")
	}
	if live := liveCmds(&mu, cmds); live != 1 {
		t.Fatalf("live processes after restart=%d, want 1", live)
	}
	if err = StopXray(30443, true); err != nil {
		t.Fatal(err)
	}
	if err = StopXray(30444, true); err != nil {
		t.Fatal(err)
	}
	if process.XrayIsRunning() || process.GetXrayState(30443) || process.GetXrayState(30444) {
		t.Fatal("deleting the last inbound left Xray running or marked online")
	}
	if live := liveCmds(&mu, cmds); live != 0 {
		t.Fatalf("live processes after deleting every inbound=%d, want 0", live)
	}
}

func TestBadNodeRollsBackAndLeavesThePreviousProcess(t *testing.T) {
	dir := t.TempDir()
	oldDir := xrayConfigDir
	xrayConfigDir = dir
	process.SetXrayTimingForTest(40*time.Millisecond, time.Hour, time.Hour)
	process.SetXrayCommandForTest(func(configPath string) (*exec.Cmd, error) {
		data, err := os.ReadFile(configPath)
		if err != nil {
			return nil, err
		}
		if bytes.Contains(data, []byte("BADNODE")) {
			return exec.Command("/bin/sh", "-c", "exit 1"), nil
		}
		return exec.Command("/bin/sleep", "30"), nil
	})
	t.Cleanup(func() {
		process.ResetXrayProcessForTest()
		process.SetXrayCommandForTest(nil)
		process.SetXrayTimingForTest(500*time.Millisecond, time.Second, 30*time.Second)
		xrayConfigDir = oldDir
	})

	if err := StartXray(testNode(30443, 443, "vless", `{"network":"tcp","security":"none"}`)); err != nil {
		t.Fatal(err)
	}
	bad := testNode(30444, 444, "vless", `{"network":"tcp","security":"none"}`)
	bad.Sniffing = `{"enabled":false,"destOverride":["BADNODE"]}`
	if err := StartXray(bad); err == nil {
		t.Fatal("expected the bad inbound to be rejected")
	}
	if _, statErr := os.Stat(dir + "/config-30444-vless.json"); !os.IsNotExist(statErr) {
		t.Fatalf("failed node file was kept: %v", statErr)
	}
	if !process.GetXrayState(30443) || process.GetXrayState(30444) {
		t.Fatalf("state after rollback running443=%v running444=%v", process.GetXrayState(30443), process.GetXrayState(30444))
	}
	shared, readErr := os.ReadFile(sharedConfigPath(dir))
	if readErr != nil {
		t.Fatal(readErr)
	}
	if bytes.Contains(shared, []byte("BADNODE")) || !bytes.Contains(shared, []byte(`"port": 443`)) {
		t.Fatal("shared config was not restored to the previous inbound")
	}
}

func liveCmds(mu *sync.Mutex, cmds []*exec.Cmd) int {
	mu.Lock()
	defer mu.Unlock()
	live := 0
	for _, cmd := range cmds {
		if cmd.Process == nil {
			continue
		}
		if syscall.Kill(cmd.Process.Pid, 0) == nil {
			live++
		}
	}
	return live
}

func waitUntil(t *testing.T, limit time.Duration, ready func() bool) {
	t.Helper()
	deadline := time.Now().Add(limit)
	for time.Now().Before(deadline) {
		if ready() {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatal("condition was not met before the deadline")
}
