package process

import (
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"trojan-panel-core/model/constant"
)

func TestNodeCommandArgsMatchHistoricalBinaries(t *testing.T) {
	cases := []struct {
		kind int
		path string
		want []string
	}{
		{constant.TrojanGo, "bin/trojango/config/config-33443.json", []string{"-config", "bin/trojango/config/config-33443.json"}},
		{constant.Hysteria, "bin/hysteria/config/config-31443.json", []string{"-c", "bin/hysteria/config/config-31443.json", "server"}},
		{constant.Hysteria2, "bin/hysteria2/config/config-32443.json", []string{"-c", "bin/hysteria2/config/config-32443.json", "server"}},
		{constant.NaiveProxy, "bin/naiveproxy/config/config-30443.json", []string{"run", "--config", "bin/naiveproxy/config/config-30443.json"}},
	}
	for _, tc := range cases {
		got := nodeCommandArgs(tc.kind, tc.path)
		if !reflect.DeepEqual(got, tc.want) {
			t.Fatalf("kind %d args = %q, want %q", tc.kind, got, tc.want)
		}
	}
}

func TestConfiguredNodesStartOnBoot(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err = os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = os.Chdir(wd)
		for _, kind := range []int{constant.TrojanGo, constant.Hysteria, constant.Hysteria2, constant.NaiveProxy} {
			ResetNodeProcessForTest(kind)
		}
	})

	// The live incident: these Trojan-Go files were on disk and valid, and
	// Hysteria2 configs were in the same shape. A core start must launch both.
	files := []string{
		"bin/trojango/config/config-33443.json",
		"bin/trojango/config/config-34443.json",
		"bin/hysteria2/config/config-31443.json",
		"bin/hysteria2/config/config-32443.json",
		"bin/hysteria/config/config-30443.json",
		"bin/naiveproxy/config/config-30444.json",
	}
	for _, name := range files {
		if err = os.MkdirAll(filepath.Dir(name), 0755); err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(name, []byte("{}\n"), 0644); err != nil {
			t.Fatal(err)
		}
	}
	for _, kind := range []int{constant.TrojanGo, constant.Hysteria, constant.Hysteria2, constant.NaiveProxy} {
		kind := kind
		SetNodeTimingForTest(kind, 30*time.Millisecond, time.Hour, time.Hour)
		SetNodeCommandForTest(kind, func(string) (*exec.Cmd, error) {
			return exec.Command("/bin/sleep", "30"), nil
		})
	}
	for _, kind := range []int{constant.TrojanGo, constant.Hysteria, constant.Hysteria2, constant.NaiveProxy} {
		if err = StartConfiguredNodes(kind); err != nil {
			t.Fatalf("kind %d start: %v", kind, err)
		}
	}
	if !GetTrojanGoState(33443) || !GetTrojanGoState(34443) {
		t.Fatal("existing trojan-go configs were not started")
	}
	if !GetHysteria2State(31443) || !GetHysteria2State(32443) {
		t.Fatal("existing hysteria2 configs were not started")
	}
	if !GetHysteriaState(30443) || !GetNaiveProxyState(30444) {
		t.Fatal("existing hysteria or naiveproxy config was not started")
	}
	if _, err = os.Stat("bin/trojango/config/config-33443.json"); err != nil {
		t.Fatal(err)
	}
}

func TestTrojanGoKillRestartsWithoutDeletingConfig(t *testing.T) {
	f := trojanGoFleet
	config := filepath.Join(t.TempDir(), "config-33443.json")
	if err := os.WriteFile(config, []byte("{}\n"), 0644); err != nil {
		t.Fatal(err)
	}
	f.setTiming(40*time.Millisecond, 200*time.Millisecond, 400*time.Millisecond)
	f.setCommand(func(string) (*exec.Cmd, error) {
		return exec.Command("/bin/sleep", "30"), nil
	})
	t.Cleanup(func() {
		_ = f.Stop(33443, false)
		f.reset()
	})

	if err := f.startConfig(33443, config); err != nil {
		t.Fatal(err)
	}
	first := f.pid(33443)
	if first == 0 || !f.running(33443) {
		t.Fatal("trojan-go should be running after start")
	}
	if err := syscall.Kill(first, syscall.SIGKILL); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, 2*time.Second, func() bool { return !f.running(33443) })
	if _, loaded := f.cmdMap.Load(33443); loaded {
		t.Fatal("dead trojan-go stayed in the process map")
	}
	waitUntil(t, 2*time.Second, func() bool {
		pid := f.pid(33443)
		return f.running(33443) && pid != 0 && pid != first
	})
	if _, err := os.Stat(config); err != nil {
		t.Fatal("killed trojan-go deleted its config")
	}
	if f.startCount(33443) < 2 {
		t.Fatalf("starts=%d, want a restart", f.startCount(33443))
	}

	second := f.pid(33443)
	if err := f.Stop(33443, false); err != nil {
		t.Fatal(err)
	}
	time.Sleep(150 * time.Millisecond)
	if f.running(33443) || pidAlive(second) {
		t.Fatal("stop left trojan-go running")
	}
	if _, err := os.Stat(config); err != nil {
		t.Fatal("stop without removing the file deleted the config")
	}
	stoppedStarts := f.startCount(33443)
	time.Sleep(150 * time.Millisecond)
	if f.startCount(33443) != stoppedStarts || f.running(33443) {
		t.Fatal("stopped trojan-go was started again")
	}
}

func TestStopRemoveFileDeletesCanonicalConfig(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err = os.Chdir(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = os.Chdir(wd)
		ResetNodeProcessForTest(constant.TrojanGo)
	})
	name := "bin/trojango/config/config-33443.json"
	if err = os.MkdirAll(filepath.Dir(name), 0755); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(name, []byte("{}\n"), 0644); err != nil {
		t.Fatal(err)
	}
	SetNodeTimingForTest(constant.TrojanGo, 20*time.Millisecond, time.Hour, time.Hour)
	SetNodeCommandForTest(constant.TrojanGo, func(string) (*exec.Cmd, error) {
		return exec.Command("/bin/sleep", "30"), nil
	})
	if err = NewTrojanGoInstance().StartTrojanGo(33443); err != nil {
		t.Fatal(err)
	}
	if err = NewTrojanGoInstance().Stop(33443, true); err != nil {
		t.Fatal(err)
	}
	if _, err = os.Stat(name); !os.IsNotExist(err) {
		t.Fatal("removing the node left its config file in place")
	}
	time.Sleep(50 * time.Millisecond)
	if GetTrojanGoState(33443) {
		t.Fatal("removed trojan-go was started again")
	}
}

func TestOneExitingConfigDoesNotBlockTheOtherAndIsRetried(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err = os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = os.Chdir(wd)
		ResetNodeProcessForTest(constant.TrojanGo)
	})
	for _, name := range []string{
		"bin/trojango/config/config-33443.json",
		"bin/trojango/config/config-34443.json",
	} {
		if err = os.MkdirAll(filepath.Dir(name), 0755); err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(name, []byte("{}\n"), 0644); err != nil {
			t.Fatal(err)
		}
	}
	var badStarts atomic.Int32
	SetNodeTimingForTest(constant.TrojanGo, 40*time.Millisecond, 20*time.Millisecond, 80*time.Millisecond)
	SetNodeCommandForTest(constant.TrojanGo, func(configPath string) (*exec.Cmd, error) {
		if filepath.Base(configPath) == "config-33443.json" && badStarts.Add(1) == 1 {
			return exec.Command("/bin/sh", "-c", "exit 1"), nil
		}
		return exec.Command("/bin/sleep", "30"), nil
	})

	err = StartConfiguredNodes(constant.TrojanGo)
	if err == nil {
		t.Fatal("expected an error when the first process exits immediately")
	}
	if !GetTrojanGoState(34443) {
		t.Fatal("the healthy trojan-go config was skipped")
	}
	if _, statErr := os.Stat("bin/trojango/config/config-33443.json"); statErr != nil {
		t.Fatal("startup failure deleted the config")
	}
	waitUntil(t, 3*time.Second, func() bool { return GetTrojanGoState(33443) })
	if !GetTrojanGoState(34443) {
		t.Fatal("restarting the failed port stopped the other one")
	}
}

func TestNodeResetDoesNotStopSharedXray(t *testing.T) {
	SetXrayTimingForTest(20*time.Millisecond, time.Hour, time.Hour)
	SetXrayCommandForTest(func(string) (*exec.Cmd, error) {
		return exec.Command("/bin/sleep", "30"), nil
	})
	t.Cleanup(func() {
		ResetXrayProcessForTest()
		SetXrayCommandForTest(nil)
		SetXrayTimingForTest(500*time.Millisecond, time.Second, 30*time.Second)
		ResetNodeProcessForTest(constant.TrojanGo)
	})
	if err := ReloadSharedXray("ignored", []uint{35443}); err != nil {
		t.Fatal(err)
	}
	ResetNodeProcessForTest(constant.TrojanGo)
	if !XrayIsRunning() || !GetXrayState(35443) {
		t.Fatal("resetting trojan-go supervision stopped the shared xray process")
	}
}

func waitUntil(t *testing.T, limit time.Duration, ready func() bool) {
	t.Helper()
	deadline := time.Now().Add(limit)
	for time.Now().Before(deadline) {
		if ready() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("condition was not met in time")
}
