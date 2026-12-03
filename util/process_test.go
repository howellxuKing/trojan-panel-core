package util

import (
	"os"
	"path/filepath"
	"testing"
)

func TestParseXrayNodeConfigFileDoesNotConfusePortPrefix(t *testing.T) {
	port, protocol, ok := ParseXrayNodeConfigFile("config-4430-vless.json")
	if !ok || port != 4430 || protocol != "vless" {
		t.Fatalf("4430 file parsed as port=%d protocol=%s ok=%v", port, protocol, ok)
	}
	port, protocol, ok = ParseXrayNodeConfigFile("config-443-vless.json")
	if !ok || port != 443 || protocol != "vless" {
		t.Fatalf("443 file parsed as port=%d protocol=%s ok=%v", port, protocol, ok)
	}
	if _, _, ok = ParseXrayNodeConfigFile("config.json"); ok {
		t.Fatal("shared config.json must not be treated as a node file")
	}
	if _, _, ok = ParseXrayNodeConfigFile("config-30443.json"); ok {
		t.Fatal("a file without a protocol suffix is not an xray node file")
	}
}

func TestGetConfigApiPortsReadsTrojanGoFiles(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"config-33443.json", "config-34443.json", "notes.txt", "config.json"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("{}\n"), 0644); err != nil {
			t.Fatal(err)
		}
	}
	ports, err := GetConfigApiPorts(dir)
	if err != nil {
		t.Fatal(err)
	}
	found := map[uint]bool{}
	for _, port := range ports {
		found[port] = true
	}
	if len(ports) != 2 || !found[33443] || !found[34443] {
		t.Fatalf("ports = %v, want 33443 and 34443", ports)
	}
}
