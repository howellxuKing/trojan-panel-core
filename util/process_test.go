package util

import "testing"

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
