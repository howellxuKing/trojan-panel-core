package xray

import (
	"bytes"
	"encoding/json"
	"testing"

	"trojan-panel-core/model/bo"
	"trojan-panel-core/model/constant"
	"trojan-panel-core/model/dto"
)

func TestBuildSharedConfigKeepsEveryVLESSInbound(t *testing.T) {
	dir := t.TempDir()
	old := xrayConfigDir
	xrayConfigDir = dir
	t.Cleanup(func() { xrayConfigDir = old })

	reality := `{"network":"tcp","security":"reality","realitySettings":{"privateKey":"SECRETKEY","shortIds":["abcd"],"serverNames":["www.microsoft.com"]}}`
	if err := initXray(testNode(30443, 443, "vless", reality)); err != nil {
		t.Fatal(err)
	}
	if err := initXray(testNode(30444, 444, "vless", `{"network":"tcp","security":"none"}`)); err != nil {
		t.Fatal(err)
	}

	data, ports, err := BuildSharedConfig(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(ports) != 2 || ports[0] != 30443 || ports[1] != 30444 {
		t.Fatalf("ports = %v", ports)
	}
	var cfg bo.XrayConfigBo
	if err = json.Unmarshal(data, &cfg); err != nil {
		t.Fatal(err)
	}
	if len(cfg.Inbounds) != 3 {
		t.Fatalf("inbounds = %d, want api plus two proxies", len(cfg.Inbounds))
	}
	if cfg.Inbounds[0].Tag != "api" || cfg.Inbounds[0].Port != constant.XraySharedAPIPort || cfg.Inbounds[0].Listen != "127.0.0.1" {
		t.Fatalf("api inbound = %+v", cfg.Inbounds[0])
	}
	if cfg.Inbounds[1].Tag != "in-30443" || cfg.Inbounds[1].Port != 443 || cfg.Inbounds[1].Protocol != "vless" {
		t.Fatalf("first proxy = %+v", cfg.Inbounds[1])
	}
	if cfg.Inbounds[2].Tag != "in-30444" || cfg.Inbounds[2].Port != 444 {
		t.Fatalf("second proxy = %+v", cfg.Inbounds[2])
	}
	if !bytes.Contains(data, []byte("SECRETKEY")) {
		t.Fatal("reality private key was dropped while merging")
	}
	apiListeners := 0
	for _, inbound := range cfg.Inbounds {
		if inbound.Protocol == "dokodemo-door" {
			apiListeners++
			if inbound.Port == 30443 || inbound.Port == 30444 {
				t.Fatalf("per-node api port is still a listener: %+v", inbound)
			}
		}
	}
	if apiListeners != 1 {
		t.Fatalf("api listeners = %d", apiListeners)
	}
}

func testNode(apiPort, port uint, protocol, stream string) dto.XrayConfigDto {
	return dto.XrayConfigDto{
		ApiPort:        apiPort,
		Port:           port,
		Protocol:       protocol,
		Settings:       `{"clients":[],"decryption":"none"}`,
		StreamSettings: stream,
		Tag:            "user",
		Sniffing:       `{"enabled":true,"destOverride":["http","tls"]}`,
	}
}
