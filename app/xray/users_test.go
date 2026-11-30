package xray

import (
	"testing"

	"trojan-panel-core/model/vo"
)

func TestUserEmailRoundTrip(t *testing.T) {
	email := UserEmail(30443, "abc-def")
	port, pass, ok := ParseUserEmail(email)
	if !ok || port != 30443 || pass != "abc-def" {
		t.Fatalf("parsed %s as port=%d pass=%s ok=%v", email, port, pass, ok)
	}
	if _, _, ok = ParseUserEmail("plain-password"); ok {
		t.Fatal("a password that does not use the n{port}- prefix must not parse")
	}
	if InboundTag(30443) != "in-30443" {
		t.Fatalf("tag = %s", InboundTag(30443))
	}
}

func TestSumAccountTrafficAcrossInbounds(t *testing.T) {
	stats := []vo.XrayStatsVo{
		{Name: "user>>>n30443-abc>>>traffic>>>downlink", Value: 10},
		{Name: "user>>>n30444-abc>>>traffic>>>downlink", Value: 5},
		{Name: "user>>>n30443-abc>>>traffic>>>uplink", Value: 3},
		{Name: "user>>>n30444-abc>>>traffic>>>uplink", Value: 4},
		{Name: "user>>>n30443-other>>>traffic>>>downlink", Value: 7},
		{Name: "user>>>plain>>>traffic>>>downlink", Value: 100},
		{Name: "inbound>>>in-30443>>>traffic>>>downlink", Value: 9},
	}
	updates := SumAccountTraffic(stats)
	if len(updates) != 2 {
		t.Fatalf("updates = %#v", updates)
	}
	if updates[0].Pass != "abc" || updates[0].Download != 15 || updates[0].Upload != 7 {
		t.Fatalf("abc totals = %+v", updates[0])
	}
	if updates[1].Pass != "other" || updates[1].Download != 7 || updates[1].Upload != 0 {
		t.Fatalf("other totals = %+v", updates[1])
	}
}
