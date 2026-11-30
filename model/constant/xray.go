package constant

const (
	ProtocolShadowsocks string = "shadowsocks"
	ProtocolTrojan      string = "trojan"
	ProtocolVless       string = "vless"
	ProtocolVmess       string = "vmess"
	ProtocolSocks       string = "socks"

	// XraySharedAPIPort is the loopback Xray gRPC API for every Xray inbound.
	// It sits outside node ports (101-29999) and the old per-node API ports
	// (node port + 30000), so it does not take a panel node port.
	XraySharedAPIPort uint = 62789
	// XraySharedConfigFileName is the runtime config. It is not named
	// config-{port}-*.json, so startup does not treat it as a node.
	XraySharedConfigFileName string = "config.json"
)
