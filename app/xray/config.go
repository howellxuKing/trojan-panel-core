package xray

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/sirupsen/logrus"
	"trojan-panel-core/model/bo"
	"trojan-panel-core/model/constant"
	"trojan-panel-core/util"
)

// xrayConfigDir is the directory of per-node Xray files. Tests point it at a
// temp directory; production keeps the historical path.
var xrayConfigDir = constant.XrayPath

func sharedConfigPath(dir string) string {
	return filepath.Join(dir, constant.XraySharedConfigFileName)
}

type loadedNode struct {
	apiPort uint
	name    string
	cfg     *bo.XrayConfigBo
	inbound bo.InboundBo
}

// BuildSharedConfig reads per-node config-{apiPort}-{protocol}.json files and
// returns one Xray document. Log, routing, outbounds and policy come from the
// lowest api port. The panel sends the same template for every node. Each node
// contributes its proxy inbound. One dokodemo-door on 127.0.0.1 serves the
// Xray gRPC API for every inbound.
func BuildSharedConfig(dir string, exclude map[uint]struct{}) ([]byte, []uint, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, nil, err
	}

	nodes := make([]loadedNode, 0)
	seen := make(map[uint]string)
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		apiPort, _, ok := util.ParseXrayNodeConfigFile(entry.Name())
		if !ok {
			continue
		}
		if _, skip := exclude[apiPort]; skip {
			continue
		}
		if previous, exists := seen[apiPort]; exists {
			return nil, nil, fmt.Errorf("duplicate xray config for api port %d (%s and %s)", apiPort, previous, entry.Name())
		}
		seen[apiPort] = entry.Name()

		cfg, err := readXrayConfig(filepath.Join(dir, entry.Name()))
		if err != nil {
			return nil, nil, fmt.Errorf("read xray config %s: %w", entry.Name(), err)
		}
		inbound, ok := proxyInbound(cfg)
		if !ok {
			return nil, nil, fmt.Errorf("xray config %s has no proxy inbound", entry.Name())
		}
		// The panel tags every inbound "user". Tags must be unique in one process.
		inbound.Tag = InboundTag(apiPort)
		nodes = append(nodes, loadedNode{apiPort: apiPort, name: entry.Name(), cfg: cfg, inbound: inbound})
	}
	if len(nodes) == 0 {
		return nil, nil, nil
	}
	sort.Slice(nodes, func(i, j int) bool { return nodes[i].apiPort < nodes[j].apiPort })

	base := nodes[0].cfg
	inbounds := make([]bo.InboundBo, 0, len(nodes)+1)
	inbounds = append(inbounds, sharedAPIInbound())
	ports := make([]uint, 0, len(nodes))
	for _, node := range nodes {
		inbounds = append(inbounds, node.inbound)
		ports = append(ports, node.apiPort)
	}
	base.Inbounds = inbounds
	data, err := json.MarshalIndent(base, "", "    ")
	if err != nil {
		return nil, nil, err
	}
	data = append(data, '\n')
	return data, ports, nil
}

func publishSharedConfig(dir string, exclude map[uint]struct{}) ([]uint, error) {
	data, ports, err := BuildSharedConfig(dir, exclude)
	if err != nil {
		return nil, err
	}
	path := sharedConfigPath(dir)
	if len(ports) == 0 {
		if err = os.Remove(path); err != nil && !os.IsNotExist(err) {
			return nil, err
		}
		return nil, nil
	}
	tmp := path + ".tmp"
	if err = os.WriteFile(tmp, data, 0644); err != nil {
		return nil, err
	}
	if err = os.Rename(tmp, path); err != nil {
		return nil, err
	}
	return ports, nil
}

func readXrayConfig(path string) (*bo.XrayConfigBo, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	cfg := &bo.XrayConfigBo{}
	if err = json.Unmarshal(data, cfg); err != nil {
		return nil, err
	}
	return cfg, nil
}

func proxyInbound(cfg *bo.XrayConfigBo) (bo.InboundBo, bool) {
	for _, inbound := range cfg.Inbounds {
		if inbound.Tag == "api" || inbound.Protocol == "dokodemo-door" {
			continue
		}
		return inbound, true
	}
	return bo.InboundBo{}, false
}

func sharedAPIInbound() bo.InboundBo {
	return bo.InboundBo{
		Listen:   "127.0.0.1",
		Port:     constant.XraySharedAPIPort,
		Protocol: "dokodemo-door",
		Settings: bo.TypeMessage(`{"address":"127.0.0.1"}`),
		Tag:      "api",
	}
}

func removeNodeFiles(dir string, apiPort uint) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	prefix := fmt.Sprintf("config-%d-", apiPort)
	var firstErr error
	for _, entry := range entries {
		name := entry.Name()
		if strings.HasPrefix(name, prefix) && strings.HasSuffix(name, ".json") {
			if err = os.Remove(filepath.Join(dir, name)); err != nil && firstErr == nil {
				firstErr = err
				logrus.Errorf("xray remove node config %s err: %v", name, err)
			}
		}
	}
	return firstErr
}
