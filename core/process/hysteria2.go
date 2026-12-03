package process

import (
	"github.com/sirupsen/logrus"
	"sync"
	"trojan-panel-core/model/constant"
	"trojan-panel-core/util"
)

var mutexHysteria2 sync.Mutex
var cmdMapHysteria2 sync.Map
var hysteria2Fleet = newFleet(constant.Hysteria2, &cmdMapHysteria2)

type Hysteria2Process struct {
	process
}

func NewHysteria2Instance() *Hysteria2Process {
	return &Hysteria2Process{process{mutex: &mutexHysteria2, binaryType: constant.Hysteria2, cmdMap: &cmdMapHysteria2}}
}

func (h *Hysteria2Process) StopHysteria2Instance() error {
	apiPorts, err := util.GetConfigApiPorts(constant.Hysteria2Path)
	if err != nil {
		return err
	}
	for _, apiPort := range apiPorts {
		if err = h.Stop(apiPort, true); err != nil {
			return err
		}
	}
	return nil
}

func (h *Hysteria2Process) StartHysteria2(apiPort uint) error {
	return hysteria2Fleet.Start(apiPort)
}

func (h *Hysteria2Process) Stop(apiPort uint, removeFile bool) error {
	if err := hysteria2Fleet.Stop(apiPort, removeFile); err != nil {
		logrus.Errorf("stop hysteria2 apiPort %d err: %v", apiPort, err)
		return err
	}
	return nil
}

func GetHysteria2State(apiPort uint) bool {
	return hysteria2Fleet.running(apiPort)
}
