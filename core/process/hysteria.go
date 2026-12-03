package process

import (
	"github.com/sirupsen/logrus"
	"sync"
	"trojan-panel-core/model/constant"
	"trojan-panel-core/util"
)

var mutexHysteria sync.Mutex
var cmdMapHysteria sync.Map
var hysteriaFleet = newFleet(constant.Hysteria, &cmdMapHysteria)

type HysteriaProcess struct {
	process
}

func NewHysteriaInstance() *HysteriaProcess {
	return &HysteriaProcess{process{mutex: &mutexHysteria, binaryType: constant.Hysteria, cmdMap: &cmdMapHysteria}}
}

func (h *HysteriaProcess) StopHysteriaInstance() error {
	apiPorts, err := util.GetConfigApiPorts(constant.HysteriaPath)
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

func (h *HysteriaProcess) StartHysteria(apiPort uint) error {
	return hysteriaFleet.Start(apiPort)
}

func (h *HysteriaProcess) Stop(apiPort uint, removeFile bool) error {
	if err := hysteriaFleet.Stop(apiPort, removeFile); err != nil {
		logrus.Errorf("stop hysteria apiPort %d err: %v", apiPort, err)
		return err
	}
	return nil
}

func GetHysteriaState(apiPort uint) bool {
	return hysteriaFleet.running(apiPort)
}
