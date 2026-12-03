package process

import (
	"github.com/sirupsen/logrus"
	"sync"
	"trojan-panel-core/model/constant"
	"trojan-panel-core/util"
)

var mutexTrojanGo sync.Mutex
var cmdMapTrojanGo sync.Map
var trojanGoFleet = newFleet(constant.TrojanGo, &cmdMapTrojanGo)

type TrojanGoProcess struct {
	process
}

func NewTrojanGoInstance() *TrojanGoProcess {
	return &TrojanGoProcess{process{mutex: &mutexTrojanGo, binaryType: constant.TrojanGo, cmdMap: &cmdMapTrojanGo}}
}

func (t *TrojanGoProcess) StopTrojanGoInstance() error {
	apiPorts, err := util.GetConfigApiPorts(constant.TrojanGoPath)
	if err != nil {
		return err
	}
	for _, apiPort := range apiPorts {
		if err = t.Stop(apiPort, true); err != nil {
			return err
		}
	}
	return nil
}

func (t *TrojanGoProcess) StartTrojanGo(apiPort uint) error {
	return trojanGoFleet.Start(apiPort)
}

func (t *TrojanGoProcess) Stop(apiPort uint, removeFile bool) error {
	if err := trojanGoFleet.Stop(apiPort, removeFile); err != nil {
		logrus.Errorf("stop trojan-go apiPort %d err: %v", apiPort, err)
		return err
	}
	return nil
}

func GetTrojanGoState(apiPort uint) bool {
	return trojanGoFleet.running(apiPort)
}
