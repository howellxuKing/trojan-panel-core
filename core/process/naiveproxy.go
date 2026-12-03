package process

import (
	"github.com/sirupsen/logrus"
	"sync"
	"trojan-panel-core/model/constant"
	"trojan-panel-core/util"
)

var mutexNaiveProxy sync.Mutex
var cmdMapNaiveProxy sync.Map
var naiveProxyFleet = newFleet(constant.NaiveProxy, &cmdMapNaiveProxy)

type NaiveProxyProcess struct {
	process
}

func NewNaiveProxyInstance() *NaiveProxyProcess {
	return &NaiveProxyProcess{process{mutex: &mutexNaiveProxy, binaryType: constant.NaiveProxy, cmdMap: &cmdMapNaiveProxy}}
}

func (n *NaiveProxyProcess) StopNaiveProxyInstance() error {
	apiPorts, err := util.GetConfigApiPorts(constant.NaiveProxyPath)
	if err != nil {
		return err
	}
	for _, apiPort := range apiPorts {
		if err = n.Stop(apiPort, true); err != nil {
			return err
		}
	}
	return nil
}

func (n *NaiveProxyProcess) StartNaiveProxy(apiPort uint) error {
	return naiveProxyFleet.Start(apiPort)
}

func (n *NaiveProxyProcess) Stop(apiPort uint, removeFile bool) error {
	if err := naiveProxyFleet.Stop(apiPort, removeFile); err != nil {
		logrus.Errorf("stop naiveproxy apiPort %d err: %v", apiPort, err)
		return err
	}
	return nil
}

func GetNaiveProxyState(apiPort uint) bool {
	return naiveProxyFleet.running(apiPort)
}
