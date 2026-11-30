package app

import (
	"errors"
	"sync"

	trojangoservice "github.com/p4gefau1t/trojan-go/api/service"
	"github.com/sirupsen/logrus"
	"trojan-panel-core/app/hysteria"
	"trojan-panel-core/app/hysteria2"
	"trojan-panel-core/app/naiveproxy"
	"trojan-panel-core/app/trojango"
	"trojan-panel-core/app/xray"
	"trojan-panel-core/core/process"
	"trojan-panel-core/dao"
	"trojan-panel-core/dao/redis"
	"trojan-panel-core/model"
	"trojan-panel-core/model/bo"
	"trojan-panel-core/model/constant"
	"trojan-panel-core/model/dto"
	"trojan-panel-core/service"
	"trojan-panel-core/util"
)

func InitApp() {
	InitBinFile()
	xray.SetReadyHook(func() {
		go syncXrayAccounts()
	})
	if err := xray.InitXrayApp(); err != nil {
		logrus.Errorf("xray app init err: %s", err.Error())
	}
	if err := trojango.InitTrojanGoApp(); err != nil {
		logrus.Errorf("trojango app init err: %s", err.Error())
	}
	if err := hysteria.InitHysteriaApp(); err != nil {
		logrus.Errorf("hysteria app init err: %s", err.Error())
	}
	if err := naiveproxy.InitNaiveProxyApp(); err != nil {
		logrus.Errorf("naiverpoxy app init err: %s", err.Error())
	}
	if err := hysteria2.InitHysteria2App(); err != nil {
		logrus.Errorf("hysteria2 app init err: %s", err.Error())
	}
}

func InitBinFile() {
	if err := xray.InitXrayBinFile(); err != nil {
		logrus.Errorf("download xray file err: %v", err)
		panic(err)
	}
	if err := trojango.InitTrojanGoBinFile(); err != nil {
		logrus.Errorf("download trojango file err: %v", err)
		panic(err)
	}
	if err := hysteria.InitHysteriaBinFile(); err != nil {
		logrus.Errorf("download hysteria file err: %v", err)
		panic(err)
	}
	if err := naiveproxy.InitNaiveProxyBinFile(); err != nil {
		logrus.Errorf("download naivepxoy file err: %v", err)
		panic(err)
	}
	if err := hysteria2.InitHysteria2BinFile(); err != nil {
		logrus.Errorf("download hysteria2 file err: %v", err)
		panic(err)
	}
}

func StartApp(nodeAddDto dto.NodeAddDto) error {
	var mutex sync.Mutex
	defer mutex.Unlock()
	if mutex.TryLock() {
		var protocol string
		var xrayFlow string
		var xraySSMethod string
		switch nodeAddDto.NodeTypeId {
		case constant.Xray:
			if err := xray.StartXray(dto.XrayConfigDto{
				ApiPort:        nodeAddDto.Port + 30000,
				Port:           nodeAddDto.Port,
				Protocol:       nodeAddDto.XrayProtocol,
				Settings:       nodeAddDto.XraySettings,
				StreamSettings: nodeAddDto.XrayStreamSettings,
				Tag:            nodeAddDto.XrayTag,
				Sniffing:       nodeAddDto.XraySniffing,
				Allocate:       nodeAddDto.XrayAllocate,
				Template:       nodeAddDto.XrayTemplate,
			}); err != nil {
				return err
			}
			protocol = nodeAddDto.XrayProtocol
			xrayFlow = nodeAddDto.XrayFlow
			xraySSMethod = nodeAddDto.XraySSMethod
		case constant.TrojanGo:
			if err := trojango.StartTrojanGo(dto.TrojanGoConfigDto{
				ApiPort:         nodeAddDto.Port + 30000,
				Port:            nodeAddDto.Port,
				Domain:          nodeAddDto.Domain,
				Sni:             nodeAddDto.TrojanGoSni,
				MuxEnable:       nodeAddDto.TrojanGoMuxEnable,
				WebsocketEnable: nodeAddDto.TrojanGoWebsocketEnable,
				WebsocketPath:   nodeAddDto.TrojanGoWebsocketPath,
				WebsocketHost:   nodeAddDto.TrojanGoWebsocketHost,
				SSEnable:        nodeAddDto.TrojanGoSSEnable,
				SSMethod:        nodeAddDto.TrojanGoSSMethod,
				SSPassword:      nodeAddDto.TrojanGoSSPassword,
			}); err != nil {
				return err
			}
		case constant.Hysteria:
			if err := hysteria.StartHysteria(dto.HysteriaConfigDto{
				ApiPort:  nodeAddDto.Port + 30000,
				Port:     nodeAddDto.Port,
				Protocol: nodeAddDto.HysteriaProtocol,
				Obfs:     nodeAddDto.HysteriaObfs,
				Domain:   nodeAddDto.Domain,
				UpMbps:   nodeAddDto.HysteriaUpMbps,
				DownMbps: nodeAddDto.HysteriaDownMbps,
			}); err != nil {
				return err
			}
		case constant.NaiveProxy:
			if err := naiveproxy.StartNaiveProxy(dto.NaiveProxyConfigDto{
				ApiPort: nodeAddDto.Port + 30000,
				Port:    nodeAddDto.Port,
				Domain:  nodeAddDto.Domain,
			}); err != nil {
				return err
			}
		case constant.Hysteria2:
			if err := hysteria2.StartHysteria2(dto.Hysteria2ConfigDto{
				ApiPort:      nodeAddDto.Port + 30000,
				Port:         nodeAddDto.Port,
				Domain:       nodeAddDto.Domain,
				ObfsPassword: nodeAddDto.Hysteria2ObfsPassword,
				UpMbps:       nodeAddDto.Hysteria2UpMbps,
				DownMbps:     nodeAddDto.Hysteria2DownMbps,
			}); err != nil {
				return err
			}
		default:
			return errors.New(constant.NodeTypeNotExist)
		}

		nodeConfig := model.NodeConfig{
			ApiPort:      nodeAddDto.Port + 30000,
			NodeTypeId:   nodeAddDto.NodeTypeId,
			Protocol:     protocol,
			XrayFlow:     xrayFlow,
			XraySSMethod: xraySSMethod,
		}
		if err := service.InsertNodeConfig(nodeConfig); err != nil {
			return err
		}
	}
	return nil
}

func StopApp(apiPort uint, nodeTypeId uint) error {
	var mutex sync.Mutex
	defer mutex.Unlock()
	if mutex.TryLock() {
		switch nodeTypeId {
		case constant.Xray:
			if err := xray.StopXray(apiPort, true); err != nil {
				return err
			}
		case constant.TrojanGo:
			if err := trojango.StopTrojanGo(apiPort, true); err != nil {
				return err
			}
		case constant.Hysteria:
			if err := hysteria.StopHysteria(apiPort, true); err != nil {
				return err
			}
		case constant.NaiveProxy:
			if err := naiveproxy.StopNaiveProxy(apiPort, true); err != nil {
				return err
			}
		case constant.Hysteria2:
			if err := hysteria2.StopHysteria2(apiPort, true); err != nil {
				return err
			}
		default:
			return errors.New(constant.NodeTypeNotExist)
		}

		if err := service.DeleteNodeConfigByNodeTypeIdAndApiPort(apiPort, nodeTypeId); err != nil {
			return err
		}
	}
	return nil
}

func RestartApp(apiPort uint, nodeTypeId uint) error {
	switch nodeTypeId {
	case constant.Xray:
		if err := xray.RestartXray(apiPort); err != nil {
			return err
		}
	case constant.TrojanGo:
		if err := trojango.RestartTrojanGo(apiPort); err != nil {
			return err
		}
	case constant.Hysteria:
		if err := hysteria.RestartHysteria(apiPort); err != nil {
			return err
		}
	case constant.NaiveProxy:
		if err := naiveproxy.RestartNaiveProxy(apiPort); err != nil {
			return err
		}
	case constant.Hysteria2:
		if err := hysteria2.RestartHysteria2(apiPort); err != nil {
			return err
		}
	default:
		return errors.New(constant.NodeTypeNotExist)
	}
	return nil
}

// CronHandlerUser timing task processing user
func CronHandlerUser() {
	// valid account in the database
	accountBos, err := dao.SelectAccounts()
	if err != nil {
		logrus.Errorf("query all valid accounts error err: %v", err)
		return
	}

	accountBoLists := util.SplitArr(accountBos, 50)
	go syncXrayAccounts()

	for _, accountBoList := range accountBoLists {
		// trojango
		go func(accountBos []bo.AccountBo) {
			trojanGoInstance := process.NewTrojanGoInstance()
			trojanGoCmdMap := trojanGoInstance.GetCmdMap()
			trojanGoCmdMap.Range(func(apiPort, cmd any) bool {
				go func() {
					trojanGoApi := trojango.NewTrojanGoApi(apiPort.(uint))
					users, err := trojanGoApi.ListUsers()
					if err != nil {
						return
					}

					// deleted account
					var banAccountBos []bo.AccountBo
					for _, user := range users {
						hash := user.GetUser().GetHash()
						var banFlag = true
						for _, account := range accountBos {
							if account.Hash == hash {
								banFlag = false
								break
							}
						}
						if banFlag {
							banAccountBos = append(banAccountBos, bo.AccountBo{
								Hash: hash,
							})
						}
					}
					for _, item := range banAccountBos {
						// call api to delete user
						if err = trojanGoApi.DeleteUser(item.Hash); err != nil {
							logrus.Errorf("trojango DeleteUser err: %v", err)
							continue
						}
					}

					// account added
					var addAccountBos []bo.AccountBo
					for _, account := range accountBos {
						var addFlag = true
						for _, user := range users {
							hash := user.GetUser().GetHash()
							if account.Hash == hash {
								addFlag = false
								break
							}
						}
						if addFlag {
							addAccountBos = append(addAccountBos, bo.AccountBo{
								Hash: account.Hash,
							})
						}
					}
					for _, item := range addAccountBos {
						// call api to add user
						if err = trojanGoApi.AddUser(dto.TrojanGoAddUserDto{
							Hash: item.Hash,
						}); err != nil {
							logrus.Errorf("trojango AddUser err: %v", err)
							continue
						}
					}
				}()
				return true
			})
		}(accountBoList)

		// naiveproxy
		go func(accountBos []bo.AccountBo) {
			naiveProxyInstance := process.NewNaiveProxyInstance()
			naiveProxyCmdMap := naiveProxyInstance.GetCmdMap()
			naiveProxyCmdMap.Range(func(apiPort, cmd any) bool {
				go func() {
					naiveProxyApi := naiveproxy.NewNaiveProxyApi(apiPort.(uint))
					users, err := naiveProxyApi.ListUsers()
					if err != nil {
						return
					}

					// deleted account
					var banAccountBos []bo.AccountBo
					for _, user := range *users {
						pass := user.AuthPassDeprecated
						var banFlag = true
						for _, account := range accountBos {
							if account.Pass == pass {
								banFlag = false
								break
							}
						}
						if banFlag {
							banAccountBos = append(banAccountBos, bo.AccountBo{
								Pass: pass,
							})
						}
					}
					for _, item := range banAccountBos {
						// call api to delete user
						if err = naiveProxyApi.DeleteUser(item.Pass); err != nil {
							logrus.Errorf("naiveproxy DeleteUser err: %v", err)
							continue
						}
					}

					// account added
					var addAccountBos []bo.AccountBo
					for _, account := range accountBos {
						var addFlag = true
						for _, user := range *users {
							pass := user.AuthPassDeprecated
							if account.Pass == pass {
								addFlag = false
								break
							}
						}
						if addFlag {
							addAccountBos = append(addAccountBos, bo.AccountBo{
								Username: account.Username,
								Pass:     account.Pass,
							})
						}
					}
					for _, item := range addAccountBos {
						// call api to add user
						if err = naiveProxyApi.AddUser(dto.NaiveProxyAddUserDto{
							Username: item.Username,
							Pass:     item.Pass,
						}); err != nil {
							logrus.Errorf("naiveproxy AddUser err: %v", err)
							continue
						}
					}
				}()
				return true
			})
		}(accountBoList)
	}
}

// CronHandlerDownloadAndUpload scheduled tasks: update the account's download and upload traffic in the database. Hysteria does not currently support traffic statistics
func CronHandlerDownloadAndUpload() {
	// One shared Xray process: read stats once and sum every inbound for an account.
	go func() {
		if !process.XrayIsRunning() {
			return
		}
		ports := process.XrayInboundPorts()
		if len(ports) == 0 {
			return
		}
		stats, err := xray.NewXrayApi(ports[0]).QueryStats("", true)
		if err != nil {
			return
		}
		statLists := util.SplitArr(xray.SumAccountTraffic(stats), 50)
		for _, statList := range statLists {
			go func(accounts []bo.AccountUpdateBo) {
				mutex, err := redis.RsLock(constant.LockXrayUpdate)
				if err != nil {
					return
				}
				for _, account := range accounts {
					if err = dao.UpdateAccountFlowByPassOrHash(&account.Pass, nil, account.Download, account.Upload); err != nil {
						logrus.Errorf("xray UpdateAccountFlow err: %v", err)
						continue
					}
				}
				redis.RsUnLock(mutex)
			}(statList)
		}
	}()

	// trojango
	go func() {
		trojanGoInstance := process.NewTrojanGoInstance()
		trojanGoCmdMap := trojanGoInstance.GetCmdMap()
		trojanGoCmdMap.Range(func(apiPort, cmd any) bool {
			trojanGoApi := trojango.NewTrojanGoApi(apiPort.(uint))
			users, err := trojanGoApi.ListUsers()
			if err == nil {
				userLists := util.SplitArr(users, 50)
				for _, userList := range userLists {
					go func(users []*trojangoservice.UserStatus) {
						accountUpdateBos := make([]bo.AccountUpdateBo, 0)
						for _, user := range users {
							hash := user.GetUser().GetHash()
							downloadTraffic := int(user.GetTrafficTotal().GetDownloadTraffic())
							uploadTraffic := int(user.GetTrafficTotal().GetUploadTraffic())
							if err = trojanGoApi.ReSetUserTrafficByHash(hash); err != nil {
								logrus.Errorf("trojango ReSetUserTraffic err apiPort: %d err: %v", apiPort, err)
								continue
							}
							accountUpdateBo := bo.AccountUpdateBo{}
							accountUpdateBo.Hash = hash
							accountUpdateBo.Download = downloadTraffic
							accountUpdateBo.Upload = uploadTraffic
							accountUpdateBos = append(accountUpdateBos, accountUpdateBo)
						}

						mutex, err := redis.RsLock(constant.LockTrojanGoUpdate)
						if err != nil {
							return
						}
						for _, account := range accountUpdateBos {
							if err = dao.UpdateAccountFlowByPassOrHash(nil, &account.Hash, account.Download,
								account.Upload); err != nil {
								logrus.Errorf("trojango UpdateAccountFlow err apiPort: %d err: %v", apiPort, err)
								continue
							}
						}
						redis.RsUnLock(mutex)
					}(userList)
				}
			}
			return true
		})
	}()

	// hysteria2
	go func() {
		hysteria2Instance := process.NewHysteria2Instance()
		hysteria2CmdMap := hysteria2Instance.GetCmdMap()
		hysteria2CmdMap.Range(func(apiPort, cmd any) bool {
			hysteria2Api := hysteria2.NewHysteria2Api(apiPort.(uint))
			users, err := hysteria2Api.ListUsers(true)
			if err == nil {
				userLists := util.SplitMap(users, 50)
				for _, userList := range userLists {
					go func(users map[string]bo.Hysteria2UserTraffic) {
						accountUpdateBos := make([]bo.AccountUpdateBo, 0)
						for pass, traffic := range users {
							accountUpdateBo := bo.AccountUpdateBo{
								Pass:     pass,
								Upload:   int(traffic.Tx),
								Download: int(traffic.Rx),
							}
							accountUpdateBos = append(accountUpdateBos, accountUpdateBo)
						}
						mutex, err := redis.RsLock(constant.LockHysteria2Update)
						if err != nil {
							return
						}
						for _, account := range accountUpdateBos {
							if err = dao.UpdateAccountFlowByPassOrHash(&account.Pass, nil, account.Download,
								account.Upload); err != nil {
								logrus.Errorf("hysteria2 UpdateAccountFlow err apiPort: %d err: %v", apiPort, err)
								continue
							}
						}
						redis.RsUnLock(mutex)
					}(userList)
				}
			}
			return true
		})
	}()
}

func syncXrayAccounts() {
	accountBos, err := dao.SelectAccounts()
	if err != nil {
		logrus.Errorf("xray sync accounts err: %v", err)
		return
	}
	if err = xray.SyncUsers(accountBos); err != nil {
		logrus.Errorf("xray sync users err: %v", err)
	}
}

func RemoveAccount(password string) error {
	go xray.RemoveUser(password)

	// trojango
	go func() {
		trojanGoInstance := process.NewTrojanGoInstance()
		trojanGoCmdMap := trojanGoInstance.GetCmdMap()
		trojanGoCmdMap.Range(func(apiPort, cmd any) bool {
			go func(password string) {
				trojanGoApi := trojango.NewTrojanGoApi(apiPort.(uint))
				// call api to delete user
				if err := trojanGoApi.DeleteUser(password); err != nil {
					logrus.Errorf("trojango DeleteUser err: %v", err)
				}
			}(password)
			return true
		})
	}()

	// naiveproxy
	go func() {
		naiveProxyInstance := process.NewNaiveProxyInstance()
		naiveProxyCmdMap := naiveProxyInstance.GetCmdMap()
		naiveProxyCmdMap.Range(func(apiPort, cmd any) bool {
			go func(password string) {
				naiveProxyApi := naiveproxy.NewNaiveProxyApi(apiPort.(uint))
				// call api to delete user
				if err := naiveProxyApi.DeleteUser(password); err != nil {
					logrus.Errorf("naiveproxy DeleteUser err: %v", err)
				}
			}(password)
			return true
		})
	}()
	return nil
}
