package app

import (
	"time"

	"github.com/sirupsen/logrus"
	"trojan-panel-core/app/naiveproxy"
	"trojan-panel-core/app/trojango"
	"trojan-panel-core/dao"
	"trojan-panel-core/model/bo"
	"trojan-panel-core/model/dto"
)

func syncTrojanGoReady(apiPort uint) {
	var last error
	for attempt := 0; attempt < 10; attempt++ {
		accounts, err := dao.SelectAccounts()
		if err != nil {
			last = err
			time.Sleep(200 * time.Millisecond)
			continue
		}
		if err = reconcileTrojanGo(apiPort, accounts); err == nil {
			return
		}
		last = err
		time.Sleep(200 * time.Millisecond)
	}
	logrus.Errorf("trojango resync users apiPort %d err: %v", apiPort, last)
}

func syncNaiveProxyReady(apiPort uint) {
	var last error
	for attempt := 0; attempt < 10; attempt++ {
		accounts, err := dao.SelectAccounts()
		if err != nil {
			last = err
			time.Sleep(200 * time.Millisecond)
			continue
		}
		if err = reconcileNaiveProxy(apiPort, accounts); err == nil {
			return
		}
		last = err
		time.Sleep(200 * time.Millisecond)
	}
	logrus.Errorf("naiveproxy resync users apiPort %d err: %v", apiPort, last)
}

func reconcileTrojanGo(apiPort uint, accountBos []bo.AccountBo) error {
	trojanGoApi := trojango.NewTrojanGoApi(apiPort)
	users, err := trojanGoApi.ListUsers()
	if err != nil {
		return err
	}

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
		if err = trojanGoApi.DeleteUser(item.Hash); err != nil {
			logrus.Errorf("trojango DeleteUser err: %v", err)
			continue
		}
	}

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
		if err = trojanGoApi.AddUser(dto.TrojanGoAddUserDto{
			Hash: item.Hash,
		}); err != nil {
			logrus.Errorf("trojango AddUser err: %v", err)
			continue
		}
	}
	return nil
}

func reconcileNaiveProxy(apiPort uint, accountBos []bo.AccountBo) error {
	naiveProxyApi := naiveproxy.NewNaiveProxyApi(apiPort)
	users, err := naiveProxyApi.ListUsers()
	if err != nil {
		return err
	}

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
		if err = naiveProxyApi.DeleteUser(item.Pass); err != nil {
			logrus.Errorf("naiveproxy DeleteUser err: %v", err)
			continue
		}
	}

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
		if err = naiveProxyApi.AddUser(dto.NaiveProxyAddUserDto{
			Username: item.Username,
			Pass:     item.Pass,
		}); err != nil {
			logrus.Errorf("naiveproxy AddUser err: %v", err)
			continue
		}
	}
	return nil
}
