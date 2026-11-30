package xray

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"sync"

	"github.com/sirupsen/logrus"
	"trojan-panel-core/core/process"
	"trojan-panel-core/model/bo"
	"trojan-panel-core/model/dto"
	"trojan-panel-core/model/vo"
	"trojan-panel-core/util"
)

// Xray requires a user email to be unique in the whole process. The panel's
// account password used to be that email, which collided once several inbounds
// shared a process. n{apiPort}-{password} keeps the password and gives every
// inbound its own stats row. Traffic is summed back by password.

var userTrafficRE = regexp.MustCompile(`user>>>([^>]+)>>>traffic>>>(downlink|uplink)`)

func InboundTag(apiPort uint) string {
	return fmt.Sprintf("in-%d", apiPort)
}

func UserEmail(apiPort uint, pass string) string {
	return fmt.Sprintf("n%d-%s", apiPort, pass)
}

func ParseUserEmail(email string) (apiPort uint, pass string, ok bool) {
	dash := strings.IndexByte(email, '-')
	if dash <= 1 || email[0] != 'n' {
		return 0, "", false
	}
	port, err := strconv.ParseUint(email[1:dash], 10, 64)
	if err != nil || port == 0 {
		return 0, "", false
	}
	return uint(port), email[dash+1:], true
}

func parseUserTraffic(name string) (email string, direction string, ok bool) {
	match := userTrafficRE.FindStringSubmatch(name)
	if len(match) != 3 {
		return "", "", false
	}
	return match[1], match[2], true
}

// SumAccountTraffic folds per-inbound user stats into one row per account
// password. Uplink and downlink from every inbound are added together.
func SumAccountTraffic(stats []vo.XrayStatsVo) []bo.AccountUpdateBo {
	type totals struct {
		download int
		upload   int
	}
	order := make([]string, 0)
	byPass := make(map[string]*totals)
	for _, stat := range stats {
		email, direction, ok := parseUserTraffic(stat.Name)
		if !ok {
			continue
		}
		_, pass, ok := ParseUserEmail(email)
		if !ok || pass == "" {
			continue
		}
		row, exists := byPass[pass]
		if !exists {
			row = &totals{}
			byPass[pass] = row
			order = append(order, pass)
		}
		if direction == "downlink" {
			row.download += stat.Value
		} else {
			row.upload += stat.Value
		}
	}
	updates := make([]bo.AccountUpdateBo, 0, len(order))
	for _, pass := range order {
		row := byPass[pass]
		updates = append(updates, bo.AccountUpdateBo{
			Pass:     pass,
			Download: row.download,
			Upload:   row.upload,
		})
	}
	return updates
}

var (
	readyMu   sync.Mutex
	readyHook func()
)

func init() {
	process.SetXrayReadyHook(func() {
		readyMu.Lock()
		hook := readyHook
		readyMu.Unlock()
		if hook != nil {
			go hook()
		}
	})
}

// SetReadyHook runs after the shared Xray process has stayed up through the
// startup check, including automatic restarts.
func SetReadyHook(fn func()) {
	readyMu.Lock()
	readyHook = fn
	readyMu.Unlock()
}

// SyncUsers adds and removes accounts on every configured Xray inbound.
func SyncUsers(accounts []bo.AccountBo) error {
	if !process.XrayIsRunning() {
		return nil
	}
	ports := process.XrayInboundPorts()
	if len(ports) == 0 {
		return nil
	}
	stats, err := NewXrayApi(ports[0]).QueryStats("", false)
	if err != nil {
		return err
	}
	present := make(map[uint]map[string]struct{}, len(ports))
	for _, port := range ports {
		present[port] = map[string]struct{}{}
	}
	for _, stat := range stats {
		email, _, ok := parseUserTraffic(stat.Name)
		if !ok {
			continue
		}
		port, pass, ok := ParseUserEmail(email)
		if !ok {
			continue
		}
		users, known := present[port]
		if !known {
			continue
		}
		users[pass] = struct{}{}
	}
	valid := make(map[string]struct{}, len(accounts))
	for _, account := range accounts {
		valid[account.Pass] = struct{}{}
	}
	for _, port := range ports {
		protocol, protoErr := util.GetXrayProtocolByApiPort(port)
		if protoErr != nil {
			logrus.Errorf("xray get protocol err apiPort: %d err: %v", port, protoErr)
			continue
		}
		api := NewXrayApi(port)
		users := present[port]
		for _, account := range accounts {
			if _, ok := users[account.Pass]; ok {
				continue
			}
			if err = api.AddUser(dto.XrayAddUserDto{Protocol: protocol, Password: account.Pass}); err != nil {
				logrus.Errorf("xray AddUser err apiPort: %d err: %v", port, err)
			}
		}
		for pass := range users {
			if _, ok := valid[pass]; ok {
				continue
			}
			if err = api.DeleteUser(pass); err != nil {
				logrus.Errorf("xray DeleteUser err apiPort: %d err: %v", port, err)
			}
		}
	}
	return nil
}

// RemoveUser deletes an account from every Xray inbound.
func RemoveUser(password string) {
	if !process.XrayIsRunning() {
		return
	}
	for _, port := range process.XrayInboundPorts() {
		if err := NewXrayApi(port).DeleteUser(password); err != nil {
			logrus.Errorf("xray DeleteUser err apiPort: %d err: %v", port, err)
		}
	}
}
