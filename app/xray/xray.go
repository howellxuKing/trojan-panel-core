package xray

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sync"

	"github.com/sirupsen/logrus"
	"trojan-panel-core/core"
	"trojan-panel-core/core/process"
	"trojan-panel-core/model/bo"
	"trojan-panel-core/model/constant"
	"trojan-panel-core/model/dto"
	"trojan-panel-core/util"
)

var xrayMu sync.Mutex

func InitXrayApp() error {
	if err := os.MkdirAll(xrayConfigDir, 0755); err != nil {
		logrus.Errorf("create xray config folder err: %v", err)
		return err
	}
	ports, err := publishSharedConfig(xrayConfigDir, nil)
	if err != nil {
		return err
	}
	if err = activate(ports); err != nil {
		// Node files stay on disk. Keep trying so a transient exit during boot
		// does not leave every inbound down.
		logrus.Errorf("xray initial start failed, supervisor will keep trying: %v", err)
		process.KeepSharedXrayAlive()
		return err
	}
	return nil
}

func StartXray(xrayConfigDto dto.XrayConfigDto) error {
	xrayMu.Lock()
	defer xrayMu.Unlock()
	if err := initXray(xrayConfigDto); err != nil {
		return err
	}
	if err := reloadFromDisk(); err != nil {
		logrus.Errorf("xray reload after adding apiPort %d failed: %v", xrayConfigDto.ApiPort, err)
		if rmErr := removeNodeFiles(xrayConfigDir, xrayConfigDto.ApiPort); rmErr != nil {
			logrus.Errorf("xray rollback remove config apiPort %d err: %v", xrayConfigDto.ApiPort, rmErr)
		}
		if rbErr := reloadFromDisk(); rbErr != nil {
			logrus.Errorf("xray rollback reload err: %v", rbErr)
		}
		return errors.New(constant.XrayStartError)
	}
	return nil
}

func StopXray(apiPort uint, removeFile bool) error {
	xrayMu.Lock()
	defer xrayMu.Unlock()
	if !removeFile {
		if err := reloadFromDisk(); err != nil {
			logrus.Errorf("xray reload err: %v", err)
			return err
		}
		return nil
	}
	ports, err := publishSharedConfig(xrayConfigDir, map[uint]struct{}{apiPort: {}})
	if err != nil {
		return err
	}
	if err = activate(ports); err != nil {
		logrus.Errorf("xray reload after removing apiPort %d failed: %v", apiPort, err)
		if rbErr := reloadFromDisk(); rbErr != nil {
			logrus.Errorf("xray restore after failed remove err: %v", rbErr)
		}
		return err
	}
	if err = removeNodeFiles(xrayConfigDir, apiPort); err != nil {
		return err
	}
	return nil
}

// RestartXray reloads the one shared Xray process. apiPort is kept so existing
// callers stay source-compatible; every Xray inbound restarts together.
func RestartXray(apiPort uint) error {
	xrayMu.Lock()
	defer xrayMu.Unlock()
	if err := reloadFromDisk(); err != nil {
		logrus.Errorf("xray restart apiPort %d err: %v", apiPort, err)
		return err
	}
	return nil
}

func reloadFromDisk() error {
	ports, err := publishSharedConfig(xrayConfigDir, nil)
	if err != nil {
		return err
	}
	return activate(ports)
}

func activate(ports []uint) error {
	if len(ports) == 0 {
		return process.StopSharedXray()
	}
	logrus.Infof("xray shared process reload inbounds: %d", len(ports))
	if err := process.ReloadSharedXray(sharedConfigPath(xrayConfigDir), ports); err != nil {
		logrus.Errorf("xray shared process reload err: %v", err)
		return err
	}
	return nil
}

func initXray(xrayConfigDto dto.XrayConfigDto) error {
	content, err := renderNodeConfig(xrayConfigDto)
	if err != nil {
		return err
	}
	if err = os.MkdirAll(xrayConfigDir, 0755); err != nil {
		logrus.Errorf("create xray config folder err: %v", err)
		return err
	}
	// config-[apiPort]-[protocol].json is the durable per-node record.
	// The shared process config is rebuilt from these files.
	xrayConfigFilePath := fmt.Sprintf("%s/config-%d-%s.json", xrayConfigDir, xrayConfigDto.ApiPort, xrayConfigDto.Protocol)
	tmp := xrayConfigFilePath + ".tmp"
	if err = os.WriteFile(tmp, content, 0644); err != nil {
		logrus.Errorf("create xray file %s err: %v", xrayConfigFilePath, err)
		return err
	}
	if err = os.Rename(tmp, xrayConfigFilePath); err != nil {
		logrus.Errorf("create xray file %s err: %v", xrayConfigFilePath, err)
		return err
	}
	return nil
}

func renderNodeConfig(xrayConfigDto dto.XrayConfigDto) ([]byte, error) {
	var err error
	if xrayConfigDto.Template == "" {
		xrayConfigDto.Template = `{
    "log": {
        "loglevel": "warning"
    },
    "inbounds": [],
    "outbounds": [
        {
            "protocol": "freedom"
        }
    ],
    "api": {
        "tag": "api",
        "services": [
            "HandlerService",
            "LoggerService",
            "StatsService"
        ]
    },
    "routing": {
        "rules": [
            {
                "inboundTag": [
                    "api"
                ],
                "outboundTag": "api",
                "type": "field"
            }
        ]
    },
    "stats": {},
    "policy": {
        "levels": {
            "0": {
                "statsUserUplink": true,
                "statsUserDownlink": true
            }
        },
        "system": {
            "statsInboundUplink": true,
            "statsInboundDownlink": true
        }
    }
}`
	}
	xrayConfig := &bo.XrayConfigBo{}
	if err = json.Unmarshal([]byte(xrayConfigDto.Template), xrayConfig); err != nil {
		logrus.Errorf("xray template config deserialization err: %v", err)
		return nil, err
	}

	streamSettingsStr := []byte("{}")
	if xrayConfigDto.StreamSettings != "" {
		streamSettings := &bo.StreamSettings{}
		if err = json.Unmarshal([]byte(xrayConfigDto.StreamSettings), streamSettings); err != nil {
			logrus.Errorf("xray StreamSettings deserialization err: %v", err)
			return nil, err
		}

		if streamSettings.Security != "none" {
			certConfig := core.Config.CertConfig
			var certificates []bo.Certificate
			certificate := bo.Certificate{
				CertificateFile: certConfig.CrtPath,
				KeyFile:         certConfig.KeyPath,
			}
			certificates = append(certificates, certificate)
			if streamSettings.Security == "tls" && len(streamSettings.TlsSettings.Certificates) == 0 {
				streamSettings.TlsSettings.Certificates = certificates
			} else if streamSettings.Security == "reality" {

			}
		}

		streamSettingsStr, err = json.MarshalIndent(streamSettings, "", "    ")
		if err != nil {
			logrus.Errorf("xray StreamSettings serialization err: %v", err)
			return nil, err
		}
	}

	xrayConfig.Inbounds = append(xrayConfig.Inbounds, bo.InboundBo{
		Listen:   "127.0.0.1",
		Port:     xrayConfigDto.ApiPort,
		Protocol: "dokodemo-door",
		Settings: bo.TypeMessage("{\"address\": \"127.0.0.1\"}"),
		Tag:      "api",
	})

	xrayConfig.Inbounds = append(xrayConfig.Inbounds, bo.InboundBo{
		Listen:         "0.0.0.0",
		Port:           xrayConfigDto.Port,
		Protocol:       xrayConfigDto.Protocol,
		Settings:       bo.TypeMessage(xrayConfigDto.Settings),
		StreamSettings: streamSettingsStr,
		Tag:            xrayConfigDto.Tag,
		Sniffing:       bo.TypeMessage(xrayConfigDto.Sniffing),
		Allocate:       bo.TypeMessage(xrayConfigDto.Allocate),
	})
	configContentByte, err := json.MarshalIndent(xrayConfig, "", "    ")
	if err != nil {
		logrus.Errorf("xray template config deserialization err: %v", err)
		return nil, err
	}
	return append(configContentByte, '\n'), nil
}

func InitXrayBinFile() error {
	xrayPath := constant.XrayPath
	if !util.Exists(xrayPath) {
		if err := os.MkdirAll(xrayPath, os.ModePerm); err != nil {
			logrus.Errorf("create xray folder err: %v", err)
			return err
		}
	}

	binaryFilePath, err := util.GetBinaryFilePath(constant.Xray)
	if err != nil {
		return err
	}
	if !util.Exists(binaryFilePath) {
		logrus.Errorf("xray binary does not exist")
		return errors.New(constant.BinaryFileNotExist)
	}
	return nil
}
