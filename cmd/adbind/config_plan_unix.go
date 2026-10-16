//go:build !windows

package main

import (
	"encoding/json"
	"errors"
	"io"

	"github.com/otuschhoff/adbind/pkg/config"
	"github.com/otuschhoff/adbind/pkg/netutil"
)

type linuxProxyPlan struct {
	SchemaVersion    int                      `json:"schema_version"`
	Status           string                   `json:"status"`
	RuntimeAvailable bool                     `json:"runtime_available"`
	RuntimeGate      string                   `json:"runtime_gate"`
	Settings         config.LinuxSettings     `json:"settings"`
	ServiceLimits    netutil.Limits           `json:"service_limits"`
	CacheLimits      config.CacheLimitsConfig `json:"cache_limits"`
}

func checkLinuxProxyConfig(path string, output io.Writer) error {
	body, err := netutil.ReadRegularFile(path, 1<<20)
	if err != nil {
		return err
	}
	defer clear(body)
	cfg, err := config.ParseOfflineConfigPlan(body)
	if err != nil {
		return err
	}
	if cfg.Profile() != config.LinuxWinbindProfile {
		return errors.New("--check-config requires a Linux configuration; Windows policies need the Windows controller")
	}
	settings, err := cfg.EffectiveLinuxSettings()
	if err != nil {
		return err
	}
	available, gate := true, ""
	if settings.InfoPipe != nil && !config.InfoPipeRuntimeAvailable() {
		available, gate = false, "InfoPipe server is qualified only on Linux amd64"
	}
	for _, endpoint := range settings.IdentityQueries {
		if endpoint.Enabled && !endpoint.CodecAvailable {
			available = false
			if gate != "" {
				gate += "; "
			}
			gate += endpoint.Name + ": " + endpoint.RuntimeGate
		}
	}
	return json.NewEncoder(output).Encode(linuxProxyPlan{
		SchemaVersion: 1, Status: "policy-validated", RuntimeAvailable: available, RuntimeGate: gate,
		Settings: settings, ServiceLimits: cfg.ServiceLimits.WithDefaults(), CacheLimits: cfg.CacheLimits,
	})
}
