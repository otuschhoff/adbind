//go:build !windows

package adbind

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/otuschhoff/adbind/pkg/config"
	"github.com/otuschhoff/adbind/pkg/hostconfig"
	"github.com/otuschhoff/adbind/pkg/logging"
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

func checkLinuxProxyConfig(appLogger *logging.Logger, path string, output io.Writer) error {
	if output == nil {
		return errors.New("configuration check requires an output writer")
	}
	cfg, err := loadOfflineConfigPlan(appLogger, path)
	if err != nil {
		return err
	}
	if cfg.Profile() != config.LinuxWinbindProfile {
		return errors.New("--check-config requires a Linux configuration; Windows policies need the Windows controller")
	}
	settings, err := cfg.EffectiveLinuxSettings()
	if err != nil {
		return fmt.Errorf("resolve Linux policy settings: %w", err)
	}
	available := true
	var gate strings.Builder
	if settings.InfoPipe != nil && !config.InfoPipeRuntimeAvailable() {
		available = false
		gate.WriteString("InfoPipe server is qualified only on Linux amd64")
	}
	for _, endpoint := range settings.IdentityQueries {
		if endpoint.Enabled && !endpoint.CodecAvailable {
			available = false
			if gate.Len() > 0 {
				gate.WriteString("; ")
			}
			gate.WriteString(endpoint.Name)
			gate.WriteString(": ")
			gate.WriteString(endpoint.RuntimeGate)
		}
	}
	body, err := json.Marshal(linuxProxyPlan{
		SchemaVersion: 1, Status: "policy-validated", RuntimeAvailable: available, RuntimeGate: gate.String(),
		Settings: settings, ServiceLimits: cfg.ServiceLimits.WithDefaults(), CacheLimits: cfg.CacheLimits,
	})
	if err != nil {
		return fmt.Errorf("encode Linux policy plan: %w", err)
	}
	if _, err := bytes.NewReader(append(body, '\n')).WriteTo(output); err != nil {
		return fmt.Errorf("write Linux policy plan: %w", err)
	}
	return nil
}

func loadOfflineConfigPlan(appLogger *logging.Logger, path string) (*config.Config, error) {
	body, err := netutil.ReadRegularFile(path, maxConfigReadBytes)
	if err != nil {
		return nil, fmt.Errorf("read offline configuration: %w", err)
	}
	defer clear(body)
	cfg, err := config.ParseOfflineConfigPlan(appLogger, body)
	if err != nil {
		return nil, fmt.Errorf("parse offline configuration: %w", err)
	}
	return cfg, nil
}

func previewHostConfig(appLogger *logging.Logger, path string, output io.Writer) error {
	if output == nil {
		return errors.New("host configuration preview requires an output writer")
	}
	cfg, err := loadOfflineConfigPlan(appLogger, path)
	if err != nil {
		return err
	}
	policy := cfg.HostIntegration.WithDefaults()
	var baseline []byte
	if policy.Resolver {
		baseline, err = netutil.ReadRegularFile(policy.ResolverPath, maxConfigReadBytes)
		if err != nil {
			return fmt.Errorf("read resolver baseline: %w", err)
		}
	}
	plan, err := hostconfig.Render(policy, hostconfig.RenderInput{
		Domain: cfg.Domain.DNSDomain, ResolverBaseline: baseline, DNSReady: true, KerberosReady: true,
	})
	if err != nil {
		return fmt.Errorf("render host configuration preview: %w", err)
	}
	return writeHostConfigPlan(output, plan)
}

func writeHostConfigPlan(output io.Writer, plan []hostconfig.Change) error {
	if output == nil {
		return errors.New("host configuration preview requires an output writer")
	}
	if _, err := strings.NewReader("Dry run only: no listeners, writes or service reloads; application requires validated readiness and ownership.\n").WriteTo(output); err != nil {
		return fmt.Errorf("write host configuration preview: %w", err)
	}
	for _, change := range plan {
		text := fmt.Sprintf("--- %s (mode %04o, owned include: %t)\n%s\n", change.Path, change.Mode, change.Exclusive, change.Content)
		if _, err := strings.NewReader(text).WriteTo(output); err != nil {
			return fmt.Errorf("write host configuration preview: %w", err)
		}
	}
	return nil
}
