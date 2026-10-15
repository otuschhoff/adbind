//go:build linux

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/pkg/config"
	"github.com/otuschhoff/adbind/pkg/reconfigure"
)

func TestLinuxQueryPlanIsNonMutatingAndReportsCodecGate(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		t.Run(fmt.Sprint(enabled), func(t *testing.T) {
			root := privateFixtureDirectory(t)
			socket := filepath.Join(root, "not-created", "sss")
			key := filepath.Join(root, "not-read.keytab")
			path := writeLinuxPlan(t, fmt.Sprintf("domain: {dns_domain: example.test}\n"+
				"kerberos: {keytab: '%s', principal: MACHINE$@EXAMPLE.TEST}\n"+
				"identity_queries:\n  endpoints:\n    - {name: sss-nss, enabled: %t, kind: sssd-nss, path: '%s', profile: sssd-frozen-test}\n",
				key, enabled, socket))
			var output bytes.Buffer
			if err := checkLinuxProxyConfig(path, &output); err != nil {
				t.Fatal(err)
			}
			var plan linuxProxyPlan
			if err := json.Unmarshal(output.Bytes(), &plan); err != nil {
				t.Fatal(err)
			}
			if plan.RuntimeAvailable == enabled || len(plan.Settings.IdentityQueries) != 2 ||
				plan.Settings.IdentityQueries[1].Enabled != enabled || plan.Settings.IdentityQueries[1].CodecAvailable {
				t.Fatal("plan confused lifecycle and codec availability", output.String())
			}
			if enabled && !strings.Contains(plan.RuntimeGate, "LQ04") {
				t.Fatal("missing runtime gate", plan)
			}
			for _, absent := range []string{filepath.Dir(socket), key} {
				if _, err := os.Lstat(absent); !errors.Is(err, os.ErrNotExist) {
					t.Fatal("plan touched runtime paths", absent, err)
				}
			}
		})
	}
}

func TestLinuxQueryCodecGatePrecedesRuntimeSideEffects(t *testing.T) {
	for _, kind := range []string{"winbind", "sssd-nss"} {
		t.Run(kind, func(t *testing.T) {
			cfg, _ := runtimeFixture(t, true, false)
			path := filepath.Join(privateFixtureDirectory(t), "not-created", "query")
			cfg.IdentityQueries = &config.IdentityQueriesConfig{Endpoints: []config.QueryEndpointConfig{
				{Name: "staged", Enabled: true, Kind: kind, Path: path, Profile: "frozen-test"},
			}}
			state := filepath.Join(privateFixtureDirectory(t), "not-created")
			called := false
			source := func(context.Context) (reconfigure.Snapshot, error) {
				called = true
				return reconfigure.Snapshot{}, errors.New("should not be called")
			}
			engine, err := startLinuxEngine(t.Context(), cfg, linuxRuntimeOptions{StateDirectory: state, Source: source,
				Factory: func(*linuxEngine) reconfigure.Prepare {
					called = true
					return nil
				}})
			if err == nil || engine != nil || called || !strings.Contains(err.Error(), "keep new endpoints disabled") {
				t.Fatal("unsupported codec reached runtime owners", engine, called, err)
			}
			for _, absent := range []string{state, filepath.Dir(path), cfg.SocketPath} {
				if _, err := os.Lstat(absent); !errors.Is(err, os.ErrNotExist) {
					t.Fatal("codec gate created runtime state", absent, err)
				}
			}
		})
	}
}

func TestLinuxQueryTranslatedLegacyEndpointUsesSharedLifecycle(t *testing.T) {
	for _, explicit := range []bool{false, true} {
		t.Run(fmt.Sprint(explicit), func(t *testing.T) {
			cfg, _ := runtimeFixture(t, true, false)
			if explicit {
				cfg.IdentityQueries = &config.IdentityQueriesConfig{Endpoints: []config.QueryEndpointConfig{{
					Name: "future-nss", Kind: "sssd-nss", Path: filepath.Join(filepath.Dir(cfg.SocketPath), "sss"),
					Profile: "frozen-test",
				}}}
			}
			source := &linuxFixtureSource{cfg: cfg.Snapshot(), version: 1}
			engine := fixtureEngine(t, cfg, source.read, func(engine *linuxEngine) reconfigure.Prepare {
				return func(_ context.Context, candidate *config.Config) (reconfigure.Candidate, error) {
					return fixtureGeneration(engine, candidate, true)
				}
			})
			conn, err := net.DialTimeout("unix", cfg.SocketPath, time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			waitLinux(t, func() bool { return engine.observation().Admission.Workers == 1 }, "shared query admission")
			status := engine.Snapshot()
			if len(status.IdentityQueries) != 1 || status.IdentityQueries[0].Name != config.LegacyQueryEndpoint ||
				!status.IdentityQueries[0].Bound || status.IdentityQueries[0].Activated ||
				engine.observation().Admission.ReservedBytes != 6<<20 {
				t.Fatal("legacy socket bypassed endpoint owner", status)
			}
			if explicit {
				if _, err := os.Lstat(cfg.IdentityQueries.Endpoints[0].Path); !errors.Is(err, os.ErrNotExist) {
					t.Fatal("disabled new endpoint was bound", err)
				}
			}
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			if err := engine.Close(ctx); err != nil {
				t.Fatal(err)
			}
			if admission := engine.observation().Admission; admission.Workers != 0 || admission.Connections != 0 || admission.ReservedBytes != 0 {
				t.Fatal("shared endpoint did not join IO and leases", admission)
			}
		})
	}
}
