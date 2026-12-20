//go:build !windows

package adbind

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/otuschhoff/adbind/pkg/config"
	"github.com/otuschhoff/adbind/pkg/persist"
	"github.com/otuschhoff/adbind/pkg/reconfigure"
)

func TestLinuxPartialStartupRollsBackOwnedResources(t *testing.T) {
	for _, stage := range []string{"factory", "source", "restart-inputs", "recording", "observer", "profiler"} {
		t.Run(stage, func(t *testing.T) {
			cfg, _ := runtimeFixture(t, true, true)
			state := filepath.Join(privateFixtureDirectory(t), "instance")
			cause := errors.New("synthetic startup failure")
			opts := linuxRuntimeOptions{
				StateDirectory: state,
				Source: func(context.Context) (reconfigure.Snapshot, error) {
					return reconfigure.Snapshot{Config: cfg.Snapshot()}, nil
				},
				Factory: func(engine *linuxEngine) reconfigure.Prepare {
					return func(_ context.Context, cfg *config.Config) (reconfigure.Candidate, error) {
						return fixtureGeneration(engine, cfg, true)
					}
				},
			}
			switch stage {
			case "factory":
				opts.Factory = func(*linuxEngine) reconfigure.Prepare { return nil }
			case "source":
				opts.Source = func(context.Context) (reconfigure.Snapshot, error) { return reconfigure.Snapshot{}, cause }
			case "restart-inputs":
				next := cfg.Snapshot()
				next.Domain.DNSDomain = "different.invalid"
				opts.Source = func(context.Context) (reconfigure.Snapshot, error) { return reconfigure.Snapshot{Config: next}, nil }
			case "recording":
				path := filepath.Join(privateFixtureDirectory(t), "not-a-directory")
				if err := os.WriteFile(path, nil, 0o600); err != nil {
					t.Fatal(err)
				}
				opts.RecordSocketDirectory = path
			case "observer":
				opts.ObserveAddress = "not-an-address"
			case "profiler":
				opts.Profiler, opts.ProfilerAddress = true, "not-an-address"
			}
			engine, err := startLinuxEngine(t.Context(), cfg, opts)
			if engine != nil || err == nil {
				t.Fatalf("partial startup appeared successful: %v %v", engine, err)
			}
			if stage == "source" && !errors.Is(err, cause) {
				t.Fatalf("source cause lost: %v", err)
			}
			store, err := persist.Open(nil, filepath.Join(state, "db"))
			if err != nil {
				t.Fatalf("failed startup retained persistent ownership: %v", err)
			}
			closeLinuxFixture(t, store)
			lock, err := lockLinuxInstance(state)
			if err != nil {
				t.Fatalf("failed startup retained instance lock: %v", err)
			}
			if lockCloseErr := lock.Close(); lockCloseErr != nil {
				t.Fatal(lockCloseErr)
			}
			settings, err := cfg.EffectiveProxySettings()
			if err != nil {
				t.Fatal(err)
			}
			for _, endpoint := range []config.EffectiveListener{settings.DNS, settings.Kerberos, settings.LDAP} {
				if !endpoint.Enabled {
					continue
				}
				address := net.JoinHostPort(endpoint.Address, strconv.Itoa(endpoint.Port))
				for _, transport := range endpoint.Transports {
					if transport == "tcp" {
						listener, err := net.Listen("tcp", address)
						if err != nil {
							t.Fatalf("failed startup retained TCP %s: %v", address, err)
						}
						closeLinuxFixture(t, listener)
					} else {
						listener, err := net.ListenPacket("udp", address)
						if err != nil {
							t.Fatalf("failed startup retained UDP %s: %v", address, err)
						}
						closeLinuxFixture(t, listener)
					}
				}
			}
			if stage == "observer" || stage == "profiler" {
				settings, err := cfg.EffectiveLinuxSettings()
				if err != nil {
					t.Fatal(err)
				}
				listener, err := net.Listen("unix", settings.SocketPath)
				if err != nil {
					t.Fatalf("failed startup retained winbind socket: %v", err)
				}
				closeLinuxFixture(t, listener)
			}
		})
	}
}

func TestLinuxRejectedStartupPreservesForeignPersistenceOwner(t *testing.T) {
	cfg, _ := runtimeFixture(t, false, false)
	stores := new(persist.Owner)
	store, err := stores.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if closeErr := stores.Close(); closeErr != nil {
			t.Error(closeErr)
		}
	}()
	var candidateStore *persist.Store
	engine, err := startLinuxEngine(t.Context(), cfg, linuxRuntimeOptions{
		StateDirectory: filepath.Join(privateFixtureDirectory(t), "instance"),
		Source: func(context.Context) (reconfigure.Snapshot, error) {
			return reconfigure.Snapshot{Config: cfg.Snapshot()}, nil
		},
		Factory: func(engine *linuxEngine) reconfigure.Prepare {
			candidateStore = engine.stores.Active()
			return nil
		},
	})
	if engine != nil || err == nil || candidateStore == nil || candidateStore == store || stores.Active() != store {
		t.Fatalf("foreign owner displaced: %v %v", engine, err)
	}
	if err := store.SetCBOR("synthetic", "still usable"); err != nil {
		t.Fatalf("foreign store closed: %v", err)
	}
}
