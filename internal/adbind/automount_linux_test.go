//go:build linux

package adbind

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/pkg/automount"
	"github.com/otuschhoff/adbind/pkg/config"
	"github.com/otuschhoff/adbind/pkg/reconfigure"
)

type runtimeAutomountBackend struct{}

func (*runtimeAutomountBackend) SetReader(*automount.Reader) {}
func (*runtimeAutomountBackend) Recover(context.Context) (automount.ReconcileResult, error) {
	return automount.ReconcileResult{State: "recovered"}, nil
}

func (*runtimeAutomountBackend) Reconcile(context.Context, *automount.Generation, *automount.Snapshot, bool) (automount.ReconcileResult, error) {
	return automount.ReconcileResult{}, errors.New("offline")
}
func (*runtimeAutomountBackend) Close() error { return nil }

func TestLinuxAutomountOutageDoesNotChangeIdentityAvailability(t *testing.T) {
	for _, pair := range [][2]bool{{true, false}, {true, true}, {false, true}, {false, false}} {
		cfg, _ := runtimeFixture(t, pair[0], pair[1])
		cfg.AutomountSync = &config.AutomountSyncConfig{Enabled: true, BaseDN: "OU=Linux,DC=example,DC=test", AllowedMountRoots: []string{"/srv"}}
		source := &linuxFixtureSource{cfg: cfg, version: 1}
		engine, err := startLinuxEngine(t.Context(), cfg, linuxRuntimeOptions{
			StateDirectory: filepath.Join(privateFixtureDirectory(t), "instance"), Source: source.read,
			Automount: func(context.Context) (automount.WorkerBackend, error) { return &runtimeAutomountBackend{}, nil },
			Factory: func(engine *linuxEngine) reconfigure.Prepare {
				return func(_ context.Context, cfg *config.Config) (reconfigure.Candidate, error) {
					candidate, err := fixtureGeneration(engine, cfg, true)
					candidate.MachineRead = func(context.Context) (automount.Session, error) { return nil, automount.ErrSession }
					return candidate, err
				}
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			if engineCloseErr := engine.Close(ctx); engineCloseErr != nil {
				t.Error(engineCloseErr)
			}
		})
		waitLinux(t, func() bool {
			return engine.manager.Status().Generation == 2 && engine.automount.Snapshot().Failures > 0
		}, "independent outage")
		snapshot := engine.Snapshot()
		if snapshot.Automount == nil || snapshot.Automount.Failures == 0 || snapshot.WinbindBound != pair[0] ||
			pair[0] && !pair[1] && snapshot.Readiness != "ready" {
			t.Fatal("automount outage affected identity availability", snapshot)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		err = engine.Close(ctx)
		cancel()
		if err != nil || engine.automount.Snapshot().State != "stopped" {
			t.Fatal(err)
		}
	}
}

func TestLinuxAutomountDoesNotElevatePrivileges(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("requires unprivileged runtime qualification")
	}
	cfg, _ := runtimeFixture(t, true, false)
	cfg.AutomountSync = &config.AutomountSyncConfig{Enabled: true, BaseDN: "OU=Linux,DC=example,DC=test", AllowedMountRoots: []string{"/srv"}}
	state := filepath.Join(privateFixtureDirectory(t), "absent")
	engine, err := startLinuxEngine(t.Context(), cfg, linuxRuntimeOptions{
		StateDirectory: state, Source: func(context.Context) (reconfigure.Snapshot, error) { return reconfigure.Snapshot{}, nil },
		Factory: func(*linuxEngine) reconfigure.Prepare { t.Fatal("unprivileged preparation"); return nil },
	})
	if engine != nil || err == nil {
		t.Fatal("root authority was not enforced", err)
	}
	if _, err := os.Stat(state); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("privilege gate wrote state", err)
	}
}
