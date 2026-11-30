//go:build linux

package reconfigure

import (
	"context"
	"strings"
	"testing"

	"github.com/otuschhoff/adbind/pkg/config"
	"github.com/otuschhoff/adbind/pkg/dcrouter"
	"github.com/otuschhoff/adbind/pkg/ldapproxy"
)

func TestLinuxReloadPreservesGenerationOnAutomountPolicyChange(t *testing.T) {
	prepares := 0
	manager := NewLinux(func(context.Context, *config.Config) (Candidate, error) {
		prepares++
		return Candidate{
			Handler: &testHandler{}, Ready: func() bool { return true },
			Retire: func() {}, ProxyHealth: func() ([]dcrouter.HealthSnapshot, *ldapproxy.Metrics) { return nil, nil },
			ForwardDNS: func(context.Context, []byte) ([]byte, error) { return nil, nil },
			ForwardKRB: func(context.Context, []byte, string) ([]byte, string, string, error) { return nil, "", "", nil },
		}, nil
	})
	defer func() {
		if err := manager.Close(context.Background()); err != nil {
			t.Errorf("close: %v", err)
		}
	}()
	path, _, _ := linuxSourceFixture(t)
	initial, err := LinuxFileSource(nil, path, nil, nil)(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	snapshot := initial
	source := func(context.Context) (Snapshot, error) { return snapshot, nil }
	if err := manager.Reload(t.Context(), source, false); err != nil {
		t.Fatal(err)
	}
	for _, enabled := range []bool{false, true} {
		for _, force := range []bool{false, true} {
			snapshot = initial
			snapshot.Config = initial.Config.Snapshot()
			if snapshot.Config == nil {
				t.Fatal("missing configuration in automount fixture")
			}
			snapshot.Config.AutomountSync = &config.AutomountSyncConfig{
				Enabled: enabled,
				BaseDN:  "OU=Linux,DC=example,DC=test", AllowedMountRoots: []string{"/home"},
			}
			snapshot.Fingerprint[0]++
			if err := manager.Reload(t.Context(), source, force); err == nil || !strings.Contains(err.Error(), "restart required for automount_sync") || prepares != 1 {
				t.Fatal("automount policy change prepared or replaced active generation", enabled, force, err, prepares)
			}
		}
	}
	snapshot = initial
	if err := manager.Reload(t.Context(), source, true); err != nil || prepares != 2 {
		t.Fatal("rejected automount changes damaged the prior reload generation", err, prepares)
	}
}
