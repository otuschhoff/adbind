//go:build linux

package reconfigure

import (
	"context"
	"errors"
	"testing"

	"github.com/otuschhoff/adbind/pkg/config"
)

func TestLegacyReconcilerRejectsOptionalLinuxPolicyBeforePreparing(t *testing.T) {
	cfg, err := config.ParseOfflineConfigPlan([]byte("domain: {dns_domain: example.test}\nwinbind: {enabled: false}\n"))
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	manager := New(func(context.Context, *config.Config) (Candidate, error) {
		calls++
		return Candidate{}, errors.New("must not prepare an optional runtime")
	})
	defer manager.Close(context.Background())
	source := func(context.Context) (Snapshot, error) { return Snapshot{Config: cfg}, nil }
	if err := manager.Reload(context.Background(), source, false); !errors.Is(err, config.ErrLinuxProxyRuntimeUnavailable) || calls != 0 {
		t.Fatal("legacy reload attempted to prepare an optional runtime", err, calls)
	}
}

func TestReconcilerGatesUnimplementedAutomountBeforePreparing(t *testing.T) {
	cfg, err := config.ParseOfflineConfigPlan([]byte("domain: {dns_domain: example.test}\n" +
		"automount_sync: {enabled: true, base_dn: 'OU=Linux,DC=example,DC=test', allowed_mount_roots: [/home]}\n"))
	if err != nil {
		t.Fatal(err)
	}
	for _, factory := range []func(Prepare) *Manager{New, NewLinux} {
		calls := 0
		manager := factory(func(context.Context, *config.Config) (Candidate, error) {
			calls++
			return Candidate{}, errors.New("must not prepare unimplemented automount sync")
		})
		source := func(context.Context) (Snapshot, error) { return Snapshot{Config: cfg}, nil }
		err := manager.Reload(t.Context(), source, false)
		manager.Close(context.Background())
		if !errors.Is(err, config.ErrAutomountSyncRuntimeUnavailable) || calls != 0 {
			t.Fatal("reload bypassed automount implementation gate", err, calls)
		}
	}
}
