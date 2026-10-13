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
