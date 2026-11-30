//go:build linux

package reconfigure

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/otuschhoff/adbind/pkg/config"
)

func TestLegacyReconcilerRejectsOptionalLinuxPolicyBeforePreparing(t *testing.T) {
	cfg, err := config.ParseOfflineConfigPlan(nil, []byte("domain: {dns_domain: example.test}\nwinbind: {enabled: false}\n"))
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	manager := New(func(context.Context, *config.Config) (Candidate, error) {
		calls++
		return Candidate{}, errors.New("must not prepare an optional runtime")
	})
	defer func() {
		if err := manager.Close(context.Background()); err != nil {
			t.Errorf("close: %v", err)
		}
	}()
	source := func(context.Context) (Snapshot, error) { return Snapshot{Config: cfg}, nil }
	if err := manager.Reload(context.Background(), source, false); !errors.Is(err, config.ErrLinuxProxyRuntimeUnavailable) || calls != 0 {
		t.Fatal("legacy reload attempted to prepare an optional runtime", err, calls)
	}
}

func TestReconcilerRoutesAutomountOnlyToSharedRuntime(t *testing.T) {
	cfg, err := config.ParseOfflineConfigPlan(nil, []byte("domain: {dns_domain: example.test}\n"+
		"automount_sync: {enabled: true, base_dn: 'OU=Linux,DC=example,DC=test', allowed_mount_roots: [/home]}\n"))
	if err != nil {
		t.Fatal(err)
	}
	keytab := filepath.Join(t.TempDir(), "synthetic.keytab")
	if err := os.WriteFile(keytab, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg.Kerberos = &config.KerberosConfig{Keytab: keytab, Principal: "MACHINE$@EXAMPLE.TEST"}
	failure := errors.New("synthetic protected preparation failure")
	for index, factory := range []func(Prepare, ...Option) *Manager{New, NewLinux} {
		calls := 0
		manager := factory(func(context.Context, *config.Config) (Candidate, error) {
			calls++
			return Candidate{}, failure
		})
		source := func(context.Context) (Snapshot, error) { return Snapshot{Config: cfg}, nil }
		err := manager.Reload(t.Context(), source, false)
		if closeErr := manager.Close(context.Background()); closeErr != nil {
			t.Fatal(closeErr)
		}
		if index == 0 && (calls != 0 || err == nil || !strings.Contains(err.Error(), "shared Linux runtime")) ||
			index == 1 && (calls != 1 || !errors.Is(err, failure)) {
			t.Fatal("reload did not preserve legacy/runtime input gates", err, calls)
		}
	}
}
