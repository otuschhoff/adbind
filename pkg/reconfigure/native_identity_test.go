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

func TestNativeExplicitStateRuntimeRejectsAccountChangeWithoutOptionalBlocks(t *testing.T) {
	var prepares int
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
	snapshot, err := LinuxFileSource(nil, path, nil, nil)(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	snapshot.Config.Winbind = nil
	if snapshot.Config.HasLinuxRuntimeOptions() {
		t.Fatal("fixture does not exercise explicit --state-directory legacy YAML")
	}
	source := func(context.Context) (Snapshot, error) { return snapshot, nil }
	if err := manager.Reload(t.Context(), source, false); err != nil {
		t.Fatal(err)
	}
	snapshot.Config = snapshot.Config.Snapshot()
	if snapshot.Config == nil {
		t.Fatal("missing configuration in native identity fixture")
	}
	snapshot.Config.Kerberos.Principal = "OTHER$@EXAMPLE.TEST"
	snapshot.Fingerprint[0]++
	if err := manager.Reload(t.Context(), source, true); err == nil || !strings.Contains(err.Error(), "restart required") || prepares != 1 {
		t.Fatal("native identity guard depended on optional blocks", err, prepares)
	}
}
