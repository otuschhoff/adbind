package windowsservice

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/otuschhoff/adbind/pkg/config"
	"github.com/otuschhoff/adbind/pkg/domain"
	"github.com/otuschhoff/adbind/pkg/listeners"
	"github.com/otuschhoff/adbind/pkg/logging"
	"github.com/otuschhoff/adbind/pkg/proxylisteners"
)

func TestProxyEngineTransfersRealOwnerHealthAndDrain(t *testing.T) {
	cleanup := func(name string, owner io.Closer) {
		t.Cleanup(func() {
			if err := owner.Close(); err != nil {
				t.Errorf("close %s fixture: %v", name, err)
			}
		})
	}
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte("runtime: {profile: windows_proxy}\ndomain: {dns_domain: windowsservice.example.test}\nlisteners:\n  dns: {enabled: false}\n  kerberos: {enabled: false}\n  ldap: {enabled: false}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.LoadConfigPlan(nil, path)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	service, err := proxylisteners.Start(ctx, nil, cfg, proxylisteners.Forwarders{}, listeners.Options{})
	if err != nil {
		t.Fatal(err)
	}
	cleanup("listener", service)
	logger, err := logging.NewLoggerWithOptions(logging.Options{
		DisableConsole: true,
		File:           &logging.FileOptions{Path: filepath.Join(t.TempDir(), "private", "events.jsonl")},
	})
	if err != nil {
		t.Fatal(err)
	}
	cleanup("logger", logger)
	account, err := domain.New(nil, domain.Config{
		DNSDomain:      "windowsservice.example.test",
		KerberosKeytab: "unused-synthetic.keytab", KerberosPrincipal: "SYNTHETIC$@WINDOWSSERVICE.EXAMPLE.TEST", ExternalInfrastructure: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	cleanup("account", account)
	engine, err := NewProxyEngine(service, logger, func() uint64 { return 42 }, account)
	if err != nil {
		t.Fatal(err)
	}
	released := 0
	engine.afterClose = func() error {
		released++
		if logger.Health().Closed {
			t.Error("diagnostic binding was released after its logger closed")
		}
		return nil
	}
	report := engine.Snapshot()
	if report.Generation != 42 || len(report.DCs) != 3 || len(report.Logging.Sinks) == 0 ||
		makeStatus("adbind", "instance", "running", report).Readiness != "unavailable" {
		t.Fatal("real owner snapshots lost or disabled listeners became ready", report)
	}
	cancel()
	if err := engine.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := engine.Close(context.Background()); err != nil {
		t.Fatal("duplicate close", err)
	}
	if !engine.Snapshot().Logging.Closed {
		t.Fatal("logging owner was not drained")
	}
	if released != 1 {
		t.Fatal("diagnostic binding was not released exactly once")
	}
	if _, err := NewProxyEngine(service, logger, nil, account); err == nil {
		t.Fatal("missing generation provider accepted")
	}
}
