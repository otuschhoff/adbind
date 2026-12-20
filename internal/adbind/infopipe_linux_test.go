//go:build linux

package adbind

import (
	"context"
	"errors"
	"net"
	"path/filepath"
	"testing"
	"time"

	"github.com/godbus/dbus/v5"

	"github.com/otuschhoff/adbind/internal/dbustest"
	"github.com/otuschhoff/adbind/internal/querytest"
	"github.com/otuschhoff/adbind/pkg/config"
	"github.com/otuschhoff/adbind/pkg/netutil"
	"github.com/otuschhoff/adbind/pkg/reconfigure"
	"github.com/otuschhoff/adbind/pkg/sssdifp"
)

func TestLinuxInfoPipeIndependentReadinessAndBusSenderPolicy(t *testing.T) {
	for _, test := range []struct {
		name           string
		allowed, mixed bool
	}{
		{"default-deny", false, false}, {"explicit-admission", true, false}, {"shared-nss-budget", true, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			bus := dbustest.Start(t)
			cfg, _ := runtimeFixture(t, false, false)
			cfg.IdentityQueries = &config.IdentityQueriesConfig{InfoPipe: config.QueryInfoPipeConfig{Enabled: true, Profile: "debian12-amd64"}}
			uid := fixtureEffectiveUID(t)
			cfg.IdentityQueries.Access.Sudo.AllowedUIDs = []uint32{uid}
			if test.allowed {
				cfg.IdentityQueries.Access.InfoPipe.AllowedUIDs = []uint32{uid}
			}
			nssSocket := filepath.Join(privateFixtureDirectory(t), "nss")
			if !test.mixed {
				return
			}
			{
				cfg.ServiceLimits.MaxBytes = netutil.InfoPipeRequestBytes
				cfg.IdentityQueries.Endpoints = []config.QueryEndpointConfig{{Name: "nss", Enabled: true, Kind: "sssd-nss", Profile: "debian12-amd64", Path: nssSocket, Mode: "0600"}}
			}
			queries, backend := querytest.New(t)
			defer queries.Retire()
			source := &linuxFixtureSource{cfg: cfg.Snapshot(), version: 1}
			engine := fixtureEngine(t, cfg, source.read, func(engine *linuxEngine) reconfigure.Prepare {
				return func(_ context.Context, next *config.Config) (reconfigure.Candidate, error) {
					candidate, err := fixtureGeneration(engine, next, true)
					candidate.Queries = queries
					return candidate, err
				}
			}, func(options *linuxRuntimeOptions) { options.InfoPipeBusSocket = bus })
			waitLinux(t, func() bool { return engine.Snapshot().Readiness == "ready" }, "InfoPipe-only ready generation")
			state := engine.Snapshot()
			wantEndpoints := 0
			if test.mixed {
				wantEndpoints = 1
			}
			if state.InfoPipe == nil || !state.InfoPipe.Connected || state.Policy.InfoPipe == nil || len(state.IdentityQueries) != wantEndpoints || state.WinbindEnabled || engine.winbind != nil || engine.automount != nil {
				t.Fatal("InfoPipe coupled unrelated endpoints or failed readiness", state)
			}
			client, err := dbus.Connect("unix:path=" + bus)
			if err != nil {
				t.Fatal(err)
			}
			defer func() {
				if closeErr := client.Close(); closeErr != nil {
					t.Errorf("close client: %v", closeErr)
				}
			}()
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			var path dbus.ObjectPath
			err = client.Object(sssdifp.Name, dbus.ObjectPath(string(sssdifp.Root)+"/Users")).CallWithContext(ctx, sssdifp.Name+".Users.FindByName", 0, "alice").Store(&path)
			if !test.allowed {
				var denied dbus.Error
				if !errors.As(err, &denied) || denied.Name != "org.freedesktop.DBus.Error.AccessDenied" || backend.Calls.Load() != 0 || engine.Snapshot().InfoPipe.AccessDenials != 1 {
					t.Fatal("D-Bus caller bypassed InfoPipe through sudo policy", path, err, backend.Calls.Load())
				}
				return
			}
			if err != nil || path != dbus.ObjectPath(string(sssdifp.Root)+"/Users/example_2etest/20001") || backend.Calls.Load() == 0 {
				t.Fatal("actual runtime InfoPipe lookup", path, err)
			}
			waitLinux(t, func() bool { return engine.observation().Admission.Workers == 0 }, "InfoPipe aggregate admission release")
			if !test.mixed {
				return
			}
			conn, err := net.DialTimeout("unix", nssSocket, time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer func() {
				if closeErr := conn.Close(); closeErr != nil && !errors.Is(closeErr, net.ErrClosed) {
					t.Errorf("close connection: %v", closeErr)
				}
			}()
			waitLinux(t, func() bool { return engine.observation().Admission.Workers == 1 }, "NSS shared reservation")
			err = client.Object(sssdifp.Name, sssdifp.Root).CallWithContext(ctx, sssdifp.Name+".ListDomains", 0).Err
			var denied dbus.Error
			if !errors.As(err, &denied) || denied.Name != "org.freedesktop.DBus.Error.LimitsExceeded" {
				t.Fatal("InfoPipe bypassed live NSS shared reservation", err)
			}
			if err := conn.Close(); err != nil {
				t.Fatal(err)
			}
			waitLinux(t, func() bool { return engine.observation().Admission.Workers == 0 }, "NSS released shared reservation")
			var domains []dbus.ObjectPath
			if err := client.Object(sssdifp.Name, sssdifp.Root).CallWithContext(ctx, sssdifp.Name+".ListDomains", 0).Store(&domains); err != nil || len(domains) != 1 {
				t.Fatal(domains, err)
			}
		})
	}
}
