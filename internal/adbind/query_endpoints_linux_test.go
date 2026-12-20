//go:build linux

package adbind

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/pkg/config"
	"github.com/otuschhoff/adbind/pkg/identityquery"
	"github.com/otuschhoff/adbind/pkg/protocol"
	"github.com/otuschhoff/adbind/pkg/reconfigure"
)

type nativeRuntimeBackend struct{ identityquery.Backend }

func (nativeRuntimeBackend) GetNetbiosName() (string, error) { return "EXAMPLE", nil }

func TestLinuxNativeOnlyMixedAndPendingEndpoints(t *testing.T) {
	for _, mode := range []string{"native-only", "mixed", "pending", "missing-provider"} {
		t.Run(mode, func(t *testing.T) {
			legacy, ready := mode == "mixed", mode != "pending"
			cfg, path := runtimeFixture(t, legacy, false)
			socket := filepath.Join(filepath.Dir(path), "native")
			cfg.IdentityQueries = &config.IdentityQueriesConfig{Endpoints: []config.QueryEndpointConfig{{
				Name: "native", Enabled: true, Kind: "winbind", Path: socket, Profile: "debian12-amd64",
			}}}
			service, err := identityquery.New([]identityquery.Scope{{
				DNSName: "example.test", Aliases: []string{"EXAMPLE"},
				Open: func(context.Context) (identityquery.Backend, func() error) {
					return nativeRuntimeBackend{}, func() error { return nil }
				},
			}})
			if err != nil {
				t.Fatal(err)
			}
			source := &linuxFixtureSource{cfg: cfg.Snapshot(), version: 1}
			engine := fixtureEngine(t, cfg, source.read, func(engine *linuxEngine) reconfigure.Prepare {
				return func(_ context.Context, candidate *config.Config) (reconfigure.Candidate, error) {
					result, fixtureGenerationErr := fixtureGeneration(engine, candidate, ready)
					if ready && mode != "missing-provider" {
						result.Queries = service
					}
					return result, fixtureGenerationErr
				}
			})
			if mode == "missing-provider" {
				waitLinux(t, func() bool {
					return strings.Contains(engine.manager.Status().LastError, "no read-only identity query provider")
				}, "ready generation native-provider validation")
			} else if ready {
				waitLinux(t, func() bool { return engine.Snapshot().Readiness == "ready" }, "native endpoint readiness")
			}
			status := engine.Snapshot()
			if status.WinbindEnabled != legacy || status.WinbindBound != legacy ||
				len(status.IdentityQueries) != 1+btoi(legacy) {
				t.Fatal("native-only endpoint misreported as legacy or omitted", status)
			}
			found := false
			for _, endpoint := range status.IdentityQueries {
				if endpoint.Name == "native" {
					found = endpoint.Bound && !endpoint.Enumeration && len(endpoint.Capabilities) > 0 &&
						endpoint.Profile == "debian12-amd64"
				}
			}
			if !found {
				t.Fatal("native capabilities/profile/enumeration status is not truthful", status.IdentityQueries)
			}
			conn, err := net.DialTimeout("unix", socket, time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer func() {
				if closeErr := conn.Close(); closeErr != nil {
					t.Errorf("close connection: %v", closeErr)
				}
			}()
			if connSetDeadlineErr := conn.SetDeadline(time.Now().Add(time.Second)); connSetDeadlineErr != nil {
				t.Fatal(connSetDeadlineErr)
			}
			profile, err := protocol.NativeWinbindProfileByID("debian12-amd64")
			if err != nil {
				t.Fatal(err)
			}
			exchange := func(name string) []byte {
				t.Helper()
				commands, err := protocol.NativeCommands(profile.InterfaceVersion())
				if err != nil {
					t.Fatal(err)
				}
				for _, command := range commands {
					if command.Name != name {
						continue
					}
					request := make([]byte, profile.RequestSize())
					binary.LittleEndian.PutUint32(request, fixtureNativeRequestSize(t, len(request)))
					binary.LittleEndian.PutUint32(request[4:], command.Wire)
					if written, err := conn.Write(request); err != nil || written != len(request) {
						t.Fatal("native request write failed", written, err)
					}
					reply := make([]byte, protocol.NativeWinbindResponseSize)
					if _, err := io.ReadFull(conn, reply); err != nil {
						t.Fatal(err)
					}
					return reply
				}
				t.Fatal("fixture command missing", name)
				return nil
			}
			reply := exchange("INTERFACE_VERSION")
			if binary.LittleEndian.Uint32(reply[4:]) != 2 || binary.LittleEndian.Uint32(reply[8:]) != 32 {
				t.Fatal("native version unavailable without directory")
			}
			reply = exchange("DOMAIN_NAME")
			if ready && mode != "missing-provider" {
				name, err := protocol.NativeWinbindString(reply[8:264])
				if binary.LittleEndian.Uint32(reply[4:]) != 2 || err != nil || name != "EXAMPLE" {
					t.Fatal("native runtime did not borrow the published query service", name, err)
				}
			} else if binary.LittleEndian.Uint32(reply[4:]) != 0 || status.DirectoryReady {
				t.Fatal("unavailable provider became success/readiness")
			}
			if binary.LittleEndian.Uint32(exchange("CHECK_MACHACC")[4:]) != 0 {
				t.Fatal("machine-account authentication became metadata success")
			}
			closeCtx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			if err := engine.Close(closeCtx); err != nil {
				t.Fatal(err)
			}
			if admission := engine.observation().Admission; admission.Workers != 0 || admission.ReservedBytes != 0 {
				t.Fatal("native endpoint did not drain", admission)
			}
		})
	}
}

func btoi(value bool) int {
	if value {
		return 1
	}
	return 0
}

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
			if err := checkLinuxProxyConfig(nil, path, &output); err != nil {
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
			if enabled && !strings.Contains(plan.RuntimeGate, "exact frozen") {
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
			engine, err := startLinuxEngine(t.Context(), cfg, linuxRuntimeOptions{
				StateDirectory: state, Source: source,
				Factory: func(*linuxEngine) reconfigure.Prepare {
					called = true
					return nil
				},
			})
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
			defer func() {
				if err := conn.Close(); err != nil {
					t.Errorf("close connection: %v", err)
				}
			}()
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
