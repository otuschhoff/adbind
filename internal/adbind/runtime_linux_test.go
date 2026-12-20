//go:build linux

package adbind

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/pkg/config"
	"github.com/otuschhoff/adbind/pkg/dcrouter"
	"github.com/otuschhoff/adbind/pkg/domain"
	"github.com/otuschhoff/adbind/pkg/ldapclient"
	"github.com/otuschhoff/adbind/pkg/ldapproxy"
	"github.com/otuschhoff/adbind/pkg/netutil"
	"github.com/otuschhoff/adbind/pkg/protocol"
	"github.com/otuschhoff/adbind/pkg/reconfigure"
	"github.com/otuschhoff/adbind/pkg/server"
	"github.com/otuschhoff/gokrb5/v9/keytab"
	"github.com/otuschhoff/ldap/v3"
)

func privateFixtureDirectory(t testing.TB) string {
	t.Helper()
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer closeLinuxFixture(t, root)
	if err := root.Chmod(".", 0o700); err != nil {
		t.Fatal(err)
	}
	return root.Name()
}

var runtimeMachineKeytab = sync.OnceValues(func() ([]byte, error) {
	kt := keytab.New()
	if err := kt.AddEntry("MACHINE$", "EXAMPLE.TEST", []byte("synthetic-offline-fixture-only"), time.Unix(1, 0), 1, 18); err != nil {
		return nil, err
	}
	return kt.Marshal()
})

func fixtureKeytab(t testing.TB, path string) {
	t.Helper()
	// Reuse immutable synthetic key derivation, not the independently owned files.
	body, err := runtimeMachineKeytab()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, body, 0o600); err != nil {
		t.Fatal(err)
	}
}

func fixtureEffectiveUID(t testing.TB) uint32 {
	t.Helper()
	uid := int64(os.Geteuid())
	if uid < 0 {
		t.Fatalf("effective UID %d is not representable in kernel peer credentials", uid)
		return 0
	}
	if uid > math.MaxUint32 {
		t.Fatalf("effective UID %d is not representable in kernel peer credentials", uid)
		return 0
	}
	return uint32(uid)
}

func fixtureNativeRequestSize(t testing.TB, size int) uint32 {
	t.Helper()
	wireSize, err := nativeFixtureRequestSize(size)
	if err != nil {
		t.Fatal(err)
	}
	return wireSize
}

func nativeFixtureRequestSize(size int) (uint32, error) {
	n := int64(size)
	if n < 0 || n > math.MaxUint32 {
		return 0, fmt.Errorf("native Winbind request size out of range: %d", size)
	}
	return uint32(n), nil
}

// This is a TCP-only startup candidate, not an owned listener. Paired
// transports require nettest.ListenPair and explicit startup verification.
func availableLoopbackFixturePort(t testing.TB) int {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address, ok := listener.Addr().(*net.TCPAddr)
	if !ok {
		t.Fatal("listener has unexpected address type")
	}
	port := address.Port
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}
	return port
}

func runtimeFixture(t testing.TB, winbind, ldapEnabled bool) (*config.Config, string) {
	t.Helper()
	return runtimeFixtureIn(t, privateFixtureDirectory(t), winbind, ldapEnabled)
}

func runtimeFixtureIn(t testing.TB, root string, winbind, ldapEnabled bool) (*config.Config, string) {
	t.Helper()
	path, key := filepath.Join(root, "config.yaml"), filepath.Join(root, "machine.keytab")
	fixtureKeytab(t, key)
	socket := ""
	if winbind {
		socket = fmt.Sprintf("socket_path: '%s'\n", filepath.Join(root, "pipe"))
	}
	body := fmt.Sprintf("domain: {dns_domain: example.test}\nwinbind: {enabled: %t}\n%s"+
		"kerberos: {keytab: '%s', principal: 'MACHINE$@EXAMPLE.TEST'}\n"+
		"listeners:\n  dns: {enabled: false}\n  kerberos: {enabled: false}\n"+
		"  ldap: {enabled: %t, port: %d}\n"+
		"service_limits: {shutdown_timeout: 1s, request_timeout: 100ms, io_timeout: 500ms}\n",
		winbind, socket, key, ldapEnabled, availableLoopbackFixturePort(t))
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.ParseOfflineConfigPlan(nil, []byte(body))
	if err != nil {
		t.Fatal(err)
	}
	return cfg, path
}

type linuxFixtureSource struct {
	mu      sync.Mutex
	cfg     *config.Config
	version byte
}

func (source *linuxFixtureSource) read(context.Context) (reconfigure.Snapshot, error) {
	source.mu.Lock()
	defer source.mu.Unlock()
	return reconfigure.Snapshot{Config: source.cfg.Snapshot(), Fingerprint: [32]byte{source.version}}, nil
}

func (source *linuxFixtureSource) change(change func(*config.Config)) {
	source.mu.Lock()
	defer source.mu.Unlock()
	change(source.cfg)
	source.version++
}

type linuxFixtureHandler struct{}

func (linuxFixtureHandler) HandleRequest(*protocol.WinbinddRequest) (*protocol.WinbinddResponse, error) {
	return &protocol.WinbinddResponse{Result: protocol.WinbindResultOK, StructVersion: 2}, nil
}

func fixtureGeneration(engine *linuxEngine, cfg *config.Config, ready bool) (reconfigure.Candidate, error) {
	result := reconfigure.Candidate{
		ForwardDNS: func(context.Context, []byte) ([]byte, error) { return nil, errors.New("offline fixture") },
		ForwardKRB: func(context.Context, []byte, string) ([]byte, string, string, error) {
			return nil, "", "", errors.New("offline fixture")
		},
		Ready: func() bool { return ready },
		ProxyHealth: func() ([]dcrouter.HealthSnapshot, *ldapproxy.Metrics) {
			return []dcrouter.HealthSnapshot{
				{Role: dcrouter.DCRoleLDAP, Status: dcrouter.HealthHealthy},
				{Role: dcrouter.DCRoleDNS, Status: dcrouter.HealthHealthy},
				{Role: dcrouter.DCRoleKRB, Status: dcrouter.HealthHealthy},
			}, nil
		},
	}
	if cfg.WinbindEnabled() {
		result.Handler = linuxFixtureHandler{}
	}
	if cfg.LinuxLDAPProxyEnabled() {
		settings, err := cfg.EffectiveProxySettings()
		if err != nil {
			return reconfigure.Candidate{}, err
		}
		result.LDAP, err = ldapproxy.Prepare(nil, settings.LDAP, settings.LDAPProxy, filepath.Join(engine.state, "ldap"), cfg.ServiceLimits)
		if err != nil {
			return reconfigure.Candidate{}, err
		}
	}
	result.Retire = func() {
		if result.LDAP != nil {
			result.LDAP.Retire()
		}
	}
	result.Close = func() error { return nil }
	return result, nil
}

func fixtureEngine(t testing.TB, cfg *config.Config, source reconfigure.Source, prepare func(*linuxEngine) reconfigure.Prepare, configure ...func(*linuxRuntimeOptions)) *linuxEngine {
	t.Helper()
	state := filepath.Join(privateFixtureDirectory(t), "instance")
	options := linuxRuntimeOptions{StateDirectory: state, Source: source, Factory: prepare}
	for _, update := range configure {
		update(&options)
	}
	engine, err := startLinuxEngine(t.Context(), cfg, options)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if err := engine.Close(ctx); err != nil {
			t.Error(err)
		}
	})
	return engine
}

func waitLinux(t testing.TB, condition func() bool, describe string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !condition() {
		if time.Now().After(deadline) {
			t.Fatal("timeout waiting for", describe)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestLinuxRuntimeCombinations(t *testing.T) {
	for _, pair := range [][2]bool{{true, false}, {true, true}, {false, true}, {false, false}} {
		t.Run(fmt.Sprintf("wb%t-ldap%t", pair[0], pair[1]), func(t *testing.T) {
			cfg, _ := runtimeFixture(t, pair[0], pair[1])
			source := &linuxFixtureSource{cfg: cfg, version: 1}
			engine := fixtureEngine(t, cfg, source.read, func(engine *linuxEngine) reconfigure.Prepare {
				return func(_ context.Context, cfg *config.Config) (reconfigure.Candidate, error) {
					return fixtureGeneration(engine, cfg, true)
				}
			})
			waitLinux(t, func() bool { return engine.manager.Status().Generation == 2 }, "protected fixture publication")
			snapshot := engine.Snapshot()
			if snapshot.WinbindEnabled != pair[0] || snapshot.WinbindBound != pair[0] {
				t.Fatal("independent winbind enablement lost", snapshot)
			}
			if pair[0] {
				conn, err := net.DialTimeout("unix", cfg.SocketPath, time.Second)
				if err != nil {
					t.Fatal("enabled winbind unavailable", err)
				}
				closeLinuxFixture(t, conn)
			}
			if !pair[0] && engine.winbind != nil {
				t.Fatal("disabled winbind allocated a handler/socket owner")
			}
			if !pair[1] {
				if _, err := os.Stat(filepath.Join(engine.state, "ldap")); !errors.Is(err, os.ErrNotExist) {
					t.Fatal("disabled LDAP allocated a TLS identity", err)
				}
				return
			}
			waitLinux(t, func() bool {
				for _, endpoint := range engine.proxy.Snapshot().Endpoints {
					if endpoint.Service == "ldap" && endpoint.State == "bound" {
						return true
					}
				}
				return false
			}, "LDAP binding")
			settings, err := cfg.EffectiveProxySettings()
			if err != nil {
				t.Fatal("resolve fixture proxy settings:", err)
			}
			client, err := ldap.DialURL(fmt.Sprintf("ldap://127.0.0.1:%d", settings.LDAP.Port))
			if err != nil {
				t.Fatal(err)
			}
			client.SetTimeout(time.Second)
			bindErr := client.UnauthenticatedBind("")
			closeLinuxFixture(t, client)
			if bindErr != nil {
				t.Fatal("pending LDAP boundary does not speak LDAP", bindErr)
			}
			snapshot = engine.Snapshot()
			if snapshot.DirectoryReady || snapshot.Readiness == "ready" {
				t.Fatal("a boundary without a backend was reported directory-ready")
			}
		})
	}
}

func TestLinuxProfilerInvalidAddressPreservesCause(t *testing.T) {
	t.Parallel()

	var engine linuxEngine
	err := engine.startProfiler(linuxRuntimeOptions{ProfilerAddress: "not-an-address"})
	var addrErr *net.AddrError
	if !errors.As(err, &addrErr) {
		t.Fatalf("expected a wrapped address error, got %v", err)
	}
	if engine.profiler != nil || len(engine.background) != 0 {
		t.Fatal("invalid profiler address registered runtime resources")
	}
}

func TestLinuxRuntimeOutageReloadAndSessionRetirement(t *testing.T) {
	cfg, _ := runtimeFixture(t, true, true)
	source := &linuxFixtureSource{cfg: cfg, version: 1}
	var offline atomic.Bool
	offline.Store(true)
	engine := fixtureEngine(t, cfg, source.read, func(engine *linuxEngine) reconfigure.Prepare {
		return func(_ context.Context, cfg *config.Config) (reconfigure.Candidate, error) {
			if offline.Load() {
				return reconfigure.Candidate{}, errors.New("synthetic DC outage")
			}
			return fixtureGeneration(engine, cfg, false)
		}
	})
	waitLinux(t, func() bool { return engine.manager.Status().LastError != "" }, "degraded preparation error")
	if engine.manager.Status().Generation != 1 || engine.Snapshot().DirectoryReady {
		t.Fatal("outage incorrectly published/advertised a directory")
	}
	offline.Store(false)
	if err := engine.manager.Reload(t.Context(), source.read, true); err != nil {
		t.Fatal("outage recovery failed", err)
	}
	settings, err := cfg.EffectiveProxySettings()
	if err != nil {
		t.Fatal("resolve fixture proxy settings:", err)
	}
	waitLinux(t, func() bool { return engine.proxy.Snapshot().Readiness == "ready" }, "physical endpoints")
	address := fmt.Sprintf("127.0.0.1:%d", settings.LDAP.Port)
	guard := engine.routing.LoopGuard()
	if guard == nil || engine.resolver.LoopGuard() != guard || guard.Control("tcp", address, nil) == nil {
		t.Fatal("runtime discovery, resolver and LDAP listener do not share the loop guard")
	}
	client, err := ldap.DialURL("ldap://" + address)
	if err != nil {
		t.Fatal(err)
	}
	defer closeLinuxFixture(t, client)
	client.SetTimeout(time.Second)
	if err := client.UnauthenticatedBind(""); err != nil {
		t.Fatal(err)
	}
	source.change(func(cfg *config.Config) {
		value := false
		cfg.LDAPProxy = &config.LDAPProxyConfig{CacheEnabled: &value}
	})
	if err := engine.manager.Reload(t.Context(), source.read, true); err != nil {
		t.Fatal("eligible policy reload rejected", err)
	}
	if guard.Control("tcp", address, nil) == nil {
		t.Fatal("reload dropped the live listener's exclusion")
	}
	if err := client.UnauthenticatedBind(""); err == nil {
		t.Fatal("publication preserved an old LDAP connection")
	}
	generation := engine.manager.Status().Generation
	source.change(func(cfg *config.Config) { cfg.Domain.DNSDomain = "another.invalid" })
	if err := engine.manager.Reload(t.Context(), source.read, true); err == nil || engine.manager.Status().Generation != generation {
		t.Fatal("restart-only domain replacement was published", err)
	}
}

func TestLinuxRuntimeShutdownRetainsOwnershipUntilDisposal(t *testing.T) {
	cfg, _ := runtimeFixture(t, true, false)
	source := &linuxFixtureSource{cfg: cfg, version: 1}
	block, entered := make(chan struct{}), make(chan struct{})
	var once sync.Once
	var closes atomic.Int32
	engine := fixtureEngine(t, cfg, source.read, func(engine *linuxEngine) reconfigure.Prepare {
		return func(_ context.Context, cfg *config.Config) (reconfigure.Candidate, error) {
			candidate, err := fixtureGeneration(engine, cfg, true)
			candidate.Close = func() error {
				closes.Add(1)
				once.Do(func() { close(entered) })
				<-block
				return nil
			}
			return candidate, err
		}
	})
	var unblock sync.Once
	defer unblock.Do(func() { close(block) })
	waitLinux(t, func() bool { return engine.manager.Status().Generation == 2 }, "fixture generation")
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	start := time.Now()
	if err := engine.Close(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("blocking cleanup was not reported", err)
	}
	if time.Since(start) > 500*time.Millisecond || !engine.overrun.Load() {
		t.Fatal("shutdown did not enforce the single budget")
	}
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("candidate cleanup did not start")
	}
	if lock, err := lockLinuxInstance(engine.state); err == nil {
		closeLinuxFixture(t, lock)
		t.Fatal("failed drain released private instance ownership")
	}
	unblock.Do(func() { close(block) })
	join, stop := context.WithTimeout(t.Context(), 5*time.Second)
	defer stop()
	for range 2 {
		if err := engine.Close(join); err != nil {
			t.Fatal("join completed drain:", err)
		}
	}
	if got := closes.Load(); got != 1 {
		t.Fatalf("candidate closed %d times, want one", got)
	}
	lock, err := lockLinuxInstance(engine.state)
	if err != nil {
		t.Fatal("completed drain did not release ownership:", err)
	}
	closeLinuxFixture(t, lock)
}

func TestLinuxRuntimePrivateAndDuplicateOwnership(t *testing.T) {
	root := privateFixtureDirectory(t)
	fixture := openLinuxFixtureRoot(t, root)
	state := filepath.Join(root, "instance")
	first, err := lockLinuxInstance(state)
	if err != nil {
		t.Fatal(err)
	}
	if second, lockLinuxInstanceErr := lockLinuxInstance(state); lockLinuxInstanceErr == nil {
		closeLinuxFixture(t, second)
		t.Fatal("duplicate instance lock accepted")
	}
	closeLinuxFixture(t, first)
	for _, mode := range []os.FileMode{0o755, 0o777} {
		if chmodErr := fixture.Chmod("instance", mode); chmodErr != nil {
			t.Fatal(chmodErr)
		}
		if lock, lockLinuxInstanceErr := lockLinuxInstance(state); lockLinuxInstanceErr == nil {
			closeLinuxFixture(t, lock)
			t.Fatal("non-private state accepted")
		}
	}
	if chmodErr := fixture.Chmod("instance", 0o700); chmodErr != nil {
		t.Fatal(chmodErr)
	}
	redirect := filepath.Join(root, "redirect")
	if symlinkErr := os.Symlink(state, redirect); symlinkErr != nil {
		t.Fatal(symlinkErr)
	}
	if lock, lockLinuxInstanceErr := lockLinuxInstance(redirect); lockLinuxInstanceErr == nil {
		closeLinuxFixture(t, lock)
		t.Fatal("redirected state accepted")
	}
	path := filepath.Join(root, "pipe")
	firstSocket, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer closeLinuxFixture(t, firstSocket)
	endpoints := []server.QueryEndpoint{{
		Name: config.LegacyQueryEndpoint, Kind: "winbind", Path: path, Mode: 0o666, Legacy: true,
		Adapter: server.QueryAdapter{ConnectionBytes: 1, Serve: func(context.Context, net.Conn) error { return nil }},
	}}
	if duplicate, err := server.PrepareQueryEndpoints(nil, endpoints, netutil.Limits{}, nil); err == nil {
		if stopErr := duplicate.Stop(); stopErr != nil {
			t.Error(stopErr)
		}
		t.Fatal("existing socket ownership displaced")
	}
}

func TestLinuxRuntimeObservationIsNonSecret(t *testing.T) {
	cfg, _ := runtimeFixture(t, true, false)
	cfg.Kerberos = nil
	cfg.LDAP.BindDN, cfg.LDAP.BindPassword = "fixture-service", "never-print-this-value"
	source := &linuxFixtureSource{cfg: cfg, version: 1}
	engine := fixtureEngine(t, cfg, source.read, func(engine *linuxEngine) reconfigure.Prepare {
		return func(_ context.Context, cfg *config.Config) (reconfigure.Candidate, error) {
			return fixtureGeneration(engine, cfg, true)
		}
	})
	waitLinux(t, func() bool { return engine.manager.Status().Generation == 2 }, "fixture publication")
	rejected := func(context.Context) (reconfigure.Snapshot, error) {
		return reconfigure.Snapshot{}, fmt.Errorf("bind password=%s", cfg.LDAP.BindPassword)
	}
	if err := engine.manager.Reload(t.Context(), rejected, true); err == nil {
		t.Fatal("sensitive diagnostic fixture was not rejected")
	}
	body, err := json.Marshal(engine.observation())
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(body, []byte(cfg.LDAP.BindPassword)) || bytes.Contains(body, []byte(cfg.LDAP.BindDN)) {
		t.Fatal("observability included bind credentials")
	}
}

func TestLinuxReloadPreservesLDAPRecordingPolicy(t *testing.T) {
	cfg, _ := runtimeFixture(t, true, false)
	engine := &linuxEngine{}
	for _, debug := range []bool{false, true} {
		generation := reloadGeneration{
			template: ldapclient.Config{DebugLDAP: debug, Records: &engine.records},
			options:  domain.BootstrapOptions{DebugLDAP: debug, Records: &engine.records},
		}
		for range 2 {
			snapshot := cfg.Snapshot()
			if snapshot == nil {
				t.Fatal("missing reload snapshot")
			}
			client, options, _, err := generation.prepareLDAP(snapshot)
			if err != nil {
				t.Fatal(err)
			}
			domainConfig, ok := domain.BuildConfigFromApp(snapshot, options)
			if !ok || client.Records != &engine.records || domainConfig.Records != &engine.records ||
				client.DebugLDAP != debug || domainConfig.DebugLDAP != debug {
				t.Fatalf("reload changed LDAP recording policy (debug=%t)", debug)
			}
		}
	}
}

func TestLinuxPendingGenerationPreservesRestartInputs(t *testing.T) {
	cfg, _ := runtimeFixture(t, false, true)
	source := func(context.Context) (reconfigure.Snapshot, error) {
		return reconfigure.Snapshot{Config: cfg.Snapshot(), Fingerprint: [32]byte{1}, RestartFingerprint: [32]byte{2}}, nil
	}
	engine := fixtureEngine(t, cfg, source, func(engine *linuxEngine) reconfigure.Prepare {
		return func(_ context.Context, next *config.Config) (reconfigure.Candidate, error) {
			return fixtureGeneration(engine, next, false)
		}
	})
	waitLinux(t, func() bool { return engine.manager.Status().Generation == 2 }, "initial identity-aware replacement")
}

func TestLinuxHostIntegrationRequiresBothTransports(t *testing.T) {
	cfg, _ := runtimeFixture(t, true, false)
	cfg.HostIntegration.Resolver, cfg.HostIntegration.Kerberos = true, true
	settings, err := cfg.EffectiveLinuxSettings()
	if err != nil {
		t.Fatal(err)
	}
	settings.Proxy.DNS.Enabled, settings.Proxy.Kerberos.Enabled = true, true
	settings.Proxy.DNS.Port, settings.Proxy.Kerberos.Port = 53, 88
	if err := validateLinuxHostListeners(cfg, settings); err != nil {
		t.Fatal(err)
	}
	settings.Proxy.DNS.Transports = []string{"tcp"}
	if err := validateLinuxHostListeners(cfg, settings); err == nil {
		t.Fatal("host resolver accepted incomplete transport ownership")
	}
	settings.Proxy.DNS.Transports = []string{"tcp", "udp"}
	settings.Proxy.Kerberos.Transports = []string{"udp"}
	if err := validateLinuxHostListeners(cfg, settings); err == nil {
		t.Fatal("host Kerberos accepted incomplete transport ownership")
	}
}
