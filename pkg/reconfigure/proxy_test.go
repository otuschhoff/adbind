package reconfigure

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/otuschhoff/adbind/pkg/config"
	"github.com/otuschhoff/adbind/pkg/dcrouter"
	"github.com/otuschhoff/adbind/pkg/ldapproxy"
	"github.com/otuschhoff/adbind/pkg/listeners"
	"github.com/otuschhoff/ldap/v3"
)

func proxyPlan(t *testing.T) *config.Config {
	t.Helper()
	cfg, err := config.ParseConfigPlan(nil, []byte("runtime: {profile: windows_proxy}\ndomain: {dns_domain: example.test}\nkerberos: {keytab: synthetic.keytab, principal: 'MACHINE$@EXAMPLE.TEST'}\n"))
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "synthetic.keytab")
	if err := os.WriteFile(path, []byte("synthetic fixture; not a usable credential"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg.Kerberos.Keytab = path
	return cfg
}

func mustAddrPort(t *testing.T, address string) netip.AddrPort {
	t.Helper()
	result, err := netip.ParseAddrPort(address)
	if err != nil {
		t.Fatal(err)
	}
	return result
}

func TestProxyGenerationsRetireConnectionsAndRejectInvalidReplacement(t *testing.T) {
	cfg := proxyPlan(t)
	current := Snapshot{Config: cfg, Fingerprint: [32]byte{1}}
	source := func(context.Context) (Snapshot, error) { return current, nil }
	var prepared, closed atomic.Int32
	var first *ldapproxy.Server
	manager := NewProxy(func(_ context.Context, candidate *config.Config) (Candidate, error) {
		prepared.Add(1)
		settings, err := candidate.EffectiveWindowsSettings()
		if err != nil {
			return Candidate{}, err
		}
		server, err := ldapproxy.Prepare(nil, settings.LDAP, settings.LDAPProxy, filepath.Join(t.TempDir(), "private"), candidate.ServiceLimits)
		if err != nil {
			return Candidate{}, err
		}
		if first == nil {
			first = server
		}
		return Candidate{
			LDAP: server, Retire: server.Retire,
			ForwardDNS: func(context.Context, []byte) ([]byte, error) { return []byte("dns"), nil },
			ForwardKRB: func(context.Context, []byte, string) ([]byte, string, string, error) {
				return []byte("krb"), "", "", nil
			},
			ProxyHealth: func() ([]dcrouter.HealthSnapshot, *ldapproxy.Metrics) { return nil, nil },
			Close:       func() error { closed.Add(1); return nil },
		}, nil
	})
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if err := manager.Close(ctx); err != nil {
			t.Error(err)
		}
	})
	if err := manager.Reload(t.Context(), source, false); err != nil {
		t.Fatal(err)
	}
	if _, requestErr := manager.HandleRequest(nil); requestErr == nil {
		t.Fatal("proxy generation advertised winbind")
	}
	if first == nil {
		t.Fatal("reload did not prepare the first LDAP server")
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := listener.Addr().String()
	if closeErr := listener.Close(); closeErr != nil {
		t.Fatal(closeErr)
	}
	endpoint, err := first.StartEndpointWithHandler(t.Context(), listeners.Endpoint{
		Service: "ldap",
		Address: mustAddrPort(t, address), Transport: "tcp", Enabled: true,
	}, nil, manager.ServeLDAP)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if closeEndpointErr := endpoint.Close(); closeEndpointErr != nil {
			t.Error(closeEndpointErr)
		}
	})
	client, err := ldap.DialURL("ldap://" + address)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := client.Close(); err != nil {
			t.Errorf("close: %v", err)
		}
	}()
	client.SetTimeout(time.Second)
	if err := client.UnauthenticatedBind(""); err != nil {
		t.Fatal(err)
	}
	for _, backend := range []string{"sspi", "unknown"} {
		replacement := cfg.Snapshot()
		if replacement == nil {
			t.Fatal("snapshot of proxy plan is nil")
		}
		replacement.Kerberos.CredentialBackend = backend
		replacement.Kerberos.Keytab, replacement.Kerberos.Principal = "", ""
		current = Snapshot{Config: replacement, Fingerprint: [32]byte{9}}
		if err := manager.Reload(t.Context(), source, false); err == nil || prepared.Load() != 1 || closed.Load() != 0 {
			t.Fatal("failed backend replacement retired active credentials", err)
		}
		if err := client.UnauthenticatedBind(""); err != nil {
			t.Fatal("failed backend replacement invalidated active LDAP session", err)
		}
	}
	invalid := cfg.Snapshot()
	if invalid == nil {
		t.Fatal("snapshot of proxy plan is nil")
	}
	port := 1390
	invalid.Listeners = &config.ListenersConfig{LDAP: &config.ListenerConfig{Port: &port}}
	current = Snapshot{Config: invalid, Fingerprint: [32]byte{2}}
	if err := manager.Reload(t.Context(), source, false); err == nil || prepared.Load() != 1 || closed.Load() != 0 {
		t.Fatal("restart-only replacement prepared or retired the active generation", err)
	}
	if err := client.UnauthenticatedBind(""); err != nil {
		t.Fatal("invalid replacement broke the active connection", err)
	}
	replacement := cfg.Snapshot()
	if replacement == nil {
		t.Fatal("snapshot of proxy plan is nil")
	}
	replacement.LDAPProxy = &config.LDAPProxyConfig{}
	enabled := false
	replacement.LDAPProxy.CacheEnabled = &enabled
	current = Snapshot{Config: replacement, Fingerprint: [32]byte{3}}
	if err := manager.Reload(t.Context(), source, false); err != nil {
		t.Fatal(err)
	}
	if err := client.UnauthenticatedBind(""); err == nil {
		t.Fatal("retired LDAP connection retained old authorization")
	}
	deadline := time.Now().Add(time.Second)
	for manager.Status().Retired != 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if closed.Load() != 1 || manager.Status().Generation != 2 || manager.Status().Retired != 0 {
		t.Fatal("retired session generation did not drain", manager.Status(), closed.Load())
	}
	if err := manager.InspectProxy(t.Context(), func(candidate *config.Config, _ Candidate, revision uint64) {
		policy, err := candidate.EffectiveWindowsSettings()
		if err != nil || policy.LDAPProxy.CacheEnabled || revision != 2 {
			t.Error("published effective policy/revision mismatch", revision, err)
		}
	}); err != nil {
		t.Fatal(err)
	}
}

func TestProxyPreparationFailureAndInputChangeRetainGeneration(t *testing.T) {
	cfg := proxyPlan(t)
	current := Snapshot{Config: cfg, Fingerprint: [32]byte{1}}
	var fail, change bool
	var discarded atomic.Int32
	manager := NewProxy(func(context.Context, *config.Config) (Candidate, error) {
		candidate := Candidate{
			LDAP: &ldapproxy.Server{}, Retire: func() {}, ProxyHealth: func() ([]dcrouter.HealthSnapshot, *ldapproxy.Metrics) { return nil, nil },
			ForwardDNS: func(context.Context, []byte) ([]byte, error) { return []byte("active"), nil },
			ForwardKRB: func(context.Context, []byte, string) ([]byte, string, string, error) { return nil, "", "", nil },
			Close:      func() error { discarded.Add(1); return nil },
		}
		if fail {
			return candidate, errors.New("protected replacement validation failed")
		}
		if change {
			current.Fingerprint[0]++
		}
		return candidate, nil
	})
	t.Cleanup(func() {
		if err := manager.Close(context.Background()); err != nil {
			t.Error(err)
		}
	})
	source := func(context.Context) (Snapshot, error) { return current, nil }
	if err := manager.Reload(t.Context(), source, false); err != nil {
		t.Fatal(err)
	}
	current.Fingerprint[0]++
	current.RestartFingerprint[0]++
	if err := manager.Reload(t.Context(), source, false); err == nil || !strings.Contains(err.Error(), "restart required") ||
		discarded.Load() != 0 || manager.Status().Generation != 1 {
		t.Fatal("restart-only file replacement entered preparation", err)
	}
	current.RestartFingerprint = [32]byte{}
	current.Fingerprint[0]++
	fail = true
	if err := manager.Reload(t.Context(), source, true); err == nil {
		t.Fatal("failed preparation published")
	}
	fail, change = false, true
	if err := manager.Reload(t.Context(), source, true); !errors.Is(err, ErrChanged) {
		t.Fatal("concurrently changed source published", err)
	}
	response, err := manager.ForwardDNS(t.Context(), nil)
	if err != nil || string(response) != "active" || manager.Status().Generation != 1 || discarded.Load() != 2 {
		t.Fatal("rejected candidates broke or leaked the active generation", err, discarded.Load(), manager.Status())
	}
}

func TestProxyRetirementIsTrackedWithoutBlockingReloadOrRelease(t *testing.T) {
	cfg := proxyPlan(t)
	for _, scenario := range []string{"unborrowed", "last-borrower-release"} {
		t.Run(scenario, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var version, prepared atomic.Uint32
				var closes, retires [5]atomic.Int32
				blocked := [2]chan struct{}{make(chan struct{}), make(chan struct{})}
				var unblock [2]sync.Once
				releaseOwner := func(index int) { unblock[index].Do(func() { close(blocked[index]) }) }
				borrowed, releaseBorrow := make(chan struct{}), make(chan struct{})
				var releaseOnce sync.Once
				failure := [2]error{errors.New("first retired cleanup"), errors.New("second retired cleanup")}
				manager := NewProxy(func(context.Context, *config.Config) (Candidate, error) {
					index := prepared.Add(1) - 1
					wireGenerations := [...]byte{1, 2, 3, 4, 5}
					if index >= uint32(len(wireGenerations)) {
						return Candidate{}, errors.New("too many generations prepared for fixture")
					}
					return Candidate{
						LDAP:        &ldapproxy.Server{},
						ProxyHealth: func() ([]dcrouter.HealthSnapshot, *ldapproxy.Metrics) { return nil, nil },
						Retire:      func() { retires[index].Add(1) },
						ForwardDNS:  func(context.Context, []byte) ([]byte, error) { return []byte{wireGenerations[index]}, nil },
						ForwardKRB: func(context.Context, []byte, string) ([]byte, string, string, error) {
							return nil, "", "", nil
						},
						Close: func() error {
							closes[index].Add(1)
							if index < 2 {
								<-blocked[index]
								return failure[index]
							}
							return nil
						},
					}, nil
				})
				defer func() {
					releaseOnce.Do(func() { close(releaseBorrow) })
					releaseOwner(0)
					releaseOwner(1)
					if err := manager.Close(context.Background()); err != nil &&
						!errors.Is(err, failure[0]) && !errors.Is(err, failure[1]) {
						t.Error("unexpected final cleanup error", err)
					}
				}()
				source := snapshotTestSource(func() Snapshot {
					var fingerprint [32]byte
					binary.LittleEndian.PutUint32(fingerprint[:], version.Load())
					return Snapshot{Config: cfg, Fingerprint: fingerprint}
				})
				reload := func(next uint32) error {
					t.Helper()
					version.Store(next)
					ctx, cancel := context.WithTimeout(t.Context(), time.Second)
					defer cancel()
					done := make(chan error, 1)
					go func() { done <- manager.Reload(ctx, source, true) }()
					synctest.Wait()
					select {
					case err := <-done:
						return err
					default:
						t.Fatal("reload retained its gate while an old destructor was blocked")
						return nil
					}
				}
				if err := reload(1); err != nil {
					t.Fatal(err)
				}
				borrowDone := make(chan error, 1)
				if scenario == "last-borrower-release" {
					go func() {
						borrowDone <- manager.InspectProxy(t.Context(), func(_ *config.Config, _ Candidate, _ uint64) {
							close(borrowed)
							<-releaseBorrow
						})
					}()
					<-borrowed
				}
				if err := reload(2); err != nil {
					t.Fatal(err)
				}
				if scenario == "last-borrower-release" {
					if closes[0].Load() != 0 {
						t.Fatal("destructor started while the old generation was borrowed")
					}
					releaseOnce.Do(func() { close(releaseBorrow) })
					synctest.Wait()
					select {
					case err := <-borrowDone:
						if err != nil {
							t.Fatal(err)
						}
					default:
						t.Fatal("last borrower retained its request while the destructor was blocked")
					}
				}
				if closes[0].Load() != 1 || manager.Status().Retired != 1 {
					t.Fatal("blocked disposal lost retirement ownership", manager.Status())
				}
				if err := reload(3); err != nil {
					t.Fatal(err)
				}
				if reloadErr := reload(4); !errors.Is(reloadErr, ErrCapacity) || prepared.Load() != 3 {
					t.Fatal("blocked destructors did not consume retirement capacity", reloadErr, prepared.Load())
				}
				response, err := manager.ForwardDNS(t.Context(), nil)
				if err != nil || len(response) != 1 || response[0] != 3 {
					t.Fatal("published generation stopped serving", response, err)
				}
				releaseOwner(0)
				synctest.Wait()
				if manager.Status().Retired != 1 {
					t.Fatal("completed disposal did not release its capacity", manager.Status())
				}
				if recoveryReloadErr := reload(4); recoveryReloadErr != nil || prepared.Load() != 4 {
					t.Fatal("reload gate/capacity did not recover", recoveryReloadErr)
				}
				ctx, cancel := context.WithTimeout(t.Context(), time.Second)
				defer cancel()
				started := time.Now()
				if closeErr := manager.Close(ctx); !errors.Is(closeErr, context.DeadlineExceeded) || time.Since(started) != time.Second {
					t.Fatal("shutdown exceeded its exact caller budget", closeErr, time.Since(started))
				}
				if !manager.Status().Closed || manager.Status().Retired != 1 {
					t.Fatal("shutdown forgot the remaining blocked owner", manager.Status())
				}
				releaseOwner(1)
				err = manager.Close(t.Context())
				if !errors.Is(err, failure[0]) || !errors.Is(err, failure[1]) || manager.Status().Retired != 0 {
					t.Fatal("final drain lost typed cleanup failures or ownership", err, manager.Status())
				}
				for index := range 4 {
					if closes[index].Load() != 1 || retires[index].Load() != 1 {
						t.Fatalf("generation %d: closes=%d retires=%d", index+1, closes[index].Load(), retires[index].Load())
					}
				}
			})
		})
	}
}

func snapshotTestSource(snapshot func() Snapshot) Source {
	return func(context.Context) (Snapshot, error) {
		return snapshot(), nil
	}
}
