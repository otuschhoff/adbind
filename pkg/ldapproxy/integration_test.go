package ldapproxy

import (
	"context"
	"errors"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"
	"github.com/go-ldap/ldap/v3"

	"github.com/otuschhoff/adbind/internal/ldaptest"
	"github.com/otuschhoff/adbind/pkg/config"
	"github.com/otuschhoff/adbind/pkg/ldapclient"
	"github.com/otuschhoff/adbind/pkg/netutil"
)

func TestCombinedProtectedRaceQueryCredentialCacheOutageAndRetirement(t *testing.T) {
	backend, clock, _ := cachingBackend(t)
	auth, err := backend.configureAuth(config.EffectiveAuth{
		Mode: "race", Deadline: time.Second, MaxDCs: 3,
		CallerRatePerSecond: 1000, AccountRatePerSecond: 1000,
		PasswordCache: config.EffectivePasswordCache{Enabled: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	auth.now = clock.now
	t.Cleanup(backend.Close)
	backend.resolveIdentity = func(context.Context, string) (string, string, error) {
		return "domain:fixture-SID", "CN=user,DC=example,DC=test", nil
	}
	backend.machine = func() ([]readSession, error) {
		t.Error("authenticated connection obtained machine rights")
		return nil, errors.New("machine fallback forbidden")
	}
	var submissions, searches atomic.Int32
	var replicated atomic.Bool
	var converging atomic.Bool
	convergencePending := make(chan struct{})
	releaseConvergence := make(chan struct{})
	warmReady := make(chan struct{})
	var warmArrivals atomic.Int32
	var convergenceOnce sync.Once
	unblockConvergence := func() { convergenceOnce.Do(func() { close(releaseConvergence) }) }
	defer unblockConvergence()
	negativeConfirmed := make(chan struct{})
	var controllers []*ldaptest.Server
	var candidates []bindCandidate
	for index, host := range []string{"positive.example.test", "negative.example.test", "faulty.example.test"} {
		controller := ldaptest.Start(t, host, func(packet *ber.Packet) []byte {
			switch packet.Children[1].Tag {
			case ldap.ApplicationBindRequest:
				if replicated.Load() && !converging.Load() {
					if warmArrivals.Add(1) == 3 {
						close(warmReady)
					}
					select {
					case <-warmReady:
					case <-time.After(time.Second):
						t.Error("warm protected race did not reach all three DCs")
						return nil
					}
				}
				if converging.Load() {
					if index == 2 {
						close(convergencePending)
						<-releaseConvergence
					} else {
						select {
						case <-convergencePending:
						case <-time.After(time.Second):
							t.Error("converging faulty DC did not receive its protected Bind")
							return nil
						}
					}
				}
				submissions.Add(1)
				_, password, passwordErr := ldaptest.BindPassword(packet)
				if passwordErr != nil || string(password) != "fixture-only-password" {
					t.Error("incorrect password submission", passwordErr)
				}
				if index == 2 {
					return nil
				}
				if index == 0 {
					if !replicated.Load() {
						select {
						case <-negativeConfirmed:
						case <-time.After(time.Second):
							t.Error("negative DC did not confirm its protected verdict")
							return nil
						}
					}
					time.Sleep(30 * time.Millisecond)
					return ldaptest.Result(packet, ldap.ApplicationBindResponse, 0)
				}
				if replicated.Load() {
					return ldaptest.Result(packet, ldap.ApplicationBindResponse, 0)
				}
				return ldaptest.Result(packet, ldap.ApplicationBindResponse, 49)
			case ldap.ApplicationSearchRequest:
				searches.Add(1)
				return ldaptest.Search(packet, ldap.NewEntry("CN=user,DC=example,DC=test", map[string][]string{"cn": {"group-visible"}}))
			}
			return nil
		})
		controllers = append(controllers, controller)
		candidates = append(candidates, bindCandidate{dc: host, bind: func(ctx context.Context, identity, dn string, password []byte) (readSession, error) {
			session, bindErr := ldapclient.BindProxyUser(ctx, ldapclient.Config{Server: controller.URL, Trust: controller.Trust, Dialer: controller}, identity, dn, password)
			if index == 1 && ldap.IsErrorWithCode(bindErr, 49) && !replicated.Load() {
				close(negativeConfirmed)
			}
			if bindErr != nil {
				return nil, bindErr
			}
			return session, nil
		}})
	}
	backend.bindCandidates = func(context.Context, int) ([]bindCandidate, int, error) { return candidates, 0, nil }
	server, err := PrepareWithBackend(config.EffectiveListener{Address: "127.0.0.1", Transports: []string{"tcp"}, TrustedLocal: true},
		config.EffectiveLDAPProxy{SearchBases: []string{"DC=example,DC=test"}, AllowedAttributes: []string{"cn"}, CacheEnabled: true, Auth: auth.policy},
		filepath.Join(t.TempDir(), "private"), netutil.Limits{IOTimeout: 2 * time.Second, RequestTimeout: time.Second, ShutdownTimeout: time.Second}, backend)
	if err != nil {
		t.Fatal(err)
	}
	client := dial(t, fixture(t, server))
	start := time.Now()
	if err := client.Bind("user@example.test", "fixture-only-password"); err != nil || time.Since(start) > 500*time.Millisecond {
		t.Fatal("negative/faulty DC delayed the first positive result", err, time.Since(start))
	}
	waitCache(t, func() bool {
		if backend.AuthSnapshot().Active != 0 {
			return false
		}
		for _, controller := range controllers[1:] {
			if controller.Active.Load() != 0 {
				return false
			}
		}
		return true
	})
	firstSubmissions := submissions.Load()
	if firstSubmissions < 1 || firstSubmissions > 3 || backend.AuthSnapshot().Attempts != 3 {
		t.Fatal("race exceeded its bounded submissions", firstSubmissions, backend.AuthSnapshot())
	}
	if backend.CredentialSnapshot().Entries != 0 {
		t.Fatal("conflicting authoritative negative populated the credential cache")
	}
	converging.Store(true)
	replicated.Store(true)
	clock.advance(2 * time.Millisecond)
	if err := client.Bind("user@example.test", "fixture-only-password"); err != nil {
		t.Fatal("replication convergence confirmation", err)
	}
	waitCache(t, func() bool { return backend.AuthSnapshot().Active == 0 })
	unblockConvergence()
	// Client cleanup can finish before a canceled DC consumes its queued Bind.
	waitCache(t, func() bool {
		var active int32
		for _, controller := range controllers {
			active += controller.Active.Load()
		}
		return active == 1
	})
	converging.Store(false)
	stableSubmissions := submissions.Load()
	for index := range 100 {
		waitCache(t, func() bool { return backend.AuthSnapshot().Active == 0 })
		clock.advance(2 * time.Millisecond)
		if err := client.Bind("user@example.test", "fixture-only-password"); err != nil {
			t.Fatal("fresh cached confirmation", index, err, backend.AuthSnapshot())
		}
		clock.advance(2 * time.Millisecond)
		result, err := client.Search(search("DC=example,DC=test", "(cn=*)", "cn"))
		if err != nil || len(result.Entries) != 1 || result.Entries[0].GetAttributeValue("cn") != "group-visible" {
			t.Fatal("cached user authorization/projection changed", result, err)
		}
	}
	// One bounded protected race opens user-only query sessions after the
	// first cached confirmation. Query reads must not multiply that submission.
	afterWarm := submissions.Load()
	if searches.Load() != 1 || afterWarm > stableSubmissions+3 || backend.CredentialSnapshot().Fresh != 100 || backend.CacheSnapshot().Hits < 99 {
		t.Fatal("combined cache/race behavior expanded upstream work", afterWarm, searches.Load(), backend.Metrics())
	}
	for _, controller := range controllers {
		if controller.PlainOperations.Load() != 0 {
			t.Fatal("a password or query preceded verified TLS")
		}
	}
	clock.advance(6 * time.Minute)
	backend.credentialOutageState = func() bool { return true }
	if err := client.Bind("user@example.test", "fixture-only-password"); err != nil || submissions.Load() != afterWarm {
		t.Fatal("verifier-only outage confirmation submitted credentials", err)
	}
	cold := search("DC=example,DC=test", "(cn=*)", "cn")
	cold.SizeLimit = 999
	if _, err := client.Search(cold); !ldap.IsErrorWithCode(err, 52) {
		t.Fatal("verifier-only outage granted a live query without a protected rebind", err)
	}
	server.Retire()
	if err := client.UnauthenticatedBind(""); err == nil {
		t.Fatal("retired generation retained client authorization")
	}
	backend.CloseAndDrain()
	if backend.CredentialSnapshot().Entries != 0 || backend.CacheSnapshot().Storage.Entries != 0 {
		t.Fatal("retirement retained query/credential entries", backend.Metrics())
	}
}

func TestRetiredBackendRetainsOwnershipUntilCredentialReadCleanup(t *testing.T) {
	backend, _, _ := cachingBackend(t)
	backend.credentialReads.Add(1)
	closed := make(chan struct{})
	go func() {
		backend.CloseAndDrain()
		close(closed)
	}()
	select {
	case <-closed:
		t.Fatal("retirement released a cached-query cleanup owner")
	case <-time.After(10 * time.Millisecond):
	}
	if backend.available() {
		t.Fatal("draining backend admitted new work")
	}
	backend.credentialReads.Done()
	select {
	case <-closed:
	case <-time.After(time.Second):
		t.Fatal("retirement retained ownership after cached-query cleanup")
	}
}
