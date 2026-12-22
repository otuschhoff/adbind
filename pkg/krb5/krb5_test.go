package krb5

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"reflect"
	"runtime"
	"runtime/pprof"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/otuschhoff/gokrb5/v9/client"
	krbconfig "github.com/otuschhoff/gokrb5/v9/config"
	"github.com/otuschhoff/gokrb5/v9/keytab"
)

func TestCacheClockPanicDoesNotDeadlockWorker(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var fail atomic.Bool
		cache, err := NewMemoryClientCacheWithOptions(ClientCacheOptions{Now: func() time.Time {
			if fail.Load() {
				panic("synthetic clock failure")
			}
			return time.Now()
		}})
		if err != nil {
			t.Fatal(err)
		}
		creator := func(context.Context) (*client.Client, error) {
			return client.NewWithKeytab("user", "EXAMPLE.TEST", keytab.New(), krbconfig.New())
		}
		lease, _, err := cache.Acquire(t.Context(), "key", creator)
		if err != nil {
			t.Fatal(err)
		}
		entered, finish := make(chan struct{}), make(chan struct{})
		pending := make(chan error, 1)
		go func() {
			_, _, acquireErr := cache.Acquire(t.Context(), "pending", func(ctx context.Context) (*client.Client, error) {
				close(entered)
				<-finish
				return creator(ctx)
			})
			pending <- acquireErr
		}()
		<-entered
		fail.Store(true)
		time.Sleep(time.Second)
		synctest.Wait()
		select {
		case <-cache.WorkerDone():
		default:
			t.Fatal("worker did not stop after clock failure")
		}
		fail.Store(false)
		close(finish)
		if err := <-pending; err == nil || !strings.Contains(err.Error(), "clock panicked") {
			t.Fatalf("pending creation did not surface worker failure: %v", err)
		}
		if _, _, err := cache.Acquire(t.Context(), "other", creator); err == nil || !strings.Contains(err.Error(), "clock panicked") {
			t.Fatalf("worker failure not surfaced: %v", err)
		}
		lease.Release()
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		if err := cache.Close(ctx); err == nil || !strings.Contains(err.Error(), "clock panicked") {
			t.Fatalf("close did not surface worker failure: %v", err)
		}
	})
}

func TestCacheClockPanicDuringCreationAndUse(t *testing.T) {
	var fail atomic.Bool
	cache, err := NewMemoryClientCacheWithOptions(ClientCacheOptions{Now: func() time.Time {
		if fail.Load() {
			panic("synthetic clock failure")
		}
		return time.Now()
	}})
	if err != nil {
		t.Fatal(err)
	}
	creator := func(context.Context) (*client.Client, error) {
		return client.NewWithKeytab("user", "EXAMPLE.TEST", keytab.New(), krbconfig.New())
	}
	if _, _, acquireErr := cache.Acquire(t.Context(), "bad", func(ctx context.Context) (*client.Client, error) {
		value, createErr := creator(ctx)
		fail.Store(true)
		return value, createErr
	}); acquireErr == nil || !strings.Contains(acquireErr.Error(), "clock panicked") {
		t.Fatalf("creation clock failure: %v", acquireErr)
	}
	fail.Store(false)
	lease, _, err := cache.Acquire(t.Context(), "good", creator)
	if err != nil {
		t.Fatal(err)
	}
	fail.Store(true)
	if err := lease.Use(t.Context(), func(*client.Client) error { t.Error("operation executed"); return nil }); err == nil || !strings.Contains(err.Error(), "clock panicked") {
		t.Fatalf("lease clock failure: %v", err)
	}
	fail.Store(false)
	lease.Release()
	if err := cache.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
}

// TestMemoryClientCache_Clear tests cache clearing.
func TestClientLeaseExpiryCapacityAndDrain(t *testing.T) {
	var clock atomic.Int64
	clock.Store(time.Now().UnixNano())
	cache, err := NewMemoryClientCacheWithOptions(ClientCacheOptions{MaxClients: 1, TTL: time.Minute, Now: func() time.Time { return time.Unix(0, clock.Load()) }})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if closeErr := cache.Close(context.Background()); closeErr != nil {
			t.Error(closeErr)
		}
	})
	creator := func(context.Context) (*client.Client, error) {
		return client.NewWithKeytab("user", "EXAMPLE.TEST", keytab.New(), krbconfig.New())
	}
	first, _, err := cache.Acquire(context.Background(), "first", creator)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, acquireErr := cache.Acquire(context.Background(), "other", creator); !errors.Is(acquireErr, ErrClientCapacity) {
		t.Fatalf("unbounded active clients: %v", acquireErr)
	}
	clock.Add(int64(time.Minute))
	cache.Prune()
	if first.Client.Credentials().UserName() != "user" {
		t.Fatal("borrowed expired client destroyed")
	}
	first.Release()
	first.Release()
	if first.Client.Credentials().UserName() != "" {
		t.Fatal("expired client not destroyed after release")
	}
	second, _, err := cache.Acquire(context.Background(), "second", creator)
	if err != nil {
		t.Fatal(err)
	}
	cache.Clear()
	if second.Client.Credentials().UserName() != "user" {
		t.Fatal("clear destroyed borrower")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := cache.Close(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("hidden borrower at close: %v", err)
	}
	second.Release()
	if err := cache.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	select {
	case <-cache.WorkerDone():
	default:
		t.Fatal("expiry worker did not stop")
	}
}

func requireMemoryClientCache(t *testing.T) *MemoryClientCache {
	t.Helper()
	cache := NewMemoryClientCache()
	if cache == nil {
		t.Fatal("default client cache constructor returned an invalid cache")
	}
	return cache
}

func TestClientCreationFailureCancellationAndClear(t *testing.T) {
	cache := requireMemoryClientCache(t)
	t.Cleanup(func() {
		if err := cache.Close(context.Background()); err != nil {
			t.Error(err)
		}
	})
	failure := errors.New("synthetic network loss")
	if _, _, err := cache.Acquire(context.Background(), "recover", func(context.Context) (*client.Client, error) { return nil, failure }); !errors.Is(err, failure) {
		t.Fatal("lost failure cause", err)
	}
	newClient := func() *client.Client {
		c, clientErr := client.NewWithKeytab("user", "EXAMPLE.TEST", keytab.New(), krbconfig.New())
		if clientErr != nil {
			t.Fatal(clientErr)
		}
		return c
	}
	creator := func(context.Context) (*client.Client, error) { return newClient(), nil }
	lease, _, err := cache.Acquire(context.Background(), "recover", creator)
	if err != nil {
		t.Fatal("failure poisoned recovery", err)
	}
	lease.Release()
	if _, _, err := cache.Acquire(context.Background(), "panic", func(context.Context) (*client.Client, error) { panic("synthetic factory") }); err == nil {
		t.Fatal("panic hidden")
	}
	entered, released := make(chan struct{}), make(chan struct{})
	result := make(chan error, 1)
	var stale *client.Client
	go func() {
		lease, _, err := cache.Acquire(context.Background(), "late", func(context.Context) (*client.Client, error) {
			close(entered)
			<-released
			stale = newClient()
			return stale, nil
		})
		if lease != nil {
			lease.Release()
		}
		result <- err
	}()
	<-entered
	cache.Clear()
	close(released)
	if err := <-result; !errors.Is(err, context.Canceled) {
		t.Fatal("late creation published", err)
	}
	if stale == nil || stale.Credentials().UserName() != "" {
		t.Fatal("stale client not destroyed")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, _, err := cache.Acquire(ctx, "recover", creator); !errors.Is(err, context.Canceled) {
		t.Fatal("canceled borrow accepted", err)
	}
}

func TestClientCacheCoalescesWithoutBlockingOtherKeys(t *testing.T) {
	cache := requireMemoryClientCache(t)
	t.Cleanup(func() {
		if err := cache.Close(context.Background()); err != nil {
			t.Error(err)
		}
	})
	entered, release := make(chan struct{}), make(chan struct{})
	var calls atomic.Int32
	creator := func() (*client.Client, error) {
		if calls.Add(1) != 1 {
			return nil, errors.New("duplicate creation for the same cache key")
		}
		close(entered)
		<-release
		return client.NewWithKeytab("user", "EXAMPLE.TEST", keytab.New(), krbconfig.New())
	}
	var workers sync.WaitGroup
	for range 20 {
		workers.Go(func() {
			if _, _, err := cache.GetOrCreate("same", creator); err != nil {
				t.Error(err)
			}
		})
	}
	<-entered
	unrelated := make(chan error, 1)
	go func() {
		_, _, err := cache.GetOrCreate("other", func() (*client.Client, error) { return nil, nil })
		unrelated <- err
	}()
	select {
	case err := <-unrelated:
		if err != nil {
			t.Error(err)
		}
	case <-time.After(time.Second):
		close(release)
		workers.Wait()
		t.Fatal("factory serialized unrelated keys")
	}
	close(release)
	workers.Wait()
	if calls.Load() != 1 {
		t.Fatalf("duplicate factory calls: %d", calls.Load())
	}
	cache.Clear()
}

func TestMemoryClientCache_Clear(t *testing.T) {
	cache := requireMemoryClientCache(t)
	t.Cleanup(func() {
		if err := cache.Close(context.Background()); err != nil {
			t.Error(err)
		}
	})
	callCount := 0

	// Add to cache
	_, _, err := cache.GetOrCreate("key1", func() (*client.Client, error) {
		callCount++
		return nil, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if callCount != 1 {
		t.Fatalf("expected 1 creator call, got %d", callCount)
	}

	// Clear cache
	cache.Clear()

	// Should recreate after clear
	_, _, err = cache.GetOrCreate("key1", func() (*client.Client, error) {
		callCount++
		return nil, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if callCount != 2 {
		t.Fatalf("expected 2 creator calls after clear, got %d", callCount)
	}
}

// TestConfigBuilder_NewConfig tests config creation.
func TestConfigBuilder_NewConfig(t *testing.T) {
	builder := NewConfigBuilder(nil)
	cfg := builder.NewConfig()

	if cfg == nil {
		t.Fatal("expected non-nil config")
	}
}

// TestConfigBuilder_EnsureRealm tests realm configuration.
func TestConfigBuilder_EnsureRealm(t *testing.T) {
	builder := NewConfigBuilder(nil)
	cfg := builder.NewConfig()

	builder.EnsureRealm(cfg, "EXAMPLE.COM", "kdc.example.com")

	if len(cfg.Realms) != 1 {
		t.Fatalf("expected 1 realm, got %d", len(cfg.Realms))
	}
	if cfg.Realms[0].Realm != "EXAMPLE.COM" {
		t.Fatalf("expected realm EXAMPLE.COM, got %s", cfg.Realms[0].Realm)
	}
	if len(cfg.Realms[0].KDC) != 1 || cfg.Realms[0].KDC[0] != "kdc.example.com" {
		t.Fatalf("expected KDC kdc.example.com, got %v", cfg.Realms[0].KDC)
	}
}

// TestConfigBuilder_EnsureRealm_CaseInsensitive tests case-insensitive realm matching.
func TestConfigBuilder_EnsureRealm_CaseInsensitive(t *testing.T) {
	builder := NewConfigBuilder(nil)
	cfg := builder.NewConfig()

	builder.EnsureRealm(cfg, "example.com", "kdc1.example.com")
	builder.EnsureRealm(cfg, "EXAMPLE.COM", "kdc2.example.com")

	if len(cfg.Realms) != 1 {
		t.Fatalf("expected 1 realm (case-insensitive), got %d", len(cfg.Realms))
	}
	if len(cfg.Realms[0].KDC) != 2 {
		t.Fatalf("expected 2 KDCs, got %d", len(cfg.Realms[0].KDC))
	}
}

// TestConfigBuilder_EnsureRealm_DuplicateKDC tests duplicate KDC prevention.
func TestConfigBuilder_EnsureRealm_DuplicateKDC(t *testing.T) {
	builder := NewConfigBuilder(nil)
	cfg := builder.NewConfig()

	builder.EnsureRealm(cfg, "EXAMPLE.COM", "kdc.example.com")
	builder.EnsureRealm(cfg, "EXAMPLE.COM", "kdc.example.com")

	if len(cfg.Realms[0].KDC) != 1 {
		t.Fatalf("expected 1 KDC (no duplicates), got %d", len(cfg.Realms[0].KDC))
	}
}

// TestConfigBuilder_EnsureTGSOptions tests TGS option configuration.
func TestConfigBuilder_EnsureTGSOptions(t *testing.T) {
	builder := NewConfigBuilder(nil)
	cfg := builder.NewConfig()

	builder.EnsureTGSOptions(cfg)

	if !cfg.LibDefaults.Canonicalize {
		t.Fatal("expected canonicalization enabled")
	}
	if cfg.LibDefaults.AllowWeakCrypto {
		t.Fatal("expected weak crypto disabled")
	}
	if len(cfg.LibDefaults.DefaultTktEnctypeIDs) != 2 || cfg.LibDefaults.DefaultTktEnctypeIDs[0] != 18 || cfg.LibDefaults.DefaultTktEnctypeIDs[1] != 17 {
		t.Fatalf("expected DefaultTktEnctypeIDs [18 17], got %v", cfg.LibDefaults.DefaultTktEnctypeIDs)
	}
	if len(cfg.LibDefaults.DefaultTGSEnctypeIDs) != 2 || cfg.LibDefaults.DefaultTGSEnctypeIDs[0] != 18 || cfg.LibDefaults.DefaultTGSEnctypeIDs[1] != 17 {
		t.Fatalf("expected DefaultTGSEnctypeIDs [18 17], got %v", cfg.LibDefaults.DefaultTGSEnctypeIDs)
	}
	if len(cfg.LibDefaults.PermittedEnctypeIDs) != 2 || cfg.LibDefaults.PermittedEnctypeIDs[0] != 18 || cfg.LibDefaults.PermittedEnctypeIDs[1] != 17 {
		t.Fatalf("expected PermittedEnctypeIDs [18 17], got %v", cfg.LibDefaults.PermittedEnctypeIDs)
	}
}

// TestConfigBuilder_MakeCacheKey tests cache key generation.
func TestConfigBuilder_MakeCacheKey(t *testing.T) {
	builder := NewConfigBuilder(nil)

	key1 := builder.MakeCacheKey("user@REALM")
	key2 := builder.MakeCacheKey("user@REALM")

	if key1 != key2 {
		t.Fatal("expected same key for same inputs")
	}

	// Different principal should give different key
	key3 := builder.MakeCacheKey("other@REALM")
	if key1 == key3 {
		t.Fatal("expected different key for different principal")
	}

	// Key should not change for the same principal/keytab inputs
	key4 := builder.MakeCacheKey("user@REALM")
	if key1 != key4 {
		t.Fatal("expected stable key for same inputs")
	}
}

// TestAuthenticator_StripSPNRealm tests SPN realm stripping.
func TestAuthenticator_StripSPNRealm(t *testing.T) {
	cache := requireMemoryClientCache(t)
	t.Cleanup(func() { _ = cache.Close(context.Background()) })
	auth := NewAuthenticator(
		nil, cache,
		NewConfigBuilder(nil),
		NewTicketCache(),
	)

	tests := []struct {
		input    string
		expected string
	}{
		{"ldap/server.com@REALM.COM", "ldap/server.com"},
		{"host/server", "host/server"},
		{"ldap/server@REALM", "ldap/server"},
		{"krbtgt/REALM@REALM", "krbtgt/REALM"},
	}

	for _, tt := range tests {
		result := auth.StripSPNRealm(tt.input)
		if result != tt.expected {
			t.Fatalf("StripSPNRealm(%s): expected %s, got %s", tt.input, tt.expected, result)
		}
	}
}

// TestAuthenticator_SetDebug tests debug flag configuration.
func TestAuthenticator_SetDebug(t *testing.T) {
	cache := requireMemoryClientCache(t)
	t.Cleanup(func() { _ = cache.Close(context.Background()) })
	config := NewConfigBuilder(nil)
	auth := NewAuthenticator(nil, cache, config, NewTicketCache())

	auth.SetDebug(true, true, true)
	// Debug flags are set on the authenticator and passed to dependencies

	auth.SetDebug(false, false, false)
	// Debug flags are now disabled
}

// TestTicketCache_FormatExpiry tests ticket expiry formatting.
func TestTicketCache_FormatExpiry(t *testing.T) {
	tc := NewTicketCache()

	// Zero time should format as "unknown"
	formatted := tc.FormatExpiry(time.Time{})
	if formatted != "unknown" {
		t.Fatalf("expected 'unknown' for zero time, got %s", formatted)
	}

	// Non-zero time should format as RFC3339
	now := time.Now()
	formatted = tc.FormatExpiry(now)
	if formatted == "unknown" {
		t.Fatal("expected RFC3339 format for non-zero time")
	}
	if !strings.Contains(formatted, "T") {
		t.Fatal("expected RFC3339 format (contains T)")
	}
}

// BenchmarkClientCache_GetOrCreate benchmarks cache operations.
func BenchmarkClientCache_GetOrCreate(b *testing.B) {
	cache := NewMemoryClientCache()
	if cache == nil {
		b.Fatal("default client cache constructor returned nil")
	}
	b.Cleanup(func() {
		if err := cache.Close(context.Background()); err != nil {
			b.Error(err)
		}
	})
	creator := func() (*client.Client, error) {
		return nil, nil
	}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, _, err := cache.GetOrCreate("key", creator); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkConfigBuilder_MakeCacheKey benchmarks cache key generation.
func BenchmarkConfigBuilder_MakeCacheKey(b *testing.B) {
	builder := NewConfigBuilder(nil)
	cfg := builder.NewConfig()
	builder.EnsureRealm(cfg, "EXAMPLE.COM", "kdc.example.com")

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		builder.MakeCacheKey("user@REALM")
	}
}

// BenchmarkAuthenticator_StripSPNRealm benchmarks SPN processing.
func BenchmarkAuthenticator_StripSPNRealm(b *testing.B) {
	cache := NewMemoryClientCache()
	if cache == nil {
		b.Fatal("default client cache constructor returned nil")
	}
	b.Cleanup(func() {
		if err := cache.Close(context.Background()); err != nil {
			b.Error(err)
		}
	})
	auth := NewAuthenticator(
		nil, cache,
		NewConfigBuilder(nil),
		NewTicketCache(),
	)

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		auth.StripSPNRealm("ldap/server.com@REALM.COM")
	}
}

type testTopologyProvider struct {
	servers map[string][]string
}

func (p testTopologyProvider) KRBServersForDomain(domain string) []string {
	if p.servers == nil {
		return nil
	}
	return append([]string(nil), p.servers[domain]...)
}

func (p testTopologyProvider) KnownDomains() []string {
	if p.servers == nil {
		return nil
	}
	result := make([]string, 0, len(p.servers))
	for domain := range p.servers {
		result = append(result, domain)
	}
	return result
}

func TestServiceKDCCandidatesUseTopologyProvider(t *testing.T) {
	s := NewOwner(nil, testTopologyProvider{servers: map[string][]string{
		"example.com": {"dc2.example.com", "dc1.example.com"},
	}}).Service()
	t.Cleanup(s.Close)
	candidates := s.kdcCandidatesForRealm("EXAMPLE.COM", "")
	want := []string{"dc2.example.com:88", "dc1.example.com:88"}
	if !reflect.DeepEqual(candidates, want) {
		t.Fatalf("unexpected candidates: got=%v want=%v", candidates, want)
	}
}

func TestClientIdentityIncludesRotationAndPolicy(t *testing.T) {
	base := clientIdentityPolicy{Principal: "machine$", Realm: "EXAMPLE.TEST", Domain: "example.test", SPN: "ldap/dc.example.test", KDC: "127.0.0.1:88", Policy: krbconfig.New()}
	for _, kvno := range []uint32{1, 2} {
		kt := keytab.New()
		if err := kt.AddEntry("machine$", "EXAMPLE.TEST", []byte("synthetic-fixture-password"), time.Unix(100, 0), kvno, 18); err != nil {
			t.Fatal(err)
		}
		encoded, err := kt.Marshal()
		if err != nil {
			t.Fatal(err)
		}
		digest := sha256.Sum256(encoded)
		for index := range encoded {
			encoded[index] = 0
		}
		if kvno == 1 {
			base.Keytab = digest
		} else {
			changed := base
			changed.Keytab = digest
			first, _ := fingerprintClient(base)
			second, _ := fingerprintClient(changed)
			if first == second {
				t.Fatal("rotated keytab reused identity")
			}
		}
	}
	first, err := fingerprintClient(base)
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"principal", "realm", "domain", "spn", "kdc", "generation", "replace", "policy"} {
		changed := base
		switch field {
		case "principal":
			changed.Principal = "other$"
		case "realm":
			changed.Realm = "OTHER.TEST"
		case "domain":
			changed.Domain = "other.test"
		case "spn":
			changed.SPN = "ldap/other"
		case "kdc":
			changed.KDC = "127.0.0.2:88"
		case "generation":
			changed.Generation++
		case "replace":
			changed.Replace = true
		case "policy":
			changed.Policy = krbconfig.New()
			changed.Policy.LibDefaults.TicketLifetime = time.Minute
		}
		second, err := fingerprintClient(changed)
		if err != nil || second == first {
			t.Fatal("identity omitted policy", field, err)
		}
	}
}

func TestClientLeaseSerializesAndProtectsActiveOperation(t *testing.T) {
	cache := requireMemoryClientCache(t)
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if err := cache.Close(ctx); err != nil {
			t.Error(err)
		}
	})
	lease, _, err := cache.Acquire(context.Background(), "owned", func(context.Context) (*client.Client, error) {
		return client.NewWithKeytab("user", "EXAMPLE.TEST", keytab.New(), krbconfig.New())
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(lease.Release)
	entered, finish := make(chan struct{}), make(chan struct{})
	result := make(chan error, 1)
	go func() {
		result <- lease.Use(context.Background(), func(value *client.Client) error {
			close(entered)
			<-finish
			if value.Credentials().UserName() != "user" {
				return errors.New("active client destroyed")
			}
			return nil
		})
	}()
	<-entered
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := lease.Use(ctx, func(*client.Client) error { t.Error("canceled operation ran"); return nil }); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	cache.Clear()
	lease.Release()
	if lease.Client.Credentials().UserName() != "user" {
		t.Fatal("retirement ignored operation reference")
	}
	close(finish)
	if err := <-result; err != nil {
		t.Fatal(err)
	}
	if lease.Client.Credentials().UserName() != "" {
		t.Fatal("operation drain did not destroy client")
	}
	if err := lease.Use(context.Background(), func(*client.Client) error { return nil }); !errors.Is(err, context.Canceled) {
		t.Fatal("released lease usable", err)
	}
}

func TestClientCreationIndependentWaitersAndRecovery(t *testing.T) {
	cache := requireMemoryClientCache(t)
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if err := cache.Close(ctx); err != nil {
			t.Error(err)
		}
	})
	entered, finish := make(chan struct{}), make(chan struct{})
	var calls atomic.Int32
	creator := func(ctx context.Context) (*client.Client, error) {
		if calls.Add(1) == 1 {
			close(entered)
		}
		select {
		case <-finish:
			return client.NewWithKeytab("user", "EXAMPLE.TEST", keytab.New(), krbconfig.New())
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	first := make(chan error, 1)
	go func() {
		lease, _, err := cache.Acquire(ctx, "same", creator)
		if lease != nil {
			lease.Release()
		}
		first <- err
	}()
	<-entered
	second := make(chan error, 1)
	go func() {
		lease, _, err := cache.Acquire(context.Background(), "same", creator)
		if lease != nil {
			lease.Release()
		}
		second <- err
	}()
	deadline := time.Now().Add(time.Second)
	for {
		joined := cache.PendingWaiters() == 2
		if joined {
			break
		}
		if time.Now().After(deadline) {
			close(finish)
			cancel()
			t.Fatal("waiter did not join")
		}
		runtime.Gosched()
	}
	cancel()
	if err := <-first; !errors.Is(err, context.Canceled) {
		t.Fatal("waiter cancellation", err)
	}
	close(finish)
	if err := <-second; err != nil || calls.Load() != 1 {
		t.Fatal("one cancellation killed shared work", err, calls.Load())
	}
	lastCtx, lastCancel := context.WithCancel(context.Background())
	lastEntered := make(chan struct{})
	lastResult := make(chan error, 1)
	go func() {
		_, _, err := cache.Acquire(lastCtx, "last", func(ctx context.Context) (*client.Client, error) {
			close(lastEntered)
			<-ctx.Done()
			return nil, ctx.Err()
		})
		lastResult <- err
	}()
	<-lastEntered
	lastCancel()
	if err := <-lastResult; !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	lease, _, err := cache.Acquire(context.Background(), "last", creator)
	if err != nil {
		t.Fatal("canceled flight poisoned recovery", err)
	}
	lease.Release()
}

func TestKeytabHistoryIsBoundedWithoutLosingRetirement(t *testing.T) {
	cache := requireMemoryClientCache(t)
	t.Cleanup(func() {
		if err := cache.Close(context.Background()); err != nil {
			t.Error(err)
		}
	})
	service := &Service{cache: cache}
	digest := sha256.Sum256([]byte("fixture"))
	for index := range 16 {
		if _, _, err := service.recordKeytab(string(rune('a'+index)), digest, 0); err != nil {
			t.Fatal(err)
		}
	}
	if generation, _, err := service.recordKeytab("a", digest, 0); err != nil || generation != 0 || len(service.keytabDigests) != 16 {
		t.Fatal("history hit flushed valid generation", err)
	}
	generation, epoch, err := service.recordKeytab("overflow", digest, 0)
	if err != nil || generation != 1 || epoch == 0 || len(service.keytabDigests) != 1 {
		t.Fatal("history reset did not retire old generation", err)
	}
}

func TestSnapshotClientHasNoRenewalWorkerAndServiceDrains(t *testing.T) {
	value, snapshot := testCredentialClient(t, "owned$", time.Now().Add(time.Hour))
	cache := requireMemoryClientCache(t)
	lease, err := cache.acquire(context.Background(), "owned", func(context.Context) (*client.Client, *clientControl, error) {
		return value, &clientControl{snapshot: snapshot}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	service := &Service{cache: cache}
	service.SetClientConfig(Config{Principal: "owned$", DNSDomain: "example.test", Keytab: "old.keytab"})
	service.SetClientConfig(Config{Principal: "owned$", DNSDomain: "example.test", Keytab: "new.keytab"})
	if service.credentialGeneration != 1 || value.Credentials().UserName() == "" {
		t.Fatal("rotation did not retire without destroying borrower")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := service.Shutdown(ctx); !errors.Is(err, context.Canceled) {
		t.Fatal("shutdown hid borrower", err)
	}
	lease.Release()
	if err := service.Shutdown(context.Background()); err != nil {
		t.Fatal(err)
	}
	for _, credential := range snapshot.GetEntries() {
		if !bytes.Equal(credential.Key.KeyValue, make([]byte, len(credential.Key.KeyValue))) {
			t.Fatal("owned snapshot key not erased")
		}
	}
	var profile bytes.Buffer
	if err := pprof.Lookup("goroutine").WriteTo(&profile, 2); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(profile.String(), "enableAutoSessionRenewal.func") {
		t.Fatal("snapshot client retained renewal worker")
	}
	select {
	case <-cache.WorkerDone():
	default:
		t.Fatal("cache worker not joined")
	}
}

func TestClientRejectsExpiredPublicationAndInvalidRequests(t *testing.T) {
	cache := requireMemoryClientCache(t)
	t.Cleanup(func() {
		if err := cache.Close(context.Background()); err != nil {
			t.Error(err)
		}
	})
	value, snapshot := testCredentialClient(t, "expired", time.Now().Add(-time.Second))
	if _, err := cache.acquire(context.Background(), "expired", func(context.Context) (*client.Client, *clientControl, error) {
		return value, &clientControl{snapshot: snapshot, expires: time.Now().Add(-time.Second)}, nil
	}); !errors.Is(err, ErrClientExpired) {
		t.Fatal("expired client published", err)
	}
	if value.Credentials().UserName() != "" {
		t.Fatal("rejected expired client not destroyed")
	}
	var absentContext context.Context
	if _, _, err := cache.Acquire(absentContext, "invalid", nil); err == nil {
		t.Fatal("invalid factory/context accepted")
	}
	if err := cache.Close(absentContext); err == nil {
		t.Fatal("nil close context accepted")
	}
	var missing *ClientLease
	if err := missing.Use(context.Background(), nil); err == nil {
		t.Fatal("missing lease accepted")
	}
	manager := NewTicketCache()
	if _, ok := manager.GetTGTExpiry(value, "EXAMPLE.TEST"); ok {
		t.Fatal("expired credential metadata is authoritative")
	}
}

func TestKeytabRotationRetiresFlightsAndRejectsOldReaders(t *testing.T) {
	cache := requireMemoryClientCache(t)
	t.Cleanup(func() {
		if err := cache.Close(context.Background()); err != nil {
			t.Error(err)
		}
	})
	service := &Service{cache: cache}
	oldDigest, newDigest := sha256.Sum256([]byte("old-version")), sha256.Sum256([]byte("new-version"))
	_, oldEpoch, err := service.recordKeytab("fixture.keytab", oldDigest, 0)
	if err != nil {
		t.Fatal(err)
	}
	entered, finish := make(chan struct{}), make(chan struct{})
	result := make(chan error, 1)
	var obsolete *client.Client
	go func() {
		lease, _, acquireEpochErr := cache.acquireEpoch(context.Background(), "old", oldEpoch, func(context.Context) (*client.Client, *clientControl, error) {
			close(entered)
			<-finish
			var clientErr error
			obsolete, clientErr = client.NewWithKeytab("old", "EXAMPLE.TEST", keytab.New(), krbconfig.New())
			return obsolete, nil, clientErr
		})
		if lease != nil {
			lease.Release()
		}
		result <- acquireEpochErr
	}()
	<-entered
	generation, epoch, err := service.recordKeytab("fixture.keytab", newDigest, 0)
	if err != nil || generation != 1 || epoch == oldEpoch {
		close(finish)
		t.Fatal("rotation did not advance generations", err)
	}
	close(finish)
	if factoryErr := <-result; !errors.Is(factoryErr, context.Canceled) || obsolete == nil || obsolete.Credentials().UserName() != "" {
		t.Fatal("obsolete factory published or retained client", factoryErr)
	}
	if _, _, recordKeytabErr := service.recordKeytab("fixture.keytab", oldDigest, 0); !errors.Is(recordKeytabErr, context.Canceled) || service.keytabDigests["fixture.keytab"] != newDigest {
		t.Fatal("old reader rolled generation back", recordKeytabErr)
	}
	creator := func(context.Context) (*client.Client, *clientControl, error) {
		c, clientErr := client.NewWithKeytab("new", "EXAMPLE.TEST", keytab.New(), krbconfig.New())
		return c, nil, clientErr
	}
	if _, _, staleAcquireErr := cache.acquireEpoch(context.Background(), "late", oldEpoch, creator); !errors.Is(staleAcquireErr, context.Canceled) {
		t.Fatal("stale delayed acquire accepted", staleAcquireErr)
	}
	lease, _, err := cache.acquireEpoch(context.Background(), "new", epoch, creator)
	if err != nil {
		t.Fatal("rotation prevented recovery", err)
	}
	lease.Release()
}

func TestMemoryClientCacheNilAndZeroLeaseSafety(t *testing.T) {
	var nilCache *MemoryClientCache
	nilCache.Prune()
	nilCache.Clear()
	nilCache.SetDebug(true)
	if nilCache.Epoch() != 0 || nilCache.PendingWaiters() != 0 || nilCache.WorkerDone() != nil {
		t.Fatal("unexpected nil cache state")
	}
	if _, _, err := nilCache.Acquire(t.Context(), "k", func(context.Context) (*client.Client, error) { return nil, nil }); err == nil {
		t.Fatal("expected error for nil cache Acquire")
	}
	if _, err := nilCache.BorrowExisting(nil); err == nil {
		t.Fatal("expected error for nil cache BorrowExisting")
	}
	if err := nilCache.Close(t.Context()); err == nil {
		t.Fatal("expected error for nil cache Close")
	}

	var nilLease *ClientLease
	nilLease.Release()
	if nilLease.Identity() != "" || !nilLease.Released() {
		t.Fatal("unexpected nil lease state")
	}
	if _, err := nilLease.Retain(); err == nil {
		t.Fatal("expected error for nil lease Retain")
	}
	if err := nilLease.ReserveSPN("ldap/dc.example.test", 1); err == nil {
		t.Fatal("expected error for nil lease ReserveSPN")
	}

	zero := &ClientLease{}
	zero.Release()
	if zero.Identity() != "" {
		t.Fatalf("unexpected zero lease identity: %q", zero.Identity())
	}
	if _, err := zero.Retain(); err == nil {
		t.Fatal("expected error for zero lease Retain")
	}
	if err := zero.ReserveSPN("", 1); err == nil {
		t.Fatal("expected error for empty SPN")
	}
}

func TestMemoryClientCacheGetOrCreateReclaimsCapacity(t *testing.T) {
	var clock atomic.Int64
	clock.Store(time.Now().UnixNano())
	cache, err := NewMemoryClientCacheWithOptions(ClientCacheOptions{
		MaxClients: 1,
		TTL:        time.Second,
		Now:        func() time.Time { return time.Unix(0, clock.Load()) },
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if closeErr := cache.Close(context.Background()); closeErr != nil {
			t.Error(closeErr)
		}
	})
	factory := func() (*client.Client, error) {
		return client.NewWithKeytab("user", "EXAMPLE.TEST", keytab.New(), krbconfig.New())
	}
	if _, _, err := cache.GetOrCreate("k1", factory); err != nil {
		t.Fatalf("first GetOrCreate failed: %v", err)
	}
	cache.Clear()
	if _, _, err := cache.GetOrCreate("k2", factory); err != nil {
		t.Fatalf("GetOrCreate after Clear failed: %v", err)
	}
	clock.Add(int64(2 * time.Second))
	if _, _, err := cache.GetOrCreate("k3", factory); err != nil {
		t.Fatalf("GetOrCreate after expiry failed: %v", err)
	}
}

func TestMemoryClientCacheCanceledWaiterDoesNotBlock(t *testing.T) {
	cache := NewMemoryClientCache()
	entered := make(chan struct{})
	unblock := make(chan struct{})
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() {
		_, _, err := cache.Acquire(ctx, "stuck", func(context.Context) (*client.Client, error) {
			close(entered)
			<-unblock
			return nil, context.Canceled
		})
		done <- err
	}()
	<-entered
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Acquire error = %v, want context.Canceled", err)
		}
	case <-time.After(time.Second):
		close(unblock)
		t.Fatal("Acquire blocked on unresponsive creator after caller cancellation")
	}
	close(unblock)
	if err := cache.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
}

func TestMemoryClientCacheZeroValueAndIdempotentClose(t *testing.T) {
	zero := &MemoryClientCache{}
	zero.Prune()
	zero.Clear()
	zero.SetDebug(true)
	if zero.Epoch() != 0 || zero.PendingWaiters() != 0 || zero.WorkerDone() != nil {
		t.Fatal("unexpected zero cache state")
	}
	if _, _, err := zero.Acquire(t.Context(), "k", func(context.Context) (*client.Client, error) { return nil, nil }); !errors.Is(err, errNilCache) {
		t.Fatalf("zero Acquire = %v, want errNilCache", err)
	}
	if _, _, err := zero.GetOrCreate("k", func() (*client.Client, error) { return nil, nil }); !errors.Is(err, errNilCache) {
		t.Fatalf("zero GetOrCreate = %v, want errNilCache", err)
	}
	if _, err := zero.BorrowExisting(nil); !errors.Is(err, errNilCache) {
		t.Fatalf("zero BorrowExisting = %v, want errNilCache", err)
	}
	if err := zero.Close(t.Context()); !errors.Is(err, errNilCache) {
		t.Fatalf("zero Close = %v, want errNilCache", err)
	}

	cache := NewMemoryClientCache()
	if err := cache.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	epochAfterClose := cache.Epoch()
	if err := cache.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	if cache.Epoch() != epochAfterClose {
		t.Fatalf("repeat Close mutated Epoch: got %d, want %d", cache.Epoch(), epochAfterClose)
	}
	cache.Clear()
	if cache.Epoch() != epochAfterClose {
		t.Fatalf("Clear after Close mutated Epoch: got %d, want %d", cache.Epoch(), epochAfterClose)
	}
}

func TestMemoryClientCacheLongerWaiterRetriesAfterShortInitiatorTimeout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cache := NewMemoryClientCache()
		defer func() {
			if err := cache.Close(t.Context()); err != nil {
				t.Error(err)
			}
		}()
		var attempts atomic.Int32
		factory := func(ctx context.Context) (*client.Client, error) {
			attempts.Add(1)
			timer := time.NewTimer(500 * time.Millisecond)
			defer timer.Stop()
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-timer.C:
				return client.NewWithKeytab("user", "EXAMPLE.TEST", keytab.New(), krbconfig.New())
			}
		}
		shortCtx, cancelShort := context.WithTimeout(t.Context(), 100*time.Millisecond)
		defer cancelShort()
		longCtx, cancelLong := context.WithTimeout(t.Context(), 2*time.Second)
		defer cancelLong()

		shortErrCh := make(chan error, 1)
		longErrCh := make(chan error, 1)
		go func() {
			lease, _, err := cache.Acquire(shortCtx, "k", factory)
			lease.Release()
			shortErrCh <- err
		}()
		synctest.Wait()
		go func() {
			lease, _, err := cache.Acquire(longCtx, "k", factory)
			lease.Release()
			longErrCh <- err
		}()
		synctest.Wait()
		if cache.PendingWaiters() != 2 {
			t.Fatalf("PendingWaiters = %d, want 2", cache.PendingWaiters())
		}
		if err := <-shortErrCh; !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("short waiter err = %v, want context.DeadlineExceeded", err)
		}
		if err := <-longErrCh; err != nil {
			t.Fatalf("long waiter err = %v, want nil", err)
		}
		if got := attempts.Load(); got != 2 {
			t.Fatalf("factory attempts = %d, want 2", got)
		}
	})
}

func TestMemoryClientCacheNoDeadlineTimeoutDoesNotSpin(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cache := NewMemoryClientCache()
		defer func() {
			if err := cache.Close(t.Context()); err != nil {
				t.Error(err)
			}
		}()
		var attempts atomic.Int32
		_, _, err := cache.Acquire(t.Context(), "slow", func(ctx context.Context) (*client.Client, error) {
			attempts.Add(1)
			<-ctx.Done()
			return nil, ctx.Err()
		})
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("Acquire err = %v, want context.DeadlineExceeded", err)
		}
		if got := attempts.Load(); got != 1 {
			t.Fatalf("factory attempts = %d, want 1", got)
		}
	})
}
