package ldapproxy

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"

	"github.com/otuschhoff/adbind/pkg/config"
	"github.com/otuschhoff/adbind/pkg/ldaptransport"
)

func credentialFixture(t *testing.T) (*Backend, *authenticator, *cacheClock, *atomic.Int32) {
	t.Helper()
	b, clock, _ := cachingBackend(t)
	a, err := b.configureAuth(config.EffectiveAuth{
		CallerRatePerSecond: 1000, AccountRatePerSecond: 1000,
		PasswordCache: config.EffectivePasswordCache{Enabled: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	a.now = clock.now
	submissions := &atomic.Int32{}
	b.resolveIdentity = func(context.Context, string) (string, string, error) { return "domain:SID", "CN=user,DC=example", nil }
	b.bindCandidates = func(context.Context, int) ([]bindCandidate, int, error) {
		return []bindCandidate{candidateFixture("dc1", 0, 0, submissions)}, 0, nil
	}
	t.Cleanup(b.Close)
	return b, a, clock, submissions
}

func credentialBind(t *testing.T, b *Backend, a *authenticator, name, password string) bindDecision {
	t.Helper()
	release, ok := a.admit("caller")
	if !ok {
		t.Fatal("test request was not permitted")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	decision := b.authenticate(ctx, a, name, []byte(password), release)
	select {
	case <-decision.cleanup:
	case <-ctx.Done():
		t.Fatal("credential cleanup did not complete")
	}
	if decision.user != nil {
		t.Cleanup(decision.user.close)
		decision.user.caller = "caller"
	}
	return decision
}

func TestCredentialsHundredPermittedFreshChecksAndFixedAges(t *testing.T) {
	b, a, clock, submitted := credentialFixture(t)
	live := credentialBind(t, b, a, "user", "Exact password")
	if live.code != 0 || live.source != "live" || live.user.credential == nil {
		t.Fatal("live success not learned", live.code, live.source)
	}
	absolute := live.user.credential.match.absolute
	for range 100 {
		clock.advance(2 * time.Millisecond)
		decision := credentialBind(t, b, a, "USER", "Exact password")
		if decision.code != 0 || decision.source != "cache_fresh" || !decision.user.cached {
			t.Fatal("permitted fresh check was not cached", decision.code, decision.source)
		}
		if decision.user.credential.match.absolute != absolute || len(decision.user.sessions) != 0 {
			t.Fatal("cache hit extended age or retained a password connection")
		}
	}
	if submitted.Load() != 1 || b.CredentialSnapshot().Fresh != 100 {
		t.Fatal("fresh checks submitted upstream passwords", submitted.Load(), b.CredentialSnapshot())
	}
	clock.advance(60 * time.Second)
	b.credentialOutageState = func() bool { return true }
	outage := credentialBind(t, b, a, "user", "Exact password")
	if outage.code != 0 || outage.source != "cache_outage" || outage.user.credential.match.absolute != absolute {
		t.Fatal("fixed-age outage confirmation failed", outage.code, outage.source)
	}
	clock.advance(time.Hour)
	if live.user.credential.valid() || b.CredentialSnapshot().Passwords != 0 || b.CredentialSnapshot().Entries != 1 {
		t.Fatal("hits extended absolute expiry")
	}
	clock.advance(8 * time.Hour)
	if b.CredentialSnapshot().Entries != 0 {
		t.Fatal("hits extended verifier retention")
	}
}

func TestCredentialsMismatchZeroFreshAndLiveReplacement(t *testing.T) {
	b, a, clock, submitted := credentialFixture(t)
	first := credentialBind(t, b, a, "user", "old")
	a.credentials.policy.FreshTTL = 0
	clock.advance(time.Minute)
	second := credentialBind(t, b, a, "user", "new")
	if second.source != "live" || first.user.credential.valid() {
		t.Fatal("new live credential did not replace old authority")
	}
	clock.advance(2 * time.Millisecond)
	third := credentialBind(t, b, a, "user", "new")
	if third.source != "live" || submitted.Load() != 3 {
		t.Fatal("zero fresh TTL skipped a live confirmation")
	}
}

func TestCredentialsOutageOnlyAndNegativeSecurityVetoes(t *testing.T) {
	for _, test := range []struct {
		name  string
		err   error
		cache bool
	}{
		{"transport", io.EOF, true},
		{"unavailable", ldap.NewError(52, errors.New("unavailable")), true},
		{"wrong_password", ldap.NewError(49, errors.New("data 52e")), false},
		{"disabled", ldap.NewError(49, errors.New("data 533")), false},
		{"protection", ldaptransport.ErrProtection, false},
		{"protocol", ldap.NewError(ldap.ErrorNetwork, ldaptransport.ErrProxyProtocol), false},
		{"untyped_network", ldap.NewError(ldap.ErrorNetwork, errors.New("malformed response")), false},
		{"mixed", errors.Join(io.EOF, ldap.NewError(49, errors.New("data 52e"))), false},
	} {
		t.Run(test.name, func(t *testing.T) {
			b, a, clock, _ := credentialFixture(t)
			credentialBind(t, b, a, "user", "password")
			clock.advance(time.Minute)
			b.bindCandidates = func(context.Context, int) ([]bindCandidate, int, error) {
				return []bindCandidate{{dc: "dc1", bind: func(context.Context, string, string, []byte) (readSession, error) {
					return nil, test.err
				}}}, 0, nil
			}
			decision := credentialBind(t, b, a, "user", "password")
			if (decision.code == 0 && decision.source == "cache_outage") != test.cache {
				t.Fatal("incorrect outage decision", decision.code, decision.source)
			}
			if !test.cache && b.CredentialSnapshot().Entries != 0 {
				t.Fatal("observed rejection/security failure retained credentials")
			}
		})
	}
}

func TestCredentialsDifferentWrongPasswordPreservesExistingCredential(t *testing.T) {
	b, a, clock, _ := credentialFixture(t)
	first := credentialBind(t, b, a, "user", "valid")
	clock.advance(2 * time.Millisecond)
	b.bindCandidates = func(context.Context, int) ([]bindCandidate, int, error) {
		return []bindCandidate{{dc: "dc1", bind: func(context.Context, string, string, []byte) (readSession, error) {
			return nil, ldap.NewError(49, errors.New("data 52e"))
		}}}, 0, nil
	}
	if decision := credentialBind(t, b, a, "user", "INVALID"); decision.code != 49 {
		t.Fatal("mismatch was answered by cache")
	}
	if !first.user.credential.valid() {
		t.Fatal("a different wrong password erased the validated credential")
	}
	clock.advance(2 * time.Millisecond)
	b.bindCandidates = func(context.Context, int) ([]bindCandidate, int, error) {
		return []bindCandidate{{dc: "dc1", bind: func(context.Context, string, string, []byte) (readSession, error) {
			return nil, ldap.NewError(49, errors.New("data 775"))
		}}}, 0, nil
	}
	if decision := credentialBind(t, b, a, "user", "another-password"); decision.code != 49 || first.user.credential.valid() {
		t.Fatal("observed lockout with a different password retained credentials")
	}
}

func TestCredentialStoreCapsWipingAliasesAndFences(t *testing.T) {
	policy, err := normalizePasswordPolicy(config.EffectivePasswordCache{Enabled: true})
	if err != nil || policy.FreshTTL != time.Minute || policy.AbsoluteTTL != time.Hour || policy.VerifierTTL != 8*time.Hour || policy.MaxEntries != 1000 || policy.MaxBytes != 4<<20 {
		t.Fatal("incorrect defaults", policy, err)
	}
	clock := &cacheClock{}
	clock.nanos.Store(time.Now().UnixNano())
	policy.MaxEntries = 2
	policy.MaxBytes = 1800
	store := testCredentialStore(t, policy, clock.now)
	t.Cleanup(store.close)
	revision := store.revisionFor("generation")
	put := func(identity string) credentialMatch {
		match, ok := store.put(identity, "CN="+identity, identity, "pool", []byte("Password"), "generation", revision)
		if !ok {
			t.Fatal("bounded insertion refused", identity)
		}
		return match
	}
	first := put("one")
	oldSecret := store.records[first.token.key].Value.(*credentialRecord).password
	put("two")
	if _, ok := store.match("ONE", []byte("password"), "generation"); ok {
		t.Fatal("password case was normalized")
	}
	if _, ok := store.match("CN=one", []byte("Password"), "generation"); !ok {
		t.Fatal("proven DN alias missed")
	}
	put("three")
	if stats := store.snapshot("generation"); stats.Entries != 2 || stats.Bytes > policy.MaxBytes || stats.Evicted != 1 {
		t.Fatal("LRU bounds failed", stats)
	}
	if !store.valid(first.token, "generation") {
		t.Fatal("LRU touch did not retain entry")
	}
	store.observe("one", []byte("different"), false)
	if !store.valid(first.token, "generation") {
		t.Fatal("different rejection erased password")
	}
	if _, ok := store.put("one", "CN=one", "one", "pool", []byte("new"), "generation", revision); ok {
		t.Fatal("hazard revision did not fence insertion")
	}
	if !bytes.Equal(oldSecret, make([]byte, len(oldSecret))) {
		t.Fatal("replacement did not clear owned password bytes")
	}
	revision = store.revisionFor("generation")
	last := put("last")
	lastSecret := store.records[last.token.key].Value.(*credentialRecord).password
	store.close()
	if !bytes.Equal(lastSecret, make([]byte, len(lastSecret))) || store.snapshot("generation").Bytes != 0 {
		t.Fatal("shutdown did not wipe credentials")
	}
	if _, ok := store.put("after", "CN=after", "after", "", []byte("secret"), "generation", revision); ok {
		t.Fatal("closed store accepted a late fill")
	}
	if strings := fmt.Sprint(store.snapshot("generation")); bytes.Contains([]byte(strings), []byte("Password")) {
		t.Fatal("statistics exported secret data")
	}
}

func TestCredentialsCachedSearchSnapshotsAndUserOnlyUpgrade(t *testing.T) {
	b, a, clock, submitted := credentialFixture(t)
	options := cacheOptions{enabled: true, negativeTTL: 5 * time.Second, generation: 1}
	live := credentialBind(t, b, a, "user", "password")
	read, err := b.cachedRead(context.Background(), backendQuery(), live.user, nil, options)
	if err != nil {
		t.Fatal(err)
	}
	read.close()
	clock.advance(2 * time.Millisecond)
	cached := credentialBind(t, b, a, "user", "password")
	absolute := cached.user.credential.match.absolute
	b.machine = func() ([]readSession, error) {
		t.Error("cached user fell back to machine rights")
		return nil, errors.New("forbidden")
	}
	read, err = b.cachedRead(context.Background(), backendQuery(), cached.user, nil, options)
	if err != nil || submitted.Load() != 1 {
		t.Fatal("previous authorized query was not reused", err, submitted.Load())
	}
	read.close()
	clock.advance(2 * time.Millisecond)
	q := backendQuery()
	q.Size = 999
	read, err = b.cachedRead(context.Background(), q, cached.user, nil, options)
	if err != nil || submitted.Load() != 2 {
		t.Fatal("cache miss did not upgrade with a user Bind", err, submitted.Load())
	}
	read.close()
	if cached.user.credential.match.absolute != absolute || b.CredentialSnapshot().Live != 1 || b.CredentialSnapshot().Upgrades != 1 {
		t.Fatal("query upgrade refreshed credential age", b.CredentialSnapshot())
	}
	clock.advance(time.Hour)
	if _, err := b.cachedRead(context.Background(), backendQuery(), cached.user, nil, options); err == nil {
		t.Fatal("expired cached authority answered a query")
	}
}
