package ldapproxy

import (
	"bytes"
	"context"
	"errors"
	"io"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/pkg/config"
)

func testCredentialStore(t *testing.T, policy config.EffectivePasswordCache, now func() time.Time) *credentialStore {
	t.Helper()
	store, err := newCredentialStore(policy, now)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(store.close)
	return store
}

// retainedCredential returns the owned password buffer so tests can check erasure.
func retainedCredential(t *testing.T, store *credentialStore, token credentialToken) ([]byte, *[32]byte) {
	t.Helper()
	store.mu.Lock()
	defer store.mu.Unlock()
	record := store.records[token.key]
	if record == nil || record.token != token || len(record.password) == 0 {
		t.Fatal("fixture credential was not retained")
		return nil, new([32]byte)
	}
	return record.password, &record.verifier
}

func TestVerifierRetentionIsNotAuthenticationFreshness(t *testing.T) {
	b, a, clock, submitted := credentialFixture(t)
	live := credentialBind(t, b, a, "user", "password")
	store := a.credentials
	password, verifier := retainedCredential(t, store, live.user.credential.match.token)
	original := *verifier
	before := b.CredentialSnapshot().Bytes
	clock.advance(5 * time.Minute)
	stats := b.CredentialSnapshot()
	if stats.Entries != 1 || stats.Passwords != 0 || stats.PasswordBytes != 0 || stats.PasswordExpired != 1 {
		t.Fatal("recoverable password was not independently erased", stats)
	}
	if stats.Bytes != before-int64(len(password)) {
		t.Fatal("erased password bytes remained charged", before, stats.Bytes)
	}
	if !bytes.Equal(password, make([]byte, len(password))) || !live.user.credential.valid() {
		t.Fatal("password erasure lost authority or retained secret bytes")
	}
	b.credentialOutageState = func() bool { return true }
	for _, duration := range []time.Duration{time.Minute, 50 * time.Minute} {
		clock.advance(duration)
		decision := credentialBind(t, b, a, "user", "password")
		if decision.code != 0 || decision.source != "cache_outage" || submitted.Load() != 1 {
			t.Fatal("verifier could not confirm within outage grace", decision.code, decision.source)
		}
	}
	clock.advance(4 * time.Minute)
	b.bindCandidates = func(context.Context, int) ([]bindCandidate, int, error) {
		return []bindCandidate{{dc: "dc1", bind: func(context.Context, string, string, []byte) (readSession, error) {
			return nil, io.EOF
		}}}, 0, nil
	}
	decision := credentialBind(t, b, a, "user", "password")
	if decision.code != 52 || decision.user != nil || b.CredentialSnapshot().Entries != 1 || live.user.credential.valid() {
		t.Fatal("8-hour retention extended the 1-hour authentication grace")
	}
	match, ok := store.match("user", []byte("password"), b.credentialGeneration())
	if !ok || match.fresh || match.absolute.After(clock.now()) {
		t.Fatal("retained verifier was missing or incorrectly fresh")
	}
	clock.advance(7 * time.Hour)
	if b.CredentialSnapshot().Entries != 0 || *verifier != [32]byte{} || original == [32]byte{} {
		t.Fatal("8-hour verifier expiry did not wipe the record")
	}
}

func TestVerifierKeysAreProcessLocalAndWiped(t *testing.T) {
	policy, err := normalizePasswordPolicy(config.EffectivePasswordCache{Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	first := testCredentialStore(t, policy, time.Now)
	second := testCredentialStore(t, policy, time.Now)
	if first.verifierKey == second.verifierKey || first.verifierKey == [32]byte{} {
		t.Fatal("verifier keys were not independently random")
	}
	identity := credentialAlias("identity")
	if first.verifier(identity, []byte("password")) == second.verifier(identity, []byte("password")) {
		t.Fatal("verifier can be reused across daemon owners")
	}
	if first.verifier(identity, []byte("password")) == first.verifier(credentialAlias("another"), []byte("password")) {
		t.Fatal("verifier was not identity-bound")
	}
	first.close()
	if first.verifierKey != [32]byte{} {
		t.Fatal("shutdown did not wipe verifier key")
	}
}

func TestVerifierRejectsStoredPasswordAfterCleartextErasure(t *testing.T) {
	b, a, clock, _ := credentialFixture(t)
	live := credentialBind(t, b, a, "user", "password")
	clock.advance(6 * time.Minute)
	b.CredentialSnapshot()
	a.credentials.observe("domain:SID", []byte("wrong"), false)
	if !live.user.credential.valid() {
		t.Fatal("different password erased retained verifier")
	}
	a.credentials.observe("domain:SID", []byte("password"), false)
	if live.user.credential.valid() || b.CredentialSnapshot().Entries != 0 {
		t.Fatal("stored password rejection ignored after erasure")
	}
}

func TestVerifierOnlyQueryMissRequiresLiveBind(t *testing.T) {
	b, a, clock, _ := credentialFixture(t)
	credentialBind(t, b, a, "user", "password")
	clock.advance(6 * time.Minute)
	b.credentialOutageState = func() bool { return true }
	cached := credentialBind(t, b, a, "user", "password")
	clock.advance(2 * time.Millisecond)
	_, err := b.cachedRead(context.Background(), backendQuery(), cached.user, nil, cacheOptions{})
	if !errors.Is(err, errCredentialRebind) {
		t.Fatal("verifier-only session did not require rebind", err)
	}
	release, ok := a.admit("caller")
	if !ok {
		t.Fatal("admission")
	}
	decision := b.authenticateWithMode(context.Background(), a, "user", []byte("password"), release, true)
	if decision.source != "live" || decision.code != 0 {
		t.Fatal("forced rebind was answered from verifier", decision.source, decision.code)
	}
	finishBind(t, decision)
	clock.advance(2 * time.Millisecond)
	b.bindCandidates = func(context.Context, int) ([]bindCandidate, int, error) {
		return []bindCandidate{{dc: "dc1", bind: func(context.Context, string, string, []byte) (readSession, error) { return nil, io.EOF }}}, 0, nil
	}
	release, ok = a.admit("caller")
	if !ok {
		t.Fatal("forced failure admission")
	}
	failed := b.authenticateWithMode(context.Background(), a, "user", []byte("password"), release, true)
	if failed.code != 52 || failed.user != nil {
		t.Fatal("forced live failure was overridden by fresh/outage verifier")
	}
	finishBind(t, failed)
}

func TestVerifierTimerReschedulesForNewShortLivedPassword(t *testing.T) {
	policy, err := normalizePasswordPolicy(config.EffectivePasswordCache{Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	clock := &cacheClock{}
	clock.nanos.Store(time.Now().UnixNano())
	store := testCredentialStore(t, policy, clock.now)
	generation := "generation"
	if _, ok := store.put("one", "CN=one", "one", "", []byte("secret"), generation, store.revisionFor(generation)); !ok {
		t.Fatal("insertion")
	}
	clock.advance(6 * time.Minute)
	store.mu.Lock()
	store.expiry.Stop()
	store.expiry = nil
	store.expiryRevision++
	store.align(generation)
	store.scheduleExpiry()
	store.mu.Unlock()
	if _, ok := store.put("two", "CN=two", "two", "", []byte("another"), generation, store.revisionFor(generation)); !ok {
		t.Fatal("second insertion")
	}
	store.mu.Lock()
	defer store.mu.Unlock()
	if store.expiryAt != clock.now().Add(credentialPasswordTTL) {
		t.Fatal("timer retained the long verifier deadline instead of erasing the new password", store.expiryAt)
	}
}
