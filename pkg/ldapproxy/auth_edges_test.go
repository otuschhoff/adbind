package ldapproxy

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"github.com/otuschhoff/ldap/v3"
)

func TestAuthDistinctAddressesAndAliasesHaveOneDCVote(t *testing.T) {
	a := authFixture(t, "race")
	var submissions atomic.Int32
	first := candidateFixture("dc1", 0, 49, &submissions)
	first.id = "directory-server-guid"
	alias := candidateFixture("alias-dc1", 0, 0, &submissions)
	alias.id = first.id
	decision := a.race(context.Background(), []byte("test"), []bindCandidate{first, alias}, func() {})
	finishBind(t, decision)
	if decision.code != 49 || submissions.Load() != 1 || a.snapshot().Selected != 1 {
		t.Fatal("an alias/IP added a password or vote", decision.code, submissions.Load(), a.snapshot())
	}
}

func TestAuthPolicyRejectionsUseSafeReasonsNotDiagnostics(t *testing.T) {
	for index, code := range []string{"unrecognized", "525", "52e", "530", "532", "533", "701", "773", "775"} {
		err := ldap.NewError(49, errors.New("AcceptSecurityContext error, data "+code+", v2580 unsafe-secret"))
		if got := credentialReason(err); got != index || !credentialRejection(err) {
			t.Fatal("AD rejection was misclassified", index, got)
		}
	}
	for _, code := range []uint16{10, 32, 48, 50, 51, 52, 53, 80} {
		if credentialRejection(ldap.NewError(code, errors.New("data 775"))) {
			t.Fatal("operational/security/authorization result became a negative vote", code)
		}
	}
}

type panicCloseSession struct {
	readSession
}

func (*panicCloseSession) DC() string       { return "dc-loser" }
func (*panicCloseSession) Identity() string { return "alice" }
func (*panicCloseSession) IsMachine() bool  { return false }
func (*panicCloseSession) Current() bool    { return true }
func (*panicCloseSession) Close()           { panic("synthetic session close panic") }

func TestAuthBindCandidatePanicDoesNotDeadlockAndWipesSecret(t *testing.T) {
	t.Parallel()

	a := authFixture(t, "race")
	panicking := bindCandidate{
		dc: "dc-panic",
		bind: func(context.Context, string, string, []byte) (readSession, error) {
			panic("synthetic bind candidate panic")
		},
	}
	closePanicking := bindCandidate{
		dc: "dc-loser",
		bind: func(context.Context, string, string, []byte) (readSession, error) {
			return &panicCloseSession{}, errors.New("synthetic bind failure")
		},
	}
	secret := []byte("super-secret-password")
	released := false
	decision := a.race(t.Context(), secret, []bindCandidate{panicking, closePanicking}, func() { released = true })
	finishBind(t, decision)
	if decision.code != ldapResultUnavail || !released {
		t.Fatalf("panicking bind race: code=%d released=%t", decision.code, released)
	}
	for i, b := range secret {
		if b != 0 {
			t.Fatalf("secret byte %d was not wiped after panic", i)
		}
	}

	var nilBackend *Backend
	_ = nilBackend.Snapshot()
	_ = nilBackend.AuthSnapshot()
	_ = nilBackend.CacheSnapshot()
	nilBackend.InvalidateCache()
	(&Server{}).ServeConnection(nil, nil)
}

func TestAuthRateIdempotencyScopeHashAndNilGuards(t *testing.T) {
	a := authFixture(t, authModeSingleDC)
	now := time.Unix(1_700_000_000, 0)
	a.now = func() time.Time { return now }

	// Verify streaming authRateKey matches the legacy concatenated SHA-256 format.
	if got, want := authRateKey("account", "alice@example.test"), sha256.Sum256([]byte("account\x00alice@example.test")); got != want {
		t.Fatalf("authRateKey mismatch: got %x, want %x", got, want)
	}

	release, ok := a.account("alice@example.test")
	if !ok {
		t.Fatal("initial account admission failed")
	}
	// Evict the entry manually to simulate expiration, then call release twice;
	// it must not resurrect a phantom zero-value entry in a.rates.
	a.mu.Lock()
	clear(a.rates)
	a.mu.Unlock()
	release()
	release()
	if got := a.snapshot().RateEntries; got != 0 {
		t.Fatalf("account release resurrected %d phantom rate entries", got)
	}

	// Verify periodic sweep removes expired inactive entries once TTL elapses.
	rel2, ok := a.account("bob@example.test")
	if !ok {
		t.Fatal("second account admission failed")
	}
	rel2()
	now = now.Add(authRateEntryTTL + time.Second)
	rel3, ok := a.admit("127.0.0.1")
	if !ok {
		t.Fatal("caller admission after sweep failed")
	}
	rel3()
	if got := a.snapshot().RateEntries; got != 1 {
		t.Fatalf("expired rate entry was not swept: RateEntries=%d, want 1", got)
	}

	// Verify streaming cacheScope produces the exact same SHA-256 digest.
	backend := &Backend{cacheGeneration: func() string { return "gen-1" }}
	scope, gen, rev, err := backend.cacheScope(cacheOptions{generation: 7}, nil)
	wantScope := sha256.Sum256([]byte(fmt.Sprintf("%s\x00%d\x00%s\x00%d", "gen-1", 7, "trusted_local", rev)))
	if err != nil || gen != "gen-1" || scope != wantScope {
		t.Fatalf("cacheScope = (%x, %q, %v), want (%x, gen-1, nil)", scope, gen, err, wantScope)
	}

	// Nil guards for matchObjectDN and connection.pinPageLocked.
	dn, err := ldap.ParseDN("CN=alice,DC=example,DC=test")
	if err != nil {
		t.Fatal(err)
	}
	if matched, ok := matchObjectDN("member", dn)(nil); matched || ok {
		t.Fatalf("matchObjectDN(nil) = (%t, %t), want (false, false)", matched, ok)
	}
	conn := &connection{}
	if cookie, err := conn.pinPageLocked(Query{}, nil, 0); cookie != nil || err != nil {
		t.Fatalf("pinPageLocked(nil) = (%v, %v), want (nil, nil)", cookie, err)
	}
}
