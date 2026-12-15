package ldapproxy

import (
	"bytes"
	"context"
	"errors"
	"io"
	"sync/atomic"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/pkg/config"
	"github.com/otuschhoff/adbind/pkg/domain"
	"github.com/otuschhoff/adbind/pkg/ldaptransport"
	"github.com/otuschhoff/ldap/v3"
)

func TestCredentialsStrictFailureClassification(t *testing.T) {
	for _, test := range []struct {
		err    error
		outage bool
	}{
		{context.DeadlineExceeded, true},
		{context.Canceled, false},
		{io.EOF, true},
		{io.ErrUnexpectedEOF, false},
		{ldap.NewError(ldap.ErrorNetwork, errors.New("bad envelope")), false},
		{errors.Join(io.EOF, ldaptransport.ErrProxyProtocol), false},
		{errors.Join(io.EOF, ldaptransport.ErrProtection), false},
		{ldap.NewError(52, domain.ErrProxyEligibility), false},
		{ldap.NewError(50, errors.New("denied")), false},
		{errors.Join(io.EOF, ldap.NewError(49, errors.New("rejected"))), false},
		{errors.Join(io.EOF, context.DeadlineExceeded), true},
	} {
		if got := credentialOutage(test.err); got != test.outage {
			t.Fatalf("classification %T: got %t, want %t", test.err, got, test.outage)
		}
	}
}

func TestCredentialRejectionRequiresNonCanceledResult(t *testing.T) {
	rejected := ldap.NewError(ldap.LDAPResultInvalidCredentials, errors.New("rejected"))
	if !credentialRejection(rejected) {
		t.Fatal("LDAP rejection lost its negative vote")
	}
	for _, status := range []error{context.Canceled, context.DeadlineExceeded} {
		if credentialRejection(errors.Join(status, rejected)) {
			t.Errorf("%v with a typed cause counted as a credential rejection", status)
		}
	}
}

func TestCredentialsMinorityNegativeCannotBecomeOutage(t *testing.T) {
	b, a, clock, submissions := credentialFixture(t)
	credentialBind(t, b, a, "user", "password")
	a.policy.Mode = "race"
	clock.advance(time.Minute)
	b.bindCandidates = func(context.Context, int) ([]bindCandidate, int, error) {
		return []bindCandidate{
			candidateFixture("one", 0, 49, submissions),
			candidateFixture("two", time.Millisecond, 52, submissions), candidateFixture("three", time.Millisecond, 52, submissions),
		}, 0, nil
	}
	decision := credentialBind(t, b, a, "user", "password")
	if decision.code != 52 || decision.user != nil || b.CredentialSnapshot().Entries != 0 {
		t.Fatal("minority rejection was overridden", decision.code)
	}
}

func TestCredentialsResolutionFailuresAndUnknownRoutes(t *testing.T) {
	for _, test := range []struct {
		name   string
		err    error
		outage bool
	}{
		{"connectivity", io.EOF, true},
		{"eligibility", domain.ErrProxyEligibility, false},
		{"configuration", errors.New("bad configuration"), false},
		{"TLS", ldaptransport.ErrProtection, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			b, a, clock, _ := credentialFixture(t)
			credentialBind(t, b, a, "user", "password")
			clock.advance(time.Minute)
			b.resolveIdentity = func(context.Context, string) (string, string, error) { return "", "", test.err }
			decision := credentialBind(t, b, a, "user", "password")
			if (decision.code == 0) != test.outage {
				t.Fatal("lookup failure wrongly qualified as outage", decision.code)
			}
		})
	}
}

func TestCredentialsLiveAdmissionAppliesToFreshHits(t *testing.T) {
	b, a, clock, submissions := credentialFixture(t)
	credentialBind(t, b, a, "user", "password")
	clock.advance(2 * time.Millisecond)
	accountRelease, ok := a.account("domain:SID")
	if !ok {
		t.Fatal("account reservation refused")
	}
	decision := credentialBind(t, b, a, "user", "password")
	accountRelease()
	if decision.code != 51 || submissions.Load() != 1 {
		t.Fatal("cache hit bypassed account admission")
	}
	// Caller burst one and the global cap are enforced before cache lookup.
	if release, ok := a.admit("caller"); ok {
		release()
		t.Fatal("caller rate bypassed")
	}
	a.mu.Lock()
	a.active = a.policy.MaxConcurrent
	a.mu.Unlock()
	if _, ok := a.admit("another-caller"); ok {
		t.Fatal("global cap bypassed")
	}
	a.mu.Lock()
	a.active = 0
	a.mu.Unlock()
}

func TestCredentialsGenerationFlushAndObservedPolicyInvalidation(t *testing.T) {
	for _, cause := range []string{"generation", "flush", "disable", "lockout", "password", "usn", "shutdown"} {
		t.Run(cause, func(t *testing.T) {
			b, a, _, _ := credentialFixture(t)
			live := credentialBind(t, b, a, "user", "password")
			switch cause {
			case "generation":
				b.credentialGenerationSource = func() string { return "new trust/principal/domain" }
			case "flush":
				b.InvalidateCache()
			case "shutdown":
				b.Close()
			default:
				name, value := "userAccountControl", "2"
				if cause == "lockout" {
					name, value = "lockoutTime", "123"
				}
				if cause == "password" {
					name, value = "pwdLastSet", "456"
				}
				if cause == "usn" {
					name, value = "uSNChanged", "789"
				}
				a.credentials.observeDirectory(&ldap.SearchResult{Entries: []*ldap.Entry{
					ldap.NewEntry("CN=user,DC=example", map[string][]string{name: {value}}),
				}})
			}
			if live.user.credential.valid() || b.CredentialSnapshot().Entries != 0 {
				t.Fatal("authority survived invalidation", cause)
			}
		})
	}
}

func TestCredentialsLateRejectionFencesFastSuccess(t *testing.T) {
	b, a, _, _ := credentialFixture(t)
	a.policy.Mode = "race"
	fast := make(chan struct{})
	slow := make(chan struct{})
	var submitted atomic.Int32
	b.bindCandidates = func(context.Context, int) ([]bindCandidate, int, error) {
		return []bindCandidate{
			{dc: "fast", bind: func(context.Context, string, string, []byte) (readSession, error) {
				<-slow
				submitted.Add(1)
				return &fixtureSession{dc: "fast", identity: "domain:SID"}, nil
			}},
			{dc: "slow", bind: func(context.Context, string, string, []byte) (readSession, error) {
				close(slow)
				<-fast
				return nil, ldap.NewError(49, errors.New("data 52e"))
			}},
		}, 0, nil
	}
	release, ok := a.admit("caller")
	if !ok {
		t.Fatal("admission")
	}
	decision := b.authenticate(context.Background(), a, "user", []byte("password"), release)
	if decision.code != 0 || decision.user.credential == nil {
		t.Fatal("fast positive delayed or not learned")
	}
	close(fast)
	finishBind(t, decision)
	if submitted.Load() != 1 || b.CredentialSnapshot().Entries != 0 {
		t.Fatal("late rejection left a cached credential")
	}
}

func TestCredentialStoreExactByteThresholdAndAliases(t *testing.T) {
	for _, size := range []int{1024, 1025} {
		clock := &cacheClock{}
		policy, err := normalizePasswordPolicy(config.EffectivePasswordCache{Enabled: true, MaxBytes: 1024})
		if err != nil {
			t.Fatal(err)
		}
		store := testCredentialStore(t, policy, clock.now)
		// One proven DN spelling is both submitted alias and canonical DN.
		password := bytes.Repeat([]byte("x"), size-(credentialMetadataCharge+len("id")+len("CN=user")+64))
		_, ok := store.put("id", "CN=user", "CN=user", "", password, "generation", store.revisionFor("generation"))
		if ok != (size == 1024) || store.snapshot("generation").Bytes > 1024 {
			t.Fatal("exact byte threshold not enforced", size, ok, store.snapshot("generation"))
		}
		if _, ok := store.match("unproven@example", password, "generation"); ok {
			t.Fatal("unproven alias accepted")
		}
		store.close()
	}
	if credentialAlias("\u0130") == credentialAlias("i") || credentialAlias("CN=\u0130") == credentialAlias("CN=i") {
		t.Fatal("distinct Unicode identities were merged")
	}
	if credentialAlias("\xff") == credentialAlias("\xfe") {
		t.Fatal("invalid UTF-8 name bytes were merged")
	}
	if credentialAlias("CN=\u03a3+OU=People,DC=example") != credentialAlias("ou=people+cn=\u03c2,dc=EXAMPLE") {
		t.Fatal("LDAP-equivalent DN aliases did not share invalidation")
	}
}

func TestCredentialsExpiredDirectorySnapshotRequiresLiveUserUpgrade(t *testing.T) {
	b, a, clock, submitted := credentialFixture(t)
	b.cacheTTL = 10 * time.Second
	options := cacheOptions{enabled: true, generation: 1, negativeTTL: 5 * time.Second}
	live := credentialBind(t, b, a, "user", "password")
	read, err := b.cachedRead(context.Background(), backendQuery(), live.user, nil, options)
	if err != nil {
		t.Fatal(err)
	}
	read.close()
	clock.advance(2 * time.Millisecond)
	cached := credentialBind(t, b, a, "user", "password")
	clock.advance(b.cacheTTL + time.Second)
	b.bindCandidates = func(context.Context, int) ([]bindCandidate, int, error) {
		return []bindCandidate{candidateFixture("dc1", 0, 52, submitted)}, 0, nil
	}
	if _, err := b.cachedRead(context.Background(), backendQuery(), cached.user, nil, options); err == nil {
		t.Fatal("cached password revived expired directory authorization")
	}
	if submitted.Load() != 2 {
		t.Fatal("expired directory snapshot did not require user validation")
	}
}
