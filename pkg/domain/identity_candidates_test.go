package domain

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	bolterrors "go.etcd.io/bbolt/errors"

	"github.com/otuschhoff/adbind/pkg/ldapattr"
	"github.com/otuschhoff/adbind/pkg/ldapcache"
	"github.com/otuschhoff/adbind/pkg/persist"
)

func TestCachedIdentityCandidatesPreserveCancellation(t *testing.T) {
	for _, tc := range []struct {
		name        string
		useScan     bool
		cancelAtEnd bool
	}{
		{name: "indexed record read", useScan: false, cancelAtEnd: false},
		{name: "indexed publication", useScan: false, cancelAtEnd: true},
		{name: "scan fallback", useScan: true, cancelAtEnd: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			testCachedCandidateCancellation(t, tc.useScan, tc.cancelAtEnd)
		})
	}
}

func testCachedCandidateCancellation(t *testing.T, useScan, cancelAtEnd bool) {
	t.Helper()
	const (
		name      = "alice"
		class     = "user"
		attribute = "sAMAccountName"
	)
	entry := posixEntry(name, class, "1001", "2001", "S-1-5-21-5-7-6-1001")
	d := identityDomain(t, entry, posixEntry("bob", class, "1002", "2001", "S-1-5-21-5-7-6-1002"))
	if useScan {
		useCandidateScan(t, d.LDAPCacheState())
	}
	snapshot, err := d.identitySnapshot(t.Context())
	if err != nil || snapshot == nil || snapshot.overBudget != useScan {
		t.Fatalf("warm snapshot did not select expected lookup path: %v", err)
	}
	cause := errors.New("caller stopped candidate lookup")
	parent, cancel := context.WithCancelCause(t.Context())
	defer cancel(nil)
	ctx := &cancellingIdentityContext{Context: parent, checks: atomic.Int64{}, cancel: func() { cancel(cause) }}
	const initialChecks = 1 << 30
	ctx.checks.Store(initialChecks)
	view := d.WithContext(ctx)
	got, err := view.cachedIdentityEntries(class, attribute, name)
	if err != nil || len(got) != 1 || got[0].DN != entry.DN {
		t.Fatalf("live lookup returned %v, err=%v; want only %q", got, err, entry.DN)
	}
	// Target the point read's final context check, or the end of lookup.
	checks := initialChecks - ctx.checks.Load()
	if !cancelAtEnd {
		checks--
	}
	ctx.checks.Store(checks)
	got, err = view.cachedIdentityEntries(class, attribute, name)
	assertCandidateCancellation(t, got == nil, err, cause)
}

func assertCandidateCancellation(t *testing.T, noCandidates bool, err, cause error) {
	t.Helper()
	if !noCandidates || !errors.Is(err, context.Canceled) || !errors.Is(err, cause) {
		t.Fatalf("canceled lookup: candidates=%t, err=%v; want no candidates and both status and cause", !noCandidates, err)
	}
}

func useCandidateScan(t *testing.T, state *ldapcache.State) {
	t.Helper()
	scan := state.CurrentPolicy()
	scan.MaxBytes = 4096
	scan.MaxRecordBytes = 1024
	if err := state.ConfigurePolicy(scan); err != nil {
		t.Fatal(err)
	}
}

func TestIdentityStoreContextCausePreservesIndependentError(t *testing.T) {
	ctx, cancel := context.WithCancelCause(t.Context())
	cause := errors.New("caller stopped during storage failure")
	cancel(cause)
	err := withIdentityStoreContextCause(ctx, persist.ErrCorrupt)
	if !errors.Is(err, persist.ErrCorrupt) || errors.Is(err, context.Canceled) || errors.Is(err, cause) {
		t.Fatalf("independent storage error was changed: %v", err)
	}
}

func TestIdentityCandidatesPreserveWarmDuplicateChecks(t *testing.T) {
	for _, attribute := range []string{"sAMAccountName", "uidNumber", "objectSid"} {
		t.Run(attribute, func(t *testing.T) {
			alice := posixEntry("alice", "user", "1001", "2001", "S-1-5-21-5-7-6-1001")
			d := identityDomain(t, alice)
			if user, err := d.GetUser("alice"); err != nil || user == nil {
				t.Fatalf("warm control: %v %v", user, err)
			}
			bob := posixEntry("bob", "user", "1002", "2001", "S-1-5-21-5-7-6-1002")
			for _, attr := range bob.Attributes {
				if strings.EqualFold(attr.Name, attribute) {
					attr.Values = []string{alice.GetAttributeValue(attribute)}
				}
			}
			if err := d.cfg.CacheWriter.SaveProjectedEntry("fixture.invalid", bob, []string{"*"}); err != nil {
				t.Fatal(err)
			}
			if user, err := d.GetUser("alice"); user != nil || !errors.Is(err, ldapattr.ErrAmbiguousMapping) {
				t.Fatalf("warm %s duplicate hidden: %v %v", attribute, user, err)
			}
			if err := d.cfg.CacheWriter.DeleteRecord(bob.DN); err != nil {
				t.Fatal(err)
			}
			if user, err := d.GetUser("alice"); user == nil || err != nil {
				t.Fatalf("deletion did not recover: %v %v", user, err)
			}
		})
	}
}

func TestIdentityCandidatesFenceRawWritesAndClosedStore(t *testing.T) {
	d := identityDomain(t, posixEntry("alice", "user", "1001", "2001", "S-1-5-21-5-7-6-1001"))
	if entry, found, err := d.cachedMappedEntry("user", "sAMAccountName", "missing"); entry != nil || found || err != nil {
		t.Fatalf("negative control: %v %t %v", entry, found, err)
	}
	record, found, err := d.LDAPCacheState().LoadObjectRecordByDN("CN=alice,DC=example,DC=test")
	if err != nil || !found {
		t.Fatal(err)
	}
	revision := d.LDAPCacheState().QueryRevision()
	record.Attributes["samaccountname"] = []string{"missing"}
	key := "ldap:obj:v2:example.test:" + strings.ToLower(record.DN)
	if err := d.identityStore().SetCBORWithExpiry(key, record, record.ExpiresAt); err != nil {
		t.Fatal(err)
	}
	if d.LDAPCacheState().QueryRevision() != revision {
		t.Fatal("raw-write control unexpectedly used query invalidation")
	}
	if entry, found, err := d.cachedMappedEntry("user", "sAMAccountName", "missing"); entry == nil || !found || err != nil {
		t.Fatalf("raw commit concealed by negative cache: %v %t %v", entry, found, err)
	}
	entered, release := make(chan struct{}), make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- d.identityStore().Update(func(*persist.Transaction) error {
			close(entered)
			<-release
			return nil
		})
	}()
	<-entered
	for _, name := range []string{"missing", "absent"} {
		if entry, _, err := d.cachedMappedEntry("user", "sAMAccountName", name); entry != nil || !errors.Is(err, ldapattr.ErrInvalidMapping) {
			t.Errorf("in-flight write was not fenced: %v %v", entry, err)
		}
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if err := d.identityStore().Close(); err != nil {
		t.Fatal(err)
	}

	for _, name := range []string{"missing", "absent"} {
		if entry, _, err := d.cachedMappedEntry("user", "sAMAccountName", name); entry != nil || !errors.Is(err, bolterrors.ErrDatabaseNotOpen) {
			t.Fatalf("closed store served %q: %v %v", name, entry, err)
		}
	}
}

func TestIdentityCandidatesWarmCapacityIsRevisionBounded(t *testing.T) {
	d := capacityDomain(t, 1000)
	for i := 0; i < 8; i++ {
		if _, err := d.GetUser("user000000"); err != nil {
			t.Fatal(err)
		}
		if _, err := d.GetUserByUID(100000); err != nil {
			t.Fatal(err)
		}
		if _, err := d.GetGroupByGID(200001); err != nil {
			t.Fatal(err)
		}
		if _, err := d.GetUserBySID("S-1-5-21-5-7-6-100000"); err != nil {
			t.Fatal(err)
		}
	}
	stats := d.IdentityCapacity()
	if stats.Builds != 1 || stats.Records != 502 || stats.ScanFallbacks != 0 || stats.AccountedBytes > d.LDAPCacheState().CurrentPolicy().MaxBytes/4 {
		t.Fatalf("warm lookups rescanned or exceeded capacity: %+v", stats)
	}
}

type pausingCandidateContext struct {
	context.Context
	checks           atomic.Int32
	entered, release chan struct{}
}

func (c *pausingCandidateContext) Err() error {
	if c.checks.Add(1) == 4 {
		close(c.entered)
		select {
		case <-c.release:
		case <-c.Done():
		}
	}
	return c.Context.Err()
}

func candidateBarrier(ctx context.Context) *pausingCandidateContext {
	return &pausingCandidateContext{Context: ctx, entered: make(chan struct{}), release: make(chan struct{})}
}

func TestIdentityCandidatesFenceMutationDuringBuild(t *testing.T) {
	d := identityDomain(t, posixEntry("alice", "user", "1001", "2001", "S-1-5-21-5-7-6-1001"))
	ctx := candidateBarrier(t.Context())
	done := make(chan error, 1)
	go func() {
		_, _, err := d.WithContext(ctx).cachedMappedEntry("user", "sAMAccountName", "alice")
		done <- err
	}()
	<-ctx.entered
	err := d.cfg.CacheWriter.SaveProjectedEntry("fixture.invalid", posixEntry("bob", "user", "1001", "2001", "S-1-5-21-5-7-6-1002"), []string{"*"})
	close(ctx.release)
	if err != nil {
		t.Fatal(err)
	}
	if err := <-done; !errors.Is(err, ldapattr.ErrInvalidMapping) {
		t.Fatalf("mixed-generation build served: %v", err)
	}
	if _, err := d.GetUser("alice"); !errors.Is(err, ldapattr.ErrAmbiguousMapping) {
		t.Fatalf("committed duplicate hidden: %v", err)
	}
}

func TestIdentityCandidatesCoalesceAndCancelWaiters(t *testing.T) {
	for _, cancelBuilder := range []bool{false, true} {
		t.Run(map[bool]string{false: "cancel-waiter", true: "cancel-builder"}[cancelBuilder], func(t *testing.T) {
			d := identityDomain(t, posixEntry("alice", "user", "1001", "2001", "S-1-5-21-5-7-6-1001"))
			parent, cancel := context.WithCancel(t.Context())
			defer cancel()
			builder := candidateBarrier(parent)
			built := make(chan error, 1)
			go func() {
				_, _, err := d.WithContext(builder).cachedMappedEntry("user", "sAMAccountName", "alice")
				built <- err
			}()
			<-builder.entered
			parentWait, cancelWait := context.WithCancel(t.Context())
			defer cancelWait()
			waiter := &waitingIdentityContext{Context: parentWait, entered: make(chan struct{})}
			waited := make(chan error, 1)
			go func() {
				_, _, err := d.WithContext(waiter).cachedMappedEntry("user", "sAMAccountName", "alice")
				waited <- err
			}()
			<-waiter.entered
			if cancelBuilder {
				cancel()
				if err := <-built; !errors.Is(err, context.Canceled) {
					t.Fatalf("builder cancellation: %v", err)
				}
				if err := <-waited; err != nil {
					t.Fatalf("valid waiter poisoned: %v", err)
				}
				return
			}
			cancelWait()
			if err := <-waited; !errors.Is(err, context.Canceled) {
				t.Fatalf("waiter cancellation: %v", err)
			}
			close(builder.release)
			if err := <-built; err != nil {
				t.Fatal(err)
			}
			if got := d.IdentityCapacity().Builds; got != 1 {
				t.Fatalf("builds=%d", got)
			}
		})
	}
}

func TestIdentityCandidatesExpiryAndBoundedFallback(t *testing.T) {
	d := identityDomain(t, posixEntry("alice", "user", "1001", "2001", "S-1-5-21-5-7-6-1001"))
	record, _, err := d.LDAPCacheState().LoadObjectRecordByDN("CN=alice,DC=example,DC=test")
	if err != nil {
		t.Fatal(err)
	}
	record.AttributeExpiry["objectclass"] = time.Now().Add(time.Minute)
	if err := d.identityStore().SetCBORWithExpiry("ldap:obj:v2:example.test:"+strings.ToLower(record.DN), record, record.ExpiresAt); err != nil {
		t.Fatal(err)
	}
	if entry, found, err := d.cachedMappedEntry("user", "sAMAccountName", "alice"); entry == nil || !found || err != nil {
		t.Fatalf("expiry control: %v %t %v", entry, found, err)
	}
	snapshot := d.identities.snapshot
	expiry := record.AttributeExpiry["objectclass"]
	if !snapshot.expires.Equal(expiry) || !snapshot.valid(d.identityStore(), d.LDAPCacheState(), expiry.Add(-time.Nanosecond)) || snapshot.valid(d.identityStore(), d.LDAPCacheState(), expiry) {
		t.Fatal("candidate expiry does not enforce the earliest attribute boundary")
	}
	record.AttributeExpiry["objectclass"] = time.Now().Add(-time.Second)
	if err := d.identityStore().SetCBORWithExpiry("ldap:obj:v2:example.test:"+strings.ToLower(record.DN), record, record.ExpiresAt); err != nil {
		t.Fatal(err)
	}
	if entry, found, err := d.cachedMappedEntry("user", "sAMAccountName", "alice"); entry != nil || found || err != nil {
		t.Fatalf("expired class retained by candidates: %v %t %v", entry, found, err)
	}
	if err := d.cfg.CacheWriter.SaveProjectedEntry("fixture.invalid", posixEntry("alice", "user", "1001", "2001", "S-1-5-21-5-7-6-1001"), []string{"*"}); err != nil {
		t.Fatal(err)
	}
	if err := d.cfg.CacheWriter.SaveProjectedEntry("fixture.invalid", posixEntry("bob", "user", "1002", "2001", "S-1-5-21-5-7-6-1002"), []string{"*"}); err != nil {
		t.Fatal(err)
	}
	policy := d.LDAPCacheState().CurrentPolicy()
	for _, maxEntries := range []int{1, 2} {
		if err := d.LDAPCacheState().ConfigurePolicy(ldapcache.Policy{TTL: policy.TTL, MaxEntries: maxEntries, MaxBytes: 4096, MaxRecordBytes: 1024}); err != nil {
			t.Fatal(err)
		}
		if user, err := d.GetUser("alice"); err != nil || user == nil {
			t.Fatalf("bounded fallback lost valid answer: %v %v", user, err)
		}
		stats := d.IdentityCapacity()
		if stats.AccountedBytes != 0 || stats.Records != 0 || stats.ScanFallbacks == 0 {
			t.Fatalf("partial or unbounded index: %+v", stats)
		}
	}
}

func TestIdentityCandidatesUnicodeAndDomainIsolation(t *testing.T) {
	d := identityDomain(t,
		posixEntry("ſam", "user", "1001", "2001", "S-1-5-21-5-7-6-1001"),
		posixEntry("ı", "user", "1002", "2001", "S-1-5-21-5-7-6-1002"))
	if user, err := d.GetUser("SAM"); user == nil || user.UID != 1001 || err != nil {
		t.Fatalf("EqualFold equivalence lost: %v %v", user, err)
	}
	if entry, found, err := d.cachedMappedEntry("user", "sAMAccountName", "I"); entry != nil || found || err != nil {
		t.Fatalf("non-equivalent Unicode name collision: %v %t %v", entry, found, err)
	}
	if err := d.identityStore().SetCBOR("ldap:obj:v2:other.test:invalid", "foreign corrupt payload"); err != nil {
		t.Fatal(err)
	}
	if user, err := d.GetUser("SAM"); user == nil || err != nil {
		t.Fatalf("foreign namespace poisoned lookup: %v %v", user, err)
	}
}

func TestIdentityRebuildDoesNotPublishAfterScopedCorruption(t *testing.T) {
	d := identityDomain(t, posixEntry("alice", "user", "1001", "2001", "S-1-5-21-5-7-6-1001"))
	store := d.identityStore()
	const badKey = "ldap:obj:v2:example.test:zz"
	if err := store.SetCBOR(badKey, map[string]string{"dn": "not-a-dn"}); err != nil {
		t.Fatal(err)
	}
	entry, found, err := d.cachedMappedEntry("user", "sAMAccountName", "alice")
	if entry != nil || found || !errors.Is(err, persist.ErrCorrupt) {
		t.Fatalf("corrupt rebuild exposed a result: entry=%v found=%t err=%v", entry, found, err)
	}
	if stats := d.IdentityCapacity(); stats.Records != 0 {
		t.Fatalf("corrupt rebuild published a partial index: %+v", stats)
	}
	if err := store.Delete(badKey); err != nil {
		t.Fatal(err)
	}
	if entry, found, err := d.cachedMappedEntry("user", "sAMAccountName", "alice"); entry == nil || !found || err != nil {
		t.Fatalf("rebuild did not recover: entry=%v found=%t err=%v", entry, found, err)
	}
}

func TestIdentityCandidatesConcurrentRefresh(t *testing.T) {
	d := capacityDomain(t, 1000)
	var workers sync.WaitGroup
	stop := make(chan struct{})
	for i := 0; i < 4; i++ {
		workers.Go(func() {
			for {
				select {
				case <-stop:
					return
				default:
				}
				entry, found, err := d.cachedMappedEntry("user", "sAMAccountName", "user000000")
				if errors.Is(err, ldapattr.ErrInvalidMapping) || errors.Is(err, ldapattr.ErrAmbiguousMapping) {
					continue
				}
				if err != nil || !found || entry == nil || entry.GetAttributeValue("sAMAccountName") != "user000000" {
					t.Errorf("mixed refresh answer: %v %t %v", entry, found, err)
					return
				}
			}
		})
	}
	for i := 0; i < 8; i++ {
		duplicate := posixEntry("duplicate", "user", "100000", "200000", "S-1-5-21-5-7-6-9000000")
		if err := d.cfg.CacheWriter.SaveProjectedEntry("fixture.invalid", duplicate, []string{"*"}); err != nil {
			t.Error(err)
			break
		}
		if entry, _, err := d.cachedMappedEntry("user", "sAMAccountName", "user000000"); entry != nil || !errors.Is(err, ldapattr.ErrAmbiguousMapping) {
			t.Errorf("committed duplicate served under refresh: %v %v", entry, err)
		}
		if err := d.cfg.CacheWriter.DeleteRecord(duplicate.DN); err != nil {
			t.Error(err)
			break
		}
	}
	close(stop)
	workers.Wait()
	if entry, found, err := d.cachedMappedEntry("user", "sAMAccountName", "user000000"); entry == nil || !found || err != nil {
		t.Fatalf("settled refresh did not recover: %v %t %v", entry, found, err)
	}
}

func BenchmarkIdentityCandidateRetention(b *testing.B) {
	for _, count := range []int{1000, 10000, 100000} {
		if !b.Run(fmt.Sprint(count), func(b *testing.B) {
			d := capacityDomain(b, count)
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				d.LDAPCacheState().InvalidateQueries()
				if entry, found, err := d.cachedMappedEntry("user", "sAMAccountName", "user000000"); entry == nil || !found || err != nil {
					b.Fatalf("capacity fixture: %v %t %v", entry, found, err)
				}
			}
			b.StopTimer()
			stats := d.IdentityCapacity()
			if stats.Records != count/2+2 || stats.AccountedBytes > d.LDAPCacheState().CurrentPolicy().MaxBytes/identityCandidateBudgetShare || stats.ScanFallbacks != 0 {
				b.Fatalf("candidate capacity not met: %+v", stats)
			}
			b.ReportMetric(float64(stats.AccountedBytes), "index-bytes")
			b.ReportMetric(float64(stats.Records), "indexed-records")
		}) {
			b.FailNow()
		}
	}
}
