package domain

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"

	"github.com/otuschhoff/adbind/pkg/ldapattr"
	"github.com/otuschhoff/adbind/pkg/ldapcache"
	"github.com/otuschhoff/adbind/pkg/persist"
)

func TestMetadataRejectsDuplicateNameSIDAndStaleHints(t *testing.T) {
	for _, sameSID := range []bool{false, true} {
		alice := posixEntry("alice", "user", "", "", "S-1-5-21-5-7-6-1001")
		other := posixEntry("other", "group", "", "", "S-1-5-21-5-7-6-2001")
		if sameSID {
			other.Attributes = append(other.Attributes[:0],
				&ldap.EntryAttribute{Name: "objectClass", Values: []string{"group"}},
				&ldap.EntryAttribute{Name: "sAMAccountName", Values: []string{"other"}},
				&ldap.EntryAttribute{Name: "objectSid", Values: []string{"S-1-5-21-5-7-6-1001"}})
		} else {
			other = ldap.NewEntry("CN=other,DC=example,DC=test", map[string][]string{
				"objectClass": {"group"}, "sAMAccountName": {"alice"}, "objectSid": {"S-1-5-21-5-7-6-2001"},
			})
		}
		d := identityDomain(t, alice, other)
		d.idx.set(idxUserSAMPrefix, "alice", alice.DN)
		d.idx.setUserSID("S-1-5-21-5-7-6-1001", alice.DN)
		if sid, kind, err := d.LookupName("alice"); sid != "" || kind != 0 || !errors.Is(err, ldapattr.ErrAmbiguousMapping) {
			t.Fatalf("first cached name/hint won: %q %d %v", sid, kind, err)
		}
		if name, kind, err := d.LookupSID("S-1-5-21-5-7-6-1001"); name != "" || kind != 0 || !errors.Is(err, ldapattr.ErrAmbiguousMapping) {
			t.Fatalf("first cached SID/hint won: %q %d %v", name, kind, err)
		}
	}
}

func TestQueryFenceAndMetadataDoNotPromoteStaleMemory(t *testing.T) {
	entry := ldap.NewEntry("DC=example,DC=test", map[string][]string{
		"objectClass": {"domainDNS"}, "objectSid": {"S-1-5-21-5-7-6"}, "netBIOSName": {"FIRST"},
	})
	d := identityDomain(t, entry)
	if _, err := d.GetNetbiosName(); err != nil {
		t.Fatal(err)
	}
	if _, err := d.GetDomainSID(); err != nil {
		t.Fatal(err)
	}
	fence := d.QueryFence()
	entry = ldap.NewEntry(entry.DN, map[string][]string{
		"objectClass": {"domainDNS"}, "objectSid": {"S-1-5-21-3-6-5"}, "netBIOSName": {"SECOND"},
	})
	if err := (ldapcache.Writer{}).SaveProjectedEntry("dc.example.test", entry, []string{"*"}); err != nil {
		t.Fatal(err)
	}
	if err := fence(); !errors.Is(err, ldapattr.ErrIdentityChanged) {
		t.Fatalf("write not fenced: %v", err)
	}
	if name, err := d.GetNetbiosName(); err != nil || name != "SECOND" {
		t.Fatalf("stale NetBIOS summary won: %q %v", name, err)
	}
	if sid, err := d.GetDomainSID(); err != nil || sid != "S-1-5-21-3-6-5" {
		t.Fatalf("stale SID summary won: %q %v", sid, err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	for _, call := range []func() error{
		func() error { _, e := d.WithContext(ctx).GetNetbiosName(); return e },
		func() error { _, e := d.WithContext(ctx).GetDomainSID(); return e },
		func() error { _, e := d.WithContext(ctx).GetComputerSID("host"); return e },
		func() error { _, _, e := d.WithContext(ctx).LookupName("alice"); return e },
		func() error { _, _, e := d.WithContext(ctx).LookupSID("S-1-5-21-5-7-6"); return e },
	} {
		if err := call(); !errors.Is(err, context.Canceled) {
			t.Fatalf("cached metadata ignored cancellation: %v", err)
		}
	}
	if err := persist.Global().SetJSON("ldap:obj:v2:example.test:cn=broken,dc=example,dc=test", "broken"); err != nil {
		t.Fatal(err)
	}
	if value, err := d.GetNetbiosName(); value != "" || !errors.Is(err, persist.ErrCorrupt) {
		t.Fatalf("memory bypassed corruption: %q %v", value, err)
	}
}

func TestStrictMemberResolutionPreservesCancellation(t *testing.T) {
	user := posixEntry("alice", "user", "1001", "2001", "S-1-5-21-5-7-6-1001")
	d := identityDomain(t, user)
	cause := errors.New("caller stopped member resolution")
	t.Run("expired at admission", func(t *testing.T) {
		ctx, cancel := context.WithDeadlineCause(t.Context(), time.Time{}, cause)
		defer cancel()
		assertMemberResolutionCanceled(t, d.WithContext(ctx), user.DN, context.DeadlineExceeded, cause)
	})
	t.Run("canceled at publication", func(t *testing.T) {
		parent, cancel := context.WithCancelCause(t.Context())
		defer cancel(nil)
		ctx := &cancellingIdentityContext{Context: parent, checks: atomic.Int64{}, cancel: func() { cancel(cause) }}
		const initialChecks = 1 << 30
		ctx.checks.Store(initialChecks)
		view := d.WithContext(ctx)
		if name, err := view.ResolveMemberName(user.DN); name != "alice" || err != nil {
			t.Fatalf("warm member resolution = %q, %v; want alice", name, err)
		}
		ctx.checks.Store(initialChecks - ctx.checks.Load())
		assertMemberResolutionCanceled(t, view, user.DN, context.Canceled, cause)
	})
}

func TestStrictMemberResolutionChecksCancellationBeforeCacheRead(t *testing.T) {
	user := posixEntry("alice", "user", "1001", "2001", "S-1-5-21-5-7-6-1001")
	d := identityDomain(t, user)
	if err := persist.Global().Close(); err != nil {
		t.Fatal(err)
	}
	cause := errors.New("caller stopped before reading member record")
	parent, cancel := context.WithCancelCause(t.Context())
	defer cancel(nil)
	ctx := &cancellingIdentityContext{Context: parent, checks: atomic.Int64{}, cancel: func() { cancel(cause) }}
	// Pass lookup admission, then cancel before touching the closed store.
	ctx.checks.Store(2)
	assertMemberResolutionCanceled(t, d.WithContext(ctx), user.DN, context.Canceled, cause)
}

func assertMemberResolutionCanceled(t *testing.T, d *Domain, dn string, status, cause error) {
	t.Helper()
	name, err := d.ResolveMemberName(dn)
	if name != "" || !errors.Is(err, status) || !errors.Is(err, cause) {
		t.Fatalf("member resolution = %q, %v; want no name and both %v and %v", name, err, status, cause)
	}
}

func TestStrictMemberResolutionRejectsHintsClassesForeignAndCorruptRecords(t *testing.T) {
	user := posixEntry("alice", "user", "1001", "2001", "S-1-5-21-5-7-6-1001")
	group := posixEntry("nested", "group", "", "2001", "S-1-5-21-5-7-6-2001")
	d := identityDomain(t, user, group)
	d.idx.setDNSAM(user.DN, "stale")
	if name, err := d.ResolveMemberName(user.DN); err != nil || name != "alice" {
		t.Fatalf("hint overrode authoritative member: %q %v", name, err)
	}
	for _, dn := range []string{group.DN, "CN=other,DC=foreign,DC=test", "malformed"} {
		if name, err := d.ResolveMemberName(dn); name != "" || !errors.Is(err, ldapattr.ErrInvalidMapping) {
			t.Fatalf("unsafe member accepted: %q %v", name, err)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := d.WithContext(ctx).ResolveMemberName(user.DN); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled member accepted: %v", err)
	}
	if err := persist.Global().SetJSON("ldap:obj:v2:example.test:cn=alice,dc=example,dc=test", "corrupt"); err != nil {
		t.Fatal(err)
	}
	if name, err := d.ResolveMemberName(user.DN); name != "" || !errors.Is(err, persist.ErrCorrupt) {
		t.Fatalf("corrupt member hidden by hint: %q %v", name, err)
	}
}
