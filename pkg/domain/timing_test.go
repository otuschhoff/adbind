package domain

import (
	"context"
	"errors"
	"slices"
	"sync/atomic"
	"testing"

	"github.com/otuschhoff/adbind/pkg/ldapattr"
	"github.com/otuschhoff/ldap/v3"
)

func TestCachedUserGroupsValidatesGroupType(t *testing.T) {
	const username = "alice"
	const groupType = "groupType"
	for _, tt := range []struct {
		name   string
		attr   string
		values []string
		want   error
		gids   []uint32
	}{
		{name: "malformed type", attr: groupType, values: []string{"bad-type"}, want: ldapattr.ErrInvalidMapping, gids: nil},
		{name: "overflow", attr: groupType, values: []string{"4294967296"}, want: ldapattr.ErrInvalidMapping, gids: nil},
		{
			name: "multiple values", attr: groupType, values: []string{"2147483650", "2"},
			want: ldapattr.ErrAmbiguousMapping, gids: nil,
		},
		{
			name: "ranged type", attr: groupType + ";range=0-0", values: []string{"2147483650"},
			want: ldapattr.ErrInvalidMapping, gids: nil,
		},
		{name: "missing type", attr: "", values: nil, want: nil, gids: []uint32{}},
		{name: "distribution group", attr: groupType, values: []string{"2"}, want: nil, gids: []uint32{}},
		{name: "signed security", attr: groupType, values: []string{"-2147483646"}, want: nil, gids: []uint32{2001}},
		{name: "unsigned security", attr: groupType, values: []string{"2147483650"}, want: nil, gids: []uint32{2001}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			user := posixEntry(username, "user", "1001", "2001", "S-1-5-21-5-7-6-1001")
			group := posixEntry("devs", "group", "", "2001", "S-1-5-21-5-7-6-2001")
			user.Attributes = append(user.Attributes, ldap.NewEntryAttribute("memberOf", []string{group.DN}))
			if tt.attr != "" {
				group.Attributes = append(group.Attributes, ldap.NewEntryAttribute(tt.attr, tt.values))
			}
			d := identityDomain(t, user, group)
			gids, dur, err := d.GetUserGroupsTimed(username)
			if dur.LDAP != 0 {
				t.Errorf("LDAP duration = %v; want cache-only result", dur.LDAP)
			}
			sameGIDs := (gids == nil) == (tt.gids == nil) && slices.Equal(gids, tt.gids)
			if !sameGIDs || !errors.Is(err, tt.want) {
				t.Fatalf("GIDs = %#v, error = %v; want %#v, %v", gids, err, tt.gids, tt.want)
			}
			if err != nil {
				assertMappingErrorAttribute(t, err, groupType)
			}
		})
	}
}

func assertMappingErrorAttribute(t *testing.T, err error, attribute string) {
	t.Helper()
	mapping, ok := errors.AsType[*ldapattr.MappingError](err)
	if !ok || mapping.Attribute != attribute {
		t.Errorf("error = %v; want %s mapping error", err, attribute)
	}
}

func TestCachedUserGroupsPreservesGroupTypeValueCount(t *testing.T) {
	const username = "alice"
	const groupType = "groupType"
	const securityType = "2147483650"
	const gid = 2001
	for _, tt := range []struct {
		name  string
		first []string
		last  []string
		want  error
		gids  []uint32
	}{
		{
			name: "both descriptions have values", first: []string{securityType}, last: []string{"2"},
			want: ldapattr.ErrAmbiguousMapping, gids: nil,
		},
		{name: "last description is empty", first: []string{securityType}, last: nil, want: nil, gids: []uint32{gid}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			user := posixEntry(username, "user", "1001", "2001", "S-1-5-21-5-7-6-1001")
			group := posixEntry("devs", "group", "", "2001", "S-1-5-21-5-7-6-2001")
			user.Attributes = append(user.Attributes, ldap.NewEntryAttribute("memberOf", []string{group.DN}))
			group.Attributes = append(group.Attributes,
				ldap.NewEntryAttribute(groupType, tt.first),
				ldap.NewEntryAttribute("GROUPTYPE", tt.last),
			)
			d := identityDomain(t, user, group)
			gids, dur, err := d.GetUserGroupsTimed(username)
			if dur.LDAP != 0 {
				t.Errorf("LDAP duration = %v; want cache-only result", dur.LDAP)
			}
			if !slices.Equal(gids, tt.gids) || (tt.gids == nil && gids != nil) || !errors.Is(err, tt.want) {
				t.Fatalf("GIDs = %#v, error = %v; want %#v, %v", gids, err, tt.gids, tt.want)
			}
			if err != nil {
				assertMappingErrorAttribute(t, err, groupType)
			}
		})
	}
}

func TestCachedUserGroupsRejectsRangedGID(t *testing.T) {
	const username = "alice"
	const groupType = "groupType"
	const gidNumber = "gidNumber"
	for _, tt := range []struct {
		name      string
		gid       string
		groupType string
	}{
		{name: "range without plain GID", gid: "", groupType: "2147483650"},
		{name: "range with plain GID", gid: "2002", groupType: "2147483650"},
		{name: "range on distribution group", gid: "2002", groupType: "2"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			user := posixEntry(username, "user", "1001", "2001", "S-1-5-21-5-7-6-1001")
			valid := posixEntry("devs", "group", "", "2001", "S-1-5-21-5-7-6-2001")
			group := posixEntry("ops", "group", "", tt.gid, "S-1-5-21-5-7-6-2002")
			if tt.gid == "" {
				group.Attributes = slices.DeleteFunc(group.Attributes, func(attr *ldap.EntryAttribute) bool {
					return attr.Name == gidNumber
				})
			}
			user.Attributes = append(user.Attributes, ldap.NewEntryAttribute("memberOf", []string{valid.DN, group.DN}))
			valid.Attributes = append(valid.Attributes, ldap.NewEntryAttribute(groupType, []string{"2147483650"}))
			group.Attributes = append(group.Attributes,
				ldap.NewEntryAttribute(groupType, []string{tt.groupType}),
				ldap.NewEntryAttribute(gidNumber+";range=0-0", []string{"2002"}),
			)
			d := identityDomain(t, user, valid, group)
			gids, dur, err := d.GetUserGroupsTimed(username)
			if dur.LDAP != 0 {
				t.Errorf("LDAP duration = %v; want cache-only result", dur.LDAP)
			}
			if gids != nil || !errors.Is(err, ldapattr.ErrInvalidMapping) {
				t.Fatalf("GIDs = %v, error = %v; want nil GIDs and invalid mapping", gids, err)
			}
			assertMappingErrorAttribute(t, err, gidNumber)
		})
	}
}

func TestLegacyUserGroupsCancellation(t *testing.T) {
	const username = "alice"
	user := posixEntry(username, "user", "1001", "2001", "S-1-5-21-5-7-6-1001")
	group := posixEntry("devs", "group", "", "2001", "S-1-5-21-5-7-6-2001")
	user.Attributes = append(user.Attributes, ldap.NewEntryAttribute("memberOf", []string{group.DN}))
	group.Attributes = append(group.Attributes, ldap.NewEntryAttribute("groupType", []string{"2147483650"}))
	d := identityDomain(t, user, group)
	if gids, err := d.GetUserGroups(username); err != nil || !slices.Equal(gids, []uint32{2001}) {
		t.Fatalf("warm-up membership = %v, %v; want [2001]", gids, err)
	}

	assertLegacyMembershipPublicationCanceled(t, d, username)
}

func TestLegacyUserGroupsCanceledMemberRecordMiss(t *testing.T) {
	const username = "alice"
	user := posixEntry(username, "user", "1001", "2001", "S-1-5-21-5-7-6-1001")
	membership := ldap.NewEntryAttribute("memberOf", []string{"CN=missing,DC=example,DC=test"})
	user.Attributes = append(user.Attributes, membership)
	d := identityDomain(t, user)
	if gids, found, err := d.cachedUserGroups(username); gids != nil || found || err != nil {
		t.Fatalf("warm-up cache miss = %v, %t, %v", gids, found, err)
	}

	cause := errors.New("caller stopped during member record read")
	parent, cancel := context.WithCancelCause(t.Context())
	defer cancel(nil)
	ctx := &cancellingIdentityContext{
		Context: parent,
		checks:  atomic.Int64{},
		cancel:  func() { cancel(cause) },
	}
	const initialChecks = 1 << 30
	ctx.checks.Store(initialChecks)
	view := d.WithContext(ctx)
	if users, err := view.cachedIdentityEntries("user", "sAMAccountName", username); len(users) != 1 || err != nil {
		t.Fatalf("cached user lookup = %v, %v; want one user", users, err)
	}
	// Allow the identity lookup and store admission; cancel at the
	// store's post-read check, before the miss can admit fallback.
	ctx.checks.Store(initialChecks - ctx.checks.Load() + 2)
	gids, found, err := view.cachedUserGroups(username)
	if gids != nil || !found || !errors.Is(err, context.Canceled) || !errors.Is(err, cause) {
		t.Fatalf("canceled member record miss = %v, %t, %v; want terminal cancellation with caller cause", gids, found, err)
	}
}

func TestCachedUserGroupsRejectsInvalidMemberDN(t *testing.T) {
	const memberOf = "memberOf"
	for _, tt := range []struct {
		name string
		dn   string
	}{
		{name: "empty member DN", dn: ""},
		{name: "malformed member DN", dn: "not-an-rdn"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			const username = "alice"
			user := posixEntry(username, "user", "1001", "2001", "S-1-5-21-5-7-6-1001")
			user.Attributes = append(user.Attributes, ldap.NewEntryAttribute(memberOf, []string{
				"CN=uncached,DC=example,DC=test", tt.dn,
			}))
			d := identityDomain(t, user)
			gids, found, err := d.cachedUserGroups(username)
			if gids != nil || !found || !errors.Is(err, ldapattr.ErrInvalidMapping) {
				t.Fatalf("cached membership = %v, %t, %v; want terminal invalid mapping", gids, found, err)
			}
			gids, dur, err := d.GetUserGroupsTimed(username)
			if gids != nil || dur.LDAP != 0 || !errors.Is(err, ldapattr.ErrInvalidMapping) {
				t.Fatalf("membership = %v, %v, %v; want invalid mapping without LDAP fallback", gids, dur, err)
			}
			assertMappingErrorAttribute(t, err, memberOf)
		})
	}
}

func TestCachedUserGroupsDeduplicatesReferencesToSameRecord(t *testing.T) {
	const username = "alice"
	user := posixEntry(username, "user", "1001", "2001", "S-1-5-21-5-7-6-1001")
	group := posixEntry("devs", "group", "", "2001", "S-1-5-21-5-7-6-2001")
	user.Attributes = append(user.Attributes, ldap.NewEntryAttribute("memberOf", []string{group.DN, " " + group.DN}))
	group.Attributes = append(group.Attributes, ldap.NewEntryAttribute("groupType", []string{"2147483650"}))
	d := identityDomain(t, user, group)
	gids, dur, err := d.GetUserGroupsTimed(username)
	if !slices.Equal(gids, []uint32{2001}) || dur.LDAP != 0 || err != nil {
		t.Fatalf("membership = %v, %v, %v; want one GID and no LDAP fallback", gids, dur, err)
	}
}

func TestCachedUserGroupsRejectsMismatchedRecordDN(t *testing.T) {
	const username = "alice"
	const memberOf = "memberOf"
	user := posixEntry(username, "user", "1001", "2001", "S-1-5-21-5-7-6-1001")
	group := posixEntry("i", "group", "", "2001", "S-1-5-21-5-7-6-2001")
	// Lowercasing the cache key collapses these two DNs, but EqualFold does not.
	memberDN := "CN=\u0130,DC=example,DC=test"
	user.Attributes = append(user.Attributes, ldap.NewEntryAttribute(memberOf, []string{memberDN}))
	group.Attributes = append(group.Attributes, ldap.NewEntryAttribute("groupType", []string{"2147483650"}))
	d := identityDomain(t, user, group)
	gids, dur, err := d.GetUserGroupsTimed(username)
	if gids != nil || dur.LDAP != 0 || !errors.Is(err, ldapattr.ErrInvalidMapping) {
		t.Fatalf("membership = %v, %v, %v; want invalid mapping without LDAP fallback", gids, dur, err)
	}
	assertMappingErrorAttribute(t, err, memberOf)
}

func TestCachedUserGroupsRejectsDistinctGroupsSharingGID(t *testing.T) {
	const username = "alice"
	const groupType = "groupType"
	user := posixEntry(username, "user", "1001", "2001", "S-1-5-21-5-7-6-1001")
	devs := posixEntry("devs", "group", "", "2001", "S-1-5-21-5-7-6-2001")
	ops := posixEntry("ops", "group", "", "2001", "S-1-5-21-5-7-6-2002")
	for _, group := range []*ldap.Entry{devs, ops} {
		group.Attributes = append(group.Attributes, ldap.NewEntryAttribute(groupType, []string{"2147483650"}))
	}
	user.Attributes = append(user.Attributes, ldap.NewEntryAttribute("memberOf", []string{devs.DN, ops.DN}))
	d := identityDomain(t, user, devs, ops)
	gids, dur, err := d.GetUserGroupsTimed(username)
	if gids != nil || dur.LDAP != 0 || !errors.Is(err, ldapattr.ErrAmbiguousMapping) {
		t.Fatalf("membership = %v, %v, %v; want ambiguity without LDAP fallback", gids, dur, err)
	}
	assertMappingErrorAttribute(t, err, "gidNumber")
}

func assertLegacyMembershipPublicationCanceled(t *testing.T, d *Domain, username string) {
	t.Helper()
	cause := errors.New("caller stopped legacy membership lookup")
	parent, cancel := context.WithCancelCause(t.Context())
	defer cancel(nil)
	ctx := &cancellingIdentityContext{
		Context: parent,
		checks:  atomic.Int64{},
		cancel:  func() { cancel(cause) },
	}
	const initialChecks = 1 << 30
	ctx.checks.Store(initialChecks)
	view := d.WithContext(ctx)
	gids, _, err := view.GetUserGroupsTimed(username)
	if err != nil || !slices.Equal(gids, []uint32{2001}) {
		t.Fatalf("cached membership = %v, %v; want [2001]", gids, err)
	}
	ctx.checks.Store(initialChecks - ctx.checks.Load())
	gids, err = view.GetUserGroups(username)
	if gids != nil || !errors.Is(err, context.Canceled) || !errors.Is(err, cause) {
		t.Fatalf("cached membership = %v, %v; want nil gids and cancellation with caller cause", gids, err)
	}
}
