package domain

import (
	"context"
	"errors"
	"slices"
	"sync/atomic"
	"testing"

	"github.com/go-ldap/ldap/v3"
)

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
