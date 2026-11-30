package domain

import (
	"context"
	"errors"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/pkg/ldapcache"
)

func identityResult[T any](value T, err error) (any, error) { return value, err }

func TestCachedIdentityCancellation(t *testing.T) {
	user := posixEntry("alice", "user", "1001", "2001", "S-1-5-21-5-7-6-1001")
	group := posixEntry("devs", "group", "", "2001", "S-1-5-21-5-7-6-2001")
	d := identityDomain(t, user, group)
	d.idx.setUserSID("S-1-5-21-5-7-6-1001", user.DN)
	d.idx.set(idxUserSAMPrefix, "alice", user.DN)
	lookups := []struct {
		name string
		run  func(*Domain) (any, error)
	}{
		{"user", func(d *Domain) (any, error) { return identityResult(d.GetUser("alice")) }},
		{"group", func(d *Domain) (any, error) { return identityResult(d.GetGroup("devs")) }},
		{"uid", func(d *Domain) (any, error) { return identityResult(d.GetUserByUID(1001)) }},
		{"gid", func(d *Domain) (any, error) { return identityResult(d.GetGroupByGID(2001)) }},
		{"user-sid", func(d *Domain) (any, error) { return identityResult(d.GetUserBySID("S-1-5-21-5-7-6-1001")) }},
		{"sid-uid", func(d *Domain) (any, error) { return identityResult(d.SIDToUID("S-1-5-21-5-7-6-1001")) }},
		{"sid-gid", func(d *Domain) (any, error) { return identityResult(d.SIDToGID("S-1-5-21-5-7-6-2001")) }},
		{"uid-sid", func(d *Domain) (any, error) { return identityResult(d.UIDToSID(1001)) }},
		{"gid-sid", func(d *Domain) (any, error) { return identityResult(d.GIDToSID(2001)) }},
		{"dn-uid", func(d *Domain) (any, error) { return identityResult(d.GetUIDByDN(user.DN)) }},
		{"dn-primary-gid", func(d *Domain) (any, error) { return identityResult(d.GetGIDByDN(user.DN)) }},
		{"dn-group-gid", func(d *Domain) (any, error) { return identityResult(d.GetGIDByDN(group.DN)) }},
		{"membership", func(d *Domain) (any, error) { return identityResult(d.GetUserGroups("alice")) }},
		{"inventory-users", func(d *Domain) (any, error) { return identityResult(d.ListUsers()) }},
		{"inventory-groups", func(d *Domain) (any, error) { return identityResult(d.ListGroups()) }},
		{"posix-users", func(d *Domain) (any, error) { return identityResult(d.ListPOSIXUsers()) }},
		{"posix-groups", func(d *Domain) (any, error) { return identityResult(d.ListPOSIXGroups()) }},
		{"timed-user", func(d *Domain) (any, error) { v, _, e := d.GetUserTimed("alice"); return v, e }},
		{"timed-group", func(d *Domain) (any, error) { v, _, e := d.GetGroupTimed("devs"); return v, e }},
		{"timed-uid", func(d *Domain) (any, error) { v, _, e := d.GetUserByUIDTimed(1001); return v, e }},
		{"timed-gid", func(d *Domain) (any, error) { v, _, e := d.GetGroupByGIDTimed(2001); return v, e }},
		{"timed-membership", func(d *Domain) (any, error) { v, _, e := d.GetUserGroupsTimed("alice"); return v, e }},
		{"timed-users", func(d *Domain) (any, error) { v, _, e := d.ListUsersTimed(); return v, e }},
		{"timed-groups", func(d *Domain) (any, error) { v, _, e := d.ListGroupsTimed(); return v, e }},
		{"lookup-name", func(d *Domain) (any, error) {
			v, kind, err := d.LookupName("alice")
			return struct {
				Name string
				Kind int
			}{v, kind}, err
		}},
		{"lookup-sid", func(d *Domain) (any, error) {
			v, kind, err := d.LookupSID("S-1-5-21-5-7-6-1001")
			return struct {
				Name string
				Kind int
			}{v, kind}, err
		}},
	}

	for _, cause := range []error{context.Canceled, context.DeadlineExceeded} {
		ctx, cancel := context.WithCancel(t.Context())
		if errors.Is(cause, context.DeadlineExceeded) {
			cancel()
			ctx, cancel = context.WithDeadline(t.Context(), time.Unix(1, 0))
		}
		cancel()
		for _, lookup := range lookups {
			t.Run(cause.Error()+"/"+lookup.name, func(t *testing.T) {
				value, err := lookup.run(d.WithContext(ctx))
				if !errors.Is(err, cause) || (value != nil && !reflect.ValueOf(value).IsZero()) {
					t.Fatalf("cancelled lookup returned payload=%v error=%v", value, err)
				}
			})
		}
	}
}

func TestCachedScanStopsAfterCancellation(t *testing.T) {
	d := identityDomain(t,
		posixEntry("alice", "user", "1001", "2001", "S-1-5-21-5-7-6-1001"),
		posixEntry("bob", "user", "1002", "2001", "S-1-5-21-5-7-6-1002"),
	)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	calls := 0
	err := d.WithContext(ctx).iterateCachedObjects(func(ldapcache.ObjectRecord) error {
		calls++
		cancel()
		return nil
	})
	if !errors.Is(err, context.Canceled) || calls != 1 {
		t.Fatalf("scan ignored cancellation: callbacks=%d error=%v", calls, err)
	}
}

type cancellingIdentityContext struct {
	context.Context
	checks atomic.Int64
	cancel context.CancelFunc
}

func (ctx *cancellingIdentityContext) Err() error {
	if ctx.checks.Add(-1) == 0 {
		ctx.cancel()
	}
	return ctx.Context.Err()
}

func TestExplicitIdentityContextControlsCachedScan(t *testing.T) {
	d := identityDomain(t, posixEntry("alice", "user", "1001", "2001", "S-1-5-21-5-7-6-1001"))
	parent, cancel := context.WithCancel(t.Context())
	defer cancel()
	ctx := &cancellingIdentityContext{Context: parent, cancel: cancel}
	ctx.checks.Store(4)
	user, err := d.GetUserContext(ctx, "alice")
	if user != nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("explicit context lost during cached scan: user=%v error=%v", user, err)
	}
	user, err = d.WithContext(ctx).GetUserContext(t.Context(), "alice")
	if user == nil || user.UID != 1001 || err != nil {
		t.Fatalf("explicit valid context did not override the cancelled view: %v %v", user, err)
	}
}

type waitingIdentityContext struct {
	context.Context
	entered chan struct{}
	once    sync.Once
}

func (ctx *waitingIdentityContext) Done() <-chan struct{} {
	ctx.once.Do(func() { close(ctx.entered) })
	return ctx.Context.Done()
}

func TestQueryCheckpointCaptureCancellation(t *testing.T) {
	cause := errors.New("caller stopped checkpoint capture")
	t.Run("expired before capture", func(t *testing.T) {
		d := identityDomain(t)
		ctx, cancel := context.WithDeadlineCause(t.Context(), time.Time{}, cause)
		defer cancel()
		assertCheckpointCaptureCanceled(ctx, t, d, cause)
		if got := d.IdentityCapacity().Builds; got != 0 {
			t.Fatalf("expired capture started %d builds", got)
		}
	})
	t.Run("canceled during scan", func(t *testing.T) {
		d := identityDomain(
			t,
			posixEntry("alice", "user", "1001", "2001", "S-1-5-21-5-7-6-1001"),
			posixEntry("bob", "user", "1002", "2001", "S-1-5-21-5-7-6-1002"),
		)
		parent, cancel := context.WithCancelCause(t.Context())
		defer cancel(nil)
		ctx := &cancellingIdentityContext{Context: parent, checks: atomic.Int64{}, cancel: func() { cancel(cause) }}
		// Interrupt the first cache scan, after the caller has claimed the build.
		ctx.checks.Store(6)
		assertCheckpointCaptureCanceled(ctx, t, d, cause)
		if stats := d.IdentityCapacity(); stats.Builds != 1 || stats.Records != 0 || stats.Keys != 0 {
			t.Fatalf("interrupted build published a snapshot: %+v", stats)
		}
		check, err := d.QueryCheckpoint(t.Context())
		if err != nil {
			t.Fatalf("fresh capture after interruption: %v", err)
		}
		if err := check(t.Context()); err != nil {
			t.Fatalf("rebuilt checkpoint did not validate: %v", err)
		}
		if stats := d.IdentityCapacity(); stats.Builds != 2 || stats.Records != 2 {
			t.Fatalf("fresh capture did not rebuild the complete snapshot: %+v", stats)
		}
	})
}

func assertCheckpointCaptureCanceled(ctx context.Context, t *testing.T, d *Domain, cause error) {
	t.Helper()
	check, err := d.QueryCheckpoint(ctx)
	if check != nil || !errors.Is(err, ctx.Err()) || !errors.Is(err, cause) {
		t.Errorf("capture returned check=%t, err=%v; want status %v and cause %v", check != nil, err, ctx.Err(), cause)
	}
}

func TestQueryCheckpointCaptureCancelsWhileWaiting(t *testing.T) {
	d := identityDomain(t)
	// Reserve the builder slot without blocking in a real store transaction.
	building := make(chan struct{})
	d.identities.building = building
	cause := errors.New("caller stopped waiting for checkpoint")
	parent, cancel := context.WithCancelCause(t.Context())
	ctx := &waitingIdentityContext{Context: parent, entered: make(chan struct{}), once: sync.Once{}}
	exited := make(chan struct{})
	t.Cleanup(func() {
		cancel(nil)
		d.identities.mu.Lock()
		if d.identities.building == building {
			close(building)
			d.identities.building = nil
		}
		d.identities.mu.Unlock()
		<-exited
	})
	go func() {
		defer close(exited)
		assertCheckpointCaptureCanceled(ctx, t, d, cause)
	}()
	select {
	case <-ctx.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("capture did not wait for the reserved builder")
	}
	cancel(cause)
	select {
	case <-exited:
	case <-time.After(5 * time.Second):
		t.Fatal("canceled capture did not leave the builder wait")
	}
	d.identities.mu.Lock()
	unchanged := d.identities.building == building && d.identities.builds == 0
	d.identities.mu.Unlock()
	if !unchanged {
		t.Fatal("canceled waiter took ownership of the build")
	}
}

func TestQueryCheckpointCaptureCancellationAtPublication(t *testing.T) {
	d := identityDomain(t, posixEntry("alice", "user", "1001", "2001", "S-1-5-21-5-7-6-1001"))
	cause := errors.New("caller stopped snapshot publication")
	parent, cancel := context.WithCancelCause(t.Context())
	defer cancel(nil)
	ctx := &cancellingIdentityContext{Context: parent, checks: atomic.Int64{}, cancel: func() { cancel(cause) }}
	const initialChecks = 1 << 30
	ctx.checks.Store(initialChecks)
	if _, err := d.buildIdentitySnapshot(ctx, d.identityStore()); err != nil {
		t.Fatal(err)
	}
	scanChecks := initialChecks - ctx.checks.Load()
	// The coordinator checks twice before the scan and once before publishing.
	ctx.checks.Store(scanChecks + 3)
	assertCheckpointCaptureCanceled(ctx, t, d, cause)
	if stats := d.IdentityCapacity(); stats.Builds != 1 || stats.Records != 0 || stats.Keys != 0 {
		t.Fatalf("canceled publication left a snapshot: %+v", stats)
	}
}

func TestGroupEnumerationWarmWaitIsCancellable(t *testing.T) {
	d := identityDomain(t)
	gate := make(chan struct{}, 1)
	gate <- struct{}{}
	d.listGroupsWarmGate = gate
	parent, cancel := context.WithCancel(t.Context())
	defer cancel()
	ctx := &waitingIdentityContext{Context: parent, entered: make(chan struct{})}
	done := make(chan error, 1)
	go func() { _, _, err := d.WithContext(ctx).ensureListGroupsIndexFresh(); done <- err }()
	select {
	case <-ctx.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("group refresh did not reach the occupied gate")
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("cancelled request blocked behind another group refresh")
	}
	<-gate
	if _, _, err := d.ensureListGroupsIndexFresh(); err != nil {
		t.Fatal(err)
	}
}

func TestPOSIXPointReadPreservesCancellationCause(t *testing.T) {
	const username, groupName = "alice", "devs"
	d := identityDomain(
		t,
		posixEntry(username, "user", "1001", "2001", "S-1-5-21-5-7-6-1001"),
		posixEntry(groupName, "group", "", "2001", "S-1-5-21-5-7-6-2001"),
	)
	for _, lookup := range []struct {
		name string
		run  func(*Domain) (any, error)
	}{
		{name: "login name", run: func(d *Domain) (any, error) { return identityResult(d.GetUser(username)) }},
		{name: "group name", run: func(d *Domain) (any, error) { return identityResult(d.GetGroup(groupName)) }},
		{name: "unix uid", run: func(d *Domain) (any, error) { return identityResult(d.GetUserByUID(1001)) }},
		{name: "unix gid", run: func(d *Domain) (any, error) { return identityResult(d.GetGroupByGID(2001)) }},
		{name: "sid mapping", run: func(d *Domain) (any, error) {
			return identityResult(d.SIDToUID("S-1-5-21-5-7-6-1001"))
		}},
	} {
		t.Run(lookup.name, func(t *testing.T) {
			t.Run("expired at entry", func(t *testing.T) {
				cause := errors.New("point read deadline expired")
				ctx, cancel := context.WithDeadlineCause(t.Context(), time.Time{}, cause)
				defer cancel()
				assertCanceledPOSIXPointRead(t, d.WithContext(ctx), lookup.run, context.DeadlineExceeded, cause)
			})
			t.Run("canceled at return", func(t *testing.T) {
				checkPOSIXPointReadCancellationAtReturn(t, d, lookup.run)
			})
		})
	}
}

func checkPOSIXPointReadCancellationAtReturn(t *testing.T, d *Domain, run func(*Domain) (any, error)) {
	t.Helper()
	if _, err := run(d); err != nil {
		t.Fatal(err)
	}
	cause := errors.New("caller stopped point read")
	parent, cancel := context.WithCancelCause(t.Context())
	defer cancel(nil)
	ctx := &cancellingIdentityContext{Context: parent, checks: atomic.Int64{}, cancel: func() { cancel(cause) }}
	const initialChecks = 1 << 30
	ctx.checks.Store(initialChecks)
	view := d.WithContext(ctx)
	got, err := run(view)
	if err != nil || got == nil || reflect.ValueOf(got).IsZero() {
		t.Fatalf("warm point read = %v, %v; want a cached identity", got, err)
	}
	ctx.checks.Store(initialChecks - ctx.checks.Load())
	assertCanceledPOSIXPointRead(t, view, run, context.Canceled, cause)
}

func assertCanceledPOSIXPointRead(
	t *testing.T,
	d *Domain,
	run func(*Domain) (any, error),
	status, cause error,
) {
	t.Helper()
	got, err := run(d)
	hasResult := got != nil && !reflect.ValueOf(got).IsZero()
	if hasResult || !errors.Is(err, status) || !errors.Is(err, cause) {
		t.Fatalf("point read = %v, %v; want no result and both %v and %v", got, err, status, cause)
	}
}

func TestCanceledPOSIXCacheMissDoesNotPermitFallback(t *testing.T) {
	d := identityDomain(t)
	cause := errors.New("caller stopped during cache miss")
	parent, cancel := context.WithCancelCause(t.Context())
	defer cancel(nil)
	ctx := &cancellingIdentityContext{Context: parent, checks: atomic.Int64{}, cancel: func() { cancel(cause) }}
	const initialChecks = 1 << 30
	ctx.checks.Store(initialChecks)
	view := d.WithContext(ctx)
	if _, err := d.identitySnapshot(t.Context()); err != nil {
		t.Fatal(err)
	}
	const class, attribute, missing = "user", "sAMAccountName", "missing"
	if got, found, err := view.cachedMappedEntry(class, attribute, missing); got != nil || found || err != nil {
		t.Fatalf("live cache miss = %v, %t, %v; want fallback permitted", got, found, err)
	}
	ctx.checks.Store(initialChecks - ctx.checks.Load())
	got, found, err := view.cachedMappedEntry(class, attribute, missing)
	matchesCancellation := errors.Is(err, context.Canceled) && errors.Is(err, cause)
	if got != nil || !found || !matchesCancellation {
		t.Fatalf("canceled cache miss = %v, %t, %v; want fallback blocked with status and cause", got, found, err)
	}
}

func TestCachedIdentityCancellationAtLastCheckpoint(t *testing.T) {
	user := posixEntry("alice", "user", "1001", "2001", "S-1-5-21-5-7-6-1001")
	group := posixEntry("devs", "group", "", "2001", "S-1-5-21-5-7-6-2001")
	d := identityDomain(t, user, group)
	d.idx.setUserSID("S-1-5-21-5-7-6-1001", user.DN)
	d.idx.set(idxUserSAMPrefix, "alice", user.DN)
	for _, lookup := range []struct {
		name string
		run  func(*Domain) (any, error)
	}{
		{"user", func(d *Domain) (any, error) { return identityResult(d.GetUser("alice")) }},
		{"group", func(d *Domain) (any, error) { return identityResult(d.GetGroup("devs")) }},
		{"uid", func(d *Domain) (any, error) { return identityResult(d.GetUserByUID(1001)) }},
		{"gid", func(d *Domain) (any, error) { return identityResult(d.GetGroupByGID(2001)) }},
		{"sid-uid", func(d *Domain) (any, error) { return identityResult(d.SIDToUID("S-1-5-21-5-7-6-1001")) }},
		{"sid-gid", func(d *Domain) (any, error) { return identityResult(d.SIDToGID("S-1-5-21-5-7-6-2001")) }},
		{"uid-sid", func(d *Domain) (any, error) { return identityResult(d.UIDToSID(1001)) }},
		{"gid-sid", func(d *Domain) (any, error) { return identityResult(d.GIDToSID(2001)) }},
		{"dn-uid", func(d *Domain) (any, error) { return identityResult(d.GetUIDByDN(user.DN)) }},
		{"dn-primary-gid", func(d *Domain) (any, error) { return identityResult(d.GetGIDByDN(user.DN)) }},
		{"posix-users", func(d *Domain) (any, error) { return identityResult(d.ListPOSIXUsers()) }},
		{"posix-groups", func(d *Domain) (any, error) { return identityResult(d.ListPOSIXGroups()) }},
	} {
		for _, cold := range []bool{false, true} {
			state := "warm"
			if cold {
				state = "cold"
			}
			t.Run(lookup.name+"/"+state, func(t *testing.T) {
				if _, err := lookup.run(d); err != nil {
					t.Fatal(err)
				}
				if cold {
					d.LDAPCacheState().InvalidateQueries()
				}
				const initialChecks = 1 << 30
				parent, cancel := context.WithCancel(t.Context())
				defer cancel()
				ctx := &cancellingIdentityContext{Context: parent, cancel: cancel}
				ctx.checks.Store(initialChecks)
				value, err := lookup.run(d.WithContext(ctx))
				if err != nil || value == nil || reflect.ValueOf(value).IsZero() {
					t.Fatalf("valid context control failed: %v %v", value, err)
				}
				total := initialChecks - ctx.checks.Load()
				ctx.checks.Store(total)
				if cold {
					d.LDAPCacheState().InvalidateQueries()
				}
				value, err = lookup.run(d.WithContext(ctx))
				if !errors.Is(err, context.Canceled) || (value != nil && !reflect.ValueOf(value).IsZero()) {
					t.Fatalf("last checkpoint ignored cancellation: value=%v error=%v checks=%d", value, err, total)
				}
			})
		}
	}
}

func TestDNNameResolutionHonorsCancellation(t *testing.T) {
	user := posixEntry("alice", "user", "1001", "2001", "S-1-5-21-5-7-6-1001")
	d := identityDomain(t, user)
	if name := d.GetSAMAccountNameByDN(user.DN); name != "alice" {
		t.Fatalf("valid DN lookup = %q", name)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if name := d.WithContext(ctx).GetSAMAccountNameByDN(user.DN); name != "" {
		t.Fatalf("cancelled DN lookup returned %q", name)
	}
}
