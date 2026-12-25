package identityquery_test

import (
	"bytes"
	"context"
	"errors"
	"reflect"
	"testing"
	"testing/synctest"
	"time"

	"github.com/otuschhoff/adbind/internal/querytest"
	"github.com/otuschhoff/adbind/pkg/identityquery"
	"github.com/otuschhoff/adbind/pkg/ldapattr"
)

func userEncoder() identityquery.EnumerationEncoder {
	return identityquery.EnumerationEncoder{User: func(_ context.Context, user *ldapattr.UserInfo) (identityquery.EnumerationRecord, error) {
		return identityquery.EnumerationRecord{Data: []byte(user.Username)}, nil
	}}
}

func TestEnumerationIndependentResetPageEndAndEOF(t *testing.T) {
	service, backend := querytest.New(t)
	before := service.EnumerationUsage()
	first, second := new(identityquery.EnumerationSession), new(identityquery.EnumerationSession)
	defer first.Close()
	defer second.Close()
	next := func(session *identityquery.EnumerationSession, count uint32) ([]string, error) {
		t.Helper()
		records, err := session.Next(t.Context(), service, userEncoder(), count, 100)
		var names []string
		for _, record := range records {
			names = append(names, string(record.Data))
		}
		return names, err
	}
	for _, session := range []*identityquery.EnumerationSession{first, second} {
		if names, err := next(session, 1); err != nil || !reflect.DeepEqual(names, []string{"alice"}) {
			t.Fatal(names, err)
		}
	}
	if names, err := next(first, 99); err != nil || !reflect.DeepEqual(names, []string{"bob"}) {
		t.Fatal(names, err)
	}
	for range 2 {
		if names, err := next(first, 1); names != nil || identityquery.CodeOf(err) != identityquery.EnumerationEnd {
			t.Fatal(names, err)
		}
	}
	if err := first.Reset(t.Context(), service, userEncoder()); err != nil {
		t.Fatal(err)
	}
	if names, err := next(first, 1); err != nil || !reflect.DeepEqual(names, []string{"alice"}) {
		t.Fatal(names, err)
	}
	if names, err := next(second, 1); err != nil || !reflect.DeepEqual(names, []string{"bob"}) {
		t.Fatal(names, err)
	}
	first.Close()
	second.Close()
	if got := service.EnumerationUsage(); got != before {
		t.Fatal("leases leaked", got, before)
	}
	backend.Users = nil
	empty, err := service.Enumerate(t.Context(), userEncoder())
	if err != nil {
		t.Fatal(err)
	}
	defer empty.Close()
	if rows, err := empty.Page(t.Context(), service, 1, 100); rows != nil || identityquery.CodeOf(err) != identityquery.EnumerationEnd {
		t.Fatal("empty complete inventory", rows, err)
	}
}

func TestEnumerationSourceGenerationCancellationAndBudgets(t *testing.T) {
	for _, scenario := range []string{"write", "generation", "cancel", "page-too-small", "zero-page", "bytes", "records", "encoder-error"} {
		t.Run(scenario, func(t *testing.T) {
			service, backend := querytest.New(t)
			encoder := userEncoder()
			switch scenario {
			case "bytes":
				encoder.User = func(context.Context, *ldapattr.UserInfo) (identityquery.EnumerationRecord, error) {
					return identityquery.EnumerationRecord{Data: bytes.Repeat([]byte{1}, identityquery.EnumerationMaxBytes)}, nil
				}
			case "records":
				base := *backend.Users[0]
				backend.Users = make([]*ldapattr.UserInfo, identityquery.EnumerationMaxRecords+1)
				for i := range backend.Users {
					user := base
					user.Username = "account" + time.Duration(i).String()
					user.UID = 20001 + uint32(i)
					backend.Users[i] = &user
				}
			case "encoder-error":
				encoder.User = func(context.Context, *ldapattr.UserInfo) (identityquery.EnumerationRecord, error) {
					return identityquery.EnumerationRecord{}, errors.New("encode failure")
				}
			}
			lease, err := service.Enumerate(t.Context(), encoder)
			if scenario == "bytes" || scenario == "records" || scenario == "encoder-error" {
				if lease != nil || err == nil {
					t.Fatal("partial/oversized snapshot published", lease, err)
				}
				if scenario != "encoder-error" && identityquery.CodeOf(err) != identityquery.TooLarge {
					t.Fatal(err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			defer lease.Close()
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			count, budget, want := uint32(1), 100, identityquery.Busy
			switch scenario {
			case "write":
				backend.Revision.Add(1)
			case "generation":
				service, _ = querytest.New(t)
			case "cancel":
				cancel()
				want = identityquery.Cancelled
			case "page-too-small":
				budget = 1
				want = identityquery.TooLarge
			case "zero-page":
				count = 0
				want = identityquery.InvalidRequest
			}
			if rows, err := lease.Page(ctx, service, count, budget); rows != nil || identityquery.CodeOf(err) != want {
				t.Fatal(rows, err, want)
			}
			if scenario != "zero-page" && lease.AccountedBytes() != 0 {
				t.Fatal("failed lease retained bytes")
			}
		})
	}
}

func TestEnumerationExpiryAndRetirementReleaseWithoutClientIO(t *testing.T) {
	for _, retire := range []bool{false, true} {
		t.Run(map[bool]string{false: "expiry", true: "retirement"}[retire], func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				service, _ := querytest.New(t)
				lease, err := service.Enumerate(t.Context(), userEncoder())
				if err != nil {
					t.Fatal(err)
				}
				defer lease.Close()
				if retire {
					service.Retire()
					synctest.Wait()
				} else {
					time.Sleep(identityquery.EnumerationTTL + time.Nanosecond)
				}
				if lease.AccountedBytes() != 0 {
					t.Fatal("idle lease did not drain")
				}
				if _, err := lease.Page(t.Context(), service, 1, 100); identityquery.CodeOf(err) != identityquery.Busy {
					t.Fatal(err)
				}
			})
		})
	}
}

func TestEnumerationAccountingSharesGenerationsAndIsolatesRuntimes(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		var runtime identityquery.EnumerationAccounting
		first, _ := querytest.NewWithEnumeration(t, &runtime)
		second, _ := querytest.NewWithEnumeration(t, &runtime)
		independent, _ := querytest.New(t)
		firstLease, err := first.Enumerate(t.Context(), userEncoder())
		if err != nil {
			t.Fatal(err)
		}
		defer firstLease.Close()
		secondLease, err := second.Enumerate(t.Context(), userEncoder())
		if err != nil {
			t.Fatal(err)
		}
		defer secondLease.Close()
		want := identityquery.EnumerationStats{Leases: 2, Bytes: int64(firstLease.AccountedBytes() + secondLease.AccountedBytes())}
		if got := runtime.Usage(); got != want || independent.EnumerationUsage() != (identityquery.EnumerationStats{}) {
			t.Fatalf("shared usage = %+v, independent = %+v, want %+v and zero", got, independent.EnumerationUsage(), want)
		}
		first.Retire()
		synctest.Wait()
		want = identityquery.EnumerationStats{Leases: 1, Bytes: int64(secondLease.AccountedBytes())}
		if got := second.EnumerationUsage(); got != want {
			t.Fatalf("usage after retirement = %+v, want %+v", got, want)
		}
		secondLease.Close()
		secondLease.Close()
		if got := runtime.Usage(); got != (identityquery.EnumerationStats{}) {
			t.Fatalf("usage after close = %+v, want zero", got)
		}
	})
}

func TestEnumerationNeverResumesInvalidatedCursor(t *testing.T) {
	service, backend := querytest.New(t)
	var session identityquery.EnumerationSession
	defer session.Close()
	if err := session.Reset(t.Context(), service, userEncoder()); err != nil {
		t.Fatal(err)
	}
	backend.Revision.Add(1)
	for range 2 {
		if rows, err := session.Next(t.Context(), service, userEncoder(), 1, 100); rows != nil || identityquery.CodeOf(err) != identityquery.Busy {
			t.Fatal(rows, err)
		}
	}
	if err := session.Reset(t.Context(), service, userEncoder()); err != nil {
		t.Fatal(err)
	}
	if rows, err := session.Next(t.Context(), service, userEncoder(), 1, 100); err != nil || string(rows[0].Data) != "alice" {
		t.Fatal(rows, err)
	}
}

func TestEnumerationSourceAbsenceAndInvalidOwnershipAreNotEOF(t *testing.T) {
	for _, scenario := range []string{"missing-base", "foreign-domain", "child-domain", "invalid-utf8", "retire-during-build"} {
		t.Run(scenario, func(t *testing.T) {
			service, backend := querytest.New(t)
			encoder := userEncoder()
			want := identityquery.InvalidMapping
			switch scenario {
			case "missing-base":
				backend.Fail = ldapattr.ErrIdentityNotFound
				want = identityquery.Unavailable
			case "foreign-domain":
				backend.Users[0].DN = "CN=alice,DC=foreign,DC=test"
			case "child-domain":
				backend.Users[0].DN = "CN=alice,DC=child,DC=example,DC=test"
			case "invalid-utf8":
				backend.Users[0].DN = "CN=alice\xff,DC=example,DC=test"
			case "retire-during-build":
				want = identityquery.Busy
				encoder.User = func(context.Context, *ldapattr.UserInfo) (identityquery.EnumerationRecord, error) {
					service.Retire()
					return identityquery.EnumerationRecord{Data: []byte("row")}, nil
				}
			}
			if lease, err := service.Enumerate(t.Context(), encoder); lease != nil || identityquery.CodeOf(err) != want {
				t.Fatal("invalid complete inventory", lease, err, want)
			}
		})
	}
}

func TestEnumerationRowsCannotMutateTheSnapshot(t *testing.T) {
	service, _ := querytest.New(t)
	scratch := []byte("record")
	encoder := userEncoder()
	encoder.User = func(context.Context, *ldapattr.UserInfo) (identityquery.EnumerationRecord, error) {
		return identityquery.EnumerationRecord{Data: scratch}, nil
	}
	lease, err := service.Enumerate(t.Context(), encoder)
	if err != nil {
		t.Fatal(err)
	}
	defer lease.Close()
	scratch[0] = 'x'
	rows, err := lease.Page(t.Context(), service, 1, 100)
	if err != nil || string(rows[0].Data) != "record" {
		t.Fatal("encoder retained mutable snapshot", rows, err)
	}
	rows[0].Data[0] = 'y'
	rows, err = lease.Page(t.Context(), service, 1, 100)
	if err != nil || string(rows[0].Data) != "record" {
		t.Fatal("page changed retained snapshot", rows, err)
	}
}

func TestEnumerationMultiDomainNamesAndNumericCollisions(t *testing.T) {
	for _, collide := range []bool{false, true} {
		t.Run(map[bool]string{false: "qualified", true: "collision"}[collide], func(t *testing.T) {
			_, first := querytest.New(t)
			_, second := querytest.New(t)
			for _, user := range first.Users {
				user.SID = ""
			}
			for _, group := range first.Groups {
				group.SID = ""
				group.Members = nil
			}
			for _, user := range second.Users {
				user.SID = ""
				user.DN = "CN=" + user.Username + ",DC=other,DC=test"
				if !collide {
					user.UID += 10000
				}
				user.GID += 10000
			}
			for _, group := range second.Groups {
				group.SID, group.Members = "", nil
				group.DN = "CN=" + group.Name + ",DC=other,DC=test"
				group.GID += 10000
			}
			scope := func(domain string, backend *querytest.Backend) identityquery.Scope {
				return identityquery.Scope{DNSName: domain, Open: func(ctx context.Context) (identityquery.Backend, func() error) {
					backendCopy := *backend
					backendCopy.Context = ctx
					return &backendCopy, func() error { return ctx.Err() }
				}, Checkpoint: func(context.Context) (func(context.Context) error, error) {
					return func(ctx context.Context) error { return ctx.Err() }, nil
				}}
			}
			service, err := identityquery.New([]identityquery.Scope{scope("example.test", first), scope("other.test", second)})
			if err != nil {
				t.Fatal(err)
			}
			encoder := userEncoder()
			encoder.User = func(_ context.Context, user *ldapattr.UserInfo) (identityquery.EnumerationRecord, error) {
				return identityquery.EnumerationRecord{Data: []byte(user.Username + "@" + user.Domain)}, nil
			}
			lease, err := service.Enumerate(t.Context(), encoder)
			if collide {
				if lease != nil || identityquery.CodeOf(err) != identityquery.Ambiguous {
					t.Fatal(lease, err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			defer lease.Close()
			rows, err := lease.Page(t.Context(), service, 100, 1000)
			if err != nil || len(rows) != 4 || string(rows[0].Data) != "alice@example.test" || string(rows[2].Data) != "alice@other.test" {
				t.Fatal(rows, err)
			}
		})
	}
}

func TestZeroValueEnumerationPageAndMidEncodeCancellation(t *testing.T) {
	service, _ := querytest.New(t)

	var zeroLease identityquery.Enumeration
	var zeroService identityquery.Service
	if rows, err := zeroLease.Page(t.Context(), &zeroService, 1, 100); rows != nil || identityquery.CodeOf(err) != identityquery.Busy {
		t.Fatalf("zero lease + zero service Page = %v, %v; want Busy", rows, err)
	}
	if rows, err := zeroLease.PageAt(t.Context(), &zeroService, 0, 1, 100); rows != nil || identityquery.CodeOf(err) != identityquery.Busy {
		t.Fatalf("zero lease + zero service PageAt = %v, %v; want Busy", rows, err)
	}
	if rows, err := zeroLease.Page(t.Context(), service, 1, 100); rows != nil || identityquery.CodeOf(err) != identityquery.Busy {
		t.Fatalf("zero lease + live service Page = %v, %v; want Busy", rows, err)
	}

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	encoded := 0
	encoder := identityquery.EnumerationEncoder{
		User: func(_ context.Context, user *ldapattr.UserInfo) (identityquery.EnumerationRecord, error) {
			encoded++
			cancel()
			return identityquery.EnumerationRecord{Data: []byte(user.Username)}, nil
		},
	}
	lease, err := service.Enumerate(ctx, encoder)
	if lease != nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("mid-encode cancellation = %v, %v; want context.Canceled", lease, err)
	}
	if encoded != 1 {
		t.Fatalf("encoded %d users after cancellation, want 1", encoded)
	}
}
