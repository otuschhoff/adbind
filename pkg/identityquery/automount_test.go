package identityquery

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/pkg/automountmap"
	"github.com/otuschhoff/ldap/v3"
)

func automountScope() Scope {
	return Scope{
		Automount: func(context.Context) ([]automountmap.Map, error) {
			return []automountmap.Map{{Name: "auto.Home", Entries: []automountmap.Entry{
				{Key: "Alice", Information: "-fstype=nfs server:/home/Alice"}, {Key: "*", Information: "server:/home/&"},
			}}, {Name: "auto.empty"}}, nil
		},
		DatabaseCheckpoint: func(context.Context) (func(context.Context) error, error) {
			return func(context.Context) error { return nil }, nil
		},
	}
}

func TestAutomountRoutingCaseAndExactKeySemantics(t *testing.T) {
	s := databaseService(t, automountScope())
	for _, name := range []string{"auto.Home", "D0\\auto.Home", "auto.Home@d0.test"} {
		value, err := s.AutomountByName(t.Context(), name, "Alice")
		if err != nil || value != "-fstype=nfs server:/home/Alice" {
			t.Fatal(value, err)
		}
	}
	for _, lookup := range []struct{ name, key string }{
		{"auto.home", "Alice"}, {"auto.Home", "alice"}, {"auto.Home", "missing"}, {"auto.empty", "Alice"},
	} {
		if _, err := s.AutomountByName(t.Context(), lookup.name, lookup.key); CodeOf(err) != NotFound {
			t.Fatal("case folded or wildcard interpreted", lookup, err)
		}
	}
	if _, err := s.AutomountByName(t.Context(), "auto.Home", "*"); err != nil {
		t.Fatal("literal wildcard key lost", err)
	}
	for _, key := range []string{"", "bad\x00", "bad\nkey"} {
		if _, err := s.AutomountByName(t.Context(), "auto.Home", key); CodeOf(err) != InvalidRequest {
			t.Fatal(key, err)
		}
	}
	if _, err := s.AutomountByName(t.Context(), "unknown\\auto.Home", "Alice"); CodeOf(err) != InvalidRequest {
		t.Fatal(err)
	}
	if _, err := databaseService(t, automountScope(), automountScope()).AutomountByName(t.Context(), "auto.Home", "Alice"); CodeOf(err) != Ambiguous {
		t.Fatal("cross-domain first-picked", err)
	}
	if _, err := databaseService(t, automountScope(), Scope{}).AutomountByName(t.Context(), "auto.Home", "Alice"); CodeOf(err) != Unsupported {
		t.Fatal("unconfigured scope certified uniqueness", err)
	}
}

func TestAutomountFailuresCannotBecomeAbsence(t *testing.T) {
	for cause, want := range map[error]Code{
		errors.New("offline"): Unavailable, automountmap.ErrInvalid: InvalidMapping, automountmap.ErrTooLarge: TooLarge,
		ldap.NewError(ldap.LDAPResultNoSuchObject, errors.New("missing base")):  Unavailable,
		&Error{Code: NotFound, Cause: errors.New("uncertified source absence")}: Unavailable,
	} {
		t.Run(string(want)+"-"+cause.Error(), func(t *testing.T) {
			scope := automountScope()
			scope.Automount = func(context.Context) ([]automountmap.Map, error) { return nil, cause }
			_, err := databaseService(t, scope).AutomountByName(t.Context(), "auto.Home", "Alice")
			if CodeOf(err) != want || !errors.Is(err, cause) {
				t.Fatal(err)
			}
		})
	}
	scope := automountScope()
	scope.Automount = func(context.Context) ([]automountmap.Map, error) {
		return []automountmap.Map{{Name: "auto.Home", Entries: []automountmap.Entry{{Key: "a", Information: `"unclosed`}}}}, nil
	}
	if _, err := databaseService(t, scope).AutomountByName(t.Context(), "auto.Home", "a"); CodeOf(err) != InvalidMapping {
		t.Fatal("corrupt DTO accepted", err)
	}
	s := databaseService(t, automountScope())
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := s.AutomountByName(ctx, "auto.Home", "Alice"); CodeOf(err) != Cancelled {
		t.Fatal(err)
	}
	if _, err := databaseService(t, Scope{}).AutomountByName(ctx, "auto.Home", "Alice"); CodeOf(err) != Cancelled {
		t.Fatal("disabled provider concealed cancellation", err)
	}
	s.Retire()
	if _, err := s.AutomountByName(t.Context(), "auto.Home", "Alice"); CodeOf(err) != Busy {
		t.Fatal(err)
	}
}

func TestAutomountIndexedDetachedLeaseOwnership(t *testing.T) {
	scope := automountScope()
	checks := 0
	stale := false
	scope.DatabaseCheckpoint = func(context.Context) (func(context.Context) error, error) {
		return func(context.Context) error {
			checks++
			if stale {
				return failure(Busy, errors.New("source changed"))
			}
			return nil
		}, nil
	}
	s := databaseService(t, scope)
	before := s.EnumerationUsage()
	encode := func(entry automountmap.Entry) ([]byte, error) { return []byte(entry.Key), nil }
	e, err := s.EnumerateAutomount(t.Context(), "auto.Home", encode)
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	for _, index := range []uint32{1, 0, 1, 0} {
		records, err := e.PageAt(t.Context(), s, index, 1, 1024)
		if err != nil || len(records) != 1 || string(records[0].Data) != []string{"*", "Alice"}[index] {
			t.Fatal(index, records, err)
		}
		records[0].Data[0] = 'x'
	}
	if checks < 10 {
		t.Fatal("source was not revalidated", checks)
	}
	for _, index := range []uint32{2, ^uint32(0)} {
		if _, err := e.PageAt(t.Context(), s, index, 1, 1024); CodeOf(err) != EnumerationEnd {
			t.Fatal("out-of-range client index not EOF", index, err)
		}
	}
	stale = true
	if _, err := e.PageAt(t.Context(), s, 0, 1, 1024); CodeOf(err) != Busy {
		t.Fatal("stale inventory served", err)
	}
	e.Close()
	if got := s.EnumerationUsage(); got != before {
		t.Fatal("lease counters leaked", before, got)
	}
}

func TestAutomountLeaseExpiryRetirementBoundsAndAmbiguousDirectKey(t *testing.T) {
	encode := func(entry automountmap.Entry) ([]byte, error) { return []byte(entry.Information), nil }
	for _, mode := range []string{"expiry", "retirement", "packet", "generation"} {
		t.Run(mode, func(t *testing.T) {
			s := databaseService(t, automountScope())
			e, err := s.EnumerateAutomount(t.Context(), "auto.Home", encode)
			if err != nil {
				t.Fatal(err)
			}
			defer e.Close()
			owner := s
			want := Busy
			switch mode {
			case "expiry":
				e.expires = time.Now().Add(-time.Second)
			case "retirement":
				s.Retire()
			case "generation":
				owner = databaseService(t, automountScope())
			case "packet":
				want = TooLarge
			}
			if _, err := e.PageAt(t.Context(), owner, 0, 1, 1); CodeOf(err) != want {
				t.Fatal(err)
			}
		})
	}
	scope := automountScope()
	scope.Automount = func(context.Context) ([]automountmap.Map, error) {
		return []automountmap.Map{{Name: "auto.master", Entries: []automountmap.Entry{{Key: "/-", Information: "auto.one"}, {Key: "/-", Information: "auto.two"}}}}, nil
	}
	if _, err := databaseService(t, scope).AutomountByName(t.Context(), "auto.master", "/-"); CodeOf(err) != Ambiguous {
		t.Fatal("repeated direct key first-picked", err)
	}
	for _, mode := range []string{"encoder", "checkpoint", "nil-check", "empty"} {
		t.Run(fmt.Sprint(mode), func(t *testing.T) {
			scope := automountScope()
			enc := encode
			want := InvalidRequest
			switch mode {
			case "encoder":
				enc = nil
			case "checkpoint":
				scope.DatabaseCheckpoint = nil
				want = Unsupported
			case "nil-check":
				scope.DatabaseCheckpoint = func(context.Context) (func(context.Context) error, error) { return nil, nil }
				want = Unavailable
			case "empty":
				want = Found
			}
			s := databaseService(t, scope)
			e, err := s.EnumerateAutomount(t.Context(), "auto.empty", enc)
			if CodeOf(err) != want {
				t.Fatal(e, err)
			}
			if e != nil {
				defer e.Close()
				if _, err := e.PageAt(t.Context(), s, 0, 1, 1024); CodeOf(err) != EnumerationEnd {
					t.Fatal("empty map not EOF", err)
				}
			}
		})
	}
}
