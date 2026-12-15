package identityquery

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/otuschhoff/adbind/pkg/directoryquery"
	"github.com/otuschhoff/adbind/pkg/sudorules"
	"github.com/otuschhoff/ldap/v3"
)

func sudoRule(name, user string) sudorules.Rule {
	return sudorules.Rule{Name: name, Attributes: []sudorules.Attribute{{Name: "sudoUser", Values: []string{user}}, {Name: "sudoHost", Values: []string{"ALL"}}, {Name: "sudoCommand", Values: []string{"/bin/id"}}}}
}

func sudoService(t *testing.T, change func(*Scope, *memoryBackend)) *Service {
	t.Helper()
	backend := fixtureBackend()
	scope := Scope{
		DNSName: "a.test", Aliases: []string{"A"},
		Sudo: func(context.Context) ([]sudorules.Rule, error) {
			return []sudorules.Rule{
				sudoRule("user", "alice"), sudoRule("other", "bob"), sudoRule("group", "%ops"),
				{Name: "defaults", Attributes: []sudorules.Attribute{{Name: "sudoOption", Values: []string{"authenticate"}}}},
			}, nil
		},
		DatabaseCheckpoint: func(context.Context) (func(context.Context) error, error) {
			return func(context.Context) error { return nil }, nil
		},
	}
	scope.Open = func(ctx context.Context) (Backend, func() error) {
		backendCopy := *backend
		backendCopy.ctx = ctx
		return &backendCopy, func() error { return nil }
	}
	if change != nil {
		change(&scope, backend)
	}
	s, err := New([]Scope{scope})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Retire)
	return s
}

func TestSudoInvokingIdentityDefaultsAndQualifierContract(t *testing.T) {
	s := sudoService(t, nil)
	for _, name := range []string{"alice", "A\\alice", "alice@a.test"} {
		records, err := s.SudoRules(t.Context(), name, 1001, false)
		if err != nil || len(records) != 2 {
			t.Fatal(name, records, err)
		}
		defaults, err := s.SudoRules(t.Context(), name, 1001, true)
		if err != nil || len(defaults) != 1 || defaults[0].Name != "defaults" {
			t.Fatal(defaults, err)
		}
	}
	for _, defaults := range []bool{false, true} {
		if _, err := s.SudoRules(t.Context(), "alice", 1002, defaults); CodeOf(err) != Denied {
			t.Fatal("UID mismatch accepted", err)
		}
		if _, err := s.SudoRules(t.Context(), "missing", 1001, defaults); CodeOf(err) != NotFound {
			t.Fatal(err)
		}
	}
	if _, err := s.SudoRules(t.Context(), "unknown\\alice", 1001, false); CodeOf(err) != InvalidRequest {
		t.Fatal(err)
	}
	empty := sudoService(t, func(scope *Scope, _ *memoryBackend) {
		scope.Sudo = func(context.Context) ([]sudorules.Rule, error) { return nil, nil }
	})
	if records, err := empty.SudoRules(t.Context(), "alice", 1001, false); err != nil || len(records) != 0 {
		t.Fatal(records, err)
	}
}

func TestSudoFailuresGenerationAndIdentityFences(t *testing.T) {
	for cause, want := range map[error]Code{
		errors.New("outage"): Unavailable, sudorules.ErrInvalid: InvalidMapping, sudorules.ErrTooLarge: TooLarge,
		directoryquery.ErrSchema: Unsupported, directoryquery.ErrUnstable: Busy,
		ldap.NewError(ldap.LDAPResultNoSuchObject, errors.New("missing base")):       Unavailable,
		ldap.NewError(ldap.LDAPResultInsufficientAccessRights, errors.New("denied")): Denied,
		context.Canceled: Cancelled, context.DeadlineExceeded: Deadline,
	} {
		s := sudoService(t, func(scope *Scope, _ *memoryBackend) {
			scope.Sudo = func(context.Context) ([]sudorules.Rule, error) { return nil, cause }
		})
		if _, err := s.SudoRules(t.Context(), "alice", 1001, false); CodeOf(err) != want || !errors.Is(err, cause) {
			t.Fatal(want, err)
		}
	}

	for _, mode := range []string{"disabled", "no-checkpoint", "nil-fence", "stale-source", "retired", "cancelled", "invalid-source", "identity-fence", "provider-retirement"} {
		t.Run(mode, func(t *testing.T) {
			want := Busy
			s := sudoService(t, func(scope *Scope, _ *memoryBackend) {
				switch mode {
				case "disabled":
					scope.Sudo = nil
					want = Unsupported
				case "no-checkpoint":
					scope.DatabaseCheckpoint = nil
					want = Unsupported
				case "nil-fence":
					scope.DatabaseCheckpoint = func(context.Context) (func(context.Context) error, error) { return nil, nil }
					want = Unavailable
				case "stale-source":
					scope.DatabaseCheckpoint = func(context.Context) (func(context.Context) error, error) {
						return func(context.Context) error { return &Error{Code: Busy} }, nil
					}
				case "invalid-source":
					scope.Sudo = func(context.Context) ([]sudorules.Rule, error) { return []sudorules.Rule{{Name: "bad"}}, nil }
					want = InvalidMapping
				}
			})
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if mode == "retired" {
				s.Retire()
			}
			if mode == "cancelled" {
				cancel()
				want = Cancelled
			}
			if mode == "identity-fence" {
				s.scopes[0].Open = func(ctx context.Context) (Backend, func() error) {
					backend := fixtureBackend()
					backend.ctx = ctx
					return backend, func() error { return &Error{Code: Busy} }
				}
			}
			if mode == "provider-retirement" {
				s.scopes[0].Sudo = func(context.Context) ([]sudorules.Rule, error) { s.Retire(); return nil, nil }
			}
			if _, err := s.SudoRules(ctx, "alice", 1001, false); CodeOf(err) != want {
				t.Fatal(mode, err)
			}
		})
	}
	if _, err := sudoService(t, nil).SudoRules(t.Context(), strings.Repeat("x", 1025), 1001, false); CodeOf(err) != InvalidRequest {
		t.Fatal(err)
	}
}
