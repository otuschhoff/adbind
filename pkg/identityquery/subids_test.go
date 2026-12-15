package identityquery

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/otuschhoff/adbind/pkg/directoryquery"
	"github.com/otuschhoff/adbind/pkg/ldapattr"
	"github.com/otuschhoff/adbind/pkg/subidranges"
	"github.com/otuschhoff/ldap/v3"
)

func subIDRecord(owner string) subidranges.Record {
	return subidranges.Record{OwnerDN: owner, UID: subidranges.Range{Start: 2147483648, Count: 65536}, GID: subidranges.Range{Start: 3000000000, Count: 32768}}
}

func subIDService(t *testing.T, change func(*Scope, *memoryBackend)) *Service {
	t.Helper()
	backend := fixtureBackend()
	scope := Scope{
		DNSName: "a.test", Aliases: []string{"A"},
		SubIDs: func(context.Context) ([]subidranges.Record, error) {
			return []subidranges.Record{subIDRecord(backend.users[0].DN)}, nil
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

func TestSubIDCanonicalUserDNAndIndependentIntervals(t *testing.T) {
	s := subIDService(t, nil)
	for _, name := range []string{"alice", "A\\alice", "ALICE@a.test"} {
		record, err := s.SubIDRanges(t.Context(), name)
		if err != nil || record.UID.Start != 2147483648 || record.GID.Start != 3000000000 || record.GID.Count != 32768 {
			t.Fatal(name, record, err)
		}
	}
	for _, name := range []string{"missing", "primary", "root"} {
		if record, err := s.SubIDRanges(t.Context(), name); CodeOf(err) != NotFound || record != (subidranges.Record{}) {
			t.Fatal("nonuser served ranges", name, record, err)
		}
	}
	for _, name := range []string{"", "alice ", " alice", "a\n", "\xff", strings.Repeat("x", 257), "alice@foreign.test"} {
		if _, err := s.SubIDRanges(t.Context(), name); CodeOf(err) != InvalidRequest {
			t.Fatal("invalid owner", name, err)
		}
	}
	empty := subIDService(t, func(scope *Scope, _ *memoryBackend) {
		scope.SubIDs = func(context.Context) ([]subidranges.Record, error) { return nil, nil }
	})
	if _, err := empty.SubIDRanges(t.Context(), "alice"); CodeOf(err) != NotFound {
		t.Fatal("no allocated pair", err)
	}
	renamed := subIDService(t, func(scope *Scope, _ *memoryBackend) {
		scope.SubIDs = func(context.Context) ([]subidranges.Record, error) {
			return []subidranges.Record{subIDRecord("CN=alice,OU=old,DC=a,DC=test")}, nil
		}
	})
	if _, err := renamed.SubIDRanges(t.Context(), "alice"); CodeOf(err) != NotFound {
		t.Fatal("invented ownership from CN instead of actual DN", err)
	}
}

func TestSubIDFailureClassificationAlsoFencesAbsence(t *testing.T) {
	for cause, want := range map[error]Code{
		errors.New("source outage"): Unavailable, subidranges.ErrInvalid: InvalidMapping, subidranges.ErrTooLarge: TooLarge,
		directoryquery.ErrSchema: Unsupported, directoryquery.ErrUnstable: Busy,
		ldap.NewError(ldap.LDAPResultInsufficientAccessRights, errors.New("denied")): Denied,
		ldap.NewError(ldap.LDAPResultNoSuchObject, errors.New("missing")):            Unavailable,
		ldapattr.ErrIdentityNotFound: Unavailable, context.Canceled: Cancelled, context.DeadlineExceeded: Deadline,
	} {
		for _, name := range []string{"alice", "missing"} {
			s := subIDService(t, func(scope *Scope, _ *memoryBackend) {
				scope.SubIDs = func(context.Context) ([]subidranges.Record, error) { return nil, cause }
			})
			if result, err := s.SubIDRanges(t.Context(), name); CodeOf(err) != want || !errors.Is(err, cause) || result != (subidranges.Record{}) {
				t.Fatal(name, want, result, err)
			}
		}
	}
}

func TestSubIDProviderAndPublicationFences(t *testing.T) {
	for _, mode := range []string{"disabled", "no-checkpoint", "nil-fence", "checkpoint-error", "source-fence", "retired", "cancelled", "foreign-owner", "foreign-user", "invalid-pair", "source-retirement", "final-retirement", "final-revision", "cancel-in-fence"} {
		for _, name := range []string{"alice", "missing"} {
			t.Run(mode+"/"+name, func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				want := Busy
				s := subIDService(t, func(scope *Scope, backend *memoryBackend) {
					switch mode {
					case "disabled":
						scope.SubIDs = nil
						want = Unsupported
					case "no-checkpoint":
						scope.DatabaseCheckpoint = nil
						want = Unsupported
					case "nil-fence":
						scope.DatabaseCheckpoint = func(context.Context) (func(context.Context) error, error) { return nil, nil }
						want = Unavailable
					case "checkpoint-error":
						scope.DatabaseCheckpoint = func(context.Context) (func(context.Context) error, error) { return nil, &Error{Code: Denied} }
						want = Denied
					case "source-fence":
						scope.DatabaseCheckpoint = func(context.Context) (func(context.Context) error, error) {
							return func(context.Context) error { return &Error{Code: Busy} }, nil
						}
					case "foreign-owner", "invalid-pair":
						scope.SubIDs = func(context.Context) ([]subidranges.Record, error) {
							record := subIDRecord("CN=alice,DC=foreign,DC=test")
							if mode == "invalid-pair" {
								record.OwnerDN = backend.users[0].DN
								record.GID.Count = 0
							}
							return []subidranges.Record{record}, nil
						}
						want = InvalidMapping
					case "foreign-user":
						backend.users[0].DN = "CN=alice,DC=foreign,DC=test"
						want = InvalidMapping
					}
				})
				switch mode {
				case "retired":
					s.Retire()
				case "cancelled":
					cancel()
					want = Cancelled
				case "source-retirement":
					s.scopes[0].SubIDs = func(context.Context) ([]subidranges.Record, error) { s.Retire(); return nil, nil }
				case "final-retirement", "final-revision", "cancel-in-fence":
					s.scopes[0].Open = func(ctx context.Context) (Backend, func() error) {
						backend := fixtureBackend()
						backend.ctx = ctx
						return backend, func() error {
							switch mode {
							case "final-retirement":
								s.Retire()
							case "cancel-in-fence":
								cancel()
							default:
								return ldapattr.ErrIdentityChanged
							}
							return nil
						}
					}
					if mode == "cancel-in-fence" {
						want = Cancelled
					}
				}
				if record, err := s.SubIDRanges(ctx, name); CodeOf(err) != want || record != (subidranges.Record{}) {
					t.Fatal(mode, name, record, err, want)
				}
			})
		}
	}
	if _, err := (*Service)(nil).SubIDRanges(t.Context(), "alice"); CodeOf(err) != InvalidRequest {
		t.Fatal(err)
	}
	//lint:ignore SA1012 Verify explicit nil-context refusal.
	if _, err := subIDService(t, nil).SubIDRanges(nil, "alice"); CodeOf(err) != InvalidRequest { //nolint:staticcheck // SA1012: intentionally test nil-context refusal.
		t.Fatal(err)
	}
}

func TestSubIDIdentityRevisionRetriesEntireAllocationRead(t *testing.T) {
	s := subIDService(t, nil)
	reads, fences := 0, 0
	var allocationOffset uint32
	s.scopes[0].SubIDs = func(context.Context) ([]subidranges.Record, error) {
		reads++
		record := subIDRecord("CN=alice,DC=a,DC=test")
		record.UID.Start += allocationOffset * record.UID.Count
		allocationOffset++
		return []subidranges.Record{record}, nil
	}
	s.scopes[0].Open = func(ctx context.Context) (Backend, func() error) {
		backend := fixtureBackend()
		backend.ctx = ctx
		return backend, func() error {
			fences++
			if fences == 1 {
				return ldapattr.ErrIdentityChanged
			}
			return nil
		}
	}
	record, err := s.SubIDRanges(t.Context(), "alice")
	if err != nil || reads != 2 || fences != 2 || record.UID.Start != 2147549184 {
		t.Fatal("identity retry reused first allocation or did not retry whole read", record, err, reads, fences)
	}
}

func TestSubIDCrossDomainCensusCollisionsAndBounds(t *testing.T) {
	for _, mode := range []string{"valid", "uid-overlap", "gid-overlap", "outage", "missing-fence", "aggregate-limit"} {
		t.Run(mode, func(t *testing.T) {
			s := subIDService(t, nil)
			second := fixtureBackend()
			second.users = nil
			second.groups = nil
			scope := Scope{DNSName: "b.test", Open: func(ctx context.Context) (Backend, func() error) {
				backendCopy := *second
				backendCopy.ctx = ctx
				return &backendCopy, func() error { return nil }
			}, DatabaseCheckpoint: s.scopes[0].DatabaseCheckpoint}
			scope.SubIDs = func(context.Context) ([]subidranges.Record, error) {
				if mode == "outage" {
					return nil, errors.New("second domain unavailable")
				}

				record := subIDRecord("CN=bob,DC=b,DC=test")
				record.UID.Start += 65536
				record.GID.Start += 32768
				if mode == "uid-overlap" {
					record.UID.Start--
				}
				if mode == "gid-overlap" {
					record.GID.Start--
				}
				if mode == "aggregate-limit" {
					records := make([]subidranges.Record, subidranges.MaxRecords)
					for i := range records {
						records[i] = subidranges.Record{
							OwnerDN: fmt.Sprintf("CN=%04d,DC=b,DC=test", i),
							UID:     subidranges.Range{Start: uint32(i + 1), Count: 1}, GID: subidranges.Range{Start: uint32(i + 1), Count: 1},
						}
					}
					return records, nil
				}
				return []subidranges.Record{record}, nil
			}
			if mode == "missing-fence" {
				scope.DatabaseCheckpoint = nil
			}
			s.scopes = append(s.scopes, scope)
			_, err := s.SubIDRanges(t.Context(), "A\\alice")
			want := Found
			switch mode {
			case "uid-overlap", "gid-overlap":
				want = InvalidMapping
			case "outage":
				want = Unavailable
			case "missing-fence":
				want = Unsupported
			case "aggregate-limit":
				want = TooLarge
			}
			if CodeOf(err) != want {
				t.Fatal("qualified request hid unselected allocation source", mode, err)
			}
		})
	}
}
