package identityquery

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/otuschhoff/adbind/internal/testcert"
	"github.com/otuschhoff/adbind/pkg/certmapping"
	"github.com/otuschhoff/adbind/pkg/directoryquery"
	"github.com/otuschhoff/adbind/pkg/ldapattr"
	"github.com/otuschhoff/ldap/v3"
)

func certificateScope(der []byte, backend *memoryBackend, domain string) Scope {
	return Scope{
		DNSName: domain,
		Certificates: func(context.Context) ([]certmapping.Record, error) {
			return []certmapping.Record{{Name: backend.users[0].Username, OwnerDN: backend.users[0].DN, Certificates: [][]byte{der}}}, nil
		},
		DatabaseCheckpoint: func(context.Context) (func(context.Context) error, error) {
			return func(context.Context) error { return nil }, nil
		},
		Open: func(ctx context.Context) (Backend, func() error) {
			backendCopy := *backend
			backendCopy.ctx = ctx
			return &backendCopy, func() error { return nil }
		},
	}
}

func certificateService(t *testing.T) (*Service, []byte) {
	t.Helper()
	der := testcert.DER(t, 0)
	s, err := New([]Scope{certificateScope(der, fixtureBackend(), "a.test")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Retire)
	return s, der
}

func TestCertificateUsersExactDERNotSubjectOrAuthentication(t *testing.T) {
	s, der := certificateService(t)
	accounts, err := s.CertificateUsers(t.Context(), der)
	if err != nil || len(accounts) != 1 || accounts[0].Name != "alice" || accounts[0].Kind != User || accounts[0].Domain != "a.test" {
		t.Fatal(accounts, err)
	}
	other := bytes.Clone(der)
	other[len(other)-1] ^= 1
	if result, err := s.CertificateUsers(t.Context(), other); CodeOf(err) != NotFound || result != nil {
		t.Fatal("same subject/key without exact DER matched", result, err)
	}
	s.scopes[0].Certificates = func(context.Context) ([]certmapping.Record, error) { return nil, nil }
	if result, err := s.CertificateUsers(t.Context(), der); CodeOf(err) != NotFound || result != nil {
		t.Fatal("empty complete census", result, err)
	}
}

func TestCertificateUsersPreserveConfiguredDomainPriority(t *testing.T) {
	der := testcert.DER(t, 0)
	a, b := fixtureBackend(), fixtureBackend()
	b.users = []*ldapattr.UserInfo{{Username: "bob", UID: 1002, GID: 3001, SID: "S-1-5-21-3-6-5-1002", DN: "CN=bob,DC=b,DC=test"}}
	b.groups = []*ldapattr.GroupInfo{{Name: "primary", GID: 3001, SID: "S-1-5-21-3-6-5-3001", DN: "CN=primary,DC=b,DC=test"}}
	for _, reversed := range []bool{false, true} {
		scopes := []Scope{certificateScope(der, a, "a.test"), certificateScope(der, b, "b.test")}
		if reversed {
			scopes[0], scopes[1] = scopes[1], scopes[0]
		}
		s, err := New(scopes)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(s.Retire)
		accounts, err := s.CertificateUsers(t.Context(), der)
		if err != nil || len(accounts) != 2 || accounts[0].Domain != scopes[0].DNSName || accounts[1].Domain != scopes[1].DNSName {
			t.Fatal("certificate list lost configured domain priority", accounts, err)
		}
		s.scopes[1].Certificates = func(context.Context) ([]certmapping.Record, error) {
			return nil, errors.New("second domain unavailable")
		}
		if result, err := s.CertificateUsers(t.Context(), der); CodeOf(err) != Unavailable || result != nil {
			t.Fatal("partial cross-domain list published", result, err)
		}
	}
}

func TestCertificateFailureClassificationAndAbsentFences(t *testing.T) {
	for cause, want := range map[error]Code{
		errors.New("outage"): Unavailable, certmapping.ErrInvalid: InvalidMapping, certmapping.ErrTooLarge: TooLarge,
		directoryquery.ErrSchema: Unsupported, directoryquery.ErrUnstable: Busy,
		ldap.NewError(ldap.LDAPResultInsufficientAccessRights, errors.New("denied")): Denied,
		ldap.NewError(ldap.LDAPResultNoSuchObject, errors.New("missing")):            Unavailable,
		context.Canceled: Cancelled, context.DeadlineExceeded: Deadline,
	} {
		s, der := certificateService(t)
		s.scopes[0].Certificates = func(context.Context) ([]certmapping.Record, error) { return nil, cause }
		if result, err := s.CertificateUsers(t.Context(), der); CodeOf(err) != want || !errors.Is(err, cause) || result != nil {
			t.Fatal(result, err, want)
		}
	}
	for _, mode := range []string{"disabled", "no-checkpoint", "nil-fence", "checkpoint-error", "source-fence", "retired", "source-retirement", "final-retirement", "final-cancel", "final-revision", "foreign", "wrong-dn", "wrong-name", "invalid-unselected"} {
		for _, absent := range []bool{false, true} {
			t.Run(mode+map[bool]string{false: "/found", true: "/absent"}[absent], func(t *testing.T) {
				s, der := certificateService(t)
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				want := Busy
				if absent {
					s.scopes[0].Certificates = func(context.Context) ([]certmapping.Record, error) { return nil, nil }
				}
				switch mode {
				case "disabled":
					s.scopes[0].Certificates = nil
					want = Unsupported
				case "no-checkpoint":
					s.scopes[0].DatabaseCheckpoint = nil
					want = Unsupported
				case "nil-fence":
					s.scopes[0].DatabaseCheckpoint = func(context.Context) (func(context.Context) error, error) { return nil, nil }
					want = Unavailable
				case "checkpoint-error":
					s.scopes[0].DatabaseCheckpoint = func(context.Context) (func(context.Context) error, error) { return nil, &Error{Code: Denied} }
					want = Denied
				case "source-fence":
					s.scopes[0].DatabaseCheckpoint = func(context.Context) (func(context.Context) error, error) {
						return func(context.Context) error { return &Error{Code: Busy} }, nil
					}
				case "retired":
					s.Retire()
				case "source-retirement":
					s.scopes[0].Certificates = func(context.Context) ([]certmapping.Record, error) { s.Retire(); return nil, nil }
				case "final-retirement", "final-cancel", "final-revision":
					s.scopes[0].Open = func(ctx context.Context) (Backend, func() error) {
						backend := fixtureBackend()
						backend.ctx = ctx
						return backend, func() error {
							switch mode {
							case "final-retirement":
								s.Retire()
							case "final-cancel":
								cancel()
							default:
								return ldapattr.ErrIdentityChanged
							}
							return nil
						}
					}
					if mode == "final-cancel" {
						want = Cancelled
					}
				case "foreign", "wrong-dn", "wrong-name", "invalid-unselected":
					s.scopes[0].Certificates = func(context.Context) ([]certmapping.Record, error) {
						record := certmapping.Record{Name: "alice", OwnerDN: "CN=alice,DC=a,DC=test", Certificates: [][]byte{der}}
						switch mode {
						case "foreign":
							record.OwnerDN = "CN=alice,DC=child,DC=a,DC=test"
						case "wrong-dn":
							record.OwnerDN = "CN=alice,OU=old,DC=a,DC=test"
						case "wrong-name":
							record.Name = "missing"
						case "invalid-unselected":
							record.Certificates = [][]byte{[]byte("notDER")}
						}
						return []certmapping.Record{record}, nil
					}
					want = InvalidMapping
				}
				if result, err := s.CertificateUsers(ctx, der); CodeOf(err) != want || result != nil {
					t.Fatal(mode, absent, result, err, want)
				}
			})
		}
	}
}

func TestCertificateRequestRefusalsAndRevisionRetry(t *testing.T) {
	s, der := certificateService(t)
	if _, err := s.CertificateUsers(t.Context(), nil); CodeOf(err) != InvalidRequest {
		t.Fatal(err)
	}
	if _, err := s.CertificateUsers(t.Context(), make([]byte, certmapping.MaxDER+1)); CodeOf(err) != TooLarge {
		t.Fatal(err)
	}
	if _, err := (*Service)(nil).CertificateUsers(t.Context(), der); CodeOf(err) != InvalidRequest {
		t.Fatal(err)
	}
	//lint:ignore SA1012 Verify explicit nil-context refusal.
	if _, err := s.CertificateUsers(nil, der); CodeOf(err) != InvalidRequest { //nolint:staticcheck // SA1012: intentionally test nil-context refusal.
		t.Fatal(err)
	}
	fences, reads := 0, 0
	provider := s.scopes[0].Certificates
	s.scopes[0].Certificates = func(ctx context.Context) ([]certmapping.Record, error) {
		reads++
		return provider(ctx)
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
	if result, err := s.CertificateUsers(t.Context(), der); err != nil || len(result) != 1 || reads != 2 || fences != 2 {
		t.Fatal("certificate retry did not repeat whole source", result, err, reads, fences)
	}
}
