package domain

import (
	"context"
	"errors"
	"net/netip"
	"syscall"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/pkg/dcrouter"
	"github.com/otuschhoff/adbind/pkg/ldapclient"
	"github.com/otuschhoff/ldap/v3"
)

func TestAuthenticationAlreadyDoneKeepsContextCause(t *testing.T) {
	t.Parallel()
	d := setupFailoverCancellationDomain(t)
	cause := errors.New("caller ended authentication")
	t.Run("canceled", func(t *testing.T) {
		ctx, cancel := context.WithCancelCause(t.Context())
		cancel(cause)
		checkAuthenticationContext(ctx, t, d, cause)
	})
	t.Run("expired", func(t *testing.T) {
		ctx, cancel := context.WithDeadlineCause(t.Context(), time.Time{}, cause)
		defer cancel()
		checkAuthenticationContext(ctx, t, d, cause)
	})
}

func TestAuthenticationCanceledDuringRecovery(t *testing.T) {
	t.Parallel()
	d := setupFailoverCancellationDomain(t)
	const host = "auth-recovery.test"
	d.router.SeedProtectedLDAP(dcrouter.DC{
		FQDN:  host,
		IPs:   []netip.Addr{netip.MustParseAddr("127.0.0.1")},
		Roles: dcrouter.DCRoleLDAP,
	})
	ctx, cancel := context.WithCancelCause(t.Context())
	defer cancel(nil)
	cause := errors.New("caller ended authentication recovery")
	var recoveries int
	d.newLDAPClient = func(ctx context.Context, _ ldapclient.Config) (*ldapclient.ADClient, error) {
		recoveries++
		cancel(cause)
		return nil, ctx.Err()
	}
	checkAuthenticationContext(ctx, t, d, cause)
	if recoveries != 1 || len(d.ldapBorrowers) != 0 {
		t.Fatalf("recovery attempts=%d leases=%d, want one recovery and no leases", recoveries, len(d.ldapBorrowers))
	}
	if health := d.router.Health(host, dcrouter.DCRoleLDAP).Status; health != dcrouter.HealthUnknown {
		t.Fatalf("canceled recovery changed endpoint health: %s", health)
	}
}

func checkAuthenticationContext(ctx context.Context, t *testing.T, d *Domain, cause error) {
	t.Helper()
	err := d.WithContext(ctx).AuthenticateUser("fixture-user", "fixture-password")
	if !errors.Is(err, ctx.Err()) || !errors.Is(err, cause) || ldap.IsErrorWithCode(err, ldap.LDAPResultUnavailable) {
		t.Errorf("authentication error = %v, want context status %v and cause %v", err, ctx.Err(), cause)
	}
}

func TestAuthenticationKeepsCompletedRejectionDuringCancellation(t *testing.T) {
	t.Parallel()
	d := setupFailoverCancellationDomain(t)
	const host = "auth-first.test"
	d.dcClients[host] = &ldapclient.ADClient{}
	d.dcClients["auth-second.test"] = &ldapclient.ADClient{}
	ctx, cancel := context.WithCancelCause(t.Context())
	defer cancel(nil)
	rejection := ldap.NewError(ldap.LDAPResultInvalidCredentials, errors.New("fixture rejection"))
	calls := 0
	err := d.authenticateLDAPOnce(ctx, func(context.Context, *ldapclient.ADClient) error {
		calls++
		cancel(errors.New("caller ended after bind"))
		return rejection
	})
	if !errors.Is(err, rejection) || errors.Is(err, context.Canceled) || calls != 1 {
		t.Fatalf("completed rejection was replaced or replayed: calls=%d err=%v", calls, err)
	}
	if health := d.router.Health(host, dcrouter.DCRoleLDAP).Status; health != dcrouter.HealthUnknown {
		t.Fatalf("cancellation published endpoint feedback: %s", health)
	}
}

func TestAuthenticationFailureReleasesLeaseWithoutPasswordReplay(t *testing.T) {
	for _, test := range []struct {
		name   string
		cause  error
		retire bool
		health dcrouter.HealthStatus
	}{
		{"credentials", ldap.NewError(ldap.LDAPResultInvalidCredentials, errors.New("fixture credentials")), false, dcrouter.HealthHealthy},
		{"transport", syscall.ECONNRESET, false, dcrouter.HealthUnavailable},
		{"retired transport", syscall.ECONNRESET, true, dcrouter.HealthUnknown},
	} {
		t.Run(test.name, func(t *testing.T) {
			d, err := newFailoverDomain()
			if err != nil {
				t.Fatal(err)
			}
			defer closeDomainFixture(t, d)
			first, second := &ldapclient.ADClient{}, &ldapclient.ADClient{}
			d.dcClients["a.test"], d.dcClients["b.test"] = first, second
			calls := 0
			err = d.authenticateLDAPOnce(t.Context(), func(_ context.Context, client *ldapclient.ADClient) error {
				calls++
				d.mu.RLock()
				borrowers := d.ldapBorrowers[client]
				d.mu.RUnlock()
				if client != first || borrowers != 1 {
					t.Fatalf("authentication attempt missing ownership: client=%p borrowers=%d", client, borrowers)
				}
				if test.retire {
					d.retireLDAPCandidate(ldapClientCandidate{fqdn: "a.test", client: client})
				}
				return test.cause
			})
			if !errors.Is(err, test.cause) || calls != 1 {
				t.Fatalf("password failure lost or replayed: calls=%d err=%v", calls, err)
			}
			if len(d.ldapBorrowers) != 0 || len(d.ldapRetired) != 0 {
				t.Fatal("failed authentication retained client ownership")
			}
			if health := d.router.Health("a.test", dcrouter.DCRoleLDAP).Status; health != test.health {
				t.Fatalf("incorrect health feedback after authentication: got=%s want=%s", health, test.health)
			}
		})
	}
}

func TestAuthenticationCancellationReleasesLease(t *testing.T) {
	for _, stopDomain := range []bool{false, true} {
		t.Run(map[bool]string{false: "request", true: "domain"}[stopDomain], func(t *testing.T) {
			d, err := newFailoverDomain()
			if err != nil {
				t.Fatal(err)
			}
			defer closeDomainFixture(t, d)
			d.dcClients["a.test"], d.dcClients["b.test"] = &ldapclient.ADClient{}, &ldapclient.ADClient{}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			started := make(chan struct{})
			done := make(chan error, 1)
			go func() {
				done <- d.authenticateLDAPOnce(ctx, func(ctx context.Context, _ *ldapclient.ADClient) error {
					close(started)
					<-ctx.Done()
					return ctx.Err()
				})
			}()
			<-started
			if stopDomain {
				if err := d.Close(); err != nil {
					t.Fatal(err)
				}
			} else {
				cancel()
			}
			select {
			case err := <-done:
				if !errors.Is(err, context.Canceled) {
					t.Fatalf("cancelled authentication lost cause: %v", err)
				}
			case <-time.After(time.Second):
				t.Fatal("authentication did not stop with its owner")
			}
			d.mu.RLock()
			defer d.mu.RUnlock()
			if len(d.ldapBorrowers) != 0 || len(d.ldapRetired) != 0 {
				t.Fatal("cancelled authentication retained a retired lease")
			}
			if health := d.router.Health("a.test", dcrouter.DCRoleLDAP).Status; health != dcrouter.HealthUnknown {
				t.Fatalf("cancellation published endpoint failure: %s", health)
			}
		})
	}
}
