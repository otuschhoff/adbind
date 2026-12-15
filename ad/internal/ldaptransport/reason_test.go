package ldaptransport

import (
	"crypto/x509"
	"strings"
	"testing"

	"github.com/otuschhoff/adbind/ad/observe"
	ldapwire "github.com/otuschhoff/ldap/v3"
)

func TestLDAPObserveErrorRedactsAndClassifies(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		err  error
		want string
	}{
		{
			name: "invalid credentials",
			err:  ldapwire.NewError(ldapwire.LDAPResultInvalidCredentials, nil),
			want: "invalidCredentials",
		},
		{
			name: "insufficient access rights",
			err:  ldapwire.NewError(ldapwire.LDAPResultInsufficientAccessRights, nil),
			want: "insufficientAccessRights",
		},
		{
			name: "operations error",
			err:  ldapwire.NewError(ldapwire.LDAPResultOperationsError, nil),
			want: "operationsError",
		},
		{
			name: "tls unknown authority inside network error",
			err:  ldapwire.NewError(ldapwire.ErrorNetwork, x509.UnknownAuthorityError{}),
			want: "tls_unknown_authority",
		},
		{
			name: "tls hostname mismatch",
			err:  x509.HostnameError{Host: "dc01.private.internal"},
			want: "tls_hostname_mismatch",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := observe.Reason(ObserveError(tc.err))
			if got != tc.want {
				t.Fatalf("Reason = %q, want %q", got, tc.want)
			}
			if strings.Contains(got, "private.internal") {
				t.Fatalf("Reason leaked host/PII: %q", got)
			}
		})
	}
}
