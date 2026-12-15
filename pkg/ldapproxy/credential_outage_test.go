package ldapproxy

import (
	"context"
	"errors"
	"fmt"
	"io"
	"testing"

	"github.com/otuschhoff/ldap/v3"
)

func TestCredentialOutageInspectsEachCause(t *testing.T) {
	t.Parallel()

	unavailable := ldap.NewError(ldap.LDAPResultUnavailable, errors.New("unavailable"))
	rejected := ldap.NewError(ldap.LDAPResultInvalidCredentials, errors.New("rejected"))
	var nilLDAP *ldap.Error
	for _, tt := range []struct {
		name string
		err  error
		want bool
	}{
		{name: "wrapped ldap outage", err: fmt.Errorf("bind: %w", unavailable), want: true},
		{name: "wrapped all outage", err: fmt.Errorf("bind: %w", errors.Join(unavailable, io.EOF)), want: true},
		{name: "wrapped mixed causes", err: fmt.Errorf("bind: %w", errors.Join(unavailable, rejected))},
		{name: "network wrapper with mixed causes", err: ldap.NewError(ldap.ErrorNetwork, errors.Join(io.EOF, rejected))},
		{name: "rejection cannot become outage", err: ldap.NewError(ldap.LDAPResultInvalidCredentials, unavailable)},
		{name: "outage cannot mask rejection", err: ldap.NewError(ldap.LDAPResultUnavailable, rejected)},
		{name: "outage cannot mask wrapped cancellation", err: ldap.NewError(ldap.LDAPResultBusy, fmt.Errorf("bind: %w", context.Canceled))},
		{name: "nil LDAP error", err: nilLDAP},
		{name: "wrapped nil LDAP error", err: fmt.Errorf("bind: %w", nilLDAP)},
		{name: "nil LDAP error in a join", err: fmt.Errorf("bind: %w", errors.Join(unavailable, nilLDAP))},
		{name: "nil LDAP cause of unavailable", err: ldap.NewError(ldap.LDAPResultUnavailable, nilLDAP)},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := credentialOutage(tt.err); got != tt.want {
				t.Errorf("credentialOutage(%v) = %t, want %t", tt.err, got, tt.want)
			}
		})
	}
}
