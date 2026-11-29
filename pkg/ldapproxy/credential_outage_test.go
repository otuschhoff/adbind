package ldapproxy

import (
	"errors"
	"fmt"
	"io"
	"testing"

	"github.com/go-ldap/ldap/v3"
)

func TestCredentialOutageInspectsEachCause(t *testing.T) {
	t.Parallel()

	unavailable := ldap.NewError(ldap.LDAPResultUnavailable, errors.New("unavailable"))
	rejected := ldap.NewError(ldap.LDAPResultInvalidCredentials, errors.New("rejected"))
	for _, tt := range []struct {
		name string
		err  error
		want bool
	}{
		{name: "wrapped ldap outage", err: fmt.Errorf("bind: %w", unavailable), want: true},
		{name: "wrapped all outage", err: fmt.Errorf("bind: %w", errors.Join(unavailable, io.EOF)), want: true},
		{name: "wrapped mixed causes", err: fmt.Errorf("bind: %w", errors.Join(unavailable, rejected))},
		{name: "network wrapper with mixed causes", err: ldap.NewError(ldap.ErrorNetwork, errors.Join(io.EOF, rejected))},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := credentialOutage(tt.err); got != tt.want {
				t.Errorf("credentialOutage(%v) = %t, want %t", tt.err, got, tt.want)
			}
		})
	}
}
