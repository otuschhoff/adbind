package config

import (
	"errors"
	"testing"

	"github.com/otuschhoff/adbind/pkg/ldaptransport"
)

func TestPlannedGSSConfidentialityCannotClaimW04RuntimeSupport(t *testing.T) {
	for _, mode := range []string{"gss_seal", "tls_gss_seal"} {
		cfg := &Config{
			Runtime:         RuntimeConfig{Profile: WindowsProxyProfile},
			Domain:          DomainConfig{DNSDomain: "example.test"},
			LDAP:            LDAPConfig{Protection: mode, UseTLS: mode != "gss_seal"},
			Kerberos:        &KerberosConfig{},
			ProtocolVersion: 33,
		}
		if err := cfg.ValidatePlan(); err != nil {
			t.Fatalf("future mode %s lost planning support: %v", mode, err)
		}
		if err := cfg.Validate(); !errors.Is(err, ldaptransport.ErrUnsupportedProtection) {
			t.Fatalf("future mode %s advertised authentication-only GSS as sealing: %v", mode, err)
		}
	}
}
