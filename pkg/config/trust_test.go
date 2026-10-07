package config

import (
	"errors"
	"testing"

	"github.com/otuschhoff/adbind/pkg/ldaptransport"
)

func TestGSSConfidentialityCapabilityValidation(t *testing.T) {
	for _, mode := range []string{"gss_seal", "tls_gss_seal"} {
		cfg := &Config{
			Runtime:         RuntimeConfig{Profile: WindowsProxyProfile},
			Domain:          DomainConfig{DNSDomain: "example.test"},
			LDAP:            LDAPConfig{Protection: mode, UseTLS: mode != "gss_seal"},
			Kerberos:        &KerberosConfig{},
			ProtocolVersion: 33,
		}
		if err := cfg.ValidatePlan(); mode == "tls_gss_seal" {
			if !errors.Is(err, ldaptransport.ErrUnsupportedProtection) {
				t.Fatalf("AD-incompatible mode must be rejected during planning: %v", err)
			}
		} else if err != nil {
			t.Fatalf("sealed mode lost planning support: %v", err)
		}
		err := cfg.Validate()
		if mode == "tls_gss_seal" && !errors.Is(err, ldaptransport.ErrUnsupportedProtection) {
			t.Fatalf("AD-incompatible mode %s was accepted: %v", mode, err)
		}
		if mode == "gss_seal" && (errors.Is(err, ldaptransport.ErrUnsupportedProtection) || err == nil || cfg.LDAPTrust() == nil) {
			t.Fatalf("sealed mode must validate transport but require provisioned credentials: %v", err)
		}
	}
}
