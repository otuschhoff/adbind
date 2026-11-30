package proxygeneration

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/otuschhoff/adbind/pkg/config"
	"github.com/otuschhoff/adbind/pkg/dcrouter"
	"github.com/otuschhoff/adbind/pkg/domain"
	"github.com/otuschhoff/adbind/pkg/reconfigure"
)

func TestWireOwnership(t *testing.T) {
	for _, tc := range []struct {
		name        string
		ldapEnabled bool
		badCache    bool
		wantError   string
	}{
		{name: "invalid cache", ldapEnabled: true, badCache: true, wantError: "cache_limits values must be non-negative"},
		{name: "missing proxy reads", ldapEnabled: true, wantError: "requires a domain configured with LDAPProxyReads"},
		{name: "disabled ldap skips cache", badCache: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			routing := dcrouter.NewOwner(nil)
			current, err := domain.New(nil, domain.Config{
				Routing:   routing,
				DNSDomain: "proxy-wiring.test", KerberosPrincipal: "machine$@PROXY-WIRING.TEST",
				KerberosKeytab: filepath.Join(dir, "unused.keytab"),
			})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if closeErr := current.Close(); closeErr != nil {
					t.Error(closeErr)
				}
			})
			cfg := &config.Config{
				Runtime: config.RuntimeConfig{Profile: config.WindowsProxyProfile},
				Domain:  config.DomainConfig{DNSDomain: current.DNSDomain()},
				LDAP:    config.LDAPConfig{UseTLS: true},
				Listeners: &config.ListenersConfig{
					LDAP: &config.ListenerConfig{Enabled: new(tc.ldapEnabled)},
				},
			}
			if tc.badCache {
				cfg.CacheLimits.LDAPMaxEntries = -1
			}

			candidate, err := Wire(nil, cfg, current, dir, routing)
			if tc.wantError != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantError) {
					t.Fatalf("Wire error = %v, want %q", err, tc.wantError)
				}
				if candidate.Close != nil || candidate.LDAP != nil || current.State() != domain.StateCreated {
					t.Fatal("failed wiring published resources or closed the caller-owned domain")
				}
				return
			}
			checkDisabledLDAPCandidate(t, candidate, err)
			if current.State() != domain.StateStopped {
				t.Fatal("closing the candidate did not close its domain")
			}
		})
	}
}

func checkDisabledLDAPCandidate(t *testing.T, candidate reconfigure.Candidate, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
	if candidate.LDAP != nil || candidate.ForwardDNS == nil || candidate.ForwardKRB == nil {
		t.Fatal("unexpected forwarding or LDAP configuration")
	}
	health, metrics := candidate.ProxyHealth()
	if len(health) != 3 || metrics != nil {
		t.Fatalf("unexpected proxy health: %v, metrics: %v", health, metrics)
	}
	candidate.Retire()
	if closeErr := candidate.Close(); closeErr != nil {
		t.Fatal(closeErr)
	}
}
