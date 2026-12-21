//go:build linux

package adbind

import (
	"testing"

	"github.com/otuschhoff/adbind/pkg/config"
	"github.com/otuschhoff/adbind/pkg/ldapclient"
	"github.com/otuschhoff/adbind/pkg/ldaptransport"
)

func TestLinuxMachineProtectionIsolatedFromTLSOwners(t *testing.T) {
	cfg, err := config.ParseOfflineConfigPlan(nil, []byte(`domain: {dns_domain: example.test}
listeners: {ldap: {enabled: true}}
ldap: {server: "ldap://dc.example.test:1389", protection: tls, use_tls: true}
ldap_proxy: {machine_protection: gss_seal}
`))
	if err != nil {
		t.Fatal(err)
	}
	trust, err := ldaptransport.NewTrust(nil, ldaptransport.Policy{Protection: "tls"})
	if err != nil {
		t.Fatal(err)
	}
	path := cfg.LDAP.Server
	cfg = cfg.WithLDAPTrust(trust)
	base := ldapclient.Config{
		Server: path, Protection: "tls", UseTLS: true, Trust: trust,
		KerberosKeytab: "/private/machine.keytab", KerberosPrincipal: "MACHINE$@EXAMPLE.TEST", BaseDN: cfg.LDAP.BaseDN,
	}
	before := base
	proxy, err := linuxProxyMachineConfig(cfg, base)
	if err != nil {
		t.Fatal(err)
	}
	cfgTrust := cfg.LDAPTrust()
	if cfgTrust == nil {
		t.Fatal("expected LDAP trust on config")
	}
	if base != before || proxy.Server != path || proxy.KerberosPrincipal != base.KerberosPrincipal ||
		proxy.KerberosKeytab != base.KerberosKeytab || proxy.UseTLS || !proxy.Isolated || !proxy.ProxySearch ||
		proxy.Protection != "gss_seal" || proxy.Trust.Policy().Protection != "gss_seal" ||
		proxy.Trust.Fingerprint() != cfgTrust.Fingerprint() || cfg.LDAP.Protection != "tls" || !cfg.LDAP.UseTLS {
		t.Fatal("machine configuration leaked into TLS owners", base, proxy)
	}
}
