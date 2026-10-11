package ldapclient

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/go-ldap/ldap/v3"
	"github.com/otuschhoff/adbind/pkg/krb5"
	"github.com/otuschhoff/adbind/pkg/ldaptransport"
	"github.com/otuschhoff/adbind/pkg/stats"
)

func dialSealedAD(ctx context.Context, server string, trust *tls.Config, config Config, host string, wrap func(net.Conn) net.Conn) (*ldap.Conn, net.Conn, error) {
	if config.KerberosKeytab == "" || config.KerberosPrincipal == "" {
		return nil, nil, fmt.Errorf("gss_seal requires a machine keytab and principal")
	}
	spn, err := validatedLDAPSPN(config, host)
	if err != nil {
		return nil, nil, err
	}
	authStart := time.Now()
	service, err := krb5.NewMachineContextService(ctx, config.CredentialBackend, toKrb5Config(config), config.KerberosKDCOverride)
	if err != nil {
		return nil, nil, err
	}
	defer service.Close()
	adapter, err := service.MachineSecurityContext(spn)
	if err != nil {
		stats.ObserveDCKRBAS(host, config.KerberosKDCOverride, time.Since(authStart), err)
		return nil, nil, err
	}
	if err := adapter.RequireConfidentiality(); err != nil {
		_ = adapter.DeleteSecContext()
		return nil, nil, err
	}
	tcpStart := time.Now()
	conn, raw, err := ldaptransport.DialSealed(ctx, server, trust, config.Dialer, wrap, ldaptransport.SealedBind{Client: adapter, SPN: spn, Proxy: config.ProxySearch})
	stats.ObserveDCTCPHandshake(host, "ldap_dial", time.Since(tcpStart), err)
	stats.ObserveDCKRBAS(host, config.KerberosKDCOverride, time.Since(authStart), err)
	return conn, raw, err
}

func validatedLDAPSPN(config Config, host string) (string, error) {
	realm := strings.ToUpper(strings.TrimSuffix(config.DNSDomain, "."))
	if realm == "" {
		if index := strings.LastIndexByte(config.KerberosPrincipal, '@'); index >= 0 {
			realm = strings.ToUpper(config.KerberosPrincipal[index+1:])
		}
	}
	if realm == "" {
		return "", fmt.Errorf("LDAP GSSAPI requires an explicit target realm")
	}
	expected := "ldap/" + strings.ToLower(strings.TrimSuffix(host, ".")) + "@" + realm
	if config.KerberosServiceSPN == "" {
		return expected, nil
	}
	spn := config.KerberosServiceSPN
	if !strings.Contains(spn, "@") {
		spn += "@" + realm
	}
	if !strings.EqualFold(spn, expected) {
		return "", &ldaptransport.ProtectionError{Host: host, Err: fmt.Errorf("LDAP SPN must identify the connected DC and target realm: expected %s", expected)}
	}
	return expected, nil
}
