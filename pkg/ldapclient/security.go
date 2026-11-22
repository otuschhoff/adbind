package ldapclient

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/go-ldap/ldap/v3"

	"github.com/otuschhoff/adbind/pkg/krb5"
	"github.com/otuschhoff/adbind/pkg/ldaptransport"
	"github.com/otuschhoff/adbind/pkg/stats"
)

func dialSealedAD(ctx context.Context, server string, trust *tls.Config, config Config, host string, wrap func(net.Conn) net.Conn) (connection *ldap.Conn, rawConnection net.Conn, resultErr error) {
	if config.KerberosKeytab == "" || config.KerberosPrincipal == "" {
		return nil, nil, fmt.Errorf("gss_seal requires a machine keytab and principal")
	}
	spn, err := validatedLDAPSPN(config, host)
	if err != nil {
		return nil, nil, err
	}
	authStart := time.Now()
	service, cleanup, err := machineServiceForBind(ctx, config)
	if err != nil {
		return nil, nil, err
	}
	defer func() {
		if cleanupErr := cleanup(); cleanupErr != nil {
			resultErr = errors.Join(resultErr, cleanupErr)
			if connection != nil {
				resultErr = errors.Join(resultErr, connection.Close())
				connection, rawConnection = nil, nil
			}
		}
	}()
	adapter, err := service.MachineSecurityContextContext(ctx, spn)
	if err != nil {
		stats.ObserveDCKRBAS(host, config.KerberosKDCOverride, time.Since(authStart), err)
		return nil, nil, fmt.Errorf("prepare sealed LDAP security context: %w", err)
	}
	if confidentialityErr := adapter.RequireConfidentiality(); confidentialityErr != nil {
		return nil, nil, errors.Join(confidentialityErr, adapter.DeleteSecContext())
	}
	tcpStart := time.Now()
	conn, raw, err := ldaptransport.DialSealed(ctx, server, trust, config.Dialer, wrap, ldaptransport.SealedBind{Client: adapter, SPN: spn, Proxy: config.ProxySearch})
	stats.ObserveDCTCPHandshake(host, "ldap_dial", time.Since(tcpStart), err)
	stats.ObserveDCKRBAS(host, config.KerberosKDCOverride, time.Since(authStart), err)
	if err != nil {
		return conn, raw, fmt.Errorf("open sealed LDAP connection: %w", err)
	}
	return conn, raw, nil
}

func machineServiceForBind(ctx context.Context, config Config) (*krb5.Service, func() error, error) {
	if config.MachineService != nil {
		if err := config.MachineService.ValidateMachineConfig(toKrb5Config(config), config.KerberosKDCOverride); err != nil {
			return nil, nil, fmt.Errorf("validate borrowed LDAP machine service: %w", err)
		}
		return config.MachineService, func() error { return nil }, nil
	}
	service, err := krb5.NewMachineContextService(ctx, config.CredentialBackend, toKrb5Config(config), config.KerberosKDCOverride)
	if err != nil {
		return nil, nil, fmt.Errorf("open LDAP machine service: %w", err)
	}
	return service, func() error {
		cleanup, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return service.Shutdown(cleanup)
	}, nil
}

func (c *ADClient) credentialService() *krb5.Service {
	if c.machineService != nil {
		return c.machineService
	}
	return krb5.DefaultService()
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
