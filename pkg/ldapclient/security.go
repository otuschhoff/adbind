package ldapclient

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/otuschhoff/adbind/pkg/krb5"
	"github.com/otuschhoff/adbind/pkg/ldaptransport"
	"github.com/otuschhoff/adbind/pkg/logging"
	"github.com/otuschhoff/ldap/v3"
)

type sealedDialResult struct {
	logger *logging.Logger

	conn *ldap.Conn
	raw  net.Conn
}

func dialSealedAD(ctx context.Context, server string, trust *tls.Config, config Config, host string, wrap func(net.Conn) net.Conn) (*ldap.Conn, net.Conn, error) {
	var result sealedDialResult
	err := result.dial(ctx, server, trust, config, host, wrap)
	return result.conn, result.raw, err
}

func (result *sealedDialResult) dial(ctx context.Context, server string, trust *tls.Config, config Config, host string, wrap func(net.Conn) net.Conn) (resultErr error) {
	if config.KerberosKeytab == "" || config.KerberosPrincipal == "" {
		return errors.New("gss_seal requires a machine keytab and principal")
	}
	spn, err := validatedLDAPSPN(config, host)
	if err != nil {
		return err
	}
	authStart := time.Now()
	service, cleanup, err := machineServiceForBind(ctx, result.logger, config)
	if err != nil {
		return err
	}
	defer func() {
		if cleanupErr := cleanup(); cleanupErr != nil {
			resultErr = errors.Join(resultErr, cleanupErr)
			if result.conn != nil {
				resultErr = errors.Join(resultErr, result.conn.Close())
				*result = sealedDialResult{logger: result.logger}
			}
		}
	}()
	adapter, err := service.MachineSecurityContextContext(ctx, spn)
	if err != nil {
		config.Metrics.ObserveDCKRBAS(host, config.KerberosKDCOverride, time.Since(authStart), err)
		return fmt.Errorf("prepare sealed LDAP security context: %w", err)
	}
	if confidentialityErr := adapter.RequireConfidentiality(); confidentialityErr != nil {
		return errors.Join(confidentialityErr, adapter.DeleteSecContext())
	}
	tcpStart := time.Now()
	transport := ldaptransport.Transport{LoopGuard: config.LoopGuard}
	result.conn, result.raw, err = transport.DialSealed(ctx, server, trust, config.Dialer, wrap, ldaptransport.SealedBind{Client: adapter, SPN: spn, Proxy: config.ProxySearch})
	config.Metrics.ObserveDCTCPHandshake(host, "ldap_dial", time.Since(tcpStart), err)
	config.Metrics.ObserveDCKRBAS(host, config.KerberosKDCOverride, time.Since(authStart), err)
	if err != nil {
		return fmt.Errorf("open sealed LDAP connection: %w", err)
	}
	return nil
}

func machineServiceForBind(ctx context.Context, appLogger *logging.Logger, config Config) (*krb5.Service, func() error, error) {
	if config.MachineService != nil {
		if err := config.MachineService.ValidateMachineConfig(toKrb5Config(config), config.KerberosKDCOverride); err != nil {
			return nil, nil, fmt.Errorf("validate borrowed LDAP machine service: %w", err)
		}
		return config.MachineService, func() error { return nil }, nil
	}
	owner := config.KerberosOwner
	if owner == nil {
		owner = krb5.NewOwnerWithPersistence(appLogger, config.CacheWriter.State.Persistence(), config.Resolver, krb5.RoutingTopology{Routing: config.Routing})
	}
	service, err := owner.NewMachineContextService(ctx, config.CredentialBackend, toKrb5Config(config), config.KerberosKDCOverride)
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
	return c.warmupService
}

func (c *ADClient) prepareWarmupService(config Config) {
	if c.machineService != nil || config.Isolated || config.KerberosKeytab == "" || config.KerberosPrincipal == "" {
		return
	}
	owner := config.KerberosOwner
	if owner == nil {
		owner = krb5.NewOwnerWithPersistence(c.logger, config.CacheWriter.State.Persistence(), config.Resolver, krb5.RoutingTopology{Routing: config.Routing})
		c.ownsWarmupService = true
	}
	c.warmupService = owner.Service()
	c.warmupService.Prepare(toKrb5Config(config))
}

func validatedLDAPSPN(config Config, host string) (string, error) {
	realm := strings.ToUpper(strings.TrimSuffix(config.DNSDomain, "."))
	if realm == "" {
		if index := strings.LastIndexByte(config.KerberosPrincipal, '@'); index >= 0 {
			realm = strings.ToUpper(config.KerberosPrincipal[index+1:])
		}
	}
	if realm == "" {
		return "", errors.New("LDAP GSSAPI requires an explicit target realm")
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
