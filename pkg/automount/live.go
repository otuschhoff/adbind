package automount

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net"
	"slices"
	"strconv"
	"strings"

	"github.com/otuschhoff/adbind/pkg/config"
	"github.com/otuschhoff/adbind/pkg/ldapclient"
	"github.com/otuschhoff/adbind/pkg/logging"
	"github.com/otuschhoff/ldap/v3"
)

const maxLiveLDAPSRVRecords = 64

type liveMachineSession struct {
	client   *ldapclient.ADClient
	identity string
}

func (s *liveMachineSession) DC() string       { return s.client.ServerHost() }
func (s *liveMachineSession) Identity() string { return s.identity }
func (s *liveMachineSession) IsMachine() bool  { return true }
func (s *liveMachineSession) Current() bool    { return s.client.ProxyReadReady() }
func (s *liveMachineSession) Close()           { s.client.Close() }
func (s *liveMachineSession) Search(ctx context.Context, r *ldap.SearchRequest) (*ldap.SearchResult, error) {
	result, err := s.client.MachineReadContext(ctx, r)
	if err != nil {
		return result, &operationError{"read live automount LDAP page", err}
	}
	return result, nil
}

// ReadLiveGeneration uses isolated protected machine authentication, without
// starting listeners, persistent caches, discovery owners or host integration.
func ReadLiveGeneration(ctx context.Context, appLogger *logging.Logger, cfg *config.Config, protectedPaths ...string) (*Generation, error) {
	if ctx == nil {
		return nil, errors.New("live automount plan requires context")
	}
	cfg = cfg.Snapshot()
	if cfg == nil || !cfg.AutomountSyncEnabled() {
		return nil, errors.New("live automount plan requires enabled policy")
	}
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("validate live automount configuration: %w", err)
	}
	if cfg.Kerberos == nil || cfg.Kerberos.Keytab == "" || cfg.Kerberos.Principal == "" {
		return nil, ErrSession
	}
	settings, err := cfg.EffectiveProxySettings()
	if err != nil {
		return nil, &operationError{"resolve live LDAP proxy settings", err}
	}
	baseTrust := cfg.LDAPTrust()
	if baseTrust == nil {
		return nil, ErrSession
	}
	trust, err := baseTrust.WithProtection(settings.LDAPProxy.Protection)
	if err != nil {
		return nil, &operationError{"configure live LDAP transport protection", err}
	}
	ctx, cancel := context.WithTimeout(ctx, CycleTimeout)
	defer cancel()
	server, err := liveLDAPServer(ctx, cfg.LDAP.Server, cfg.Domain.DNSDomain)
	if err != nil {
		return nil, err
	}
	client, err := ldapclient.NewADClientContext(ctx, appLogger, ldapclient.Config{
		Server: server, BaseDN: cfg.LDAP.BaseDN, DNSDomain: cfg.Domain.DNSDomain, Domain: cfg.Domain.Name,
		CredentialBackend: cfg.CredentialBackend(), Isolated: true, ProxySearch: true,
		Protection: settings.LDAPProxy.Protection, Trust: trust, UseTLS: settings.LDAPProxy.Protection != "gss_seal",
		TLSCAFile: cfg.LDAP.TLSCAFile, TLSRevocation: cfg.LDAP.TLSRevocation,
		KerberosKeytab: cfg.Kerberos.Keytab, KerberosPrincipal: cfg.Kerberos.Principal, JoinIdentity: cfg.Kerberos.JoinIdentity,
		KerberosServiceSPN: cfg.Kerberos.ServiceSPN, KerberosKDCOverride: cfg.Kerberos.KDCOverride,
		KerberosKrbtgtKDCOverride: cfg.Kerberos.KrbtgtKDCOverride,
	})
	if err != nil {
		return nil, &operationError{"establish live automount machine session", err}
	}
	session := &liveMachineSession{client: client, identity: cfg.Kerberos.Principal}
	defer session.Close()
	return compileLiveGeneration(ctx, cfg, session, protectedPaths)
}

func liveLDAPServer(ctx context.Context, configured, domain string) (string, error) {
	if configured != "" {
		return configured, nil
	}
	_, records, err := net.DefaultResolver.LookupSRV(ctx, "ldap", "tcp", domain)
	if err != nil {
		return "", &operationError{"discover live automount LDAP controller", err}
	}
	if len(records) == 0 || len(records) > maxLiveLDAPSRVRecords {
		return "", ErrLimit
	}
	for _, record := range records {
		if record == nil || record.Target == "." || record.Port == 0 {
			return "", ErrSession
		}
	}
	slices.SortStableFunc(records, func(a, b *net.SRV) int { return cmp.Compare(a.Priority, b.Priority) })
	controller := records[0]
	if controller == nil {
		return "", ErrSession
	}
	return "ldap://" + net.JoinHostPort(strings.TrimSuffix(controller.Target, "."), strconv.Itoa(int(controller.Port))), nil
}

func compileLiveGeneration(ctx context.Context, cfg *config.Config, session *liveMachineSession, protectedPaths []string) (*Generation, error) {
	reader, err := NewReader(cfg, func(context.Context) (Session, error) { return heldSession{session}, nil })
	if err != nil {
		return nil, err
	}
	snapshot, err := reader.Read(ctx)
	if err != nil {
		return nil, err
	}
	compiler, err := NewCompiler(cfg, nil, protectedPaths...)
	if err != nil {
		return nil, err
	}
	compilation, err := compiler.Compile(ctx, snapshot)
	if err != nil {
		return nil, err
	}
	if !session.Current() {
		return nil, ErrSession
	}
	return compiler.Render(ctx, compilation)
}
