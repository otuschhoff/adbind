package join

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	adldap "github.com/otuschhoff/adbind/ad/ldap"
	ldapgssapi "github.com/otuschhoff/adbind/ad/ldap/gssapi"
	"github.com/otuschhoff/adbind/ad/schema"
	"github.com/otuschhoff/adbind/pkg/dcrouter"
	"github.com/otuschhoff/adbind/pkg/dns"
	"github.com/otuschhoff/adbind/pkg/domaininfo"
	"github.com/otuschhoff/adbind/pkg/logging"
	"github.com/otuschhoff/ldap/v3"
)

type adSPNListResult struct {
	computerDN string
	ldapHost   string
	spns       []string
}

func resolveListSPNSources(opts ListSPNOptions) (bool, bool) {
	if !opts.CheckAD && !opts.CheckKeytab {
		return true, true
	}
	return opts.CheckAD, opts.CheckKeytab
}

func listComputerSPNsInAD(ctx context.Context, appLogger *logging.Logger, resolved *joinedHostConfig, server string) (_ adSPNListResult, resultErr error) {
	ctx, cancel := context.WithTimeout(ctx, joinOperationBudget)
	defer cancel()

	ldapURL, ldapHost, resolver, err := discoverSPNLDAPEndpoint(ctx, appLogger, resolved, server)
	if err != nil {
		return adSPNListResult{}, err
	}

	client, cleanup, err := openMachineSPNClient(appLogger, resolved, ldapURL, ldapHost, resolver)
	if err != nil {
		return adSPNListResult{}, err
	}
	defer func() {
		resultErr = errors.Join(resultErr, cleanup())
	}()

	computerDN, spns, err := queryMachineSPNsFromClient(ctx, client, resolved.Domain, resolved.ComputerAccount)
	if err != nil {
		return adSPNListResult{}, err
	}
	return adSPNListResult{
		computerDN: computerDN,
		ldapHost:   ldapHost,
		spns:       spns,
	}, nil
}

func discoverSPNLDAPEndpoint(ctx context.Context, appLogger *logging.Logger, resolved *joinedHostConfig, server string) (string, string, *dns.CachingResolver, error) {
	routing := dcrouter.NewOwner(appLogger)
	routing.SetPrimaryDomain(resolved.Domain)
	resolver := newJoinResolver(appLogger, routing, resolved.Domain)

	ldapCandidate := strings.TrimSpace(server)
	if ldapCandidate == "" {
		ldapCandidate = strings.TrimSpace(resolved.ConfigLDAPServer)
	}
	if ldapCandidate == "" {
		if err := routing.DiscoverDomainContext(ctx, resolved.Domain, resolver); err != nil {
			return "", "", nil, fmt.Errorf("discover domain %s: %w", resolved.Domain, err)
		}
	}

	ldapURL, ldapHost, err := chooseLDAPServer(routing, resolved.Domain, ldapCandidate)
	if err != nil {
		return "", "", nil, err
	}
	return ldapURL, ldapHost, resolver, nil
}

func openMachineSPNClient(
	appLogger *logging.Logger,
	resolved *joinedHostConfig,
	ldapURL, ldapHost string,
	resolver *dns.CachingResolver,
) (*adldap.Client, func() error, error) {
	const closeTimeout = 5 * time.Second

	opts := &resolvedOptions{
		Domain:            resolved.Domain,
		Realm:             resolved.Realm,
		ComputerAccount:   resolved.ComputerAccount,
		ComputerPrincipal: resolved.ComputerAccount + "@" + resolved.Realm,
		TLSCAPath:         resolved.TLSCAPath,
		resolver:          resolver,
	}
	creds, err := newJoinCredentials(appLogger, opts, resolved.KeytabPath, ldapHost)
	if err != nil {
		return nil, nil, fmt.Errorf("initialize machine credentials for AD SPN lookup: %w", err)
	}
	closeCreds := func() error {
		cleanupCtx, cancel := context.WithTimeout(context.Background(), closeTimeout)
		defer cancel()
		return creds.Close(cleanupCtx)
	}

	binder, err := ldapgssapi.New(creds, joinRealm(opts))
	if err != nil {
		return nil, nil, errors.Join(fmt.Errorf("initialize GSSAPI binder for AD SPN lookup: %w", err), closeCreds())
	}

	protection := strings.ToLower(strings.TrimSpace(resolved.LDAPProtection))
	if protection == "" || strings.HasPrefix(strings.ToLower(ldapURL), "ldaps://") {
		protection = "tls"
	}

	var trust *adldap.Trust
	if protection == "tls" {
		trust, err = adldap.NewTrust(adldap.TrustPolicy{Protection: "tls", CAFile: resolved.TLSCAPath})
		if err != nil {
			return nil, nil, errors.Join(fmt.Errorf("initialize LDAP TLS trust for AD SPN lookup: %w", err), closeCreds())
		}
	}

	client, err := adldap.New(adldap.Options{
		Endpoint:   ldapURL,
		Trust:      trust,
		Protection: protection,
		Dialer:     joinDirectoryDialer{logger: appLogger, resolver: resolver},
		Binder:     binder,
		Hooks:      joinObserveHooks(appLogger),
	})
	if err != nil {
		return nil, nil, errors.Join(fmt.Errorf("initialize LDAP client for AD SPN lookup: %w", err), closeCreds())
	}

	cleanup := func() error {
		cleanupCtx, cancel := context.WithTimeout(context.Background(), closeTimeout)
		defer cancel()
		return errors.Join(client.Close(cleanupCtx), creds.Close(cleanupCtx))
	}
	return client, cleanup, nil
}

type adSPNQuerier interface {
	Query(context.Context, adldap.SearchRequest) ([]adldap.Entry, error)
}

func queryMachineSPNsFromClient(ctx context.Context, client adSPNQuerier, domain, computerAccount string) (string, []string, error) {
	baseDN, err := resolveADBaseDN(ctx, client, domain)
	if err != nil {
		return "", nil, err
	}

	entries, err := client.Query(ctx, adldap.SearchRequest{
		BaseDN:       baseDN,
		Scope:        adldap.ScopeWholeSubtree,
		DerefAliases: adldap.NeverDerefAliases,
		SizeLimit:    joinUniqueSearchLimit,
		TimeLimit:    joinSearchTimeoutSec,
		Filter:       "(sAMAccountName=" + ldap.EscapeFilter(computerAccount) + ")",
		Attributes:   []string{schema.AttrSAMAccountName, "servicePrincipalName"},
		Controls:     []adldap.SearchControl{{OID: "1.2.840.113556.1.4.1339", Criticality: true}},
	})
	if err != nil {
		return "", nil, fmt.Errorf("query AD computer account %s SPNs: %w", computerAccount, err)
	}
	if len(entries) == 0 {
		return "", nil, fmt.Errorf("host is not joined: computer account %s not found in AD", computerAccount)
	}
	if len(entries) > 1 {
		return "", nil, fmt.Errorf("computer account %s is ambiguous in AD (%d entries)", computerAccount, len(entries))
	}

	entry := entries[0]
	return entry.DN, sortUniqueSPNs(entry.Texts("servicePrincipalName")), nil
}

func resolveADBaseDN(ctx context.Context, client adSPNQuerier, domain string) (string, error) {
	rootEntries, err := client.Query(ctx, adldap.SearchRequest{
		BaseDN:       "",
		Scope:        adldap.ScopeBaseObject,
		DerefAliases: adldap.NeverDerefAliases,
		SizeLimit:    1,
		TimeLimit:    joinSearchTimeoutSec,
		Filter:       "(objectClass=*)",
		Attributes:   []string{schema.RootDSEDefaultNamingContext},
	})
	if err != nil {
		return "", fmt.Errorf("query rootDSE for AD SPN lookup: %w", err)
	}
	if len(rootEntries) != 1 {
		return "", errors.New("rootDSE did not return a unique entry")
	}
	baseDN := strings.TrimSpace(rootEntries[0].Text(schema.RootDSEDefaultNamingContext))
	base, parseErr := ldap.ParseDN(baseDN)
	expected, expectedErr := ldap.ParseDN(domaininfo.DomainToBaseDN(domain))
	if parseErr != nil || expectedErr != nil || !base.EqualFold(expected) {
		return "", errors.New("verified LDAP naming context does not match the joined domain")
	}
	return baseDN, nil
}

func sortUniqueSPNs(values []string) []string {
	if len(values) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(values))
	out := make([]string, 0, len(values))
	for _, raw := range values {
		v := strings.TrimSpace(raw)
		if v == "" {
			continue
		}
		if _, ok := seen[v]; ok {
			continue
		}
		seen[v] = struct{}{}
		out = append(out, v)
	}
	sort.Strings(out)
	return out
}
