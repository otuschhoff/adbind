package domain

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"
	"unicode"

	adldap "github.com/otuschhoff/adbind/ad/ldap"
	"github.com/otuschhoff/adbind/ad/schema"
	"github.com/otuschhoff/adbind/pkg/dcrouter"
	"github.com/otuschhoff/adbind/pkg/ldapclient"
	"github.com/otuschhoff/ldap/v3"
)

const (
	proxySearchTimeout             = 2 * time.Second
	proxySearchTimeLimitSeconds    = 2
	proxyIdentitySizeLimit         = 2
	maxProxyIdentityNameBytes      = 1024
	maxProxyBindCandidates         = 8
	maxEligibleProxyBindCandidates = 64
	objectGUIDByteLen              = 16
	sidMinBytes                    = 8
	sidRevision1                   = 1
	sidMaxSubAuthorities           = 15
	sidSubAuthorityBytes           = 4
	proxyUserFilter                = "(objectClass=user)"
	proxyNTDSDSAFilter             = "(objectClass=nTDSDSA)"
	attrDSServiceName              = "dsServiceName"
	attrMSDSIsRODC                 = "msDS-isRODC"
	attrUserPrincipalName          = "userPrincipalName"
)

// ProxyBindCandidate identifies a controller and client frozen at selection
// time for a protected user bind.
type ProxyBindCandidate struct {
	Host       string
	ID         string
	domain     *Domain
	client     ldapClientCandidate
	generation uint64
}

// ProxyUserSession holds a user-bound LDAP session tied to its selected controller.
type ProxyUserSession struct {
	*ldapclient.ProxyUserSession
	candidate ProxyBindCandidate
}

// Current reports whether both the selected controller generation and the
// underlying user session are still current.
func (s *ProxyUserSession) Current() bool {
	return s != nil && s.ProxyUserSession != nil && s.candidate.current() && s.ProxyUserSession.Current()
}

// Search runs a search as the bound user on the owning controller, with a
// two-second timeout. It rejects stale sessions or controllers in backoff.
func (s *ProxyUserSession) Search(ctx context.Context, request *ldap.SearchRequest) (*ldap.SearchResult, error) {
	if ctx == nil {
		return nil, errors.New("proxy user search requires context")
	}
	if s == nil || s.ProxyUserSession == nil || s.candidate.domain == nil || !s.Current() {
		return nil, &ldap.Error{ResultCode: ldap.LDAPResultUnavailable, Err: errors.New("user authorization generation is no longer current")}
	}
	attempt, admitted := s.candidate.domain.router.BeginAttempt(s.DC(), dcrouter.DCRoleLDAP)
	if !admitted {
		return nil, &ldap.Error{ResultCode: ldap.LDAPResultBusy, Err: errors.New("owning DC is in backoff")}
	}
	worker, cancel := context.WithTimeout(ctx, proxySearchTimeout)
	defer cancel()
	result, err := s.ProxyUserSession.Search(worker, request)
	feedback := proxyReadFeedback(ctx, s.candidate.current(), err)
	s.candidate.domain.router.FinishAttempt(attempt, feedback)
	if err != nil {
		return result, fmt.Errorf("search with bound user session: %w", err)
	}
	return result, nil
}

func (c ProxyBindCandidate) current() bool {
	if c.domain == nil || c.client.client == nil {
		return false
	}
	select {
	case <-c.domain.stopCh:
		return false
	default:
	}
	c.domain.mu.RLock()
	defer c.domain.mu.RUnlock()
	return c.domain.ldapTopologyGeneration == c.generation && c.domain.dcClients[c.Host] == c.client.client
}

// Bind authenticates on this candidate and confirms the requested identity
// through the new user session before returning it. It does not try other controllers.
func (c ProxyBindCandidate) Bind(ctx context.Context, identity, dn string, password []byte) (*ProxyUserSession, error) {
	if ctx == nil {
		return nil, errors.New("proxy bind requires context")
	}
	if !c.current() {
		return nil, &ldap.Error{ResultCode: ldap.LDAPResultUnavailable, Err: errors.New("frozen DC generation changed")}
	}
	attempt, admitted := c.domain.router.BeginAttempt(c.Host, dcrouter.DCRoleLDAP)
	if !admitted {
		return nil, &ldap.Error{ResultCode: ldap.LDAPResultBusy, Err: errors.New("selected DC is in backoff")}
	}
	session, err := c.client.client.BindProxyUser(ctx, identity, dn, password)
	feedback := err
	if errors.Is(ctx.Err(), context.Canceled) || !c.current() {
		feedback = context.Canceled
	}
	c.domain.router.FinishAttempt(attempt, feedback)
	if err != nil {
		return nil, fmt.Errorf("bind user on selected controller: %w", err)
	}
	if !c.current() {
		session.Close()
		return nil, &ldap.Error{ResultCode: ldap.LDAPResultUnavailable, Err: errors.New("DC generation changed during Bind")}
	}
	if err := c.domain.confirmProxyUserIdentity(ctx, session.Search, identity, dn); err != nil {
		session.Close()
		return nil, err
	}
	return &ProxyUserSession{session, c}, nil
}

// ResolveProxyBindIdentity uses a bounded protected machine read only to resolve
// the submitted name to one authoritative DN/SID, never to authorize user reads.
func (d *Domain) ResolveProxyBindIdentity(ctx context.Context, name string) (string, string, error) {
	if ctx == nil {
		return "", "", errors.New("proxy bind identity lookup requires context")
	}
	if d == nil || !d.ProxyReadsEnabled() {
		return "", "", &ldap.Error{ResultCode: ldap.LDAPResultUnavailable, Err: errors.New("protected identity lookup requires LDAPProxyReads")}
	}
	base, scope, filter, err := proxyIdentityQuery(name, d.dnsDomain, d.baseDN)
	if err != nil {
		return "", "", err
	}
	request := ldap.NewSearchRequest(base, scope, ldap.NeverDerefAliases, proxyIdentitySizeLimit, proxySearchTimeLimitSeconds, false, filter, []string{schema.AttrObjectSID}, nil)
	read, err := withLDAPFailoverTimedContext(ctx, d, "proxy Bind identity", "redacted",
		func(ctx context.Context, client *ldapclient.ADClient) (*ldap.SearchResult, error) {
			return client.ProxyReadContext(ctx, request)
		})
	if err != nil {
		return "", "", &ldap.Error{ResultCode: ldap.LDAPResultUnavailable, Err: fmt.Errorf("protected identity lookup failed: %w", err)}
	}
	return d.proxyBindIdentityResult(read.value)
}

func (d *Domain) proxyBindIdentityResult(result *ldap.SearchResult) (string, string, error) {
	if result == nil {
		return "", "", &ldap.Error{ResultCode: ldap.LDAPResultUnavailable, Err: errors.New("incomplete authoritative identity")}
	}
	if len(result.Entries) == 0 {
		return "", "", &ldap.Error{ResultCode: ldap.LDAPResultInvalidCredentials, Err: errors.New("identity not confirmed")}
	}
	if len(result.Entries) != 1 {
		return "", "", &ldap.Error{ResultCode: ldap.LDAPResultUnavailable, Err: errors.New("ambiguous authoritative identity")}
	}
	entry := result.Entries[0]
	if entry == nil {
		return "", "", &ldap.Error{ResultCode: ldap.LDAPResultUnavailable, Err: errors.New("incomplete authoritative identity")}
	}
	dn, err := adldap.ParseDN(entry.DN)
	root, rootErr := adldap.ParseDN(d.baseDN)
	sid := singleProxyAttribute(entry, schema.AttrObjectSID)
	if err != nil || rootErr != nil || !root.EqualOrAncestorOf(dn) || len(sid) < sidMinBytes ||
		sid[0] != sidRevision1 || sid[1] > sidMaxSubAuthorities || len(sid) != sidMinBytes+sidSubAuthorityBytes*int(sid[1]) {
		return "", "", &ldap.Error{ResultCode: ldap.LDAPResultUnavailable, Err: errors.New("invalid authoritative identity")}
	}
	return d.dnsDomain + ":sid:" + hex.EncodeToString(sid), entry.DN, nil
}

func singleProxyAttribute(entry *ldap.Entry, name string) []byte {
	var value []byte
	count := 0
	for _, attribute := range entry.Attributes {
		if attribute == nil || !strings.EqualFold(attribute.Name, name) {
			continue
		}
		count++
		if len(attribute.ByteValues) != 1 {
			return nil
		}
		value = attribute.ByteValues[0]
	}
	if count != 1 {
		return nil
	}
	return value
}

func (d *Domain) confirmProxyUserIdentity(ctx context.Context, search func(context.Context, *ldap.SearchRequest) (*ldap.SearchResult, error), identity, dn string) error {
	result, err := search(ctx, ldap.NewSearchRequest(dn, ldap.ScopeBaseObject, ldap.NeverDerefAliases,
		1, proxySearchTimeLimitSeconds, false, proxyUserFilter, []string{schema.AttrObjectSID}, nil))
	confirmed, returnedDN, identityErr := d.proxyBindIdentityResult(result)
	requested, dnErr := adldap.ParseDN(dn)
	returned, returnedErr := adldap.ParseDN(returnedDN)
	if err != nil || identityErr != nil || identity != confirmed || dnErr != nil || returnedErr != nil || !requested.EqualFold(returned) {
		return &ldap.Error{ResultCode: ldap.LDAPResultUnavailable, Err: errors.New("bound identity could not be confirmed")}
	}
	return nil
}

func probeProxyWritable(ctx context.Context, search func(context.Context, *ldap.SearchRequest) (*ldap.SearchResult, error)) (string, error) {
	unavailable := func() error {
		return &ldap.Error{ResultCode: ldap.LDAPResultUnavailable, Err: ErrProxyEligibility}
	}
	result, err := search(ctx, ldap.NewSearchRequest("", ldap.ScopeBaseObject, ldap.NeverDerefAliases,
		1, proxySearchTimeLimitSeconds, false, "(objectClass=*)",
		[]string{attrDSServiceName, schema.RootDSEConfigurationNamingContext}, nil))
	if err != nil {
		return "", err
	}
	if result == nil || len(result.Entries) != 1 || result.Entries[0] == nil {
		return "", unavailable()
	}
	service := string(singleProxyAttribute(result.Entries[0], attrDSServiceName))
	config := string(singleProxyAttribute(result.Entries[0], schema.RootDSEConfigurationNamingContext))
	serviceDN, err := adldap.ParseDN(service)
	configDN, configErr := adldap.ParseDN(config)
	if err != nil || configErr != nil || len(configDN.RDNs()) == 0 || !configDN.AncestorOf(serviceDN) {
		return "", unavailable()
	}
	result, err = search(ctx, ldap.NewSearchRequest(service, ldap.ScopeBaseObject, ldap.NeverDerefAliases,
		1, proxySearchTimeLimitSeconds, false, proxyNTDSDSAFilter, []string{attrMSDSIsRODC, schema.AttrObjectGUID}, nil))
	if err != nil {
		return "", err
	}
	if result == nil || len(result.Entries) != 1 || result.Entries[0] == nil || !strings.EqualFold(string(singleProxyAttribute(result.Entries[0], attrMSDSIsRODC)), "FALSE") {
		return "", unavailable()
	}
	guid := singleProxyAttribute(result.Entries[0], schema.AttrObjectGUID)
	if len(guid) != objectGUIDByteLen {
		return "", unavailable()
	}
	return hex.EncodeToString(guid), nil
}

func proxyIdentityQuery(name, domain, base string) (string, int, string, error) {
	reject := func() (string, int, string, error) {
		return "", 0, "", &ldap.Error{ResultCode: ldap.LDAPResultInvalidCredentials, Err: errors.New("identity not confirmed")}
	}
	if name == "" || len(name) > maxProxyIdentityNameBytes || strings.TrimSpace(name) != name || strings.ContainsFunc(name, unicode.IsControl) {
		return reject()
	}
	if strings.ContainsRune(name, '=') {
		dn, err := adldap.ParseDN(name)
		root, rootErr := adldap.ParseDN(base)
		if err != nil || rootErr != nil || !root.EqualOrAncestorOf(dn) {
			return reject()
		}
		return name, ldap.ScopeBaseObject, proxyUserFilter, nil
	}
	attribute := schema.AttrSAMAccountName
	if domPart, userPart, hasSlash := strings.Cut(name, "\\"); hasSlash {
		// Only a DNS-qualified domain is accepted here; unverified NetBIOS
		// abbreviations cannot route passwords into another domain.
		if strings.ContainsRune(userPart, '\\') || !strings.EqualFold(domPart, domain) || userPart == "" {
			return reject()
		}
		name = userPart
	}
	if userPart, domPart, hasAt := strings.Cut(name, "@"); hasAt {
		if strings.ContainsRune(domPart, '@') || userPart == "" || !strings.EqualFold(domPart, domain) {
			return reject()
		}
		attribute = attrUserPrincipalName
	}
	return base, ldap.ScopeWholeSubtree, "(&" + proxyUserFilter + "(" + attribute + "=" + adldap.EscapeFilter(name) + "))", nil
}

// ProxyBindCandidates freezes shared site/health ordering and verifies writable
// capability on protected machine sessions before passwords are submitted.
func (d *Domain) ProxyBindCandidates(ctx context.Context, limit int) ([]ProxyBindCandidate, int, error) {
	if ctx == nil {
		return nil, 0, errors.New("proxy bind candidate selection requires context")
	}
	if d == nil || !d.ProxyReadsEnabled() || limit < 1 || limit > maxProxyBindCandidates {
		return nil, 0, &ldap.Error{ResultCode: ldap.LDAPResultUnavailable, Err: errors.New("bounded protected domain required")}
	}
	d.mu.RLock()
	generation := d.ldapTopologyGeneration
	d.mu.RUnlock()
	candidates, excluded := d.eligibleProxyBindCandidates(generation)
	selected, failures, notSelected := d.probeProxyBindCandidates(ctx, candidates, limit)
	excluded += notSelected
	if err := ctx.Err(); err != nil {
		return nil, excluded, fmt.Errorf("select proxy bind controllers: %w", err)
	}
	d.mu.RLock()
	current := generation == d.ldapTopologyGeneration
	d.mu.RUnlock()
	if !current {
		return nil, excluded, &ldap.Error{ResultCode: ldap.LDAPResultUnavailable, Err: errors.New("discovery generation changed during electorate selection")}
	}
	if len(failures) != 0 {
		return selected, excluded, &ProxyBindSelectionError{Cause: errors.Join(failures...), Usable: len(selected) != 0}
	}
	return selected, excluded, nil
}

func (d *Domain) eligibleProxyBindCandidates(generation uint64) ([]ProxyBindCandidate, int) {
	ordered := d.orderedLDAPClients()
	roles := make(map[string]dcrouter.DCRole)
	for _, dc := range d.router.GetAllDCs() {
		roles[strings.TrimSuffix(strings.ToLower(dc.FQDN), ".")] = dc.Roles
	}
	var candidates []ProxyBindCandidate
	excluded := 0
	for _, client := range ordered {
		role, known := roles[client.fqdn]
		if len(candidates) == maxEligibleProxyBindCandidates || !known || role&dcrouter.DCRoleReadOnly != 0 ||
			!client.client.ProxyReadReady() {
			excluded++
			continue
		}
		candidates = append(candidates, ProxyBindCandidate{Host: client.fqdn, domain: d, client: client, generation: generation})
	}
	return candidates, excluded
}

func (d *Domain) probeProxyBindCandidates(ctx context.Context, candidates []ProxyBindCandidate, limit int) ([]ProxyBindCandidate, []error, int) {
	if len(candidates) == 0 {
		return nil, nil, 0
	}
	var selected []ProxyBindCandidate
	var failures []error
	excluded := 0
	seen := make(map[string]bool, limit)
	offset := 0
	for offset < len(candidates) && len(selected) < limit && ctx.Err() == nil {
		end := min(offset+limit-len(selected), len(candidates))
		results := make([]string, end-offset)
		probeErrors := make([]error, end-offset)
		var wg sync.WaitGroup
		for i := offset; i < end; i++ {
			candidate, index := candidates[i], i-offset
			wg.Go(func() {
				results[index], probeErrors[index] = d.probeProxyBindCandidate(ctx, candidate)
			})
		}
		wg.Wait()
		for _, err := range probeErrors {
			if err != nil {
				failures = append(failures, err)
			}
		}
		for index, id := range results {
			if id == "" || seen[id] {
				excluded++
				continue
			}
			candidate := candidates[offset+index]
			candidate.ID = id
			selected = append(selected, candidate)
			seen[id] = true
		}
		offset = end
	}
	return selected, failures, excluded + len(candidates) - offset
}

//nolint:nonamedreturns // Named returns allow deferred recover() to isolate worker panics into an error.
func (d *Domain) probeProxyBindCandidate(ctx context.Context, candidate ProxyBindCandidate) (id string, probeErr error) {
	defer func() {
		if recovered := recover(); recovered != nil {
			id = ""
			probeErr = fmt.Errorf("proxy bind probe %s panicked: %v", candidate.Host, recovered)
		}
	}()
	release, ok := d.borrowLDAPClient(candidate.client)
	if !ok {
		return "", ErrProxyEligibility
	}
	session := &ProxyReadSession{domain: d, candidate: candidate.client, release: release}
	defer session.Close()
	id, err := probeProxyWritable(ctx, session.Search)
	if err != nil {
		return "", err
	}
	if !candidate.current() {
		return "", ErrProxyEligibility
	}
	return id, nil
}
