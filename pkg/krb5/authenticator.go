// Package krb5 manages Kerberos clients, service tickets, and proxy integration.
package krb5

import (
	"fmt"
	"strings"
	"time"

	"github.com/otuschhoff/adbind/pkg/logging"
	"github.com/otuschhoff/gokrb5/v8/client"
	"github.com/otuschhoff/gokrb5/v8/keytab"
	"github.com/otuschhoff/gokrb5/v8/messages"
)

// GSSAPIAuthenticator implements Authenticator for GSSAPI-based authentication.
type GSSAPIAuthenticator struct {
	logger *logging.Logger

	cache       ClientCache
	config      ConfigBuilder
	ticketCache TicketCache
	service     *Service
	debugKrb5   bool
	debugGSSAPI bool
	debugSPN    bool
	loadKeytab  LoadKeytabFunc
}

// NewAuthenticator creates a new GSSAPI authenticator.
func NewAuthenticator(appLogger *logging.Logger, cache ClientCache, config ConfigBuilder, ticketCache TicketCache) *GSSAPIAuthenticator {
	return &GSSAPIAuthenticator{
		logger:      appLogger,
		cache:       cache,
		config:      config,
		ticketCache: ticketCache,
		loadKeytab:  keytab.Load,
	}
}

// AuthenticateToServer performs GSSAPI authentication to an LDAP server.
// It handles KDC discovery, SPN generation, service ticket acquisition,
// and SASL GSSAPI bind attempts.
func (a *GSSAPIAuthenticator) AuthenticateToServer(_ any, cfg Config, serverHost, kdcAddr string) error {
	if a.debugGSSAPI {
		a.logger.Infof("[GSSAPI] Starting authentication for %s (KDC: %s)", serverHost, kdcAddr)
	}

	// Parse principal name (e.g., "user@REALM" -> "user", "REALM")
	realm := strings.ToUpper(cfg.DNSDomain)
	principalRealm := ""

	if idx := strings.Index(cfg.Principal, "@"); idx != -1 {
		principalRealm = cfg.Principal[idx+1:]
	}
	if principalRealm == "" {
		principalRealm = realm
	}

	svc := a.serviceForAuth()
	asStart := time.Now()
	lease, fromCache, err := svc.AcquireClient(svc.requestContext(), cfg, kdcAddr, true)
	cfg.Metrics.ObserveDCKRBAS(serverHost, kdcAddr, time.Since(asStart), err)
	if err != nil {
		return fmt.Errorf("failed to initialize kerberos client: %w", err)
	}
	defer lease.Release()
	krbClient := lease.Client
	svc.setActiveClientWithCacheKey(krbClient, lease.Identity())

	if a.debugKrb5 && !fromCache {
		a.logger.Infof("[KRB5] AS-REQ principal=%s realm=%s kdc=%s", cfg.Principal, principalRealm, kdcAddr)
		expiry, _ := a.ticketCache.GetTGTExpiry(krbClient, principalRealm)
		a.logger.Infof("[KRB5] AS-REP principal=%s realm=%s kdc=%s (expires: %s)",
			cfg.Principal, principalRealm, kdcAddr, a.ticketCache.FormatExpiry(expiry))
	}

	// Generate SPN candidates
	spnCandidates := a.generateSPNCandidates(cfg, serverHost, realm)

	if a.debugGSSAPI {
		a.logger.Infof("[GSSAPI] Target LDAP server: %s", serverHost)
	}
	if a.debugSPN {
		a.logger.Infof("[GSSAPI] SPN candidates: %s", strings.Join(spnCandidates, ", "))
	}

	// Try the SPN candidates in order to cache a ticket for the caller's bind.
	a.prefetchServiceTicket(svc, lease, spnCandidates, serverHost, kdcAddr)
	// The actual LDAP GSSAPI bind is performed by the caller.
	return nil
}

func (a *GSSAPIAuthenticator) prefetchServiceTicket(svc *Service, lease *ClientLease, spnCandidates []string, serverHost, kdcAddr string) {
	for _, spn := range spnCandidates {
		ticketSPN := a.StripSPNRealm(spn)
		if a.debugKrb5 {
			a.logger.Infof("[KRB5] TGS-REQ spn=%s kdc=%s", ticketSPN, kdcAddr)
		}

		tgsStart := time.Now()
		_, key, _, err := svc.serviceTicket(svc.requestContext(), lease, spn)
		clear(key.KeyValue)
		svc.metrics().ObserveDCKRBTGS(serverHost, ticketSPN, time.Since(tgsStart), err)
		if err != nil {
			if !strings.Contains(err.Error(), "KDC_ERR_S_PRINCIPAL_UNKNOWN") {
				a.logger.Infof("[GSSAPI] GetServiceTicket error for %s: %v", ticketSPN, err)
				break
			}
			a.logger.Infof("[GSSAPI] SPN not found in KDC database: %s", ticketSPN)
			continue
		}

		if a.debugKrb5 {
			expiry, _ := a.ticketCache.GetTicketExpiry(lease.Client, ticketSPN)
			a.logger.Infof("[KRB5] TGS-REP spn=%s (expires: %s)",
				ticketSPN, a.ticketCache.FormatExpiry(expiry))
		}

		a.logger.Infof("[GSSAPI] Successfully acquired service ticket for %s", spn)
		// Successfully acquired one ticket, can proceed with bind
		break
	}
}

// GetServiceTicket retrieves a Kerberos service ticket for an SPN.
// Returns the ticket and any errors encountered.
func (a *GSSAPIAuthenticator) GetServiceTicket(krbClient *client.Client, spn string, debugMode bool) ([]string, error) {
	if a.debugKrb5 || debugMode {
		a.logger.Infof("[KRB5] Requesting service ticket for %s", spn)
	}

	svc := a.serviceForAuth()
	lease, borrowErr := svc.borrowClient(krbClient)
	if borrowErr != nil {
		return nil, borrowErr
	}
	defer lease.Release()
	var ticket messages.Ticket
	var err error
	ticket, key, _, err := svc.serviceTicket(svc.requestContext(), lease, spn)
	for index := range key.KeyValue {
		key.KeyValue[index] = 0
	}
	if err != nil {
		return nil, err
	}

	if a.debugKrb5 || debugMode {
		expiry, _ := a.ticketCache.GetTicketExpiry(krbClient, spn)
		a.logger.Infof("[KRB5] Service ticket acquired: realm=%s sname=%s (expires: %s)",
			ticket.Realm, spn, a.ticketCache.FormatExpiry(expiry))
	}

	return []string{ticket.Realm}, nil
}

// StripSPNRealm removes the realm component from a service principal name.
// For example, "ldap/server.com@REALM.COM" becomes "ldap/server.com".
func (a *GSSAPIAuthenticator) StripSPNRealm(spn string) string {
	if idx := strings.LastIndex(spn, "@"); idx != -1 {
		return spn[:idx]
	}
	return spn
}

// SetDebug enables/disables debug logging for authenticator operations.
func (a *GSSAPIAuthenticator) SetDebug(debugKrb5, debugGSSAPI, debugSPN bool) {
	a.debugKrb5 = debugKrb5
	a.debugGSSAPI = debugGSSAPI
	a.debugSPN = debugSPN

	if a.cache != nil {
		a.cache.SetDebug(debugKrb5)
	}
	if a.config != nil {
		a.config.SetDebug(debugKrb5)
	}
}

func (a *GSSAPIAuthenticator) setService(service *Service) {
	a.service = service
}

func (a *GSSAPIAuthenticator) serviceForAuth() *Service {
	if a.service != nil {
		return a.service
	}
	return &Service{
		logger:      a.logger,
		cache:       a.cache,
		config:      a.config,
		ticketCache: a.ticketCache,
		debugKrb5:   a.debugKrb5,
		debugGSSAPI: a.debugGSSAPI,
		debugSPN:    a.debugSPN,
	}
}

// generateSPNCandidates generates a list of service principal names to try.
// It covers common LDAP SPN patterns across both DNS and NetBIOS names.
func (a *GSSAPIAuthenticator) generateSPNCandidates(cfg Config, serverHost, realm string) []string {
	spnCandidates := []string{}

	// If custom SPN provided, use only that
	if cfg.ServiceSPN != "" {
		spn := cfg.ServiceSPN
		spnCandidates = append(spnCandidates, spn)
		if !strings.Contains(spn, "@") {
			spnCandidates = append(spnCandidates, fmt.Sprintf("%s@%s", spn, realm))
		}
		return spnCandidates
	}

	// Generate standard LDAP SPN candidates
	shortHost, _, _ := strings.Cut(serverHost, ".")

	// Add DNS-based SPNs
	spnCandidates = append(spnCandidates,
		fmt.Sprintf("ldap/%s", serverHost),
		fmt.Sprintf("ldap/%s", shortHost),
		fmt.Sprintf("host/%s", serverHost),
		fmt.Sprintf("host/%s", shortHost),
	)

	// Add domain-specific SPNs if available
	if cfg.Domain != "" {
		spnCandidates = append(spnCandidates,
			fmt.Sprintf("ldap/%s/%s", serverHost, cfg.Domain),
			fmt.Sprintf("ldap/%s/%s", shortHost, cfg.Domain),
			fmt.Sprintf("host/%s/%s", serverHost, cfg.Domain),
			fmt.Sprintf("host/%s/%s", shortHost, cfg.Domain),
		)
	}

	// Add realm-qualified versions
	baseCandidates := append([]string(nil), spnCandidates...)
	for _, candidate := range baseCandidates {
		if !strings.Contains(candidate, "@") {
			spnCandidates = append(spnCandidates, fmt.Sprintf("%s@%s", candidate, realm))
		}
	}

	return spnCandidates
}
