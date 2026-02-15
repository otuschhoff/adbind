package krb5

import (
	"fmt"
	"strings"

	"github.com/jcmturner/gokrb5/v8/client"
	"github.com/jcmturner/gokrb5/v8/keytab"
	"github.com/jcmturner/gokrb5/v8/messages"
	"github.com/otuschhoff/adbind/pkg/logging"
)

// authenticator implements Authenticator for GSSAPI-based authentication.
type authenticator struct {
	cache        ClientCache
	config       ConfigBuilder
	ticketCache  TicketCache
	service      *Service
	debugKrb5    bool
	debugGSSAPI  bool
	debugSPN     bool
	loadKeytab   LoadKeytabFunc
	createGSSAPI func(*client.Client, interface{}, interface{}) interface{}
}

// NewAuthenticator creates a new GSSAPI authenticator.
func NewAuthenticator(cache ClientCache, config ConfigBuilder, ticketCache TicketCache) Authenticator {
	return &authenticator{
		cache:       cache,
		config:      config,
		ticketCache: ticketCache,
		loadKeytab:  keytab.Load,
	}
}

// AuthenticateToServer performs GSSAPI authentication to an LDAP server.
// It handles KDC discovery, SPN generation, service ticket acquisition,
// and SASL GSSAPI bind attempts.
func (a *authenticator) AuthenticateToServer(conn interface{}, cfg Config, serverHost, kdcAddr string) error {
	if a.debugGSSAPI {
		logging.Infof("[GSSAPI] Starting authentication for %s (KDC: %s)", serverHost, kdcAddr)
	}

	// Parse principal name (e.g., "user@REALM" -> "user", "REALM")
	realm := strings.ToUpper(cfg.DNSDomain)
	username := cfg.Principal
	principalRealm := ""

	if idx := strings.Index(cfg.Principal, "@"); idx != -1 {
		username = cfg.Principal[:idx]
		principalRealm = cfg.Principal[idx+1:]
	}
	if principalRealm == "" {
		principalRealm = realm
	}

	// Load keytab
	kt, err := a.loadKeytab(cfg.Keytab)
	if err != nil {
		return fmt.Errorf("failed to load keytab: %v", err)
	}

	// Create Kerberos configuration
	krb5conf := a.config.NewConfig()
	krb5conf.LibDefaults.DNSLookupKDC = false
	krb5conf.LibDefaults.DefaultRealm = realm
	a.config.EnsureRealm(krb5conf, principalRealm, kdcAddr)
	a.config.EnsureTGSOptions(krb5conf)

	// Get or create cached Kerberos client
	cacheKey := a.config.MakeCacheKey(cfg.Principal, cfg.Keytab, krb5conf)
	krbClient, fromCache, err := a.cache.GetOrCreate(cacheKey, func() (*client.Client, error) {
		if a.debugKrb5 {
			logging.Info("[KRB5] Debug logging enabled")
		}
		return client.NewWithKeytab(username, principalRealm, kt, krb5conf,
			client.DisablePAFXFAST(true),
		), nil
	})
	if err != nil {
		return fmt.Errorf("failed to initialize kerberos client: %v", err)
	}

	if a.debugKrb5 && !fromCache {
		logging.Infof("[KRB5] AS-REQ principal=%s realm=%s kdc=%s", cfg.Principal, principalRealm, kdcAddr)
	}

	// Perform login to get TGT
	if a.service != nil {
		if err := a.service.EnsureLogin(krbClient, cfg.Principal, principalRealm, kdcAddr, fromCache); err != nil {
			return err
		}
	} else {
		if err := krbClient.AffirmLogin(); err != nil {
			return fmt.Errorf("kerberos login failed: %v", err)
		}
	}

	if a.debugKrb5 && !fromCache {
		expiry, _ := a.ticketCache.GetTGTExpiry(krbClient, principalRealm)
		logging.Infof("[KRB5] AS-REP principal=%s realm=%s kdc=%s (expires: %s)",
			cfg.Principal, principalRealm, kdcAddr, a.ticketCache.FormatExpiry(expiry))
	}

	// Generate SPN candidates
	spnCandidates := a.generateSPNCandidates(cfg, serverHost, realm)

	if a.debugGSSAPI {
		logging.Infof("[GSSAPI] Target LDAP server: %s", serverHost)
	}
	if a.debugSPN {
		logging.Infof("[GSSAPI] SPN candidates: %s", strings.Join(spnCandidates, ", "))
	}

	// Pre-acquire service tickets for all SPN candidates to populate the cache
	// This ensures that subsequent bind operations don't need to re-request tickets
	for _, spn := range spnCandidates {
		ticketSPN := a.StripSPNRealm(spn)
		if a.debugKrb5 {
			logging.Infof("[KRB5] TGS-REQ spn=%s kdc=%s", ticketSPN, kdcAddr)
		}

		var err error
		if a.service != nil {
			_, _, _, err = a.service.GetServiceTicket(krbClient, ticketSPN, "")
		} else {
			_, _, err = krbClient.GetServiceTicket(ticketSPN)
		}
		if err != nil {
			if !strings.Contains(err.Error(), "KDC_ERR_S_PRINCIPAL_UNKNOWN") {
				logging.Infof("[GSSAPI] GetServiceTicket error for %s: %v", ticketSPN, err)
				break
			}
			logging.Infof("[GSSAPI] SPN not found in KDC database: %s", ticketSPN)
			continue
		}

		if a.debugKrb5 {
			expiry, _ := a.ticketCache.GetTicketExpiry(krbClient, ticketSPN)
			logging.Infof("[KRB5] TGS-REP spn=%s (expires: %s)",
				ticketSPN, a.ticketCache.FormatExpiry(expiry))
		}
		
		logging.Infof("[GSSAPI] Successfully acquired service ticket for %s", spn)
		// Successfully acquired one ticket, can proceed with bind
		break
	}

	// Note: The actual LDAP GSSAPI bind will be performed by the caller using bindGSSAPI.
	// This function ensures the Kerberos TGT is acquired and cached, and service tickets
	// are pre-requested. The bind operation is delegated to the caller to maintain
	// separation of concerns.
	return nil
}

// GetServiceTicket retrieves a Kerberos service ticket for an SPN.
// Returns the ticket and any errors encountered.
func (a *authenticator) GetServiceTicket(krbClient *client.Client, spn string, debugMode bool) ([]string, error) {
	if a.debugKrb5 || debugMode {
		logging.Infof("[KRB5] Requesting service ticket for %s", spn)
	}

	var ticketRealm string
	var err error
	if a.service != nil {
		var ticket messages.Ticket
		ticket, _, _, err = a.service.GetServiceTicket(krbClient, spn, "")
		if err == nil {
			ticketRealm = ticket.Realm
		}
	} else {
		ticket, _, ticketErr := krbClient.GetServiceTicket(spn)
		err = ticketErr
		if err == nil {
			ticketRealm = ticket.Realm
		}
	}
	if err != nil {
		return nil, err
	}

	if a.debugKrb5 || debugMode {
		expiry, _ := a.ticketCache.GetTicketExpiry(krbClient, spn)
		logging.Infof("[KRB5] Service ticket acquired: realm=%s sname=%s (expires: %s)",
			ticketRealm, spn, a.ticketCache.FormatExpiry(expiry))
	}

	return []string{ticketRealm}, nil
}

// StripSPNRealm removes the realm component from a service principal name.
// For example, "ldap/server.com@REALM.COM" becomes "ldap/server.com".
func (a *authenticator) StripSPNRealm(spn string) string {
	if idx := strings.LastIndex(spn, "@"); idx != -1 {
		return spn[:idx]
	}
	return spn
}

// SetDebug enables/disables debug logging for authenticator operations.
func (a *authenticator) SetDebug(debugKrb5, debugGSSAPI, debugSPN bool) {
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

func (a *authenticator) setService(service *Service) {
	a.service = service
}

// generateSPNCandidates generates a list of service principal names to try.
// It covers common LDAP SPN patterns across both DNS and NetBIOS names.
func (a *authenticator) generateSPNCandidates(cfg Config, serverHost, realm string) []string {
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
	shortHost := strings.Split(serverHost, ".")[0]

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
