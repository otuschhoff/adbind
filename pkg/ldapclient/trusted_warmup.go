package ldapclient

import (
	"errors"
	"fmt"
	"strings"
	"sync"

	"github.com/otuschhoff/adbind/internal/domainname"
	"github.com/otuschhoff/adbind/pkg/dcrouter"
	"github.com/otuschhoff/adbind/pkg/domain/discovery"
	"github.com/otuschhoff/adbind/pkg/logging"
)

// WarmupTrustedDomain runs discovery and cross-realm TGT prefetch in parallel
// and waits for both. LDAP service-ticket prefetch is triggered once per call
// when both Kerberos and LDAP controllers are known, possibly by a later
// discovery callback. Failures are logged, not returned.
func (c *ADClient) WarmupTrustedDomain(targetDomain string) {
	targetDomain = domainname.Normalize(targetDomain)
	if targetDomain == "" {
		return
	}
	if c.kerberosKeytab == "" || c.kerberosPrincipal == "" || c.dnsDomain == "" {
		c.logger.Infof("[TRUST-WARMUP] Skipping trusted domain warmup for %s (missing kerberos/joined-domain config)", targetDomain)
		return
	}

	router := c.routing.GetDomainRouter(targetDomain)
	var fireOnce sync.Once

	tryPrefetchTrustedLdap := func(trigger string) {
		krbDCs := router.GetAllDCsWithRole(dcrouter.DCRoleKRB)
		ldapDCs := router.GetAllDCsWithRole(dcrouter.DCRoleLDAP)
		if len(krbDCs) == 0 || len(ldapDCs) == 0 {
			return
		}

		fireOnce.Do(func() {
			c.logger.Infof("[TRUST-WARMUP] Ready for %s via %s (krbDCs=%d ldapDCs=%d)", targetDomain, trigger, len(krbDCs), len(ldapDCs))
			if err := c.prefetchTrustedDomainLDAPTickets(targetDomain, ldapDCs); err != nil {
				c.logger.Infof("[TRUST-WARMUP] LDAP TGS warmup failed for %s: %v", targetDomain, err)
				return
			}

			logTrustedLDAPSelection(c.logger, targetDomain, router)
		})
	}

	unsubKRB := router.AddOnDcRoleAddKRB(func(host string, dc *dcrouter.DC) {
		_ = host
		_ = dc
		tryPrefetchTrustedLdap("KRB-role callback")
	})
	defer unsubKRB()
	unsubLDAP := router.AddOnDcRoleAddLDAP(func(host string, dc *dcrouter.DC) {
		_ = host
		_ = dc
		tryPrefetchTrustedLdap("LDAP-role callback")
	})
	defer unsubLDAP()

	var wg sync.WaitGroup
	wg.Add(2)

	go func() {
		defer wg.Done()
		if err := discovery.EnsureDomainDiscovered(c.routing, targetDomain, c.resolver); err != nil {
			c.logger.Infof("[TRUST-WARMUP] DiscoverDomain failed for %s: %v", targetDomain, err)
		}
		tryPrefetchTrustedLdap("DiscoverDomain completion")
	}()

	go func() {
		defer wg.Done()
		if _, err := c.ensureTrustedCrossRealmTGT(targetDomain); err != nil {
			c.logger.Infof("[TRUST-WARMUP] Cross-realm TGT prefetch failed for %s: %v", targetDomain, err)
		}
	}()

	wg.Wait()
}

func logTrustedLDAPSelection(appLogger *logging.Logger, domain string, router *dcrouter.Router) {
	if selected, ok := router.GetDCWithRole(dcrouter.DCRoleLDAP); ok {
		appLogger.Infof("[TRUST-WARMUP] Selected LDAP DC for %s: %s", domain, selected.FQDN)
		return
	}
	appLogger.Infof("[TRUST-WARMUP] No LDAP-enabled DC selectable for %s", domain)
}

func (c *ADClient) ensureTrustedCrossRealmTGT(targetDomain string) (string, error) {
	joinedDomain := domainname.Normalize(c.dnsDomain)
	targetDomain = domainname.Normalize(targetDomain)
	if joinedDomain == "" || targetDomain == "" {
		return "", errors.New("joined/target domain must be set")
	}

	joinedRealm := strings.ToUpper(joinedDomain)
	if _, principalRealm, found := strings.Cut(c.kerberosPrincipal, "@"); found {
		principalRealm = strings.TrimSpace(principalRealm)
		if principalRealm != "" {
			joinedRealm = strings.ToUpper(principalRealm)
		}
	}

	targetRealm := strings.ToUpper(targetDomain)

	krb5Service := c.credentialService()
	if krb5Service == nil {
		return "", errors.New("LDAP Kerberos warmup requires a credential service")
	}

	crossRealmSPN := "krbtgt/" + targetRealm
	crossRealmTGT := fmt.Sprintf("%s@%s", crossRealmSPN, joinedRealm)
	if _, _, _, err := krb5Service.GetServiceTicket(crossRealmSPN); err != nil {
		return "", fmt.Errorf("failed to get cross-realm TGT %s: %w", crossRealmTGT, err)
	}

	if c.debugKrb5 {
		expiry, _ := krb5Service.GetExpiry(crossRealmSPN)
		c.logger.Infof("[KRB5] Warmed cross-realm TGT %s (expires: %s)", crossRealmSPN, FormatKrbExpiry(expiry))
	}
	return targetRealm, nil
}

func (c *ADClient) prefetchTrustedDomainLDAPTickets(targetDomain string, ldapDCs []dcrouter.DC) error {
	targetRealm, err := c.ensureTrustedCrossRealmTGT(targetDomain)
	if err != nil {
		return err
	}
	krb5Service := c.credentialService()
	if krb5Service == nil {
		return errors.New("kerberos credential service unavailable")
	}

	seeded := krb5Service.EnsureRealmKDCsFromDomain(targetRealm, false)
	if c.debugKrb5 {
		c.logger.Infof("[TRUST-WARMUP] Seeded trusted realm %s with %d KRB-enabled DCs", targetRealm, seeded)
	}

	for _, dc := range ldapDCs {
		host := strings.TrimSpace(dc.FQDN)
		if host == "" {
			continue
		}
		ticketSPN := fmt.Sprintf("ldap/%s@%s", host, targetRealm)
		if _, _, _, err := krb5Service.GetServiceTicket(ticketSPN); err != nil {
			c.logger.Infof("[TRUST-WARMUP] Failed TGS prefetch for %s in %s: %v", host, targetDomain, err)
			continue
		}
		if c.debugKrb5 {
			expiry, _ := krb5Service.GetExpiry(ticketSPN)
			c.logger.Infof("[TRUST-WARMUP] Prefetched TGS for %s (expires: %s)", ticketSPN, FormatKrbExpiry(expiry))
		}
	}

	return nil
}
