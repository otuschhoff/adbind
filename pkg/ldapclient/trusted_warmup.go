package ldapclient

import (
	"fmt"
	"strings"
	"sync"

	"github.com/otuschhoff/adbind/pkg/dcrouter"
	"github.com/otuschhoff/adbind/pkg/domain/discovery"
	"github.com/otuschhoff/adbind/pkg/dns"
	"github.com/otuschhoff/adbind/pkg/krb5"
	"github.com/otuschhoff/adbind/pkg/logging"
)

func normalizeDomain(domain string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
}

func (c *ADClient) WarmupTrustedDomain(targetDomain string) {
	targetDomain = normalizeDomain(targetDomain)
	if targetDomain == "" {
		return
	}
	if c.kerberosKeytab == "" || c.kerberosPrincipal == "" || c.dnsDomain == "" {
		logging.Infof("[TRUST-WARMUP] Skipping trusted domain warmup for %s (missing kerberos/joined-domain config)", targetDomain)
		return
	}

	router := dcrouter.GetDomainRouter(targetDomain)
	var fireOnce sync.Once

	tryPrefetchTrustedLdap := func(trigger string) {
		krbDCs := router.GetAllDCsWithRole(dcrouter.DCRoleKRB)
		ldapDCs := router.GetAllDCsWithRole(dcrouter.DCRoleLDAP)
		if len(krbDCs) == 0 || len(ldapDCs) == 0 {
			return
		}

		fireOnce.Do(func() {
			logging.Infof("[TRUST-WARMUP] Ready for %s via %s (krbDCs=%d ldapDCs=%d)", targetDomain, trigger, len(krbDCs), len(ldapDCs))
			if err := c.prefetchTrustedDomainLDAPTickets(targetDomain, ldapDCs); err != nil {
				logging.Infof("[TRUST-WARMUP] LDAP TGS warmup failed for %s: %v", targetDomain, err)
				return
			}

			selected, ok := router.GetDCWithRole(dcrouter.DCRoleLDAP)
			if ok {
				logging.Infof("[TRUST-WARMUP] Selected LDAP DC for %s: %s", targetDomain, selected.FQDN)
			} else {
				logging.Infof("[TRUST-WARMUP] No LDAP-enabled DC selectable for %s", targetDomain)
			}
		})
	}

	router.AddOnDcRoleAddKRB(func(host string, dc *dcrouter.DC) {
		_ = host
		_ = dc
		tryPrefetchTrustedLdap("KRB-role callback")
	})
	router.AddOnDcRoleAddLDAP(func(host string, dc *dcrouter.DC) {
		_ = host
		_ = dc
		tryPrefetchTrustedLdap("LDAP-role callback")
	})

	var wg sync.WaitGroup
	wg.Add(2)

	go func() {
		defer wg.Done()
		if err := discovery.EnsureDomainDiscovered(targetDomain); err != nil {
			logging.Infof("[TRUST-WARMUP] DiscoverDomain failed for %s: %v", targetDomain, err)
		}
		tryPrefetchTrustedLdap("DiscoverDomain completion")
	}()

	go func() {
		defer wg.Done()
		if _, err := c.ensureTrustedCrossRealmTGT(targetDomain); err != nil {
			logging.Infof("[TRUST-WARMUP] Cross-realm TGT prefetch failed for %s: %v", targetDomain, err)
		}
	}()

	wg.Wait()

	if err := krb5.SyncLocalKrb5ConfForProxy(c.dnsDomain); err != nil {
		logging.Debugf("[TRUST-WARMUP] KRB5 proxy krb5.conf sync skipped after %s warmup: %v", targetDomain, err)
	}
	if err := dns.SyncLocalResolvConfForResolver(c.dnsDomain); err != nil {
		logging.Debugf("[TRUST-WARMUP] DNS resolver resolv.conf sync skipped after %s warmup: %v", targetDomain, err)
	}
}

func (c *ADClient) ensureTrustedCrossRealmTGT(targetDomain string) (string, error) {
	joinedDomain := normalizeDomain(c.dnsDomain)
	targetDomain = normalizeDomain(targetDomain)
	if joinedDomain == "" || targetDomain == "" {
		return "", fmt.Errorf("joined/target domain must be set")
	}

	joinedRealm := strings.ToUpper(joinedDomain)
	if _, principalRealm, found := strings.Cut(c.kerberosPrincipal, "@"); found {
		principalRealm = strings.TrimSpace(principalRealm)
		if principalRealm != "" {
			joinedRealm = strings.ToUpper(principalRealm)
		}
	}

	targetRealm := strings.ToUpper(targetDomain)

	krb5Service := krb5.DefaultService()

	crossRealmSPN := fmt.Sprintf("krbtgt/%s", targetRealm)
	crossRealmTGT := fmt.Sprintf("%s@%s", crossRealmSPN, joinedRealm)
	if _, _, _, err := krb5Service.GetServiceTicket(crossRealmSPN); err != nil {
		return "", fmt.Errorf("failed to get cross-realm TGT %s: %v", crossRealmTGT, err)
	}

	if c.debugKrb5 {
		expiry, _ := krb5Service.GetExpiry(crossRealmSPN)
		logging.Infof("[KRB5] Warmed cross-realm TGT %s (expires: %s)", crossRealmSPN, FormatKrbExpiry(expiry))
	}
	return targetRealm, nil
}

func (c *ADClient) prefetchTrustedDomainLDAPTickets(targetDomain string, ldapDCs []dcrouter.DC) error {
	targetRealm, err := c.ensureTrustedCrossRealmTGT(targetDomain)
	if err != nil {
		return err
	}
	krb5Service := krb5.DefaultService()

	seeded := krb5Service.EnsureRealmKDCsFromDomain(targetRealm, false)
	if c.debugKrb5 {
		logging.Infof("[TRUST-WARMUP] Seeded trusted realm %s with %d KRB-enabled DCs", targetRealm, seeded)
	}

	for _, dc := range ldapDCs {
		host := strings.TrimSpace(dc.FQDN)
		if host == "" {
			continue
		}
		ticketSPN := fmt.Sprintf("ldap/%s@%s", host, targetRealm)
		if _, _, _, err := krb5Service.GetServiceTicket(ticketSPN); err != nil {
			logging.Infof("[TRUST-WARMUP] Failed TGS prefetch for %s in %s: %v", host, targetDomain, err)
			continue
		}
		if c.debugKrb5 {
			expiry, _ := krb5Service.GetExpiry(ticketSPN)
			logging.Infof("[TRUST-WARMUP] Prefetched TGS for %s (expires: %s)", ticketSPN, FormatKrbExpiry(expiry))
		}
	}

	return nil
}
