package ldapclient

import (
	"fmt"
	"strings"
	"sync"

	"github.com/otuschhoff/adbind/pkg/dcrouter"
	"github.com/otuschhoff/adbind/pkg/krb5"
	"github.com/otuschhoff/adbind/pkg/logging"
)

func (c *ADClient) WarmupTrustedDomain(targetDomain string) {
	targetDomain = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(targetDomain)), ".")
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

	router.SetOnDcRoleAddKRB(func(host string, dc *dcrouter.DC) {
		_ = host
		_ = dc
		tryPrefetchTrustedLdap("KRB-role callback")
	})
	router.SetOnDcRoleAddLDAP(func(host string, dc *dcrouter.DC) {
		_ = host
		_ = dc
		tryPrefetchTrustedLdap("LDAP-role callback")
	})

	var wg sync.WaitGroup
	wg.Add(2)

	go func() {
		defer wg.Done()
		if err := dcrouter.DiscoverDomain(targetDomain); err != nil {
			logging.Infof("[TRUST-WARMUP] DiscoverDomain failed for %s: %v", targetDomain, err)
		}
		tryPrefetchTrustedLdap("DiscoverDomain completion")
	}()

	go func() {
		defer wg.Done()
		if _, _, err := c.ensureTrustedCrossRealmTGT(targetDomain); err != nil {
			logging.Infof("[TRUST-WARMUP] Cross-realm TGT prefetch failed for %s: %v", targetDomain, err)
		}
	}()

	wg.Wait()
}

func (c *ADClient) ensureTrustedCrossRealmTGT(targetDomain string) (*krb5.Service, string, error) {
	joinedDomain := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(c.dnsDomain)), ".")
	targetDomain = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(targetDomain)), ".")
	if joinedDomain == "" || targetDomain == "" {
		return nil, "", fmt.Errorf("joined/target domain must be set")
	}

	joinedRealm := strings.ToUpper(joinedDomain)
	principalRealm := ""
	if idx := strings.Index(c.kerberosPrincipal, "@"); idx != -1 {
		principalRealm = c.kerberosPrincipal[idx+1:]
	}
	if principalRealm != "" {
		joinedRealm = principalRealm
	}

	targetRealm := strings.ToUpper(targetDomain)
	_, err := dcrouter.DiscoverKDC(joinedDomain)
	if err != nil {
		return nil, "", fmt.Errorf("failed to discover KDC for %s: %v", joinedDomain, err)
	}

	krb5Service := krb5.DefaultService()
	krb5Service.SetClientConfig(krb5Cfg)

	crossRealmTGT := fmt.Sprintf("krbtgt/%s@%s", targetRealm, joinedRealm)
	crossRealmSPN := stripSPNRealm(crossRealmTGT)
	if _, err := krb5Service.GetGSSAPIClient(crossRealmSPN); err != nil {
		return nil, "", fmt.Errorf("failed to get cross-realm TGT %s: %v", crossRealmTGT, err)
	}

	if c.debugKrb5 {
		expiry, _ := krb5Service.GetExpiry(crossRealmSPN)
		logging.Infof("[KRB5] Warmed cross-realm TGT %s (expires: %s)", crossRealmSPN, FormatKrbExpiry(expiry))
	}
	return krb5Service, targetRealm, nil
}

func (c *ADClient) prefetchTrustedDomainLDAPTickets(targetDomain string, ldapDCs []dcrouter.DC) error {
	krb5Service, targetRealm, err := c.ensureTrustedCrossRealmTGT(targetDomain)
	if err != nil {
		return err
	}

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
