package ldapclient

import (
	"fmt"
	"strings"
	"sync"

	"github.com/jcmturner/gokrb5/v8/client"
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
		if _, _, _, err := c.ensureTrustedCrossRealmTGT(targetDomain); err != nil {
			logging.Infof("[TRUST-WARMUP] Cross-realm TGT prefetch failed for %s: %v", targetDomain, err)
		}
	}()

	wg.Wait()
}

func (c *ADClient) ensureTrustedCrossRealmTGT(targetDomain string) (*client.Client, *krb5.Service, string, error) {
	joinedDomain := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(c.dnsDomain)), ".")
	targetDomain = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(targetDomain)), ".")
	if joinedDomain == "" || targetDomain == "" {
		return nil, nil, "", fmt.Errorf("joined/target domain must be set")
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
	kdcJoined, err := dcrouter.DiscoverKDC(joinedDomain)
	if err != nil {
		return nil, nil, "", fmt.Errorf("failed to discover KDC for %s: %v", joinedDomain, err)
	}
	if c.kerberosKDCOverride != "" {
		kdcJoined = c.kerberosKDCOverride
	}

	principalRealm = ""
	if idx := strings.Index(c.kerberosPrincipal, "@"); idx != -1 {
		principalRealm = c.kerberosPrincipal[idx+1:]
	}
	if principalRealm == "" {
		principalRealm = joinedRealm
	}

	krb5Cfg := krb5.Config{
		Keytab:                   c.kerberosKeytab,
		Principal:                c.kerberosPrincipal,
		ServiceSPN:               c.kerberosServiceSPN,
		DNSDomain:                c.dnsDomain,
		Domain:                   c.domain,
		DebugKrb5:                c.debugKrb5,
		DebugKrb5Cache:           c.debugKrb5Cache,
		DebugGSSAPI:              c.debugGSSAPI,
		DebugGSSAPISPNCandidates: c.debugGSSAPISPNCandidates,
	}

	krb5Service := krb5.DefaultService()
	krb5Service.Configure(krb5.ServiceOptions{
		DebugKrb5:                c.debugKrb5,
		DebugKrb5Cache:           c.debugKrb5Cache,
		DebugGSSAPI:              c.debugGSSAPI,
		DebugGSSAPISPNCandidates: c.debugGSSAPISPNCandidates,
	})

	replaceKDC := c.kerberosKDCOverride != ""
	krbClient, fromCache, err := krb5Service.GetOrCreateClient(krb5Cfg, kdcJoined, replaceKDC)
	if err != nil {
		return nil, nil, "", fmt.Errorf("failed to initialize kerberos client: %v", err)
	}

	cacheKey := krb5Service.CacheKey(c.kerberosPrincipal, c.kerberosKeytab)
	krbClient, err = krb5Service.EnsureLogin(krbClient, cacheKey, c.kerberosPrincipal, principalRealm, kdcJoined, fromCache)
	if err != nil {
		return nil, nil, "", err
	}

	crossRealmTGT := fmt.Sprintf("krbtgt/%s@%s", targetRealm, joinedRealm)
	crossRealmSPN := stripSPNRealm(crossRealmTGT)
	krbtgtKDC := kdcJoined
	if c.kerberosKrbtgtKDCOverride != "" {
		krbtgtKDC = c.kerberosKrbtgtKDCOverride
	}
	if _, _, _, err := krb5Service.GetServiceTicket(krbClient, crossRealmSPN, krbtgtKDC); err != nil {
		return nil, nil, "", fmt.Errorf("failed to get cross-realm TGT %s: %v", crossRealmTGT, err)
	}

	if c.debugKrb5 {
		expiry, _ := GetKrbTicketExpiry(krbClient, crossRealmSPN)
		logging.Infof("[KRB5] Warmed cross-realm TGT %s (expires: %s)", crossRealmSPN, FormatKrbExpiry(expiry))
	}
	return krbClient, krb5Service, targetRealm, nil
}

func (c *ADClient) prefetchTrustedDomainLDAPTickets(targetDomain string, ldapDCs []dcrouter.DC) error {
	krbClient, krb5Service, targetRealm, err := c.ensureTrustedCrossRealmTGT(targetDomain)
	if err != nil {
		return err
	}

	seeded := krb5Service.EnsureRealmKDCsFromDomain(krbClient, targetRealm, false)
	if c.debugKrb5 {
		logging.Infof("[TRUST-WARMUP] Seeded trusted realm %s with %d KRB-enabled DCs", targetRealm, seeded)
	}

	for _, dc := range ldapDCs {
		host := strings.TrimSpace(dc.FQDN)
		if host == "" {
			continue
		}
		ticketSPN := fmt.Sprintf("ldap/%s@%s", host, targetRealm)
		if _, _, _, err := krb5Service.GetServiceTicket(krbClient, ticketSPN, ""); err != nil {
			logging.Infof("[TRUST-WARMUP] Failed TGS prefetch for %s in %s: %v", host, targetDomain, err)
			continue
		}
		if c.debugKrb5 {
			expiry, _ := GetKrbTicketExpiry(krbClient, ticketSPN)
			logging.Infof("[TRUST-WARMUP] Prefetched TGS for %s (expires: %s)", ticketSPN, FormatKrbExpiry(expiry))
		}
	}

	return nil
}
