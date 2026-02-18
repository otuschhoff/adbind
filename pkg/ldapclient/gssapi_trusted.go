// Package ldapclient provides LDAP client functionality for Active Directory queries.
package ldapclient

import (
	"fmt"
	"strings"

	"github.com/go-ldap/ldap/v3"
	"github.com/jcmturner/gokrb5/v8/iana/flags"
	"github.com/otuschhoff/adbind/pkg/dcrouter"
	"github.com/otuschhoff/adbind/pkg/krb5"
	"github.com/otuschhoff/adbind/pkg/logging"
)

func (c *ADClient) bindGSSAPITrusted(conn *ldap.Conn, serverHost, targetDomain string) error {
	joinedDomain := c.dnsDomain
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
		return fmt.Errorf("failed to discover KDC for %s: %v", joinedDomain, err)
	}
	kdcTarget, err := dcrouter.DiscoverKDC(targetDomain)
	if err != nil {
		return fmt.Errorf("failed to discover KDC for %s: %v", targetDomain, err)
	}
	logging.Infof("[KRB5] Auto-discovered KDC for %s: %s", joinedDomain, kdcJoined)
	logging.Infof("[KRB5] Auto-discovered KDC for %s: %s", targetDomain, kdcTarget)
	if c.kerberosKDCOverride != "" {
		kdcJoined = c.kerberosKDCOverride
		logging.Infof("[KRB5] Using Kerberos KDC override for joined domain: %s", kdcJoined)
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
		return fmt.Errorf("failed to initialize kerberos client: %v", err)
	}

	cacheKey := krb5Service.CacheKey(c.kerberosPrincipal, c.kerberosKeytab)
	krbClient, err = krb5Service.EnsureLogin(krbClient, cacheKey, c.kerberosPrincipal, principalRealm, kdcJoined, fromCache)
	if err != nil {
		return err
	}
	_ = krb5Service.EnsureRealmKDCsFromDomain(krbClient, targetRealm, false)
	krb5Service.EnsureRealmKDC(krbClient, targetRealm, kdcTarget, false)

	crossRealmTGT := fmt.Sprintf("krbtgt/%s@%s", targetRealm, joinedRealm)
	crossRealmSPN := stripSPNRealm(crossRealmTGT)
	krbtgtKDC := kdcJoined
	if c.kerberosKrbtgtKDCOverride != "" {
		krbtgtKDC = c.kerberosKrbtgtKDCOverride
	}
	if c.debugKrb5 {
		source := "joined-domain"
		if c.kerberosKrbtgtKDCOverride != "" {
			source = "override"
		}
		logging.Infof("[KRB5] krbtgt KDC selected: %s (source: %s)", krbtgtKDC, source)
		logging.Infof("[KRB5] TGS-REQ spn=%s kdc=%s", crossRealmSPN, krbtgtKDC)
	}
	if _, _, _, err := krb5Service.GetServiceTicket(krbClient, crossRealmSPN, krbtgtKDC); err != nil {
		return fmt.Errorf("failed to get cross-realm TGT %s: %v", crossRealmTGT, err)
	}
	if c.debugKrb5 {
		expiry, _ := GetKrbTicketExpiry(krbClient, crossRealmSPN)
		logging.Infof("[KRB5] TGS-REP spn=%s realm=%s (expires: %s)", crossRealmSPN, joinedRealm, FormatKrbExpiry(expiry))
	}
	logging.Infof("[KRB5] Acquired cross-realm TGT: %s", crossRealmTGT)

	spnCandidates := []string{}
	if c.kerberosServiceSPN != "" {
		spn := c.kerberosServiceSPN
		if !strings.Contains(spn, "@") {
			spn = fmt.Sprintf("%s@%s", spn, targetRealm)
		}
		spnCandidates = append(spnCandidates, spn)
	} else {
		hostCandidates := make([]string, 0)
		seenHosts := make(map[string]struct{})
		addHost := func(host string) {
			host = strings.TrimSuffix(strings.TrimSpace(host), ".")
			if host == "" {
				return
			}
			key := strings.ToLower(host)
			if _, exists := seenHosts[key]; exists {
				return
			}
			seenHosts[key] = struct{}{}
			hostCandidates = append(hostCandidates, host)
		}

		router := dcrouter.GetDomainRouter(targetDomain)
		if selected, ok := router.GetDCWithRole(dcrouter.DCRoleLDAP); ok {
			addHost(selected.FQDN)
		}
		for _, dc := range router.GetAllDCsWithRole(dcrouter.DCRoleLDAP) {
			addHost(dc.FQDN)
		}

		addHost(serverHost)
		if short := strings.Split(serverHost, ".")[0]; short != "" {
			addHost(short)
		}

		addSPN := func(service, host string) {
			if service == "" || host == "" {
				return
			}
			spnCandidates = append(spnCandidates, fmt.Sprintf("%s/%s@%s", service, host, targetRealm))
		}

		for _, host := range hostCandidates {
			shortHost := strings.Split(host, ".")[0]
			addSPN("ldap", host)
			if shortHost != host {
				addSPN("ldap", shortHost)
			}
			addSPN("host", host)
			if shortHost != host {
				addSPN("host", shortHost)
			}
			if c.domain != "" {
				spnCandidates = append(spnCandidates,
					fmt.Sprintf("ldap/%s/%s@%s", host, c.domain, targetRealm),
					fmt.Sprintf("host/%s/%s@%s", host, c.domain, targetRealm),
				)
				if shortHost != host {
					spnCandidates = append(spnCandidates,
						fmt.Sprintf("ldap/%s/%s@%s", shortHost, c.domain, targetRealm),
						fmt.Sprintf("host/%s/%s@%s", shortHost, c.domain, targetRealm),
					)
				}
			}
		}
	}

	logging.Infof("[GSSAPI] Target LDAP server: %s", serverHost)
	if c.debugGSSAPISPNCandidates {
		logging.Infof("[GSSAPI] SPN candidates: %s", strings.Join(spnCandidates, ", "))
	}

	if c.debugLDAP {
		conn.Debug = true
		logging.Info("[LDAP] Packet logging enabled")
	}

	var lastErr error
	for _, spn := range spnCandidates {
		logging.Infof("[GSSAPI] Attempting bind to %s", spn)
		ticketSPN := spn
		if c.debugKrb5 {
			logging.Infof("[KRB5] TGS-REQ spn=%s kdc=%s", ticketSPN, kdcTarget)
		}
		ticket, ekey, fromTicketCache, err := krb5Service.GetServiceTicket(krbClient, ticketSPN, "")
		if err != nil {
			lastErr = err
			if !strings.Contains(err.Error(), "KDC_ERR_S_PRINCIPAL_UNKNOWN") {
				break
			}
			logging.Infof("[GSSAPI] SPN not found in KDC database: %s", ticketSPN)
			continue
		}
		if c.debugKrb5 {
			expiry, _ := GetKrbTicketExpiry(krbClient, ticketSPN)
			logging.Infof("[KRB5] TGS-REP spn=%s realm=%s etype=%d kvno=%d (expires: %s)", ticketSPN, ticket.Realm, ticket.EncPart.EType, ticket.EncPart.KVNO, FormatKrbExpiry(expiry))
		}
		if fromTicketCache && (c.debugKrb5 || c.debugKrb5Cache) {
			logging.Infof("[KRB5] Using cached service ticket for %s", ticketSPN)
		}
		gssapiClient := krb5.NewGSSAPIClient(krbClient, ticket, ekey, c.debugGSSAPI)
		if c.debugGSSAPI && !c.debugKrb5 {
			logging.Infof("[KRB5] Ticket details: realm=%s sname=%s etype=%d kvno=%d", ticket.Realm, ticket.SName.PrincipalNameString(), ticket.EncPart.EType, ticket.EncPart.KVNO)
		}
		lastErr = conn.GSSAPIBindRequestWithAPOptions(gssapiClient, &ldap.GSSAPIBindRequest{
			ServicePrincipalName: spn,
			AuthZID:              "",
		}, []int{flags.APOptionMutualRequired})
		if lastErr == nil {
			logging.Infof("Successfully authenticated to trusted LDAP with GSSAPI (%s)", spn)
			return nil
		}
		break
	}
	if lastErr != nil {
		return fmt.Errorf("GSSAPI bind failed: %v", lastErr)
	}

	return fmt.Errorf("GSSAPI bind failed: unknown error")
}
