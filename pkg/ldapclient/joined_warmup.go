package ldapclient

import (
	"fmt"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/otuschhoff/adbind/internal/domainname"
	"github.com/otuschhoff/adbind/pkg/dcrouter"
	"github.com/otuschhoff/adbind/pkg/domain/discovery"
	"github.com/otuschhoff/adbind/pkg/krb5"
	"github.com/otuschhoff/adbind/pkg/logging"
)

const maxWarmupWorkers = 8

// WarmupJoinedDomainLDAPTickets starts background discovery and service-ticket
// prefetch for LDAP-capable controllers in the joined domain. It skips
// prefetch when the domain, keytab, or principal is missing.
func (c *ADClient) WarmupJoinedDomainLDAPTickets() {
	joinedDomain := domainname.Normalize(c.dnsDomain)
	if joinedDomain == "" {
		return
	}
	if c.kerberosKeytab == "" || c.kerberosPrincipal == "" {
		c.logger.Infof("[JOIN-WARMUP] Skipping LDAP TGS warmup for %s (missing kerberos config)", joinedDomain)
		return
	}

	joinedRealm := strings.ToUpper(joinedDomain)
	if _, principalRealm, found := strings.Cut(c.kerberosPrincipal, "@"); found {
		principalRealm = strings.TrimSpace(principalRealm)
		if principalRealm != "" {
			joinedRealm = strings.ToUpper(principalRealm)
		}
	}

	krb5Service := c.credentialService()
	if krb5Service == nil {
		return
	}

	go func() {
		if err := discovery.EnsureDomainDiscovered(c.routing, joinedDomain, c.resolver); err != nil {
			c.logger.Infof("[JOIN-WARMUP] DiscoverDomain failed for %s: %v", joinedDomain, err)
		}

		router := c.routing.GetDomainRouter(joinedDomain)
		ldapDCs := router.GetAllDCsWithRole(dcrouter.DCRoleLDAP)
		if len(ldapDCs) == 0 {
			return
		}

		seeded := krb5Service.EnsureRealmKDCsFromDomain(joinedRealm, false)
		if c.debugKrb5 {
			c.logger.Infof("[JOIN-WARMUP] Seeded joined realm %s with %d KRB-enabled DCs", joinedRealm, seeded)
			c.logger.Infof("[JOIN-WARMUP] Prefetching LDAP TGS for %d LDAP-enabled DCs in %s", len(ldapDCs), joinedDomain)
		}

		prefetchJoinedLDAPTickets(c.logger, krb5Service, joinedRealm, ldapDCs, c)
	}()
}

func prefetchJoinedLDAPTickets(appLogger *logging.Logger, service *krb5.Service, realm string, controllers []dcrouter.DC, c *ADClient) {
	if len(controllers) == 0 {
		return
	}
	workers := min(maxWarmupWorkers, len(controllers))
	var nextIdx atomic.Int64
	var wg sync.WaitGroup
	for range workers {
		wg.Go(func() {
			for idx := int(nextIdx.Add(1) - 1); idx < len(controllers); idx = int(nextIdx.Add(1) - 1) {
				prefetchJoinedDCTicket(appLogger, service, realm, controllers[idx].FQDN, c.debugKrb5)
			}
		})
	}
	wg.Wait()
}

func prefetchJoinedDCTicket(appLogger *logging.Logger, service *krb5.Service, realm, fqdn string, debugKrb5 bool) {
	host := strings.TrimSpace(fqdn)
	if host == "" {
		return
	}
	ticketSPN := fmt.Sprintf("ldap/%s@%s", host, realm)
	_, _, fromTicketCache, err := service.GetServiceTicket(ticketSPN)
	if err != nil {
		appLogger.Infof("[JOIN-WARMUP] Failed TGS prefetch for %s: %v", ticketSPN, err)
		return
	}
	if debugKrb5 {
		expiry, _ := service.GetExpiry(ticketSPN)
		appLogger.Infof("[JOIN-WARMUP] Prefetched TGS for %s (cached=%v expires: %s)", ticketSPN, fromTicketCache, FormatKrbExpiry(expiry))
	}
}
