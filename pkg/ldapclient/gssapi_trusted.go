// Package ldapclient provides LDAP client functionality for Active Directory queries.
package ldapclient

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/go-ldap/ldap/v3"

	"github.com/otuschhoff/adbind/pkg/dcrouter"
	"github.com/otuschhoff/adbind/pkg/krb5"
	"github.com/otuschhoff/adbind/pkg/logging"
	"github.com/otuschhoff/gokrb5/v8/iana/flags"
)

func bindGSSAPIWithSPNCandidatesContext(ctx context.Context, conn *ldap.Conn, krb5Service *krb5.Service, spnCandidates []string, debugKrb5, debugKrb5Cache, debugGSSAPI bool, successPrefix string) error {
	attempt := func(spn string) gssapiAttemptResult {
		ticketSPN := spn
		ticket, key, fromTicketCache, err := krb5Service.GetServiceTicketContext(ctx, ticketSPN)
		clear(key.KeyValue)
		if err != nil {
			return gssapiAttemptFailure(spn, gssapiTicketStage, err)
		}
		if debugKrb5 {
			expiry, _ := krb5Service.GetExpiry(ticketSPN)
			logging.Infof("[KRB5] TGS-REP spn=%s realm=%s etype=%d kvno=%d (expires: %s)", ticketSPN, ticket.Realm, ticket.EncPart.EType, ticket.EncPart.KVNO, FormatKrbExpiry(expiry))
		}
		if fromTicketCache && (debugKrb5 || debugKrb5Cache) {
			logging.Infof("[KRB5] Using cached service ticket for %s", ticketSPN)
		}
		gssapiClient, err := krb5Service.GetGSSAPIClientContext(ctx, ticketSPN)
		if err != nil {
			return gssapiAttemptFailure(spn, gssapiClientStage, err)
		}
		if debugGSSAPI && !debugKrb5 {
			logging.Infof("[KRB5] Ticket details: realm=%s sname=%s etype=%d kvno=%d", ticket.Realm, ticket.SName.PrincipalNameString(), ticket.EncPart.EType, ticket.EncPart.KVNO)
		}
		err = conn.GSSAPIBindRequestWithAPOptions(gssapiClient, &ldap.GSSAPIBindRequest{
			ServicePrincipalName: spn,
			AuthZID:              "",
		}, []int{flags.APOptionMutualRequired})
		if err != nil {
			return gssapiAttemptFailure(spn, gssapiBindStage, err)
		}
		return gssapiAttemptResult{}
	}
	return runGSSAPICandidates(spnCandidates, successPrefix, attempt)
}

type gssapiAttemptStage string

const (
	gssapiTicketStage gssapiAttemptStage = "get service ticket"
	gssapiClientStage gssapiAttemptStage = "prepare GSSAPI client"
	gssapiBindStage   gssapiAttemptStage = "LDAP GSSAPI bind"
)

type gssapiAttemptResult struct {
	err        error
	tryNextSPN bool
}

func gssapiAttemptFailure(spn string, stage gssapiAttemptStage, cause error) gssapiAttemptResult {
	// Match the original cause, not the SPN text or the accumulated failures.
	return gssapiAttemptResult{
		err:        fmt.Errorf("%s for %q: %w", stage, spn, cause),
		tryNextSPN: stage != gssapiBindStage && strings.Contains(cause.Error(), "KDC_ERR_S_PRINCIPAL_UNKNOWN"),
	}
}

func runGSSAPICandidates(candidates []string, successPrefix string, attempt func(string) gssapiAttemptResult) error {
	var failures []error
	for _, spn := range candidates {
		logging.Infof("[GSSAPI] Attempting bind to %s", spn)
		result := attempt(spn)
		if result.err == nil {
			logging.Infof("%s (%s)", successPrefix, spn)
			return nil
		}
		failures = append(failures, result.err)
		if result.tryNextSPN {
			logging.Infof("[GSSAPI] SPN not found in KDC database: %s", spn)
			continue
		}
		break
	}
	if len(failures) == 1 {
		return fmt.Errorf("GSSAPI bind failed: %w", failures[0])
	}
	if err := errors.Join(failures...); err != nil {
		return fmt.Errorf("GSSAPI bind failed: %w", err)
	}

	return fmt.Errorf("GSSAPI bind failed: unknown error")
}

func (c *ADClient) bindGSSAPITrusted(conn *ldap.Conn, serverHost, targetDomain string) error {
	krb5Service := c.credentialService()

	targetRealm, err := c.ensureTrustedCrossRealmTGT(targetDomain)
	if err != nil {
		return err
	}
	_ = krb5Service.EnsureRealmKDCsFromDomain(targetRealm, false)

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
		logging.Info("[LDAP] Metadata-only diagnostics enabled; payloads omitted")
	}

	return bindGSSAPIWithSPNCandidatesContext(context.Background(), conn, krb5Service, spnCandidates, c.debugKrb5, c.debugKrb5Cache, c.debugGSSAPI, "Successfully authenticated to trusted LDAP with GSSAPI")
}
