package ldapclient

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/otuschhoff/adbind/pkg/krb5"
	"github.com/otuschhoff/adbind/pkg/logging"
	"github.com/otuschhoff/gokrb5/v9/iana/flags"
	"github.com/otuschhoff/ldap/v3"
)

func bindGSSAPIWithSPNCandidatesContext(ctx context.Context, appLogger *logging.Logger, conn *ldap.Conn, krb5Service *krb5.Service, spnCandidates []string, debugKrb5, debugKrb5Cache, debugGSSAPI bool, successPrefix string) error {
	attempt := func(spn string) gssapiAttemptResult {
		ticketSPN := spn
		ticket, key, fromTicketCache, err := krb5Service.GetServiceTicketContext(ctx, ticketSPN)
		clear(key.KeyValue)
		if err != nil {
			return gssapiAttemptFailure(spn, gssapiTicketStage, err)
		}
		if debugKrb5 {
			expiry, _ := krb5Service.GetExpiry(ticketSPN)
			appLogger.Infof("[KRB5] TGS-REP spn=%s realm=%s etype=%d kvno=%d (expires: %s)", ticketSPN, ticket.Realm, ticket.EncPart.EType, ticket.EncPart.KVNO, FormatKrbExpiry(expiry))
		}
		if fromTicketCache && (debugKrb5 || debugKrb5Cache) {
			appLogger.Infof("[KRB5] Using cached service ticket for %s", ticketSPN)
		}
		gssapiClient, err := krb5Service.GetGSSAPIClientContext(ctx, ticketSPN)
		if err != nil {
			return gssapiAttemptFailure(spn, gssapiClientStage, err)
		}
		if debugGSSAPI && !debugKrb5 {
			appLogger.Infof("[KRB5] Ticket details: realm=%s sname=%s etype=%d kvno=%d", ticket.Realm, ticket.SName.PrincipalNameString(), ticket.EncPart.EType, ticket.EncPart.KVNO)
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
	return runGSSAPICandidates(appLogger, spnCandidates, successPrefix, attempt)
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

func runGSSAPICandidates(appLogger *logging.Logger, candidates []string, successPrefix string, attempt func(string) gssapiAttemptResult) error {
	var failures []error
	for _, spn := range candidates {
		appLogger.Infof("[GSSAPI] Attempting bind to %s", spn)
		result := attempt(spn)
		if result.err == nil {
			appLogger.Infof("%s (%s)", successPrefix, spn)
			return nil
		}
		failures = append(failures, result.err)
		if result.tryNextSPN {
			appLogger.Infof("[GSSAPI] SPN not found in KDC database: %s", spn)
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

	return errors.New("GSSAPI bind failed: unknown error")
}
