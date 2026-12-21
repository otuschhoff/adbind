// Package krbdiag provides the adctl krbdiag subcommand for diagnosing Kerberos
// ticket acquisition and protected LDAP binds.
package krbdiag

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/spf13/cobra"

	sdkkerberos "github.com/otuschhoff/adbind/ad/kerberos"
	sdkgssapi "github.com/otuschhoff/adbind/ad/kerberos/gssapi"
	adldap "github.com/otuschhoff/adbind/ad/ldap"
	"github.com/otuschhoff/adbind/internal/serviceport"
	appconfig "github.com/otuschhoff/adbind/pkg/config"
	"github.com/otuschhoff/adbind/pkg/logging"
	"github.com/otuschhoff/gokrb5/v9/client"
	"github.com/otuschhoff/gokrb5/v9/messages"
	"github.com/otuschhoff/gokrb5/v9/types"
	"github.com/otuschhoff/ldap/v3"
)

var errDiagnosticDNSSocketClose = errors.New("close diagnostic DNS socket")

// NewCommand constructs the `adctl krbdiag` subcommand.
func NewCommand(logger *logging.Logger) *cobra.Command {
	return newDiagnosticCommand(logger, runLegacyDiscovery, runTGS)
}

func newDiagnosticCommand(
	logger *logging.Logger,
	legacy func(context.Context, *diagnosticProgress, string, bool) (string, error),
	tgs func(context.Context, *diagnosticProgress, string, string) (string, error),
) *cobra.Command {
	var (
		configPath string
		debug      bool
	)

	rootCmd := &cobra.Command{
		Use:           "krbdiag",
		Short:         "Kerberos diagnostics helper",
		SilenceUsage:  true,
		SilenceErrors: true,
	}

	legacyCmd := &cobra.Command{
		Use:   "legacy-discovery",
		Short: "Run the legacy discovery flow",
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runWithProgress(cmd, logger, func(ctx context.Context, progress *diagnosticProgress) (string, error) {
				return legacy(ctx, progress, configPath, debug)
			})
		},
	}
	legacyCmd.Flags().StringVar(&configPath, "config", "config.yaml", "Path to configuration file")
	legacyCmd.Flags().BoolVar(&debug, "debug", true, "Enable debug output")

	tgsCmd := &cobra.Command{
		Use:   "tgs <spn>",
		Short: "Get a TGS ticket for the specified SPN",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runWithProgress(cmd, logger, func(ctx context.Context, progress *diagnosticProgress) (string, error) {
				return tgs(ctx, progress, configPath, args[0])
			})
		},
	}
	tgsCmd.Flags().StringVar(&configPath, "config", "config.yaml", "Path to configuration file")

	rootCmd.AddCommand(legacyCmd, tgsCmd, newCCacheCommand())
	return rootCmd
}

func newCCacheCommand() *cobra.Command {
	var ccacheOverride string
	ccacheCmd := &cobra.Command{
		Use:   "ccache",
		Short: "Inspect default Linux FILE credential cache resolution",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			res, err := sdkkerberos.ResolveFileCCacheDetailed(ccacheOverride)
			if err != nil {
				return fmt.Errorf("ccache resolution failed (source=%s reason=%s): %w", res.Source, res.Reason, err)
			}
			report := formatDiagnosticReport(
				"CCache source: "+string(res.Source),
				"CCache path: "+res.Path,
			)
			ctx := cmd.Context()
			if ctx == nil {
				ctx = context.Background()
			}
			return reportDiagnosticResult(ctx, cmd.ErrOrStderr(), report)
		},
	}
	ccacheCmd.Flags().StringVar(&ccacheOverride, "override", "", "Explicit FILE credential cache override")
	return ccacheCmd
}

type kdcDiscovery func(context.Context, string) (string, error)

func runLegacyDiscovery(
	ctx context.Context,
	progress *diagnosticProgress,
	configPath string,
	debug bool,
) (string, error) {
	return kdcDiscovery(discoverKDC).legacy(ctx, progress, configPath, debug)
}

//nolint:cyclop,funlen,gocognit // Keep the ordered legacy stages and their cleanup in one flow.
func (discover kdcDiscovery) legacy(
	ctx context.Context,
	progress *diagnosticProgress,
	configPath string,
	debug bool,
) (_ string, resultErr error) {
	cfg, err := loadDiagnosticConfiguration(ctx, progress.logger, progress, configPath)
	if err != nil {
		return "", err
	}
	if validateErr := cfg.Validate(); validateErr != nil {
		return "", fmt.Errorf("invalid LDAP diagnostic configuration: %w", validateErr)
	}

	if identityErr := validateDiagnosticIdentity(cfg.Kerberos, cfg.Domain.DNSDomain); identityErr != nil {
		return "", identityErr
	}

	realm := strings.ToUpper(cfg.Domain.DNSDomain)
	kdcAddr, err := discover(ctx, cfg.Domain.DNSDomain)
	if err != nil {
		return "", fmt.Errorf("failed to discover KDC: %w", err)
	}
	if progressErr := progress.printf("KDC: %s", kdcAddr); progressErr != nil {
		return "", progressErr
	}

	if contextErr := diagnosticContextError(ctx); contextErr != nil {
		return "", contextErr
	}
	krb5confPath, cleanup, err := writeTempKrb5Conf(realm, kdcAddr)
	if err != nil {
		return "", fmt.Errorf("failed to create krb5.conf: %w", errors.Join(err, diagnosticContextError(ctx)))
	}
	defer func() { resultErr = errors.Join(resultErr, cleanup()) }()

	username, principalRealm := splitPrincipal(cfg.Kerberos.Principal, realm)
	spnCandidates := buildSPNCandidates(cfg, realm)
	if principalProgressErr := progress.printf(
		"Using principal: %s (user=%s realm=%s)", cfg.Kerberos.Principal, username, principalRealm,
	); principalProgressErr != nil {
		return "", principalProgressErr
	}
	if candidatesProgressErr := progress.printf("SPN candidates: %s", strings.Join(spnCandidates, ", ")); candidatesProgressErr != nil {
		return "", candidatesProgressErr
	}

	krbClient, err := loadDiagnosticKerberos(
		ctx, progress.logger, username, principalRealm, cfg.Kerberos.Keytab, krb5confPath, progress.client,
	)
	if err != nil {
		return "", err
	}
	defer krbClient.Destroy()

	if loginProgressErr := progress.printf("[STEP 1] gokrb5 Login + GetServiceTicket"); loginProgressErr != nil {
		return "", loginProgressErr
	}
	if loginErr := krbClient.login(ctx); loginErr != nil {
		return "", fmt.Errorf("login failed: %w", loginErr)
	}
	selectedSPN, err := trySPNCandidates(ctx, spnCandidates, "GetServiceTicket failed for all SPN candidates", func(spn string) error {
		ticketSPN := stripSPNRealm(spn)
		if ticketProgressErr := progress.printf("Attempting GetServiceTicket for %s", ticketSPN); ticketProgressErr != nil {
			return ticketProgressErr
		}
		if _, _, ticketErr := krbClient.serviceTicket(ctx, ticketSPN); ticketErr != nil {
			return errors.Join(fmt.Errorf("GetServiceTicket: %w", ticketErr),
				progress.printf("GetServiceTicket failed for %s: %v", ticketSPN, ticketErr))
		}
		return progress.printf("GetServiceTicket succeeded for %s", ticketSPN)
	})
	if err != nil {
		return "", err
	}
	spnCandidates = []string{selectedSPN}
	if err := progress.printf("gokrb5 ticket retrieval: OK"); err != nil {
		return "", err
	}

	if err := progress.printf("[STEP 2] LDAP GSSAPI bind"); err != nil {
		return "", err
	}
	if bindErr := progress.runLegacyLDAPBind(ctx, cfg, krbClient, spnCandidates, debug); bindErr != nil {
		return "", bindErr
	}
	return formatDiagnosticReport("GSSAPI bind: OK"), nil
}

//nolint:cyclop // Keep the progress gates beside the bind steps they guard.
func (p *diagnosticProgress) runLegacyLDAPBind(
	ctx context.Context,
	cfg *appconfig.Config,
	krbClient *diagnosticKerberos,
	spnCandidates []string,
	debug bool,
) error {
	ldapURL := cfg.LDAP.Server
	if ldapURL == "" {
		endpoint, discoveryErr := discoverDC(ctx, cfg.Domain.DNSDomain, cfg.LDAP.UseTLS)
		if discoveryErr != nil {
			return discoveryErr
		}
		ldapURL = endpoint
	}

	tlsConfig, err := prepareDiagnosticLDAPTLS(ldapURL, cfg.LDAPTrust().TLSConfig)
	if err != nil {
		return err
	}
	conn, socket, err := dialDiagnosticLDAP(ctx, ldapURL, tlsConfig, nil)
	if err != nil {
		return err
	}
	bindCandidate := func(spn string) error {
		if err := p.printf("Attempting GSSAPI bind for %s", spn); err != nil {
			return err
		}
		ticket, sessionKey, ticketErr := krbClient.serviceTicket(ctx, stripSPNRealm(spn))
		if ticketErr != nil {
			return errors.Join(fmt.Errorf("GetServiceTicket for bind: %w", ticketErr),
				p.printf("GetServiceTicket failed for %s: %v", spn, ticketErr))
		}
		if err := diagnosticContextError(ctx); err != nil {
			return err
		}
		gssClient := sdkgssapi.NewInitiator(krbClient.Client, ticket, sessionKey, nil)
		if attemptErr := bindDiagnosticGSS(ctx, conn, gssClient, spn); attemptErr != nil {
			return fmt.Errorf("GSSAPI bind: %w", attemptErr)
		}
		return p.printf("GSSAPI bind succeeded for %s", spn)
	}
	return runDiagnosticLDAPSession(ctx, conn, socket, func() error {
		if err := p.reportLDAPTracePolicy(debug); err != nil {
			return err
		}
		_, bindErr := trySPNCandidates(ctx, spnCandidates, "GSSAPI bind failed for all SPN candidates", bindCandidate)
		return bindErr
	})
}

func (p *diagnosticProgress) getCrossRealmTGT(ctx context.Context, krbClient *diagnosticKerberos, targetRealm, principalRealm, kdc string) error {
	if err := p.printf("[STEP 2] Getting cross-realm TGT"); err != nil {
		return err
	}
	target := fmt.Sprintf("krbtgt/%s@%s", targetRealm, principalRealm)
	spn := stripSPNRealm(target)
	if err := p.printf("[KRB5] TGS-REQ spn=%s kdc=%s", spn, kdc); err != nil {
		return err
	}
	if _, _, err := krbClient.serviceTicket(ctx, spn); err != nil {
		return fmt.Errorf("failed to get cross-realm TGT %s: %w", target, err)
	}
	if err := diagnosticContextError(ctx); err != nil {
		return err
	}
	expiry := formatDiagnosticExpiry(diagnosticTicketExpiry(krbClient.Client, spn))
	if err := diagnosticContextError(ctx); err != nil {
		return err
	}
	if err := p.printf("[KRB5] TGS-REP spn=%s realm=%s (expires: %s)", spn, principalRealm, expiry); err != nil {
		return err
	}
	return p.printf("[STEP 3] Getting TGS ticket from target realm")
}

func diagnosticTGTExpiry(value *client.Client, realm string) time.Time {
	if value == nil {
		return time.Time{}
	}
	cache, err := value.CCache()
	if err != nil || cache == nil {
		return time.Time{}
	}
	now := time.Now()
	for _, entry := range cache.Credentials {
		if entry == nil {
			continue
		}
		spn := entry.Server.PrincipalName.PrincipalNameString()
		if strings.HasPrefix(spn, "krbtgt/") && strings.EqualFold(entry.Server.Realm, realm) && now.Before(entry.EndTime) {
			return entry.EndTime
		}
	}
	return time.Time{}
}

func diagnosticTicketExpiry(value *client.Client, spn string) time.Time {
	if value == nil {
		return time.Time{}
	}
	cache, err := value.CCache()
	if err != nil || cache == nil {
		return time.Time{}
	}
	request, realm := splitPrincipal(spn, "")
	now := time.Now()
	for _, entry := range cache.Credentials {
		if entry == nil {
			continue
		}
		entrySPN := entry.Server.PrincipalName.PrincipalNameString()
		if strings.EqualFold(entrySPN, request) && (realm == "" || strings.EqualFold(entry.Server.Realm, realm)) && now.Before(entry.EndTime) {
			return entry.EndTime
		}
	}
	return time.Time{}
}

func formatDiagnosticExpiry(expiry time.Time) string {
	if expiry.IsZero() {
		return "unknown"
	}
	return expiry.UTC().Format(time.RFC3339)
}

func (p *diagnosticProgress) reportLDAPTracePolicy(debug bool) error {
	if !debug {
		return nil
	}
	return p.printf("LDAP packet dumps disabled to protect authentication tokens")
}

func runDiagnosticLDAPSession(ctx context.Context, conn, socket io.Closer, attempt func() error) (resultErr error) {
	if err := diagnosticContextError(ctx); err != nil {
		return finishLDAPDiagnostic(conn, err)
	}
	var abortErr error
	drained := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		defer close(drained)
		// LDAP Close can wait behind a blocked write, so abort its socket first.
		if err := socket.Close(); err != nil {
			abortErr = fmt.Errorf("abort protected LDAP diagnostic socket: %w", err)
		}
	})
	defer func() {
		if !stop() {
			<-drained
		}
		resultErr = finishLDAPDiagnostic(conn, errors.Join(resultErr, abortErr))
		resultErr = errors.Join(resultErr, diagnosticContextError(ctx))
	}()
	return attempt()
}

func diagnosticLogin(ctx context.Context, login func() error) error {
	if err := diagnosticContextError(ctx); err != nil {
		return err
	}
	return errors.Join(login(), diagnosticContextError(ctx))
}

func diagnosticServiceTicket(
	ctx context.Context,
	spn string,
	acquire func(string) (messages.Ticket, types.EncryptionKey, error),
) (messages.Ticket, types.EncryptionKey, error) {
	if err := diagnosticContextError(ctx); err != nil {
		return messages.Ticket{}, types.EncryptionKey{}, err
	}
	ticket, key, err := acquire(spn)
	if cancelErr := diagnosticContextError(ctx); cancelErr != nil {
		// The ticket and key may alias a dependency cache; do not mutate them.
		return messages.Ticket{}, types.EncryptionKey{}, errors.Join(err, cancelErr)
	}
	return ticket, key, err
}

func dialDiagnosticLDAP(ctx context.Context, server string, trust *tls.Config, dialer adldap.Dialer) (*ldap.Conn, net.Conn, error) {
	if err := diagnosticContextError(ctx); err != nil {
		return nil, nil, fmt.Errorf("failed to connect to protected LDAP: %w", err)
	}
	conn, socket, err := (adldap.SocketDialer{Dialer: dialer}).DialTLS(ctx, server, trust, adldap.TLSUnbounded)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to connect to protected LDAP: open TLS-protected LDAP connection: %w", errors.Join(err, diagnosticContextError(ctx)))
	}
	return conn, socket, nil
}

func prepareDiagnosticLDAPTLS(server string, buildTLS func(string) (*tls.Config, error)) (*tls.Config, error) {
	endpoint, err := adldap.ParseEndpoint(server)
	if err != nil {
		return nil, fmt.Errorf("prepare LDAP diagnostic endpoint: %w", fmt.Errorf("parse LDAP endpoint: %w", err))
	}
	if buildTLS == nil {
		return nil, errors.New("prepare LDAP diagnostic TLS: missing LDAP trust configuration")
	}
	config, err := buildTLS(endpoint.Hostname())
	if err != nil {
		return nil, fmt.Errorf("prepare LDAP diagnostic TLS: %w", err)
	}
	return config, nil
}

func trySPNCandidates(ctx context.Context, candidates []string, failure string, attempt func(string) error) (string, error) {
	failures := make([]error, 0, len(candidates))
	for _, spn := range candidates {
		if ctx.Err() != nil {
			break
		}
		err := attempt(spn)
		if err != nil {
			failures = append(failures, fmt.Errorf("SPN %q: %w", spn, err))
		}
		// A failed local GSS cleanup is not an alternate-SPN condition.
		if _, cleanupFailed := errors.AsType[*diagnosticGSSCleanupError](err); cleanupFailed {
			break
		}
		if ctx.Err() != nil {
			break
		}
		if err == nil {
			return spn, nil
		}
	}
	failures = append(failures, diagnosticContextError(ctx))
	if err := errors.Join(failures...); err != nil {
		return "", fmt.Errorf("%s: %w", failure, err)
	}
	return "", errors.New(failure)
}

func finishLDAPDiagnostic(conn io.Closer, operationErr error) error {
	if closeErr := conn.Close(); closeErr != nil {
		return errors.Join(operationErr, fmt.Errorf("close protected LDAP diagnostic connection: %w", closeErr))
	}
	return operationErr
}

func runTGS(
	ctx context.Context,
	progress *diagnosticProgress,
	configPath string,
	spn string,
) (string, error) {
	return kdcDiscovery(discoverKDC).tgs(ctx, progress, configPath, spn)
}

//nolint:cyclop,funlen,gocognit // Keep the same- and cross-realm stages and their progress gates visible in order.
func (discover kdcDiscovery) tgs(
	ctx context.Context,
	progress *diagnosticProgress,
	configPath string,
	spn string,
) (_ string, resultErr error) {
	cfg, err := loadDiagnosticConfiguration(ctx, progress.logger, progress, configPath)
	if err != nil {
		return "", err
	}

	if identityErr := validateDiagnosticIdentity(cfg.Kerberos, cfg.Domain.DNSDomain); identityErr != nil {
		return "", identityErr
	}

	if progressErr := progress.printf("Target SPN: %s", spn); progressErr != nil {
		return "", progressErr
	}

	spnRealm := diagnosticTargetRealm(spn, cfg.Domain.DNSDomain)

	joinedRealm := strings.ToUpper(cfg.Domain.DNSDomain)
	username, principalRealm := splitPrincipal(cfg.Kerberos.Principal, joinedRealm)

	// Determine if this is a cross-realm request
	isCrossRealm := !strings.EqualFold(spnRealm, principalRealm)

	if progressErr := progress.printf("Joined realm: %s", joinedRealm); progressErr != nil {
		return "", progressErr
	}
	if principalProgressErr := progress.printf(
		"Principal: %s (user=%s realm=%s)", cfg.Kerberos.Principal, username, principalRealm,
	); principalProgressErr != nil {
		return "", principalProgressErr
	}
	if realmProgressErr := progress.printf("Target realm: %s (cross-realm: %v)", spnRealm, isCrossRealm); realmProgressErr != nil {
		return "", realmProgressErr
	}

	// Discover KDCs
	kdcJoined, err := discover(ctx, cfg.Domain.DNSDomain)
	if err != nil {
		return "", fmt.Errorf("failed to discover KDC for %s: %w", cfg.Domain.DNSDomain, err)
	}
	if joinedKDCProgressErr := progress.printf("KDC for %s: %s", cfg.Domain.DNSDomain, kdcJoined); joinedKDCProgressErr != nil {
		return "", joinedKDCProgressErr
	}

	krb5confContent := formatKrb5Conf(principalRealm, kdcJoined)

	var kdcTarget string
	if isCrossRealm {
		kdcTarget, err = discover(ctx, strings.ToLower(strings.TrimPrefix(spnRealm, ".")))
		if err != nil {
			return "", fmt.Errorf("failed to discover KDC for %s: %w", spnRealm, err)
		}
		if targetKDCProgressErr := progress.printf("KDC for %s: %s", spnRealm, kdcTarget); targetKDCProgressErr != nil {
			return "", targetKDCProgressErr
		}

		krb5confContent += fmt.Sprintf("    %s = {\n        kdc = %s\n    }\n", spnRealm, kdcTarget)
	}

	// Write krb5.conf with both realms if cross-realm
	if contextErr := diagnosticContextError(ctx); contextErr != nil {
		return "", contextErr
	}
	krb5confPath, cleanup, err := writeKrb5Conf(krb5confContent)
	if err != nil {
		return "", fmt.Errorf("failed to create temp krb5.conf: %w", errors.Join(err, diagnosticContextError(ctx)))
	}
	defer func() { resultErr = errors.Join(resultErr, cleanup()) }()

	// Create Kerberos client
	krbClient, err := loadDiagnosticKerberos(
		ctx, progress.logger, username, principalRealm, cfg.Kerberos.Keytab, krb5confPath, progress.client,
	)
	if err != nil {
		return "", err
	}
	defer krbClient.Destroy()

	// Step 1: Get TGT for joined realm
	if tgtProgressErr := progress.printf("[STEP 1] Getting TGT for joined realm"); tgtProgressErr != nil {
		return "", tgtProgressErr
	}
	if asRequestProgressErr := progress.printf(
		"[KRB5] AS-REQ principal=%s realm=%s kdc=%s", cfg.Kerberos.Principal, principalRealm, kdcJoined,
	); asRequestProgressErr != nil {
		return "", asRequestProgressErr
	}
	if loginErr := krbClient.login(ctx); loginErr != nil {
		return "", fmt.Errorf("login failed: %w", loginErr)
	}
	if ctxErr := diagnosticContextError(ctx); ctxErr != nil {
		return "", ctxErr
	}
	tgtExpiry := formatDiagnosticExpiry(diagnosticTGTExpiry(krbClient.Client, principalRealm))
	if ctxErr := diagnosticContextError(ctx); ctxErr != nil {
		return "", ctxErr
	}
	if tgtProgressErr := progress.printf(
		"[KRB5] AS-REP principal=%s realm=%s (expires: %s)",
		cfg.Kerberos.Principal,
		principalRealm,
		tgtExpiry,
	); tgtProgressErr != nil {
		return "", tgtProgressErr
	}

	// Step 2: If cross-realm, get cross-realm TGT
	if isCrossRealm {
		if crossRealmErr := progress.getCrossRealmTGT(ctx, krbClient, spnRealm, principalRealm, kdcJoined); crossRealmErr != nil {
			return "", crossRealmErr
		}
	} else {
		// Step 2: Get TGS ticket (same realm)
		if ticketProgressErr := progress.printf("[STEP 2] Getting TGS ticket"); ticketProgressErr != nil {
			return "", ticketProgressErr
		}
	}
	requestKDC := kdcJoined
	if isCrossRealm {
		requestKDC = kdcTarget
	}
	if tgsRequestProgressErr := progress.printf("[KRB5] TGS-REQ spn=%s kdc=%s", spn, requestKDC); tgsRequestProgressErr != nil {
		return "", tgsRequestProgressErr
	}

	ticketSPN := stripSPNRealm(spn)
	ticket, etype, err := krbClient.serviceTicket(ctx, ticketSPN)
	if err != nil {
		return "", fmt.Errorf("failed to get service ticket for %s: %w", ticketSPN, err)
	}

	if err := diagnosticContextError(ctx); err != nil {
		return "", err
	}
	ticketExpiry := diagnosticTicketExpiry(krbClient.Client, ticketSPN)
	report := formatTGSReport(spn, &ticket, etype.KeyType, formatDiagnosticExpiry(ticketExpiry))
	if err := diagnosticContextError(ctx); err != nil {
		return "", err
	}
	return report, nil
}

func loadDiagnosticConfiguration(
	ctx context.Context,
	appLogger *logging.Logger, progress *diagnosticProgress,
	configPath string,
) (*appconfig.Config, error) {
	if admissionErr := diagnosticAdmissionError(ctx); admissionErr != nil {
		return nil, admissionErr
	}
	if err := progress.printf("Loading configuration from: %s", configPath); err != nil {
		return nil, err
	}
	cfg, err := appconfig.LoadConfig(appLogger, configPath)
	if err != nil {
		return nil, fmt.Errorf("failed to load configuration: %w", err)
	}
	return cfg, nil
}

func diagnosticAdmissionError(ctx context.Context) error {
	if err := diagnosticContextError(ctx); err != nil {
		return fmt.Errorf("diagnostic canceled before configuration: %w", err)
	}
	return nil
}

func diagnosticContextError(ctx context.Context) error {
	if ctx == nil {
		return nil
	}
	err := ctx.Err()
	if err == nil {
		return nil
	}
	cause := context.Cause(ctx)
	if !errors.Is(cause, err) {
		cause = errors.Join(err, cause)
	}
	return cause
}

func validateDiagnosticIdentity(kerberos *appconfig.KerberosConfig, dnsDomain string) error {
	if kerberos == nil || kerberos.Keytab == "" || kerberos.Principal == "" {
		return errors.New("kerberos config missing: keytab and principal are required")
	}
	if dnsDomain == "" {
		return errors.New("domain dns_domain is required")
	}
	return nil
}

func diagnosticTargetRealm(spn, dnsDomain string) string {
	realm := ""
	if idx := strings.LastIndex(spn, "@"); idx != -1 {
		realm = strings.ToUpper(spn[idx+1:])
	}
	if realm == "" {
		realm = strings.ToUpper(dnsDomain)
	}
	return realm
}

func splitPrincipal(principal, fallbackRealm string) (string, string) {
	username, realm, _ := strings.Cut(principal, "@")
	if realm == "" {
		realm = fallbackRealm
	}
	return username, realm
}

func stripSPNRealm(spn string) string {
	if idx := strings.LastIndex(spn, "@"); idx != -1 {
		return spn[:idx]
	}
	return spn
}

func buildSPNCandidates(cfg *appconfig.Config, realm string) []string {
	if cfg.Kerberos != nil && cfg.Kerberos.ServiceSPN != "" {
		spn := cfg.Kerberos.ServiceSPN
		spnCandidates := make([]string, 0, 2)
		spnCandidates = append(spnCandidates, spn)
		if !strings.Contains(spn, "@") {
			spnCandidates = append(spnCandidates, fmt.Sprintf("%s@%s", spn, realm))
		}
		return spnCandidates
	}

	host := extractHost(cfg.LDAP.Server)
	if host == "" {
		host = cfg.Domain.DNSDomain
	}
	shortHost, _, _ := strings.Cut(host, ".")
	baseCount := 4
	if cfg.Domain.Name != "" {
		baseCount = 8
	}
	spnCandidates := make([]string, 0, baseCount*2)
	spnCandidates = append(spnCandidates,
		"ldap/"+host,
		"ldap/"+shortHost,
		"host/"+host,
		"host/"+shortHost,
	)
	if cfg.Domain.Name != "" {
		spnCandidates = append(spnCandidates,
			fmt.Sprintf("ldap/%s/%s", host, cfg.Domain.Name),
			fmt.Sprintf("ldap/%s/%s", shortHost, cfg.Domain.Name),
			fmt.Sprintf("host/%s/%s", host, cfg.Domain.Name),
			fmt.Sprintf("host/%s/%s", shortHost, cfg.Domain.Name),
		)
	}

	for i := range baseCount {
		candidate := spnCandidates[i]
		if !strings.Contains(candidate, "@") {
			spnCandidates = append(spnCandidates, fmt.Sprintf("%s@%s", candidate, realm))
		}
	}

	return spnCandidates
}

func extractHost(ldapURL string) string {
	if ldapURL == "" {
		return ""
	}
	u, err := url.Parse(ldapURL)
	if err != nil {
		return strings.TrimPrefix(strings.TrimPrefix(ldapURL, "ldap://"), "ldaps://")
	}
	return u.Hostname()
}

func discoverKDC(ctx context.Context, dnsDomain string) (string, error) {
	return discoverKDCWithLookup(ctx, dnsDomain, lookupDiagnosticSRV)
}

func lookupDiagnosticSRV(ctx context.Context, service, proto, name string) (string, []*net.SRV, error) {
	var dialer net.Dialer
	return lookupDiagnosticSRVWithDial(ctx, service, proto, name, dialer.DialContext)
}

func lookupDiagnosticSRVWithDial(
	ctx context.Context,
	service, proto, name string,
	dial func(context.Context, string, string) (net.Conn, error),
) (_ string, _ []*net.SRV, resultErr error) {
	var mu sync.Mutex
	var sockets []net.Conn
	var closing bool
	var cancelCloseErr error
	closed := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		defer close(closed)
		mu.Lock()
		closing = true
		pending := sockets
		sockets = nil
		mu.Unlock()
		cancelCloseErr = closeDiagnosticDNSSockets(pending)
	})
	defer func() {
		if !stop() {
			<-closed
		}
		mu.Lock()
		pending := sockets
		sockets = nil
		mu.Unlock()
		resultErr = errors.Join(resultErr, cancelCloseErr, closeDiagnosticDNSSockets(pending))
	}()
	resolver := &net.Resolver{
		PreferGo: true,
		Dial: func(dialCtx context.Context, network, address string) (net.Conn, error) {
			socket, dialErr := dial(dialCtx, network, address)
			if dialErr != nil {
				return nil, fmt.Errorf("dial diagnostic DNS socket: %w", dialErr)
			}
			mu.Lock()
			if closing {
				mu.Unlock()
				return nil, fmt.Errorf("diagnostic DNS dial canceled: %w", errors.Join(
					diagnosticContextError(ctx), closeDiagnosticDNSSockets([]net.Conn{socket}),
				))
			}
			sockets = append(sockets, socket)
			mu.Unlock()
			return socket, nil
		},
	}
	canonical, records, lookupErr := resolver.LookupSRV(ctx, service, proto, name)
	if lookupErr != nil {
		return canonical, records, fmt.Errorf("resolve diagnostic DNS SRV: %w", lookupErr)
	}
	return canonical, records, nil
}

func closeDiagnosticDNSSockets(sockets []net.Conn) error {
	var failures []error
	for _, socket := range sockets {
		if err := socket.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			failures = append(failures, fmt.Errorf("%w: %w", errDiagnosticDNSSocketClose, err))
		}
	}
	return errors.Join(failures...)
}

type diagnosticSRVLookup func(context.Context, string, string, string) (string, []*net.SRV, error)

type diagnosticSRVCancellation struct {
	error
}

func (err *diagnosticSRVCancellation) Unwrap() error { return err.error }

func lookupDiagnosticSRVRecords(
	ctx context.Context,
	service string,
	lookup diagnosticSRVLookup,
) ([]*net.SRV, error) {
	if contextErr := diagnosticContextError(ctx); contextErr != nil {
		return nil, fmt.Errorf("DNS SRV lookup failed for %s: %w", service, &diagnosticSRVCancellation{contextErr})
	}
	_, addrs, err := lookup(ctx, "", "", service)
	if contextErr := diagnosticContextError(ctx); contextErr != nil {
		return nil, fmt.Errorf("DNS SRV lookup failed for %s: %w", service, &diagnosticSRVCancellation{errors.Join(err, contextErr)})
	}
	if err != nil {
		return nil, fmt.Errorf("DNS SRV lookup failed for %s: %w", service, err)
	}
	return addrs, nil
}

func discoverKDCWithLookup(
	ctx context.Context,
	dnsDomain string,
	lookup diagnosticSRVLookup,
) (string, error) {
	service := "_kerberos._tcp.dc._msdcs." + dnsDomain
	addrs, err := lookupDiagnosticSRVRecords(ctx, service, lookup)
	if err != nil {
		return "", err
	}
	if len(addrs) == 0 || addrs[0] == nil {
		return "", fmt.Errorf("no KDC SRV records for %s", service)
	}

	kdc := addrs[0]
	kdcAddr := strings.TrimSuffix(kdc.Target, ".")
	port := uint16(serviceport.Kerberos)
	if kdc.Port != 0 {
		port = kdc.Port
	}

	return net.JoinHostPort(kdcAddr, strconv.FormatUint(uint64(port), 10)), nil
}

func discoverDC(ctx context.Context, dnsDomain string, useTLS bool) (string, error) {
	return discoverDCWithLookup(ctx, dnsDomain, useTLS, lookupDiagnosticSRV)
}

func discoverDCWithLookup(
	ctx context.Context,
	dnsDomain string,
	useTLS bool,
	lookup diagnosticSRVLookup,
) (string, error) {
	service := "_ldap._tcp.dc._msdcs." + dnsDomain

	addrs, err := lookupDiagnosticSRVRecords(ctx, service, lookup)
	_, canceled := errors.AsType[*diagnosticSRVCancellation](err)
	if canceled || errors.Is(err, errDiagnosticDNSSocketClose) {
		return "", err
	}
	if err != nil || len(addrs) == 0 || addrs[0] == nil {
		port := serviceport.LDAPText()
		if useTLS {
			port = serviceport.LDAPSText()
		}
		return "ldap://" + net.JoinHostPort(dnsDomain, port), nil
	}

	dc := addrs[0]
	port := serviceport.LDAPText()
	if useTLS {
		port = serviceport.LDAPSText()
	}
	if dc.Port != 0 {
		port = strconv.FormatUint(uint64(dc.Port), 10)
	}

	return "ldap://" + net.JoinHostPort(strings.TrimSuffix(dc.Target, "."), port), nil
}

func formatKrb5Conf(realm, kdcAddr string) string {
	return fmt.Sprintf(`[libdefaults]
    dns_lookup_kdc = false
    default_realm = %s

[realms]
    %s = {
        kdc = %s
    }
`, realm, realm, kdcAddr)
}

func writeTempKrb5Conf(realm, kdcAddr string) (string, func() error, error) {
	return writeKrb5Conf(formatKrb5Conf(realm, kdcAddr))
}

func writeKrb5Conf(content string) (string, func() error, error) {
	file, err := os.CreateTemp("", "krb5-*.conf")
	if err != nil {
		return "", nil, fmt.Errorf("create temporary krb5.conf: %w", err)
	}
	return finishKrb5Conf(file, content, os.Remove)
}

type krb5ConfigFile interface {
	io.WriteCloser
	Name() string
}

func finishKrb5Conf(file krb5ConfigFile, content string, remove func(string) error) (string, func() error, error) {
	path := file.Name()
	cleanup := func() error {
		if err := remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("remove temporary krb5.conf %q: %w", path, err)
		}
		return nil
	}

	written, writeErr := io.WriteString(file, content)
	if writeErr == nil && written != len(content) {
		writeErr = io.ErrShortWrite
	}
	if writeErr != nil {
		writeErr = fmt.Errorf("write temporary krb5.conf %q: %w", path, writeErr)
	}
	closeErr := file.Close()
	if closeErr != nil {
		closeErr = fmt.Errorf("close temporary krb5.conf %q: %w", path, closeErr)
	}
	if writeErr != nil || closeErr != nil {
		return "", nil, errors.Join(writeErr, closeErr, cleanup())
	}

	return path, cleanup, nil
}
