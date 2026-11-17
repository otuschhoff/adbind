// Command krbdiag diagnoses Kerberos ticket acquisition and protected LDAP binds.
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/url"
	"os"
	"strings"
	"sync"

	"github.com/go-ldap/ldap/v3"
	"github.com/spf13/cobra"

	appconfig "github.com/otuschhoff/adbind/pkg/config"
	"github.com/otuschhoff/adbind/pkg/krb5"
	"github.com/otuschhoff/adbind/pkg/ldaptransport"
	"github.com/otuschhoff/gokrb5/v8/client"
	krbconfig "github.com/otuschhoff/gokrb5/v8/config"
	"github.com/otuschhoff/gokrb5/v8/keytab"
	"github.com/otuschhoff/gokrb5/v8/messages"
	"github.com/otuschhoff/gokrb5/v8/types"
)

var errDiagnosticDNSSocketClose = errors.New("close diagnostic DNS socket")

func main() {
	if err := newDiagnosticCommand().Execute(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func newDiagnosticCommand() *cobra.Command {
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
			return runLegacyDiscovery(cmd.Context(), configPath, debug)
		},
	}
	legacyCmd.Flags().StringVar(&configPath, "config", "config.yaml", "Path to configuration file")
	legacyCmd.Flags().BoolVar(&debug, "debug", true, "Enable debug output")

	tgsCmd := &cobra.Command{
		Use:   "tgs <spn>",
		Short: "Get a TGS ticket for the specified SPN",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runTGS(cmd.Context(), configPath, args[0])
		},
	}
	tgsCmd.Flags().StringVar(&configPath, "config", "config.yaml", "Path to configuration file")

	rootCmd.AddCommand(legacyCmd)
	rootCmd.AddCommand(tgsCmd)

	return rootCmd
}

func runLegacyDiscovery(ctx context.Context, configPath string, debug bool) (resultErr error) {
	cfg, err := loadDiagnosticConfiguration(ctx, configPath)
	if err != nil {
		return err
	}
	if validateErr := cfg.Validate(); validateErr != nil {
		return fmt.Errorf("invalid LDAP diagnostic configuration: %w", validateErr)
	}

	if identityErr := validateDiagnosticIdentity(cfg.Kerberos, cfg.Domain.DNSDomain); identityErr != nil {
		return identityErr
	}

	realm := strings.ToUpper(cfg.Domain.DNSDomain)
	kdcAddr, err := discoverKDC(ctx, cfg.Domain.DNSDomain)
	if err != nil {
		return fmt.Errorf("failed to discover KDC: %w", err)
	}
	log.Printf("KDC: %s", kdcAddr)

	krb5confPath, cleanup, err := writeTempKrb5Conf(realm, kdcAddr)
	if err != nil {
		return fmt.Errorf("failed to create krb5.conf: %w", err)
	}
	defer func() { resultErr = errors.Join(resultErr, cleanup()) }()

	username, principalRealm := splitPrincipal(cfg.Kerberos.Principal, realm)
	spnCandidates := buildSPNCandidates(cfg, realm)
	log.Printf("Using principal: %s (user=%s realm=%s)", cfg.Kerberos.Principal, username, principalRealm)
	log.Printf("SPN candidates: %s", strings.Join(spnCandidates, ", "))

	kt, err := keytab.Load(cfg.Kerberos.Keytab)
	if err != nil {
		return fmt.Errorf("failed to load keytab: %w", err)
	}

	krb5conf, err := krbconfig.Load(krb5confPath)
	if err != nil {
		return fmt.Errorf("failed to load krb5.conf: %w", err)
	}

	logger := log.New(os.Stderr, "KERBEROS-DIAG: ", log.LstdFlags)
	krbClient := client.NewWithKeytab(username, principalRealm, kt, krb5conf, client.DisablePAReqEncPARep(true), client.Logger(logger))
	defer krbClient.Destroy()
	krb5.NewConfigBuilder().EnsureTGSOptions(krbClient.Config)

	log.Println("[STEP 1] gokrb5 Login + GetServiceTicket")
	if loginErr := diagnosticLogin(ctx, krbClient.Login); loginErr != nil {
		return fmt.Errorf("login failed: %w", loginErr)
	}
	selectedSPN, err := trySPNCandidates(ctx, spnCandidates, "GetServiceTicket failed for all SPN candidates", func(spn string) error {
		ticketSPN := stripSPNRealm(spn)
		log.Printf("Attempting GetServiceTicket for %s", ticketSPN)
		if _, _, ticketErr := diagnosticServiceTicket(ctx, ticketSPN, krbClient.GetServiceTicket); ticketErr != nil {
			log.Printf("GetServiceTicket failed for %s: %v", ticketSPN, ticketErr)
			return fmt.Errorf("GetServiceTicket: %w", ticketErr)
		}
		log.Printf("GetServiceTicket succeeded for %s", ticketSPN)
		return nil
	})
	if err != nil {
		return err
	}
	spnCandidates = []string{selectedSPN}
	log.Println("gokrb5 ticket retrieval: OK")

	log.Println("[STEP 2] LDAP GSSAPI bind")
	return runLegacyLDAPBind(ctx, cfg, krbClient, spnCandidates, debug)
}

func runLegacyLDAPBind(
	ctx context.Context,
	cfg *appconfig.Config,
	krbClient *client.Client,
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
	err = runDiagnosticLDAPSession(ctx, conn, socket, func() error {
		if debug {
			log.Println("LDAP packet dumps disabled to protect authentication tokens")
		}

		_, bindErr := trySPNCandidates(ctx, spnCandidates, "GSSAPI bind failed for all SPN candidates", func(spn string) error {
			log.Printf("Attempting GSSAPI bind for %s", spn)
			ticket, sessionKey, ticketErr := diagnosticServiceTicket(ctx, stripSPNRealm(spn), krbClient.GetServiceTicket)
			if ticketErr != nil {
				log.Printf("GetServiceTicket failed for %s: %v", spn, ticketErr)
				return fmt.Errorf("GetServiceTicket for bind: %w", ticketErr)
			}
			gssClient := krb5.NewGSSAPIClient(krbClient, ticket, sessionKey, debug)
			attemptErr := errors.Join(conn.GSSAPIBind(gssClient, spn, ""), diagnosticContextError(ctx))
			if attemptErr != nil {
				log.Printf("GSSAPI bind failed for %s: %v", spn, attemptErr)
				return fmt.Errorf("GSSAPI bind: %w", attemptErr)
			}
			log.Printf("GSSAPI bind succeeded for %s", spn)
			return nil
		})
		return bindErr
	})
	if err != nil {
		return err
	}
	log.Println("GSSAPI bind: OK")
	return nil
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
	return ticket, key, errors.Join(err, diagnosticContextError(ctx))
}

func dialDiagnosticLDAP(ctx context.Context, server string, trust *tls.Config, dialer ldaptransport.Dialer) (*ldap.Conn, net.Conn, error) {
	if err := diagnosticContextError(ctx); err != nil {
		return nil, nil, fmt.Errorf("failed to connect to protected LDAP: %w", err)
	}
	conn, socket, err := ldaptransport.Dial(ctx, server, trust, dialer, nil)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to connect to protected LDAP: %w", errors.Join(err, diagnosticContextError(ctx)))
	}
	return conn, socket, nil
}

func prepareDiagnosticLDAPTLS(server string, buildTLS func(string) (*tls.Config, error)) (*tls.Config, error) {
	endpoint, err := ldaptransport.Endpoint(server)
	if err != nil {
		return nil, fmt.Errorf("prepare LDAP diagnostic endpoint: %w", err)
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

func runTGS(ctx context.Context, configPath string, spn string) (resultErr error) {
	cfg, err := loadDiagnosticConfiguration(ctx, configPath)
	if err != nil {
		return err
	}

	if identityErr := validateDiagnosticIdentity(cfg.Kerberos, cfg.Domain.DNSDomain); identityErr != nil {
		return identityErr
	}

	log.Printf("Target SPN: %s", spn)

	spnRealm := diagnosticTargetRealm(spn, cfg.Domain.DNSDomain)

	joinedRealm := strings.ToUpper(cfg.Domain.DNSDomain)
	username, principalRealm := splitPrincipal(cfg.Kerberos.Principal, joinedRealm)

	// Determine if this is a cross-realm request
	isCrossRealm := !strings.EqualFold(spnRealm, principalRealm)

	log.Printf("Joined realm: %s", joinedRealm)
	log.Printf("Principal: %s (user=%s realm=%s)", cfg.Kerberos.Principal, username, principalRealm)
	log.Printf("Target realm: %s (cross-realm: %v)", spnRealm, isCrossRealm)

	// Discover KDCs
	kdcJoined, err := discoverKDC(ctx, cfg.Domain.DNSDomain)
	if err != nil {
		return fmt.Errorf("failed to discover KDC for %s: %w", cfg.Domain.DNSDomain, err)
	}
	log.Printf("KDC for %s: %s", cfg.Domain.DNSDomain, kdcJoined)

	krb5confContent := fmt.Sprintf(`[libdefaults]
    dns_lookup_kdc = false
    default_realm = %s

[realms]
    %s = {
        kdc = %s
    }
`, principalRealm, principalRealm, kdcJoined)

	var kdcTarget string
	if isCrossRealm {
		kdcTarget, err = discoverKDC(ctx, strings.ToLower(strings.TrimPrefix(spnRealm, ".")))
		if err != nil {
			return fmt.Errorf("failed to discover KDC for %s: %w", spnRealm, err)
		}
		log.Printf("KDC for %s: %s", spnRealm, kdcTarget)

		krb5confContent += fmt.Sprintf(`    %s = {
        kdc = %s
    }
`, spnRealm, kdcTarget)
	}

	// Write krb5.conf with both realms if cross-realm
	krb5confPath, cleanup, err := writeKrb5Conf(krb5confContent)
	if err != nil {
		return fmt.Errorf("failed to create temp krb5.conf: %w", err)
	}
	defer func() { resultErr = errors.Join(resultErr, cleanup()) }()

	// Load keytab and config
	kt, err := keytab.Load(cfg.Kerberos.Keytab)
	if err != nil {
		return fmt.Errorf("failed to load keytab: %w", err)
	}

	krb5conf, err := krbconfig.Load(krb5confPath)
	if err != nil {
		return fmt.Errorf("failed to load krb5.conf: %w", err)
	}

	// Create Kerberos client
	logger := log.New(os.Stderr, "KERBEROS-DIAG: ", log.LstdFlags)
	krbClient := client.NewWithKeytab(username, principalRealm, kt, krb5conf, client.DisablePAReqEncPARep(true), client.Logger(logger))
	defer krbClient.Destroy()
	krb5.NewConfigBuilder().EnsureTGSOptions(krbClient.Config)
	ticketCache := krb5.NewTicketCache()

	// Step 1: Get TGT for joined realm
	log.Println("[STEP 1] Getting TGT for joined realm")
	log.Printf("[KRB5] AS-REQ principal=%s realm=%s kdc=%s", cfg.Kerberos.Principal, principalRealm, kdcJoined)
	if loginErr := diagnosticLogin(ctx, krbClient.Login); loginErr != nil {
		return fmt.Errorf("login failed: %w", loginErr)
	}
	tgtExpiry, _ := ticketCache.GetTGTExpiry(krbClient, principalRealm)
	log.Printf(
		"[KRB5] AS-REP principal=%s realm=%s (expires: %s)",
		cfg.Kerberos.Principal,
		principalRealm,
		ticketCache.FormatExpiry(tgtExpiry),
	)

	// Step 2: If cross-realm, get cross-realm TGT
	if isCrossRealm {
		log.Println("[STEP 2] Getting cross-realm TGT")
		crossRealmTGT := fmt.Sprintf("krbtgt/%s@%s", spnRealm, principalRealm)
		crossRealmSPN := stripSPNRealm(crossRealmTGT)
		log.Printf("[KRB5] TGS-REQ spn=%s kdc=%s", crossRealmSPN, kdcJoined)
		if _, _, ticketErr := diagnosticServiceTicket(ctx, crossRealmSPN, krbClient.GetServiceTicket); ticketErr != nil {
			return fmt.Errorf("failed to get cross-realm TGT %s: %w", crossRealmTGT, ticketErr)
		}
		crossRealmExpiry, _ := ticketCache.GetTicketExpiry(krbClient, crossRealmSPN)
		log.Printf(
			"[KRB5] TGS-REP spn=%s realm=%s (expires: %s)",
			crossRealmSPN,
			principalRealm,
			ticketCache.FormatExpiry(crossRealmExpiry),
		)

		// Step 3: Get TGS ticket from target realm KDC
		log.Println("[STEP 3] Getting TGS ticket from target realm")
		log.Printf("[KRB5] TGS-REQ spn=%s kdc=%s", spn, kdcTarget)
	} else {
		// Step 2: Get TGS ticket (same realm)
		log.Println("[STEP 2] Getting TGS ticket")
		log.Printf("[KRB5] TGS-REQ spn=%s kdc=%s", spn, kdcJoined)
	}

	ticketSPN := stripSPNRealm(spn)
	ticket, etype, err := diagnosticServiceTicket(ctx, ticketSPN, krbClient.GetServiceTicket)
	if err != nil {
		return fmt.Errorf("failed to get service ticket for %s: %w", ticketSPN, err)
	}

	serviceExpiry, _ := ticketCache.GetTicketExpiry(krbClient, ticketSPN)
	return reportDiagnosticResult(ctx, func() {
		log.Printf(
			"[KRB5] TGS-REP spn=%s realm=%s etype=%d kvno=%d (expires: %s)",
			ticketSPN,
			ticket.Realm,
			ticket.EncPart.EType,
			ticket.EncPart.KVNO,
			ticketCache.FormatExpiry(serviceExpiry),
		)

		log.Println("")
		log.Println("[SUCCESS] TGS ticket acquired successfully")
		log.Printf("SPN: %s", spn)
		log.Printf("Realm: %s", ticket.Realm)
		log.Printf("Encryption type: %d", ticket.EncPart.EType)
		log.Printf("Key version number: %d", ticket.EncPart.KVNO)
		log.Printf("Expires: %s", ticketCache.FormatExpiry(serviceExpiry))
		log.Printf("Encrypted part length: %d bytes", len(ticket.EncPart.Cipher))
		log.Printf("Session key type: %d", etype.KeyType)
	})
}

func reportDiagnosticResult(ctx context.Context, report func()) error {
	if err := diagnosticContextError(ctx); err != nil {
		return err
	}
	report()
	return diagnosticContextError(ctx)
}

func loadDiagnosticConfiguration(ctx context.Context, configPath string) (*appconfig.Config, error) {
	if admissionErr := diagnosticAdmissionError(ctx); admissionErr != nil {
		return nil, admissionErr
	}
	log.Printf("Loading configuration from: %s", configPath)
	cfg, err := appconfig.LoadConfig(configPath)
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
		return fmt.Errorf("kerberos config missing: keytab and principal are required")
	}
	if dnsDomain == "" {
		return fmt.Errorf("domain dns_domain is required")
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
	spnCandidates := []string{}
	if cfg.Kerberos != nil && cfg.Kerberos.ServiceSPN != "" {
		spn := cfg.Kerberos.ServiceSPN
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
	shortHost := strings.Split(host, ".")[0]
	spnCandidates = append(spnCandidates,
		fmt.Sprintf("ldap/%s", host),
		fmt.Sprintf("ldap/%s", shortHost),
		fmt.Sprintf("host/%s", host),
		fmt.Sprintf("host/%s", shortHost),
	)
	if cfg.Domain.Name != "" {
		spnCandidates = append(spnCandidates,
			fmt.Sprintf("ldap/%s/%s", host, cfg.Domain.Name),
			fmt.Sprintf("ldap/%s/%s", shortHost, cfg.Domain.Name),
			fmt.Sprintf("host/%s/%s", host, cfg.Domain.Name),
			fmt.Sprintf("host/%s/%s", shortHost, cfg.Domain.Name),
		)
	}

	baseCandidates := append([]string(nil), spnCandidates...)
	for _, candidate := range baseCandidates {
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
	if len(addrs) == 0 {
		return "", fmt.Errorf("no KDC SRV records for %s", service)
	}

	kdc := addrs[0]
	kdcAddr := strings.TrimSuffix(kdc.Target, ".")
	port := uint16(88)
	if kdc.Port != 0 {
		port = kdc.Port
	}

	return fmt.Sprintf("%s:%d", kdcAddr, port), nil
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
	if err != nil || len(addrs) == 0 {
		port := "389"
		if useTLS {
			port = "636"
		}
		return fmt.Sprintf("ldap://%s:%s", dnsDomain, port), nil
	}

	dc := addrs[0]
	port := "389"
	if useTLS {
		port = "636"
	}
	if dc.Port != 0 {
		port = fmt.Sprintf("%d", dc.Port)
	}

	return fmt.Sprintf("ldap://%s:%s", strings.TrimSuffix(dc.Target, "."), port), nil
}

func writeTempKrb5Conf(realm, kdcAddr string) (string, func() error, error) {
	krb5confContent := fmt.Sprintf(`[libdefaults]
    dns_lookup_kdc = false
    default_realm = %s

[realms]
    %s = {
        kdc = %s
    }
`, realm, realm, kdcAddr)

	return writeKrb5Conf(krb5confContent)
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
