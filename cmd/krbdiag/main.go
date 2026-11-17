package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/url"
	"os"
	"strings"

	"github.com/spf13/cobra"

	appconfig "github.com/otuschhoff/adbind/pkg/config"
	"github.com/otuschhoff/adbind/pkg/krb5"
	"github.com/otuschhoff/adbind/pkg/ldaptransport"
	"github.com/otuschhoff/gokrb5/v8/client"
	krbconfig "github.com/otuschhoff/gokrb5/v8/config"
	"github.com/otuschhoff/gokrb5/v8/keytab"
)

func main() {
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
		RunE: func(cmd *cobra.Command, args []string) error {
			return runLegacyDiscovery(configPath, debug)
		},
	}
	legacyCmd.Flags().StringVar(&configPath, "config", "config.yaml", "Path to configuration file")
	legacyCmd.Flags().BoolVar(&debug, "debug", true, "Enable debug output")

	tgsCmd := &cobra.Command{
		Use:   "tgs <spn>",
		Short: "Get a TGS ticket for the specified SPN",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runTGS(configPath, args[0])
		},
	}
	tgsCmd.Flags().StringVar(&configPath, "config", "config.yaml", "Path to configuration file")

	rootCmd.AddCommand(legacyCmd)
	rootCmd.AddCommand(tgsCmd)

	if err := rootCmd.Execute(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func runLegacyDiscovery(configPath string, debug bool) (resultErr error) {
	log.Printf("Loading configuration from: %s", configPath)
	cfg, err := appconfig.LoadConfig(configPath)
	if err != nil {
		return fmt.Errorf("failed to load configuration: %w", err)
	}
	if validateErr := cfg.Validate(); validateErr != nil {
		return fmt.Errorf("invalid LDAP diagnostic configuration: %w", validateErr)
	}

	if cfg.Kerberos == nil || cfg.Kerberos.Keytab == "" || cfg.Kerberos.Principal == "" {
		return fmt.Errorf("kerberos config missing: keytab and principal are required")
	}

	if cfg.Domain.DNSDomain == "" {
		return fmt.Errorf("domain dns_domain is required")
	}

	realm := strings.ToUpper(cfg.Domain.DNSDomain)
	kdcAddr, err := discoverKDC(cfg.Domain.DNSDomain)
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
	if loginErr := krbClient.Login(); loginErr != nil {
		return fmt.Errorf("login failed: %w", loginErr)
	}
	var ticketOK bool
	for _, spn := range spnCandidates {
		ticketSPN := stripSPNRealm(spn)
		log.Printf("Attempting GetServiceTicket for %s", ticketSPN)
		if _, _, ticketErr := krbClient.GetServiceTicket(ticketSPN); ticketErr != nil {
			log.Printf("GetServiceTicket failed for %s: %v", ticketSPN, ticketErr)
			continue
		}
		log.Printf("GetServiceTicket succeeded for %s", ticketSPN)
		spnCandidates = []string{spn}
		ticketOK = true
		break
	}
	if !ticketOK {
		return fmt.Errorf("GetServiceTicket failed for all SPN candidates")
	}
	log.Println("gokrb5 ticket retrieval: OK")

	log.Println("[STEP 2] LDAP GSSAPI bind")

	ldapURL := cfg.LDAP.Server
	if ldapURL == "" {
		ldapURL, err = discoverDC(cfg.Domain.DNSDomain, cfg.LDAP.UseTLS)
		if err != nil {
			return fmt.Errorf("failed to discover LDAP server: %w", err)
		}
	}

	endpoint, err := ldaptransport.Endpoint(ldapURL)
	if err != nil {
		return err
	}
	tlsConfig, err := cfg.LDAPTrust().TLSConfig(endpoint.Hostname())
	if err != nil {
		return err
	}
	conn, _, err := ldaptransport.Dial(context.Background(), ldapURL, tlsConfig, nil, nil)
	if err != nil {
		return fmt.Errorf("failed to connect to protected LDAP: %w", err)
	}
	defer func() { resultErr = finishLDAPDiagnostic(conn, resultErr) }()

	if debug {
		log.Println("LDAP packet dumps disabled to protect authentication tokens")
	}

	var bindOK bool
	for _, spn := range spnCandidates {
		log.Printf("Attempting GSSAPI bind for %s", spn)
		ticket, sessionKey, ticketErr := krbClient.GetServiceTicket(stripSPNRealm(spn))
		if ticketErr != nil {
			log.Printf("GetServiceTicket failed for %s: %v", spn, ticketErr)
			continue
		}
		gssClient := krb5.NewGSSAPIClient(krbClient, ticket, sessionKey, debug)
		if bindErr := conn.GSSAPIBind(gssClient, spn, ""); bindErr != nil {
			log.Printf("GSSAPI bind failed for %s: %v", spn, bindErr)
			continue
		}
		log.Printf("GSSAPI bind succeeded for %s", spn)
		bindOK = true
		break
	}
	if !bindOK {
		return fmt.Errorf("GSSAPI bind failed for all SPN candidates")
	}
	log.Println("GSSAPI bind: OK")
	return nil
}

func finishLDAPDiagnostic(conn io.Closer, operationErr error) error {
	if closeErr := conn.Close(); closeErr != nil {
		return errors.Join(operationErr, fmt.Errorf("close protected LDAP diagnostic connection: %w", closeErr))
	}
	return operationErr
}

func runTGS(configPath string, spn string) (resultErr error) {
	log.Printf("Loading configuration from: %s", configPath)
	cfg, err := appconfig.LoadConfig(configPath)
	if err != nil {
		return fmt.Errorf("failed to load configuration: %w", err)
	}

	if cfg.Kerberos == nil || cfg.Kerberos.Keytab == "" || cfg.Kerberos.Principal == "" {
		return fmt.Errorf("kerberos config missing: keytab and principal are required")
	}

	if cfg.Domain.DNSDomain == "" {
		return fmt.Errorf("domain dns_domain is required")
	}

	log.Printf("Target SPN: %s", spn)

	// Parse SPN to extract realm
	// SPNs can be: service/host, service/host@REALM, service/host/instance@REALM, etc.
	spnRealm := ""
	if idx := strings.LastIndex(spn, "@"); idx != -1 {
		spnRealm = strings.ToUpper(spn[idx+1:])
	}
	if spnRealm == "" {
		spnRealm = strings.ToUpper(cfg.Domain.DNSDomain)
	}

	joinedRealm := strings.ToUpper(cfg.Domain.DNSDomain)
	username, principalRealm := splitPrincipal(cfg.Kerberos.Principal, joinedRealm)

	// Determine if this is a cross-realm request
	isCrossRealm := !strings.EqualFold(spnRealm, principalRealm)

	log.Printf("Joined realm: %s", joinedRealm)
	log.Printf("Principal: %s (user=%s realm=%s)", cfg.Kerberos.Principal, username, principalRealm)
	log.Printf("Target realm: %s (cross-realm: %v)", spnRealm, isCrossRealm)

	// Discover KDCs
	kdcJoined, err := discoverKDC(cfg.Domain.DNSDomain)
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
		kdcTarget, err = discoverKDC(strings.ToLower(strings.TrimPrefix(spnRealm, ".")))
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
	if loginErr := krbClient.Login(); loginErr != nil {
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
		if _, _, ticketErr := krbClient.GetServiceTicket(crossRealmSPN); ticketErr != nil {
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
	ticket, etype, err := krbClient.GetServiceTicket(ticketSPN)
	if err != nil {
		return fmt.Errorf("failed to get service ticket for %s: %w", ticketSPN, err)
	}

	serviceExpiry, _ := ticketCache.GetTicketExpiry(krbClient, ticketSPN)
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

	return nil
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

func discoverKDC(dnsDomain string) (string, error) {
	return discoverKDCWithLookup(dnsDomain, net.LookupSRV)
}

func discoverKDCWithLookup(
	dnsDomain string,
	lookup func(string, string, string) (string, []*net.SRV, error),
) (string, error) {
	service := "_kerberos._tcp.dc._msdcs." + dnsDomain

	_, addrs, err := lookup("", "", service)
	if err != nil {
		return "", fmt.Errorf("DNS SRV lookup failed for %s: %w", service, err)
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

func discoverDC(dnsDomain string, useTLS bool) (string, error) {
	service := "_ldap._tcp.dc._msdcs." + dnsDomain

	_, addrs, err := net.LookupSRV("", "", service)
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
