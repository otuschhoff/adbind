package main

import (
	"cmp"
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/otuschhoff/adbind/ad/adclient"
	"github.com/otuschhoff/adbind/ad/addns"
	"github.com/otuschhoff/adbind/ad/directory"
	adkrb "github.com/otuschhoff/adbind/ad/kerberos"
	adkeytab "github.com/otuschhoff/adbind/ad/kerberos/keytab"
	krbprompt "github.com/otuschhoff/adbind/ad/kerberos/prompt"
	"github.com/otuschhoff/adbind/ad/observe"
	"github.com/otuschhoff/adbind/pkg/logging"
	"github.com/otuschhoff/adbind/pki"
	krbclient "github.com/otuschhoff/gokrb5/v9/client"
	"github.com/otuschhoff/gokrb5/v9/config"
	"github.com/otuschhoff/gokrb5/v9/credentials"
	"github.com/otuschhoff/gokrb5/v9/iana/errorcode"
	"github.com/otuschhoff/gokrb5/v9/keytab"
	"github.com/otuschhoff/gokrb5/v9/messages"
	"github.com/otuschhoff/tblx"
	tblxcli "github.com/otuschhoff/tblx/cli"
)

const (
	maxPKIPasswordAttempts = 3
	pkiDateLayout          = "2006-01-02"
	pkiTimeLayout          = "15:04"
	pkiDateTimeLayout      = "2006-01-02 15:04"
)

type pkiPasswordPromptFunc func(context.Context, krbprompt.PasswordRequest) (string, []byte, error)

type pkiConfig struct {
	host        string
	ca          string
	domain      string
	spn         string
	krb5Conf    string
	ccache      string
	keytabPath  string
	principal   string
	passwordEnv string
	noPrompt    bool
	auth        string
	level       string
	timeout     time.Duration
	debug       bool

	promptFn          pkiPasswordPromptFunc
	promptedClient    *krbclient.Client
	promptedPrincipal string
	promptedRealm     string
	promptedPassword  []byte
	cachedLogger      *slog.Logger
}

func (c *pkiConfig) clearSecrets() {
	if c == nil {
		return
	}
	clear(c.promptedPassword)
	c.promptedPassword = nil
	c.promptedClient = nil
}

func wrapPKICommandCleanup(cmd *cobra.Command, cleanup func()) {
	if cmd.RunE != nil {
		orig := cmd.RunE
		cmd.RunE = func(c *cobra.Command, args []string) error {
			defer cleanup()
			return orig(c, args)
		}
	}
	for _, sub := range cmd.Commands() {
		wrapPKICommandCleanup(sub, cleanup)
	}
}

func newPKICmd(_ *logging.Logger) *cobra.Command {
	cmd, _ := newPKICmdWithConfig()
	return cmd
}

func newPKICmdWithConfig() (*cobra.Command, *pkiConfig) {
	cfg := &pkiConfig{}

	cmd := &cobra.Command{
		Use:   "pki",
		Short: "Interact with Active Directory Certificate Services (ADCS)",
		Long:  "Discover CAs, inspect CA properties and templates, enroll certificates, and administer ADCS via MS-WCCE, MS-ICPR, MS-CSRA, MS-OCSPA, and MS-XCEP.",
	}

	pf := cmd.PersistentFlags()
	pf.StringVar(&cfg.host, "host", "", "Target PKI / ADCS server hostname or FQDN (auto-discovered from AD if omitted)")
	pf.StringVar(&cfg.ca, "ca", "", "CA common name or sanitized name (auto-discovered from AD if omitted)")
	pf.StringVar(&cfg.domain, "domain", "", "AD DNS domain for CA discovery (default: Kerberos realm lowercased)")
	pf.StringVar(&cfg.spn, "spn", "", "Kerberos target SPN override (default: HOST/<host>)")
	pf.StringVar(&cfg.krb5Conf, "krb5-conf", "", "Path to krb5.conf (default: $KRB5_CONFIG or /etc/krb5.conf)")
	pf.StringVar(&cfg.ccache, "ccache", "", "Kerberos ccache path/name (default: $KRB5CCNAME or /tmp/krb5cc_<uid>)")
	pf.StringVar(&cfg.keytabPath, "keytab", "", "Path to Kerberos keytab file (auto-guesses principal if --principal is omitted)")
	pf.StringVar(&cfg.principal, "principal", "", "Kerberos principal user@REALM (optional for --keytab or interactive prompt; required for --password-env)")
	pf.StringVar(&cfg.passwordEnv, "password-env", "", "Environment variable holding password for --principal")
	pf.BoolVar(&cfg.noPrompt, "no-prompt", false, "Disable interactive password prompt when no keytab or ccache is available")
	pf.StringVar(&cfg.auth, "auth", "krb5", "RPC authentication provider: krb5 or spnego")
	pf.StringVar(&cfg.level, "level", "privacy", "RPC authentication level: privacy, integrity, or connect")
	pf.DurationVar(&cfg.timeout, "timeout", pki.DefaultTimeout, "Network / RPC timeout")
	pf.BoolVarP(&cfg.debug, "debug", "d", false, "Enable debug logging to stderr")

	cmd.AddCommand(
		newPKIDiscoverCmd(cfg),
		newPKIWCCECmd(cfg),
		newPKIICPRCmd(cfg),
		newPKICSRACmd(cfg),
		newPKIOCSPACmd(cfg),
		newPKIXCEPCmd(cfg),
	)
	wrapPKICommandCleanup(cmd, cfg.clearSecrets)

	return cmd, cfg
}

func (c *pkiConfig) logger() *slog.Logger {
	if c.cachedLogger != nil {
		return c.cachedLogger
	}
	if !c.debug {
		c.cachedLogger = slog.New(slog.DiscardHandler)
	} else {
		c.cachedLogger = slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelDebug}))
	}
	return c.cachedLogger
}

func (c *pkiConfig) buildPKIOptions(ctx context.Context, needCA bool) (pki.Options, error) {
	authProv, err := pki.ParseAuthProvider(c.auth)
	if err != nil {
		return pki.Options{}, fmt.Errorf("parse --auth: %w", err)
	}
	authLvl, err := pki.ParseAuthLevel(c.level)
	if err != nil {
		return pki.Options{}, fmt.Errorf("parse --level: %w", err)
	}
	krb, err := c.newKerberosClient(ctx)
	if err != nil {
		return pki.Options{}, err
	}
	host, ca, err := c.resolveHostAndCA(ctx, krb, needCA)
	if err != nil {
		return pki.Options{}, err
	}
	return pki.Options{
		Host:     host,
		CA:       ca,
		SPN:      c.spn,
		Auth:     authProv,
		Level:    authLvl,
		Timeout:  c.timeout,
		Logger:   c.logger(),
		Kerberos: krb,
	}, nil
}

func (c *pkiConfig) newKerberosClient(ctx context.Context) (*krbclient.Client, error) {
	krbConfPath := cmp.Or(c.krb5Conf, os.Getenv("KRB5_CONFIG"), "/etc/krb5.conf")
	krbCfg, err := config.Load(krbConfPath)
	if err != nil {
		return nil, fmt.Errorf("load krb5 config %q: %w", krbConfPath, err)
	}

	switch {
	case c.keytabPath != "":
		return c.loginKeytab(krbCfg)
	case c.passwordEnv != "":
		return c.loginPasswordEnv(krbCfg)
	default:
		return c.loginCCacheOrPrompt(ctx, krbCfg)
	}
}

func (c *pkiConfig) loginKeytab(krbCfg *config.Config) (*krbclient.Client, error) {
	user, realm, err := c.resolveKeytabPrincipal(c.keytabPath)
	if err != nil {
		return nil, err
	}
	kt, err := keytab.Load(c.keytabPath)
	if err != nil {
		return nil, fmt.Errorf("load keytab %q: %w", c.keytabPath, err)
	}
	cl, err := krbclient.NewWithKeytab(user, realm, kt, krbCfg)
	if err != nil {
		return nil, fmt.Errorf("create kerberos keytab client: %w", err)
	}
	if err := cl.Login(); err != nil {
		return nil, fmt.Errorf("kerberos keytab login: %w", err)
	}
	return cl, nil
}

func (c *pkiConfig) resolveKeytabPrincipal(path string) (string, string, error) {
	if strings.TrimSpace(c.principal) != "" {
		user, realm, err := splitPKIPrincipal(c.principal)
		if err != nil {
			return "", "", fmt.Errorf("invalid --principal: %w", err)
		}
		return user, realm, nil
	}
	entries, err := adkeytab.Inspect(path)
	if err != nil {
		return "", "", fmt.Errorf("inspect keytab %q: %w", path, err)
	}
	hostname, _ := os.Hostname()
	user, realm, err := selectPKIKeytabPrincipal(entries, hostname, strings.ToUpper(strings.TrimSpace(c.domain)))
	if err != nil {
		return "", "", fmt.Errorf("select principal from keytab %q (specify --principal explicitly): %w", path, err)
	}
	c.logger().Debug("selected keytab principal", "user", user, "realm", realm)
	return user, realm, nil
}

func selectPKIKeytabPrincipal(entries []adkeytab.EntryMetadata, localHostname, realmHint string) (string, string, error) {
	shortHost, _, _ := strings.Cut(strings.TrimSpace(localHostname), ".")
	if sel, err := adkeytab.SelectPrincipal(entries, "", shortHost, realmHint); err == nil {
		if user, realm, splitErr := splitPKIPrincipal(sel.Principal); splitErr == nil && !strings.Contains(user, "/") {
			return user, realm, nil
		}
	}
	// Fall back to any single-component machine or user principal (e.g. user keytab).
	var firstUser, firstRealm string
	for _, e := range entries {
		if len(e.Components) != 1 || e.Components[0] == "" || e.Realm == "" || (realmHint != "" && !strings.EqualFold(e.Realm, realmHint)) {
			continue
		}
		if strings.HasSuffix(e.Components[0], "$") && len(e.Components[0]) > 1 {
			return e.Components[0], e.Realm, nil
		}
		firstUser = cmp.Or(firstUser, e.Components[0])
		firstRealm = cmp.Or(firstRealm, e.Realm)
	}
	if firstUser != "" {
		return firstUser, firstRealm, nil
	}
	return "", "", errors.New("no machine ($-suffixed) or user principal found (only service principals present)")
}

func (c *pkiConfig) loginPasswordEnv(krbCfg *config.Config) (*krbclient.Client, error) {
	user, realm, err := splitPKIPrincipal(c.principal)
	if err != nil {
		return nil, fmt.Errorf("--password-env requires --principal: %w", err)
	}
	pw, ok := os.LookupEnv(c.passwordEnv)
	if !ok {
		return nil, fmt.Errorf("environment variable %q is not set", c.passwordEnv)
	}
	cl, err := krbclient.NewWithPassword(user, realm, pw, krbCfg)
	if err != nil {
		return nil, fmt.Errorf("create kerberos password client: %w", err)
	}
	if err := cl.Login(); err != nil {
		return nil, fmt.Errorf("kerberos password login: %w", err)
	}
	return cl, nil
}

func (c *pkiConfig) defaultCCacheName() string {
	if cc := cmp.Or(c.ccache, os.Getenv("KRB5CCNAME")); cc != "" {
		return cc
	}
	if runtime.GOOS == "windows" {
		return ""
	}
	return fmt.Sprintf("/tmp/krb5cc_%d", os.Getuid())
}

func (c *pkiConfig) loginCCacheOrPrompt(ctx context.Context, krbCfg *config.Config) (*krbclient.Client, error) {
	if c.promptedClient != nil {
		return c.promptedClient, nil
	}

	ccName := c.defaultCCacheName()
	cl, ccRealm, err := tryLoadCCacheClient(ctx, ccName, krbCfg)
	if err == nil {
		return cl, nil
	}

	if c.ccache != "" {
		return nil, fmt.Errorf("load ccache %q: %w", ccName, err)
	}
	if c.noPrompt {
		return nil, fmt.Errorf("no usable keytab or ccache available (%s: %w); interactive prompt disabled (--no-prompt)", ccName, err)
	}
	if c.domain == "" && ccRealm != "" {
		c.domain = strings.ToLower(strings.TrimSuffix(ccRealm, "."))
	}

	c.logger().Debug("no valid ccache available, falling back to interactive password prompt", "ccache", ccName, "err", err)
	return c.loginInteractivePassword(ctx, krbCfg)
}

func tryLoadCCacheClient(ctx context.Context, ccName string, krbCfg *config.Config) (*krbclient.Client, string, error) {
	cc, err := credentials.LoadCCacheContext(ctx, ccName)
	if err != nil {
		return nil, "", fmt.Errorf("load ccache: %w", err)
	}
	ccRealm := strings.TrimSpace(cc.GetClientRealm())
	if !pkiCCacheHasValidTGT(cc, time.Now().UTC()) {
		return nil, ccRealm, errors.New("kerberos ccache TGT is missing or expired")
	}
	cl, err := krbclient.NewFromCCache(cc, krbCfg)
	if err != nil {
		return nil, ccRealm, fmt.Errorf("init ccache client: %w", err)
	}
	return cl, ccRealm, nil
}

func pkiCCacheHasValidTGT(cc *credentials.CCache, now time.Time) bool {
	if cc == nil {
		return false
	}
	realm := strings.TrimSpace(cc.GetClientRealm())
	if offset, ok := cc.KDCTimeOffset(); ok {
		now = now.Add(offset)
	}
	for _, entry := range cc.GetEntries() {
		if entry == nil || entry.EndTime.IsZero() || !now.Before(entry.EndTime) {
			continue
		}
		parts := entry.Server.PrincipalName.NameString
		if len(parts) >= 2 && parts[0] == "krbtgt" && (realm == "" || strings.EqualFold(parts[1], realm)) {
			return true
		}
	}
	return false
}

func (c *pkiConfig) resolveInteractiveDomain(ctx context.Context, krbCfg *config.Config) (string, string, error) {
	if p := strings.TrimSpace(c.principal); p != "" {
		user, realm, err := splitPKIPrincipal(p)
		if err != nil {
			return "", "", fmt.Errorf("invalid --principal: %w", err)
		}
		return strings.ToLower(strings.TrimSuffix(realm, ".")), user + "@" + strings.ToUpper(realm), nil
	}
	if d := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(c.domain), ".")); d != "" {
		return d, "", nil
	}
	if krbCfg != nil && strings.TrimSpace(krbCfg.LibDefaults.DefaultRealm) != "" {
		return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(krbCfg.LibDefaults.DefaultRealm), ".")), "", nil
	}
	if host := pki.CanonicalLocalHost(ctx, ""); host != "" {
		if _, dom, ok := strings.Cut(host, "."); ok && dom != "" {
			return dom, "", nil
		}
	}
	return "", "", errors.New("cannot determine AD domain/realm for interactive login (specify --domain, --principal, or default_realm in krb5.conf)")
}

func (c *pkiConfig) loginInteractivePassword(ctx context.Context, krbCfg *config.Config) (*krbclient.Client, error) {
	domain, expectedPrincipal, err := c.resolveInteractiveDomain(ctx, krbCfg)
	if err != nil {
		return nil, err
	}
	prompt := c.promptFn
	if prompt == nil {
		prompt = krbprompt.Password
	}

	for attempt := 1; attempt <= maxPKIPasswordAttempts; attempt++ {
		if err := ctx.Err(); err != nil {
			return nil, fmt.Errorf("interactive login canceled: %w", err)
		}
		principal, password, err := prompt(ctx, krbprompt.PasswordRequest{
			Domain:                domain,
			ExpectedPrincipal:     expectedPrincipal,
			SuppressPersistNotice: true,
			Attempt:               attempt,
			MaxAttempts:           maxPKIPasswordAttempts,
		})
		if err != nil {
			return nil, fmt.Errorf("read password: %w", err)
		}

		cl, user, realm, retry, err := tryPasswordLogin(krbCfg, principal, password)
		if err == nil {
			clear(c.promptedPassword)
			c.promptedClient = cl
			c.promptedPrincipal = user + "@" + realm
			c.promptedRealm = realm
			c.promptedPassword = password
			return cl, nil
		}
		clear(password)
		if retry && attempt < maxPKIPasswordAttempts {
			c.logger().Debug("interactive password rejected, retrying", "attempt", attempt, "err", err)
			continue
		}
		return nil, err
	}

	return nil, errors.New("kerberos password login failed after maximum attempts")
}

func tryPasswordLogin(krbCfg *config.Config, principal string, password []byte) (*krbclient.Client, string, string, bool, error) {
	user, realm, err := splitPKIPrincipal(principal)
	if err != nil {
		return nil, "", "", false, err
	}
	cl, err := krbclient.NewWithPassword(user, realm, string(password), krbCfg)
	if err != nil {
		return nil, "", "", false, fmt.Errorf("create kerberos password client: %w", err)
	}
	if err := cl.Login(); err != nil {
		return nil, "", "", isPKIPasswordRetryable(err), fmt.Errorf("kerberos password login: %w", err)
	}
	return cl, user, realm, false, nil
}

func isPKIPasswordRetryable(err error) bool {
	krbErr, ok := errors.AsType[messages.KRBError](err)
	if !ok {
		return false
	}
	switch krbErr.ErrorCode {
	case errorcode.KDC_ERR_PREAUTH_FAILED,
		errorcode.KRB_AP_ERR_BAD_INTEGRITY,
		errorcode.KDC_ERR_C_PRINCIPAL_UNKNOWN:
		return true
	default:
		return false
	}
}

func (c *pkiConfig) openADClient(ctx context.Context, realmHint string) (*adclient.Client, error) {
	credsOpts, realm, err := c.buildADKerberosOptions(ctx, realmHint)
	if err != nil {
		return nil, err
	}

	domain := strings.TrimSpace(c.domain)
	if domain == "" {
		domain = strings.ToLower(strings.TrimSuffix(realm, "."))
	}
	if domain == "" {
		return nil, errors.New("cannot determine AD DNS domain (specify --domain or configure default_realm in krb5.conf)")
	}
	if credsOpts.Realm == "" {
		credsOpts.Realm = strings.ToUpper(domain)
	}

	var hooks observe.Hooks
	if c.debug {
		hooks.Logger = c.logger()
	}

	adCli, err := adclient.NewAD(adclient.ADOptions{
		DNS: addns.Options{
			Domain:              domain,
			QualificationPolicy: addns.QualificationNamespaceOnly,
		},
		Credentials: credsOpts,
		Protection:  "gss_seal",
		Hooks:       hooks,
	})
	if err != nil {
		return nil, fmt.Errorf("create AD client for domain %q: %w", domain, err)
	}
	return adCli, nil
}

func (c *pkiConfig) buildADKerberosOptions(ctx context.Context, realmHint string) (adkrb.Options, string, error) {
	realm := strings.ToUpper(strings.TrimSpace(realmHint))
	if realm == "" && strings.TrimSpace(c.domain) != "" {
		realm = strings.ToUpper(strings.TrimSuffix(strings.TrimSpace(c.domain), "."))
	}

	switch {
	case c.keytabPath != "":
		return c.adKeytabOptions(realm)
	case c.passwordEnv != "":
		return c.adPasswordEnvOptions(realm)
	default:
		return c.adCCacheOrPromptOptions(ctx, realm)
	}
}

func (c *pkiConfig) adKeytabOptions(realm string) (adkrb.Options, string, error) {
	absKeytab, err := filepath.Abs(c.keytabPath)
	if err != nil {
		return adkrb.Options{}, "", fmt.Errorf("resolve keytab path %q: %w", c.keytabPath, err)
	}
	user, ktRealm, err := c.resolveKeytabPrincipal(absKeytab)
	if err != nil {
		return adkrb.Options{}, "", err
	}
	realm = cmp.Or(realm, ktRealm)
	return adkrb.Options{
		Source:    adkrb.SourceKeytab,
		Keytab:    absKeytab,
		Principal: user + "@" + ktRealm,
		Realm:     realm,
	}, realm, nil
}

func (c *pkiConfig) adPasswordEnvOptions(realm string) (adkrb.Options, string, error) {
	user, pRealm, err := splitPKIPrincipal(c.principal)
	if err != nil {
		return adkrb.Options{}, "", fmt.Errorf("--password-env requires --principal: %w", err)
	}
	pw, ok := os.LookupEnv(c.passwordEnv)
	if !ok {
		return adkrb.Options{}, "", fmt.Errorf("environment variable %q is not set", c.passwordEnv)
	}
	realm = cmp.Or(realm, pRealm)
	return adkrb.Options{
		Source:    adkrb.SourcePassword,
		Principal: user + "@" + pRealm,
		Password:  pw,
		Realm:     realm,
	}, realm, nil
}

func (c *pkiConfig) adCCacheOrPromptOptions(ctx context.Context, realm string) (adkrb.Options, string, error) {
	if c.promptedPrincipal != "" && len(c.promptedPassword) > 0 {
		effRealm := cmp.Or(realm, c.promptedRealm)
		return adkrb.Options{
			Source:    adkrb.SourcePassword,
			Principal: c.promptedPrincipal,
			Password:  string(c.promptedPassword),
			Realm:     effRealm,
		}, effRealm, nil
	}

	ccName := c.defaultCCacheName()
	opts, ccRealm, loadErr := loadADCCacheOptions(ctx, ccName, realm)
	if loadErr == nil {
		return opts, ccRealm, nil
	}
	if c.ccache != "" || c.noPrompt {
		return adkrb.Options{}, "", fmt.Errorf("load ccache %q: %w", ccName, loadErr)
	}
	if _, err := c.newKerberosClient(ctx); err != nil {
		return adkrb.Options{}, "", err
	}
	effRealm := cmp.Or(realm, c.promptedRealm)
	return adkrb.Options{
		Source:    adkrb.SourcePassword,
		Principal: c.promptedPrincipal,
		Password:  string(c.promptedPassword),
		Realm:     effRealm,
	}, effRealm, nil
}

func loadADCCacheOptions(ctx context.Context, ccName, realm string) (adkrb.Options, string, error) {
	absCCache, err := normalizePKICCachePath(ccName)
	if err != nil {
		return adkrb.Options{}, "", fmt.Errorf("resolve ccache path %q: %w", ccName, err)
	}
	cc, err := credentials.LoadCCacheContext(ctx, absCCache)
	if err != nil || cc == nil {
		if err == nil {
			err = errors.New("empty ccache")
		}
		return adkrb.Options{}, realm, fmt.Errorf("load ccache: %w", err)
	}
	ccRealm := strings.TrimSpace(cc.GetClientRealm())
	if realm == "" && ccRealm != "" {
		realm = strings.ToUpper(ccRealm)
	}
	if !pkiCCacheHasValidTGT(cc, time.Now().UTC()) {
		return adkrb.Options{}, realm, errors.New("kerberos ccache TGT is missing or expired")
	}
	principal := ""
	ccUser := strings.TrimSpace(cc.GetClientPrincipalName().PrincipalNameString())
	if ccUser != "" && ccRealm != "" {
		principal = ccUser + "@" + ccRealm
	}
	return adkrb.Options{
		Source:    adkrb.SourceCCache,
		CCache:    absCCache,
		Principal: principal,
		Realm:     realm,
	}, realm, nil
}

func (c *pkiConfig) discoverEnrollmentServices(ctx context.Context, realmHint string) ([]directory.EnrollmentService, error) {
	adCli, err := c.openADClient(ctx, realmHint)
	if err != nil {
		return nil, err
	}
	defer func() { _ = adCli.Close(context.Background()) }()

	queryCtx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()

	services, err := directory.ListEnrollmentServices(queryCtx, adCli, "")
	if err != nil {
		return nil, fmt.Errorf("list AD enrollment services: %w", err)
	}
	return services, nil
}

func (c *pkiConfig) resolveHostAndCA(ctx context.Context, krb *krbclient.Client, needCA bool) (string, string, error) {
	host := strings.TrimSpace(c.host)
	ca := strings.TrimSpace(c.ca)
	if host != "" && (!needCA || ca != "") {
		return host, ca, nil
	}

	realmHint := ""
	if krb != nil && krb.Credentials() != nil {
		realmHint = krb.Credentials().Realm()
	}
	services, err := c.discoverEnrollmentServices(ctx, realmHint)
	if err != nil {
		if host == "" {
			return "", "", fmt.Errorf("--host not set and AD discovery failed: %w", err)
		}
		return "", "", fmt.Errorf("--ca not set and AD discovery failed: %w", err)
	}
	resolvedHost, resolvedCA, err := pki.SelectEnrollmentService(ctx, services, host, ca)
	if err != nil {
		return "", "", fmt.Errorf("select enrollment service: %w", err)
	}
	return resolvedHost, resolvedCA, nil
}

func (c *pkiConfig) fetchADTemplates(ctx context.Context) (map[string]pki.ADTemplateInfo, map[string]pki.ADTemplateInfo, error) {
	adCli, err := c.openADClient(ctx, "")
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = adCli.Close(context.Background()) }()

	queryCtx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()

	byName, byOID, err := pki.FetchADTemplates(queryCtx, adCli)
	if err != nil {
		return nil, nil, fmt.Errorf("fetch AD templates: %w", err)
	}
	return byName, byOID, nil
}

func (c *pkiConfig) inferADDomain(caHost string) string {
	if d := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(c.domain), ".")); d != "" {
		return d
	}
	caHost = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(caHost), "."))
	if _, dom, ok := strings.Cut(caHost, "."); ok && dom != "" {
		return dom
	}
	return ""
}

func normalizePKICCachePath(ccName string) (string, error) {
	trimmed := strings.TrimSpace(ccName)
	if trimmed == "" {
		return "", nil
	}
	if prefix, rest, hasScheme := strings.Cut(trimmed, ":"); hasScheme {
		if strings.EqualFold(prefix, "FILE") {
			abs, err := filepath.Abs(rest)
			if err != nil {
				return "", fmt.Errorf("resolve ccache file path: %w", err)
			}
			return "FILE:" + abs, nil
		}
		return trimmed, nil
	}
	abs, err := filepath.Abs(trimmed)
	if err != nil {
		return "", fmt.Errorf("resolve ccache path: %w", err)
	}
	return abs, nil
}

func splitPKIPrincipal(p string) (string, string, error) {
	user, realm, ok := strings.Cut(strings.TrimSpace(p), "@")
	if !ok || user == "" || realm == "" {
		return "", "", fmt.Errorf("invalid principal %q (expected user@REALM)", p)
	}
	return user, realm, nil
}

func renderPKITable(out io.Writer, table tblx.Table, plain bool) error {
	color := false
	if f, ok := out.(*os.File); ok {
		if fi, err := f.Stat(); err == nil && fi.Mode()&os.ModeCharDevice != 0 {
			color = true
		}
	}
	if err := tblxcli.RenderToChecked(out, table, tblxcli.Options{
		Style: tblx.StyleRounded,
		Color: color,
		Plain: plain,
	}); err != nil {
		return fmt.Errorf("render table: %w", err)
	}
	return nil
}

func pkiMutedOrText(s string, ok bool) any {
	if !ok || s == "" {
		return tblx.Cell{Text: "-", Tone: tblx.ToneMuted}
	}
	return s
}

func pkiStateCell(state string) any {
	switch state {
	case "":
		return tblx.Cell{Text: "-", Tone: tblx.ToneMuted}
	case "Valid":
		return tblx.Cell{Text: state, Tone: tblx.ToneSuccess}
	case "Revoked", "Error", "Invalid":
		return tblx.Cell{Text: state, Tone: tblx.ToneCritical}
	default:
		return tblx.Cell{Text: state, Tone: tblx.ToneWarning}
	}
}

func writePKICertSummary(w io.Writer, label string, der []byte) {
	if len(der) == 0 {
		_, _ = fmt.Fprintf(w, "%s: <empty>\n", label)
		return
	}
	if cert, err := x509.ParseCertificate(der); err == nil {
		_, _ = fmt.Fprintf(w, "%s: %d bytes (X.509 subject=%q issuer=%q serial=%s notBefore=%s notAfter=%s)\n",
			label, len(der), cert.Subject.String(), cert.Issuer.String(),
			cert.SerialNumber.Text(16),
			cert.NotBefore.UTC().Format(pkiDateLayout),
			cert.NotAfter.UTC().Format(pkiDateLayout))
		return
	}
	_, _ = fmt.Fprintf(w, "%s: %d bytes\n", label, len(der))
}

func runPKIEnroll(
	cmd *cobra.Command,
	cfg *pkiConfig,
	caHost string,
	spec pki.CSRSpec,
	template string,
	attrs []string,
	keyOut, certOut, protoLabel string,
	submit func(attrStr string, csrDER []byte) (pki.EnrollResult, error),
) error {
	adDomain := cfg.inferADDomain(caHost)
	resolvedSpec := pki.NormalizeCSRSpec(spec, pki.CanonicalLocalHost(cmd.Context(), adDomain), adDomain)
	attrStr := pki.BuildAttributesString(template, attrs)

	keyPEM, res, err := pki.EnrollWithFallback(resolvedSpec, cmd.ErrOrStderr(), func(csrDER []byte) (pki.EnrollResult, error) {
		return submit(attrStr, csrDER)
	})
	defer clear(keyPEM)
	if err != nil {
		return fmt.Errorf("%s enroll: %w", protoLabel, err)
	}
	if keyOut != "" && (res.Disposition == pki.CRDispIssued || res.Disposition == pki.CRDispUnderSubmission) {
		if err := os.WriteFile(keyOut, keyPEM, 0o600); err != nil {
			return fmt.Errorf("write private key %q: %w", keyOut, err)
		}
	}
	return writePKIEnrollResult(cmd.OutOrStdout(), res, certOut)
}

func writePKIEnrollResult(w io.Writer, res pki.EnrollResult, outPath string) error {
	_, _ = fmt.Fprintf(w, "RequestID: %d\nDisposition: %s (0x%08x)\nMessage: %s\n",
		res.RequestID, pki.DispositionName(res.Disposition), res.Disposition, res.DispositionMessage)
	writePKICertSummary(w, "EncodedCert", res.EncodedCert)
	if len(res.EncodedCert) > 0 {
		if err := pki.WriteCertOutput(outPath, res.EncodedCert); err != nil {
			return fmt.Errorf("write certificate output: %w", err)
		}
	}
	return nil
}

func addPKIEnrollFlags(cmd *cobra.Command, spec *pki.CSRSpec, template *string, attrs *[]string, keyOut, certOut *string) {
	cmd.Flags().StringVarP(template, "template", "t", "", "Certificate template name (required)")
	cmd.Flags().StringVar(&spec.CN, "cn", "", "Subject Common Name (default: canonical FQDN of current host)")
	cmd.Flags().StringArrayVarP(&spec.DNSNames, "dns", "H", nil, "Subject Alternative Name DNS entry (repeatable; shortnames qualified with default domain)")
	cmd.Flags().StringArrayVarP(&spec.Aliases, "alias", "a", nil, "Additional DNS SAN alias (repeatable; shortnames qualified with default domain)")
	cmd.Flags().StringArrayVar(&spec.IPs, "ip", nil, "Subject Alternative Name IP address (repeatable)")
	cmd.Flags().StringArrayVar(&spec.Emails, "email", nil, "Subject Alternative Name email address (repeatable)")
	cmd.Flags().StringVar(&spec.KeyType, "key-type", "auto", "Private key type: auto (ecdsa 384, fallback rsa 4096), ecdsa, or rsa")
	cmd.Flags().IntVar(&spec.KeyBits, "key-bits", 0, "Key size in bits (default: 384 for ecdsa, 4096 for rsa)")
	cmd.Flags().BoolVar(&spec.Force, "force", false, "Confirm and allow weaker key strengths than ECDSA-384 / RSA-4096")
	cmd.Flags().StringArrayVar(attrs, "attr", nil, "Additional request attribute (Name:Value), repeatable")
	cmd.Flags().StringVarP(keyOut, "key-out", "K", "", "Write generated PKCS#8 private key PEM to file")
	cmd.Flags().StringVarP(certOut, "out", "O", "", "Write issued certificate PEM to file")
}

func requirePKIFlag(val, flagName string) error {
	if strings.TrimSpace(val) == "" {
		return errors.New(flagName + " is required")
	}
	return nil
}
