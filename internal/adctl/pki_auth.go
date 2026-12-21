package adctl

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/otuschhoff/adbind/ad/adcli"
	"github.com/otuschhoff/adbind/ad/adclient"
	"github.com/otuschhoff/adbind/ad/addns"
	"github.com/otuschhoff/adbind/ad/directory"
	adkrb "github.com/otuschhoff/adbind/ad/kerberos"
	adkeytab "github.com/otuschhoff/adbind/ad/kerberos/keytab"
	krbprompt "github.com/otuschhoff/adbind/ad/kerberos/prompt"
	"github.com/otuschhoff/adbind/pki"
	krbclient "github.com/otuschhoff/gokrb5/v9/client"
	"github.com/otuschhoff/gokrb5/v9/config"
	"github.com/otuschhoff/gokrb5/v9/credentials"
	"github.com/otuschhoff/gokrb5/v9/iana/errorcode"
	"github.com/otuschhoff/gokrb5/v9/keytab"
	"github.com/otuschhoff/gokrb5/v9/messages"
)

const (
	defaultKRB5ConfPath   = "/etc/krb5.conf"
	defaultCCacheTemplate = "/tmp/krb5cc_%d"
	krbTGTServiceName     = "krbtgt"
	adProtectionGSSSeal   = "gss_seal"
	adClientCloseTimeout  = 3 * time.Second
	osWindows             = "windows"
)

func normalizePKIDomain(raw string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(raw), "."))
}

func (c *pkiConfig) newKerberosClient(ctx context.Context) (*krbclient.Client, error) {
	krbConfPath := cmp.Or(c.krb5Conf, os.Getenv("KRB5_CONFIG"), defaultKRB5ConfPath)
	krbCfg, err := config.Load(krbConfPath)
	if err != nil {
		return nil, fmt.Errorf("load krb5 config %q: %w", krbConfPath, err)
	}

	var cl *krbclient.Client
	switch {
	case c.keytabPath != "":
		cl, err = c.loginKeytab(krbCfg)
	case c.passwordEnv != "":
		cl, err = c.loginPasswordEnv(krbCfg)
	default:
		cl, err = c.loginCCacheOrPrompt(ctx, krbCfg)
	}
	if err != nil {
		return nil, err
	}
	if cl != nil && !slices.Contains(c.ownedKrbClients, cl) {
		c.ownedKrbClients = append(c.ownedKrbClients, cl)
	}
	return cl, nil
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
		cl.Destroy()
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

func (c *pkiConfig) resolvePasswordEnvCredentials() (string, string, string, error) {
	user, realm, err := splitPKIPrincipal(c.principal)
	if err != nil {
		return "", "", "", fmt.Errorf("--password-env requires --principal: %w", err)
	}
	pw, ok := os.LookupEnv(c.passwordEnv)
	if !ok {
		return "", "", "", fmt.Errorf("environment variable %q is not set", c.passwordEnv)
	}
	return user, realm, pw, nil
}

func (c *pkiConfig) loginPasswordEnv(krbCfg *config.Config) (*krbclient.Client, error) {
	user, realm, pw, err := c.resolvePasswordEnvCredentials()
	if err != nil {
		return nil, err
	}
	pwBytes := []byte(pw)
	defer clear(pwBytes)
	cl, err := krbclient.NewWithPassword(user, realm, pwBytes, krbCfg)
	if err != nil {
		return nil, fmt.Errorf("create kerberos password client: %w", err)
	}
	if err := cl.Login(); err != nil {
		cl.Destroy()
		return nil, fmt.Errorf("kerberos password login: %w", err)
	}
	return cl, nil
}

func (c *pkiConfig) defaultCCacheName() string {
	if cc := cmp.Or(c.ccache, os.Getenv("KRB5CCNAME")); cc != "" {
		return cc
	}
	if runtime.GOOS == osWindows {
		return ""
	}
	return fmt.Sprintf(defaultCCacheTemplate, os.Getuid())
}

func loadValidPKICCache(ctx context.Context, ccName string) (*credentials.CCache, string, string, error) {
	absCCache, err := normalizePKICCachePath(ccName)
	if err != nil {
		return nil, "", "", fmt.Errorf("resolve ccache path %q: %w", ccName, err)
	}
	cc, err := credentials.LoadCCacheContext(ctx, absCCache)
	if err != nil || cc == nil {
		if err == nil {
			err = errors.New("empty ccache")
		}
		return nil, absCCache, "", fmt.Errorf("load ccache: %w", err)
	}
	ccRealm := strings.TrimSpace(cc.GetClientRealm())
	if !pkiCCacheHasValidTGT(cc, time.Now().UTC()) {
		return nil, absCCache, ccRealm, errors.New("kerberos ccache TGT is missing or expired")
	}
	return cc, absCCache, ccRealm, nil
}

func (c *pkiConfig) loginCCacheOrPrompt(ctx context.Context, krbCfg *config.Config) (*krbclient.Client, error) {
	if c.promptedClient != nil {
		return c.promptedClient, nil
	}

	ccName := c.defaultCCacheName()
	cc, _, ccRealm, err := loadValidPKICCache(ctx, ccName)
	if err == nil {
		cl, initErr := krbclient.NewFromCCache(cc, krbCfg)
		if initErr == nil {
			return cl, nil
		}
		err = fmt.Errorf("init ccache client: %w", initErr)
	}

	if c.ccache != "" {
		return nil, fmt.Errorf("load ccache %q: %w", ccName, err)
	}
	if c.noPrompt {
		return nil, fmt.Errorf("no usable keytab or ccache available (%s: %w); interactive prompt disabled (--no-prompt)", ccName, err)
	}
	if c.domain == "" && ccRealm != "" {
		c.domain = normalizePKIDomain(ccRealm)
	}

	c.logger().Debug("no valid ccache available, falling back to interactive password prompt", "ccache", ccName, "err", err)
	return c.loginInteractivePassword(ctx, krbCfg)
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
		if len(parts) >= 2 && parts[0] == krbTGTServiceName && (realm == "" || strings.EqualFold(parts[1], realm)) {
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
		return normalizePKIDomain(realm), user + "@" + strings.ToUpper(realm), nil
	}
	if d := normalizePKIDomain(c.domain); d != "" {
		return d, "", nil
	}
	if krbCfg != nil && strings.TrimSpace(krbCfg.LibDefaults.DefaultRealm) != "" {
		return normalizePKIDomain(krbCfg.LibDefaults.DefaultRealm), "", nil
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
	cl, err := krbclient.NewWithPassword(user, realm, password, krbCfg)
	if err != nil {
		return nil, "", "", false, fmt.Errorf("create kerberos password client: %w", err)
	}
	if err := cl.Login(); err != nil {
		cl.Destroy()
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
	if c == nil {
		return nil, errors.New("PKI configuration is required")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	credsOpts, realm, err := c.buildADKerberosOptions(ctx, realmHint)
	if err != nil {
		return nil, err
	}

	domain := normalizePKIDomain(c.domain)
	if domain == "" {
		domain = normalizePKIDomain(realm)
	}
	if domain == "" {
		return nil, errors.New("cannot determine AD DNS domain (specify --domain or configure default_realm in krb5.conf)")
	}
	if credsOpts.Realm == "" {
		credsOpts.Realm = strings.ToUpper(domain)
	}

	clientCfg := adcli.ClientConfig{
		Domain:     domain,
		Protection: adProtectionGSSSeal,
	}
	if c.debug {
		clientCfg.Logger = c.logger()
	}
	adOpts, err := clientCfg.Build(credsOpts)
	if err != nil {
		return nil, fmt.Errorf("build AD client options for domain %q: %w", domain, err)
	}
	adOpts.DNS.QualificationPolicy = addns.QualificationNamespaceOnly

	adCli, err := adclient.NewAD(adOpts)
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
	case c.passwordEnv != "":
		user, pRealm, pw, err := c.resolvePasswordEnvCredentials()
		if err != nil {
			return adkrb.Options{}, "", err
		}
		realm = cmp.Or(realm, pRealm)
		return adkrb.Options{
			Source:    adkrb.SourcePassword,
			Principal: user + "@" + pRealm,
			Password:  pw,
			Realm:     realm,
		}, realm, nil
	default:
		return c.adCCacheOrPromptOptions(ctx, realm)
	}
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
	cc, absCCache, ccRealm, loadErr := loadValidPKICCache(ctx, ccName)
	if loadErr == nil {
		effRealm := cmp.Or(realm, strings.ToUpper(ccRealm))
		principal := ""
		if ccUser := strings.TrimSpace(cc.GetClientPrincipalName().PrincipalNameString()); ccUser != "" && ccRealm != "" {
			principal = ccUser + "@" + ccRealm
		}
		return adkrb.Options{
			Source:    adkrb.SourceCCache,
			CCache:    absCCache,
			Principal: principal,
			Realm:     effRealm,
		}, effRealm, nil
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

func (c *pkiConfig) withADClient(ctx context.Context, realmHint string, fn func(context.Context, *adclient.Client) error) error {
	if c == nil {
		return errors.New("PKI configuration is required")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	adCli, err := c.openADClient(ctx, realmHint)
	if err != nil {
		return err
	}
	defer func() {
		closeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), adClientCloseTimeout)
		defer cancel()
		_ = adCli.Close(closeCtx)
	}()

	queryCtx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	return fn(queryCtx, adCli)
}

func (c *pkiConfig) discoverEnrollmentServices(ctx context.Context, realmHint string) ([]directory.EnrollmentService, error) {
	var services []directory.EnrollmentService
	err := c.withADClient(ctx, realmHint, func(qCtx context.Context, adCli *adclient.Client) error {
		var listErr error
		services, listErr = directory.ListEnrollmentServices(qCtx, adCli, "")
		if listErr != nil {
			return fmt.Errorf("list AD enrollment services: %w", listErr)
		}
		return nil
	})
	return services, err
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
	var byName, byOID map[string]pki.ADTemplateInfo
	err := c.withADClient(ctx, "", func(qCtx context.Context, adCli *adclient.Client) error {
		var fetchErr error
		byName, byOID, fetchErr = pki.FetchADTemplates(qCtx, adCli)
		if fetchErr != nil {
			return fmt.Errorf("fetch AD templates: %w", fetchErr)
		}
		return nil
	})
	return byName, byOID, err
}

func (c *pkiConfig) inferADDomain(caHost string) string {
	if d := normalizePKIDomain(c.domain); d != "" {
		return d
	}
	caHost = normalizePKIDomain(caHost)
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
