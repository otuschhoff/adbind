// Package adpkivalidator implements the standalone adpki-validator daemon for validating
// pending AD CS certificate requests against Active Directory computer SPNs.
package adpkivalidator

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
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
	"github.com/otuschhoff/adbind/ad/hostinfo"
	adkrb "github.com/otuschhoff/adbind/ad/kerberos"
	adkeytab "github.com/otuschhoff/adbind/ad/kerberos/keytab"
	adldap "github.com/otuschhoff/adbind/ad/ldap"
	"github.com/otuschhoff/adbind/pki"
	krbclient "github.com/otuschhoff/gokrb5/v9/client"
	"github.com/otuschhoff/gokrb5/v9/config"
	"github.com/otuschhoff/gokrb5/v9/credentials"
	"github.com/otuschhoff/gokrb5/v9/keytab"
)

const (
	defaultKRB5ConfPath   = "/etc/krb5.conf"
	defaultCCacheTemplate = "/tmp/krb5cc_%d"
	ccacheFilePrefix      = "FILE:"
	adProtectionGSSSeal   = "gss_seal"
	adClientCloseTimeout  = 3 * time.Second
)

type credentialPlan struct {
	source     string
	keytabPath string
	ccachePath string
}

type resolvedAuth struct {
	source  string
	useSSPI bool
	krb     *krbclient.Client
	realm   string
	adOpts  adkrb.Options
}

type liveSession struct {
	krb       *krbclient.Client
	adCli     *adclient.Client
	csraSess  *pki.CSRASession
	validator *pki.Validator
	templates []string
}

func (s *liveSession) ProcessOnce(ctx context.Context) (pki.ValidationStats, error) {
	if s == nil || s.validator == nil {
		return pki.ValidationStats{}, errors.New("validator session is not initialized")
	}
	stats, err := s.validator.ProcessOnce(ctx)
	if err != nil {
		return stats, fmt.Errorf("validator process once: %w", err)
	}
	return stats, nil
}

func (s *liveSession) Close(ctx context.Context) {
	if s == nil {
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}
	closeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), adClientCloseTimeout)
	defer cancel()
	if s.csraSess != nil {
		s.csraSess.Close(closeCtx)
	}
	if s.adCli != nil {
		_ = s.adCli.Close(closeCtx)
	}
	if s.krb != nil {
		s.krb.Destroy()
	}
}

func openLiveSession(ctx context.Context, cfg Config, logger *slog.Logger) (*liveSession, error) {
	sess := &liveSession{}
	cleanup := true
	defer func() {
		if cleanup {
			sess.Close(ctx)
		}
	}()

	hostDomain := discoverLocalADDomain(ctx, cfg.AD)
	auth, err := acquireValidatorAuth(ctx, cfg.AD, hostDomain, logger)
	if err != nil {
		return nil, err
	}
	sess.krb = auth.krb

	domain := cmp.Or(hostDomain, normalizeDomainToken(auth.realm))
	adCli, err := openADClient(domain, auth, logger)
	if err != nil {
		return nil, err
	}
	sess.adCli = adCli

	joinedDomain, defaultNC := resolveJoinedDomain(ctx, adCli, domain, logger)
	allowedDomains, err := resolveAllowedDomains(cfg.Policy.AllowedDomains, joinedDomain)
	if err != nil {
		return nil, err
	}

	caHost, caName, err := resolveCA(ctx, adCli, cfg.CA)
	if err != nil {
		return nil, err
	}

	expandedTemplates := expandTemplateIdentifiers(ctx, adCli, cfg.Policy.Templates, logger)

	authProv, err := pki.ParseAuthProvider(cfg.CA.Auth)
	if err != nil {
		return nil, fmt.Errorf("parse ca.auth: %w", err)
	}
	authLvl, err := pki.ParseAuthLevel(cfg.CA.Level)
	if err != nil {
		return nil, fmt.Errorf("parse ca.level: %w", err)
	}

	csraSess, err := pki.OpenCSRA(ctx, pki.Options{
		Host:     caHost,
		CA:       caName,
		SPN:      cfg.CA.SPN,
		Auth:     authProv,
		Level:    authLvl,
		Timeout:  cfg.CA.Timeout,
		Logger:   logger,
		Kerberos: auth.krb,
		UseSSPI:  auth.useSSPI,
	})
	if err != nil {
		return nil, fmt.Errorf("open CSRA session to %s (%s): %w", caHost, caName, err)
	}
	sess.csraSess = csraSess

	var dnsVerifier pki.DNSVerifier
	if cfg.Policy.VerifyDNS {
		dnsVerifier = &pki.DefaultDNSVerifier{}
	}

	validator, err := pki.NewValidator(
		&pki.CSRAPendingStore{Session: csraSess},
		&pki.ADComputerDirectory{Client: adCli, BaseDN: defaultNC},
		dnsVerifier,
		pki.ValidatorConfig{
			Templates:                     expandedTemplates,
			AllowedDomains:                allowedDomains,
			AllowedServiceClasses:         cfg.Policy.AllowedServiceClasses,
			IncludeAdditionalDNSHostNames: cfg.Policy.IncludeAdditionalDNSHostNames,
			RequireCNInAllowed:            cfg.Policy.RequireCNInAllowed,
			VerifyDNS:                     cfg.Policy.VerifyDNS,
			DenyInvalid:                   cfg.DenyInvalidEnabled(),
			DryRun:                        cfg.Policy.DryRun,
			BatchLimit:                    cfg.Poll.BatchLimit,
			Logger:                        logger,
		},
	)
	if err != nil {
		return nil, fmt.Errorf("construct validator: %w", err)
	}

	sess.validator = validator
	sess.templates = expandedTemplates
	cleanup = false

	logger.Info("connected to AD CS and Active Directory",
		"cred_source", auth.source,
		"domain", joinedDomain,
		"ca_host", caHost,
		"ca_name", caName,
		"templates", expandedTemplates,
		"allowed_domains", allowedDomains,
		"dry_run", cfg.Policy.DryRun,
	)

	return sess, nil
}

func discoverLocalADDomain(ctx context.Context, adCfg ADConfig) string {
	if d := normalizeDomainToken(adCfg.Domain); d != "" {
		return d
	}
	if _, realm, err := splitPrincipal(adCfg.Principal); err == nil && realm != "" {
		return normalizeDomainToken(realm)
	}
	if dom, err := hostinfo.PlatformDomain(); err == nil {
		if d := normalizeDomainToken(dom); d != "" {
			return d
		}
	}
	if info, err := hostinfo.DiscoverHost(ctx, ""); err == nil {
		if d := normalizeDomainToken(info.Domain); d != "" {
			return d
		}
	}
	return ""
}

func resolveJoinedDomain(ctx context.Context, adCli *adclient.Client, fallback string, logger *slog.Logger) (string, string) {
	root, err := directory.ReadRootDSE(ctx, adCli)
	if err == nil && strings.TrimSpace(root.DefaultNamingContext) != "" {
		defaultNC := strings.TrimSpace(root.DefaultNamingContext)
		if derived := domainDNToDNS(defaultNC); derived != "" {
			return derived, defaultNC
		}
		return normalizeDomainToken(fallback), defaultNC
	}
	if err != nil {
		logger.Debug("RootDSE lookup for joined domain failed; using local domain", "err", err)
	}
	return normalizeDomainToken(fallback), ""
}

func domainDNToDNS(dn string) string {
	parsed, err := adldap.ParseDN(strings.TrimSpace(dn))
	if err != nil {
		return ""
	}
	rdns := parsed.RDNs()
	labels := make([]string, 0, len(rdns))
	for _, rdn := range rdns {
		for _, attr := range rdn.Attributes {
			if strings.EqualFold(attr.Type, "DC") && strings.TrimSpace(attr.Value) != "" {
				labels = append(labels, strings.ToLower(strings.TrimSpace(attr.Value)))
			}
		}
	}
	return strings.Join(labels, ".")
}

func defaultKeytabCandidates() [3]string {
	return [3]string{
		"/etc/adpki-validator/validator.keytab",
		"/etc/adbind/krb5.keytab",
		"/etc/krb5.keytab",
	}
}

func isReadableFile(path string) bool {
	if strings.TrimSpace(path) == "" {
		return false
	}
	f, err := os.Open(path) //nolint:gosec // Probing well-known/configured keytab or ccache readability.
	if err != nil {
		return false
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	return err == nil && info != nil && info.Mode().IsRegular()
}

func resolveCredentialPlans(
	adCfg ADConfig,
	goos string,
	getenv func(string) string,
	readable func(string) bool,
) ([]credentialPlan, error) {
	src := strings.ToLower(strings.TrimSpace(adCfg.Source))
	if src == "" {
		src = credSourceAuto
	}

	switch src {
	case credSourceSSPI:
		if goos != osWindows {
			return nil, errors.New("ad.source \"sspi\" is only supported on Windows")
		}
		return []credentialPlan{{source: credSourceSSPI}}, nil
	case credSourceKeytab:
		kt := strings.TrimSpace(adCfg.Keytab)
		if kt == "" {
			for _, cand := range defaultKeytabCandidates() {
				if readable(cand) {
					kt = cand
					break
				}
			}
		}
		if kt == "" {
			return nil, errors.New("ad.source \"keytab\" requires ad.keytab or a readable default keytab")
		}
		return []credentialPlan{{source: credSourceKeytab, keytabPath: kt}}, nil
	case credSourceCCache:
		return []credentialPlan{{source: credSourceCCache, ccachePath: resolveCCachePathWithEnv(adCfg.CCache, goos, getenv)}}, nil
	case credSourceAuto:
		return resolveAutoCredentialPlans(adCfg, goos, getenv, readable), nil
	default:
		return nil, fmt.Errorf("unsupported ad.source %q (want auto, sspi, keytab, or ccache)", adCfg.Source)
	}
}

func resolveAutoCredentialPlans(
	adCfg ADConfig,
	goos string,
	getenv func(string) string,
	readable func(string) bool,
) []credentialPlan {
	if kt := strings.TrimSpace(adCfg.Keytab); kt != "" {
		return []credentialPlan{{source: credSourceKeytab, keytabPath: kt}}
	}
	if cc := strings.TrimSpace(adCfg.CCache); cc != "" {
		return []credentialPlan{{source: credSourceCCache, ccachePath: strings.TrimPrefix(cc, ccacheFilePrefix)}}
	}

	var plans []credentialPlan
	if goos == osWindows {
		plans = append(plans, credentialPlan{source: credSourceSSPI})
		if envCC := strings.TrimPrefix(strings.TrimSpace(getenv("KRB5CCNAME")), ccacheFilePrefix); envCC != "" && readable(envCC) {
			plans = append(plans, credentialPlan{source: credSourceCCache, ccachePath: envCC})
		}
		return plans
	}

	if envCC := strings.TrimPrefix(strings.TrimSpace(getenv("KRB5CCNAME")), ccacheFilePrefix); envCC != "" && readable(envCC) {
		plans = append(plans, credentialPlan{source: credSourceCCache, ccachePath: envCC})
	}
	for _, cand := range defaultKeytabCandidates() {
		if readable(cand) {
			plans = append(plans, credentialPlan{source: credSourceKeytab, keytabPath: cand})
		}
	}
	defaultCC := resolveCCachePathWithEnv("", goos, getenv)
	if len(plans) == 0 || readable(defaultCC) {
		plans = append(plans, credentialPlan{source: credSourceCCache, ccachePath: defaultCC})
	}
	return plans
}

func acquireValidatorAuth(ctx context.Context, adCfg ADConfig, hostDomain string, logger *slog.Logger) (resolvedAuth, error) {
	plans, err := resolveCredentialPlans(adCfg, runtime.GOOS, os.Getenv, isReadableFile)
	if err != nil {
		return resolvedAuth{}, err
	}

	var failures []error
	for i, plan := range plans {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return resolvedAuth{}, fmt.Errorf("credential discovery canceled: %w", ctxErr)
		}
		auth, attemptErr := executeCredentialPlan(ctx, adCfg, hostDomain, plan, logger)
		if attemptErr == nil {
			return auth, nil
		}
		failures = append(failures, fmt.Errorf("%s: %w", plan.source, attemptErr))
		if i < len(plans)-1 {
			logger.Warn("credential source failed; trying next discovered source",
				"source", plan.source,
				"next_source", plans[i+1].source,
				"err", attemptErr,
			)
		}
	}
	return resolvedAuth{}, fmt.Errorf("no usable credentials found: %w", errors.Join(failures...))
}

func executeCredentialPlan(ctx context.Context, adCfg ADConfig, hostDomain string, plan credentialPlan, logger *slog.Logger) (resolvedAuth, error) {
	realmHint := strings.ToUpper(strings.TrimSpace(hostDomain))
	switch plan.source {
	case credSourceSSPI:
		return resolvedAuth{
			source:  credSourceSSPI,
			useSSPI: true,
			realm:   realmHint,
			adOpts: adkrb.Options{
				Source:    adkrb.SourceSSPI,
				Principal: strings.TrimSpace(adCfg.Principal),
				Realm:     realmHint,
			},
		}, nil
	case credSourceKeytab:
		cfgCopy := adCfg
		cfgCopy.Keytab = plan.keytabPath
		krbCfg, err := loadOrSynthesizeKRB5Config(cfgCopy.KRB5Conf, realmHint)
		if err != nil {
			return resolvedAuth{}, err
		}
		krb, realm, user, err := loginWithKeytab(cfgCopy, krbCfg, logger)
		if err != nil {
			return resolvedAuth{}, err
		}
		absKeytab, err := filepath.Abs(plan.keytabPath)
		if err != nil {
			krb.Destroy()
			return resolvedAuth{}, fmt.Errorf("resolve keytab path %q: %w", plan.keytabPath, err)
		}
		return resolvedAuth{
			source: credSourceKeytab,
			krb:    krb,
			realm:  realm,
			adOpts: adkrb.Options{
				Source:    adkrb.SourceKeytab,
				Keytab:    absKeytab,
				Principal: user + "@" + realm,
				Realm:     cmp.Or(realmHint, realm),
			},
		}, nil
	case credSourceCCache:
		resolvedCCache, err := adkrb.ResolveFileCCacheFlag(plan.ccachePath)
		if err != nil {
			return resolvedAuth{}, fmt.Errorf("resolve ccache path %q: %w", plan.ccachePath, err)
		}
		krbCfg, err := loadOrSynthesizeKRB5Config(adCfg.KRB5Conf, realmHint)
		if err != nil {
			return resolvedAuth{}, err
		}
		krb, realm, err := loginWithCCache(ctx, resolvedCCache, krbCfg)
		if err != nil {
			return resolvedAuth{}, err
		}
		return resolvedAuth{
			source: credSourceCCache,
			krb:    krb,
			realm:  realm,
			adOpts: adkrb.Options{
				Source: adkrb.SourceCCache,
				CCache: resolvedCCache,
				Realm:  cmp.Or(realmHint, realm),
			},
		}, nil
	default:
		return resolvedAuth{}, fmt.Errorf("unsupported credential plan %q", plan.source)
	}
}

func loadOrSynthesizeKRB5Config(explicitPath, realmHint string) (*config.Config, error) {
	krbConfPath := cmp.Or(strings.TrimSpace(explicitPath), strings.TrimSpace(os.Getenv("KRB5_CONFIG")))
	if krbConfPath != "" {
		krbCfg, err := config.Load(krbConfPath)
		if err != nil {
			return nil, fmt.Errorf("load krb5 config %q: %w", krbConfPath, err)
		}
		return krbCfg, nil
	}
	if krbCfg, err := config.Load(defaultKRB5ConfPath); err == nil {
		return krbCfg, nil
	}
	var b strings.Builder
	b.WriteString("[libdefaults]\n\tdns_lookup_kdc = true\n\tdns_lookup_realm = false\n")
	if realmHint != "" {
		b.WriteString("\tdefault_realm = ")
		b.WriteString(realmHint)
		b.WriteByte('\n')
	}
	krbCfg, err := config.NewFromString(b.String())
	if err != nil {
		return nil, fmt.Errorf("synthesize default krb5 config: %w", err)
	}
	return krbCfg, nil
}

func loginWithKeytab(adCfg ADConfig, krbCfg *config.Config, logger *slog.Logger) (*krbclient.Client, string, string, error) {
	user, realm, err := resolveKeytabPrincipal(adCfg, logger)
	if err != nil {
		return nil, "", "", err
	}
	kt, err := keytab.Load(adCfg.Keytab)
	if err != nil {
		return nil, "", "", fmt.Errorf("load keytab %q: %w", adCfg.Keytab, err)
	}
	cl, err := krbclient.NewWithKeytab(user, realm, kt, krbCfg)
	if err != nil {
		return nil, "", "", fmt.Errorf("create kerberos keytab client: %w", err)
	}
	if err := cl.Login(); err != nil {
		cl.Destroy()
		return nil, "", "", fmt.Errorf("kerberos keytab login: %w", err)
	}
	return cl, realm, user, nil
}

func loginWithCCache(ctx context.Context, ccPath string, krbCfg *config.Config) (*krbclient.Client, string, error) {
	cc, err := credentials.LoadCCacheContext(ctx, ccPath)
	if err != nil {
		return nil, "", fmt.Errorf("load kerberos ccache %q: %w", ccPath, err)
	}
	cl, err := krbclient.NewFromCCache(cc, krbCfg)
	if err != nil {
		return nil, "", fmt.Errorf("create kerberos ccache client: %w", err)
	}
	return cl, strings.ToUpper(strings.TrimSpace(cc.GetClientRealm())), nil
}

func resolveCCachePathWithEnv(explicit, goos string, getenv func(string) string) string {
	raw := cmp.Or(strings.TrimSpace(explicit), strings.TrimSpace(getenv("KRB5CCNAME")))
	raw = strings.TrimPrefix(raw, ccacheFilePrefix)
	if raw != "" {
		return raw
	}
	if goos == osWindows {
		return filepath.Join(os.TempDir(), fmt.Sprintf("krb5cc_%d", os.Getuid()))
	}
	return fmt.Sprintf(defaultCCacheTemplate, os.Getuid())
}

func resolveKeytabPrincipal(adCfg ADConfig, logger *slog.Logger) (string, string, error) {
	if strings.TrimSpace(adCfg.Principal) != "" {
		user, realm, err := splitPrincipal(adCfg.Principal)
		if err != nil {
			return "", "", fmt.Errorf("invalid ad.principal: %w", err)
		}
		return user, realm, nil
	}
	entries, err := adkeytab.Inspect(adCfg.Keytab)
	if err != nil {
		return "", "", fmt.Errorf("inspect keytab %q: %w", adCfg.Keytab, err)
	}
	hostname, _ := os.Hostname()
	shortHost, _, _ := strings.Cut(strings.TrimSpace(hostname), ".")
	realmHint := strings.ToUpper(strings.TrimSpace(adCfg.Domain))
	if sel, err := adkeytab.SelectPrincipal(entries, "", shortHost, realmHint); err == nil {
		if user, realm, splitErr := splitPrincipal(sel.Principal); splitErr == nil && !strings.Contains(user, "/") {
			logger.Debug("auto-selected keytab principal", "user", user, "realm", realm)
			return user, realm, nil
		}
	}
	for _, e := range entries {
		if len(e.Components) == 1 && e.Components[0] != "" && e.Realm != "" && (realmHint == "" || strings.EqualFold(e.Realm, realmHint)) {
			logger.Debug("selected single-component keytab principal", "user", e.Components[0], "realm", e.Realm)
			return e.Components[0], e.Realm, nil
		}
	}
	return "", "", fmt.Errorf("could not select principal from keytab %q (set ad.principal explicitly)", adCfg.Keytab)
}

func splitPrincipal(raw string) (string, string, error) {
	user, realm, ok := strings.Cut(strings.TrimSpace(raw), "@")
	if !ok || strings.TrimSpace(user) == "" || strings.TrimSpace(realm) == "" {
		return "", "", fmt.Errorf("principal %q must have form user@REALM", raw)
	}
	return strings.TrimSpace(user), strings.ToUpper(strings.TrimSpace(realm)), nil
}

func openADClient(domain string, auth resolvedAuth, logger *slog.Logger) (*adclient.Client, error) {
	domain = normalizeDomainToken(domain)
	if domain == "" {
		return nil, errors.New("cannot determine AD domain (set ad.domain or run on a domain-joined host)")
	}
	krbOpts := auth.adOpts
	if krbOpts.Realm == "" {
		krbOpts.Realm = strings.ToUpper(domain)
	}

	adOpts, err := adcli.ClientConfig{
		Domain:     domain,
		Protection: adProtectionGSSSeal,
		Logger:     logger,
	}.Build(krbOpts)
	if err != nil {
		return nil, fmt.Errorf("build AD client options for %q: %w", domain, err)
	}
	adOpts.DNS.QualificationPolicy = addns.QualificationNamespaceOnly

	adCli, err := adclient.NewAD(adOpts)
	if err != nil {
		return nil, fmt.Errorf("create AD client for %q: %w", domain, err)
	}
	return adCli, nil
}

func resolveCA(ctx context.Context, adCli *adclient.Client, caCfg CAConfig) (string, string, error) {
	host := strings.TrimSpace(caCfg.Host)
	name := strings.TrimSpace(caCfg.Name)
	if host != "" && name != "" {
		return host, name, nil
	}
	services, err := directory.ListEnrollmentServices(ctx, adCli, "")
	if err != nil {
		return "", "", fmt.Errorf("discover ADCS enrollment services: %w", err)
	}
	resolvedHost, resolvedCA, err := pki.SelectEnrollmentService(ctx, services, host, name)
	if err != nil {
		return "", "", fmt.Errorf("select ADCS CA: %w", err)
	}
	return resolvedHost, resolvedCA, nil
}

// expandTemplateIdentifiers resolves configured template CNs to their AD
// msPKI-Cert-Template-OID values (and vice versa) so matching succeeds whether
// AD CS stores the OID (Schema v2+) or CN (Schema v1) in CertificateTemplate.
func expandTemplateIdentifiers(ctx context.Context, adCli *adclient.Client, configured []string, logger *slog.Logger) []string {
	byName, byOID, err := pki.FetchADTemplates(ctx, adCli)
	if err != nil {
		logger.Warn("failed to fetch AD certificate templates for CN/OID expansion; matching configured values literally", "err", err)
		return slices.Clone(configured)
	}
	return matchTemplateCNAndOID(configured, byName, byOID)
}

func matchTemplateCNAndOID(configured []string, byName, byOID map[string]pki.ADTemplateInfo) []string {
	seen := make(map[string]struct{}, len(configured)*2)
	out := make([]string, 0, len(configured)*2)
	add := func(s string) {
		s = strings.TrimSpace(s)
		if s == "" {
			return
		}
		key := strings.ToLower(s)
		if _, exists := seen[key]; exists {
			return
		}
		seen[key] = struct{}{}
		out = append(out, s)
	}

	for _, raw := range configured {
		add(raw)
		if info, ok := byName[strings.ToLower(strings.TrimSpace(raw))]; ok {
			add(info.CN)
			add(info.OID)
		}
		if info, ok := byOID[strings.TrimSpace(raw)]; ok {
			add(info.CN)
			add(info.OID)
		}
	}
	return out
}
