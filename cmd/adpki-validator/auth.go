// Package main implements the standalone adpki-validator daemon for validating
// pending AD CS certificate requests against Active Directory computer SPNs.
package main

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

	"github.com/otuschhoff/adbind/ad/adclient"
	"github.com/otuschhoff/adbind/ad/addns"
	"github.com/otuschhoff/adbind/ad/directory"
	adkrb "github.com/otuschhoff/adbind/ad/kerberos"
	adkeytab "github.com/otuschhoff/adbind/ad/kerberos/keytab"
	"github.com/otuschhoff/adbind/ad/observe"
	"github.com/otuschhoff/adbind/pki"
	krbclient "github.com/otuschhoff/gokrb5/v9/client"
	"github.com/otuschhoff/gokrb5/v9/config"
	"github.com/otuschhoff/gokrb5/v9/credentials"
	"github.com/otuschhoff/gokrb5/v9/keytab"
)

const (
	defaultKRB5ConfPath  = "/etc/krb5.conf"
	adProtectionGSSSeal  = "gss_seal"
	adClientCloseTimeout = 3 * time.Second
)

type liveSession struct {
	krb       *krbclient.Client
	adCli     *adclient.Client
	csraSess  *pki.CSRASession
	validator *pki.Validator
	templates []string
}

func (s *liveSession) Close(ctx context.Context) {
	if s == nil {
		return
	}
	if s.csraSess != nil {
		s.csraSess.Close(ctx)
	}
	if s.adCli != nil {
		closeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), adClientCloseTimeout)
		defer cancel()
		_ = s.adCli.Close(closeCtx)
	}
	if s.krb != nil {
		s.krb.Destroy()
	}
}

func openLiveSession(ctx context.Context, cfg Config, logger *slog.Logger) (*liveSession, error) {
	krb, realm, err := loginKerberos(cfg.AD, logger)
	if err != nil {
		return nil, err
	}

	adCli, err := openADClient(cfg.AD, realm, logger)
	if err != nil {
		krb.Destroy()
		return nil, err
	}

	caHost, caName, err := resolveCA(ctx, adCli, cfg.CA)
	if err != nil {
		closeADQuietly(ctx, adCli)
		krb.Destroy()
		return nil, err
	}

	expandedTemplates := expandTemplateIdentifiers(ctx, adCli, cfg.Policy.Templates, logger)

	authProv, err := pki.ParseAuthProvider(cfg.CA.Auth)
	if err != nil {
		closeADQuietly(ctx, adCli)
		krb.Destroy()
		return nil, fmt.Errorf("parse ca.auth: %w", err)
	}
	authLvl, err := pki.ParseAuthLevel(cfg.CA.Level)
	if err != nil {
		closeADQuietly(ctx, adCli)
		krb.Destroy()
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
		Kerberos: krb,
	})
	if err != nil {
		closeADQuietly(ctx, adCli)
		krb.Destroy()
		return nil, fmt.Errorf("open CSRA session to %s (%s): %w", caHost, caName, err)
	}

	var dnsVerifier pki.DNSVerifier
	if cfg.Policy.VerifyDNS {
		dnsVerifier = &pki.DefaultDNSVerifier{}
	}

	validator, err := pki.NewValidator(
		&pki.CSRAPendingStore{Session: csraSess},
		&pki.ADComputerDirectory{Client: adCli},
		dnsVerifier,
		pki.ValidatorConfig{
			Templates:                     expandedTemplates,
			AllowedDomains:                cfg.Policy.AllowedDomains,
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
		csraSess.Close(ctx)
		closeADQuietly(ctx, adCli)
		krb.Destroy()
		return nil, fmt.Errorf("construct validator: %w", err)
	}

	logger.Info("connected to AD CS and Active Directory",
		"ca_host", caHost,
		"ca_name", caName,
		"templates", expandedTemplates,
		"allowed_domains", cfg.Policy.AllowedDomains,
		"dry_run", cfg.Policy.DryRun,
	)

	return &liveSession{
		krb:       krb,
		adCli:     adCli,
		csraSess:  csraSess,
		validator: validator,
		templates: expandedTemplates,
	}, nil
}

func closeADQuietly(ctx context.Context, adCli *adclient.Client) {
	if adCli == nil {
		return
	}
	closeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), adClientCloseTimeout)
	defer cancel()
	_ = adCli.Close(closeCtx)
}

func loginKerberos(adCfg ADConfig, logger *slog.Logger) (*krbclient.Client, string, error) {
	krbConfPath := cmp.Or(strings.TrimSpace(adCfg.KRB5Conf), os.Getenv("KRB5_CONFIG"), defaultKRB5ConfPath)
	krbCfg, err := config.Load(krbConfPath)
	if err != nil {
		return nil, "", fmt.Errorf("load krb5 config %q: %w", krbConfPath, err)
	}

	if strings.TrimSpace(adCfg.Keytab) != "" {
		return loginWithKeytab(adCfg, krbCfg, logger)
	}
	return loginWithCCache(adCfg, krbCfg)
}

func loginWithKeytab(adCfg ADConfig, krbCfg *config.Config, logger *slog.Logger) (*krbclient.Client, string, error) {
	user, realm, err := resolveKeytabPrincipal(adCfg, logger)
	if err != nil {
		return nil, "", err
	}
	kt, err := keytab.Load(adCfg.Keytab)
	if err != nil {
		return nil, "", fmt.Errorf("load keytab %q: %w", adCfg.Keytab, err)
	}
	cl, err := krbclient.NewWithKeytab(user, realm, kt, krbCfg)
	if err != nil {
		return nil, "", fmt.Errorf("create kerberos keytab client: %w", err)
	}
	if err := cl.Login(); err != nil {
		cl.Destroy()
		return nil, "", fmt.Errorf("kerberos keytab login: %w", err)
	}
	return cl, realm, nil
}

func loginWithCCache(adCfg ADConfig, krbCfg *config.Config) (*krbclient.Client, string, error) {
	ccPath := resolveCCachePath(adCfg.CCache)
	cc, err := credentials.LoadCCache(ccPath)
	if err != nil {
		return nil, "", fmt.Errorf("load kerberos ccache %q: %w", ccPath, err)
	}
	cl, err := krbclient.NewFromCCache(cc, krbCfg)
	if err != nil {
		return nil, "", fmt.Errorf("create kerberos ccache client: %w", err)
	}
	return cl, strings.ToUpper(strings.TrimSpace(cc.GetClientRealm())), nil
}

func resolveCCachePath(explicit string) string {
	raw := cmp.Or(strings.TrimSpace(explicit), strings.TrimSpace(os.Getenv("KRB5CCNAME")))
	raw = strings.TrimPrefix(raw, "FILE:")
	if raw != "" {
		return raw
	}
	if runtime.GOOS == "windows" {
		return filepath.Join(os.TempDir(), fmt.Sprintf("krb5cc_%d", os.Getuid()))
	}
	return fmt.Sprintf("/tmp/krb5cc_%d", os.Getuid())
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

func openADClient(adCfg ADConfig, realm string, logger *slog.Logger) (*adclient.Client, error) {
	domain := strings.TrimSpace(adCfg.Domain)
	if domain == "" {
		domain = strings.ToLower(strings.TrimSuffix(realm, "."))
	}
	if domain == "" {
		return nil, errors.New("cannot determine AD domain (set ad.domain)")
	}
	effRealm := cmp.Or(strings.ToUpper(strings.TrimSpace(realm)), strings.ToUpper(domain))

	krbOpts, err := buildADKerberosOptions(adCfg, effRealm, logger)
	if err != nil {
		return nil, err
	}

	adCli, err := adclient.NewAD(adclient.ADOptions{
		DNS: addns.Options{
			Domain:              domain,
			QualificationPolicy: addns.QualificationNamespaceOnly,
		},
		Credentials: krbOpts,
		Protection:  adProtectionGSSSeal,
		Hooks:       observe.Hooks{Logger: logger},
	})
	if err != nil {
		return nil, fmt.Errorf("create AD client for %q: %w", domain, err)
	}
	return adCli, nil
}

func buildADKerberosOptions(adCfg ADConfig, effRealm string, logger *slog.Logger) (adkrb.Options, error) {
	if strings.TrimSpace(adCfg.Keytab) != "" {
		absKeytab, err := filepath.Abs(adCfg.Keytab)
		if err != nil {
			return adkrb.Options{}, fmt.Errorf("resolve keytab path %q: %w", adCfg.Keytab, err)
		}
		user, ktRealm, err := resolveKeytabPrincipal(adCfg, logger)
		if err != nil {
			return adkrb.Options{}, err
		}
		return adkrb.Options{
			Source:    adkrb.SourceKeytab,
			Keytab:    absKeytab,
			Principal: user + "@" + ktRealm,
			Realm:     cmp.Or(effRealm, ktRealm),
		}, nil
	}
	ccPath := resolveCCachePath(adCfg.CCache)
	absCCache, err := filepath.Abs(ccPath)
	if err != nil {
		return adkrb.Options{}, fmt.Errorf("resolve ccache path %q: %w", ccPath, err)
	}
	return adkrb.Options{
		Source: adkrb.SourceCCache,
		CCache: absCCache,
		Realm:  effRealm,
	}, nil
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
