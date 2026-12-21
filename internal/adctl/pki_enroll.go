package adctl

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"gopkg.in/yaml.v3"

	"github.com/otuschhoff/adbind/pki"
)

const (
	pkiMethodWCCE = "wcce"
	pkiMethodICPR = "icpr"
)

type pkiEnrollCommandOptions struct {
	configPath string
	method     string
	noADSPNs   bool
	endpoint   string
	smbSPN     string
	spec       pki.CSRSpec
	template   string
	attrs      []string
	keyOut     string
	certOut    string
	auto       wcceAutoEnrollOptions
}

type pkiEnrollFileConfig struct {
	Host                 string   `yaml:"host"`
	CA                   string   `yaml:"ca"`
	Domain               string   `yaml:"domain"`
	Method               string   `yaml:"method"`
	Template             string   `yaml:"template"`
	CN                   string   `yaml:"cn"`
	DNS                  []string `yaml:"dns"`
	Aliases              []string `yaml:"aliases"`
	IPs                  []string `yaml:"ips"`
	Emails               []string `yaml:"emails"`
	KeyType              string   `yaml:"key_type"`
	KeyBits              int      `yaml:"key_bits"`
	Force                *bool    `yaml:"force"`
	Attrs                []string `yaml:"attrs"`
	KeyOut               string   `yaml:"key_out"`
	Out                  string   `yaml:"out"`
	NoADSPNs             *bool    `yaml:"no_ad_spns"`
	AllowedServices      []string `yaml:"allowed_services"`
	IncludeAdditionalDNS *bool    `yaml:"include_additional_dns"`
	IfNeeded             *bool    `yaml:"if_needed"`
	RenewBefore          string   `yaml:"renew_before"`
	Wait                 *bool    `yaml:"wait"`
	PollInterval         string   `yaml:"poll_interval"`
	WaitTimeout          string   `yaml:"wait_timeout"`
	ReloadCmd            string   `yaml:"reload_cmd"`
	Endpoint             string   `yaml:"endpoint"`
	SMBSPN               string   `yaml:"smb_spn"`
}

type pkiEnrollYAMLDocument struct {
	pkiEnrollFileConfig `yaml:",inline"`
	PKI                 *struct {
		pkiEnrollFileConfig `yaml:",inline"`
		Enroll              *pkiEnrollFileConfig `yaml:"enroll"`
	} `yaml:"pki"`
}

type pkiEnrollMethodClient struct {
	name   string
	submit func(ctx context.Context, attrStr string, csrDER []byte) (pki.EnrollResult, error)
	poll   func(ctx context.Context, requestID uint32) (pki.EnrollResult, error)
	close  func(context.Context)
}

type pkiEnrollMethodOpener func(ctx context.Context, method string) (*pkiEnrollMethodClient, error)

func newPKIEnrollCmd(cfg *pkiConfig) *cobra.Command {
	var opts pkiEnrollCommandOptions

	cmd := &cobra.Command{
		Use:   "enroll",
		Short: "Enroll a certificate using the preferred method with automatic fallback and AD SPN discovery",
		Long: `Generates a fresh keypair and CSR and enrolls a certificate against ADCS.
Tries the preferred enrollment method (--method: wcce or icpr) and automatically
falls back to any other supported method if the preferred method fails.

By default, performs a fresh Active Directory lookup of the host computer object's
dNSHostName and servicePrincipalName entries and includes them as DNS SANs.
Additional custom DNS aliases can be supplied via --alias and/or --config.`,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runTopLevelPKIEnroll(cmd, cfg, opts)
		},
	}

	addPKIEnrollFlags(cmd, &opts.spec, &opts.template, &opts.attrs, &opts.keyOut, &opts.certOut)
	cmd.Flags().StringVarP(&opts.configPath, "config", "c", "", "Optional YAML config file for enrollment settings and custom aliases")
	cmd.Flags().StringVarP(&opts.method, "method", "m", pkiMethodWCCE, "Preferred enrollment method: wcce or icpr (falls back to other methods on failure)")
	cmd.Flags().BoolVar(&opts.noADSPNs, "no-ad-spns", false, "Disable automatic fresh AD computer SPN lookup for CSR DNS SANs")
	cmd.Flags().StringArrayVar(&opts.auto.allowedServices, "allowed-service", nil, "Override whitelisted SPN service classes for AD SPN lookup (repeatable)")
	cmd.Flags().BoolVar(&opts.auto.includeAdditionalDNS, "include-additional-dns", false, "Include msDS-AdditionalDnsHostName from AD computer object")
	cmd.Flags().BoolVar(&opts.auto.ifNeeded, "if-needed", false, "Skip enrollment if --out exists, has >--renew-before validity left, and matches desired DNS SANs")
	cmd.Flags().DurationVar(&opts.auto.renewBefore, "renew-before", defaultEnrollRenewBefore, "Minimum remaining certificate lifetime before --if-needed renews")
	cmd.Flags().BoolVar(&opts.auto.wait, "wait", false, "Wait and poll when the CA returns Pending (UnderSubmission)")
	cmd.Flags().DurationVar(&opts.auto.pollInterval, "poll-interval", defaultEnrollPollInterval, "Polling interval while waiting for pending certificate approval")
	cmd.Flags().DurationVar(&opts.auto.waitTimeout, "wait-timeout", defaultEnrollWaitTimeout, "Maximum time to wait for pending certificate approval")
	cmd.Flags().StringVar(&opts.auto.reloadCmd, "reload-cmd", "", "Optional shell command executed after a new certificate and key are installed")
	cmd.Flags().StringVar(&opts.endpoint, "endpoint", pki.DefaultICPREndpoint, "MS-ICPR RPC endpoint binding (or 'epm' to resolve via Endpoint Mapper)")
	cmd.Flags().StringVar(&opts.smbSPN, "smb-spn", "", "Kerberos SPN for MS-ICPR SMB2 transport (default: cifs/<host>)")

	return cmd
}

func runTopLevelPKIEnroll(cmd *cobra.Command, cfg *pkiConfig, opts pkiEnrollCommandOptions) error {
	methods, err := prepareTopLevelPKIEnrollOptions(cmd, cfg, &opts)
	if err != nil {
		return err
	}

	ctx := cmdContext(cmd)
	pkiOpts, err := cfg.buildPKIOptions(ctx, true)
	if err != nil {
		return err
	}

	resolvedSpec, err := resolveTopLevelPKICSRSpec(ctx, cfg, pkiOpts.Host, opts)
	if err != nil {
		return err
	}

	if opts.auto.ifNeeded && opts.certOut != "" {
		needs, reason := certNeedsRenewalOrSANChange(opts.certOut, resolvedSpec.DNSNames, opts.auto.renewBefore, time.Now().UTC())
		if !needs {
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Certificate %s is up to date (%s); skipping enrollment\n", opts.certOut, reason)
			return nil
		}
		_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "INFO: enrolling certificate (%s)\n", reason)
	}

	opener := makePKIEnrollMethodOpener(pkiOpts, opts.endpoint, opts.smbSPN)
	return executePKIEnrollWithFallback(ctx, cmd, methods, opener, opts, resolvedSpec)
}

func prepareTopLevelPKIEnrollOptions(cmd *cobra.Command, cfg *pkiConfig, opts *pkiEnrollCommandOptions) ([]string, error) {
	if strings.TrimSpace(opts.configPath) != "" {
		fc, err := loadPKIEnrollFileConfig(opts.configPath)
		if err != nil {
			return nil, err
		}
		if applyErr := applyPKIEnrollFileConfig(cmd, cfg, opts, fc); applyErr != nil {
			return nil, applyErr
		}
	}
	if err := requirePKIFlag(opts.template, "--template"); err != nil {
		return nil, err
	}
	methods, err := resolvePKIEnrollMethods(opts.method)
	if err != nil {
		return nil, err
	}
	if _, _, keyErr := pki.ValidateKeySpec(opts.spec, nil); keyErr != nil {
		return nil, fmt.Errorf("validate key spec: %w", keyErr)
	}
	if err := validatePKIWaitOptions(opts.auto); err != nil {
		return nil, err
	}
	return methods, nil
}

func validatePKIWaitOptions(opts wcceAutoEnrollOptions) error {
	if !opts.wait {
		return nil
	}
	if opts.pollInterval <= 0 {
		return errors.New("--poll-interval must be positive")
	}
	if opts.waitTimeout <= 0 {
		return errors.New("--wait-timeout must be positive")
	}
	return nil
}

func resolveTopLevelPKICSRSpec(ctx context.Context, cfg *pkiConfig, caHost string, opts pkiEnrollCommandOptions) (pki.CSRSpec, error) {
	spec := opts.spec
	if !opts.noADSPNs {
		if err := cfg.populateSpecFromADSPNs(ctx, caHost, &spec, opts.auto); err != nil {
			return pki.CSRSpec{}, err
		}
	}
	adDomain := cfg.inferADDomain(caHost)
	return pki.NormalizeCSRSpec(spec, pki.CanonicalLocalHost(ctx, adDomain), adDomain), nil
}

func resolvePKIEnrollMethods(preferred string) ([]string, error) {
	switch strings.ToLower(strings.TrimSpace(preferred)) {
	case "", pkiMethodWCCE:
		return []string{pkiMethodWCCE, pkiMethodICPR}, nil
	case pkiMethodICPR:
		return []string{pkiMethodICPR, pkiMethodWCCE}, nil
	default:
		return nil, fmt.Errorf("unsupported enrollment method %q (want %s or %s)", preferred, pkiMethodWCCE, pkiMethodICPR)
	}
}

func makePKIEnrollMethodOpener(pkiOpts pki.Options, icprEndpoint, smbSPN string) pkiEnrollMethodOpener {
	return func(ctx context.Context, method string) (*pkiEnrollMethodClient, error) {
		switch method {
		case pkiMethodWCCE:
			sess, err := pki.OpenWCCE(ctx, pkiOpts)
			if err != nil {
				return nil, fmt.Errorf("open WCCE session: %w", err)
			}
			return &pkiEnrollMethodClient{
				name: pkiMethodWCCE,
				submit: func(sCtx context.Context, attrStr string, csrDER []byte) (pki.EnrollResult, error) {
					return sess.Request2(sCtx, pki.CRInPKCS10|pki.CRInBinary, 0, "", attrStr, csrDER)
				},
				poll:  wccePollFunc(sess),
				close: sess.Close,
			}, nil
		case pkiMethodICPR:
			sess, err := pki.OpenICPR(ctx, pkiOpts, icprEndpoint, smbSPN)
			if err != nil {
				return nil, fmt.Errorf("open ICPR session: %w", err)
			}
			return &pkiEnrollMethodClient{
				name: pkiMethodICPR,
				submit: func(sCtx context.Context, attrStr string, csrDER []byte) (pki.EnrollResult, error) {
					return sess.Request(sCtx, pki.CRInPKCS10|pki.CRInBinary, 0, attrStr, csrDER)
				},
				poll: func(pCtx context.Context, reqID uint32) (pki.EnrollResult, error) {
					return sess.Request(pCtx, pki.CRInEncodeAny, reqID, "", nil)
				},
				close: sess.Close,
			}, nil
		default:
			return nil, fmt.Errorf("unsupported enrollment method %q", method)
		}
	}
}

func executePKIEnrollWithFallback(
	ctx context.Context,
	cmd *cobra.Command,
	methods []string,
	opener pkiEnrollMethodOpener,
	opts pkiEnrollCommandOptions,
	resolvedSpec pki.CSRSpec,
) error {
	var failures []error
	for i, method := range methods {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("enroll canceled before %s: %w", method, err)
		}
		hasNext := i < len(methods)-1
		done, err := attemptPKIEnrollMethod(ctx, cmd, method, opener, opts, resolvedSpec, hasNext)
		if done {
			return err
		}
		failures = append(failures, fmt.Errorf("%s: %w", method, err))
		if hasNext {
			_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "WARNING: %s enrollment failed (%v); falling back to %s\n", method, err, methods[i+1])
		}
	}
	return fmt.Errorf("certificate enrollment failed across all methods (%s): %w", strings.Join(methods, ", "), errors.Join(failures...))
}

func attemptPKIEnrollMethod(
	ctx context.Context,
	cmd *cobra.Command,
	method string,
	opener pkiEnrollMethodOpener,
	opts pkiEnrollCommandOptions,
	resolvedSpec pki.CSRSpec,
	allowFallback bool,
) (bool, error) {
	client, err := opener(ctx, method)
	if err != nil {
		return false, err
	}
	defer closePKISession(ctx, client.close)

	if opts.auto.wait && opts.certOut != "" {
		if handled, resumeErr := tryResumePendingEnroll(
			ctx, cmd.OutOrStdout(), client.poll, opts.template, resolvedSpec, opts.keyOut, opts.certOut, opts.auto,
		); handled || resumeErr != nil {
			return true, resumeErr
		}
	}

	attrStr := pki.BuildAttributesString(opts.template, opts.attrs)
	keyPEM, res, err := pki.EnrollWithFallback(resolvedSpec, cmd.ErrOrStderr(), func(csrDER []byte) (pki.EnrollResult, error) {
		return client.submit(ctx, attrStr, csrDER)
	})
	defer clear(keyPEM)
	if err != nil {
		return false, fmt.Errorf("submit CSR via %s: %w", method, err)
	}

	return finalizePKIEnrollDisposition(ctx, cmd, client, opts, resolvedSpec, res, keyPEM, allowFallback)
}

func finalizePKIEnrollDisposition(
	ctx context.Context,
	cmd *cobra.Command,
	client *pkiEnrollMethodClient,
	opts pkiEnrollCommandOptions,
	resolvedSpec pki.CSRSpec,
	res pki.EnrollResult,
	keyPEM []byte,
	allowFallback bool,
) (bool, error) {
	switch res.Disposition {
	case pki.CRDispIssued:
		return true, installIssuedCertAndReload(ctx, cmd.OutOrStdout(), res, keyPEM, opts.keyOut, opts.certOut, opts.auto.reloadCmd)
	case pki.CRDispUnderSubmission:
		if opts.auto.wait {
			return true, persistAndPollPendingEnroll(
				ctx, cmd.OutOrStdout(), cmd.ErrOrStderr(), client.poll, res.RequestID, opts.template, resolvedSpec, keyPEM, opts.keyOut, opts.certOut, opts.auto,
			)
		}
		if opts.keyOut != "" {
			if writeErr := pki.WritePrivateKeyFile(opts.keyOut, keyPEM); writeErr != nil {
				return true, fmt.Errorf("write private key %q: %w", opts.keyOut, writeErr)
			}
		}
		return true, writePKIEnrollResult(cmd.OutOrStdout(), res, opts.certOut)
	default:
		if allowFallback {
			return false, fmt.Errorf("CA returned disposition %s (%s)", pki.DispositionName(res.Disposition), res.DispositionMessage)
		}
		return true, writePKIEnrollResult(cmd.OutOrStdout(), res, opts.certOut)
	}
}

func loadPKIEnrollFileConfig(path string) (pkiEnrollFileConfig, error) {
	data, err := readBoundedFile(path)
	if err != nil {
		return pkiEnrollFileConfig{}, fmt.Errorf("load PKI enroll config: %w", err)
	}
	defer clear(data)
	var doc pkiEnrollYAMLDocument
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&doc); err != nil && !errors.Is(err, io.EOF) {
		return pkiEnrollFileConfig{}, fmt.Errorf("parse PKI enroll config %q: %w", path, err)
	}
	if doc.PKI != nil {
		if doc.PKI.Enroll != nil {
			return *doc.PKI.Enroll, nil
		}
		return doc.PKI.pkiEnrollFileConfig, nil
	}
	return doc.pkiEnrollFileConfig, nil
}

func applyPKIEnrollFileConfig(cmd *cobra.Command, cfg *pkiConfig, opts *pkiEnrollCommandOptions, fc pkiEnrollFileConfig) error {
	setStringIfUnset(cmd, "host", &cfg.host, fc.Host)
	setStringIfUnset(cmd, "ca", &cfg.ca, fc.CA)
	setStringIfUnset(cmd, "domain", &cfg.domain, fc.Domain)
	setStringIfUnset(cmd, "method", &opts.method, fc.Method)
	setStringIfUnset(cmd, "template", &opts.template, fc.Template)
	setStringIfUnset(cmd, "cn", &opts.spec.CN, fc.CN)
	setStringIfUnset(cmd, "key-type", &opts.spec.KeyType, fc.KeyType)
	setStringIfUnset(cmd, "key-out", &opts.keyOut, fc.KeyOut)
	setStringIfUnset(cmd, "out", &opts.certOut, fc.Out)
	setStringIfUnset(cmd, "reload-cmd", &opts.auto.reloadCmd, fc.ReloadCmd)
	setStringIfUnset(cmd, "endpoint", &opts.endpoint, fc.Endpoint)
	setStringIfUnset(cmd, "smb-spn", &opts.smbSPN, fc.SMBSPN)

	if fc.KeyBits > 0 && !flagChanged(cmd, "key-bits") {
		opts.spec.KeyBits = fc.KeyBits
	}
	setBoolIfUnset(cmd, "force", &opts.spec.Force, fc.Force)
	setBoolIfUnset(cmd, "no-ad-spns", &opts.noADSPNs, fc.NoADSPNs)
	setBoolIfUnset(cmd, "include-additional-dns", &opts.auto.includeAdditionalDNS, fc.IncludeAdditionalDNS)
	setBoolIfUnset(cmd, "if-needed", &opts.auto.ifNeeded, fc.IfNeeded)
	setBoolIfUnset(cmd, "wait", &opts.auto.wait, fc.Wait)

	if err := setDurationIfUnset(cmd, "renew-before", &opts.auto.renewBefore, fc.RenewBefore); err != nil {
		return err
	}
	if err := setDurationIfUnset(cmd, "poll-interval", &opts.auto.pollInterval, fc.PollInterval); err != nil {
		return err
	}
	if err := setDurationIfUnset(cmd, "wait-timeout", &opts.auto.waitTimeout, fc.WaitTimeout); err != nil {
		return err
	}

	opts.spec.DNSNames = mergeConfigAndCLISlice(fc.DNS, opts.spec.DNSNames)
	opts.spec.Aliases = mergeConfigAndCLISlice(fc.Aliases, opts.spec.Aliases)
	opts.spec.IPs = mergeConfigAndCLISlice(fc.IPs, opts.spec.IPs)
	opts.spec.Emails = mergeConfigAndCLISlice(fc.Emails, opts.spec.Emails)
	opts.attrs = mergeConfigAndCLISlice(fc.Attrs, opts.attrs)
	opts.auto.allowedServices = mergeConfigAndCLISlice(fc.AllowedServices, opts.auto.allowedServices)
	return nil
}

func flagChanged(cmd *cobra.Command, name string) bool {
	if cmd == nil {
		return false
	}
	return cmd.Flags().Changed(name) || cmd.InheritedFlags().Changed(name)
}

func setStringIfUnset(cmd *cobra.Command, flagName string, dst *string, val string) {
	if v := strings.TrimSpace(val); v != "" && !flagChanged(cmd, flagName) {
		*dst = v
	}
}

func setBoolIfUnset(cmd *cobra.Command, flagName string, dst *bool, val *bool) {
	if val != nil && !flagChanged(cmd, flagName) {
		*dst = *val
	}
}

func setDurationIfUnset(cmd *cobra.Command, flagName string, dst *time.Duration, raw string) error {
	v := strings.TrimSpace(raw)
	if v == "" || flagChanged(cmd, flagName) {
		return nil
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		return fmt.Errorf("parse %s %q in PKI enroll config: %w", flagName, raw, err)
	}
	*dst = d
	return nil
}

func mergeConfigAndCLISlice(fromConfig, fromCLI []string) []string {
	if len(fromConfig) == 0 {
		return fromCLI
	}
	if len(fromCLI) == 0 {
		return append([]string(nil), fromConfig...)
	}
	out := make([]string, 0, len(fromConfig)+len(fromCLI))
	out = append(out, fromConfig...)
	out = append(out, fromCLI...)
	return out
}
