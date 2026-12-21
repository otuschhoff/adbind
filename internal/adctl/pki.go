package adctl

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"
	"time"

	"github.com/spf13/cobra"

	krbprompt "github.com/otuschhoff/adbind/ad/kerberos/prompt"
	"github.com/otuschhoff/adbind/pkg/logging"
	"github.com/otuschhoff/adbind/pki"
	krbclient "github.com/otuschhoff/gokrb5/v9/client"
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
	ownedKrbClients   []*krbclient.Client
	cachedLogger      *slog.Logger
}

func (c *pkiConfig) clearSecrets() {
	if c == nil {
		return
	}
	clear(c.promptedPassword)
	c.promptedPassword = nil
	for _, cl := range c.ownedKrbClients {
		if cl != nil {
			cl.Destroy()
		}
	}
	c.ownedKrbClients = nil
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
		newPKIEnrollCmd(cfg),
		newPKIWCCECmd(cfg),
		newPKIICPRCmd(cfg),
		newPKICSRACmd(cfg),
		newPKIOCSPACmd(cfg),
		newPKIXCEPCmd(cfg),
	)
	wrapPKICommandCleanup(cmd, cfg.clearSecrets)

	return cmd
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
	if authLvl == pki.AuthLevelConnect {
		_, _ = fmt.Fprintln(os.Stderr, "WARNING: --level connect disables per-packet RPC signing and encryption")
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

func closePKISession(ctx context.Context, closeFn func(context.Context)) {
	if closeFn == nil {
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}
	closeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), adClientCloseTimeout)
	defer cancel()
	closeFn(closeCtx)
}

func renderPKITable(out io.Writer, table tblx.Table, plain bool) error {
	if out == nil {
		return errors.New("table rendering requires an output writer")
	}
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

func pkiMutedOrText(s string) any {
	if s == "" {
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
	resolvedSpec := pki.NormalizeCSRSpec(spec, pki.CanonicalLocalHost(cmdContext(cmd), adDomain), adDomain)
	attrStr := pki.BuildAttributesString(template, attrs)

	keyPEM, res, err := pki.EnrollWithFallback(resolvedSpec, cmd.ErrOrStderr(), func(csrDER []byte) (pki.EnrollResult, error) {
		return submit(attrStr, csrDER)
	})
	defer clear(keyPEM)
	if err != nil {
		return fmt.Errorf("%s enroll: %w", protoLabel, err)
	}
	if keyOut != "" && (res.Disposition == pki.CRDispIssued || res.Disposition == pki.CRDispUnderSubmission) {
		if err := pki.WritePrivateKeyFile(keyOut, keyPEM); err != nil {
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
