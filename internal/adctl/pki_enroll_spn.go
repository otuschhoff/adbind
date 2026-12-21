package adctl

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/otuschhoff/adbind/ad/adclient"
	"github.com/otuschhoff/adbind/pki"
)

const (
	defaultEnrollRenewBefore  = 30 * 24 * time.Hour
	defaultEnrollPollInterval = 2 * time.Second
	defaultEnrollWaitTimeout  = 60 * time.Second
	defaultReloadCmdTimeout   = 30 * time.Second
	maxExistingCertBytes      = 128 * 1024
)

type wcceAutoEnrollOptions struct {
	fromADSPNs           bool
	allowedServices      []string
	includeAdditionalDNS bool
	ifNeeded             bool
	renewBefore          time.Duration
	wait                 bool
	pollInterval         time.Duration
	waitTimeout          time.Duration
	reloadCmd            string
}

type pendingEnrollState struct {
	RequestID uint32   `json:"request_id"`
	Template  string   `json:"template"`
	CN        string   `json:"cn"`
	DNSNames  []string `json:"dns_names"`
}

func addWCCEAutoEnrollFlags(cmd *cobra.Command, opts *wcceAutoEnrollOptions) {
	cmd.Flags().BoolVar(&opts.fromADSPNs, "from-ad-spns", false, "Discover own AD computer dNSHostName and servicePrincipalName entries as CSR DNS SANs")
	cmd.Flags().StringArrayVar(&opts.allowedServices, "allowed-service", nil, "Override whitelisted SPN service classes for --from-ad-spns (repeatable)")
	cmd.Flags().BoolVar(&opts.includeAdditionalDNS, "include-additional-dns", false, "Include msDS-AdditionalDnsHostName when using --from-ad-spns")
	cmd.Flags().BoolVar(&opts.ifNeeded, "if-needed", false, "Skip enrollment if --out exists, has >--renew-before validity left, and matches desired DNS SANs")
	cmd.Flags().DurationVar(&opts.renewBefore, "renew-before", defaultEnrollRenewBefore, "Minimum remaining certificate lifetime before --if-needed renews")
	cmd.Flags().BoolVar(&opts.wait, "wait", false, "Wait and poll ICertRequestD2::Request2 when the CA returns Pending (UnderSubmission)")
	cmd.Flags().DurationVar(&opts.pollInterval, "poll-interval", defaultEnrollPollInterval, "Polling interval while waiting for pending certificate approval")
	cmd.Flags().DurationVar(&opts.waitTimeout, "wait-timeout", defaultEnrollWaitTimeout, "Maximum time to wait for pending certificate approval")
	cmd.Flags().StringVar(&opts.reloadCmd, "reload-cmd", "", "Optional shell command executed after a new certificate and key are installed")
}

func (c *pkiConfig) populateSpecFromADSPNs(ctx context.Context, caHost string, spec *pki.CSRSpec, opts wcceAutoEnrollOptions) error {
	adDomain := c.inferADDomain(caHost)
	if adDomain == "" {
		return errors.New("cannot determine AD DNS domain for --from-ad-spns (specify --domain)")
	}
	sam, err := c.resolveSelfComputerSAM(ctx)
	if err != nil {
		return err
	}

	var compInfo pki.ComputerSPNInfo
	err = c.withADClient(ctx, strings.ToUpper(adDomain), func(qCtx context.Context, adCli *adclient.Client) error {
		var fetchErr error
		compInfo, fetchErr = pki.FetchComputerSPNInfo(qCtx, adCli, sam)
		if fetchErr != nil {
			return fmt.Errorf("fetch AD computer SPNs for %q: %w", sam, fetchErr)
		}
		return nil
	})
	if err != nil {
		return err
	}

	fqdns := pki.ExtractAllowedFQDNs(compInfo, pki.SPNSANPolicy{
		AllowedDomains:                []string{adDomain},
		AllowedServiceClasses:         opts.allowedServices,
		IncludeAdditionalDNSHostNames: opts.includeAdditionalDNS,
	})
	if len(fqdns) == 0 {
		return fmt.Errorf("no eligible DNS FQDNs found in AD for computer %q under domain %q", sam, adDomain)
	}

	if strings.TrimSpace(spec.CN) == "" {
		cn := normalizePKIDomain(compInfo.DNSHostName)
		if cn != "" && slices.Contains(fqdns, cn) {
			spec.CN = cn
		} else {
			spec.CN = fqdns[0]
		}
	}
	spec.DNSNames = append(spec.DNSNames, fqdns...)
	return nil
}

func (c *pkiConfig) resolveSelfComputerSAM(ctx context.Context) (string, error) {
	if strings.TrimSpace(c.principal) != "" {
		if _, sam, ok := pki.ParseRequesterComputerSAM(c.principal); ok {
			return sam, nil
		}
	}
	if strings.TrimSpace(c.keytabPath) != "" {
		if user, _, err := c.resolveKeytabPrincipal(c.keytabPath); err == nil {
			if _, sam, ok := pki.ParseRequesterComputerSAM(user); ok {
				return sam, nil
			}
		}
	}
	canonical := pki.CanonicalLocalHost(ctx, c.domain)
	short, _, _ := strings.Cut(strings.TrimSpace(canonical), ".")
	if short == "" {
		return "", errors.New("cannot determine local computer sAMAccountName (specify --principal HOST$@REALM)")
	}
	return strings.ToUpper(short) + "$", nil
}

func runWCCEEnrollWithAutoOptions(
	cmd *cobra.Command,
	cfg *pkiConfig,
	sess *pki.WCCESession,
	spec pki.CSRSpec,
	template string,
	attrs []string,
	keyOut, certOut string,
	opts wcceAutoEnrollOptions,
) error {
	ctx := cmdContext(cmd)
	if opts.fromADSPNs {
		if err := cfg.populateSpecFromADSPNs(ctx, sess.Host(), &spec, opts); err != nil {
			return err
		}
	}

	adDomain := cfg.inferADDomain(sess.Host())
	resolvedSpec := pki.NormalizeCSRSpec(spec, pki.CanonicalLocalHost(ctx, adDomain), adDomain)

	if opts.ifNeeded && certOut != "" {
		needs, reason := certNeedsRenewalOrSANChange(certOut, resolvedSpec.DNSNames, opts.renewBefore, time.Now().UTC())
		if !needs {
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Certificate %s is up to date (%s); skipping enrollment\n", certOut, reason)
			return nil
		}
		_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "INFO: enrolling certificate (%s)\n", reason)
	}

	if opts.wait && certOut != "" {
		if handled, err := tryResumePendingEnroll(ctx, cmd.OutOrStdout(), wccePollFunc(sess), template, resolvedSpec, keyOut, certOut, opts); handled || err != nil {
			return err
		}
	}

	return submitAndFinalizeWCCEEnroll(ctx, cmd, sess, template, attrs, resolvedSpec, keyOut, certOut, opts)
}

func wccePollFunc(sess *pki.WCCESession) func(context.Context, uint32) (pki.EnrollResult, error) {
	return func(pCtx context.Context, reqID uint32) (pki.EnrollResult, error) {
		return sess.Request2(pCtx, pki.CRInEncodeAny, reqID, "", "", nil)
	}
}

func submitAndFinalizeWCCEEnroll(
	ctx context.Context,
	cmd *cobra.Command,
	sess *pki.WCCESession,
	template string,
	attrs []string,
	resolvedSpec pki.CSRSpec,
	keyOut, certOut string,
	opts wcceAutoEnrollOptions,
) error {
	attrStr := pki.BuildAttributesString(template, attrs)
	keyPEM, res, err := pki.EnrollWithFallback(resolvedSpec, cmd.ErrOrStderr(), func(csrDER []byte) (pki.EnrollResult, error) {
		return sess.Request2(ctx, pki.CRInPKCS10|pki.CRInBinary, 0, "", attrStr, csrDER)
	})
	defer clear(keyPEM)
	if err != nil {
		return fmt.Errorf("WCCE enroll: %w", err)
	}

	if res.Disposition == pki.CRDispIssued {
		return installIssuedCertAndReload(ctx, cmd.OutOrStdout(), res, keyPEM, keyOut, certOut, opts.reloadCmd)
	}

	if res.Disposition != pki.CRDispUnderSubmission || !opts.wait {
		if keyOut != "" && res.Disposition == pki.CRDispUnderSubmission {
			if writeErr := pki.WritePrivateKeyFile(keyOut, keyPEM); writeErr != nil {
				return fmt.Errorf("write private key %q: %w", keyOut, writeErr)
			}
		}
		return writePKIEnrollResult(cmd.OutOrStdout(), res, certOut)
	}

	return persistAndPollPendingEnroll(ctx, cmd.OutOrStdout(), cmd.ErrOrStderr(), wccePollFunc(sess), res.RequestID, template, resolvedSpec, keyPEM, keyOut, certOut, opts)
}

func persistAndPollPendingEnroll(
	ctx context.Context,
	out, errOut io.Writer,
	poll func(context.Context, uint32) (pki.EnrollResult, error),
	requestID uint32,
	template string,
	spec pki.CSRSpec,
	keyPEM []byte,
	keyOut, certOut string,
	opts wcceAutoEnrollOptions,
) error {
	pendingKeyPath := pendingKeyFilePath(keyOut)
	if pendingKeyPath != "" {
		if err := pki.WritePrivateKeyFile(pendingKeyPath, keyPEM); err != nil {
			return fmt.Errorf("write staged private key %q: %w", pendingKeyPath, err)
		}
	}
	statePath := pendingStateFilePath(certOut)
	if statePath != "" {
		if saveErr := savePendingState(statePath, pendingEnrollState{
			RequestID: requestID,
			Template:  template,
			CN:        spec.CN,
			DNSNames:  normalizedSortedDNS(spec.DNSNames),
		}); saveErr != nil && errOut != nil {
			_, _ = fmt.Fprintf(errOut, "WARNING: failed to persist pending enrollment state %q: %v\n", statePath, saveErr)
		}
	}

	res, err := waitForPendingIssuance(ctx, requestID, opts.pollInterval, opts.waitTimeout, poll)
	if err != nil {
		return err
	}
	if res.Disposition != pki.CRDispIssued {
		cleanupPendingFiles(statePath, pendingKeyPath)
		return fmt.Errorf("pending request %d did not issue: disposition=%s (%s)",
			requestID, pki.DispositionName(res.Disposition), res.DispositionMessage)
	}

	if err := installIssuedCertAndReload(ctx, out, res, keyPEM, keyOut, certOut, opts.reloadCmd); err != nil {
		return err
	}
	cleanupPendingFiles(statePath, pendingKeyPath)
	return nil
}

func tryResumePendingEnroll(
	ctx context.Context,
	out io.Writer,
	poll func(context.Context, uint32) (pki.EnrollResult, error),
	template string,
	spec pki.CSRSpec,
	keyOut, certOut string,
	opts wcceAutoEnrollOptions,
) (bool, error) {
	statePath := pendingStateFilePath(certOut)
	pendingKeyPath := pendingKeyFilePath(keyOut)
	state, ok := loadPendingState(statePath)
	if !ok || state.RequestID == 0 || !strings.EqualFold(state.Template, template) {
		return false, nil
	}
	if !slices.Equal(normalizedSortedDNS(state.DNSNames), normalizedSortedDNS(spec.DNSNames)) {
		cleanupPendingFiles(statePath, pendingKeyPath)
		return false, nil
	}

	var stagedKey []byte
	if pendingKeyPath != "" {
		var err error
		stagedKey, err = readBoundedFile(pendingKeyPath)
		if err != nil {
			cleanupPendingFiles(statePath, pendingKeyPath)
			return false, nil
		}
		defer clear(stagedKey)
	}

	res, err := waitForPendingIssuance(ctx, state.RequestID, opts.pollInterval, opts.waitTimeout, poll)
	if err != nil {
		return true, err
	}
	if res.Disposition != pki.CRDispIssued {
		cleanupPendingFiles(statePath, pendingKeyPath)
		return false, nil
	}
	if err := installIssuedCertAndReload(ctx, out, res, stagedKey, keyOut, certOut, opts.reloadCmd); err != nil {
		return true, err
	}
	cleanupPendingFiles(statePath, pendingKeyPath)
	return true, nil
}

func installIssuedCertAndReload(
	ctx context.Context,
	out io.Writer,
	res pki.EnrollResult,
	keyPEM []byte,
	keyOut, certOut, reloadCmd string,
) error {
	if keyOut != "" && len(keyPEM) > 0 {
		if err := pki.WritePrivateKeyFile(keyOut, keyPEM); err != nil {
			return fmt.Errorf("write private key %q: %w", keyOut, err)
		}
	}
	if err := writePKIEnrollResult(out, res, certOut); err != nil {
		return err
	}
	if strings.TrimSpace(reloadCmd) != "" {
		hookCtx, cancel := context.WithTimeout(ctx, defaultReloadCmdTimeout)
		defer cancel()
		shell, flag := "sh", "-c"
		if runtime.GOOS == osWindows {
			shell, flag = "cmd", "/C"
		}
		cmd := exec.CommandContext(hookCtx, shell, flag, reloadCmd) //nolint:gosec // Operator-configured --reload-cmd hook.
		if output, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("reload command failed: %w (output: %s)", err, strings.TrimSpace(string(output)))
		}
	}
	return nil
}

func waitForPendingIssuance(
	ctx context.Context,
	requestID uint32,
	interval, timeout time.Duration,
	retrieve func(context.Context, uint32) (pki.EnrollResult, error),
) (pki.EnrollResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	pollInt := interval
	if pollInt <= 0 {
		pollInt = defaultEnrollPollInterval
	}
	waitDur := timeout
	if waitDur <= 0 {
		waitDur = defaultEnrollWaitTimeout
	}
	deadline := time.Now().Add(waitDur)

	for {
		res, err := retrieve(ctx, requestID)
		if err != nil {
			return pki.EnrollResult{}, fmt.Errorf("retrieve pending request %d: %w", requestID, err)
		}
		if res.Disposition != pki.CRDispUnderSubmission {
			return res, nil
		}
		if time.Now().After(deadline) {
			return res, fmt.Errorf("timed out after %s waiting for pending request %d approval", waitDur, requestID)
		}
		timer := time.NewTimer(pollInt)
		select {
		case <-ctx.Done():
			timer.Stop()
			return pki.EnrollResult{}, fmt.Errorf("canceled waiting for pending request %d: %w", requestID, ctx.Err())
		case <-timer.C:
		}
	}
}

func certNeedsRenewalOrSANChange(certPath string, desiredDNS []string, renewBefore time.Duration, now time.Time) (bool, string) {
	data, err := readBoundedFile(certPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return true, "certificate file does not exist"
		}
		return true, fmt.Sprintf("unable to read existing certificate: %v", err)
	}
	cert, err := parsePEMOrDERCert(data)
	if err != nil {
		return true, fmt.Sprintf("existing certificate is invalid: %v", err)
	}
	remaining := cert.NotAfter.Sub(now)
	if remaining <= renewBefore {
		return true, fmt.Sprintf("certificate expires in %s (threshold %s)", remaining.Round(time.Minute), renewBefore)
	}

	have := normalizedSortedDNS(cert.DNSNames)
	want := normalizedSortedDNS(desiredDNS)
	if !slices.Equal(have, want) {
		return true, fmt.Sprintf("DNS SAN set changed (have=%v want=%v)", have, want)
	}
	return false, fmt.Sprintf("valid until %s with matching SANs", cert.NotAfter.UTC().Format(pkiDateLayout))
}

func parsePEMOrDERCert(data []byte) (*x509.Certificate, error) {
	der := data
	if block, _ := pem.Decode(data); block != nil {
		der = block.Bytes
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("parse X.509 certificate: %w", err)
	}
	return cert, nil
}

func readBoundedFile(path string) ([]byte, error) {
	f, err := os.Open(path) //nolint:gosec // Operator-specified certificate or key file path.
	if err != nil {
		return nil, fmt.Errorf("open %q: %w", path, err)
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat %q: %w", path, err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("file %q must be a regular file", path)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxExistingCertBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read %q: %w", path, err)
	}
	if int64(len(data)) > maxExistingCertBytes {
		return nil, fmt.Errorf("file %q exceeds %d bytes", path, maxExistingCertBytes)
	}
	return data, nil
}

func normalizedSortedDNS(names []string) []string {
	out := make([]string, 0, len(names))
	for _, n := range names {
		if clean := normalizePKIDomain(n); clean != "" {
			out = append(out, clean)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func pendingStateFilePath(certOut string) string {
	if strings.TrimSpace(certOut) == "" {
		return ""
	}
	return filepath.Clean(certOut) + ".pending.json"
}

func pendingKeyFilePath(keyOut string) string {
	if strings.TrimSpace(keyOut) == "" {
		return ""
	}
	return filepath.Clean(keyOut) + ".pending"
}

func savePendingState(path string, state pendingEnrollState) error {
	data, err := json.Marshal(state)
	if err != nil {
		return fmt.Errorf("marshal pending state: %w", err)
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".pending-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp pending state %q: %w", path, err)
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if chmodErr := tmp.Chmod(0o600); chmodErr != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod temp pending state %q: %w", path, chmodErr)
	}
	if n, writeErr := tmp.Write(data); writeErr != nil || n != len(data) {
		_ = tmp.Close()
		if writeErr == nil {
			writeErr = io.ErrShortWrite
		}
		return fmt.Errorf("write temp pending state %q: %w", path, writeErr)
	}
	if closeErr := tmp.Close(); closeErr != nil {
		return fmt.Errorf("close temp pending state %q: %w", path, closeErr)
	}
	if renameErr := os.Rename(tmpName, path); renameErr != nil {
		return fmt.Errorf("commit pending state %q: %w", path, renameErr)
	}
	cleanup = false
	return nil
}

func loadPendingState(path string) (pendingEnrollState, bool) {
	if path == "" {
		return pendingEnrollState{}, false
	}
	data, err := readBoundedFile(path)
	if err != nil {
		return pendingEnrollState{}, false
	}
	var st pendingEnrollState
	if err := json.Unmarshal(data, &st); err != nil {
		return pendingEnrollState{}, false
	}
	return st, true
}

func cleanupPendingFiles(statePath, keyPath string) {
	if statePath != "" {
		_ = os.Remove(statePath)
	}
	if keyPath != "" {
		_ = os.Remove(keyPath)
	}
}
