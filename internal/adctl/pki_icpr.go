package adctl

import (
	"errors"
	"fmt"

	"github.com/spf13/cobra"

	"github.com/otuschhoff/adbind/pki"
)

func newPKIICPRCmd(cfg *pkiConfig) *cobra.Command {
	var endpoint string
	var smbSPN string

	cmd := &cobra.Command{
		Use:   "icpr",
		Short: "MS-ICPR RPC methods (ICertPassage::CertServerRequest)",
	}

	cmd.PersistentFlags().StringVar(&endpoint, "endpoint", pki.DefaultICPREndpoint, "RPC endpoint binding (or 'epm' to resolve via Endpoint Mapper)")
	cmd.PersistentFlags().StringVar(&smbSPN, "smb-spn", "", "Kerberos SPN for SMB2 transport (default: cifs/<host>)")

	cmd.AddCommand(
		newPKIICPRProbeCmd(cfg, &endpoint, &smbSPN),
		newPKIICPRRequestCmd(cfg, &endpoint, &smbSPN),
		newPKIICPRRetrieveCmd(cfg, &endpoint, &smbSPN),
		newPKIICPREnrollCmd(cfg, &endpoint, &smbSPN),
	)
	return cmd
}

func newPKIICPRProbeCmd(cfg *pkiConfig, endpoint, smbSPN *string) *cobra.Command {
	return &cobra.Command{
		Use:   "probe",
		Short: "Bind ICertPassage and send a read-only probe request to verify encrypted RPC transport",
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx := cmdContext(cmd)
			out := cmd.OutOrStdout()
			opts, err := cfg.buildPKIOptions(ctx, true)
			if err != nil {
				return err
			}
			sess, err := pki.OpenICPR(ctx, opts, *endpoint, *smbSPN)
			if err != nil {
				return fmt.Errorf("open ICPR session: %w", err)
			}
			defer closePKISession(ctx, sess.Close)

			_, _ = fmt.Fprintf(out, "[OK] Target: %s (CA=%q)\n", sess.Host(), sess.CA())
			_, _ = fmt.Fprintf(out, "[OK] Bound ICertPassage via %s\n", *endpoint)

			res, err := sess.Probe(ctx)
			if err != nil {
				return fmt.Errorf("ICPR probe: %w", err)
			}
			if res.IsExpectedEmptyCSRRejection() {
				_, _ = fmt.Fprintf(out, "[OK] ICertPassage::CertServerRequest authenticated round-trip succeeded (return=0x00000000)\n")
				_, _ = fmt.Fprintf(out, "[OK] Expected empty-CSR rejection received (disposition=0x%08x: %q) — CA accepted the encrypted RPC and authority %q\n",
					res.Disposition, res.DispositionMessage, sess.CA())
			} else {
				_, _ = fmt.Fprintf(out, "[OK] ICertPassage::CertServerRequest round-trip: request_id=%d disposition=%s (0x%08x) msg=%q return=0x%08x\n",
					res.RequestID, pki.DispositionName(res.Disposition), res.Disposition, res.DispositionMessage, res.ReturnCode)
			}
			if res.CallErr != nil {
				_, _ = fmt.Fprintf(out, "[INFO] CA returned RPC status for empty probe: %v\n", res.CallErr)
			}
			return nil
		},
	}
}

func newPKIICPRRequestCmd(cfg *pkiConfig, endpoint, smbSPN *string) *cobra.Command {
	var csrPath string
	var template string
	var attrs []string
	var flags uint32
	var requestID uint32
	var outPath string

	cmd := &cobra.Command{
		Use:   "request",
		Short: "Call ICertPassage::CertServerRequest",
		RunE: func(cmd *cobra.Command, _ []string) error {
			csrBytes, err := pki.LoadCSRBytes(csrPath)
			if err != nil {
				return fmt.Errorf("load CSR: %w", err)
			}
			ctx := cmdContext(cmd)
			opts, err := cfg.buildPKIOptions(ctx, true)
			if err != nil {
				return err
			}
			sess, err := pki.OpenICPR(ctx, opts, *endpoint, *smbSPN)
			if err != nil {
				return fmt.Errorf("open ICPR session: %w", err)
			}
			defer closePKISession(ctx, sess.Close)

			res, err := sess.Request(ctx, flags, requestID, pki.BuildAttributesString(template, attrs), csrBytes)
			if err != nil {
				return fmt.Errorf("ICPR request: %w", err)
			}
			return writePKIEnrollResult(cmd.OutOrStdout(), res, outPath)
		},
	}

	cmd.Flags().StringVar(&csrPath, "csr", "", "Path to PKCS#10 CSR file (PEM or DER)")
	cmd.Flags().StringVarP(&template, "template", "t", "", "Certificate template name")
	cmd.Flags().StringArrayVar(&attrs, "attr", nil, "Additional request attribute (Name:Value), repeatable")
	cmd.Flags().Uint32Var(&flags, "flags", pki.CRInPKCS10|pki.CRInBinary, "dwFlags value")
	cmd.Flags().Uint32Var(&requestID, "request-id", 0, "Existing request ID (0 for new request)")
	cmd.Flags().StringVarP(&outPath, "out", "O", "", "Write issued certificate PEM to file")
	return cmd
}

func newPKIICPRRetrieveCmd(cfg *pkiConfig, endpoint, smbSPN *string) *cobra.Command {
	var requestID uint32
	var outPath string

	cmd := &cobra.Command{
		Use:   "retrieve",
		Short: "Retrieve an issued or pending certificate by --request-id (ICertPassage::CertServerRequest)",
		RunE: func(cmd *cobra.Command, _ []string) error {
			if requestID == 0 {
				return errors.New("--request-id is required")
			}
			ctx := cmdContext(cmd)
			opts, err := cfg.buildPKIOptions(ctx, true)
			if err != nil {
				return err
			}
			sess, err := pki.OpenICPR(ctx, opts, *endpoint, *smbSPN)
			if err != nil {
				return fmt.Errorf("open ICPR session: %w", err)
			}
			defer closePKISession(ctx, sess.Close)

			res, err := sess.Request(ctx, pki.CRInEncodeAny, requestID, "", nil)
			if err != nil {
				return fmt.Errorf("ICPR retrieve: %w", err)
			}
			return writePKIEnrollResult(cmd.OutOrStdout(), res, outPath)
		},
	}

	cmd.Flags().Uint32Var(&requestID, "request-id", 0, "CA request ID to retrieve")
	cmd.Flags().StringVarP(&outPath, "out", "O", "", "Write retrieved certificate PEM to file")
	return cmd
}

func newPKIICPREnrollCmd(cfg *pkiConfig, endpoint, smbSPN *string) *cobra.Command {
	var spec pki.CSRSpec
	var template string
	var attrs []string
	var keyOut string
	var certOut string

	cmd := &cobra.Command{
		Use:   "enroll",
		Short: "Generate a fresh keypair + CSR and enroll via ICertPassage::CertServerRequest",
		RunE: func(cmd *cobra.Command, _ []string) error {
			if err := requirePKIFlag(template, "--template"); err != nil {
				return err
			}
			if _, _, err := pki.ValidateKeySpec(spec, nil); err != nil {
				return fmt.Errorf("validate key spec: %w", err)
			}

			ctx := cmdContext(cmd)
			opts, err := cfg.buildPKIOptions(ctx, true)
			if err != nil {
				return err
			}
			sess, err := pki.OpenICPR(ctx, opts, *endpoint, *smbSPN)
			if err != nil {
				return fmt.Errorf("open ICPR session: %w", err)
			}
			defer closePKISession(ctx, sess.Close)

			return runPKIEnroll(cmd, cfg, sess.Host(), spec, template, attrs, keyOut, certOut, "ICPR",
				func(attrStr string, csrDER []byte) (pki.EnrollResult, error) {
					return sess.Request(ctx, pki.CRInPKCS10|pki.CRInBinary, 0, attrStr, csrDER)
				},
			)
		},
	}

	addPKIEnrollFlags(cmd, &spec, &template, &attrs, &keyOut, &certOut)
	return cmd
}
