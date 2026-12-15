package main

import (
	"crypto/tls"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/spf13/cobra"

	"github.com/otuschhoff/adbind/pki"
	krbclient "github.com/otuschhoff/gokrb5/v9/client"
	"github.com/otuschhoff/tblx"
)

func newPKIXCEPCmd(cfg *pkiConfig) *cobra.Command {
	var endpointURL string
	var insecureTLS bool
	var noAuth bool

	cmd := &cobra.Command{
		Use:   "xcep",
		Short: "MS-XCEP Certificate Enrollment Policy Web Service (SOAP/HTTPS)",
	}

	cmd.PersistentFlags().StringVar(&endpointURL, "url", "", "MS-XCEP endpoint URL (default: https://<host>/ADPolicyProvider_CEP_Kerberos/service.svc/CEP)")
	cmd.PersistentFlags().BoolVar(&insecureTLS, "insecure", false, "Skip TLS certificate verification (for lab/self-signed CAs)")
	cmd.PersistentFlags().BoolVar(&noAuth, "no-auth", false, "Send unauthenticated HTTP request (skip Kerberos SPNEGO)")

	cmd.AddCommand(newPKIXCEPPoliciesCmd(cfg, &endpointURL, &insecureTLS, &noAuth))
	return cmd
}

func newPKIXCEPPoliciesCmd(cfg *pkiConfig, endpointURL *string, insecureTLS, noAuth *bool) *cobra.Command {
	var showOID bool
	var plain bool
	var policyOIDs []string

	cmd := &cobra.Command{
		Use:   "policies",
		Short: "Fetch enrollment policies and CAs via MS-XCEP GetPolicies",
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runPKIXCEPPolicies(cmd, cfg, *endpointURL, *insecureTLS, *noAuth, showOID, plain, policyOIDs)
		},
	}

	cmd.Flags().BoolVar(&showOID, "oid", false, "Show template OID column")
	cmd.Flags().StringSliceVar(&policyOIDs, "filter-oid", nil, "Filter response to specific policy OID(s)")
	cmd.Flags().BoolVar(&plain, "plain", false, "Render borderless tab-separated output without color")
	return cmd
}

func runPKIXCEPPolicies(
	cmd *cobra.Command,
	cfg *pkiConfig,
	endpointURL string,
	insecureTLS, noAuth, showOID, plain bool,
	policyOIDs []string,
) error {
	ctx := cmd.Context()
	out := cmd.OutOrStdout()

	targetURL, err := resolvePKIXCEPURL(endpointURL, cfg.host)
	if err != nil {
		return err
	}

	opts := pki.XCEPOptions{
		Timeout:    cfg.timeout,
		SPN:        cfg.spn,
		PolicyOIDs: policyOIDs,
	}
	if insecureTLS {
		opts.TLSConfig = &tls.Config{
			MinVersion:         tls.VersionTLS12,
			InsecureSkipVerify: true, //nolint:gosec // Explicit user --insecure flag for lab CAs.
		}
	}

	var krbCl *krbclient.Client
	if !noAuth {
		krbCl, err = cfg.newKerberosClient(ctx)
		if err != nil {
			return err
		}
	}

	resp, err := pki.GetXCEPPolicies(ctx, targetURL, krbCl, opts)
	if err != nil {
		return fmt.Errorf("XCEP policies: %w", err)
	}

	if len(resp.CAs) > 0 {
		if err := renderPKITable(out, buildPKIXCEPCATable(resp), plain); err != nil {
			return err
		}
	}
	return renderPKITable(out, buildPKIXCEPPolicyTable(resp, showOID), plain)
}

func resolvePKIXCEPURL(endpointURL, host string) (string, error) {
	if target := strings.TrimSpace(endpointURL); target != "" {
		return target, nil
	}
	if h := strings.TrimSpace(host); h != "" {
		return fmt.Sprintf("https://%s/ADPolicyProvider_CEP_Kerberos/service.svc/CEP", h), nil
	}
	return "", errors.New("either --url or --host is required for xcep commands")
}

func buildPKIXCEPCATable(resp *pki.XCEPResponse) tblx.Table {
	var caRows []tblx.Row
	for _, ca := range resp.CAs {
		if len(ca.URIs) == 0 {
			caRows = append(caRows, tblx.Row{ca.CAReferenceID, "-", "-", strconv.FormatBool(ca.EnrollPermission)})
			continue
		}
		for _, u := range ca.URIs {
			caRows = append(caRows, tblx.Row{
				ca.CAReferenceID,
				u.ClientAuth,
				u.URI,
				strconv.FormatBool(ca.EnrollPermission),
			})
		}
	}
	return tblx.Table{
		Title: fmt.Sprintf("XCEP Enrollment CAs — %s", resp.PolicyFriendlyName),
		Columns: []tblx.Column{
			{Key: "id", Header: "CA REF", Kind: tblx.KindNumber},
			{Key: "auth", Header: "AUTH", Kind: tblx.KindText},
			{Key: "uri", Header: "ENROLLMENT URI", Kind: tblx.KindText},
			{Key: "enroll", Header: "ENROLL", Kind: tblx.KindText},
		},
		Rows: caRows,
	}
}

func buildPKIXCEPPolicyTable(resp *pki.XCEPResponse, showOID bool) tblx.Table {
	rows := make([]tblx.Row, 0, len(resp.Policies))
	for _, pol := range resp.Policies {
		ver := fmt.Sprintf("v%d", pol.PolicySchema)
		if pol.HasRevision {
			ver = fmt.Sprintf("v%d (%d.%d)", pol.PolicySchema, pol.MajorRevision, pol.MinorRevision)
		}
		validity := "-"
		if pol.ValidityPeriodSeconds > 0 {
			validity = pki.FormatCompactDuration(pol.ValidityPeriodSeconds)
		}
		keyLen := "-"
		if pol.MinimalKeyLength > 0 {
			keyLen = strconv.Itoa(pol.MinimalKeyLength)
		}
		perm := formatPKIXCEPPermission(pol.Enroll, pol.AutoEnroll)
		rows = append(rows, tblx.Row{
			pol.CommonName,
			pki.FormatTemplateType(int32(pol.GeneralFlags)), //nolint:gosec // MS-CRTD generalFlags is a 32-bit bitmask.
			ver,
			validity,
			keyLen,
			perm,
			pkiMutedOrText(pol.OID, pol.OID != ""),
		})
	}
	return tblx.Table{
		Title: fmt.Sprintf("XCEP Policies — %s (nextUpdate=%dh)", resp.PolicyFriendlyName, resp.NextUpdateHours),
		Columns: []tblx.Column{
			{Key: "name", Header: "TEMPLATE", Kind: tblx.KindText},
			{Key: "type", Header: "TYPE", Kind: tblx.KindText},
			{Key: "version", Header: "VERSION", Kind: tblx.KindText},
			{Key: "validity", Header: "VALIDITY", Kind: tblx.KindText},
			{Key: "key", Header: "KEY", Kind: tblx.KindNumber},
			{Key: "perm", Header: "PERMISSION", Kind: tblx.KindText},
			{Key: "oid", Header: "OID", Kind: tblx.KindText, Hidden: !showOID},
		},
		Rows:   rows,
		Footer: tblx.Row{"Total", len(rows), "", "", "", "", ""},
	}
}

func formatPKIXCEPPermission(enroll, autoEnroll bool) string {
	switch {
	case enroll && autoEnroll:
		return "Enroll, AutoEnroll"
	case enroll:
		return "Enroll"
	case autoEnroll:
		return "AutoEnroll"
	default:
		return "-"
	}
}
