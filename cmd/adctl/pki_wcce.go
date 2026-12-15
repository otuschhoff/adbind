package main

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/spf13/cobra"

	"github.com/otuschhoff/adbind/pki"
	"github.com/otuschhoff/tblx"
)

func newPKIWCCECmd(cfg *pkiConfig) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "wcce",
		Short: "MS-WCCE DCOM methods (ICertRequestD / ICertRequestD2)",
	}

	cmd.AddCommand(
		newPKIWCCEServerAliveCmd(cfg),
		newPKIWCCEPingCmd(cfg),
		newPKIWCCEPing2Cmd(cfg),
		newPKIWCCECAInfoCmd(cfg),
		newPKIWCCECACertCmd(cfg),
		newPKIWCCECACertsCmd(cfg),
		newPKIWCCECRLCmd(cfg),
		newPKIWCCECAPropCmd(cfg),
		newPKIWCCECAPropInfoCmd(cfg),
		newPKIWCCETemplatesCmd(cfg),
		newPKIWCCERequestCmd(cfg),
		newPKIWCCERequest2Cmd(cfg),
		newPKIWCCERetrieveCmd(cfg),
		newPKIWCCEEnrollCmd(cfg),
		newPKIWCCEProbeCmd(cfg),
	)
	return cmd
}

func openPKIWCCESession(ctx context.Context, cfg *pkiConfig, needCA bool) (*pki.WCCESession, error) {
	opts, err := cfg.buildPKIOptions(ctx, needCA)
	if err != nil {
		return nil, err
	}
	sess, err := pki.OpenWCCE(ctx, opts)
	if err != nil {
		return nil, fmt.Errorf("open WCCE session: %w", err)
	}
	return sess, nil
}

func newPKIWCCEServerAliveCmd(cfg *pkiConfig) *cobra.Command {
	return &cobra.Command{
		Use:   "server-alive",
		Short: "Call IObjectExporter::ServerAlive2 on port 135",
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx := cmd.Context()
			out := cmd.OutOrStdout()
			opts, err := cfg.buildPKIOptions(ctx, false)
			if err != nil {
				return err
			}
			info, err := pki.ServerAlive(ctx, opts)
			if err != nil {
				return fmt.Errorf("ServerAlive2: %w", err)
			}
			_, _ = fmt.Fprintf(out, "COMVersion: %d.%d\n", info.MajorVersion, info.MinorVersion)
			for _, sb := range info.StringBindings {
				_, _ = fmt.Fprintf(out, "StringBinding: %s\n", sb)
			}
			for _, sec := range info.SecurityBindings {
				_, _ = fmt.Fprintf(out, "SecurityBinding: authn=%d authz=%d principal=%q\n", sec.AuthnType, sec.AuthzService, sec.PrincipalName)
			}
			return nil
		},
	}
}

func newPKIWCCEPingCmd(cfg *pkiConfig) *cobra.Command {
	return &cobra.Command{
		Use:   "ping",
		Short: "Call ICertRequestD::Ping",
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx := cmd.Context()
			sess, err := openPKIWCCESession(ctx, cfg, false)
			if err != nil {
				return err
			}
			defer sess.Close(ctx)

			if err := sess.Ping(ctx); err != nil {
				return fmt.Errorf("WCCE ping: %w", err)
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "ICertRequestD::Ping OK (authority=%q)\n", sess.CA())
			return nil
		},
	}
}

func newPKIWCCEPing2Cmd(cfg *pkiConfig) *cobra.Command {
	return &cobra.Command{
		Use:   "ping2",
		Short: "Call ICertRequestD2::Ping2",
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx := cmd.Context()
			sess, err := openPKIWCCESession(ctx, cfg, false)
			if err != nil {
				return err
			}
			defer sess.Close(ctx)

			if err := sess.Ping2(ctx); err != nil {
				return fmt.Errorf("WCCE ping2: %w", err)
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "ICertRequestD2::Ping2 OK (authority=%q)\n", sess.CA())
			return nil
		},
	}
}

func newPKIWCCECACertCmd(cfg *pkiConfig) *cobra.Command {
	var fchainRaw string
	var outPath string

	cmd := &cobra.Command{
		Use:   "ca-cert",
		Short: "Call ICertRequestD::GetCACert",
		RunE: func(cmd *cobra.Command, _ []string) error {
			fchain, err := pki.ParseFChain(fchainRaw)
			if err != nil {
				return fmt.Errorf("parse --fchain: %w", err)
			}
			ctx := cmd.Context()
			sess, err := openPKIWCCESession(ctx, cfg, true)
			if err != nil {
				return err
			}
			defer sess.Close(ctx)

			der, err := sess.GetCACert(ctx, fchain)
			if err != nil {
				return fmt.Errorf("WCCE ca-cert: %w", err)
			}
			writePKICertSummary(cmd.OutOrStdout(), fmt.Sprintf("GetCACert(fchain=0x%x)", fchain), der)
			if err := pki.WriteCertOutput(outPath, der); err != nil {
				return fmt.Errorf("write CA cert: %w", err)
			}
			return nil
		},
	}

	cmd.Flags().StringVar(&fchainRaw, "fchain", "cert", "fchain selector: cert, chain, cainfo, xchg, or uint32")
	cmd.Flags().StringVarP(&outPath, "out", "O", "", "Write returned certificate/blob to file")
	return cmd
}

func newPKIWCCECAPropCmd(cfg *pkiConfig) *cobra.Command {
	var propRaw string
	var propIndex int32
	var propTypeRaw string
	var outPath string

	cmd := &cobra.Command{
		Use:   "ca-prop",
		Short: "Call ICertRequestD2::GetCAProperty",
		RunE: func(cmd *cobra.Command, _ []string) error {
			propID, propType, propName, err := pki.ParseCAPropID(propRaw, propTypeRaw)
			if err != nil {
				return fmt.Errorf("parse CA property: %w", err)
			}
			ctx := cmd.Context()
			sess, err := openPKIWCCESession(ctx, cfg, true)
			if err != nil {
				return err
			}
			defer sess.Close(ctx)

			buf, err := sess.GetCAProperty(ctx, propID, propIndex, propType)
			if err != nil {
				return fmt.Errorf("WCCE ca-prop: %w", err)
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "%s (id=0x%02x type=%s index=%d): %s\n",
				propName, propID, pki.PropTypeName(propType), propIndex, pki.FormatPropValue(propType, buf))
			if err := pki.WriteCertOutput(outPath, buf); err != nil {
				return fmt.Errorf("write property output: %w", err)
			}
			return nil
		},
	}

	cmd.Flags().StringVar(&propRaw, "id", "caname", "CA property name (e.g. caname, dnsname, templates, productversion) or numeric ID")
	cmd.Flags().Int32Var(&propIndex, "index", 0, "Property index for indexed properties")
	cmd.Flags().StringVar(&propTypeRaw, "type", "", "Override property type: long, date, binary, or string")
	cmd.Flags().StringVarP(&outPath, "out", "O", "", "Write binary property value to file")
	return cmd
}

func newPKIWCCECAPropInfoCmd(cfg *pkiConfig) *cobra.Command {
	return &cobra.Command{
		Use:   "ca-prop-info",
		Short: "Call ICertRequestD2::GetCAPropertyInfo",
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx := cmd.Context()
			out := cmd.OutOrStdout()
			sess, err := openPKIWCCESession(ctx, cfg, true)
			if err != nil {
				return err
			}
			defer sess.Close(ctx)

			count, props, err := sess.GetCAPropertyInfo(ctx)
			if err != nil {
				return fmt.Errorf("WCCE ca-prop-info: %w", err)
			}
			_, _ = fmt.Fprintf(out, "PropertyCount: %d (decoded %d)\n", count, len(props))
			for _, p := range props {
				idx := ""
				if p.Indexed {
					idx = " [indexed]"
				}
				_, _ = fmt.Fprintf(out, "  0x%02x  %-6s%s  %s\n", p.PropID, pki.PropTypeName(p.PropType), idx, p.DisplayName)
			}
			return nil
		},
	}
}

func newPKIWCCECAInfoCmd(cfg *pkiConfig) *cobra.Command {
	var plain bool

	cmd := &cobra.Command{
		Use:   "ca-info",
		Short: "Display structured CA overview (type, version, modules, URLs, counts) as a table",
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx := cmd.Context()
			sess, err := openPKIWCCESession(ctx, cfg, true)
			if err != nil {
				return err
			}
			defer sess.Close(ctx)

			info, err := sess.GetCAInfo(ctx)
			if err != nil {
				return fmt.Errorf("fetch CAINFO: %w", err)
			}

			rows := buildPKICAInfoRows(ctx, sess, info)
			table := tblx.Table{
				Title: fmt.Sprintf("CA Info — %s (%s)", sess.CA(), sess.Host()),
				Columns: []tblx.Column{
					{Key: "property", Header: "PROPERTY", Kind: tblx.KindText},
					{Key: "value", Header: "VALUE", Kind: tblx.KindText},
				},
				Rows: rows,
			}
			return renderPKITable(cmd.OutOrStdout(), table, plain)
		},
	}

	cmd.Flags().BoolVar(&plain, "plain", false, "Render borderless tab-separated output without color")
	return cmd
}

func buildPKICAInfoRows(ctx context.Context, sess *pki.WCCESession, info pki.CAInfo) []tblx.Row {
	rows := make([]tblx.Row, 0, 24)
	addRow := func(k, v string) {
		rows = append(rows, tblx.Row{k, pkiMutedOrText(v, v != "")})
	}

	for _, item := range []struct {
		label string
		id    int32
	}{
		{"CA Name", pki.CRPropCAName},
		{"Sanitized Name", pki.CRPropSanitizedCAName},
		{"Sanitized Short Name", pki.CRPropSanitizedCAShortName},
		{"DNS Name", pki.CRPropDNSName},
		{"Parent CA", pki.CRPropParentCA},
		{"Product Version", pki.CRPropProductVersion},
		{"File Version", pki.CRPropFileVersion},
		{"Locale", pki.CRPropLocaleName},
		{"Shared Folder", pki.CRPropSharedFolder},
		{"Policy Module", pki.CRPropPolicyDescription},
	} {
		if val, err := sess.GetCAPropertyString(ctx, item.id, 0); err == nil && val != "" {
			addRow(item.label, val)
		}
	}

	addRow("CA Type", fmt.Sprintf("%s (%d)", pki.CATypeName(info.CAType), info.CAType))
	addRow("Advanced Server", strconv.FormatBool(info.AdvancedServer != 0))
	addRow("Role Separation", strconv.FormatBool(info.RoleSeparationEnabled != 0))
	addRow("Signing Certs", strconv.FormatUint(uint64(info.CASigCertCount), 10))
	addRow("Exchange Certs", strconv.FormatUint(uint64(info.CAXchgCertCount), 10))
	addRow("KRA Certs", fmt.Sprintf("%d available (%d used)", info.KRACertCount, info.KRACertUsedCount))
	addRow("Max PropID", fmt.Sprintf("%d (0x%02x)", info.PropIDMax, info.PropIDMax))

	for idx := range info.ExitModuleCount {
		i := int32(idx)
		if desc, err := sess.GetCAPropertyString(ctx, pki.CRPropExitDescription, i); err == nil && desc != "" {
			addRow(fmt.Sprintf("Exit Module [%d]", i), desc)
		}
	}
	return appendPKICAURLRows(ctx, sess, rows)
}

func appendPKICAURLRows(ctx context.Context, sess *pki.WCCESession, rows []tblx.Row) []tblx.Row {
	for _, urlProp := range []struct {
		label string
		id    int32
	}{
		{"CDP URLs", pki.CRPropCertCDPURLs},
		{"AIA URLs", pki.CRPropCertAIAURLs},
		{"OCSP URLs", pki.CRPropCertAIAOCSPURLs},
	} {
		raw, err := sess.GetCAPropertyString(ctx, urlProp.id, 0)
		if err != nil || raw == "" {
			continue
		}
		var clean []string
		for u := range strings.SplitSeq(strings.TrimRight(raw, "\r\n"), "\n") {
			if u = strings.TrimSpace(u); u != "" {
				clean = append(clean, u)
			}
		}
		if len(clean) > 0 {
			rows = append(rows, tblx.Row{urlProp.label, strings.Join(clean, "\n")})
		}
	}
	return rows
}

func newPKIWCCECACertsCmd(cfg *pkiConfig) *cobra.Command {
	var plain bool
	var outDir string

	cmd := &cobra.Command{
		Use:   "ca-certs",
		Short: "List all CA signing, exchange, and KRA certificates as a table",
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx := cmd.Context()
			sess, err := openPKIWCCESession(ctx, cfg, true)
			if err != nil {
				return err
			}
			defer sess.Close(ctx)

			entries, err := sess.ListCACerts(ctx)
			if err != nil {
				return fmt.Errorf("list CA certs: %w", err)
			}
			if outDir != "" {
				if mkErr := os.MkdirAll(outDir, 0o750); mkErr != nil {
					return fmt.Errorf("create output directory %q: %w", outDir, mkErr)
				}
			}

			rows, err := buildPKICACertRows(entries, outDir)
			if err != nil {
				return err
			}

			table := tblx.Table{
				Title: fmt.Sprintf("CA Certificates — %s (%s)", sess.CA(), sess.Host()),
				Columns: []tblx.Column{
					{Key: "kind", Header: "KIND", Kind: tblx.KindText},
					{Key: "index", Header: "IDX", Kind: tblx.KindNumber},
					{Key: "state", Header: "STATE", Kind: tblx.KindStatus},
					{Key: "subject", Header: "SUBJECT", Kind: tblx.KindText},
					{Key: "serial", Header: "SERIAL", Kind: tblx.KindText},
					{Key: "not_before", Header: "NOT BEFORE", Kind: tblx.KindText},
					{Key: "not_after", Header: "NOT AFTER", Kind: tblx.KindText},
					{Key: "status", Header: "VERIFY", Kind: tblx.KindText},
				},
				Rows:   rows,
				Footer: tblx.Row{"Total", len(rows), "", "", "", "", "", ""},
			}
			return renderPKITable(cmd.OutOrStdout(), table, plain)
		},
	}

	cmd.Flags().BoolVar(&plain, "plain", false, "Render borderless tab-separated output without color")
	cmd.Flags().StringVar(&outDir, "out-dir", "", "Export all retrieved certificates as PEM files into this directory")
	return cmd
}

func buildPKICACertRows(entries []pki.CACertEntry, outDir string) ([]tblx.Row, error) {
	rows := make([]tblx.Row, 0, len(entries))
	for _, e := range entries {
		cert, parseErr := x509.ParseCertificate(e.DER)
		if parseErr != nil {
			rows = append(rows, tblx.Row{
				e.Kind, e.Index, pkiMutedOrText(e.State, e.State != ""),
				fmt.Sprintf("<parse error: %v>", parseErr), "-", "-", "-", pkiMutedOrText(e.Status, e.Status != ""),
			})
			continue
		}
		rows = append(rows, tblx.Row{
			e.Kind,
			e.Index,
			pkiStateCell(e.State),
			cert.Subject.String(),
			strings.ToUpper(cert.SerialNumber.Text(16)),
			cert.NotBefore.UTC().Format(pkiDateLayout),
			cert.NotAfter.UTC().Format(pkiDateLayout),
			pkiMutedOrText(e.Status, e.Status != ""),
		})
		if outDir != "" {
			fname := fmt.Sprintf("%s_%d.pem", strings.ToLower(e.Kind), e.Index)
			if err := pki.WriteCertOutput(filepath.Join(outDir, fname), e.DER); err != nil {
				return nil, fmt.Errorf("write %s: %w", fname, err)
			}
		}
	}
	return rows, nil
}

func newPKIWCCECRLCmd(cfg *pkiConfig) *cobra.Command {
	var index int32
	var delta bool
	var outPath string
	var plain bool

	cmd := &cobra.Command{
		Use:   "crl",
		Short: "Fetch and inspect Base or Delta CRLs from the CA",
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx := cmd.Context()
			sess, err := openPKIWCCESession(ctx, cfg, true)
			if err != nil {
				return err
			}
			defer sess.Close(ctx)

			entries, err := sess.ListCRLs(ctx, index, delta)
			if err != nil {
				return fmt.Errorf("list CRLs: %w", err)
			}

			kindLabel := "Base"
			if delta {
				kindLabel = "Delta"
			}
			rows, exportedDER := buildPKICRLRows(entries)

			table := tblx.Table{
				Title: fmt.Sprintf("%s CRLs — %s (%s)", kindLabel, sess.CA(), sess.Host()),
				Columns: []tblx.Column{
					{Key: "kind", Header: "KIND", Kind: tblx.KindText},
					{Key: "index", Header: "IDX", Kind: tblx.KindNumber},
					{Key: "state", Header: "STATE", Kind: tblx.KindStatus},
					{Key: "number", Header: "CRL #", Kind: tblx.KindNumber},
					{Key: "this_update", Header: "THIS UPDATE (UTC)", Kind: tblx.KindText},
					{Key: "next_update", Header: "NEXT UPDATE (UTC)", Kind: tblx.KindText},
					{Key: "revoked", Header: "REVOKED", Kind: tblx.KindNumber},
					{Key: "publish", Header: "PUBLISH STATUS", Kind: tblx.KindText},
				},
				Rows: rows,
			}
			if err := renderPKITable(cmd.OutOrStdout(), table, plain); err != nil {
				return err
			}
			return writePKICRLPEM(outPath, exportedDER)
		},
	}

	cmd.Flags().Int32Var(&index, "index", -1, "CA signing certificate index (-1 for all)")
	cmd.Flags().BoolVar(&delta, "delta", false, "Fetch Delta CRL instead of Base CRL")
	cmd.Flags().StringVarP(&outPath, "out", "O", "", "Write first fetched CRL as PEM to file")
	cmd.Flags().BoolVar(&plain, "plain", false, "Render borderless tab-separated output without color")
	return cmd
}

func buildPKICRLRows(entries []pki.CRLEntry) ([]tblx.Row, []byte) {
	rows := make([]tblx.Row, 0, len(entries))
	var exportedDER []byte
	for _, e := range entries {
		if exportedDER == nil {
			exportedDER = e.DER
		}
		crl, parseErr := x509.ParseRevocationList(e.DER)
		if parseErr != nil {
			rows = append(rows, tblx.Row{
				e.Kind, e.Index, pkiStateCell(e.State), "-", "-", "-", "-",
				fmt.Sprintf("<parse error: %v>", parseErr),
			})
			continue
		}
		crlNum := "-"
		if crl.Number != nil {
			crlNum = crl.Number.String()
		}
		rows = append(rows, tblx.Row{
			e.Kind,
			e.Index,
			pkiStateCell(e.State),
			crlNum,
			crl.ThisUpdate.UTC().Format(pkiDateTimeLayout),
			crl.NextUpdate.UTC().Format(pkiDateTimeLayout),
			len(crl.RevokedCertificateEntries),
			pkiMutedOrText(e.PublishStatus, e.PublishStatus != ""),
		})
	}
	return rows, exportedDER
}

func writePKICRLPEM(outPath string, der []byte) error {
	if outPath == "" || len(der) == 0 {
		return nil
	}
	payload := pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: der})
	if err := os.WriteFile(outPath, payload, 0o600); err != nil {
		return fmt.Errorf("write CRL %q: %w", outPath, err)
	}
	return nil
}

func newPKIWCCETemplatesCmd(cfg *pkiConfig) *cobra.Command {
	var plain bool
	var showOID bool
	var noAD bool

	cmd := &cobra.Command{
		Use:   "templates",
		Short: "List published certificate templates (CR_PROP_TEMPLATES) enriched with AD metadata",
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx := cmd.Context()
			sess, err := openPKIWCCESession(ctx, cfg, true)
			if err != nil {
				return err
			}
			defer sess.Close(ctx)

			templates, err := sess.ListCATemplates(ctx)
			if err != nil {
				return fmt.Errorf("list CA templates: %w", err)
			}

			var adByName, adByOID map[string]pki.ADTemplateInfo
			if !noAD {
				var adErr error
				adByName, adByOID, adErr = cfg.fetchADTemplates(ctx)
				if adErr != nil {
					cfg.logger().Debug("AD template metadata lookup failed; showing CA-only fields", "err", adErr)
				}
			}

			rows := make([]tblx.Row, 0, len(templates))
			for _, tmpl := range templates {
				rows = append(rows, buildPKITemplateRow(tmpl, adByName, adByOID))
			}

			table := tblx.Table{
				Title: fmt.Sprintf("Certificate Templates — %s (%s)", sess.CA(), sess.Host()),
				Columns: []tblx.Column{
					{Key: "name", Header: "TEMPLATE", Kind: tblx.KindText},
					{Key: "type", Header: "TYPE", Kind: tblx.KindText},
					{Key: "version", Header: "VERSION", Kind: tblx.KindText},
					{Key: "validity", Header: "VALIDITY", Kind: tblx.KindText},
					{Key: "key_size", Header: "KEY", Kind: tblx.KindNumber},
					{Key: "eku", Header: "EKU", Kind: tblx.KindText},
					{Key: "notes", Header: "NOTES", Kind: tblx.KindText},
					{Key: "description", Header: "DESCRIPTION", Kind: tblx.KindText},
					{Key: "oid", Header: "OID", Kind: tblx.KindText, Hidden: !showOID},
				},
				Rows:   rows,
				Footer: tblx.Row{"Total", len(templates), "", "", "", "", "", "", ""},
			}
			return renderPKITable(cmd.OutOrStdout(), table, plain)
		},
	}

	cmd.Flags().BoolVar(&showOID, "oid", false, "Show template OID column")
	cmd.Flags().BoolVar(&noAD, "no-ad", false, "Skip Active Directory metadata lookup (CA-only output)")
	cmd.Flags().BoolVar(&plain, "plain", false, "Render borderless tab-separated output without color")
	return cmd
}

func buildPKITemplateRow(tmpl pki.CATemplate, adByName, adByOID map[string]pki.ADTemplateInfo) tblx.Row {
	info, ok := pki.LookupADTemplate(tmpl, adByName, adByOID)
	if !ok {
		return tblx.Row{
			tmpl.Name,
			pkiMutedOrText("", false),
			pkiMutedOrText("", false),
			pkiMutedOrText("", false),
			pkiMutedOrText("", false),
			pkiMutedOrText("", false),
			pkiMutedOrText("", false),
			pkiMutedOrText("", false),
			pkiMutedOrText(tmpl.OID, tmpl.OID != ""),
		}
	}

	verText := pki.FormatTemplateVersion(info.SchemaVersion, info.Revision, info.MinorRevision)
	keyText := ""
	if info.MinKeySize > 0 {
		keyText = strconv.Itoa(int(info.MinKeySize))
	}
	ekuText := strings.Join(info.EKUs, ", ")
	notesCell := buildPKITemplateNotesCell(info)
	desc := templateDescription(tmpl.Name, info)
	oid := tmpl.OID
	if oid == "" {
		oid = info.OID
	}

	return tblx.Row{
		tmpl.Name,
		pkiMutedOrText(info.Type, info.Type != ""),
		pkiMutedOrText(verText, verText != ""),
		pkiMutedOrText(info.Validity, info.Validity != ""),
		pkiMutedOrText(keyText, keyText != ""),
		pkiMutedOrText(ekuText, ekuText != ""),
		notesCell,
		pkiMutedOrText(desc, desc != ""),
		pkiMutedOrText(oid, oid != ""),
	}
}

func buildPKITemplateNotesCell(info pki.ADTemplateInfo) any {
	if len(info.Notes) == 0 {
		return tblx.Cell{Text: "-", Tone: tblx.ToneMuted}
	}
	text := strings.Join(info.Notes, ", ")
	if info.HasSupplySubj {
		return tblx.Cell{Text: text, Tone: tblx.ToneWarning}
	}
	return text
}

func templateDescription(tmplName string, info pki.ADTemplateInfo) string {
	if info.Description != "" {
		return info.Description
	}
	if info.DisplayName != "" && !strings.EqualFold(info.DisplayName, tmplName) {
		return info.DisplayName
	}
	return ""
}

func newPKIWCCERequestCmd(cfg *pkiConfig) *cobra.Command {
	var csrPath, template, outPath string
	var attrs []string
	var flags, requestID uint32

	cmd := &cobra.Command{
		Use:   "request",
		Short: "Call ICertRequestD::Request",
		RunE: func(cmd *cobra.Command, _ []string) error {
			csrBytes, err := pki.LoadCSRBytes(csrPath)
			if err != nil {
				return fmt.Errorf("load CSR: %w", err)
			}
			ctx := cmd.Context()
			sess, err := openPKIWCCESession(ctx, cfg, true)
			if err != nil {
				return err
			}
			defer sess.Close(ctx)

			res, err := sess.Request(ctx, flags, requestID, pki.BuildAttributesString(template, attrs), csrBytes)
			if err != nil {
				return fmt.Errorf("WCCE request: %w", err)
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

func newPKIWCCERequest2Cmd(cfg *pkiConfig) *cobra.Command {
	var csrPath, template, serial, outPath string
	var attrs []string
	var flags, requestID uint32

	cmd := &cobra.Command{
		Use:   "request2",
		Short: "Call ICertRequestD2::Request2",
		RunE: func(cmd *cobra.Command, _ []string) error {
			csrBytes, err := pki.LoadCSRBytes(csrPath)
			if err != nil {
				return fmt.Errorf("load CSR: %w", err)
			}
			ctx := cmd.Context()
			sess, err := openPKIWCCESession(ctx, cfg, true)
			if err != nil {
				return err
			}
			defer sess.Close(ctx)

			res, err := sess.Request2(ctx, flags, requestID, serial, pki.BuildAttributesString(template, attrs), csrBytes)
			if err != nil {
				return fmt.Errorf("WCCE request2: %w", err)
			}
			return writePKIEnrollResult(cmd.OutOrStdout(), res, outPath)
		},
	}

	cmd.Flags().StringVar(&csrPath, "csr", "", "Path to PKCS#10 CSR file (PEM or DER)")
	cmd.Flags().StringVarP(&template, "template", "t", "", "Certificate template name")
	cmd.Flags().StringArrayVar(&attrs, "attr", nil, "Additional request attribute (Name:Value), repeatable")
	cmd.Flags().StringVar(&serial, "serial", "", "Certificate serial number (hex)")
	cmd.Flags().Uint32Var(&flags, "flags", pki.CRInPKCS10|pki.CRInBinary, "dwFlags value")
	cmd.Flags().Uint32Var(&requestID, "request-id", 0, "Existing request ID (0 for new request)")
	cmd.Flags().StringVarP(&outPath, "out", "O", "", "Write issued certificate PEM to file")
	return cmd
}

func newPKIWCCERetrieveCmd(cfg *pkiConfig) *cobra.Command {
	var requestID uint32
	var serial, outPath string

	cmd := &cobra.Command{
		Use:   "retrieve",
		Short: "Retrieve an issued or pending certificate by --request-id or --serial (ICertRequestD2::Request2)",
		RunE: func(cmd *cobra.Command, _ []string) error {
			if requestID == 0 && strings.TrimSpace(serial) == "" {
				return errors.New("either --request-id or --serial is required")
			}
			ctx := cmd.Context()
			sess, err := openPKIWCCESession(ctx, cfg, true)
			if err != nil {
				return err
			}
			defer sess.Close(ctx)

			res, err := sess.Request2(ctx, pki.CRInEncodeAny, requestID, serial, "", nil)
			if err != nil {
				return fmt.Errorf("WCCE retrieve: %w", err)
			}
			return writePKIEnrollResult(cmd.OutOrStdout(), res, outPath)
		},
	}

	cmd.Flags().Uint32Var(&requestID, "request-id", 0, "CA request ID to retrieve")
	cmd.Flags().StringVar(&serial, "serial", "", "Certificate serial number (hex) to retrieve")
	cmd.Flags().StringVarP(&outPath, "out", "O", "", "Write retrieved certificate PEM to file")
	return cmd
}

func newPKIWCCEEnrollCmd(cfg *pkiConfig) *cobra.Command {
	var spec pki.CSRSpec
	var template, keyOut, certOut string
	var attrs []string

	cmd := &cobra.Command{
		Use:   "enroll",
		Short: "Generate a fresh keypair + CSR and enroll via ICertRequestD2::Request2",
		RunE: func(cmd *cobra.Command, _ []string) error {
			if err := requirePKIFlag(template, "--template"); err != nil {
				return err
			}
			if _, _, err := pki.ValidateKeySpec(spec, nil); err != nil {
				return fmt.Errorf("validate key spec: %w", err)
			}

			ctx := cmd.Context()
			sess, err := openPKIWCCESession(ctx, cfg, true)
			if err != nil {
				return err
			}
			defer sess.Close(ctx)

			return runPKIEnroll(cmd, cfg, sess.Host(), spec, template, attrs, keyOut, certOut, "WCCE",
				func(attrStr string, csrDER []byte) (pki.EnrollResult, error) {
					return sess.Request2(ctx, pki.CRInPKCS10|pki.CRInBinary, 0, "", attrStr, csrDER)
				},
			)
		},
	}

	addPKIEnrollFlags(cmd, &spec, &template, &attrs, &keyOut, &certOut)
	return cmd
}

func newPKIWCCEProbeCmd(cfg *pkiConfig) *cobra.Command {
	return &cobra.Command{
		Use:   "probe",
		Short: "Run read-only MS-WCCE suite (ServerAlive2, RemoteActivation, Ping, Ping2, CA props, GetCACert)",
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx := cmd.Context()
			out := cmd.OutOrStdout()
			sess, err := openPKIWCCESession(ctx, cfg, true)
			if err != nil {
				return err
			}
			defer sess.Close(ctx)

			maj, minVer := sess.COMVersion()
			_, _ = fmt.Fprintf(out, "[OK] Target: %s (CA=%q)\n", sess.Host(), sess.CA())
			_, _ = fmt.Fprintf(out, "[OK] IObjectExporter::ServerAlive2 (COM %d.%d)\n", maj, minVer)
			_, _ = fmt.Fprintln(out, "[OK] IActivation::RemoteActivation (ICertRequestD + ICertRequestD2)")

			if pingErr := sess.Ping(ctx); pingErr != nil {
				return fmt.Errorf("probe ping: %w", pingErr)
			}
			_, _ = fmt.Fprintln(out, "[OK] ICertRequestD::Ping")

			if ping2Err := sess.Ping2(ctx); ping2Err != nil {
				return fmt.Errorf("probe ping2: %w", ping2Err)
			}
			_, _ = fmt.Fprintln(out, "[OK] ICertRequestD2::Ping2")

			count, _, err := sess.GetCAPropertyInfo(ctx)
			if err != nil {
				return fmt.Errorf("probe ca-prop-info: %w", err)
			}
			_, _ = fmt.Fprintf(out, "[OK] ICertRequestD2::GetCAPropertyInfo (%d properties)\n", count)

			for _, prop := range []struct {
				id    int32
				typ   int32
				label string
			}{
				{pki.CRPropCAName, pki.PropTypeString, "CR_PROP_CANAME"},
				{pki.CRPropDNSName, pki.PropTypeString, "CR_PROP_DNSNAME"},
				{pki.CRPropProductVersion, pki.PropTypeString, "CR_PROP_PRODUCTVERSION"},
				{pki.CRPropCASigCertCount, pki.PropTypeLong, "CR_PROP_CASIGCERTCOUNT"},
				{pki.CRPropTemplates, pki.PropTypeString, "CR_PROP_TEMPLATES"},
			} {
				buf, qErr := sess.GetCAProperty(ctx, prop.id, 0, prop.typ)
				if qErr != nil {
					_, _ = fmt.Fprintf(out, "[WARN] GetCAProperty(%s): %v\n", prop.label, qErr)
					continue
				}
				_, _ = fmt.Fprintf(out, "[OK] GetCAProperty(%s): %s\n", prop.label, pki.FormatPropValue(prop.typ, buf))
			}

			der, err := sess.GetCACert(ctx, 0)
			if err != nil {
				return fmt.Errorf("probe ca-cert: %w", err)
			}
			writePKICertSummary(out, "[OK] ICertRequestD::GetCACert", der)
			return nil
		},
	}
}
