package main

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/otuschhoff/adbind/pki"
	"github.com/otuschhoff/tblx"
)

func newPKICSRACmd(cfg *pkiConfig) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "csra",
		Short: "MS-CSRA DCOM administration methods (ICertAdminD / ICertAdminD2)",
	}

	cmd.AddCommand(
		newPKICSRARolesCmd(cfg),
		newPKICSRAColumnsCmd(cfg),
		newPKICSRAListCmd(cfg),
		newPKICSRAApproveCmd(cfg),
		newPKICSRADenyCmd(cfg),
		newPKICSRARevokeCmd(cfg),
		newPKICSRAPublishCRLCmd(cfg),
	)
	return cmd
}

func openPKICSRASession(ctx context.Context, cfg *pkiConfig) (*pki.CSRASession, error) {
	opts, err := cfg.buildPKIOptions(ctx, true)
	if err != nil {
		return nil, err
	}
	sess, err := pki.OpenCSRA(ctx, opts)
	if err != nil {
		return nil, fmt.Errorf("open CSRA session: %w", err)
	}
	return sess, nil
}

func newPKICSRARolesCmd(cfg *pkiConfig) *cobra.Command {
	return &cobra.Command{
		Use:   "roles",
		Short: "Query caller's CA administration roles (ICertAdminD2::GetMyRoles)",
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx := cmd.Context()
			sess, err := openPKICSRASession(ctx, cfg)
			if err != nil {
				return err
			}
			defer sess.Close(ctx)

			roles, err := sess.GetMyRoles(ctx)
			if err != nil {
				return fmt.Errorf("CSRA roles: %w", err)
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Target: %s (CA=%q)\nRoles:  0x%08x (%s)\n",
				sess.Host(), sess.CA(), uint32(roles), pki.FormatCARoles(roles)) //nolint:gosec // Role bitmask displayed as 32-bit hex.
			return nil
		},
	}
}

func newPKICSRAColumnsCmd(cfg *pkiConfig) *cobra.Command {
	var plain bool

	cmd := &cobra.Command{
		Use:   "columns",
		Short: "Enumerate CA database Request table columns (ICertAdminD::EnumViewColumn)",
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx := cmd.Context()
			sess, err := openPKICSRASession(ctx, cfg)
			if err != nil {
				return err
			}
			defer sess.Close(ctx)

			cols, err := sess.ListColumns(ctx)
			if err != nil {
				return fmt.Errorf("CSRA columns: %w", err)
			}

			rows := make([]tblx.Row, 0, len(cols))
			for _, col := range cols {
				indexed := ""
				if col.Indexed {
					indexed = "yes"
				}
				rows = append(rows, tblx.Row{
					col.Index,
					col.Name,
					col.DisplayName,
					pki.CSRAColumnTypeName(col.Type),
					pkiMutedOrText(indexed, indexed != ""),
				})
			}

			table := tblx.Table{
				Title: fmt.Sprintf("CA Database Columns — %s (%s)", sess.CA(), sess.Host()),
				Columns: []tblx.Column{
					{Key: "index", Header: "IDX", Kind: tblx.KindNumber},
					{Key: "name", Header: "NAME", Kind: tblx.KindText},
					{Key: "display", Header: "DISPLAY NAME", Kind: tblx.KindText},
					{Key: "type", Header: "TYPE", Kind: tblx.KindText},
					{Key: "indexed", Header: "INDEXED", Kind: tblx.KindText},
				},
				Rows:   rows,
				Footer: tblx.Row{"Total", len(rows), "", "", ""},
			}
			return renderPKITable(cmd.OutOrStdout(), table, plain)
		},
	}

	cmd.Flags().BoolVar(&plain, "plain", false, "Render borderless tab-separated output without color")
	return cmd
}

func newPKICSRAListCmd(cfg *pkiConfig) *cobra.Command {
	var limit uint32
	var startRow uint32
	var colNames []string
	var showSerial bool
	var oldest bool
	var noAD bool
	var plain bool

	cmd := &cobra.Command{
		Use:   "list",
		Short: "Query rows from the CA certificate database (ICertAdminD::OpenView / EnumView)",
		RunE: func(cmd *cobra.Command, _ []string) error {
			if startRow == 0 {
				return errors.New("--start must be >= 1 (MS-CSRA OpenView row index is 1-based)")
			}
			ctx := cmd.Context()
			sess, err := openPKICSRASession(ctx, cfg)
			if err != nil {
				return err
			}
			defer sess.Close(ctx)

			res, err := sess.ListRows(ctx, pki.CSRAListOptions{
				ColumnNames: colNames,
				StartRow:    startRow,
				Limit:       limit,
				OldestFirst: oldest,
			})
			if err != nil {
				return fmt.Errorf("CSRA list: %w", err)
			}

			tmplByOID := cfg.resolveTemplateOIDMap(ctx, noAD)
			now := time.Now().UTC()
			tableRows := make([]tblx.Row, 0, len(res.Rows))
			for _, r := range res.Rows {
				tableRows = append(tableRows, buildPKICSRAListRow(res.Columns, r.Values, tmplByOID, now))
			}

			customCols := len(colNames) > 0
			cols := make([]tblx.Column, 0, len(res.Columns))
			for _, c := range res.Columns {
				hidden := !customCols && !showSerial && strings.EqualFold(c.Name, "SerialNumber")
				cols = append(cols, tblx.Column{
					Key:    strings.ToLower(c.Name),
					Header: pkiCSRAColumnHeader(c.Name),
					Kind:   tblx.KindText,
					Hidden: hidden,
				})
			}

			table := tblx.Table{
				Title:   fmt.Sprintf("CA Database Rows — %s (%s)", sess.CA(), sess.Host()),
				Columns: cols,
				Rows:    tableRows,
			}
			return renderPKITable(cmd.OutOrStdout(), table, plain)
		},
	}

	cmd.Flags().Uint32Var(&limit, "limit", 50, "Maximum number of rows to fetch")
	cmd.Flags().Uint32Var(&startRow, "start", 1, "Starting 1-based row index (ielt)")
	cmd.Flags().StringSliceVar(&colNames, "columns", nil, "Comma-separated column names to query")
	cmd.Flags().BoolVar(&showSerial, "serial", false, "Show SerialNumber column")
	cmd.Flags().BoolVar(&oldest, "oldest", false, "Sort oldest RequestID first (default: newest first)")
	cmd.Flags().BoolVar(&noAD, "no-ad", false, "Skip Active Directory template name resolution")
	cmd.Flags().BoolVar(&plain, "plain", false, "Render borderless tab-separated output without color")
	return cmd
}

func (c *pkiConfig) resolveTemplateOIDMap(ctx context.Context, noAD bool) map[string]string {
	if noAD {
		return nil
	}
	_, adByOID, err := c.fetchADTemplates(ctx)
	if err != nil {
		c.logger().Debug("AD template OID lookup failed; showing raw CertificateTemplate", "err", err)
		return nil
	}
	out := make(map[string]string, len(adByOID))
	for oid, info := range adByOID {
		if info.CN != "" {
			out[oid] = info.CN
		} else if info.DisplayName != "" {
			out[oid] = info.DisplayName
		}
	}
	return out
}

func pkiCSRAColumnHeader(name string) string {
	if strings.EqualFold(name, "Request.Disposition") {
		return "RESULT"
	}
	return strings.ToUpper(name)
}

func buildPKICSRAListRow(cols []pki.CSRADatabaseColumn, values []any, tmplByOID map[string]string, now time.Time) tblx.Row {
	expired := isPKICSRARowExpired(cols, values, now)
	row := make(tblx.Row, len(cols))
	for i, col := range cols {
		if i < len(values) {
			cell := formatPKICSRAColumnValue(col.Name, values[i], tmplByOID, now)
			if expired {
				row[i] = mutePKICell(cell)
			} else {
				row[i] = cell
			}
		} else {
			row[i] = tblx.Cell{Text: "-", Tone: tblx.ToneMuted}
		}
	}
	return row
}

func isPKICSRARowExpired(cols []pki.CSRADatabaseColumn, values []any, now time.Time) bool {
	for i, col := range cols {
		if !strings.EqualFold(col.Name, "NotAfter") || i >= len(values) {
			continue
		}
		if t, ok := values[i].(time.Time); ok && !t.IsZero() && t.Before(now) {
			return true
		}
	}
	return false
}

func mutePKICell(cell any) tblx.Cell {
	if c, ok := cell.(tblx.Cell); ok {
		c.Tone = tblx.ToneMuted
		return c
	}
	return tblx.Cell{Text: fmt.Sprintf("%v", cell), Tone: tblx.ToneMuted}
}

func formatPKICSRAColumnValue(colName string, val any, tmplByOID map[string]string, now time.Time) any {
	if val == nil {
		return tblx.Cell{Text: "-", Tone: tblx.ToneMuted}
	}
	switch v := val.(type) {
	case time.Time:
		return formatPKICSRATime(colName, v, now)
	case int32:
		return formatPKICSRAInt32(colName, v)
	case string:
		if v == "" {
			return tblx.Cell{Text: "-", Tone: tblx.ToneMuted}
		}
		if strings.EqualFold(colName, "CertificateTemplate") && tmplByOID != nil {
			if name, ok := tmplByOID[strings.TrimSpace(v)]; ok {
				return name
			}
		}
		return v
	case []byte:
		return fmt.Sprintf("<%d bytes>", len(v))
	default:
		return fmt.Sprintf("%v", v)
	}
}

func formatPKICSRATime(colName string, v, now time.Time) any {
	if v.IsZero() {
		return tblx.Cell{Text: "-", Tone: tblx.ToneMuted}
	}
	t := v.UTC()
	if strings.EqualFold(colName, "NotBefore") || strings.EqualFold(colName, "NotAfter") {
		y1, m1, d1 := t.Date()
		y2, m2, d2 := now.UTC().Date()
		if y1 == y2 && m1 == m2 && d1 == d2 {
			return t.Format(pkiTimeLayout)
		}
		return t.Format(pkiDateLayout)
	}
	return t.Format(pkiDateTimeLayout)
}

func formatPKICSRAInt32(colName string, v int32) any {
	if !strings.EqualFold(colName, "Request.Disposition") {
		return strconv.FormatInt(int64(v), 10)
	}
	name := pki.CSRADispositionName(v)
	switch v {
	case pki.DBDispIssued:
		return tblx.Cell{Text: name, Tone: tblx.ToneSuccess}
	case pki.DBDispDenied:
		return tblx.Cell{Text: name, Tone: tblx.ToneCritical}
	default:
		return name
	}
}

func newPKICSRAApproveCmd(cfg *pkiConfig) *cobra.Command {
	var requestID uint32

	cmd := &cobra.Command{
		Use:   "approve",
		Short: "Approve/resubmit a pending certificate request (ICertAdminD::ResubmitRequest)",
		RunE: func(cmd *cobra.Command, _ []string) error {
			if requestID == 0 {
				return errors.New("--request-id is required")
			}
			ctx := cmd.Context()
			sess, err := openPKICSRASession(ctx, cfg)
			if err != nil {
				return err
			}
			defer sess.Close(ctx)

			disp, err := sess.ApproveRequest(ctx, requestID)
			if err != nil {
				return fmt.Errorf("CSRA approve: %w", err)
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "ResubmitRequest(%d) OK: disposition=%s (0x%08x)\n",
				requestID, pki.DispositionName(disp), disp)
			return nil
		},
	}

	cmd.Flags().Uint32Var(&requestID, "request-id", 0, "Pending request ID to approve (required)")
	return cmd
}

func newPKICSRADenyCmd(cfg *pkiConfig) *cobra.Command {
	var requestID uint32

	cmd := &cobra.Command{
		Use:   "deny",
		Short: "Deny a pending certificate request (ICertAdminD::DenyRequest)",
		RunE: func(cmd *cobra.Command, _ []string) error {
			if requestID == 0 {
				return errors.New("--request-id is required")
			}
			ctx := cmd.Context()
			sess, err := openPKICSRASession(ctx, cfg)
			if err != nil {
				return err
			}
			defer sess.Close(ctx)

			if err := sess.DenyRequest(ctx, requestID); err != nil {
				return fmt.Errorf("CSRA deny: %w", err)
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "DenyRequest(%d) OK\n", requestID)
			return nil
		},
	}

	cmd.Flags().Uint32Var(&requestID, "request-id", 0, "Pending request ID to deny (required)")
	return cmd
}

func newPKICSRARevokeCmd(cfg *pkiConfig) *cobra.Command {
	var serial string
	var reasonRaw string

	cmd := &cobra.Command{
		Use:   "revoke",
		Short: "Revoke an issued certificate by serial number (ICertAdminD::RevokeCertificate)",
		RunE: func(cmd *cobra.Command, _ []string) error {
			if err := requirePKIFlag(serial, "--serial"); err != nil {
				return err
			}
			reason, err := pki.ParseRevocationReason(reasonRaw)
			if err != nil {
				return fmt.Errorf("parse --reason: %w", err)
			}
			ctx := cmd.Context()
			sess, err := openPKICSRASession(ctx, cfg)
			if err != nil {
				return err
			}
			defer sess.Close(ctx)

			if err := sess.RevokeCertificate(ctx, serial, reason, time.Now().UTC()); err != nil {
				return fmt.Errorf("CSRA revoke: %w", err)
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "RevokeCertificate(serial=%s, reason=%s) OK\n", serial, reasonRaw)
			return nil
		},
	}

	cmd.Flags().StringVar(&serial, "serial", "", "Certificate serial number in hex (required)")
	cmd.Flags().StringVar(&reasonRaw, "reason", "unspecified", "Revocation reason: unspecified, keyCompromise, cACompromise, affiliationChanged, superseded, cessationOfOperation, certificateHold, unrevoke")
	return cmd
}

func newPKICSRAPublishCRLCmd(cfg *pkiConfig) *cobra.Command {
	return &cobra.Command{
		Use:   "publish-crl",
		Short: "Publish a new CRL on the CA (ICertAdminD::PublishCRL)",
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx := cmd.Context()
			sess, err := openPKICSRASession(ctx, cfg)
			if err != nil {
				return err
			}
			defer sess.Close(ctx)

			if err := sess.PublishCRL(ctx); err != nil {
				return fmt.Errorf("CSRA publish-crl: %w", err)
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "PublishCRL OK (CA=%q)\n", sess.CA())
			return nil
		},
	}
}
