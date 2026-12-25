package pki

import (
	"cmp"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/sync/singleflight"

	"github.com/otuschhoff/adbind/ad/syntax"
	"github.com/otuschhoff/adbind/pki/internal/midl/uuid"
	"github.com/otuschhoff/adbind/pki/internal/msrpc/dcom"
	"github.com/otuschhoff/adbind/pki/internal/msrpc/dcom/csra"
	csraclient "github.com/otuschhoff/adbind/pki/internal/msrpc/dcom/csra/client"
	"github.com/otuschhoff/adbind/pki/internal/msrpc/dcom/csra/icertadmind/v0"
	"github.com/otuschhoff/adbind/pki/internal/msrpc/dcom/csra/icertadmind2/v0"
	"github.com/otuschhoff/adbind/pki/internal/msrpc/dtyp"
)

// DefaultCSRAListLimit is the default maximum number of CA database rows returned by ListRows.
const DefaultCSRAListLimit uint32 = 50

const (
	// CLSID_CCertAdminD (MS-CSRA section 1.9).
	clsidCertAdminD = "d99e6e73-fc88-11d0-b498-00a0c90312f3"

	cvrSeekEQ              int32  = 0x00000001
	cvrSeekGE              int32  = 0x00000008
	cvrSortNone            int32  = 0x00000000
	cvrSortAscend          int32  = 0x00000001
	cvrSortDescend         int32  = 0x00000002
	defaultEnumColumnBatch uint32 = 128
	maxCSRADBColumns       uint32 = 1024
	maxCSRAEnumPrealloc    uint32 = 1024
	maxCSRAFilterBytes            = 64 * 1024
)

// CRL revocation reason codes accepted by ICertAdminD::RevokeCertificate (RFC 5280 / MS-CSRA).
const (
	CRLReasonUnspecified          uint32 = 0
	CRLReasonKeyCompromise        uint32 = 1
	CRLReasonCACompromise         uint32 = 2
	CRLReasonAffiliationChanged   uint32 = 3
	CRLReasonSuperseded           uint32 = 4
	CRLReasonCessationOfOperation uint32 = 5
	CRLReasonCertificateHold      uint32 = 6
	CRLReasonRemoveFromCRL        uint32 = 8
	CRLReasonUnrevoke             uint32 = 0xffffffff
)

// MS-CSRA Request.Disposition database values.
const (
	DBDispPending int32 = 9
	DBDispCACert  int32 = 15
	DBDispIssued  int32 = 20
	DBDispRevoked int32 = 21
	DBDispFailed  int32 = 30
	DBDispDenied  int32 = 31
)

// CA / OCSP role access bitmasks returned by GetMyRoles (MS-CSRA / MS-OCSPA).
const (
	CAAccessAdmin    int32 = 0x00000001
	CAAccessOfficer  int32 = 0x00000002
	CAAccessAuditor  int32 = 0x00000004
	CAAccessOperator int32 = 0x00000008
	CAAccessRead     int32 = 0x00000100
	CAAccessEnroll   int32 = 0x00000200
)

// CSRADatabaseColumn describes a column in the CA certificate database Request table.
type CSRADatabaseColumn struct {
	Index       uint32
	Name        string
	DisplayName string
	Type        uint32
	Indexed     bool
}

// CSRADatabaseRow holds decoded column values (string, int32, time.Time, []byte, or nil) for one DB row.
type CSRADatabaseRow struct {
	Values []any
}

// CSRAFilter specifies an exact-match (CVR_SEEK_EQ) restriction on a CA database column.
// Exactly one of IntValue or StringValue must be non-nil.
type CSRAFilter struct {
	ColumnName  string
	IntValue    *int32
	StringValue *string
}

// CSRAIntFilter constructs an int32 equality filter for CSRAListOptions.
func CSRAIntFilter(column string, value int32) CSRAFilter {
	return CSRAFilter{ColumnName: column, IntValue: &value}
}

// CSRAStringFilter constructs a string equality filter for CSRAListOptions.
func CSRAStringFilter(column, value string) CSRAFilter {
	return CSRAFilter{ColumnName: column, StringValue: &value}
}

// CSRAListOptions configures a CA database view query.
type CSRAListOptions struct {
	ColumnNames []string
	Filters     []CSRAFilter
	StartRow    uint32
	Limit       uint32
	OldestFirst bool
}

// CSRAListResult contains the selected column metadata and decoded rows from OpenView/EnumView.
type CSRAListResult struct {
	Columns []CSRADatabaseColumn
	Rows    []CSRADatabaseRow
}

// CSRASession is an active MS-CSRA DCOM session (ICertAdminD / ICertAdminD2).
type CSRASession struct {
	act        *dcomActivation
	ca         string
	colsSF     singleflight.Group
	client     csraclient.Client
	colsMu     sync.Mutex
	cachedCols []CSRADatabaseColumn
}

// OpenCSRA activates CLSID_CCertAdminD and binds ICertAdminD + ICertAdminD2.
func OpenCSRA(ctx context.Context, opts Options) (*CSRASession, error) {
	clsid := dtyp.GUIDFromUUID(uuid.MustParse(clsidCertAdminD))
	act, err := openDCOM(ctx, opts, clsid, []*dcom.IID{
		icertadmind.CertAdminDIID,
		icertadmind2.CertAdminD2IID,
	})
	if err != nil {
		return nil, err
	}

	cli, err := csraclient.NewClient(ctx, act.dcomConn, act.secOpts...)
	if err != nil {
		act.close(ctx)
		return nil, fmt.Errorf("bind CSRA client: %w", err)
	}
	return &CSRASession{act: act, ca: strings.TrimSpace(opts.CA), client: cli}, nil
}

// Close closes the underlying DCOM connections.
func (s *CSRASession) Close(ctx context.Context) {
	if s != nil && s.act != nil {
		s.act.close(ctx)
	}
}

// Host returns the target CA server hostname.
func (s *CSRASession) Host() string {
	if s == nil || s.act == nil {
		return ""
	}
	return s.act.host
}

// CA returns the configured CA authority name.
func (s *CSRASession) CA() string {
	if s == nil {
		return ""
	}
	return s.ca
}

// GetMyRoles calls ICertAdminD2::GetMyRoles.
func (s *CSRASession) GetMyRoles(ctx context.Context) (int32, error) {
	if s == nil || s.act == nil || s.client == nil || len(s.act.ipids) < 2 {
		return 0, errors.New("CSRA session is not initialized")
	}
	ctx = safeContext(ctx)
	resp, err := s.client.CertAdminD2().IPID(ctx, s.act.ipids[1]).GetMyRoles(ctx, &icertadmind2.GetMyRolesRequest{
		This:      &dcom.ORPCThis{Version: s.act.comVersion},
		Authority: s.ca,
	})
	if err != nil {
		return 0, fmt.Errorf("ICertAdminD2::GetMyRoles: %w", err)
	}
	if resp == nil {
		return 0, errors.New("ICertAdminD2::GetMyRoles returned nil response")
	}
	return resp.Roles, nil
}

// ListColumns enumerates the CA database Request table columns.
func (s *CSRASession) ListColumns(ctx context.Context) ([]CSRADatabaseColumn, error) {
	if s == nil || s.act == nil || s.client == nil || len(s.act.ipids) < 1 {
		return nil, errors.New("CSRA session is not initialized")
	}
	ctx = safeContext(ctx)
	rawCols, err := s.fetchRawColumns(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]CSRADatabaseColumn, 0, len(rawCols))
	for _, c := range rawCols {
		out = append(out, CSRADatabaseColumn{
			Index:       c.Index,
			Name:        c.Name,
			DisplayName: c.DisplayName,
			Type:        uint32(c.Type),
			Indexed:     c.Flags&csra.ColumnFlagIndexed != 0,
		})
	}
	return out, nil
}

func (s *CSRASession) fetchRawColumns(ctx context.Context) ([]*csra.Column, error) {
	admin := s.client.CertAdminD().IPID(ctx, s.act.ipids[0])
	var all []*csra.Column
	var offset uint32
	for offset < maxCSRADBColumns {
		if err := ctx.Err(); err != nil {
			return nil, fmt.Errorf("enumerate CA columns: %w", err)
		}
		batchSize := min(defaultEnumColumnBatch, maxCSRADBColumns-offset)
		resp, err := admin.EnumViewColumn(ctx, &icertadmind.EnumViewColumnRequest{
			This:        &dcom.ORPCThis{Version: s.act.comVersion},
			Authority:   s.ca,
			Column:      offset,
			ColumnCount: batchSize,
		})
		if err != nil {
			return nil, fmt.Errorf("ICertAdminD::EnumViewColumn(offset=%d): %w", offset, err)
		}
		if resp.ColumnInfo == nil || resp.ColumnOutCount == 0 {
			break
		}
		batch, err := resp.ColumnInfo.Columns(int(resp.ColumnOutCount))
		if err != nil {
			return nil, fmt.Errorf("decode EnumViewColumn response: %w", err)
		}
		all = append(all, batch...)
		offset += resp.ColumnOutCount
		if resp.ColumnOutCount < batchSize {
			break
		}
	}
	return all, nil
}

// DefaultCSRAListColumns returns the default column set queried by ListRows.
func DefaultCSRAListColumns() []string {
	return []string{
		"RequestID",
		"Request.Disposition",
		"CommonName",
		"SerialNumber",
		"NotBefore",
		"NotAfter",
		"CertificateTemplate",
	}
}

// ListRows queries rows from the CA certificate database using OpenView/EnumView.
func (s *CSRASession) ListRows(ctx context.Context, opts CSRAListOptions) (*CSRAListResult, error) {
	if s == nil || s.act == nil || s.client == nil || len(s.act.ipids) < 1 {
		return nil, errors.New("CSRA session is not initialized")
	}
	ctx = safeContext(ctx)
	if opts.StartRow == 0 {
		return nil, errors.New("start row must be >= 1 (MS-CSRA OpenView row index is 1-based)")
	}
	limit := cmp.Or(opts.Limit, DefaultCSRAListLimit)

	allCols, err := s.listColumnsCached(ctx)
	if err != nil {
		return nil, err
	}
	selected, selectedIDs, byName, err := resolveCSRAColumns(allCols, opts.ColumnNames)
	if err != nil {
		return nil, err
	}

	restrictions, err := buildCSRARestrictions(byName, opts.Filters, opts.OldestFirst)
	if err != nil {
		return nil, err
	}

	admin := s.client.CertAdminD().IPID(ctx, s.act.ipids[0])
	openResp, err := admin.OpenView(ctx, &icertadmind.OpenViewRequest{
		This:                     &dcom.ORPCThis{Version: s.act.comVersion},
		Authority:                s.ca,
		CertViewRestrictionCount: uint32(len(restrictions)), //nolint:gosec // Bounded by filter count + 1 sort restriction.
		CertViewRestrictions:     restrictions,
		ColumnsCountOut:          uint32(len(selectedIDs)), //nolint:gosec // Bounded by maxCSRADBColumns.
		ColumnsOut:               selectedIDs,
		ID:                       opts.StartRow,
		Count:                    limit,
	})
	if err != nil {
		return nil, fmt.Errorf("ICertAdminD::OpenView: %w", err)
	}
	defer func() {
		closeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), closeTimeout)
		defer cancel()
		if _, closeErr := admin.CloseView(closeCtx, &icertadmind.CloseViewRequest{
			This:      &dcom.ORPCThis{Version: s.act.comVersion},
			Authority: s.ca,
		}); closeErr != nil && s.act.logger != nil {
			s.act.logger.Debug("close CSRA view", "ca", s.ca, "err", closeErr)
		}
	}()

	rows, more, err := decodeCSRARowBlob(openResp.ResultRows, len(selected), limit)
	if err != nil {
		return nil, fmt.Errorf("decode OpenView rows: %w", err)
	}
	if more && len(rows) < int(limit) {
		extra, enumErr := s.enumRemainingRows(ctx, admin, opts.StartRow+openResp.Fetched, len(selected), limit-uint32(len(rows))) //nolint:gosec // len(rows) < int(limit).
		if enumErr != nil {
			return nil, enumErr
		}
		rows = append(rows, extra...)
	}

	return &CSRAListResult{Columns: selected, Rows: rows}, nil
}

func (s *CSRASession) enumRemainingRows(
	ctx context.Context,
	admin icertadmind.CertAdminDClient,
	nextRow uint32,
	numCols int,
	remaining uint32,
) ([]CSRADatabaseRow, error) {
	rows := make([]CSRADatabaseRow, 0, min(remaining, maxCSRAEnumPrealloc))
	for remaining > 0 {
		if err := ctx.Err(); err != nil {
			return nil, fmt.Errorf("enumerate CA rows: %w", err)
		}
		enumResp, err := admin.EnumView(ctx, &icertadmind.EnumViewRequest{
			This:      &dcom.ORPCThis{Version: s.act.comVersion},
			Authority: s.ca,
			ID:        nextRow,
			Count:     remaining,
		})
		if err != nil {
			return nil, fmt.Errorf("ICertAdminD::EnumView: %w", err)
		}
		if enumResp.Fetched == 0 {
			break
		}
		batch, more, err := decodeCSRARowBlob(enumResp.ResultRows, numCols, remaining)
		if err != nil {
			return nil, fmt.Errorf("decode EnumView rows: %w", err)
		}
		rows = append(rows, batch...)
		nextRow += enumResp.Fetched
		if !more || len(batch) >= int(remaining) {
			break
		}
		remaining -= uint32(len(batch)) //nolint:gosec // len(batch) < int(remaining).
	}
	return rows, nil
}

func resolveCSRAColumns(allCols []CSRADatabaseColumn, wanted []string) ([]CSRADatabaseColumn, []uint32, map[string]CSRADatabaseColumn, error) {
	byName := make(map[string]CSRADatabaseColumn, len(allCols))
	for _, c := range allCols {
		byName[strings.ToLower(c.Name)] = c
	}
	if len(wanted) == 0 {
		wanted = DefaultCSRAListColumns()
	}

	selected := make([]CSRADatabaseColumn, 0, len(wanted))
	selectedIDs := make([]uint32, 0, len(wanted))
	for _, name := range wanted {
		col, ok := byName[strings.ToLower(strings.TrimSpace(name))]
		if !ok {
			return nil, nil, nil, fmt.Errorf("%w %q", ErrUnknownColumn, name)
		}
		selected = append(selected, col)
		selectedIDs = append(selectedIDs, col.Index)
	}

	return selected, selectedIDs, byName, nil
}

func buildCSRARestrictions(byName map[string]CSRADatabaseColumn, filters []CSRAFilter, oldestFirst bool) ([]*csra.CertViewRestriction, error) {
	out := make([]*csra.CertViewRestriction, 0, len(filters)+1)
	for _, f := range filters {
		r, err := encodeCSRAFilter(byName, f)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	if reqIDCol, ok := byName["requestid"]; ok {
		sortOrder := cvrSortDescend
		if oldestFirst {
			sortOrder = cvrSortAscend
		}
		out = append(out, &csra.CertViewRestriction{
			ColumnIndex:  reqIDCol.Index,
			SeekOperator: cvrSeekGE,
			SortOrder:    sortOrder,
			Value:        []byte{1, 0, 0, 0},
			ValueLength:  uint32ByteSize,
		})
	}
	return out, nil
}

func encodeCSRAFilter(byName map[string]CSRADatabaseColumn, f CSRAFilter) (*csra.CertViewRestriction, error) {
	col, ok := byName[strings.ToLower(strings.TrimSpace(f.ColumnName))]
	if !ok {
		return nil, fmt.Errorf("%w %q", ErrUnknownColumn, f.ColumnName)
	}
	if (f.IntValue == nil) == (f.StringValue == nil) {
		return nil, fmt.Errorf("filter on %q must specify exactly one of IntValue or StringValue", f.ColumnName)
	}
	var val []byte
	if f.IntValue != nil {
		val = make([]byte, uint32ByteSize)
		binary.LittleEndian.PutUint32(val, uint32(*f.IntValue)) //nolint:gosec // MS-CSRA LONG restriction is 32-bit little-endian two's complement.
	} else {
		var err error
		val, err = encodeUTF16LE(*f.StringValue + "\x00")
		if err != nil {
			return nil, fmt.Errorf("encode filter on %q: %w", f.ColumnName, err)
		}
		if len(val) > maxCSRAFilterBytes {
			return nil, fmt.Errorf("filter value on %q exceeds maximum %d bytes", f.ColumnName, maxCSRAFilterBytes)
		}
	}
	return &csra.CertViewRestriction{
		ColumnIndex:  col.Index,
		SeekOperator: cvrSeekEQ,
		SortOrder:    cvrSortNone,
		Value:        val,
		ValueLength:  uint32(len(val)), //nolint:gosec // Bounded by maxCSRAFilterBytes above.
	}, nil
}

// listColumnsCached coalesces concurrent CA schema discovery across callers
// using DoChan + a detached session-bounded context so one early-canceling
// caller cannot poison coalesced callers while each waiter still honors its
// own ctx cancellation/deadline. Returned slices are cloned against caller mutation.
func (s *CSRASession) listColumnsCached(ctx context.Context) ([]CSRADatabaseColumn, error) {
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("enumerate CA columns: %w", err)
	}
	s.colsMu.Lock()
	if len(s.cachedCols) > 0 {
		cols := slices.Clone(s.cachedCols)
		s.colsMu.Unlock()
		return cols, nil
	}
	s.colsMu.Unlock()

	type colsResult struct {
		cols []CSRADatabaseColumn
		err  error
	}
	flightTimeout := DefaultTimeout
	if s.act != nil {
		flightTimeout = effectiveTimeout(s.act.timeout)
	}
	ch := s.colsSF.DoChan("columns", func() (any, error) {
		var out colsResult
		func() {
			defer func() {
				if recovered := recover(); recovered != nil {
					out = colsResult{err: fmt.Errorf("CSRA column discovery panicked: %v", recovered)}
				}
			}()
			flightCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), flightTimeout)
			defer cancel()
			cols, err := s.ListColumns(flightCtx)
			if err == nil && len(cols) > 0 {
				s.colsMu.Lock()
				s.cachedCols = slices.Clone(cols)
				s.colsMu.Unlock()
			}
			out = colsResult{cols: cols, err: err}
		}()
		return out, nil
	})
	select {
	case <-ctx.Done():
		return nil, fmt.Errorf("enumerate CA columns: %w", ctx.Err())
	case shared := <-ch:
		res, _ := shared.Val.(colsResult)
		if res.err != nil {
			return nil, res.err
		}
		return slices.Clone(res.cols), nil
	}
}

func decodeCSRARowBlob(blob *csra.CertTransportBlob, numCols int, maxRows uint32) ([]CSRADatabaseRow, bool, error) {
	if blob == nil || len(blob.Buffer) == 0 {
		return nil, false, nil
	}
	rawRows, more, err := blob.Rows()
	if err != nil {
		return nil, false, fmt.Errorf("parse CSRA row blob: %w", err)
	}
	capHint := min(len(rawRows), int(maxRows))
	out := make([]CSRADatabaseRow, 0, capHint)
	for rowIdx, r := range rawRows {
		vals := make([]any, numCols)
		for i := range min(numCols, len(r.Columns)) {
			v, vErr := r.Columns[i].Value()
			if vErr != nil {
				return nil, false, fmt.Errorf("decode CSRA row %d column %d: %w", rowIdx, i, vErr)
			}
			vals[i] = v
		}
		out = append(out, CSRADatabaseRow{Values: vals})
		if len(out) >= int(maxRows) {
			return out, false, nil
		}
	}
	return out, more, nil
}

// ApproveRequest calls ICertAdminD::ResubmitRequest and returns the disposition code.
func (s *CSRASession) ApproveRequest(ctx context.Context, requestID uint32) (uint32, error) {
	if s == nil || s.act == nil || s.client == nil || len(s.act.ipids) < 1 {
		return 0, errors.New("CSRA session is not initialized")
	}
	if requestID == 0 {
		return 0, errors.New("request ID must be > 0")
	}
	ctx = safeContext(ctx)
	resp, err := s.client.CertAdminD().IPID(ctx, s.act.ipids[0]).ResubmitRequest(ctx, &icertadmind.ResubmitRequestRequest{
		This:      &dcom.ORPCThis{Version: s.act.comVersion},
		Authority: s.ca,
		RequestID: requestID,
	})
	if err != nil {
		return 0, fmt.Errorf("ICertAdminD::ResubmitRequest: %w", err)
	}
	return resp.Disposition, nil
}

// DenyRequest calls ICertAdminD::DenyRequest.
func (s *CSRASession) DenyRequest(ctx context.Context, requestID uint32) error {
	if s == nil || s.act == nil || s.client == nil || len(s.act.ipids) < 1 {
		return errors.New("CSRA session is not initialized")
	}
	if requestID == 0 {
		return errors.New("request ID must be > 0")
	}
	ctx = safeContext(ctx)
	_, err := s.client.CertAdminD().IPID(ctx, s.act.ipids[0]).DenyRequest(ctx, &icertadmind.DenyRequestRequest{
		This:      &dcom.ORPCThis{Version: s.act.comVersion},
		Authority: s.ca,
		RequestID: requestID,
	})
	if err != nil {
		return fmt.Errorf("ICertAdminD::DenyRequest: %w", err)
	}
	return nil
}

// RevokeCertificate calls ICertAdminD::RevokeCertificate.
func (s *CSRASession) RevokeCertificate(ctx context.Context, serial string, reason uint32, at time.Time) error {
	if s == nil || s.act == nil || s.client == nil || len(s.act.ipids) < 1 {
		return errors.New("CSRA session is not initialized")
	}
	serial, err := normalizeHexSerial(serial)
	if err != nil {
		return err
	}
	if at.IsZero() {
		at = time.Now().UTC()
	}
	ctx = safeContext(ctx)
	_, err = s.client.CertAdminD().IPID(ctx, s.act.ipids[0]).RevokeCertificate(ctx, &icertadmind.RevokeCertificateRequest{
		This:         &dcom.ORPCThis{Version: s.act.comVersion},
		Authority:    s.ca,
		SerialNumber: serial,
		Reason:       reason,
		FileTime:     timeToFiletime(at),
	})
	if err != nil {
		return fmt.Errorf("ICertAdminD::RevokeCertificate: %w", err)
	}
	return nil
}

func normalizeHexSerial(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if len(s) >= 2 && (s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) {
		s = s[2:]
	}
	if s == "" {
		return "", errors.New("serial number is required")
	}
	for i := range len(s) {
		c := s[i]
		isHex := (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
		if !isHex {
			return "", fmt.Errorf("invalid hex serial number %q", raw)
		}
	}
	return s, nil
}

// PublishCRL calls ICertAdminD::PublishCRL.
func (s *CSRASession) PublishCRL(ctx context.Context) error {
	if s == nil || s.act == nil || s.client == nil || len(s.act.ipids) < 1 {
		return errors.New("CSRA session is not initialized")
	}
	ctx = safeContext(ctx)
	_, err := s.client.CertAdminD().IPID(ctx, s.act.ipids[0]).PublishCRL(ctx, &icertadmind.PublishCRLRequest{
		This:      &dcom.ORPCThis{Version: s.act.comVersion},
		Authority: s.ca,
		FileTime:  &dtyp.Filetime{},
	})
	if err != nil {
		return fmt.Errorf("ICertAdminD::PublishCRL: %w", err)
	}
	return nil
}

// FormatCARoles formats a CA/OCSP role bitmask returned by GetMyRoles.
func FormatCARoles(mask int32) string {
	roles := [6]struct {
		bit  int32
		name string
	}{
		{CAAccessAdmin, "CA_ACCESS_ADMIN"},
		{CAAccessOfficer, "CA_ACCESS_OFFICER"},
		{CAAccessAuditor, "CA_ACCESS_AUDITOR"},
		{CAAccessOperator, "CA_ACCESS_OPERATOR"},
		{CAAccessRead, "CA_ACCESS_READ"},
		{CAAccessEnroll, "CA_ACCESS_ENROLL"},
	}
	names := make([]string, 0, len(roles))
	for _, r := range roles {
		if mask&r.bit != 0 {
			names = append(names, r.name)
		}
	}
	if len(names) == 0 {
		return "none"
	}
	return strings.Join(names, ", ")
}

// CSRAColumnTypeName returns the display name for a CSRA database column type.
func CSRAColumnTypeName(t uint32) string {
	switch csra.ColumnType(t) {
	case csra.ColumnTypeSignedInteger:
		return "LONG"
	case csra.ColumnTypeTimestamp:
		return "DATE"
	case csra.ColumnTypeBinary:
		return "BINARY"
	case csra.ColumnTypeString:
		return "STRING"
	default:
		return fmt.Sprintf("0x%x", t)
	}
}

// CSRADispositionName returns the human-readable name for a CA DB Request.Disposition value.
func CSRADispositionName(d int32) string {
	switch d {
	case DBDispPending:
		return "Pending (9)"
	case DBDispCACert:
		return "CA Cert (15)"
	case DBDispIssued:
		return "Issued (20)"
	case DBDispRevoked:
		return "Revoked (21)"
	case DBDispFailed:
		return "Failed (30)"
	case DBDispDenied:
		return "Denied (31)"
	default:
		return strconv.FormatInt(int64(d), 10)
	}
}

// ParseRevocationReason parses a CRL revocation reason name or numeric code.
func ParseRevocationReason(s string) (uint32, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "0", "unspecified":
		return CRLReasonUnspecified, nil
	case "1", "keycompromise":
		return CRLReasonKeyCompromise, nil
	case "2", "cacompromise":
		return CRLReasonCACompromise, nil
	case "3", "affiliationchanged":
		return CRLReasonAffiliationChanged, nil
	case "4", "superseded":
		return CRLReasonSuperseded, nil
	case "5", "cessationofoperation":
		return CRLReasonCessationOfOperation, nil
	case "6", "certificatehold":
		return CRLReasonCertificateHold, nil
	case "8", "removefromcrl":
		return CRLReasonRemoveFromCRL, nil
	case "unrevoke":
		return CRLReasonUnrevoke, nil
	default:
		return 0, fmt.Errorf("unsupported revocation reason %q", s)
	}
}

func timeToFiletime(t time.Time) *dtyp.Filetime {
	ticks := uint64(syntax.TimeToFileTime(t)) //nolint:gosec // syntax.TimeToFileTime clamps to [0, math.MaxInt64].
	return &dtyp.Filetime{
		LowDateTime:  uint32(ticks & 0xFFFFFFFF),
		HighDateTime: uint32(ticks >> 32),
	}
}
