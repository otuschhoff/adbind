package pki

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"

	"github.com/otuschhoff/adbind/pki/internal/midl/uuid"
	"github.com/otuschhoff/adbind/pki/internal/msrpc/dcom"
	"github.com/otuschhoff/adbind/pki/internal/msrpc/dcom/wcce"
	wcceclient "github.com/otuschhoff/adbind/pki/internal/msrpc/dcom/wcce/client"
	"github.com/otuschhoff/adbind/pki/internal/msrpc/dcom/wcce/icertrequestd/v0"
	"github.com/otuschhoff/adbind/pki/internal/msrpc/dcom/wcce/icertrequestd2/v0"
	"github.com/otuschhoff/adbind/pki/internal/msrpc/dtyp"
	"github.com/otuschhoff/adbind/pki/internal/msrpc/erref/hresult"
)

const (
	// CLSID_CCertRequestD (MS-WCCE section 1.9).
	clsidCertRequestD = "d99e6e74-fc88-11d0-b498-00a0c90312f3"
	// maxCACertsPerKind caps server-reported CAINFO certificate counts against DoS/OOM.
	maxCACertsPerKind uint32 = 256
)

// MS-WCCE property types (section 3.2.1.4.3.2).
const (
	PropTypeLong   int32 = 0x00000001
	PropTypeDate   int32 = 0x00000002
	PropTypeBinary int32 = 0x00000003
	PropTypeString int32 = 0x00000004
)

// MS-WCCE request disposition values (section 3.2.1.4.2.1).
const (
	CRDispIncomplete      uint32 = 0x00000000
	CRDispError           uint32 = 0x00000001
	CRDispDenied          uint32 = 0x00000002
	CRDispIssued          uint32 = 0x00000003
	CRDispIssuedOutOfBand uint32 = 0x00000004
	CRDispUnderSubmission uint32 = 0x00000005
	CRDispRevoked         uint32 = 0x00000006
)

// MS-WCCE request format flags (CR_IN_*).
const (
	CRInBinary    uint32 = 0x00000000
	CRInEncodeAny uint32 = 0x000000FF
	CRInFormatAny uint32 = 0x00000000
	CRInPKCS10    uint32 = 0x00000100
)

// MS-WCCE CA property IDs (CR_PROP_*, section 3.2.1.4.3.2).
const (
	CRPropFileVersion           int32 = 0x01
	CRPropProductVersion        int32 = 0x02
	CRPropExitCount             int32 = 0x03
	CRPropExitDescription       int32 = 0x04
	CRPropPolicyDescription     int32 = 0x05
	CRPropCAName                int32 = 0x06
	CRPropSanitizedCAName       int32 = 0x07
	CRPropSharedFolder          int32 = 0x08
	CRPropParentCA              int32 = 0x09
	CRPropCAType                int32 = 0x0A
	CRPropCASigCertCount        int32 = 0x0B
	CRPropCASigCert             int32 = 0x0C
	CRPropCASigCertChain        int32 = 0x0D
	CRPropCAXchgCertCount       int32 = 0x0E
	CRPropCAXchgCert            int32 = 0x0F
	CRPropCAXchgCertChain       int32 = 0x10
	CRPropBaseCRL               int32 = 0x11
	CRPropDeltaCRL              int32 = 0x12
	CRPropCACertState           int32 = 0x13
	CRPropCRLState              int32 = 0x14
	CRPropCAPropIDMax           int32 = 0x15
	CRPropDNSName               int32 = 0x16
	CRPropRoleSeparationEnabled int32 = 0x17
	CRPropKRACertUsedCount      int32 = 0x18
	CRPropKRACertCount          int32 = 0x19
	CRPropKRACert               int32 = 0x1A
	CRPropKRACertState          int32 = 0x1B
	CRPropAdvancedServer        int32 = 0x1C
	CRPropTemplates             int32 = 0x1D
	CRPropBaseCRLPublishStatus  int32 = 0x1E
	CRPropDeltaCRLPublishStatus int32 = 0x1F
	CRPropCACertStatusCode      int32 = 0x22
	CRPropSanitizedCAShortName  int32 = 0x28
	CRPropCertCDPURLs           int32 = 0x29
	CRPropCertAIAURLs           int32 = 0x2A
	CRPropCertAIAOCSPURLs       int32 = 0x2B
	CRPropLocaleName            int32 = 0x2C
	CRPropSubjectTemplateOIDs   int32 = 0x2D
)

// ServerAliveInfo holds the decoded result of IObjectExporter::ServerAlive2.
type ServerAliveInfo struct {
	MajorVersion     uint16
	MinorVersion     uint16
	StringBindings   []string
	SecurityBindings []SecurityBindingInfo
}

// SecurityBindingInfo describes a DCOM security binding returned by ServerAlive2.
type SecurityBindingInfo struct {
	AuthnType     uint16
	AuthzService  uint16
	PrincipalName string
}

// CAInfo represents MS-WCCE CAINFO (section 2.2.2.3, 40 bytes).
type CAInfo struct {
	Size                  uint32
	CAType                uint32
	CASigCertCount        uint32
	CAXchgCertCount       uint32
	ExitModuleCount       uint32
	PropIDMax             uint32
	RoleSeparationEnabled uint32
	KRACertUsedCount      uint32
	KRACertCount          uint32
	AdvancedServer        uint32
}

// CATransProp represents a single MS-WCCE CATRANSPROP descriptor (section 2.2.2.6).
type CATransProp struct {
	PropID      int32
	PropType    int32
	Indexed     bool
	DisplayName string
}

// CATemplate represents a CA-published template entry from CR_PROP_TEMPLATES.
type CATemplate struct {
	Name string
	OID  string
}

// CACertEntry describes a signing, exchange, or KRA certificate retrieved from a CA.
type CACertEntry struct {
	Kind   string
	Index  int32
	State  string
	Status string
	DER    []byte
}

// CRLEntry describes a Base or Delta CRL retrieved from a CA.
type CRLEntry struct {
	Kind          string
	Index         int32
	State         string
	PublishStatus string
	DER           []byte
}

// WCCESession is an active MS-WCCE DCOM session (ICertRequestD / ICertRequestD2).
type WCCESession struct {
	act    *dcomActivation
	ca     string
	client wcceclient.Client
}

// ServerAlive calls IObjectExporter::ServerAlive2 on port 135 without activating a COM class.
func ServerAlive(ctx context.Context, opts Options) (*ServerAliveInfo, error) {
	act, err := openDCOM(ctx, opts, nil, nil)
	if err != nil {
		return nil, err
	}
	defer act.close(ctx)

	info := &ServerAliveInfo{}
	if act.comVersion != nil {
		info.MajorVersion = act.comVersion.MajorVersion
		info.MinorVersion = act.comVersion.MinorVersion
	}
	if act.srvAlive != nil && act.srvAlive.ObjectResolverBindings != nil {
		for _, sb := range act.srvAlive.ObjectResolverBindings.GetStringBindings() {
			info.StringBindings = append(info.StringBindings, sb.String())
		}
		for _, sec := range act.srvAlive.ObjectResolverBindings.GetSecurityBindings() {
			info.SecurityBindings = append(info.SecurityBindings, SecurityBindingInfo{
				AuthnType:     sec.AuthnType,
				AuthzService:  sec.AuthzService,
				PrincipalName: sec.PrincipalName,
			})
		}
	}
	return info, nil
}

// OpenWCCE activates CLSID_CCertRequestD and binds ICertRequestD + ICertRequestD2.
func OpenWCCE(ctx context.Context, opts Options) (*WCCESession, error) {
	clsid := dtyp.GUIDFromUUID(uuid.MustParse(clsidCertRequestD))
	act, err := openDCOM(ctx, opts, clsid, []*dcom.IID{
		icertrequestd.CertRequestDIID,
		icertrequestd2.CertRequestD2IID,
	})
	if err != nil {
		return nil, err
	}

	cli, err := wcceclient.NewClient(ctx, act.dcomConn, act.secOpts...)
	if err != nil {
		act.close(ctx)
		return nil, fmt.Errorf("bind WCCE client: %w", err)
	}
	return &WCCESession{act: act, ca: strings.TrimSpace(opts.CA), client: cli}, nil
}

// Close closes the underlying DCOM connections.
func (s *WCCESession) Close(ctx context.Context) {
	if s != nil && s.act != nil {
		s.act.close(ctx)
	}
}

// Host returns the target CA server hostname.
func (s *WCCESession) Host() string {
	if s == nil || s.act == nil {
		return ""
	}
	return s.act.host
}

// CA returns the configured CA authority name.
func (s *WCCESession) CA() string {
	if s == nil {
		return ""
	}
	return s.ca
}

// COMVersion returns the negotiated DCOM major/minor version.
func (s *WCCESession) COMVersion() (uint16, uint16) {
	if s == nil || s.act == nil || s.act.comVersion == nil {
		return 0, 0
	}
	return s.act.comVersion.MajorVersion, s.act.comVersion.MinorVersion
}

// Ping calls ICertRequestD::Ping.
func (s *WCCESession) Ping(ctx context.Context) error {
	if s == nil || s.act == nil || s.client == nil || len(s.act.ipids) < 1 {
		return errors.New("WCCE session is not initialized")
	}
	ctx = safeContext(ctx)
	_, err := s.client.CertRequestD().IPID(ctx, s.act.ipids[0]).Ping(ctx, &icertrequestd.PingRequest{
		This:      &dcom.ORPCThis{Version: s.act.comVersion},
		Authority: s.ca,
	})
	if err != nil {
		return fmt.Errorf("ICertRequestD::Ping: %w", err)
	}
	return nil
}

// Ping2 calls ICertRequestD2::Ping2.
func (s *WCCESession) Ping2(ctx context.Context) error {
	if s == nil || s.act == nil || s.client == nil || len(s.act.ipids) < 2 {
		return errors.New("WCCE session is not initialized")
	}
	ctx = safeContext(ctx)
	_, err := s.client.CertRequestD2().IPID(ctx, s.act.ipids[1]).Ping2(ctx, &icertrequestd2.Ping2Request{
		This:      &dcom.ORPCThis{Version: s.act.comVersion},
		Authority: s.ca,
	})
	if err != nil {
		return fmt.Errorf("ICertRequestD2::Ping2: %w", err)
	}
	return nil
}

// GetCACert calls ICertRequestD::GetCACert.
func (s *WCCESession) GetCACert(ctx context.Context, fchain uint32) ([]byte, error) {
	if s == nil || s.act == nil || s.client == nil || len(s.act.ipids) < 1 {
		return nil, errors.New("WCCE session is not initialized")
	}
	ctx = safeContext(ctx)
	resp, err := s.client.CertRequestD().IPID(ctx, s.act.ipids[0]).GetCACert(ctx, &icertrequestd.GetCACertRequest{
		This:      &dcom.ORPCThis{Version: s.act.comVersion},
		Chain:     fchain,
		Authority: s.ca,
	})
	if err != nil {
		return nil, fmt.Errorf("ICertRequestD::GetCACert: %w", err)
	}
	if resp.Out == nil {
		return nil, nil
	}
	return resp.Out.Buffer, nil
}

// GetCAProperty calls ICertRequestD2::GetCAProperty and returns the raw property bytes.
func (s *WCCESession) GetCAProperty(ctx context.Context, propID, propIndex, propType int32) ([]byte, error) {
	if s == nil || s.act == nil || s.client == nil || len(s.act.ipids) < 2 {
		return nil, errors.New("WCCE session is not initialized")
	}
	ctx = safeContext(ctx)
	resp, err := s.client.CertRequestD2().IPID(ctx, s.act.ipids[1]).GetCAProperty(ctx, &icertrequestd2.GetCAPropertyRequest{
		This:          &dcom.ORPCThis{Version: s.act.comVersion},
		Authority:     s.ca,
		PropertyID:    propID,
		PropertyIndex: propIndex,
		PropertyType:  propType,
	})
	if err != nil {
		return nil, fmt.Errorf("ICertRequestD2::GetCAProperty(0x%02x): %w", propID, err)
	}
	if resp.PropertyValue == nil {
		return nil, nil
	}
	return resp.PropertyValue.Buffer, nil
}

// GetCAPropertyString fetches a UTF-16LE string CA property.
func (s *WCCESession) GetCAPropertyString(ctx context.Context, propID, propIndex int32) (string, error) {
	b, err := s.GetCAProperty(ctx, propID, propIndex, PropTypeString)
	if err != nil {
		return "", err
	}
	if len(b) == 0 {
		return "", nil
	}
	return readNullTerminatedUTF16LE(b), nil
}

// GetCAPropertyInfo calls ICertRequestD2::GetCAPropertyInfo and decodes CATRANSPROP entries.
func (s *WCCESession) GetCAPropertyInfo(ctx context.Context) (int32, []CATransProp, error) {
	if s == nil || s.act == nil || s.client == nil || len(s.act.ipids) < 2 {
		return 0, nil, errors.New("WCCE session is not initialized")
	}
	ctx = safeContext(ctx)
	resp, err := s.client.CertRequestD2().IPID(ctx, s.act.ipids[1]).GetCAPropertyInfo(ctx, &icertrequestd2.GetCAPropertyInfoRequest{
		This:      &dcom.ORPCThis{Version: s.act.comVersion},
		Authority: s.ca,
	})
	if err != nil {
		return 0, nil, fmt.Errorf("ICertRequestD2::GetCAPropertyInfo: %w", err)
	}
	var buf []byte
	if resp.PropertyInfo != nil {
		buf = resp.PropertyInfo.Buffer
	}
	return resp.PropertyCount, DecodeCATransProps(resp.PropertyCount, buf), nil
}

// GetCAInfo fetches and decodes CR_PROP_CATYPE CAINFO.
func (s *WCCESession) GetCAInfo(ctx context.Context) (CAInfo, error) {
	b, err := s.GetCAProperty(ctx, CRPropCAType, 0, PropTypeLong)
	if err != nil {
		return CAInfo{}, err
	}
	return DecodeCAInfo(b)
}

// ListCATemplates fetches and parses CR_PROP_TEMPLATES.
func (s *WCCESession) ListCATemplates(ctx context.Context) ([]CATemplate, error) {
	b, err := s.GetCAProperty(ctx, CRPropTemplates, 0, PropTypeString)
	if err != nil {
		return nil, err
	}
	return ParseCATemplates(decodeUTF16LEBytes(b)), nil
}

type caCertKindSpec struct {
	kind         string
	count        uint32
	certPropID   int32
	statePropID  int32
	defaultState string
	fetchStatus  bool
}

// ListCACerts fetches all signing, exchange, and KRA certificates reported by CAINFO.
func (s *WCCESession) ListCACerts(ctx context.Context) ([]CACertEntry, error) {
	info, err := s.GetCAInfo(ctx)
	if err != nil {
		return nil, err
	}

	specs := [3]caCertKindSpec{
		{kind: "Signing", count: min(info.CASigCertCount, maxCACertsPerKind), certPropID: CRPropCASigCert, statePropID: CRPropCACertState, fetchStatus: true},
		{kind: "Exchange", count: min(info.CAXchgCertCount, maxCACertsPerKind), certPropID: CRPropCAXchgCert, defaultState: "Valid"},
		{kind: "KRA", count: min(info.KRACertCount, maxCACertsPerKind), certPropID: CRPropKRACert, statePropID: CRPropKRACertState},
	}

	total := specs[0].count + specs[1].count + specs[2].count
	out := make([]CACertEntry, 0, total)
	for _, spec := range specs {
		if spec.count == 0 {
			continue
		}
		entries, fetchErr := s.fetchCACertKind(ctx, spec)
		if fetchErr != nil {
			return nil, fetchErr
		}
		out = append(out, entries...)
	}
	return out, nil
}

func (s *WCCESession) fetchCAPropertyOptional(ctx context.Context, propID int32, label string) ([]byte, error) {
	b, err := s.GetCAProperty(ctx, propID, 0, PropTypeLong)
	if err == nil {
		return b, nil
	}
	if ctx.Err() != nil {
		return nil, fmt.Errorf("fetch %s: %w", label, ctx.Err())
	}
	s.act.logger.Debug("fetch optional CA property failed", "property", label, "err", err)
	return nil, nil
}

func (s *WCCESession) fetchCACertKind(ctx context.Context, spec caCertKindSpec) ([]CACertEntry, error) {
	var states []byte
	if spec.statePropID != 0 {
		var err error
		if states, err = s.fetchCAPropertyOptional(ctx, spec.statePropID, spec.kind+" cert states"); err != nil {
			return nil, err
		}
	}

	out := make([]CACertEntry, 0, spec.count)
	for idx := range spec.count {
		i := int32(idx)
		der, err := s.GetCAProperty(ctx, spec.certPropID, i, PropTypeBinary)
		if err != nil {
			if ctx.Err() != nil {
				return nil, fmt.Errorf("list %s certs: %w", spec.kind, ctx.Err())
			}
			s.act.logger.Debug("skip unavailable CA cert", "kind", spec.kind, "index", i, "err", err)
			continue
		}
		if len(der) == 0 {
			continue
		}
		out = append(out, s.buildCACertEntry(ctx, spec, i, states, der))
	}
	return out, nil
}

func (s *WCCESession) buildCACertEntry(ctx context.Context, spec caCertKindSpec, idx int32, states, der []byte) CACertEntry {
	state := spec.defaultState
	if int(idx) < len(states) {
		state = CACertStateName(states[idx])
	}
	status := ""
	if spec.fetchStatus {
		status = s.fetchSigCertStatus(ctx, idx)
	}
	return CACertEntry{
		Kind:   spec.kind,
		Index:  idx,
		State:  state,
		Status: status,
		DER:    der,
	}
}

func (s *WCCESession) fetchSigCertStatus(ctx context.Context, idx int32) string {
	stBuf, err := s.GetCAProperty(ctx, CRPropCACertStatusCode, idx, PropTypeLong)
	if err != nil || len(stBuf) != uint32ByteSize {
		return ""
	}
	code := binary.LittleEndian.Uint32(stBuf)
	if code == 0 {
		return "OK"
	}
	return hresult.FromCode(code).Error()
}

// ListCRLs fetches Base or Delta CRLs for the given signing cert index (-1 for all).
func (s *WCCESession) ListCRLs(ctx context.Context, index int32, delta bool) ([]CRLEntry, error) {
	info, err := s.GetCAInfo(ctx)
	if err != nil {
		return nil, err
	}
	if info.CASigCertCount == 0 {
		return nil, errors.New("CA reports 0 signing certificates")
	}

	crlStates, err := s.fetchCAPropertyOptional(ctx, CRPropCRLState, "CRL states")
	if err != nil {
		return nil, err
	}

	propID, pubPropID, kindLabel := CRPropBaseCRL, CRPropBaseCRLPublishStatus, "Base"
	if delta {
		propID, pubPropID, kindLabel = CRPropDeltaCRL, CRPropDeltaCRLPublishStatus, "Delta"
	}

	start, end := int32(0), int32(min(info.CASigCertCount, maxCACertsPerKind))
	if index >= 0 {
		start, end = index, index+1
	}

	out := make([]CRLEntry, 0, end-start)
	for idx := start; idx < end; idx++ {
		entry, ok, qErr := s.fetchSingleCRL(ctx, propID, pubPropID, kindLabel, idx, crlStates)
		if qErr != nil {
			if index >= 0 || ctx.Err() != nil {
				return nil, fmt.Errorf("get %s CRL [%d]: %w", kindLabel, idx, qErr)
			}
			s.act.logger.Debug("skip unavailable CRL", "kind", kindLabel, "index", idx, "err", qErr)
			continue
		}
		if ok {
			out = append(out, entry)
		}
	}
	return out, nil
}

func (s *WCCESession) fetchSingleCRL(ctx context.Context, propID, pubPropID int32, kindLabel string, idx int32, crlStates []byte) (CRLEntry, bool, error) {
	der, err := s.GetCAProperty(ctx, propID, idx, PropTypeBinary)
	if err != nil {
		return CRLEntry{}, false, err
	}
	if len(der) == 0 {
		return CRLEntry{}, false, nil
	}
	pubStatus := ""
	if pBuf, pErr := s.GetCAProperty(ctx, pubPropID, idx, PropTypeLong); pErr == nil && len(pBuf) == uint32ByteSize {
		pubStatus = CRLPublishStatusName(binary.LittleEndian.Uint32(pBuf))
	}
	state := ""
	if idx >= 0 && int(idx) < len(crlStates) {
		state = CACertStateName(crlStates[idx])
	}
	return CRLEntry{
		Kind:          kindLabel,
		Index:         idx,
		State:         state,
		PublishStatus: pubStatus,
		DER:           der,
	}, true, nil
}

// Request calls ICertRequestD::Request.
func (s *WCCESession) Request(ctx context.Context, flags, requestID uint32, attributes string, csrDER []byte) (EnrollResult, error) {
	if s == nil || s.act == nil || s.client == nil || len(s.act.ipids) < 1 {
		return EnrollResult{}, errors.New("WCCE session is not initialized")
	}
	if len(csrDER) > maxCSRFileBytes {
		return EnrollResult{}, fmt.Errorf("CSR payload size %d exceeds maximum %d bytes", len(csrDER), maxCSRFileBytes)
	}
	ctx = safeContext(ctx)
	resp, err := s.client.CertRequestD().IPID(ctx, s.act.ipids[0]).Request(ctx, &icertrequestd.RequestRequest{
		This:       &dcom.ORPCThis{Version: s.act.comVersion},
		Flags:      flags,
		Authority:  s.ca,
		RequestID:  requestID,
		Attributes: attributes,
		Request:    &wcce.CertTransportBlob{Length: uint32(len(csrDER)), Buffer: csrDER}, //nolint:gosec // Bounded by maxCSRFileBytes above.
	})
	if err != nil {
		return EnrollResult{}, fmt.Errorf("ICertRequestD::Request: %w", err)
	}
	return enrollResultFromBlobs(resp.RequestID, resp.Disposition, resp.DispositionMessage, resp.EncodedCert), nil
}

// Request2 calls ICertRequestD2::Request2.
func (s *WCCESession) Request2(ctx context.Context, flags, requestID uint32, serial, attributes string, csrDER []byte) (EnrollResult, error) {
	if s == nil || s.act == nil || s.client == nil || len(s.act.ipids) < 2 {
		return EnrollResult{}, errors.New("WCCE session is not initialized")
	}
	if len(csrDER) > maxCSRFileBytes {
		return EnrollResult{}, fmt.Errorf("CSR payload size %d exceeds maximum %d bytes", len(csrDER), maxCSRFileBytes)
	}
	ctx = safeContext(ctx)
	resp, err := s.client.CertRequestD2().IPID(ctx, s.act.ipids[1]).Request2(ctx, &icertrequestd2.Request2Request{
		This:         &dcom.ORPCThis{Version: s.act.comVersion},
		Authority:    s.ca,
		Flags:        flags,
		SerialNumber: strings.TrimSpace(serial),
		RequestID:    requestID,
		Attributes:   attributes,
		Request:      &wcce.CertTransportBlob{Length: uint32(len(csrDER)), Buffer: csrDER}, //nolint:gosec // Bounded by maxCSRFileBytes above.
	})
	if err != nil {
		return EnrollResult{}, fmt.Errorf("ICertRequestD2::Request2: %w", err)
	}
	return enrollResultFromBlobs(resp.RequestID, resp.Disposition, resp.DispositionMessage, resp.EncodedCert), nil
}

func enrollResultFromBlobs(reqID, disp uint32, msgBlob, certBlob *wcce.CertTransportBlob) EnrollResult {
	var msg string
	if msgBlob != nil {
		msg = decodeUTF16LEBytes(msgBlob.Buffer)
	}
	var certBytes []byte
	if certBlob != nil {
		certBytes = certBlob.Buffer
	}
	return EnrollResult{
		RequestID:          reqID,
		Disposition:        disp,
		DispositionMessage: msg,
		EncodedCert:        certBytes,
	}
}
