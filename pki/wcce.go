package pki

import (
	"cmp"
	"context"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/otuschhoff/adbind/pki/internal/midl/uuid"
	"github.com/otuschhoff/adbind/pki/internal/msrpc/dcom"
	"github.com/otuschhoff/adbind/pki/internal/msrpc/dcom/wcce"
	wcceclient "github.com/otuschhoff/adbind/pki/internal/msrpc/dcom/wcce/client"
	"github.com/otuschhoff/adbind/pki/internal/msrpc/dcom/wcce/icertrequestd/v0"
	"github.com/otuschhoff/adbind/pki/internal/msrpc/dcom/wcce/icertrequestd2/v0"
	"github.com/otuschhoff/adbind/pki/internal/msrpc/dtyp"
	"github.com/otuschhoff/adbind/pki/internal/msrpc/erref/hresult"
	"github.com/otuschhoff/adbind/pki/internal/text/encoding/utf16le"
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

const (
	caInfoMinSize        = 40
	caTransPropEntrySize = 12
)

// MS-WCCE CRL publish status bitmask flags (CPF_*).
const (
	cpfBase           uint32 = 0x00000001
	cpfDelta          uint32 = 0x00000002
	cpfComplete       uint32 = 0x00000004
	cpfShadow         uint32 = 0x00000008
	cpfCAStoreError   uint32 = 0x00000010
	cpfBadURL         uint32 = 0x00000020
	cpfManual         uint32 = 0x00000040
	cpfSignatureError uint32 = 0x00000080
	cpfLDAPError      uint32 = 0x00000100
	cpfFileError      uint32 = 0x00000200
	cpfFTPError       uint32 = 0x00000400
	cpfHTTPError      uint32 = 0x00000800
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
	// CLSID_CCertRequestD: {d99e6e74-fc88-11d0-b498-00a0c90312f3} (MS-WCCE section 1.9).
	clsid := dtyp.GUIDFromUUID(uuid.MustParse("d99e6e74-fc88-11d0-b498-00a0c90312f3"))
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
func (s *WCCESession) Host() string { return s.act.host }

// CA returns the configured CA authority name.
func (s *WCCESession) CA() string { return s.ca }

// COMVersion returns the negotiated DCOM major/minor version.
func (s *WCCESession) COMVersion() (uint16, uint16) {
	if s.act == nil || s.act.comVersion == nil {
		return 0, 0
	}
	return s.act.comVersion.MajorVersion, s.act.comVersion.MinorVersion
}

// Ping calls ICertRequestD::Ping.
func (s *WCCESession) Ping(ctx context.Context) error {
	_, err := s.client.CertRequestD().IPID(ctx, s.act.ipids[0]).Ping(ctx, &icertrequestd.PingRequest{
		This:      s.act.orpcThis(),
		Authority: s.ca,
	})
	if err != nil {
		return fmt.Errorf("ICertRequestD::Ping: %w", err)
	}
	return nil
}

// Ping2 calls ICertRequestD2::Ping2.
func (s *WCCESession) Ping2(ctx context.Context) error {
	_, err := s.client.CertRequestD2().IPID(ctx, s.act.ipids[1]).Ping2(ctx, &icertrequestd2.Ping2Request{
		This:      s.act.orpcThis(),
		Authority: s.ca,
	})
	if err != nil {
		return fmt.Errorf("ICertRequestD2::Ping2: %w", err)
	}
	return nil
}

// GetCACert calls ICertRequestD::GetCACert.
func (s *WCCESession) GetCACert(ctx context.Context, fchain uint32) ([]byte, error) {
	resp, err := s.client.CertRequestD().IPID(ctx, s.act.ipids[0]).GetCACert(ctx, &icertrequestd.GetCACertRequest{
		This:      s.act.orpcThis(),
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
	resp, err := s.client.CertRequestD2().IPID(ctx, s.act.ipids[1]).GetCAProperty(ctx, &icertrequestd2.GetCAPropertyRequest{
		This:          s.act.orpcThis(),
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
	resp, err := s.client.CertRequestD2().IPID(ctx, s.act.ipids[1]).GetCAPropertyInfo(ctx, &icertrequestd2.GetCAPropertyInfoRequest{
		This:      s.act.orpcThis(),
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

// ListCACerts fetches all signing, exchange, and KRA certificates reported by CAINFO.
func (s *WCCESession) ListCACerts(ctx context.Context) ([]CACertEntry, error) {
	info, err := s.GetCAInfo(ctx)
	if err != nil {
		return nil, err
	}

	out := make([]CACertEntry, 0, info.CASigCertCount+info.CAXchgCertCount+info.KRACertCount)
	sigCerts, err := s.fetchSigningCerts(ctx, info.CASigCertCount)
	if err != nil {
		return nil, err
	}
	out = append(out, sigCerts...)

	xchgCerts, err := s.fetchExchangeCerts(ctx, info.CAXchgCertCount)
	if err != nil {
		return nil, err
	}
	out = append(out, xchgCerts...)

	kraCerts, err := s.fetchKRACerts(ctx, info.KRACertCount)
	if err != nil {
		return nil, err
	}
	out = append(out, kraCerts...)
	return out, nil
}

func (s *WCCESession) fetchSigningCerts(ctx context.Context, count uint32) ([]CACertEntry, error) {
	sigStates, _ := s.GetCAProperty(ctx, CRPropCACertState, 0, PropTypeLong)
	out := make([]CACertEntry, 0, count)
	for idx := range count {
		if err := ctx.Err(); err != nil {
			return nil, fmt.Errorf("list signing certs: %w", err)
		}
		i := int32(idx)
		der, err := s.GetCAProperty(ctx, CRPropCASigCert, i, PropTypeBinary)
		if err != nil || len(der) == 0 {
			continue
		}
		out = append(out, CACertEntry{
			Kind:   "Signing",
			Index:  i,
			State:  stateAt(sigStates, int(idx)),
			Status: s.fetchSigCertStatus(ctx, i),
			DER:    der,
		})
	}
	return out, nil
}

func (s *WCCESession) fetchSigCertStatus(ctx context.Context, idx int32) string {
	stBuf, err := s.GetCAProperty(ctx, CRPropCACertStatusCode, idx, PropTypeLong)
	if err != nil || len(stBuf) != 4 {
		return ""
	}
	code := binary.LittleEndian.Uint32(stBuf)
	if code == 0 {
		return "OK"
	}
	return hresult.FromCode(code).Error()
}

func (s *WCCESession) fetchExchangeCerts(ctx context.Context, count uint32) ([]CACertEntry, error) {
	out := make([]CACertEntry, 0, count)
	for idx := range count {
		if err := ctx.Err(); err != nil {
			return nil, fmt.Errorf("list exchange certs: %w", err)
		}
		i := int32(idx)
		der, err := s.GetCAProperty(ctx, CRPropCAXchgCert, i, PropTypeBinary)
		if err != nil || len(der) == 0 {
			continue
		}
		out = append(out, CACertEntry{Kind: "Exchange", Index: i, State: "Valid", DER: der})
	}
	return out, nil
}

func (s *WCCESession) fetchKRACerts(ctx context.Context, count uint32) ([]CACertEntry, error) {
	kraStates, _ := s.GetCAProperty(ctx, CRPropKRACertState, 0, PropTypeLong)
	out := make([]CACertEntry, 0, count)
	for idx := range count {
		if err := ctx.Err(); err != nil {
			return nil, fmt.Errorf("list KRA certs: %w", err)
		}
		i := int32(idx)
		der, err := s.GetCAProperty(ctx, CRPropKRACert, i, PropTypeBinary)
		if err != nil || len(der) == 0 {
			continue
		}
		out = append(out, CACertEntry{Kind: "KRA", Index: i, State: stateAt(kraStates, int(idx)), DER: der})
	}
	return out, nil
}

func stateAt(states []byte, idx int) string {
	if idx < 0 || idx >= len(states) {
		return ""
	}
	return CACertStateName(states[idx])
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

	crlStates, _ := s.GetCAProperty(ctx, CRPropCRLState, 0, PropTypeLong)
	indices := crlTargetIndices(index, info.CASigCertCount)

	propID, pubPropID, kindLabel := CRPropBaseCRL, CRPropBaseCRLPublishStatus, "Base"
	if delta {
		propID, pubPropID, kindLabel = CRPropDeltaCRL, CRPropDeltaCRLPublishStatus, "Delta"
	}

	out := make([]CRLEntry, 0, len(indices))
	for _, idx := range indices {
		if err := ctx.Err(); err != nil {
			return nil, fmt.Errorf("list %s CRLs: %w", kindLabel, err)
		}
		entry, ok, qErr := s.fetchSingleCRL(ctx, propID, pubPropID, kindLabel, idx, crlStates)
		if qErr != nil {
			if index >= 0 {
				return nil, fmt.Errorf("get %s CRL [%d]: %w", kindLabel, idx, qErr)
			}
			continue
		}
		if ok {
			out = append(out, entry)
		}
	}
	return out, nil
}

func crlTargetIndices(index int32, sigCertCount uint32) []int32 {
	if index >= 0 {
		return []int32{index}
	}
	indices := make([]int32, 0, sigCertCount)
	for idx := range sigCertCount {
		indices = append(indices, int32(idx))
	}
	return indices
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
	if pBuf, pErr := s.GetCAProperty(ctx, pubPropID, idx, PropTypeLong); pErr == nil && len(pBuf) == 4 {
		pubStatus = CRLPublishStatusName(binary.LittleEndian.Uint32(pBuf))
	}
	return CRLEntry{
		Kind:          kindLabel,
		Index:         idx,
		State:         stateAt(crlStates, int(idx)),
		PublishStatus: pubStatus,
		DER:           der,
	}, true, nil
}

// Request calls ICertRequestD::Request.
func (s *WCCESession) Request(ctx context.Context, flags, requestID uint32, attributes string, csrDER []byte) (EnrollResult, error) {
	resp, err := s.client.CertRequestD().IPID(ctx, s.act.ipids[0]).Request(ctx, &icertrequestd.RequestRequest{
		This:       s.act.orpcThis(),
		Flags:      flags,
		Authority:  s.ca,
		RequestID:  requestID,
		Attributes: attributes,
		Request:    &wcce.CertTransportBlob{Length: uint32(len(csrDER)), Buffer: csrDER}, //nolint:gosec // PKCS#10 CSR DER size fits comfortably in uint32.
	})
	if err != nil {
		return EnrollResult{}, fmt.Errorf("ICertRequestD::Request: %w", err)
	}
	return enrollResultFromBlobs(resp.RequestID, resp.Disposition, resp.DispositionMessage, resp.EncodedCert), nil
}

// Request2 calls ICertRequestD2::Request2.
func (s *WCCESession) Request2(ctx context.Context, flags, requestID uint32, serial, attributes string, csrDER []byte) (EnrollResult, error) {
	resp, err := s.client.CertRequestD2().IPID(ctx, s.act.ipids[1]).Request2(ctx, &icertrequestd2.Request2Request{
		This:         s.act.orpcThis(),
		Authority:    s.ca,
		Flags:        flags,
		SerialNumber: strings.TrimSpace(serial),
		RequestID:    requestID,
		Attributes:   attributes,
		Request:      &wcce.CertTransportBlob{Length: uint32(len(csrDER)), Buffer: csrDER}, //nolint:gosec // PKCS#10 CSR DER size fits comfortably in uint32.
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

// DecodeCAInfo decodes a 40-byte MS-WCCE CAINFO buffer.
func DecodeCAInfo(b []byte) (CAInfo, error) {
	if len(b) < caInfoMinSize {
		return CAInfo{}, fmt.Errorf("CAINFO buffer too short: %d bytes (want %d)", len(b), caInfoMinSize)
	}
	return CAInfo{
		Size:                  binary.LittleEndian.Uint32(b[0:4]),
		CAType:                binary.LittleEndian.Uint32(b[4:8]),
		CASigCertCount:        binary.LittleEndian.Uint32(b[8:12]),
		CAXchgCertCount:       binary.LittleEndian.Uint32(b[12:16]),
		ExitModuleCount:       binary.LittleEndian.Uint32(b[16:20]),
		PropIDMax:             binary.LittleEndian.Uint32(b[20:24]),
		RoleSeparationEnabled: binary.LittleEndian.Uint32(b[24:28]),
		KRACertUsedCount:      binary.LittleEndian.Uint32(b[28:32]),
		KRACertCount:          binary.LittleEndian.Uint32(b[32:36]),
		AdvancedServer:        binary.LittleEndian.Uint32(b[36:40]),
	}, nil
}

// DecodeCATransProps decodes an MS-WCCE CATRANSPROP buffer returned by GetCAPropertyInfo.
func DecodeCATransProps(count int32, buf []byte) []CATransProp {
	if count <= 0 || len(buf) == 0 {
		return nil
	}
	maxEntries := min(int(count), len(buf)/caTransPropEntrySize)
	out := make([]CATransProp, 0, maxEntries)
	for i := range maxEntries {
		off := i * caTransPropEntrySize
		propID := int32(binary.LittleEndian.Uint32(buf[off : off+4])) //nolint:gosec // MS-WCCE CATRANSPROP lPropID is a 32-bit signed ID.
		rawType := buf[off+4]
		propType := int32(rawType & 0x0F)
		indexed := rawType&0x10 != 0
		nameOff := int(binary.LittleEndian.Uint32(buf[off+8 : off+12]))
		name := ""
		if nameOff > 0 && nameOff < len(buf) {
			name = readNullTerminatedUTF16LE(buf[nameOff:])
		}
		out = append(out, CATransProp{
			PropID:      propID,
			PropType:    propType,
			Indexed:     indexed,
			DisplayName: name,
		})
	}
	return out
}

// ParseCATemplates parses the MS-WCCE CR_PROP_TEMPLATES alternating "Name\nOID\n" format.
func ParseCATemplates(raw string) []CATemplate {
	raw = strings.ReplaceAll(raw, "\r\n", "\n")
	raw = strings.TrimSuffix(raw, "\n")
	if raw == "" {
		return nil
	}
	var out []CATemplate
	var pendingName string
	hasName := false
	for line := range strings.SplitSeq(raw, "\n") {
		trimmed := strings.TrimSpace(line)
		if !hasName {
			pendingName = trimmed
			hasName = true
			continue
		}
		hasName = false
		if pendingName != "" || trimmed != "" {
			out = append(out, CATemplate{Name: pendingName, OID: trimmed})
		}
	}
	if hasName && pendingName != "" {
		out = append(out, CATemplate{Name: pendingName})
	}
	slices.SortFunc(out, func(a, b CATemplate) int {
		if c := cmp.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)); c != 0 {
			return c
		}
		return cmp.Compare(a.OID, b.OID)
	})
	return out
}

type caPropSpec struct {
	id   int32
	typ  int32
	name string
}

func lookupCAPropSpec(key string) (caPropSpec, bool) {
	switch key {
	case "fileversion":
		return caPropSpec{CRPropFileVersion, PropTypeString, "CR_PROP_FILEVERSION"}, true
	case "productversion":
		return caPropSpec{CRPropProductVersion, PropTypeString, "CR_PROP_PRODUCTVERSION"}, true
	case "exitcount":
		return caPropSpec{CRPropExitCount, PropTypeLong, "CR_PROP_EXITCOUNT"}, true
	case "exitdescription":
		return caPropSpec{CRPropExitDescription, PropTypeString, "CR_PROP_EXITDESCRIPTION"}, true
	case "policydescription":
		return caPropSpec{CRPropPolicyDescription, PropTypeString, "CR_PROP_POLICYDESCRIPTION"}, true
	case "caname":
		return caPropSpec{CRPropCAName, PropTypeString, "CR_PROP_CANAME"}, true
	case "sanitizedcaname":
		return caPropSpec{CRPropSanitizedCAName, PropTypeString, "CR_PROP_SANITIZEDCANAME"}, true
	case "sharedfolder":
		return caPropSpec{CRPropSharedFolder, PropTypeString, "CR_PROP_SHAREDFOLDER"}, true
	case "parentca":
		return caPropSpec{CRPropParentCA, PropTypeString, "CR_PROP_PARENTCA"}, true
	case "catype":
		return caPropSpec{CRPropCAType, PropTypeLong, "CR_PROP_CATYPE"}, true
	case "casigcertcount":
		return caPropSpec{CRPropCASigCertCount, PropTypeLong, "CR_PROP_CASIGCERTCOUNT"}, true
	case "casigcert":
		return caPropSpec{CRPropCASigCert, PropTypeBinary, "CR_PROP_CASIGCERT"}, true
	case "casigcertchain":
		return caPropSpec{CRPropCASigCertChain, PropTypeBinary, "CR_PROP_CASIGCERTCHAIN"}, true
	case "caxchgcertcount":
		return caPropSpec{CRPropCAXchgCertCount, PropTypeLong, "CR_PROP_CAXCHGCERTCOUNT"}, true
	case "caxchgcert":
		return caPropSpec{CRPropCAXchgCert, PropTypeBinary, "CR_PROP_CAXCHGCERT"}, true
	case "caxchgcertchain":
		return caPropSpec{CRPropCAXchgCertChain, PropTypeBinary, "CR_PROP_CAXCHGCERTCHAIN"}, true
	case "basecrl":
		return caPropSpec{CRPropBaseCRL, PropTypeBinary, "CR_PROP_BASECRL"}, true
	case "deltacrl":
		return caPropSpec{CRPropDeltaCRL, PropTypeBinary, "CR_PROP_DELTACRL"}, true
	case "cacertstate":
		return caPropSpec{CRPropCACertState, PropTypeLong, "CR_PROP_CACERTSTATE"}, true
	case "crlstate":
		return caPropSpec{CRPropCRLState, PropTypeLong, "CR_PROP_CRLSTATE"}, true
	case "capropidmax":
		return caPropSpec{CRPropCAPropIDMax, PropTypeLong, "CR_PROP_CAPROPIDMAX"}, true
	case "dnsname":
		return caPropSpec{CRPropDNSName, PropTypeString, "CR_PROP_DNSNAME"}, true
	case "roleseparation":
		return caPropSpec{CRPropRoleSeparationEnabled, PropTypeLong, "CR_PROP_ROLESEPARATIONENABLED"}, true
	case "kracertusedcount":
		return caPropSpec{CRPropKRACertUsedCount, PropTypeLong, "CR_PROP_KRACERTUSEDCOUNT"}, true
	case "kracertcount":
		return caPropSpec{CRPropKRACertCount, PropTypeLong, "CR_PROP_KRACERTCOUNT"}, true
	case "advancedserver":
		return caPropSpec{CRPropAdvancedServer, PropTypeLong, "CR_PROP_ADVANCEDSERVER"}, true
	case "templates":
		return caPropSpec{CRPropTemplates, PropTypeString, "CR_PROP_TEMPLATES"}, true
	case "sanitizedshortname":
		return caPropSpec{CRPropSanitizedCAShortName, PropTypeString, "CR_PROP_SANITIZEDCASHORTNAME"}, true
	case "certcdpurls":
		return caPropSpec{CRPropCertCDPURLs, PropTypeString, "CR_PROP_CERTCDPURLS"}, true
	case "certaiaurls":
		return caPropSpec{CRPropCertAIAURLs, PropTypeString, "CR_PROP_CERTAIAURLS"}, true
	case "certaiaocspurls":
		return caPropSpec{CRPropCertAIAOCSPURLs, PropTypeString, "CR_PROP_CERTAIAOCSPURLS"}, true
	case "localename":
		return caPropSpec{CRPropLocaleName, PropTypeString, "CR_PROP_LOCALENAME"}, true
	case "subjecttemplates":
		return caPropSpec{CRPropSubjectTemplateOIDs, PropTypeString, "CR_PROP_SUBJECTTEMPLATE_OIDS"}, true
	default:
		return caPropSpec{}, false
	}
}

// ParseCAPropID parses a CA property name (e.g. "caname", "CR_PROP_DNSNAME") or numeric ID.
func ParseCAPropID(raw, typeOverride string) (int32, int32, string, error) {
	key := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(raw)), "cr_prop_")

	var id, typ int32
	var name string
	if spec, ok := lookupCAPropSpec(key); ok {
		id, typ, name = spec.id, spec.typ, spec.name
	} else {
		parsed, err := strconv.ParseInt(strings.TrimSpace(raw), 0, 32)
		if err != nil {
			return 0, 0, "", fmt.Errorf("unknown CA property %q (use a known name like caname/dnsname/templates or numeric ID)", raw)
		}
		id = int32(parsed)
		typ = PropTypeString
		name = fmt.Sprintf("0x%02x", id)
	}

	if typeOverride != "" {
		t, err := ParsePropType(typeOverride)
		if err != nil {
			return 0, 0, "", err
		}
		typ = t
	}
	return id, typ, name, nil
}

// ParsePropType parses a property type name or numeric code.
func ParsePropType(s string) (int32, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "long", "1":
		return PropTypeLong, nil
	case "date", "2":
		return PropTypeDate, nil
	case "binary", "3":
		return PropTypeBinary, nil
	case "string", "4":
		return PropTypeString, nil
	default:
		return 0, fmt.Errorf("unsupported property type %q (want long, date, binary, or string)", s)
	}
}

// ParseFChain parses a GetCACert fchain selector name or uint32.
func ParseFChain(raw string) (uint32, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "cert":
		return 0x00000000, nil
	case "chain", "filever":
		return 0x00000001, nil
	case "cainfo":
		return 0x00000002, nil
	case "productver":
		return 0x00000004, nil
	case "exitver":
		return 0x00000005, nil
	case "policyver":
		return 0x00000006, nil
	case "xchg":
		return 0x0000000F, nil
	}
	v, err := strconv.ParseUint(strings.TrimSpace(raw), 0, 32)
	if err != nil {
		return 0, fmt.Errorf("invalid fchain %q (use cert, chain, cainfo, xchg, or a uint32)", raw)
	}
	return uint32(v), nil
}

// DispositionName returns the symbolic CR_DISP_* name for a request disposition.
func DispositionName(d uint32) string {
	switch d {
	case CRDispIncomplete:
		return "CR_DISP_INCOMPLETE"
	case CRDispError:
		return "CR_DISP_ERROR"
	case CRDispDenied:
		return "CR_DISP_DENIED"
	case CRDispIssued:
		return "CR_DISP_ISSUED"
	case CRDispIssuedOutOfBand:
		return "CR_DISP_ISSUED_OUT_OF_BAND"
	case CRDispUnderSubmission:
		return "CR_DISP_UNDER_SUBMISSION"
	case CRDispRevoked:
		return "CR_DISP_REVOKED"
	default:
		return fmt.Sprintf("0x%08x", d)
	}
}

// PropTypeName returns the display name of a PROPTYPE_* constant.
func PropTypeName(t int32) string {
	switch t {
	case PropTypeLong:
		return "LONG"
	case PropTypeDate:
		return "DATE"
	case PropTypeBinary:
		return "BINARY"
	case PropTypeString:
		return "STRING"
	default:
		return fmt.Sprintf("0x%x", t)
	}
}

// FormatPropValue formats raw CA property bytes according to propType.
func FormatPropValue(propType int32, buf []byte) string {
	if len(buf) == 0 {
		return "<empty>"
	}
	switch propType {
	case PropTypeString:
		return decodeUTF16LEBytes(buf)
	case PropTypeLong:
		if len(buf) == 4 {
			raw := binary.LittleEndian.Uint32(buf)
			v := int32(raw) //nolint:gosec // PROPTYPE_LONG is a 32-bit signed/unsigned wire value displayed in both forms.
			return fmt.Sprintf("%d (0x%08x)", v, raw)
		}
		return fmt.Sprintf("%d bytes: %s", len(buf), hex.EncodeToString(buf))
	case PropTypeBinary:
		if cert, err := x509.ParseCertificate(buf); err == nil {
			return fmt.Sprintf("X.509 cert (%d bytes): subject=%q issuer=%q notAfter=%s",
				len(buf), cert.Subject.String(), cert.Issuer.String(), cert.NotAfter.UTC().Format("2006-01-02"))
		}
		return fmt.Sprintf("%d bytes (binary)", len(buf))
	default:
		return fmt.Sprintf("%d bytes", len(buf))
	}
}

// CATypeName returns the human-readable name for a CAINFO CAType value.
func CATypeName(t uint32) string {
	switch t {
	case 0:
		return "Enterprise Root CA"
	case 1:
		return "Enterprise Subordinate CA"
	case 3:
		return "Standalone Root CA"
	case 4:
		return "Standalone Subordinate CA"
	case 8:
		return "Unknown"
	default:
		return fmt.Sprintf("Unknown (%d)", t)
	}
}

// CACertStateName returns the human-readable name for a CA cert/CRL state byte.
func CACertStateName(state byte) string {
	switch state {
	case 0:
		return "Incomplete"
	case 1:
		return "Error"
	case 2:
		return "Revoked"
	case 3:
		return "Valid"
	case 4:
		return "Invalid"
	case 5:
		return "UnderSubmission"
	case 6:
		return "Expired"
	default:
		return fmt.Sprintf("0x%02x", state)
	}
}

// CRLPublishStatusName decodes a CA CRL publish status bitmask.
func CRLPublishStatusName(status uint32) string {
	bits := [12]struct {
		mask uint32
		name string
	}{
		{cpfBase, "Base"},
		{cpfDelta, "Delta"},
		{cpfComplete, "Complete"},
		{cpfShadow, "Shadow"},
		{cpfCAStoreError, "CAStoreError"},
		{cpfBadURL, "BadURL"},
		{cpfManual, "Manual"},
		{cpfSignatureError, "SignatureError"},
		{cpfLDAPError, "LDAPError"},
		{cpfFileError, "FileError"},
		{cpfFTPError, "FTPError"},
		{cpfHTTPError, "HTTPError"},
	}
	parts := make([]string, 0, len(bits))
	for _, b := range bits {
		if status&b.mask != 0 {
			parts = append(parts, b.name)
		}
	}
	if len(parts) == 0 {
		return fmt.Sprintf("0x%08x", status)
	}
	return strings.Join(parts, "|")
}

func decodeUTF16LEBytes(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	s, err := utf16le.Decode(b)
	if err != nil {
		return fmt.Sprintf("<utf16le decode error: %v>", err)
	}
	return strings.TrimRight(s, "\x00")
}

func encodeUTF16LEBlob(s string) (*wcce.CertTransportBlob, error) {
	if s == "" {
		return &wcce.CertTransportBlob{}, nil
	}
	b, err := utf16le.Encode(s + "\x00")
	if err != nil {
		return nil, fmt.Errorf("encode UTF-16LE blob: %w", err)
	}
	return &wcce.CertTransportBlob{
		Length: uint32(len(b)), //nolint:gosec // Encoded attribute string length fits comfortably in uint32.
		Buffer: b,
	}, nil
}

func readNullTerminatedUTF16LE(b []byte) string {
	end := len(b)
	for i := 0; i+1 < len(b); i += 2 {
		if b[i] == 0 && b[i+1] == 0 {
			end = i
			break
		}
	}
	s, err := utf16le.Decode(b[:end])
	if err != nil {
		return ""
	}
	return s
}
