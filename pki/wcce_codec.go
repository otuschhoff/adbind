package pki

import (
	"cmp"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	xunicode "golang.org/x/text/encoding/unicode"

	"github.com/otuschhoff/adbind/pki/internal/msrpc/dcom/wcce"
)

const (
	caInfoMinSize          = 40
	caTransPropEntrySize   = 12
	caTransPropTypeMask    = 0x0F
	caTransPropIndexedFlag = 0x10
	uint32ByteSize         = 4
	isoDateLayout          = "2006-01-02"
	maxCATemplatesPrealloc = 256
	maxCATemplates         = 4096
)

// MS-WCCE GetCACert fchain selector values (section 3.2.1.4.2.2).
const (
	fchainCert       uint32 = 0x00000000
	fchainChain      uint32 = 0x00000001
	fchainCAInfo     uint32 = 0x00000002
	fchainProductVer uint32 = 0x00000004
	fchainExitVer    uint32 = 0x00000005
	fchainPolicyVer  uint32 = 0x00000006
	fchainExchange   uint32 = 0x0000000F
)

// MS-WCCE CAINFO CAType values (section 2.2.2.3).
const (
	caTypeEnterpriseRoot uint32 = 0
	caTypeEnterpriseSub  uint32 = 1
	caTypeStandaloneRoot uint32 = 3
	caTypeStandaloneSub  uint32 = 4
	caTypeUnknown        uint32 = 8
)

// MS-WCCE CA certificate / CRL state byte values.
const (
	caStateIncomplete      byte = 0
	caStateError           byte = 1
	caStateRevoked         byte = 2
	caStateValid           byte = 3
	caStateInvalid         byte = 4
	caStateUnderSubmission byte = 5
	caStateExpired         byte = 6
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
		propType := int32(rawType & caTransPropTypeMask)
		indexed := rawType&caTransPropIndexedFlag != 0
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

// ParseCATemplates parses the MS-WCCE CR_PROP_TEMPLATES alternating "Name\nOID\n"
// format, capped at 4,096 entries against untrusted CA wire responses.
func ParseCATemplates(raw string) []CATemplate {
	raw = strings.TrimRight(raw, "\r\n")
	if raw == "" {
		return nil
	}
	out := make([]CATemplate, 0, min(strings.Count(raw, "\n")/2+1, maxCATemplatesPrealloc))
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
			if len(out) >= maxCATemplates {
				break
			}
		}
	}
	if hasName && pendingName != "" && len(out) < maxCATemplates {
		out = append(out, CATemplate{Name: pendingName})
	}
	slices.SortFunc(out, func(a, b CATemplate) int {
		if c := compareFold(a.Name, b.Name); c != 0 {
			return c
		}
		return cmp.Compare(a.OID, b.OID)
	})
	return out
}

// compareFold compares a and b case-insensitively without heap allocations.
func compareFold(a, b string) int {
	for a != "" && b != "" {
		ra, sa := utf8.DecodeRuneInString(a)
		rb, sb := utf8.DecodeRuneInString(b)
		if c := cmp.Compare(unicode.ToLower(ra), unicode.ToLower(rb)); c != 0 {
			return c
		}
		a, b = a[sa:], b[sb:]
	}
	return cmp.Compare(len(a), len(b))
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
		return fchainCert, nil
	case "chain", "filever":
		return fchainChain, nil
	case "cainfo":
		return fchainCAInfo, nil
	case "productver":
		return fchainProductVer, nil
	case "exitver":
		return fchainExitVer, nil
	case "policyver":
		return fchainPolicyVer, nil
	case "xchg":
		return fchainExchange, nil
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
		return emptyValueLabel
	}
	switch propType {
	case PropTypeString:
		return decodeUTF16LEBytes(buf)
	case PropTypeLong:
		if len(buf) == uint32ByteSize {
			raw := binary.LittleEndian.Uint32(buf)
			v := int32(raw) //nolint:gosec // PROPTYPE_LONG is a 32-bit signed/unsigned wire value displayed in both forms.
			return fmt.Sprintf("%d (0x%08x)", v, raw)
		}
		return fmt.Sprintf("%d bytes: %s", len(buf), hex.EncodeToString(buf))
	case PropTypeBinary:
		if cert, err := x509.ParseCertificate(buf); err == nil {
			return fmt.Sprintf("X.509 cert (%d bytes): subject=%q issuer=%q notAfter=%s",
				len(buf), cert.Subject.String(), cert.Issuer.String(), cert.NotAfter.UTC().Format(isoDateLayout))
		}
		return fmt.Sprintf("%d bytes (binary)", len(buf))
	default:
		return fmt.Sprintf("%d bytes", len(buf))
	}
}

// CATypeName returns the human-readable name for a CAINFO CAType value.
func CATypeName(t uint32) string {
	switch t {
	case caTypeEnterpriseRoot:
		return "Enterprise Root CA"
	case caTypeEnterpriseSub:
		return "Enterprise Subordinate CA"
	case caTypeStandaloneRoot:
		return "Standalone Root CA"
	case caTypeStandaloneSub:
		return "Standalone Subordinate CA"
	case caTypeUnknown:
		return "Unknown"
	default:
		return fmt.Sprintf("Unknown (%d)", t)
	}
}

// CACertStateName returns the human-readable name for a CA cert/CRL state byte.
func CACertStateName(state byte) string {
	switch state {
	case caStateIncomplete:
		return "Incomplete"
	case caStateError:
		return "Error"
	case caStateRevoked:
		return "Revoked"
	case caStateValid:
		return "Valid"
	case caStateInvalid:
		return "Invalid"
	case caStateUnderSubmission:
		return "UnderSubmission"
	case caStateExpired:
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

func encodeUTF16LE(s string) ([]byte, error) {
	b, err := xunicode.UTF16(xunicode.LittleEndian, xunicode.IgnoreBOM).NewEncoder().Bytes([]byte(s))
	if err != nil {
		return nil, fmt.Errorf("encode UTF-16LE: %w", err)
	}
	return b, nil
}

func decodeUTF16LEBytes(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	out, err := xunicode.UTF16(xunicode.LittleEndian, xunicode.IgnoreBOM).NewDecoder().Bytes(b)
	if err != nil {
		return ""
	}
	return strings.TrimRight(string(out), "\x00")
}

func encodeUTF16LEBlob(s string) (*wcce.CertTransportBlob, error) {
	if s == "" {
		return &wcce.CertTransportBlob{}, nil
	}
	b, err := encodeUTF16LE(s + "\x00")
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
	return decodeUTF16LEBytes(b[:end])
}
