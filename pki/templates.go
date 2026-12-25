package pki

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"

	"github.com/otuschhoff/adbind/ad/adclient"
	"github.com/otuschhoff/adbind/ad/directory"
	"github.com/otuschhoff/adbind/ad/schema"
)

// ADCS pKICertificateTemplate LDAP attribute names not in ad/schema.
const (
	attrDescription       = "description"
	attrRevision          = "revision"
	attrTemplateOID       = "msPKI-Cert-Template-OID"
	attrTemplateSchemaVer = "msPKI-Template-Schema-Version"
	attrTemplateMinorRev  = "msPKI-Template-Minor-Revision"
	attrMinimalKeySize    = "msPKI-Minimal-Key-Size"
	attrCertNameFlag      = "msPKI-Certificate-Name-Flag"
	attrEnrollmentFlag    = "msPKI-Enrollment-Flag"
	attrPrivateKeyFlag    = "msPKI-Private-Key-Flag"
	attrExpirationPeriod  = "pKIExpirationPeriod"
	attrOverlapPeriod     = "pKIOverlapPeriod"
	attrExtendedKeyUsage  = "pKIExtendedKeyUsage"
	objectClassCertTmpl   = "pKICertificateTemplate"
)

// MS-CRTD general flags (flags attribute, section 2.26).
const (
	ctFlagMachine   int32 = 0x00000040
	ctFlagIsCA      int32 = 0x00000080
	ctFlagIsCrossCA int32 = 0x00000800
)

// MS-CRTD subject name flags (msPKI-Certificate-Name-Flag).
const (
	ctFlagEnrolleeSuppliesSubject    int32 = 0x00000001
	ctFlagEnrolleeSuppliesSubjectAlt int32 = 0x00010000
)

// MS-CRTD enrollment flags (msPKI-Enrollment-Flag).
const (
	ctFlagPendAllRequests int32 = 0x00000002
	ctFlagAutoEnrollment  int32 = 0x00000020
)

// MS-CRTD private key flags (msPKI-Private-Key-Flag).
const (
	ctFlagRequireKeyArchival int32 = 0x00000001
	ctFlagExportableKey      int32 = 0x00000010
)

func knownEKUName(oid string) (string, bool) {
	switch oid {
	case "1.3.6.1.5.5.7.3.1":
		return "ServerAuth", true
	case "1.3.6.1.5.5.7.3.2":
		return "ClientAuth", true
	case "1.3.6.1.5.5.7.3.3":
		return "CodeSigning", true
	case "1.3.6.1.5.5.7.3.4":
		return "EmailProtection", true
	case "1.3.6.1.5.5.7.3.5":
		return "IPSecEndSystem", true
	case "1.3.6.1.5.5.7.3.6":
		return "IPSecTunnel", true
	case "1.3.6.1.5.5.7.3.7":
		return "IPSecUser", true
	case "1.3.6.1.5.5.7.3.8":
		return "Timestamping", true
	case "1.3.6.1.5.5.7.3.9":
		return "OCSPSigning", true
	case "1.3.6.1.5.2.3.5":
		return "KDCAuth", true
	case "1.3.6.1.4.1.311.10.3.1":
		return "CTLSigning", true
	case "1.3.6.1.4.1.311.10.3.4":
		return "EFS", true
	case "1.3.6.1.4.1.311.10.3.4.1":
		return "EFSRecovery", true
	case "1.3.6.1.4.1.311.20.2.1":
		return "EnrollAgent", true
	case "1.3.6.1.4.1.311.20.2.2":
		return "SmartcardLogon", true
	case "1.3.6.1.4.1.311.21.5":
		return "KeyRecovery", true
	case "1.3.6.1.4.1.311.21.6":
		return "KeyRecoveryAgent", true
	case "1.3.6.1.4.1.311.21.19":
		return "DirEmailRepl", true
	case "1.3.6.1.4.1.311.54.1.2":
		return "RemoteDesktop", true
	case "2.5.29.37.0":
		return "AnyPurpose", true
	default:
		return "", false
	}
}

// ADTemplateInfo holds decoded metadata from an AD pKICertificateTemplate object.
type ADTemplateInfo struct {
	CN            string
	DisplayName   string
	Description   string
	OID           string
	Type          string
	SchemaVersion int32
	Revision      int32
	MinorRevision int32
	Validity      string
	Renewal       string
	MinKeySize    int32
	EKUs          []string
	Notes         []string
	HasSupplySubj bool
}

// adTemplateAttributes lists the LDAP attributes fetched for each
// pKICertificateTemplate object in AD.
//
//nolint:gochecknoglobals // Read-only LDAP attribute list shared across FetchADTemplates calls.
var adTemplateAttributes = []string{
	schema.AttrCN,
	schema.AttrDisplayName,
	attrDescription,
	schema.AttrFlags,
	attrRevision,
	attrTemplateOID,
	attrTemplateSchemaVer,
	attrTemplateMinorRev,
	attrMinimalKeySize,
	attrCertNameFlag,
	attrEnrollmentFlag,
	attrPrivateKeyFlag,
	attrExpirationPeriod,
	attrOverlapPeriod,
	attrExtendedKeyUsage,
}

// FetchADTemplates queries Active Directory's Certificate Templates container
// and returns maps indexed by lowercased CN and by OID.
func FetchADTemplates(ctx context.Context, adCli *adclient.Client) (map[string]ADTemplateInfo, map[string]ADTemplateInfo, error) {
	if adCli == nil {
		return nil, nil, errors.New("AD client is required")
	}
	ctx = safeContext(ctx)
	if err := ctx.Err(); err != nil {
		return nil, nil, fmt.Errorf("fetch AD templates canceled: %w", err)
	}
	root, err := directory.ReadRootDSE(ctx, adCli)
	if err != nil {
		return nil, nil, fmt.Errorf("read RootDSE: %w", err)
	}
	if root.ConfigurationNamingContext == "" {
		return nil, nil, errors.New("RootDSE missing configurationNamingContext")
	}

	baseDN := "CN=Certificate Templates,CN=Public Key Services,CN=Services," + root.ConfigurationNamingContext
	entries, err := adCli.Query(ctx, adclient.SearchRequest{
		BaseDN:       baseDN,
		Scope:        adclient.ScopeSingleLevel,
		DerefAliases: adclient.NeverDerefAliases,
		Filter:       directory.FilterEquals(schema.AttrObjectClass, objectClassCertTmpl),
		Attributes:   adTemplateAttributes,
	})
	if err != nil {
		return nil, nil, fmt.Errorf("search certificate templates: %w", err)
	}

	byName := make(map[string]ADTemplateInfo, len(entries))
	byOID := make(map[string]ADTemplateInfo, len(entries))
	for _, entry := range entries {
		info := DecodeADTemplate(entry)
		if info.CN != "" {
			byName[strings.ToLower(info.CN)] = info
		}
		if info.OID != "" {
			byOID[info.OID] = info
		}
	}
	return byName, byOID, nil
}

// LookupADTemplate matches a CA-published template against AD template maps.
func LookupADTemplate(tmpl CATemplate, byName, byOID map[string]ADTemplateInfo) (ADTemplateInfo, bool) {
	if byName != nil {
		if info, ok := byName[strings.ToLower(tmpl.Name)]; ok {
			return info, true
		}
	}
	if byOID != nil && tmpl.OID != "" {
		if info, ok := byOID[tmpl.OID]; ok {
			return info, true
		}
	}
	return ADTemplateInfo{}, false
}

// DecodeADTemplate decodes a pKICertificateTemplate LDAP entry into ADTemplateInfo.
func DecodeADTemplate(entry adclient.Entry) ADTemplateInfo {
	var info ADTemplateInfo
	var generalFlags, nameFlags, enrollFlags, keyFlags int32
	var hasGeneralFlags bool

	for _, attr := range entry.Attributes {
		if len(attr.Values) == 0 {
			continue
		}
		applyTemplateAttr(&info, attr.Name, attr.Values, &generalFlags, &hasGeneralFlags, &nameFlags, &enrollFlags, &keyFlags)
	}

	if hasGeneralFlags {
		info.Type = FormatTemplateType(generalFlags)
	}
	info.Notes, info.HasSupplySubj = extractTemplateNotes(nameFlags, enrollFlags, keyFlags)
	return info
}

func applyTemplateAttr(
	info *ADTemplateInfo,
	attrName string,
	values [][]byte,
	generalFlags *int32,
	hasGeneralFlags *bool,
	nameFlags, enrollFlags, keyFlags *int32,
) {
	switch {
	case strings.EqualFold(attrName, schema.AttrCN):
		info.CN = string(values[0])
	case strings.EqualFold(attrName, schema.AttrDisplayName):
		info.DisplayName = string(values[0])
	case strings.EqualFold(attrName, attrDescription):
		info.Description = string(values[0])
	case strings.EqualFold(attrName, attrTemplateOID):
		info.OID = string(values[0])
	case strings.EqualFold(attrName, schema.AttrFlags):
		*generalFlags = parseAttrInt32(values[0])
		*hasGeneralFlags = true
	case strings.EqualFold(attrName, attrRevision):
		info.Revision = parseAttrInt32(values[0])
	case strings.EqualFold(attrName, attrTemplateSchemaVer):
		info.SchemaVersion = parseAttrInt32(values[0])
	case strings.EqualFold(attrName, attrTemplateMinorRev):
		info.MinorRevision = parseAttrInt32(values[0])
	case strings.EqualFold(attrName, attrMinimalKeySize):
		info.MinKeySize = parseAttrInt32(values[0])
	case strings.EqualFold(attrName, attrCertNameFlag):
		*nameFlags = parseAttrInt32(values[0])
	case strings.EqualFold(attrName, attrEnrollmentFlag):
		*enrollFlags = parseAttrInt32(values[0])
	case strings.EqualFold(attrName, attrPrivateKeyFlag):
		*keyFlags = parseAttrInt32(values[0])
	case strings.EqualFold(attrName, attrExpirationPeriod):
		info.Validity = DecodeADInterval(values[0])
	case strings.EqualFold(attrName, attrOverlapPeriod):
		info.Renewal = DecodeADInterval(values[0])
	case strings.EqualFold(attrName, attrExtendedKeyUsage):
		info.EKUs = appendTemplateEKUs(info.EKUs, values)
	}
}

func appendTemplateEKUs(ekus []string, values [][]byte) []string {
	for _, raw := range values {
		oid := strings.TrimSpace(string(raw))
		if oid == "" {
			continue
		}
		if label, ok := knownEKUName(oid); ok {
			ekus = append(ekus, label)
		} else {
			ekus = append(ekus, oid)
		}
	}
	return ekus
}

func parseAttrInt32(b []byte) int32 {
	s := strings.TrimSpace(string(b))
	if v, err := strconv.ParseInt(s, 10, 32); err == nil {
		return int32(v)
	}
	// AD flag/version attributes are 32-bit integers sometimes stored as unsigned decimal.
	if u, err := strconv.ParseUint(s, 10, 32); err == nil {
		if u <= math.MaxInt32 {
			return int32(u)
		}
		return int32(int64(u) - (1 << 32))
	}
	return 0
}

// FormatTemplateType returns a human-readable template type from MS-CRTD general flags.
func FormatTemplateType(generalFlags int32) string {
	switch {
	case generalFlags&ctFlagIsCrossCA != 0:
		return "CrossCA"
	case generalFlags&ctFlagIsCA != 0:
		return "CA"
	case generalFlags&ctFlagMachine != 0:
		return "Machine"
	default:
		return "User"
	}
}

// FormatTemplateVersion formats schema version and major/minor revision.
func FormatTemplateVersion(schemaVer, rev, minorRev int32) string {
	if schemaVer <= 0 && rev <= 0 {
		return ""
	}
	if rev > 0 {
		return fmt.Sprintf("v%d (%d.%d)", schemaVer, rev, minorRev)
	}
	return fmt.Sprintf("v%d", schemaVer)
}

func extractTemplateNotes(nameFlags, enrollFlags, keyFlags int32) ([]string, bool) {
	notes := make([]string, 0, 5)
	supplySubj := nameFlags&(ctFlagEnrolleeSuppliesSubject|ctFlagEnrolleeSuppliesSubjectAlt) != 0
	if supplySubj {
		notes = append(notes, "EnrolleeSuppliesSubject")
	}
	if enrollFlags&ctFlagPendAllRequests != 0 {
		notes = append(notes, "ManagerApproval")
	}
	if enrollFlags&ctFlagAutoEnrollment != 0 {
		notes = append(notes, "AutoEnroll")
	}
	if keyFlags&ctFlagExportableKey != 0 {
		notes = append(notes, "ExportableKey")
	}
	if keyFlags&ctFlagRequireKeyArchival != 0 {
		notes = append(notes, "KeyArchival")
	}
	return notes, supplySubj
}

// DecodeADInterval decodes an MS-CRTD 8-byte little-endian negative FILETIME
// duration (100ns ticks) into a compact human-readable string such as "2y", "6w", or "90d".
func DecodeADInterval(b []byte) string {
	if len(b) != 8 {
		return ""
	}
	raw := binary.LittleEndian.Uint64(b)
	if raw == 0 {
		return ""
	}
	// MS-CRTD intervals are signed 64-bit little-endian two's-complement FILETIME
	// ticks. Compute the unsigned two's-complement magnitude directly in uint64
	// so math.MinInt64 (0x8000000000000000) never overflows signed negation.
	absTicks := raw
	if raw&(1<<63) != 0 {
		absTicks = ^raw + 1
	}
	const ticksPerSecond uint64 = 10_000_000
	return FormatCompactDuration(absTicks / ticksPerSecond)
}

// FormatCompactDuration formats a duration in seconds as a compact string
// such as "2y", "6mo", "6w", "90d", "12h", or Go duration syntax.
func FormatCompactDuration(secs uint64) string {
	const (
		secHour        = 3600
		secDay         = 24 * secHour
		secWeek        = 7 * secDay
		secMonth       = 30 * secDay
		secYear        = 365 * secDay
		maxDurationSec = uint64(math.MaxInt64 / int64(time.Second))
	)
	switch {
	case secs == 0:
		return "0s"
	case secs%secYear == 0:
		return fmt.Sprintf("%dy", secs/secYear)
	case secs%secMonth == 0 && secs >= secMonth:
		return fmt.Sprintf("%dmo", secs/secMonth)
	case secs%secWeek == 0 && secs >= secWeek:
		return fmt.Sprintf("%dw", secs/secWeek)
	case secs%secDay == 0 && secs >= secDay:
		return fmt.Sprintf("%dd", secs/secDay)
	case secs%secHour == 0 && secs >= secHour:
		return fmt.Sprintf("%dh", secs/secHour)
	case secs > maxDurationSec:
		// Guard against int64 nanosecond overflow in time.Duration (~292 years).
		return fmt.Sprintf("%ds", secs)
	default:
		return (time.Duration(secs) * time.Second).String()
	}
}
