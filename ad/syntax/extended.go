package syntax

import (
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	shortBinaryHexLimit = 32
	int32BitSize        = 32
)

// GroupCategoryLabel returns "SECURITY" when GroupTypeSecurityEnabled is set
// in groupType and "DISTRIBUTION" otherwise.
func GroupCategoryLabel(groupType uint32) string {
	if groupType&GroupTypeSecurityEnabled != 0 {
		return "SECURITY"
	}
	return "DISTRIBUTION"
}

// DecodeGroupTypeLabels decodes groupType scope bits (BUILTIN_LOCAL, GLOBAL,
// DOMAIN_LOCAL, UNIVERSAL, APP_BASIC, APP_QUERY) plus [GroupCategoryLabel]
// ("SECURITY" or "DISTRIBUTION").
func DecodeGroupTypeLabels(mask uint32) []string {
	table := [...]FlagDef{
		{GroupTypeBuiltinLocal, "BUILTIN_LOCAL"},
		{GroupTypeAccountGlobal, "GLOBAL"},
		{GroupTypeResourceLocal, "DOMAIN_LOCAL"},
		{GroupTypeUniversal, "UNIVERSAL"},
		{GroupTypeAppBasic, "APP_BASIC"},
		{GroupTypeAppQuery, "APP_QUERY"},
	}
	labels := DecodeFlags(mask, table[:])
	labels = append(labels, GroupCategoryLabel(mask))
	return labels
}

// LookupSAMAccountType maps known sAMAccountType constants to their canonical
// names, returning ("", false) for unrecognized values.
func LookupSAMAccountType(value uint32) (string, bool) {
	switch value {
	case SAMDomainObject:
		return "SAM_DOMAIN_OBJECT", true
	case SAMGroupObject:
		return "SAM_GROUP_OBJECT", true
	case SAMNonSecurityGroupObj:
		return "SAM_NON_SECURITY_GROUP_OBJECT", true
	case SAMAliasObject:
		return "SAM_ALIAS_OBJECT", true
	case SAMNonSecurityAliasObj:
		return "SAM_NON_SECURITY_ALIAS_OBJECT", true
	case SAMUserObject:
		return "SAM_USER_OBJECT", true
	case SAMMachineAccount:
		return "SAM_MACHINE_ACCOUNT", true
	case SAMTrustAccount:
		return "SAM_TRUST_ACCOUNT", true
	case SAMAppBasicGroup:
		return "SAM_APP_BASIC_GROUP", true
	case SAMAppQueryGroup:
		return "SAM_APP_QUERY_GROUP", true
	default:
		return "", false
	}
}

// FormatFlagsWithRemainder formats mask using table, appending a hex remainder
// ("0x...") whenever mask contains bits not covered by table.
func FormatFlagsWithRemainder(mask uint32, table []FlagDef) string {
	names := DecodeFlags(mask, table)
	var known uint32
	for _, entry := range table {
		known |= entry.Bit
	}
	if rem := mask &^ known; rem != 0 {
		names = append(names, fmt.Sprintf("0x%x", rem))
	}
	if len(names) == 0 {
		return fmt.Sprintf("0x%08x", mask)
	}
	return fmt.Sprintf("0x%08x (%s)", mask, strings.Join(names, "|"))
}

// FormatGroupType formats an Active Directory groupType bitmask with explicit
// SECURITY_ENABLED vs DISTRIBUTION labeling, scope flags, and any unknown bit
// remainder in hex.
func FormatGroupType(mask uint32) string {
	table := [...]FlagDef{
		{GroupTypeBuiltinLocal, "BUILTIN_LOCAL_GROUP"},
		{GroupTypeAccountGlobal, "ACCOUNT_GROUP"},
		{GroupTypeResourceLocal, "RESOURCE_GROUP"},
		{GroupTypeUniversal, "UNIVERSAL_GROUP"},
		{GroupTypeAppBasic, "APP_BASIC_GROUP"},
		{GroupTypeAppQuery, "APP_QUERY_GROUP"},
		{GroupTypeSecurityEnabled, "SECURITY_ENABLED"},
	}
	names := DecodeFlags(mask, table[:])
	if mask&GroupTypeSecurityEnabled == 0 {
		names = append(names, "DISTRIBUTION")
	}
	var known uint32
	for _, entry := range table {
		known |= entry.Bit
	}
	if rem := mask &^ known; rem != 0 {
		names = append(names, fmt.Sprintf("0x%x", rem))
	}
	return fmt.Sprintf("0x%08x (%s)", mask, strings.Join(names, "|"))
}

// FormatSystemFlags formats an Active Directory systemFlags bitmask with known
// flag names and a hex remainder ("0x...") for any unknown bits.
func FormatSystemFlags(mask uint32) string {
	table := [...]FlagDef{
		{SystemFlagCRNTDSNC, "CR_NTDS_NC"},
		{SystemFlagCRNTDSDomain, "CR_NTDS_DOMAIN"},
		{SystemFlagAttrIsConstructed, "ATTR_IS_CONSTRUCTED"},
		{SystemFlagDomainDisallowMov, "DOMAIN_DISALLOW_MOVE"},
		{SystemFlagDomainDisallowRen, "DOMAIN_DISALLOW_RENAME"},
		{SystemFlagConfigAllowMove, "CONFIG_ALLOW_MOVE"},
		{SystemFlagConfigAllowRename, "CONFIG_ALLOW_RENAME"},
		{SystemFlagDisallowDelete, "DISALLOW_DELETE"},
	}
	return FormatFlagsWithRemainder(mask, table[:])
}

// DecodeCountryCode maps an ISO 3166-1 numeric countryCode value (as stored on
// AD user/contact objects) to its English country/territory name.
func DecodeCountryCode(code uint32) (string, bool) {
	name, ok := iso3166CountryNames()[code]
	return name, ok
}

func iso3166CountryNames() map[uint32]string {
	return map[uint32]string{
		0:   "Unspecified",
		4:   "Afghanistan",
		8:   "Albania",
		12:  "Algeria",
		32:  "Argentina",
		36:  "Australia",
		40:  "Austria",
		56:  "Belgium",
		76:  "Brazil",
		100: "Bulgaria",
		124: "Canada",
		152: "Chile",
		156: "China",
		170: "Colombia",
		191: "Croatia",
		196: "Cyprus",
		203: "Czechia",
		208: "Denmark",
		233: "Estonia",
		246: "Finland",
		250: "France",
		276: "Germany",
		300: "Greece",
		344: "Hong Kong",
		348: "Hungary",
		352: "Iceland",
		356: "India",
		360: "Indonesia",
		372: "Ireland",
		376: "Israel",
		380: "Italy",
		392: "Japan",
		410: "South Korea",
		428: "Latvia",
		440: "Lithuania",
		442: "Luxembourg",
		458: "Malaysia",
		470: "Malta",
		484: "Mexico",
		528: "Netherlands",
		554: "New Zealand",
		578: "Norway",
		608: "Philippines",
		616: "Poland",
		620: "Portugal",
		642: "Romania",
		643: "Russia",
		682: "Saudi Arabia",
		702: "Singapore",
		703: "Slovakia",
		705: "Slovenia",
		710: "South Africa",
		724: "Spain",
		752: "Sweden",
		756: "Switzerland",
		158: "Taiwan",
		764: "Thailand",
		792: "Turkey",
		804: "Ukraine",
		784: "United Arab Emirates",
		826: "United Kingdom",
		840: "United States",
		704: "Vietnam",
	}
}

// DecodeRecipientDisplayType maps an Exchange msExchRecipientDisplayType signed
// 32-bit integer to its canonical display type name.
func DecodeRecipientDisplayType(value int32) (string, bool) {
	switch value {
	case 0x00000000:
		return "MailboxUser", true
	case 0x00000001:
		return "DistributionGroup", true
	case 0x00000002:
		return "PublicFolder", true
	case 0x00000003:
		return "DynamicDistributionGroup", true
	case 0x00000004:
		return "Organization", true
	case 0x00000005:
		return "PrivateDistributionList", true
	case 0x00000006:
		return "RemoteMailUser", true
	case 0x00000007:
		return "ConferenceRoomMailbox", true
	case 0x00000008:
		return "EquipmentMailbox", true
	case 0x0000000A:
		return "ArbitrationMailbox", true
	case 0x0000000B:
		return "MailboxPlan", true
	case 0x0000000C:
		return "LinkedUser", true
	case 0x0000000F:
		return "RoomList", true
	case 0x00000014:
		return "DiscoveryMailbox", true
	case 0x40000000:
		return "ACLableMailboxUser", true
	case 0x40000001:
		return "ACLableSecurityDistributionGroup", true
	case -2147483642: // 0x80000006
		return "SyncedMailboxUser", true
	case -2147483641: // 0x80000007
		return "SyncedConferenceRoomMailbox", true
	case -2147483640: // 0x80000008
		return "SyncedEquipmentMailbox", true
	case -2147483638: // 0x8000000A
		return "SyncedUSGasContact", true
	case -2147483637: // 0x8000000B
		return "SyncedUDGasContact", true
	case -1073741818: // 0xC0000006
		return "ACLableSyncedMailboxUser", true
	case -1073741817: // 0xC0000007
		return "ACLableSyncedConferenceRoomMailbox", true
	case -1073741816: // 0xC0000008
		return "ACLableSyncedEquipmentMailbox", true
	case -1073741814: // 0xC000000A
		return "ACLableSyncedUSGasContact", true
	case -1073741813: // 0xC000000B
		return "ACLableSyncedUDGasContact", true
	default:
		return "", false
	}
}

// DecodeTextMessagingState formats an Exchange msExchTextMessagingState value.
func DecodeTextMessagingState(value int64) string {
	const (
		textMsgHighShift   = 16
		textMsgLowMask     = 0xffff
		textMsgDisabledVal = 302120705
		textMsgEnabledVal  = 16842751
	)
	switch value {
	case 0:
		return "0 (none)"
	case textMsgDisabledVal:
		return fmt.Sprintf("%d (SMS disabled)", value)
	case textMsgEnabledVal:
		return fmt.Sprintf("%d (SMS enabled)", value)
	default:
		return fmt.Sprintf("%d (0x%x, hi=%d lo=%d)", value, uint64(value), value>>textMsgHighShift, value&textMsgLowMask) //nolint:gosec // Diagnostic hex formatting.
	}
}

// FormatRawBytes formats raw LDAP attribute bytes for safe display:
//   - Valid printable UTF-8 (no control characters other than tab) is returned as-is.
//   - Short binary values (<= 32 bytes) are formatted as "0x<lowercase hex>".
//   - Larger binary values are summarized as "<binary: N bytes>".
func FormatRawBytes(raw []byte) string {
	if len(raw) == 0 {
		return ""
	}
	if isPrintableUTF8(raw) {
		return string(raw)
	}
	if len(raw) <= shortBinaryHexLimit {
		return "0x" + hex.EncodeToString(raw)
	}
	return fmt.Sprintf("<binary: %d bytes>", len(raw))
}

func isPrintableUTF8(raw []byte) bool {
	if !utf8.Valid(raw) {
		return false
	}
	for len(raw) > 0 {
		r, size := utf8.DecodeRune(raw)
		if r != '\t' && (unicode.IsControl(r) || !unicode.IsPrint(r)) {
			return false
		}
		raw = raw[size:]
	}
	return true
}

func formatCountryCodeAttr(raw []byte) (string, bool) {
	v, ok := parseADUint32(raw)
	if !ok {
		return "", false
	}
	if name, known := DecodeCountryCode(v); known {
		return fmt.Sprintf("%d (%s)", v, name), true
	}
	return strconv.FormatUint(uint64(v), decimalBase), true
}

func formatRecipientDisplayTypeAttr(raw []byte) (string, bool) {
	v, err := strconv.ParseInt(strings.TrimSpace(string(raw)), decimalBase, int32BitSize)
	if err != nil {
		return "", false
	}
	i32 := int32(v)
	if name, ok := DecodeRecipientDisplayType(i32); ok {
		return fmt.Sprintf("%d (%s)", i32, name), true
	}
	return fmt.Sprintf("%d (0x%08x)", i32, uint32(i32)), true //nolint:gosec // Intentional hex representation of signed 32-bit Exchange enum.
}

func formatTextMessagingStateAttr(raw []byte) (string, bool) {
	v, err := strconv.ParseInt(strings.TrimSpace(string(raw)), decimalBase, int64BitSize)
	if err != nil {
		return "", false
	}
	return DecodeTextMessagingState(v), true
}
