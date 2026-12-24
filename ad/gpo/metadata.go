package gpo

import (
	"cmp"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"unicode"

	adldap "github.com/otuschhoff/adbind/ad/ldap"
)

const (
	guidPlainLen     = 36
	guidBracedLen    = 38
	versionBitHalf   = 16
	versionLowMask   = 0xFFFF
	decimalBase      = 10
	uint32BitSize    = 32
	gpLinkLDAPPrefix = "[LDAP://"
)

// NormalizeGUID validates raw as a UUID (with or without enclosing braces) and
// returns its canonical uppercase braced form "{XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX}".
func NormalizeGUID(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if len(trimmed) == guidBracedLen && trimmed[0] == '{' && trimmed[len(trimmed)-1] == '}' {
		trimmed = trimmed[1 : len(trimmed)-1]
	}
	if len(trimmed) != guidPlainLen || !isUUIDLayout(trimmed) {
		return "", fmt.Errorf("%w: %q", ErrInvalidGUID, raw)
	}
	return "{" + strings.ToUpper(trimmed) + "}", nil
}

func isUUIDLayout(s string) bool {
	for i := range len(s) {
		ch := s[i]
		// Standard UUID dash positions: 8-4-4-4-12.
		if i == 8 || i == 13 || i == 18 || i == 23 {
			if ch != '-' {
				return false
			}
			continue
		}
		if (ch < '0' || ch > '9') && (ch < 'a' || ch > 'f') && (ch < 'A' || ch > 'F') {
			return false
		}
	}
	return true
}

// ExtractGUIDFromDN returns the uppercase braced GPO GUID from a
// groupPolicyContainer DN such as "CN={31B2F340-...},CN=Policies,CN=System,DC=...".
func ExtractGUIDFromDN(dn string) string {
	if parsed, err := adldap.ParseDN(dn); err == nil {
		if rdns := parsed.RDNs(); len(rdns) > 0 && len(rdns[0].Attributes) > 0 {
			return strings.ToUpper(strings.TrimSpace(rdns[0].Attributes[0].Value))
		}
	}
	start := strings.IndexByte(dn, '{')
	if start < 0 {
		return strings.ToUpper(strings.TrimSpace(dn))
	}
	end := strings.IndexByte(dn[start:], '}')
	if end < 0 {
		return strings.ToUpper(strings.TrimSpace(dn))
	}
	return strings.ToUpper(dn[start : start+end+1])
}

// ExtensionName returns the human-readable name for a well-known Group Policy
// Client-Side Extension (CSE) GUID, or "" if the GUID is not recognized.
func ExtensionName(guid string) string {
	normalized, err := NormalizeGUID(guid)
	if err != nil {
		return ""
	}
	return lookupExtensionName(normalized)
}

// ParseExtensionNames decodes an LDAP gPCMachineExtensionNames or
// gPCUserExtensionNames string ("[{CSE-GUID}{Tool-GUID}][...]") into unique,
// name-sorted [Extension] entries.
func ParseExtensionNames(raw string) []Extension {
	if raw == "" {
		return nil
	}
	var items []Extension
	var seen map[string]struct{}

	for i := range len(raw) {
		if raw[i] != '[' || i+1 >= len(raw) || raw[i+1] != '{' {
			continue
		}
		end := strings.IndexByte(raw[i+2:], '}')
		if end < 0 {
			break
		}
		guid, err := NormalizeGUID(raw[i+1 : i+2+end+1])
		if err != nil {
			continue
		}
		if seen == nil {
			seen = make(map[string]struct{}, 4)
		}
		if _, exists := seen[guid]; exists {
			continue
		}
		seen[guid] = struct{}{}
		name := lookupExtensionName(guid)
		if name == "" {
			name = guid
		}
		items = append(items, Extension{GUID: guid, Name: name})
	}

	slices.SortFunc(items, func(a, b Extension) int {
		return cmp.Or(cmp.Compare(a.Name, b.Name), cmp.Compare(a.GUID, b.GUID))
	})
	return items
}

// StatusFromFlags converts an AD GPO flags integer into its human-readable status.
func StatusFromFlags(flags uint32) string {
	switch flags {
	case FlagsUserDisabled:
		return "User Settings Disabled"
	case FlagsComputerDisabled:
		return "Computer Settings Disabled"
	case FlagsAllDisabled:
		return "All Settings Disabled"
	default:
		return "Enabled"
	}
}

// ParseStatusFromFlags parses a decimal flags attribute string and returns its
// human-readable GPO status (defaulting to "Enabled" when empty or invalid).
func ParseStatusFromFlags(raw string) string {
	val, err := strconv.ParseUint(strings.TrimSpace(raw), decimalBase, uint32BitSize)
	if err != nil {
		return "Enabled"
	}
	return StatusFromFlags(uint32(val))
}

// SplitVersion unpacks an AD GPO versionNumber into its 16-bit user (upper)
// and computer (lower) halves.
func SplitVersion(version uint32) (uint16, uint16) {
	return uint16(version >> versionBitHalf), uint16(version & versionLowMask)
}

// CombineVersion packs 16-bit user and computer GPO version counters into a
// single 32-bit LDAP versionNumber.
func CombineVersion(user, computer uint16) uint32 {
	return (uint32(user) << versionBitHalf) | uint32(computer)
}

// ParseGPLink parses an Active Directory gPLink attribute string
// ("[LDAP://CN={...},...;0][LDAP://...;2]") into ordered [Link] entries.
func ParseGPLink(raw string) []Link {
	if raw == "" {
		return nil
	}
	var links []Link
	order := 0
	for offset := 0; offset < len(raw); {
		relStart := indexGPLinkPrefix(raw[offset:])
		if relStart < 0 {
			break
		}
		bodyStart := offset + relStart + len(gpLinkLDAPPrefix)
		relEnd := strings.IndexByte(raw[bodyStart:], ']')
		if relEnd < 0 {
			break
		}
		segment := raw[bodyStart : bodyStart+relEnd]
		offset = bodyStart + relEnd + 1

		semi := strings.LastIndexByte(segment, ';')
		if semi <= 0 {
			continue
		}
		dn := strings.TrimSpace(segment[:semi])
		optVal, err := strconv.ParseUint(strings.TrimSpace(segment[semi+1:]), decimalBase, uint32BitSize)
		if err != nil || dn == "" {
			continue
		}
		opts := uint32(optVal)
		order++
		links = append(links, Link{
			DN:       dn,
			GUID:     ExtractGUIDFromDN(dn),
			Enabled:  opts&LinkOptionDisabled == 0,
			Enforced: opts&LinkOptionEnforced != 0,
			Options:  opts,
			Order:    order,
		})
	}
	return links
}

func indexGPLinkPrefix(s string) int {
	for i := 0; i+len(gpLinkLDAPPrefix) <= len(s); i++ {
		if s[i] == '[' && strings.EqualFold(s[i:i+len(gpLinkLDAPPrefix)], gpLinkLDAPPrefix) {
			return i
		}
	}
	return -1
}

// FormatGPLink serializes ordered [Link] entries back into Active Directory's
// "[LDAP://<dn>;<options>]" gPLink attribute syntax. Entries with empty DNs or
// unsafe framing characters (';', ']', or control characters) are skipped.
// When [Link.Options] is non-zero it is serialized verbatim; callers updating
// [Link.Enabled] or [Link.Enforced] on an existing Link should clear Options
// to 0 so the bitmask is recomputed from those booleans.
func FormatGPLink(links []Link) string {
	if len(links) == 0 {
		return ""
	}
	const avgGPLinkSegmentLen = 80
	var b strings.Builder
	b.Grow(len(links) * avgGPLinkSegmentLen)
	for _, link := range links {
		dn := strings.TrimSpace(link.DN)
		if !isSafeGPLinkDN(dn) {
			continue
		}
		opts := link.Options
		if opts == 0 && (!link.Enabled || link.Enforced) {
			if !link.Enabled {
				opts |= LinkOptionDisabled
			}
			if link.Enforced {
				opts |= LinkOptionEnforced
			}
		}
		b.WriteString(gpLinkLDAPPrefix)
		b.WriteString(dn)
		b.WriteByte(';')
		b.WriteString(strconv.FormatUint(uint64(opts), decimalBase))
		b.WriteByte(']')
	}
	return b.String()
}

func isSafeGPLinkDN(dn string) bool {
	if dn == "" {
		return false
	}
	for _, r := range dn {
		if unicode.IsControl(r) || r == ';' || r == ']' {
			return false
		}
	}
	return true
}

func lookupExtensionName(guid string) string {
	switch guid {
	case "{00000000-0000-0000-0000-000000000000}":
		return "Core Group Policy Engine"
	case "{35378EAC-683F-11D2-A89A-00C04FBBCFA2}":
		return "Administrative Templates (Registry)"
	case "{827D3111-A66E-11D2-A4EA-00C04FBBCFA2}", "{827D319E-6EAC-11D2-A4EA-00C04F79F83A}":
		return "Security Settings"
	case "{C6DC54FE-E10D-11D2-8441-00C04FBBCFA2}", "{C6310782-440F-11D3-91A4-00C04F69E8A1}":
		return "Software Installation"
	case "{25537BA6-77A7-11D1-AA27-00C04FBBCFA2}", "{25537BA6-77A8-11D2-9B6C-0000F8080861}":
		return "Folder Redirection"
	case "{42B5CAE8-0388-11D1-A18B-00C04FBBCFA2}":
		return "Scripts (Logon / Logoff / Startup / Shutdown)"
	case "{42B5AEBF-CD1C-48C2-B300-8A640161EC12}":
		return "Scripts (Startup / Shutdown)"
	case "{40B6664F-4972-11D1-A7CA-00A0C9062DA7}":
		return "Scripts (Logon / Logoff)"
	case "{A2DE670D-6DE9-11D2-A70F-00C04F91A7CE}":
		return "Internet Explorer Branding"
	case "{E43703CA-CE7D-11D2-A724-00C04F91A7CE}":
		return "Internet Explorer Maintenance"
	case "{B1BE8D72-6EAC-11D2-A4EA-00C04F79F83A}":
		return "IP Security"
	case "{361065E0-2C29-11D2-8B58-00C04F8EF6B7}":
		return "Disk Quota"
	case "{0F6B957D-DE0E-4F70-B0D3-EBE88F55C9A7}":
		return "Central Access Policies"
	case "{803E14A0-B4FB-11D0-A0D0-00A0C90F574B}":
		return "Wireless Policy"
	case "{C2106338-7748-4670-B23B-F65557906A9C}":
		return "Wired Network (802.3) Policies"
	case "{FBF6C521-58B5-430F-920B-169FB26B377D}":
		return "Deployed Printer Connections"
	case "{23A86326-6202-4A6B-9E85-24249172084C}", "{B087BE9D-ED37-454F-AF9C-04291E351180}":
		return "Drive Maps (GPP)"
	case "{BCFD6179-8431-41A3-9328-026C1622008C}", "{91FBB303-0A95-4724-B42C-5E1C1901935E}":
		return "Printers (GPP)"
	case "{C41A4DAE-43D0-456A-B0AF-70D0D5782A0C}", "{CDE67D43-4903-4C91-92B3-03B5218731ED}":
		return "Shortcuts (GPP)"
	case "{B087BE9D-ED37-454F-AF9C-04291E351182}", "{0E390BF4-4396-4A72-84F4-AE2C00235613}":
		return "Registry Settings (GPP)"
	case "{17D8911B-4CD9-49D2-A2C6-3098E0729C4D}", "{1CA2F538-8004-43F3-BCAC-98721FB0E3F3}":
		return "Local Users and Groups (GPP)"
	case "{AADCED64-746E-4633-A97C-D61349046527}", "{A8E53BE3-CE04-4B39-8473-A3B43C3A6487}":
		return "Scheduled Tasks (GPP)"
	case "{91FBB303-0CD5-4055-BF42-E512A681B325}", "{728EE579-11BB-472B-A449-767B20E50030}":
		return "Services (GPP)"
	case "{7150F9BF-8DF0-475B-B560-15893C5E45C9}", "{BACF5C8A-A3C7-411E-9E8F-70C0D76B1347}":
		return "Files (GPP)"
	case "{6A4C88C6-C502-4F70-8F6A-49636F38281A}", "{79E0EDD1-209F-4327-AE82-3D0000000000}":
		return "Folders (GPP)"
	case "{0E588C3E-C36A-4126-B192-351A5A9DE02A}", "{A3DC7511-0F86-485B-972C-5F16AE0E2911}":
		return "Environment Variables (GPP)"
	case "{182A090A-335B-4B6A-9143-42C44B15C8F2}", "{6A4C88C6-C502-4F74-8F60-2CE23EAE24C8}":
		return "Network Shares (GPP)"
	case "{022204E9-4C07-42A9-B101-AD7290A8C103}":
		return "Ini Files (GPP)"
	case "{C3411440-C272-4B6C-81B3-4A5964EA88B8}", "{E47248C6-5552-494E-80A4-177B134E9E64}":
		return "Data Sources (GPP)"
	case "{E47248BA-605B-4EBA-8B90-D02F26C218B1}", "{17D89FEC-5C44-4972-B12D-241CA0387C70}":
		return "Power Options (GPP)"
	case "{74EE6C44-7B7E-4E7A-885D-73BB08A4D661}":
		return "Network Options (GPP)"
	case "{5794DAFD-BE60-433F-88A2-149E9B850281}":
		return "Regional Options (GPP)"
	case "{8A28E2C5-6306-42B9-AC16-E7E197937A43}":
		return "Start Menu (GPP)"
	case "{7810C0B0-7C00-4822-B101-7BC9AE58EE7E}":
		return "Internet Settings (GPP)"
	default:
		return ""
	}
}
