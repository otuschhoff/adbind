package stracedecode

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/fatih/color"

	"github.com/otuschhoff/adbind/pkg/protocol"
)

func parseStringList(data []byte) []string {
	trimmed := bytes.TrimRight(data, "\x00")
	if len(trimmed) == 0 {
		return nil
	}
	parts := bytes.Split(trimmed, []byte{0})
	var list []string
	for _, p := range parts {
		if len(p) == 0 {
			continue
		}
		list = append(list, string(p))
	}
	if len(list) == 1 && strings.Contains(list[0], "\n") {
		return splitNonEmptyLines(list[0])
	}
	return list
}

func splitNonEmptyLines(value string) []string {
	var out []string
	for line := range strings.SplitSeq(value, "\n") {
		if line != "" {
			out = append(out, line)
		}
	}
	return out
}

func formatListSample(items []string, limit int) string {
	if len(items) == 0 {
		return "[]"
	}
	if len(items) > limit {
		items = items[:limit]
	}
	quoted := make([]string, 0, len(items))
	for _, item := range items {
		quoted = append(quoted, strconv.QuoteToASCII(item))
	}
	return "[" + strings.Join(quoted, ", ") + "]"
}

func (r *reportOutput) printPamAuthExtraEntryDiff(refResp []byte, liveResp []byte) {
	_, refExtra := splitResponsePayload(refResp)
	_, liveExtra := splitResponsePayload(liveResp)

	refEntries := normalizePamAuthEntriesForDiff(parseStringList(refExtra))
	liveEntries := normalizePamAuthEntriesForDiff(parseStringList(liveExtra))
	onlyRef, onlyLive := diffListEntries(refEntries, liveEntries)

	if len(onlyRef) == 0 && len(onlyLive) == 0 {
		r.printf("\n  cmd13 extra_entries diff:\n")
		r.printf("  only_in_ref: 0\n")
		r.printf("  only_in_live: 0\n")
		return
	}

	const diffSampleLimit = 10
	r.printf("\n  cmd13 extra_entries diff:\n")
	if len(onlyRef) > 0 {
		r.printf("  only_in_ref: %d sample=%s\n", len(onlyRef), formatListSample(onlyRef, diffSampleLimit))
	} else {
		r.printf("  only_in_ref: 0\n")
	}
	if len(onlyLive) > 0 {
		r.printf("  only_in_live: %d sample=%s\n", len(onlyLive), formatListSample(onlyLive, diffSampleLimit))
	} else {
		r.printf("  only_in_live: 0\n")
	}
}

func normalizeListEntries(entries []string) []string {
	out := make([]string, 0, len(entries))
	for _, entry := range entries {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		out = append(out, entry)
	}
	return out
}

func normalizePamAuthEntriesForDiff(entries []string) []string {
	trimmed := normalizeListEntries(entries)
	out := make([]string, 0, len(trimmed))
	for _, entry := range trimmed {
		out = append(out, canonicalizePamAuthEntry(entry))
	}
	return out
}

func canonicalizePamAuthEntry(entry string) string {
	const keyValueParts = 2
	entry = strings.TrimSpace(entry)
	if entry == "" {
		return ""
	}

	parts := strings.SplitN(entry, ":", keyValueParts)
	if len(parts) != keyValueParts {
		return entry
	}

	principal := strings.TrimSpace(parts[0])
	maskText := strings.TrimSpace(parts[1])
	if principal == "" || maskText == "" {
		return entry
	}

	if rid, ok := sidRIDValue(principal); ok {
		principal = fmt.Sprintf("0x%08X", rid)
	} else if rid, ok := parseUint32Auto(principal); ok {
		principal = fmt.Sprintf("0x%08X", rid)
	}

	if mask, ok := parseUint32Auto(maskText); ok {
		maskText = fmt.Sprintf("0x%08X", mask)
	}

	return principal + ":" + maskText
}

func sidRIDValue(value string) (uint32, bool) {
	value = strings.TrimSpace(value)
	if !strings.HasPrefix(value, "S-") {
		return 0, false
	}
	idx := strings.LastIndex(value, "-")
	if idx <= 0 || idx+1 >= len(value) {
		return 0, false
	}
	v, err := strconv.ParseUint(value[idx+1:], 10, 32)
	if err != nil {
		return 0, false
	}
	return uint32(v), true
}

func parseUint32Auto(value string) (uint32, bool) {
	v := strings.TrimSpace(value)
	if v == "" {
		return 0, false
	}
	base := 10
	if strings.HasPrefix(v, "0x") || strings.HasPrefix(v, "0X") {
		base = 16
		v = v[2:]
	}
	u, err := strconv.ParseUint(v, base, 32)
	if err != nil {
		return 0, false
	}
	return uint32(u), true
}

func diffListEntries(refEntries []string, liveEntries []string) ([]string, []string) {
	refCount := make(map[string]int, len(refEntries))
	liveCount := make(map[string]int, len(liveEntries))

	for _, entry := range refEntries {
		refCount[entry]++
	}
	for _, entry := range liveEntries {
		liveCount[entry]++
	}

	return surplusListEntries(refCount, liveCount), surplusListEntries(liveCount, refCount)
}

func surplusListEntries(counts, otherCounts map[string]int) []string {
	entries := make([]string, 0)
	for entry, count := range counts {
		switch delta := count - otherCounts[entry]; {
		case delta == 1:
			entries = append(entries, entry)
		case delta > 1:
			entries = append(entries, fmt.Sprintf("%s (x%d)", entry, delta))
		}
	}
	sort.Strings(entries)
	return entries
}

func formatDataValue(data []byte) string {
	value := protocol.ExtractString(data)
	if isMostlyPrintable(value) {
		return formatString(value)
	}
	return formatBytesPreview(data, reqDataPreviewBytes)
}

func isMostlyPrintable(value string) bool {
	if value == "" {
		return false
	}
	printable := 0
	for i := 0; i < len(value); i++ {
		b := value[i]
		if b >= 32 && b <= 126 {
			printable++
		}
	}
	return printable*10 >= len(value)*8
}

func formatString(value string) string {
	return strconv.QuoteToASCII(value)
}

func formatBytesPreview(data []byte, limit int) string {
	if len(data) == 0 {
		return "<empty>"
	}
	if limit > 0 && len(data) > limit {
		data = data[:limit]
	}
	return hex.EncodeToString(data)
}

func (r *reportOutput) printPacketHexDump(label string, data []byte) {
	if len(data) == 0 {
		r.printf("  hexdump (%s): <empty>\n", label)
		return
	}
	r.printf("  hexdump (%s):\n%s", label, hex.Dump(data))
}

func (r *reportOutput) printField(offset int, name string, typ string, length int, value string) {
	r.printf("  @%4d %-18s %-14s len=%-4d value=%s\n", offset, name, typ, length, value)
}

func (r *reportOutput) printFieldGrey(offset int, name string, typ string, length int, value string) {
	greyColor := color.New(color.FgHiBlack)
	output := fmt.Sprintf("  @%4d %-18s %-14s len=%-4d value=%s\n", offset, name, typ, length, value)
	r.printStyled(greyColor, output)
}

func (r *reportOutput) printFieldStyled(offset int, name string, typ string, length int, value string, style *color.Color) {
	output := fmt.Sprintf("  @%4d %-18s %-14s len=%-4d value=%s\n", offset, name, typ, length, value)
	r.printStyled(style, output)
}

func (r *reportOutput) printFieldConditional(offset int, name string, typ string, length int, value string, isGrey bool) {
	if isGrey {
		r.printFieldGrey(offset, name, typ, length, value)
	} else {
		r.printField(offset, name, typ, length, value)
	}
}

func (r *reportOutput) printSubField(offset int, name string, typ string, length int, value string) {
	const (
		minSubFieldNameWidth = 16
		subFieldNamePadding  = 4
	)
	nameWidth := minSubFieldNameWidth
	if len(name) > nameWidth {
		nameWidth = len(name) + subFieldNamePadding
	}
	r.printf("    @%4d %-*s %-16s len=%-4d value=%s\n", offset, nameWidth, name, typ, length, value)
}

func highlightNonZeroHex(value string) string {
	if value == "" {
		return value
	}
	bold := color.New(color.Bold, color.Underline)
	var b strings.Builder
	for i := 0; i < len(value); i++ {
		ch := value[i]
		isHex := (ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f') || (ch >= 'A' && ch <= 'F')
		if isHex && ch != '0' {
			b.WriteString(bold.Sprintf("%c", ch))
		} else {
			b.WriteByte(ch)
		}
	}
	return b.String()
}

func formatWinbindFlags(flags uint32) string {
	if flags == 0 {
		return ""
	}
	flagMap := map[uint32]string{
		protocol.WinbindFlagPAMInfo3NDR:             "PAM_INFO3_NDR",
		protocol.WinbindFlagPAMInfo3Text:            "PAM_INFO3_TEXT",
		protocol.WinbindFlagPAMUserSessionKey:       "PAM_USER_SESSION_KEY",
		protocol.WinbindFlagPAMLMKey:                "PAM_LMKEY",
		protocol.WinbindFlagPAMContactTrustedDomain: "PAM_CONTACT_TRUSTDOM",
		protocol.WinbindFlagQueryOnly:               "QUERY_ONLY",
		protocol.WinbindFlagPAMUnixName:             "PAM_UNIX_NAME",
		protocol.WinbindFlagBigNTLMSSPChallenge:     "BIG_NTLMSSP_CHALL",
		protocol.WinbindFlagPAMAuthPAC:              "PAM_AUTH_PAC",
		protocol.WinbindFlagFromNSS:                 "FROM_NSS",
	}

	bold := color.New(color.Bold, color.Underline)
	var parts []string
	for flag, name := range flagMap {
		if flags&flag != 0 {
			parts = append(parts, bold.Sprintf("%s", name))
		}
	}
	if len(parts) == 0 {
		return fmt.Sprintf("0x%08x", flags)
	}
	return strings.Join(parts, " | ")
}

func styleDataZeros(value string) (string, bool, bool) {
	if value == "" || value == "<empty>" {
		return value, false, false
	}
	for i := 0; i < len(value); i++ {
		ch := value[i]
		if (ch < '0' || ch > '9') && (ch < 'a' || ch > 'f') && (ch < 'A' || ch > 'F') {
			return value, false, false
		}
	}
	lastNonZero := -1
	for i := 0; i < len(value); i++ {
		if value[i] != '0' {
			lastNonZero = i
		}
	}
	if lastNonZero == -1 {
		return value, true, true
	}
	if lastNonZero == len(value)-1 {
		return value, false, true
	}
	grey := color.New(color.FgHiBlack)
	prefix := value[:lastNonZero+1]
	suffix := value[lastNonZero+1:]
	return prefix + grey.Sprint(suffix), false, true
}

//nolint:gochecknoglobals // Immutable winbindd command-name lookup table.
var winbindCommandNames = map[uint32]string{
	compatWinbinddGetPwSid:                   winbindCmdNameGetPWSID,
	compatWinbinddGetUserSIDs:                winbindCmdNameGetUserSIDs,
	compatWinbinddGetUserDomGroups:           winbindCmdNameGetUserDomGroup,
	compatWinbinddGetSidAliases:              winbindCmdNameGetSIDAliases,
	compatWinbinddGetSidAliasesV2:            winbindCmdNameGetSIDAliases,
	compatWinbinddXIDsToSIDs:                 "WINBINDD_XIDS_TO_SIDS",
	compatWinbinddPingDC:                     "WINBINDD_PING_DC",
	protocol.WinbindCmdNull:                  "WINBINDD_NULL",
	protocol.WinbindCmdGetUserByName:         "WINBINDD_GETPWNAM",
	protocol.WinbindCmdGetUserByUID:          "WINBINDD_GETPWUID",
	protocol.WinbindCmdGetGroupByName:        "WINBINDD_GETGRNAM",
	protocol.WinbindCmdGetGroupByGID:         "WINBINDD_GETGRGID",
	protocol.WinbindCmdGetGroups:             "WINBINDD_GETGROUPS",
	protocol.WinbindCmdSetGroupEntries:       "WINBINDD_SETGRENT",
	protocol.WinbindCmdPAMAuth:               winbindCmdNamePAMAuth,
	protocol.WinbindCmdGetUserSIDs:           winbindCmdNameGetUserSIDs,
	protocol.WinbindCmdLookupSID:             "WINBINDD_LOOKUPSID",
	protocol.WinbindCmdLookupName:            "WINBINDD_LOOKUPNAME",
	compatWinbinddLookupSid:                  "WINBINDD_LOOKUPSID",
	compatWinbinddLookupName:                 "WINBINDD_LOOKUPNAME",
	protocol.WinbindCmdSIDToUID:              "WINBINDD_SID_TO_UID",
	protocol.WinbindCmdSIDToGID:              "WINBINDD_SID_TO_GID",
	protocol.WinbindCmdUIDToSID:              "WINBINDD_UID_TO_SID",
	protocol.WinbindCmdGIDToSID:              "WINBINDD_GID_TO_SID",
	protocol.WinbindCmdListUsers:             "WINBINDD_LIST_USERS",
	protocol.WinbindCmdListGroups:            "WINBINDD_LIST_GROUPS",
	protocol.WinbindCmdListTrustedDomains:    "WINBINDD_LIST_TRUSTDOM",
	protocol.WinbindCmdAllocateUID:           "WINBINDD_ALLOCATE_UID",
	protocol.WinbindCmdCheckMachineAccount:   "WINBINDD_LOOKUPRIDS",
	protocol.WinbindCmdPing:                  "WINBINDD_PING",
	protocol.WinbindCmdInfo:                  "WINBINDD_INFO",
	protocol.WinbindCmdInterfaceVersion:      "WINBINDD_INTERFACE_VERSION_OP",
	protocol.WinbindCmdDomainName:            "WINBINDD_DOMAIN_NAME",
	protocol.WinbindCmdDomainInfo:            "WINBINDD_DOMAIN_INFO",
	protocol.WinbindCmdGetDCName:             winbindCmdNameGetDCName,
	protocol.WinbindCmdDSGetDCName:           "WINBINDD_DSGETDCNAME",
	protocol.WinbindCmdNetBIOSName:           winbindCmdNameNetBIOSName,
	protocol.WinbindCmdInterfaceVersionQuery: "WINBINDD_INTERFACE_VERSION_QUERY",
	protocol.WinbindCmdGetUserEntry:          "WINBINDD_GETPWENT",
	protocol.WinbindCmdGetUserBySID:          winbindCmdNameGetPWSID,
}

func commandName(cmd uint32) string {
	if name, ok := winbindCommandNames[cmd]; ok {
		return name
	}
	return "UNKNOWN"
}
