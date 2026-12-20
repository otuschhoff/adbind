package stracedecode

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/fatih/color"

	"github.com/otuschhoff/adbind/pkg/protocol"
)

func (r *reportOutput) decodeResponse(meta traceMetadata, data []byte, lastCmd uint32, cmdNameOverride string) error {
	if len(data) < respHeaderSize {
		return fmt.Errorf("response too short: %d bytes", len(data))
	}
	length := binary.LittleEndian.Uint32(data[0:sizeUint32])
	structVersion := binary.LittleEndian.Uint32(data[sizeUint32:respHeaderSize])

	dataEnd := min(respHeaderSize+respDataSize, len(data))
	payload, extra := data[respHeaderSize:dataEnd], data[dataEnd:]

	cmdName := cmdNameOverride
	if cmdName == "" {
		cmdName = commandNameForResponse(meta, lastCmd, extra)
	}
	effectiveCmd := resolveEffectiveResponseCmd(meta, lastCmd, cmdName)
	cmdNameStyled := color.New(color.Bold, color.Underline).Sprintf("%s", cmdName)
	r.printf("  response: for_cmd=%d (%s)\n", lastCmd, cmdNameStyled)
	if sensitiveCommand(meta, lastCmd, cmdName) {
		r.printf("  credential-bearing or unclassified response: %d bytes [payload redacted]\n", len(data))
		return nil
	}

	// Check for length mismatch and apply styling accordingly
	hasLengthMismatch := uint64(length) != uint64(len(data))
	if hasLengthMismatch {
		lengthStr := strconv.FormatUint(uint64(length), 10)
		lengthStyled := color.New(color.Bold, color.Underline, color.FgRed).Sprint(lengthStr)
		lenDataStr := strconv.Itoa(len(data))
		lenDataStyled := color.New(color.Bold, color.Underline, color.FgRed).Sprint(lenDataStr)
		r.printf("  "+color.New(color.Bold, color.Underline, color.FgRed).Sprint("LENGTH MISMATCH")+" header=%s actual=%s\n", lengthStyled, lenDataStyled)
		r.printField(0, "Length", "uint32", sizeUint32, lengthStyled)
	} else {
		r.printFieldGrey(0, "Length", "uint32", sizeUint32, strconv.FormatUint(uint64(length), 10))
	}
	structValue := strconv.FormatUint(uint64(structVersion), 10)
	if structVersion != protocol.WinbindResponseStructVersion {
		yellow := color.New(color.FgYellow, color.Bold, color.Underline)
		r.printFieldStyled(sizeUint32, "StructVersion", "uint32", sizeUint32, structValue, yellow)
	} else {
		r.printFieldGrey(sizeUint32, "StructVersion", "uint32", sizeUint32, structValue)
	}

	r.printResponseData(lastCmd, payload)

	if len(extra) > 0 {
		r.printField(respHeaderSize+respDataSize, "ExtraData", fmt.Sprintf("byte[%d]", len(extra)), len(extra), formatBytesPreview(extra, reqDataPreviewBytes))
	}

	if r.dumpPacketHex {
		r.printPacketHexDump("response", data)
	}

	r.printResponseSubstructure(meta, effectiveCmd, payload, extra)

	return nil
}

func (r *reportOutput) printResponseData(cmd uint32, payload []byte) {
	offset, fieldType := respHeaderSize, "byte[4000]"
	if cmd == protocol.WinbindCmdListTrustedDomains && len(payload) >= sizeUint32 {
		count := binary.LittleEndian.Uint32(payload[:sizeUint32])
		r.printField(respHeaderSize, "TrustdomCnt", "uint32", sizeUint32, strconv.FormatUint(uint64(count), 10))
		payload = payload[sizeUint32:]
		offset, fieldType = respHeaderSize+sizeUint32, fmt.Sprintf("byte[%d]", len(payload))
	}

	value := formatBytesPreview(payload, reqDataPreviewBytes)
	if styled, allZeros, ok := styleDataZeros(value); ok {
		if allZeros {
			r.printFieldGrey(offset, "Data", fieldType, len(payload), styled)
			return
		}
		value = styled
	}
	r.printField(offset, "Data", fieldType, len(payload), value)
}

func (r *reportOutput) printResponseSubstructure(meta traceMetadata, cmd uint32, payload []byte, extra []byte) {
	r.printResponseRecord(meta, cmd, payload, extra)
	r.printResponseLists(cmd, payload, extra)
	r.printResponseLookup(cmd, payload)
}

func (r *reportOutput) printResponseRecord(meta traceMetadata, cmd uint32, payload, extra []byte) {
	switch cmd {
	case protocol.WinbindCmdInfo:
		if len(payload) >= 1+protocol.WinbindFixedStringLen {
			sep := payload[0]
			version := protocol.ExtractString(payload[1 : 1+protocol.WinbindFixedStringLen])
			r.printf("  info: separator=%q version=%s\n", sep, formatString(version))
		}
	case protocol.WinbindCmdDomainName, protocol.WinbindCmdNetBIOSName:
		if len(payload) >= protocol.WinbindFixedStringLen {
			name := protocol.ExtractString(payload[:protocol.WinbindFixedStringLen])
			r.printf("  info: name=%s\n", formatString(name))
		}
	case protocol.WinbindCmdDomainInfo:
		if err := r.decodeDomainInfo(payload); err != nil {
			r.printf("  info: domain info decode failed: %v\n", err)
		}
	case protocol.WinbindCmdGetDCName:
		r.printDecodeFailure("dc_info", r.decodeGetDCName(payload, extra))
	case protocol.WinbindCmdGetUserEntry:
		if isGetDCNameCommand(meta, cmd) {
			r.printDecodeFailure("dc_info", r.decodeGetDCName(payload, extra))
			return
		}
		r.printDecodeFailure("passwd", r.decodeWinpasswd(payload))
	case protocol.WinbindCmdDSGetDCName:
		if err := r.decodeDsGetDCName(payload); err != nil {
			r.printf("  info: dsgetdcname decode failed: %v\n", err)
		}
	case protocol.WinbindCmdInterfaceVersion, protocol.WinbindCmdInterfaceVersionQuery, protocol.WinbindCmdPing, protocol.WinbindCmdNull:
		r.printResponseVersion(cmd, payload, extra)
	case protocol.WinbindCmdGetUserByName, protocol.WinbindCmdGetUserByUID, protocol.WinbindCmdGetUserBySID:
		r.printDecodeFailure("passwd", r.decodeWinpasswd(payload))
	case protocol.WinbindCmdGetGroupByName, protocol.WinbindCmdGetGroupByGID:
		if err := r.decodeWingroup(payload, extra); err != nil {
			r.printf("  info: group decode failed: %v\n", err)
		}
	case protocol.WinbindCmdPAMAuth:
		r.printPamAuthResponse(payload, extra)
	case compatWinbinddPingDC:
		r.decodePingDC(extra)
	}
}

func (r *reportOutput) printDecodeFailure(record string, err error) {
	if err != nil {
		r.printf("  info: %s decode failed: %v\n", record, err)
	}
}

func (r *reportOutput) printResponseVersion(cmd uint32, payload, extra []byte) {
	if cmd == protocol.WinbindCmdPing {
		if kind, xid, ok := parseSID2XIDExtra(extra); ok {
			switch kind {
			case 'U':
				r.printf("  info: xid_type_abbrev=%c xid_type=user xid=%d uid=%d\n", kind, xid, xid)
			case 'G':
				r.printf("  info: xid_type_abbrev=%c xid_type=group xid=%d gid=%d\n", kind, xid, xid)
			default:
				r.printf("  info: xid_type_abbrev=%c xid_type=unknown xid=%d\n", kind, xid)
			}
			return
		}
	}
	if len(payload) >= sizeUint32 {
		r.printf("  info: interface_version=%d\n", binary.LittleEndian.Uint32(payload[:sizeUint32]))
	}
}

func (r *reportOutput) printPamAuthResponse(payload, extra []byte) {
	attrs := decodePamAuthResponseAttributes(payload, extra)
	r.printResponseAttribute(attrs, "nt_status_code", "nt_status_code")
	r.printResponseAttribute(attrs, "pam_error", "pam_error")
	r.printResponseAttribute(attrs, "nt_status", "nt_status")
	r.printResponseAttribute(attrs, "pam_message", "message")
	if entries, ok := attrs["pam_extra_entries"]; ok {
		if sample, hasSample := attrs["pam_extra_sample"]; hasSample {
			r.printf("  info: extra_entries=%s sample=%s\n", entries, sample)
		} else {
			r.printf("  info: extra_entries=%s\n", entries)
		}
	}
	r.printResponseAttribute(attrs, "pam_extra_attr_counts", "extra_attr_counts")
	r.printResponseAttribute(attrs, "pam_extra_decoded_sample", "extra_decoded_sample")
	r.printResponseAttribute(attrs, "pam_extra_malformed", "extra_malformed")
	r.printResponseAttribute(attrs, "pam_data_nonzero_regions", "data_nonzero_regions")
	r.printResponseAttribute(attrs, "pam_data_tail_nonzero_regions", "data_tail_nonzero_regions")
	r.printPamAuthDataNonZeroRegions(payload)
}

func (r *reportOutput) printResponseAttribute(attrs map[string]string, key, label string) {
	if value, ok := attrs[key]; ok {
		r.printf("  info: %s=%s\n", label, value)
	}
}

func (r *reportOutput) printResponseLists(cmd uint32, payload, extra []byte) {
	switch cmd {
	case protocol.WinbindCmdListUsers, protocol.WinbindCmdListGroups:
		if len(extra) > 0 {
			list := parseStringList(extra)
			r.printf("  info: list_count=%d sample=%s\n", len(list), formatListSample(list, samplePreviewLimit))
		}
	case protocol.WinbindCmdCheckMachineAccount:
		r.printMachineAccountResponse(payload, extra)
	case compatWinbinddXIDsToSIDs:
		r.printSIDListResponse(nil, extra, "")
	case protocol.WinbindCmdGetUserSIDs:
		r.printSIDListResponse(payload, extra, "user_sid")
	case compatWinbinddGetSidAliases, compatWinbinddGetSidAliasesV2:
		r.printSIDListResponse(payload, extra, "alias_sid")
	case protocol.WinbindCmdGetGroups:
		r.printGroupResponse(payload, extra)
	case protocol.WinbindCmdListTrustedDomains:
		if len(payload) >= sizeUint32 {
			count := binary.LittleEndian.Uint32(payload[:sizeUint32])
			r.printf("  info: TrustdomCnt=%d\n", count)
		}
		if len(extra) > 0 {
			entries := parseTrustDomEntries(extra)
			r.printf("  trustdom_entries: %d\n", len(entries))
			for _, entry := range entries {
				r.printf("  trustdom_entry: name=%s dns=%s sid=%s type=%s inbound=%s outbound=%s forest=%s status=%s\n",
					formatString(entry.Domain),
					formatString(entry.DNSDomain),
					formatString(entry.SID),
					formatString(entry.TrustType),
					formatString(entry.Inbound),
					formatString(entry.Outbound),
					formatString(entry.Forest),
					formatString(entry.Status),
				)
			}
		}
	}
}

func (r *reportOutput) printMachineAccountResponse(payload, extra []byte) {
	if len(payload) >= protocol.WinbindFixedStringLen {
		if domain := protocol.ExtractString(payload[:protocol.WinbindFixedStringLen]); domain != "" {
			r.printf("  info: domain=%s\n", formatString(domain))
		}
	}
	entries := parseCheckMachAccExtra(extra)
	if len(entries) == 0 {
		return
	}
	sample := make([]string, 0, len(entries))
	for _, entry := range entries {
		sample = append(sample, entry.summary())
	}
	r.printf("  info: machine_account_entries=%d sample=%s\n", len(entries), formatListSample(sample, samplePreviewLimit))
}

func (r *reportOutput) printSIDListResponse(payload, extra []byte, firstLabel string) {
	if len(payload) >= sizeUint32 {
		r.printf("  info: sid_count_header=%d\n", int(binary.LittleEndian.Uint32(payload[:sizeUint32])))
	}
	if len(extra) == 0 {
		return
	}
	sids := parseStringList(extra)
	r.printf("  info: sid_count=%d sample=%s\n", len(sids), formatListSample(sids, samplePreviewLimit))
	if firstLabel != "" && len(sids) > 0 {
		r.printf("  info: %s=%s\n", firstLabel, formatString(sids[0]))
	}
}

func (r *reportOutput) printResponseLookup(cmd uint32, payload []byte) {
	switch cmd {
	case protocol.WinbindCmdLookupName, compatWinbinddLookupName:
		if sid := protocol.ExtractString(payload); sid != "" {
			r.printf("  info: sid=%s\n", formatString(sid))
		}
		if len(payload) > fstringBytes {
			r.printf("  info: account_type=%d\n", payload[fstringBytes])
		}
	case protocol.WinbindCmdLookupSID, compatWinbinddLookupSid:
		r.printLookupSIDResponse(payload)
	}
}

func (r *reportOutput) printLookupSIDResponse(payload []byte) {
	const width = protocol.WinbindFixedStringLen
	if len(payload) >= width {
		if domain := protocol.ExtractString(payload[:width]); domain != "" {
			r.printf("  info: domain=%s\n", formatString(domain))
		}
	}
	if len(payload) >= width*2 {
		if name := protocol.ExtractString(payload[width : width*2]); name != "" {
			r.printf("  info: name=%s\n", formatString(name))
		}
	}
	if len(payload) >= width*2+sizeUint32 {
		r.printf("  info: account_type=%d\n", binary.LittleEndian.Uint32(payload[width*2:width*2+sizeUint32]))
	}
}

func (r *reportOutput) printGroupResponse(payload, extra []byte) {
	r.printGroupPayload(payload)
	gids, err := parseGIDsFromExtra(extra)
	if err != nil {
		r.printf("  info: gid parse failed: %v\n", err)
		return
	}
	r.printf("  info: gid_count_extra=%d gids=%s\n", len(gids), formatUint32List(gids))
}

func (r *reportOutput) printGroupPayload(payload []byte) {
	if len(payload) < sizeUint32 {
		return
	}
	headerCount := int(binary.LittleEndian.Uint32(payload[:sizeUint32]))
	r.printf("  info: gid_count_header=%d\n", headerCount)
	offset, tail := extractTrailingNonZeroSuffix(payload, sizeUint32)
	if len(tail) == 0 {
		return
	}
	r.printf("  info: data_tail_nonzero offset=%d len=%d hex=%s\n", offset, len(tail), formatBytesPreview(tail, 0))
	if len(tail)%sizeUint32 == 0 {
		formatted := formatUint32List(parseUint32ListLE(tail))
		r.printf("  info: data_tail_u32=%s\n", formatted)
		if len(tail)/sizeUint32 == headerCount {
			r.printf("  info: gids_from_data_tail=%s\n", formatted)
		}
	}
	if len(tail) == sizeUint64 {
		r.printf("  info: data_tail_u64_le=0x%016x\n", binary.LittleEndian.Uint64(tail))
	}
}

func formatUint32List(values []uint32) string {
	if len(values) == 0 {
		return "[]"
	}
	items := make([]string, 0, len(values))
	for _, value := range values {
		items = append(items, strconv.FormatUint(uint64(value), 10))
	}
	return "[" + strings.Join(items, ", ") + "]"
}

func (r *reportOutput) decodeDomainInfo(payload []byte) error {
	var info protocol.WinbinddDomainInfo
	size := binary.Size(info)
	if size <= 0 || len(payload) < size {
		return fmt.Errorf("need %d bytes, have %d", size, len(payload))
	}
	if err := binary.Read(bytes.NewReader(payload[:size]), binary.LittleEndian, &info); err != nil {
		return fmt.Errorf("decode domain info: %w", err)
	}

	const (
		domOffAltName         = fstringBytes
		domOffSID             = fstringBytes * 2
		domOffNativeMode      = fstringBytes * 3
		domOffActiveDirectory = domOffNativeMode + 1
		domOffPrimary         = domOffActiveDirectory + 1
	)
	r.printf("  domain_info:\n")
	r.printSubField(0, "Name", "fstring[256]", fstringBytes, formatString(protocol.ExtractString(info.Name[:])))
	r.printSubField(domOffAltName, "AltName", "fstring[256]", fstringBytes, formatString(protocol.ExtractString(info.AltName[:])))
	r.printSubField(domOffSID, "SID", "fstring[256]", fstringBytes, formatString(protocol.ExtractString(info.SID[:])))
	r.printSubField(domOffNativeMode, "NativeMode", "uint8", 1, strconv.FormatUint(uint64(info.NativeMode), 10))
	r.printSubField(domOffActiveDirectory, "ActiveDirectory", "uint8", 1, strconv.FormatUint(uint64(info.ActiveDirectory), 10))
	r.printSubField(domOffPrimary, "Primary", "uint8", 1, strconv.FormatUint(uint64(info.Primary), 10))

	return nil
}

func (r *reportOutput) decodeGetDCName(payload []byte, extra []byte) error {
	dcName, dcIP := parseGetDCNameResult(payload, extra)
	if dcName == "" {
		return errors.New("missing dc_name")
	}

	r.printf("  dc_info:\n")
	r.printSubField(0, "DCName", fmt.Sprintf("fstring[%d]", protocol.WinbindFixedStringLen), protocol.WinbindFixedStringLen, formatString(dcName))
	if dcIP != "" {
		r.printSubField(protocol.WinbindFixedStringLen, "DCIP", fmt.Sprintf("fstring[%d]", protocol.WinbindFixedStringLen), protocol.WinbindFixedStringLen, formatString(dcIP))
	}

	return nil
}

// decodeDCFlags decodes the dc_flags field from WINBINDD_DSGETDCNAME response
// Flags indicate server capabilities (PDC, GC, LDAP, etc.)
func decodeDCFlags(flags uint32) string {
	// DC server type flags from Samba netlogon.idl
	type dcFlag struct {
		mask uint32
		name string
	}

	dcFlags := []dcFlag{
		{0x00000001, "PDC"},
		{0x00000004, "GC"},
		{0x00000008, "LDAP"},
		{0x00000010, "DS"},
		{0x00000020, "KDC"},
		{0x00000040, "TIMESERV"},
		{0x00000080, "CLOSEST"},
		{0x00000100, "WRITABLE"},
		{0x00000200, "GOOD_TIMESERV"},
		{0x00000400, "NDNC"},
		{0x00000800, "SELECT_SECRET_DOMAIN_6"},
		{0x00001000, "FULL_SECRET_DOMAIN_6"},
		{0x00002000, "ADS_WEB_SERVICE"},
		{0x00004000, "DS_8"},
		{0x00008000, "DS_9"},
		{0x00010000, "DS_10"},
		{0x00020000, "HAS_DNS_NAME"},
		{0x00040000, "IS_DEFAULT_NC"},
		{0x00080000, "FOREST_ROOT"},
	}

	var flagNames []string
	remainingFlags := flags

	// Extract named flags
	for _, f := range dcFlags {
		if (flags & f.mask) != 0 {
			flagNames = append(flagNames, f.name)
			remainingFlags &= ^f.mask
		}
	}

	// Build result string with hex and flag names
	result := fmt.Sprintf("0x%08x", flags)

	if len(flagNames) > 0 {
		result += " (" + strings.Join(flagNames, " | ")
		if remainingFlags != 0 {
			result += fmt.Sprintf(" | 0x%08x", remainingFlags)
		}
		result += ")"
	}

	return result
}

func (r *reportOutput) decodeDsGetDCName(payload []byte) error {
	const fstringLen = 256
	const numFields = 8

	expectedSize := fstringLen * numFields
	if len(payload) < expectedSize {
		return fmt.Errorf("need %d bytes, have %d", expectedSize, len(payload))
	}

	// Extract and print 8 fixed-size fstring fields from response
	fieldNames := []string{
		"dc_unc",
		"dc_address",
		"dc_address_type",
		"domain_guid",
		"domain_name",
		"forest_name",
		"dc_flags",
		"dc_site_name",
	}

	// Response structure discovered from reference implementation analysis:
	// Fields 0-2: Fixed 256-byte fstring fields
	// Field 0 (dc_unc): at 0, length ~30
	// Field 1 (dc_address): at 256, length ~14
	// Field 2 (dc_address_type): at 512, length 1
	// Fields 3-8: Variable-length fields with no fixed boundaries after offset 768
	// Field 3 (domain_guid): at 516, length ~36
	// Field 4 (domain_name): at 772, length ~16
	// Field 5 (forest_name): at 1028, length ~16
	// Field 6 (dc_flags + site_name): starts at 1284, contains 4-byte uint32 flags + string
	// Field 7 (alt_site_name): at 1544, length ~9

	r.printf("  ds_getdcname_info:\n")

	// Fields 0-2: standard fstring extraction
	for i := 0; i <= 2; i++ {
		offset := i * fstringLen
		field := payload[offset : offset+fstringLen]
		value := formatString(protocol.ExtractString(field))
		r.printSubField(offset, fieldNames[i], "fstring[256]", fstringLen, value)
	}

	// Field 3: domain_guid at offset 516, variable length
	if len(payload) > dsOffDomainGUID {
		guidData := payload[dsOffDomainGUID:]
		guid := protocol.ExtractString(guidData)
		r.printSubField(dsOffDomainGUID, fieldNames[3], "string", len(guid), formatString(guid))
	}

	// Field 4: domain_name at offset 772
	if len(payload) > dsOffDomainName {
		domainData := payload[dsOffDomainName:]
		domain := protocol.ExtractString(domainData)
		r.printSubField(dsOffDomainName, fieldNames[4], "string", len(domain), formatString(domain))
	}

	// Field 5: forest_name at offset 1028
	if len(payload) > dsOffForestName {
		forestData := payload[dsOffForestName:]
		forest := protocol.ExtractString(forestData)
		r.printSubField(dsOffForestName, fieldNames[5], "string", len(forest), formatString(forest))
	}

	// Field 6: dc_flags at offset 1284 (4-byte uint32 in little-endian)
	if len(payload) > dsOffDCFlags+sizeUint32 {
		flags := binary.LittleEndian.Uint32(payload[dsOffDCFlags : dsOffDCFlags+sizeUint32])
		flagStr := decodeDCFlags(flags)
		r.printSubField(dsOffDCFlags, fieldNames[6], "uint32", sizeUint32, flagStr)
	}

	// Field 7: site_name at offset 1544
	if len(payload) > dsOffSiteName {
		siteData := payload[dsOffSiteName:]
		site := protocol.ExtractString(siteData)
		r.printSubField(dsOffSiteName, fieldNames[7], "string", len(site), formatString(site))
	}

	return nil
}

func (r *reportOutput) decodeWinpasswd(payload []byte) error {
	var passwd protocol.Winpasswd
	size := binary.Size(passwd)
	if size <= 0 || len(payload) < size {
		return fmt.Errorf("need %d bytes, have %d", size, len(payload))
	}

	if err := binary.Read(bytes.NewReader(payload[:size]), binary.LittleEndian, &passwd); err != nil {
		return fmt.Errorf("decode passwd record: %w", err)
	}

	const (
		pwOffPasswd = fstringBytes
		pwOffUID    = fstringBytes * 2
		pwOffGID    = pwOffUID + sizeUint32
		pwOffGecos  = pwOffGID + sizeUint32
		pwOffDir    = pwOffGecos + fstringBytes
		pwOffShell  = pwOffDir + fstringBytes
	)
	r.printf("  passwd:\n")
	r.printSubField(0, "PWName", "fstring[256]", fstringBytes, formatString(protocol.ExtractString(passwd.PWName[:])))
	r.printSubField(pwOffPasswd, "PWPasswd", "fstring[256]", fstringBytes, formatString(protocol.ExtractString(passwd.PWPasswd[:])))
	r.printSubField(pwOffUID, "PWUID", "uint32", sizeUint32, strconv.FormatUint(uint64(passwd.PWUID), 10))
	r.printSubField(pwOffGID, "PWGID", "uint32", sizeUint32, strconv.FormatUint(uint64(passwd.PWGID), 10))
	r.printSubField(pwOffGecos, "PWGecos", "fstring[256]", fstringBytes, formatString(protocol.ExtractString(passwd.PWGecos[:])))
	r.printSubField(pwOffDir, "PWDir", "fstring[256]", fstringBytes, formatString(protocol.ExtractString(passwd.PWDir[:])))
	r.printSubField(pwOffShell, "PWShell", "fstring[256]", fstringBytes, formatString(protocol.ExtractString(passwd.PWShell[:])))
	r.printf("  passwd_line: %s\n", formatString(fmt.Sprintf(
		"%s:*:%d:%d:%s:%s:%s",
		protocol.ExtractString(passwd.PWName[:]),
		passwd.PWUID,
		passwd.PWGID,
		protocol.ExtractString(passwd.PWGecos[:]),
		protocol.ExtractString(passwd.PWDir[:]),
		protocol.ExtractString(passwd.PWShell[:]),
	)))

	return nil
}

func (r *reportOutput) decodeWingroup(payload []byte, extra []byte) error {
	var grp protocol.Wingroup
	size := binary.Size(grp)
	if size <= 0 || len(payload) < size {
		return fmt.Errorf("need %d bytes, have %d", size, len(payload))
	}

	if err := binary.Read(bytes.NewReader(payload[:size]), binary.LittleEndian, &grp); err != nil {
		return fmt.Errorf("decode group record: %w", err)
	}

	const (
		grOffPasswd = fstringBytes
		grOffGID    = fstringBytes * 2
		grOffNumMem = grOffGID + sizeUint32
	)
	r.printf("  group:\n")
	r.printSubField(0, "GRName", "fstring[256]", fstringBytes, formatString(protocol.ExtractString(grp.GRName[:])))
	r.printSubField(grOffPasswd, "GRPasswd", "fstring[256]", fstringBytes, formatString(protocol.ExtractString(grp.GRPasswd[:])))
	r.printSubField(grOffGID, "GRGID", "uint32", sizeUint32, strconv.FormatUint(uint64(grp.GRGID), 10))
	r.printSubField(grOffNumMem, "NumGrMem", "uint32", sizeUint32, strconv.FormatUint(uint64(grp.NumGrMem), 10))

	if len(extra) > 0 {
		list := parseStringList(extra)
		r.printf("  group_members: count=%d sample=%s\n", len(list), formatListSample(list, samplePreviewLimit))
	}

	return nil
}

func decodePingDCAttributes(payload []byte, extra []byte) map[string]string {
	attrs := make(map[string]string)

	if len(payload) >= sizeUint32 {
		attrs["dc_count_header"] = strconv.FormatUint(uint64(binary.LittleEndian.Uint32(payload[:sizeUint32])), 10)
	}

	dcs := parseStringList(extra)
	if len(dcs) > 0 {
		attrs["dc_count"] = strconv.Itoa(len(dcs))
		attrs["dc_sample"] = formatListSample(dcs, samplePreviewLimit)
		attrs["connected_dc"] = formatString(dcs[0])
	}

	return attrs
}

func (r *reportOutput) decodePingDC(extra []byte) {
	dcs := parseStringList(extra)
	if len(dcs) == 0 {
		r.printf("  dc_info: connected_dc=%s\n", formatString(""))
		return
	}

	r.printf("  dc_info: connected_dc=%s\n", formatString(dcs[0]))
	r.printf("  dc_list: count=%d sample=%s\n", len(dcs), formatListSample(dcs, samplePreviewLimit))
}
