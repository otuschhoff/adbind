package stracedecode

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/otuschhoff/adbind/internal/winbindxid"
	"github.com/otuschhoff/adbind/pkg/protocol"
)

func extractRequestAttributes(meta traceMetadata, data []byte, showSensitive ...bool) map[string]string {
	showSensitiveOutput := len(showSensitive) > 0 && showSensitive[0]
	attrs := make(map[string]string)
	if len(data) < reqHeaderSize {
		attrs["error"] = fmt.Sprintf("short request: %d bytes", len(data))
		return attrs
	}
	req, err := protocol.ParseRequest(data)
	if err != nil {
		attrs["error"] = err.Error()
		return attrs
	}
	attrs["length"] = strconv.FormatUint(uint64(req.Length), 10)
	attrs["cmd"] = fmt.Sprintf("%d (%s)", req.Cmd, commandNameForRequest(meta, req, data))
	attrs["orig_cmd"] = fmt.Sprintf("%d (%s)", req.OrigCmd, commandName(req.OrigCmd))
	attrs["pid"] = strconv.FormatUint(uint64(req.Pid), 10)
	attrs["flags"] = fmt.Sprintf("0x%08x", req.Flags)
	if flagsText := formatWinbindFlags(req.Flags); flagsText != "" {
		attrs["flags"] = fmt.Sprintf("%s (%s)", attrs["flags"], flagsText)
	}
	attrs["extra_len"] = strconv.FormatUint(uint64(req.ExtraLen), 10)
	attrs["domain"] = formatString(protocol.ExtractString(req.Domain[:]))
	attrs["agent"] = formatString(protocol.ExtractString(req.Agent[:]))
	if req.Cmd != protocol.WinbindCmdLookupSID && req.Cmd != compatWinbinddLookupSid {
		if lookup := extractLookupNameFromAgentField(meta, req); lookup != "" {
			attrs["agent_lookup"] = formatString(lookup)
		}
	}
	attrs["agent_extra"] = formatString(protocol.ExtractString(req.AgentExtra[:]))
	attrs["uid"] = strconv.FormatUint(uint64(req.UID), 10)
	attrs["gid"] = strconv.FormatUint(uint64(req.GID), 10)
	attrs["data_preview"] = formatDataValue(req.Data[:])
	if req.ExtraLen > 0 {
		attrs["extra_preview"] = formatBytesPreview(req.ExtraData, reqDataPreviewBytes)
	}
	addRequestCommandAttributes(attrs, meta, req, data, showSensitiveOutput)
	return attrs
}

func addRequestCommandAttributes(
	attrs map[string]string,
	meta traceMetadata,
	req *protocol.WinbinddRequest,
	data []byte,
	showSensitive bool,
) {
	switch req.Cmd {
	case protocol.WinbindCmdGetUserByName, protocol.WinbindCmdGetGroupByName, protocol.WinbindCmdGetGroups:
		setRequestString(attrs, "target_name", extractRequestTargetName(meta, req))
	case protocol.WinbindCmdGetUserBySID, compatWinbinddGetPwSid, protocol.WinbindCmdLookupSID, compatWinbinddLookupSid:
		setRequestString(attrs, "target_sid", extractGetPwSidTargetSID(req))
	case protocol.WinbindCmdGetUserSIDs, compatWinbinddGetUserSIDs, compatWinbinddGetUserDomGroups, compatWinbinddGetSidAliases, compatWinbinddGetSidAliasesV2:
		setRequestString(attrs, "target_sid", extractGetUserSIDsSID(req, data))
	case protocol.WinbindCmdLookupName, compatWinbinddLookupName:
		if isCompatCmd13PamAuthRequest(meta, req) {
			addAuthRequestAttributes(attrs, req, data, showSensitive)
			break
		}
		addLookupNameRequestAttributes(attrs, meta, req)
	case protocol.WinbindCmdPAMAuth:
		addAuthRequestAttributes(attrs, req, data, showSensitive)
	case protocol.WinbindCmdPing:
		if sid, ok := extractSIDToUIDSideband(req, data); ok {
			attrs["agent_lookup"] = formatString(sid)
			attrs["lookup_sid"] = formatString(sid)
		}
	case protocol.WinbindCmdGetUserEntry:
		if isCompatGetDCNameRequest(meta, req) {
			setRequestString(attrs, "target_domain", extractGetDCNameTargetDomain(req))
		}
	case protocol.WinbindCmdGetDCName:
		setRequestString(attrs, "target_domain", extractGetDCNameTargetDomain(req))
	case protocol.WinbindCmdGetUserByUID, protocol.WinbindCmdGetGroupByGID:
		uid := binary.LittleEndian.Uint32(req.Agent[40:44])
		if uid == 0 {
			uid = req.UID
		}
		attrs["target_id"] = strconv.FormatUint(uint64(uid), 10)
	case protocol.WinbindCmdCheckMachineAccount:
		setRequestString(attrs, "request_domain_sid", extractCheckMachAccDomainSID(req))
		if rid, ok := extractCheckMachAccRID(req, data); ok {
			attrs["target_rid"] = strconv.FormatUint(uint64(rid), 10)
		}
	case compatWinbinddXIDsToSIDs:
		var sideband []byte
		if int(req.Length) > 0 && len(data) > int(req.Length) {
			sideband = data[int(req.Length):]
		}
		addXIDRequestAttributes(attrs, sideband)
	}
}

func setRequestString(attrs map[string]string, key, value string) {
	if value != "" {
		attrs[key] = formatString(value)
	}
}

func addLookupNameRequestAttributes(attrs map[string]string, meta traceMetadata, req *protocol.WinbinddRequest) {
	domain, name := extractLookupNameComponents(meta, req)
	setRequestString(attrs, "lookup_domain", domain)
	if name == "" {
		name = extractRequestTargetName(meta, req)
	}
	if name == "" {
		name = protocol.ExtractString(req.Data[:])
	}
	setRequestString(attrs, "lookup_name", name)
}

func addXIDRequestAttributes(attrs map[string]string, sideband []byte) {
	xids := parseXIDList(sideband)
	if len(xids) == 0 {
		return
	}
	attrs["xid_count"] = strconv.Itoa(len(xids))
	attrs["xid_sample"] = formatListSample(xids, samplePreviewLimit)
	if len(xids) != 1 {
		return
	}
	kind, id, ok := winbindxid.ParseToken(xids[0])
	if !ok {
		return
	}
	switch kind {
	case 'G':
		attrs["target_gid"] = strconv.FormatUint(uint64(id), 10)
	case 'U':
		attrs["target_uid"] = strconv.FormatUint(uint64(id), 10)
	case 'B':
		attrs["target_uid_gid"] = strconv.FormatUint(uint64(id), 10)
	}
}

func addAuthRequestAttributes(attrs map[string]string, req *protocol.WinbinddRequest, data []byte, showSensitive bool) {
	if user := extractCompatCmd13AuthUsername(req); user != "" {
		attrs["auth_username"] = formatString(user)
	}
	pass := extractCompatCmd13AuthPassword(req, data)
	if pass == "" {
		return
	}
	if !showSensitive {
		pass = maskAuthPassword(pass)
	}
	attrs["auth_password"] = formatString(pass)
}

func extractResponseAttributes(meta traceMetadata, data []byte, cmd uint32) map[string]string {
	return extractResponseAttributesForCmd(meta, data, cmd, "")
}

func addTrustDomainAttributes(attrs map[string]string, extra []byte) {
	if len(extra) == 0 {
		return
	}
	entries := parseTrustDomEntries(extra)
	attrs["trustdom_entries"] = strconv.Itoa(len(entries))
	names := make([]string, 0, len(entries))
	summaries := make([]string, 0, len(entries))
	for _, entry := range entries {
		if entry.Domain != "" {
			names = append(names, entry.Domain)
		}
		if entry.Domain != "" || entry.DNSDomain != "" {
			summaries = append(summaries, fmt.Sprintf("%s (%s)", entry.Domain, entry.Status))
		}
	}
	if len(names) > 0 {
		attrs["trustdom_names"] = formatListSample(names, samplePreviewLimit)
	}
	if len(summaries) > 0 {
		attrs["trustdom_sample"] = formatListSample(summaries, samplePreviewLimit)
	}
}

func extractResponseAttributesForCmd(meta traceMetadata, data []byte, cmd uint32, cmdName string) map[string]string {
	attrs := make(map[string]string)
	if len(data) < respHeaderSize {
		attrs["error"] = fmt.Sprintf("short response: %d bytes", len(data))
		return attrs
	}
	effectiveCmd := resolveEffectiveResponseCmd(meta, cmd, cmdName)
	length := binary.LittleEndian.Uint32(data[0:sizeUint32])
	structVersion := binary.LittleEndian.Uint32(data[sizeUint32:respHeaderSize])
	attrs["length"] = strconv.FormatUint(uint64(length), 10)
	attrs["struct_version"] = strconv.FormatUint(uint64(structVersion), 10)

	dataEnd := min(respHeaderSize+respDataSize, len(data))
	payload := data[respHeaderSize:dataEnd]
	var extra []byte
	if dataEnd < len(data) {
		extra = data[dataEnd:]
	}
	attrs[attrKeyDataPreview] = formatBytesPreview(payload, reqDataPreviewBytes)
	if len(extra) > 0 {
		attrs["extra_len"] = strconv.Itoa(len(extra))
		attrs[attrKeyExtraPreview] = formatBytesPreview(extra, reqDataPreviewBytes)
	}

	addResponseRecordAttributes(attrs, effectiveCmd, payload, extra)
	addResponseListAttributes(attrs, effectiveCmd, payload, extra)
	addResponseLookupAttributes(attrs, cmd, effectiveCmd, payload, extra)
	return attrs
}

func addResponseRecordAttributes(attrs map[string]string, effectiveCmd uint32, payload, extra []byte) {
	switch effectiveCmd {
	case protocol.WinbindCmdInfo:
		if len(payload) >= 1+protocol.WinbindFixedStringLen {
			attrs["separator"] = fmt.Sprintf("%q", payload[0])
			version := protocol.ExtractString(payload[1 : 1+protocol.WinbindFixedStringLen])
			attrs["version"] = formatString(version)
		}
	case protocol.WinbindCmdDomainName, protocol.WinbindCmdNetBIOSName:
		if len(payload) >= protocol.WinbindFixedStringLen {
			name := protocol.ExtractString(payload[:protocol.WinbindFixedStringLen])
			attrs["name"] = formatString(name)
		}
	case protocol.WinbindCmdDomainInfo:
		maps.Copy(attrs, decodeDomainInfoAttributes(payload))
	case protocol.WinbindCmdGetDCName:
		maps.Copy(attrs, decodeGetDCNameAttributes(payload, extra))
	case protocol.WinbindCmdGetUserEntry, protocol.WinbindCmdGetUserByUID, protocol.WinbindCmdGetUserBySID:
		maps.Copy(attrs, decodeWinpasswdAttributes(payload))
	case protocol.WinbindCmdDSGetDCName:
		maps.Copy(attrs, decodeDsGetDCNameAttributes(payload))
	case protocol.WinbindCmdGetGroupByName, protocol.WinbindCmdGetGroupByGID:
		maps.Copy(attrs, decodeWingroupAttributes(payload, extra))
	case protocol.WinbindCmdPAMAuth:
		maps.Copy(attrs, decodePamAuthResponseAttributes(payload, extra))
	case compatWinbinddPingDC:
		maps.Copy(attrs, decodePingDCAttributes(payload, extra))
	case protocol.WinbindCmdCheckMachineAccount:
		addMachineAccountAttributes(attrs, payload, extra)
	}
}

func addMachineAccountAttributes(attrs map[string]string, payload, extra []byte) {
	if len(payload) >= protocol.WinbindFixedStringLen {
		if domain := protocol.ExtractString(payload[:protocol.WinbindFixedStringLen]); domain != "" {
			attrs["domain"] = formatString(domain)
		}
	}
	entries := parseCheckMachAccExtra(extra)
	if len(entries) > 0 {
		attrs["machine_account_entries"] = strconv.Itoa(len(entries))
		sample := make([]string, 0, len(entries))
		for _, entry := range entries {
			sample = append(sample, entry.summary())
		}
		attrs["machine_account_sample"] = formatListSample(sample, samplePreviewLimit)
	}
}

func addResponseListAttributes(attrs map[string]string, effectiveCmd uint32, payload, extra []byte) {
	switch effectiveCmd {
	case protocol.WinbindCmdListUsers, protocol.WinbindCmdListGroups:
		if len(extra) > 0 {
			list := parseStringList(extra)
			attrs["list_count"] = strconv.Itoa(len(list))
			attrs["list_sample"] = formatListSample(list, samplePreviewLimit)
		}
	case compatWinbinddXIDsToSIDs:
		addSIDListAttributes(attrs, nil, extra, "")
	case protocol.WinbindCmdGetUserSIDs:
		addSIDListAttributes(attrs, payload, extra, "user_sid")
	case compatWinbinddGetSidAliases, compatWinbinddGetSidAliasesV2:
		addSIDListAttributes(attrs, payload, extra, "alias_sid")
	case protocol.WinbindCmdGetGroups:
		addGIDPayloadAttributes(attrs, payload)
		gids, err := parseGIDsFromExtra(extra)
		if err != nil {
			attrs["gid_parse_error"] = err.Error()
		} else {
			attrs["gid_count_extra"] = strconv.Itoa(len(gids))
			attrs["gids"] = formatUint32List(gids)
		}
	case protocol.WinbindCmdListTrustedDomains:
		if len(payload) >= sizeUint32 {
			trustdomCnt := binary.LittleEndian.Uint32(payload[:sizeUint32])
			attrs["TrustdomCnt"] = strconv.FormatUint(uint64(trustdomCnt), 10)
		}
		addTrustDomainAttributes(attrs, extra)
	}
}

func addSIDListAttributes(attrs map[string]string, payload, extra []byte, firstKey string) {
	if len(payload) >= sizeUint32 {
		attrs["sid_count_header"] = strconv.FormatUint(uint64(binary.LittleEndian.Uint32(payload[:sizeUint32])), 10)
	}
	if len(extra) == 0 {
		return
	}
	sids := parseStringList(extra)
	attrs["sid_count"] = strconv.Itoa(len(sids))
	attrs["sid_sample"] = formatListSample(sids, samplePreviewLimit)
	if firstKey != "" && len(sids) > 0 {
		attrs[firstKey] = formatString(sids[0])
	}
}

func addResponseLookupAttributes(attrs map[string]string, cmd, effectiveCmd uint32, payload, extra []byte) {
	switch effectiveCmd {
	case protocol.WinbindCmdInterfaceVersion, protocol.WinbindCmdInterfaceVersionQuery, protocol.WinbindCmdPing, protocol.WinbindCmdNull:
		addInterfaceVersionAttributes(attrs, cmd, payload, extra)
	case protocol.WinbindCmdLookupName, compatWinbinddLookupName:
		if sid := protocol.ExtractString(payload); sid != "" {
			attrs["sid"] = formatString(sid)
		}
		if len(payload) > fstringBytes {
			attrs["account_type"] = strconv.FormatUint(uint64(payload[fstringBytes]), 10)
		}
	case protocol.WinbindCmdLookupSID, compatWinbinddLookupSid:
		addLookupSIDAttributes(attrs, payload)
	}
}

func addLookupSIDAttributes(attrs map[string]string, payload []byte) {
	const width = protocol.WinbindFixedStringLen
	if len(payload) >= width {
		if domain := protocol.ExtractString(payload[:width]); domain != "" {
			attrs["domain"] = formatString(domain)
		}
	}
	if len(payload) >= width*2 {
		if name := protocol.ExtractString(payload[width : width*2]); name != "" {
			attrs["name"] = formatString(name)
		}
	}
	if len(payload) >= width*2+sizeUint32 {
		accountType := binary.LittleEndian.Uint32(payload[width*2 : width*2+sizeUint32])
		attrs["account_type"] = strconv.FormatUint(uint64(accountType), 10)
	}
}

func addInterfaceVersionAttributes(attrs map[string]string, cmd uint32, payload, extra []byte) {
	if cmd == protocol.WinbindCmdPing {
		if kind, xid, ok := parseSID2XIDExtra(extra); ok {
			id := strconv.FormatUint(uint64(xid), 10)
			attrs["xid_type_abbrev"] = string(kind)
			attrs["xid"] = id
			switch kind {
			case 'U':
				attrs["xid_type"] = "user"
				attrs["uid"] = id
			case 'G':
				attrs["xid_type"] = "group"
				attrs["gid"] = id
			default:
				attrs["xid_type"] = labelUnknown
			}
			return
		}
	}
	if len(payload) >= sizeUint32 {
		attrs["interface_version"] = strconv.FormatUint(uint64(binary.LittleEndian.Uint32(payload[:sizeUint32])), 10)
	}
}

func decodeDomainInfoAttributes(payload []byte) map[string]string {
	attrs := make(map[string]string)
	var info protocol.WinbinddDomainInfo
	size := binary.Size(info)
	if size <= 0 || len(payload) < size {
		attrs["domain_info_error"] = fmt.Sprintf("need %d bytes, have %d", size, len(payload))
		return attrs
	}
	if err := binary.Read(bytes.NewReader(payload[:size]), binary.LittleEndian, &info); err != nil {
		attrs["domain_info_error"] = err.Error()
		return attrs
	}

	attrs["name"] = formatString(protocol.ExtractString(info.Name[:]))
	attrs["dns_domain"] = formatString(protocol.ExtractString(info.AltName[:]))
	attrs["sid"] = formatString(protocol.ExtractString(info.SID[:]))
	attrs["native_mode"] = strconv.FormatUint(uint64(info.NativeMode), 10)
	attrs["active_directory"] = strconv.FormatUint(uint64(info.ActiveDirectory), 10)
	attrs["primary"] = strconv.FormatUint(uint64(info.Primary), 10)

	return attrs
}

func decodeGetDCNameAttributes(payload []byte, extra []byte) map[string]string {
	attrs := make(map[string]string)
	dcName, dcIP := parseGetDCNameResult(payload, extra)
	if dcName == "" {
		attrs["dc_info_error"] = "missing dc_name"
		return attrs
	}
	attrs["dc_name"] = formatString(dcName)
	if dcIP != "" {
		attrs["dc_ip"] = formatString(dcIP)
	}

	return attrs
}

func decodePamAuthResponseAttributes(payload []byte, extra []byte) map[string]string {
	attrs := make(map[string]string)
	if len(payload) >= sizeUint32 {
		attrs["nt_status_code"] = strconv.FormatUint(uint64(binary.LittleEndian.Uint32(payload[:sizeUint32])), 10)
	}
	statusOffset := sizeUint32
	if len(payload) >= statusOffset+protocol.WinbindFixedStringLen {
		if status := protocol.ExtractString(payload[statusOffset : statusOffset+protocol.WinbindFixedStringLen]); status != "" {
			attrs["nt_status"] = formatString(status)
		}
	}
	messageOffset := statusOffset + protocol.WinbindFixedStringLen
	if len(payload) >= messageOffset+protocol.WinbindFixedStringLen {
		if message := protocol.ExtractString(payload[messageOffset : messageOffset+protocol.WinbindFixedStringLen]); message != "" {
			attrs["pam_message"] = formatString(message)
		}
	}
	pamErrorOffset := messageOffset + protocol.WinbindFixedStringLen
	if len(payload) >= pamErrorOffset+sizeUint32 {
		pamError := binary.LittleEndian.Uint32(payload[pamErrorOffset : pamErrorOffset+sizeUint32])
		attrs["pam_error"] = strconv.FormatUint(uint64(pamError), 10)
	}
	regions := findNonZeroRegions(payload, 0)
	attrs["pam_data_nonzero_regions"] = strconv.Itoa(len(regions))
	tailStart := pamErrorOffset
	tailRegions := findNonZeroRegions(payload, tailStart)
	attrs["pam_data_tail_nonzero_regions"] = strconv.Itoa(len(tailRegions))
	if len(extra) > 0 {
		entries := parseStringList(extra)
		attrs["pam_extra_entries"] = strconv.Itoa(len(entries))
		if len(entries) > 0 {
			attrs["pam_extra_sample"] = formatListSample(entries, samplePreviewLimit)
		}
		decodedEntries, malformedCount := parsePamAuthExtraEntries(entries)
		if len(decodedEntries) > 0 {
			attrs["pam_extra_attr_counts"] = formatPamAuthAttrCounts(decodedEntries)
			attrs["pam_extra_decoded_sample"] = formatPamAuthDecodedSample(decodedEntries, samplePreviewLimit)
		}
		if malformedCount > 0 {
			attrs["pam_extra_malformed"] = strconv.Itoa(malformedCount)
		}
	}
	return attrs
}

type pamAuthExtraEntry struct {
	principal     string
	principalType string
	rid           uint32
	hasRID        bool
	attrMask      uint32
	flags         []string
}

type nonZeroRegion struct {
	offset int
	data   []byte
}

func addGIDPayloadAttributes(attrs map[string]string, payload []byte) {
	if len(payload) < 4 {
		return
	}
	headerCount := binary.LittleEndian.Uint32(payload[:4])
	attrs["gid_count_header"] = strconv.FormatUint(uint64(headerCount), 10)
	offset, tail := extractTrailingNonZeroSuffix(payload, 4)
	if len(tail) == 0 {
		return
	}
	attrs["data_tail_offset"] = strconv.Itoa(offset)
	attrs["data_tail_len"] = strconv.Itoa(len(tail))
	attrs["data_tail_hex"] = formatBytesPreview(tail, 0)
	if len(tail)%4 == 0 {
		tailU32 := parseUint32ListLE(tail)
		formatted := formatUint32List(tailU32)
		attrs["data_tail_u32"] = formatted
		if uint64(len(tailU32)) == uint64(headerCount) {
			attrs["gids_from_data_tail"] = formatted
		}
	}
	if len(tail) == 8 {
		attrs["data_tail_u64_le"] = fmt.Sprintf("0x%016x", binary.LittleEndian.Uint64(tail))
	}
}

type pamAuthFieldDef struct {
	name   string
	offset int
	size   int
	kind   string
}

func pamAuthResponseFieldDefs() []pamAuthFieldDef {
	f := protocol.WinbindFixedStringLen
	const (
		u32 = sizeUint32
		u64 = sizeUint64
		key = sizeSessionKey
	)
	base := u32 + f + f + u32 + key + u64 + f + u32
	defs := []pamAuthFieldDef{
		{name: "auth.nt_status", offset: 0, size: u32, kind: pamFieldKindU32},
		{name: "auth.nt_status_string", offset: u32, size: f, kind: pamFieldKindFString},
		{name: "auth.error_string", offset: u32 + f, size: f, kind: pamFieldKindFString},
		{name: "auth.pam_error", offset: u32 + f*2, size: u32, kind: pamFieldKindU32},
		{name: "auth.user_session_key", offset: u32 + f*2 + u32, size: key, kind: pamFieldKindBytes},
		{name: "auth.first_8_lm_hash", offset: u32 + f*2 + u32 + key, size: u64, kind: pamFieldKindBytes},
		{name: "auth.krb5ccname", offset: u32 + f*2 + u32 + key + u64, size: f, kind: pamFieldKindFString},
		{name: "auth.reject_reason", offset: u32 + f*2 + u32 + key + u64 + f, size: u32, kind: pamFieldKindU32},
		{name: "auth.authoritative", offset: base, size: 1, kind: pamFieldKindU8},
		{name: "auth.validation_level", offset: base + sizeUint16, size: sizeUint16, kind: pamFieldKindU16},
		{name: "auth.policy.min_length_password", offset: pamPolicyMinLenOffset, size: u32, kind: pamFieldKindU32},
		{name: "auth.policy.password_history", offset: pamPolicyMinLenOffset + u32, size: u32, kind: pamFieldKindU32},
		{name: "auth.policy.password_properties", offset: pamPolicyMinLenOffset + u32*2, size: u32, kind: pamFieldKindU32},
		{name: "auth.policy.padding", offset: pamPolicyMinLenOffset + u32*3, size: u32, kind: pamFieldKindU32},
		{name: "auth.policy.expire", offset: pamPolicyMinLenOffset + u32*4, size: u64, kind: pamFieldKindTime64},
		{name: "auth.policy.min_passwordage", offset: pamPolicyMinLenOffset + u32*4 + u64, size: u64, kind: pamFieldKindTime64},
		{name: "auth.info3.logon_time", offset: pamInfo3LogonTimeOffset, size: u64, kind: pamFieldKindTime64},
		{name: "auth.info3.logoff_time", offset: pamInfo3LogonTimeOffset + u64, size: u64, kind: pamFieldKindTime64},
		{name: "auth.info3.kickoff_time", offset: pamInfo3LogonTimeOffset + u64*2, size: u64, kind: pamFieldKindTime64},
		{name: "auth.info3.pass_last_set_time", offset: pamInfo3LogonTimeOffset + u64*3, size: u64, kind: pamFieldKindTime64},
		{name: "auth.info3.pass_can_change_time", offset: pamInfo3LogonTimeOffset + u64*4, size: u64, kind: pamFieldKindTime64},
		{name: "auth.info3.pass_must_change_time", offset: pamInfo3LogonTimeOffset + u64*5, size: u64, kind: pamFieldKindTime64},
		{name: "auth.info3.logon_count", offset: pamInfo3LogonCountOffset, size: u32, kind: pamFieldKindU32},
		{name: "auth.info3.bad_pw_count", offset: pamInfo3LogonCountOffset + u32, size: u32, kind: pamFieldKindU32},
		{name: "auth.info3.user_rid", offset: pamInfo3LogonCountOffset + u32*2, size: u32, kind: pamFieldKindU32},
		{name: "auth.info3.group_rid", offset: pamInfo3LogonCountOffset + u32*3, size: u32, kind: pamFieldKindU32},
		{name: "auth.info3.num_groups", offset: pamInfo3LogonCountOffset + u32*4, size: u32, kind: pamFieldKindU32},
		{name: "auth.info3.user_flgs", offset: pamInfo3LogonCountOffset + u32*5, size: u32, kind: pamFieldKindU32},
		{name: "auth.info3.acct_flags", offset: pamInfo3LogonCountOffset + u32*6, size: u32, kind: pamFieldKindU32},
		{name: "auth.info3.num_other_sids", offset: pamInfo3LogonCountOffset + u32*7, size: u32, kind: pamFieldKindU32},
		{name: "auth.info3.dom_sid", offset: pamInfo3DomSIDOffset, size: f, kind: pamFieldKindFString},
		{name: "auth.info3.user_name", offset: pamInfo3DomSIDOffset + f, size: f, kind: pamFieldKindFString},
		{name: "auth.info3.full_name", offset: pamInfo3DomSIDOffset + f*2, size: f, kind: pamFieldKindFString},
		{name: "auth.info3.logon_script", offset: pamInfo3DomSIDOffset + f*3, size: f, kind: pamFieldKindFString},
		{name: "auth.info3.profile_path", offset: pamInfo3DomSIDOffset + f*4, size: f, kind: pamFieldKindFString},
		{name: "auth.info3.home_dir", offset: pamInfo3DomSIDOffset + f*5, size: f, kind: pamFieldKindFString},
		{name: "auth.info3.dir_drive", offset: pamInfo3DomSIDOffset + f*6, size: f, kind: pamFieldKindFString},
		{name: "auth.info3.logon_srv", offset: pamInfo3DomSIDOffset + f*7, size: f, kind: pamFieldKindFString},
		{name: "auth.info3.logon_dom", offset: pamInfo3DomSIDOffset + f*8, size: f, kind: pamFieldKindFString},
		{name: "auth.info6.dns_domainname", offset: pamInfo6DNSDomainOffset, size: f, kind: pamFieldKindFString},
		{name: "auth.info6.principal_name", offset: pamInfo6DNSDomainOffset + f, size: f, kind: pamFieldKindFString},
		{name: "auth.unix_username", offset: pamInfo6DNSDomainOffset + f*2, size: f, kind: pamFieldKindFString},
	}
	return defs
}

func pamAuthFieldForOffset(offset int) (pamAuthFieldDef, bool) {
	for _, field := range pamAuthResponseFieldDefs() {
		if offset >= field.offset && offset < field.offset+field.size {
			return field, true
		}
	}
	return pamAuthFieldDef{}, false
}

func describePamAuthFieldValue(payload []byte, field pamAuthFieldDef) string {
	if field.offset < 0 || field.offset >= len(payload) {
		return ""
	}
	end := min(field.offset+field.size, len(payload))
	if end <= field.offset {
		return ""
	}
	value := payload[field.offset:end]

	switch field.kind {
	case pamFieldKindFString:
		text := protocol.ExtractString(value)
		if text == "" {
			return "text=\"\""
		}
		return "text=" + strconv.Quote(text)
	case pamFieldKindU32:
		if len(value) >= sizeUint32 {
			v := binary.LittleEndian.Uint32(value[:sizeUint32])
			return fmt.Sprintf("u32=%d (0x%08X)", v, v)
		}
	case pamFieldKindU16:
		if len(value) >= sizeUint16 {
			v := binary.LittleEndian.Uint16(value[:sizeUint16])
			return fmt.Sprintf("u16=%d (0x%04X)", v, v)
		}
	case pamFieldKindU8:
		if len(value) >= 1 {
			return fmt.Sprintf("u8=%d (0x%02X)", value[0], value[0])
		}
	case pamFieldKindTime64:
		if len(value) >= sizeUint64 {
			v := binary.LittleEndian.Uint64(value[:sizeUint64])
			return fmt.Sprintf("time64=0x%016X", v)
		}
	case pamFieldKindBytes:
		return "hex=" + hex.EncodeToString(value)
	}

	return "hex=" + hex.EncodeToString(value)
}

func parsePamAuthExtraEntries(lines []string) ([]pamAuthExtraEntry, int) {
	decoded := make([]pamAuthExtraEntry, 0, len(lines))
	malformed := 0
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		principal, maskText, found := strings.Cut(line, ":")
		principal = strings.TrimSpace(principal)
		maskText = strings.TrimSpace(maskText)
		if !found || principal == "" {
			malformed++
			continue
		}
		mask64, err := strconv.ParseUint(maskText, 0, 32)
		if err != nil {
			malformed++
			continue
		}
		decoded = append(decoded, classifyPamAuthPrincipal(principal, uint32(mask64)))
	}
	return decoded, malformed
}

func classifyPamAuthPrincipal(principal string, mask uint32) pamAuthExtraEntry {
	entry := pamAuthExtraEntry{principal: principal, attrMask: mask, flags: decodeTokenGroupAttrFlags(mask)}
	switch {
	case strings.HasPrefix(principal, "0x"), strings.HasPrefix(principal, "0X"):
		entry.principalType = "hex"
		if rid, err := strconv.ParseUint(principal, 0, 32); err == nil {
			entry.principalType, entry.rid, entry.hasRID = "rid", uint32(rid), true
		}
	case strings.HasPrefix(principal, "S-"):
		entry.principalType = "sid"
	default:
		entry.principalType = labelUnknown
	}
	return entry
}

func decodeTokenGroupAttrFlags(mask uint32) []string {
	type bitName struct {
		mask uint32
		name string
	}
	known := []bitName{
		{0x00000001, "MANDATORY"},
		{0x00000002, "ENABLED_BY_DEFAULT"},
		{0x00000004, "ENABLED"},
		{0x00000008, "OWNER"},
		{0x00000010, "USE_FOR_DENY_ONLY"},
		{0x00000020, "INTEGRITY"},
		{0x00000040, "INTEGRITY_ENABLED"},
		{0x20000000, "RESOURCE"},
		{0xC0000000, "LOGON_ID"},
	}
	flags := make([]string, 0, len(known))
	remaining := mask
	for _, bit := range known {
		if bit.mask == 0 {
			continue
		}
		if (mask & bit.mask) == bit.mask {
			flags = append(flags, bit.name)
			remaining &^= bit.mask
		}
	}
	if remaining != 0 {
		flags = append(flags, fmt.Sprintf("UNKNOWN(0x%08X)", remaining))
	}
	if len(flags) == 0 {
		flags = append(flags, "NONE")
	}
	return flags
}

func formatPamAuthAttrCounts(entries []pamAuthExtraEntry) string {
	if len(entries) == 0 {
		return "[]"
	}
	counts := make(map[uint32]int)
	for _, entry := range entries {
		counts[entry.attrMask]++
	}
	masks := make([]uint32, 0, len(counts))
	for mask := range counts {
		masks = append(masks, mask)
	}
	slices.Sort(masks)
	parts := make([]string, 0, len(masks))
	for _, mask := range masks {
		parts = append(parts, fmt.Sprintf("0x%08X=%d", mask, counts[mask]))
	}
	return "[" + strings.Join(parts, ", ") + "]"
}

func formatPamAuthDecodedSample(entries []pamAuthExtraEntry, limit int) string {
	if len(entries) == 0 {
		return "[]"
	}
	if limit > 0 && len(entries) > limit {
		entries = entries[:limit]
	}
	items := make([]string, 0, len(entries))
	for _, entry := range entries {
		principalDesc := entry.principal
		if entry.principalType == "rid" && entry.hasRID {
			principalDesc = fmt.Sprintf("RID 0x%08X (%d)", entry.rid, entry.rid)
		}
		items = append(items, fmt.Sprintf("%s attrs=0x%08X [%s]", principalDesc, entry.attrMask, strings.Join(entry.flags, ", ")))
	}
	return formatListSample(items, limit)
}

// decodeDsGetDCNameAttributes decodes WINBINDD_DSGETDCNAME response attributes
// Response structure: Fields 0-2 are fixed-size 256-byte fstring fields,
// Fields 3-8 are variable-length data with specific offsets discovered from reference implementation
func decodeDsGetDCNameAttributes(payload []byte) map[string]string {
	attrs := make(map[string]string)

	if len(payload) < 1544+9 { // Minimum size to hold all fields including site name
		attrs["dsgetdcname_error"] = fmt.Sprintf("need 1553 bytes minimum, have %d", len(payload))
		return attrs
	}

	for _, field := range []struct {
		name string
		data []byte
	}{
		{name: "dc_unc", data: payload[:256]},
		{name: "dc_address", data: payload[256:512]},
		{name: "dc_address_type", data: payload[512:768]},
		{name: "domain_guid", data: payload[516:]},
		{name: "domain_name", data: payload[772:]},
		{name: "forest_name", data: payload[1028:]},
		{name: "dc_site_name", data: payload[1544:]},
	} {
		if value := protocol.ExtractString(field.data); value != "" {
			attrs[field.name] = value
		}
	}
	flags := binary.LittleEndian.Uint32(payload[1284:1288])
	attrs["dc_flags"] = fmt.Sprintf("0x%08x", flags)

	return attrs
}

func decodeWinpasswdAttributes(payload []byte) map[string]string {
	attrs := make(map[string]string)
	var passwd protocol.Winpasswd
	size := binary.Size(passwd)
	if size <= 0 || len(payload) < size {
		attrs["passwd_error"] = fmt.Sprintf("need %d bytes, have %d", size, len(payload))
		return attrs
	}
	if err := binary.Read(bytes.NewReader(payload[:size]), binary.LittleEndian, &passwd); err != nil {
		attrs["passwd_error"] = err.Error()
		return attrs
	}
	attrs["pw_name"] = formatString(protocol.ExtractString(passwd.PWName[:]))
	attrs["pw_uid"] = strconv.FormatUint(uint64(passwd.PWUID), 10)
	attrs["pw_gid"] = strconv.FormatUint(uint64(passwd.PWGID), 10)
	attrs["pw_gecos"] = formatString(protocol.ExtractString(passwd.PWGecos[:]))
	attrs["pw_dir"] = formatString(protocol.ExtractString(passwd.PWDir[:]))
	attrs["pw_shell"] = formatString(protocol.ExtractString(passwd.PWShell[:]))
	attrs["passwd_line"] = formatString(fmt.Sprintf(
		"%s:*:%d:%d:%s:%s:%s",
		protocol.ExtractString(passwd.PWName[:]),
		passwd.PWUID,
		passwd.PWGID,
		protocol.ExtractString(passwd.PWGecos[:]),
		protocol.ExtractString(passwd.PWDir[:]),
		protocol.ExtractString(passwd.PWShell[:]),
	))
	return attrs
}

func decodeWingroupAttributes(payload []byte, extra []byte) map[string]string {
	attrs := make(map[string]string)
	var grp protocol.Wingroup
	size := binary.Size(grp)
	if size <= 0 || len(payload) < size {
		attrs["group_error"] = fmt.Sprintf("need %d bytes, have %d", size, len(payload))
		return attrs
	}
	if err := binary.Read(bytes.NewReader(payload[:size]), binary.LittleEndian, &grp); err != nil {
		attrs["group_error"] = err.Error()
		return attrs
	}
	attrs["gr_name"] = formatString(protocol.ExtractString(grp.GRName[:]))
	attrs["gr_gid"] = strconv.FormatUint(uint64(grp.GRGID), 10)
	attrs["gr_members"] = strconv.FormatUint(uint64(grp.NumGrMem), 10)
	if len(extra) > 0 {
		list := parseStringList(extra)
		attrs["gr_members_sample"] = formatListSample(list, 5)
	}
	return attrs
}
