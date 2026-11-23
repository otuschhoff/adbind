package main

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/otuschhoff/adbind/pkg/protocol"
)

func extractRequestAttributes(meta traceMetadata, data []byte, showSensitive ...bool) map[string]string {
	showSensitiveOutput := len(showSensitive) > 0 && showSensitive[0]
	attrs := make(map[string]string)
	if len(data) < 24 {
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
	if req.Cmd != protocol.WINBINDD_LOOKUPSID && req.Cmd != compatWinbinddLookupSid {
		if lookup := extractLookupNameFromAgentField(meta, req); lookup != "" {
			attrs["agent_lookup"] = formatString(lookup)
		}
	}
	attrs["agent_extra"] = formatString(protocol.ExtractString(req.AgentExtra[:]))
	attrs["uid"] = strconv.FormatUint(uint64(req.UID), 10)
	attrs["gid"] = strconv.FormatUint(uint64(req.GID), 10)
	attrs["data_preview"] = formatDataValue(req.Data[:])
	if req.ExtraLen > 0 {
		attrs["extra_preview"] = formatBytesPreview(req.ExtraData, 64)
	}
	var sideband []byte
	if int(req.Length) > 0 && len(data) > int(req.Length) {
		sideband = data[int(req.Length):]
	}

	switch req.Cmd {
	case protocol.WINBINDD_GETPWNAM, protocol.WINBINDD_GETGRNAM, protocol.WINBINDD_GETGROUPS:
		name := extractRequestTargetName(meta, req)
		if name != "" {
			attrs["target_name"] = formatString(name)
		}
	case protocol.WINBINDD_GETPWSID, compatWinbinddGetPwSid:
		sid := extractGetPwSidTargetSID(req)
		if sid != "" {
			attrs["target_sid"] = formatString(sid)
		}
	case protocol.WINBINDD_GETUSERSIDS, compatWinbinddGetUserSIDs, compatWinbinddGetUserDomGroups, compatWinbinddGetSidAliases, compatWinbinddGetSidAliasesV2:
		sid := extractGetUserSIDsSID(req, data)
		if sid != "" {
			attrs["target_sid"] = formatString(sid)
		}
	case protocol.WINBINDD_LOOKUPNAME, compatWinbinddLookupName:
		if isCompatCmd13PamAuthRequest(meta, req) {
			if user := extractCompatCmd13AuthUsername(req); user != "" {
				attrs["auth_username"] = formatString(user)
			}
			if pass := extractCompatCmd13AuthPassword(req, data); pass != "" {
				if showSensitiveOutput {
					attrs["auth_password"] = formatString(pass)
				} else {
					attrs["auth_password"] = formatString(maskAuthPassword(pass))
				}
			}
			break
		}
		domain, name := extractLookupNameComponents(meta, req)
		if domain != "" {
			attrs["lookup_domain"] = formatString(domain)
		}
		if name == "" {
			name = extractRequestTargetName(meta, req)
		}
		if name == "" {
			name = protocol.ExtractString(req.Data[:])
		}
		if name != "" {
			attrs["lookup_name"] = formatString(name)
		}
	case protocol.WINBINDD_PAM_AUTH:
		if user := extractCompatCmd13AuthUsername(req); user != "" {
			attrs["auth_username"] = formatString(user)
		}
		if pass := extractCompatCmd13AuthPassword(req, data); pass != "" {
			if showSensitiveOutput {
				attrs["auth_password"] = formatString(pass)
			} else {
				attrs["auth_password"] = formatString(maskAuthPassword(pass))
			}
		}
	case protocol.WINBINDD_LOOKUPSID, compatWinbinddLookupSid:
		sid := extractGetPwSidTargetSID(req)
		if sid != "" {
			attrs["target_sid"] = formatString(sid)
		}
	case protocol.WINBINDD_PING:
		if sid, ok := extractSIDToUIDSideband(req, data); ok {
			attrs["agent_lookup"] = formatString(sid)
			attrs["lookup_sid"] = formatString(sid)
		}
	case protocol.WINBINDD_GETPWENT:
		if isCompatGetDCNameRequest(meta, req) {
			domain := extractGetDCNameTargetDomain(req)
			if domain != "" {
				attrs["target_domain"] = formatString(domain)
			}
		}
	case protocol.WINBINDD_GETDCNAME:
		domain := extractGetDCNameTargetDomain(req)
		if domain != "" {
			attrs["target_domain"] = formatString(domain)
		}
	case protocol.WINBINDD_GETPWUID, protocol.WINBINDD_GETGRGID:
		uid := binary.LittleEndian.Uint32(req.Agent[40:44])
		if uid == 0 {
			uid = req.UID
		}
		attrs["target_id"] = strconv.FormatUint(uint64(uid), 10)
	case protocol.WINBINDD_CHECK_MACHACC:
		domainSID := extractCheckMachAccDomainSID(req)
		if domainSID != "" {
			attrs["request_domain_sid"] = formatString(domainSID)
		}
		if rid, ok := extractCheckMachAccRID(req, data); ok {
			attrs["target_rid"] = strconv.FormatUint(uint64(rid), 10)
		}
	case compatWinbinddXIDsToSIDs:
		xids := parseXIDList(sideband)
		if len(xids) > 0 {
			attrs["xid_count"] = strconv.Itoa(len(xids))
			attrs["xid_sample"] = formatListSample(xids, 5)
			if len(xids) == 1 {
				if kind, id, ok := parseXIDToken(xids[0]); ok {
					switch kind {
					case 'G':
						attrs["target_gid"] = strconv.FormatUint(uint64(id), 10)
					case 'U':
						attrs["target_uid"] = strconv.FormatUint(uint64(id), 10)
					case 'B':
						attrs["target_uid_gid"] = strconv.FormatUint(uint64(id), 10)
					}
				}
			}
		}
	}

	return attrs
}

func extractResponseAttributes(meta traceMetadata, data []byte, cmd uint32) map[string]string {
	return extractResponseAttributesForCmd(meta, data, cmd, "")
}

func extractResponseAttributesForCmd(meta traceMetadata, data []byte, cmd uint32, cmdName string) map[string]string {
	attrs := make(map[string]string)
	if len(data) < 8 {
		attrs["error"] = fmt.Sprintf("short response: %d bytes", len(data))
		return attrs
	}
	effectiveCmd := resolveEffectiveResponseCmd(meta, cmd, cmdName)
	length := binary.LittleEndian.Uint32(data[0:4])
	structVersion := binary.LittleEndian.Uint32(data[4:8])
	attrs["length"] = strconv.FormatUint(uint64(length), 10)
	attrs["struct_version"] = strconv.FormatUint(uint64(structVersion), 10)

	dataStart := 8
	dataEnd := dataStart + 4000
	if dataEnd > len(data) {
		dataEnd = len(data)
	}
	payload := data[dataStart:dataEnd]
	var extra []byte
	if len(data) > dataStart+4000 {
		extra = data[dataStart+4000:]
	}
	attrs["data_preview"] = formatBytesPreview(payload, 64)
	if len(extra) > 0 {
		attrs["extra_len"] = strconv.Itoa(len(extra))
		attrs["extra_preview"] = formatBytesPreview(extra, 64)
	}

	switch effectiveCmd {
	case protocol.WINBINDD_INFO:
		if len(payload) >= 1+protocol.FSTRING_LEN {
			attrs["separator"] = fmt.Sprintf("%q", payload[0])
			version := protocol.ExtractString(payload[1 : 1+protocol.FSTRING_LEN])
			attrs["version"] = formatString(version)
		}
	case protocol.WINBINDD_DOMAIN_NAME, protocol.WINBINDD_NETBIOS_NAME:
		if len(payload) >= protocol.FSTRING_LEN {
			name := protocol.ExtractString(payload[:protocol.FSTRING_LEN])
			attrs["name"] = formatString(name)
		}
	case protocol.WINBINDD_DOMAIN_INFO:
		for key, value := range decodeDomainInfoAttributes(payload) {
			attrs[key] = value
		}
	case protocol.WINBINDD_GETDCNAME:
		for key, value := range decodeGetDCNameAttributes(payload, extra) {
			attrs[key] = value
		}
	case protocol.WINBINDD_GETPWENT:
		for key, value := range decodeWinpasswdAttributes(payload) {
			attrs[key] = value
		}
	case protocol.WINBINDD_GETPWUID, protocol.WINBINDD_GETPWSID:
		for key, value := range decodeWinpasswdAttributes(payload) {
			attrs[key] = value
		}
	case protocol.WINBINDD_DSGETDCNAME:
		for key, value := range decodeDsGetDCNameAttributes(payload) {
			attrs[key] = value
		}
	case protocol.WINBINDD_INTERFACE_VERSION_OP, protocol.WINBINDD_INTERFACE_VERSION_QUERY, protocol.WINBINDD_PING, protocol.WINBINDD_NULL:
		if cmd == protocol.WINBINDD_PING {
			if kind, xid, ok := parseSID2XIDExtra(extra); ok {
				attrs["xid_type_abbrev"] = string(kind)
				id := strconv.FormatUint(uint64(xid), 10)
				attrs["xid"] = id
				switch kind {
				case 'U':
					attrs["xid_type"] = "user"
					attrs["uid"] = id
				case 'G':
					attrs["xid_type"] = "group"
					attrs["gid"] = id
				default:
					attrs["xid_type"] = "unknown"
				}
				break
			}
		}
		if len(payload) >= 4 {
			ver := binary.LittleEndian.Uint32(payload[:4])
			attrs["interface_version"] = strconv.FormatUint(uint64(ver), 10)
		}
	case protocol.WINBINDD_GETGRNAM, protocol.WINBINDD_GETGRGID:
		for key, value := range decodeWingroupAttributes(payload, extra) {
			attrs[key] = value
		}
	case protocol.WINBINDD_PAM_AUTH:
		for key, value := range decodePamAuthResponseAttributes(payload, extra) {
			attrs[key] = value
		}
	case compatWinbinddPingDC:
		for key, value := range decodePingDCAttributes(payload, extra) {
			attrs[key] = value
		}
	case protocol.WINBINDD_LIST_USERS, protocol.WINBINDD_LIST_GROUPS:
		if len(extra) > 0 {
			list := parseStringList(extra)
			attrs["list_count"] = strconv.Itoa(len(list))
			attrs["list_sample"] = formatListSample(list, 5)
		}
	case protocol.WINBINDD_CHECK_MACHACC:
		if len(payload) >= protocol.FSTRING_LEN {
			domain := protocol.ExtractString(payload[:protocol.FSTRING_LEN])
			if domain != "" {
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
			attrs["machine_account_sample"] = formatListSample(sample, 5)
		}
	case compatWinbinddXIDsToSIDs:
		if len(extra) > 0 {
			sids := parseStringList(extra)
			attrs["sid_count"] = strconv.Itoa(len(sids))
			attrs["sid_sample"] = formatListSample(sids, 5)
		}
	case protocol.WINBINDD_GETUSERSIDS:
		if len(payload) >= 4 {
			attrs["sid_count_header"] = strconv.FormatUint(uint64(binary.LittleEndian.Uint32(payload[:4])), 10)
		}
		if len(extra) > 0 {
			sids := parseStringList(extra)
			attrs["sid_count"] = strconv.Itoa(len(sids))
			attrs["sid_sample"] = formatListSample(sids, 5)
			if len(sids) > 0 {
				attrs["user_sid"] = formatString(sids[0])
			}
		}
	case compatWinbinddGetSidAliases, compatWinbinddGetSidAliasesV2:
		if len(payload) >= 4 {
			attrs["sid_count_header"] = strconv.FormatUint(uint64(binary.LittleEndian.Uint32(payload[:4])), 10)
		}
		if len(extra) > 0 {
			sids := parseStringList(extra)
			attrs["sid_count"] = strconv.Itoa(len(sids))
			attrs["sid_sample"] = formatListSample(sids, 5)
			if len(sids) > 0 {
				attrs["alias_sid"] = formatString(sids[0])
			}
		}
	case protocol.WINBINDD_GETGROUPS:
		if len(payload) >= 4 {
			headerCount := int(binary.LittleEndian.Uint32(payload[:4]))
			offset, tail := extractTrailingNonZeroSuffix(payload, 4)
			if len(tail) > 0 {
				attrs["data_tail_offset"] = strconv.Itoa(offset)
				attrs["data_tail_len"] = strconv.Itoa(len(tail))
				attrs["data_tail_hex"] = formatBytesPreview(tail, 0)
				if len(tail)%4 == 0 {
					tailU32 := parseUint32ListLE(tail)
					attrs["data_tail_u32"] = formatUint32List(tailU32)
					if headerCount > 0 && len(tailU32) == headerCount {
						attrs["gids_from_data_tail"] = formatUint32List(tailU32)
					}
				}
				if len(tail) == 8 {
					attrs["data_tail_u64_le"] = fmt.Sprintf("0x%016x", binary.LittleEndian.Uint64(tail))
				}
			}
		}
		if len(payload) >= 4 {
			attrs["gid_count_header"] = strconv.FormatUint(uint64(binary.LittleEndian.Uint32(payload[:4])), 10)
		}
		gids, err := parseGIDsFromExtra(extra)
		if err != nil {
			attrs["gid_parse_error"] = err.Error()
		} else {
			attrs["gid_count_extra"] = strconv.Itoa(len(gids))
			attrs["gids"] = formatUint32List(gids)
		}
	case protocol.WINBINDD_LIST_TRUSTDOM:
		if len(payload) >= 4 {
			trustdomCnt := binary.LittleEndian.Uint32(payload[:4])
			attrs["TrustdomCnt"] = strconv.FormatUint(uint64(trustdomCnt), 10)
		}
		if len(extra) > 0 {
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
				attrs["trustdom_names"] = formatListSample(names, 5)
			}
			if len(summaries) > 0 {
				attrs["trustdom_sample"] = formatListSample(summaries, 5)
			}
		}
	case protocol.WINBINDD_LOOKUPNAME, compatWinbinddLookupName:
		if sid := protocol.ExtractString(payload); sid != "" {
			attrs["sid"] = formatString(sid)
		}
		if len(payload) > 256 {
			attrs["account_type"] = strconv.FormatUint(uint64(payload[256]), 10)
		}
	case protocol.WINBINDD_LOOKUPSID, compatWinbinddLookupSid:
		if len(payload) >= protocol.FSTRING_LEN {
			domain := protocol.ExtractString(payload[:protocol.FSTRING_LEN])
			if domain != "" {
				attrs["domain"] = formatString(domain)
			}
		}
		if len(payload) >= protocol.FSTRING_LEN*2 {
			name := protocol.ExtractString(payload[protocol.FSTRING_LEN : protocol.FSTRING_LEN*2])
			if name != "" {
				attrs["name"] = formatString(name)
			}
		}
		if len(payload) >= protocol.FSTRING_LEN*2+4 {
			accountType := binary.LittleEndian.Uint32(payload[protocol.FSTRING_LEN*2 : protocol.FSTRING_LEN*2+4])
			attrs["account_type"] = strconv.FormatUint(uint64(accountType), 10)
		}
	}

	return attrs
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
	if len(payload) >= 4 {
		attrs["nt_status_code"] = strconv.FormatUint(uint64(binary.LittleEndian.Uint32(payload[:4])), 10)
	}
	statusOffset := 4
	if len(payload) >= statusOffset+protocol.FSTRING_LEN {
		if status := protocol.ExtractString(payload[statusOffset : statusOffset+protocol.FSTRING_LEN]); status != "" {
			attrs["nt_status"] = formatString(status)
		}
	}
	messageOffset := statusOffset + protocol.FSTRING_LEN
	if len(payload) >= messageOffset+protocol.FSTRING_LEN {
		if message := protocol.ExtractString(payload[messageOffset : messageOffset+protocol.FSTRING_LEN]); message != "" {
			attrs["pam_message"] = formatString(message)
		}
	}
	pamErrorOffset := messageOffset + protocol.FSTRING_LEN
	if len(payload) >= pamErrorOffset+4 {
		pamError := binary.LittleEndian.Uint32(payload[pamErrorOffset : pamErrorOffset+4])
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
			attrs["pam_extra_sample"] = formatListSample(entries, 5)
		}
		decodedEntries, malformedCount := parsePamAuthExtraEntries(entries)
		if len(decodedEntries) > 0 {
			attrs["pam_extra_attr_counts"] = formatPamAuthAttrCounts(decodedEntries)
			attrs["pam_extra_decoded_sample"] = formatPamAuthDecodedSample(decodedEntries, 5)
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

type pamAuthFieldDef struct {
	name   string
	offset int
	size   int
	kind   string
}

var pamAuthResponseFieldDefs = buildPamAuthResponseFieldDefs()

func buildPamAuthResponseFieldDefs() []pamAuthFieldDef {
	f := protocol.FSTRING_LEN
	defs := []pamAuthFieldDef{
		{name: "auth.nt_status", offset: 0, size: 4, kind: "u32"},
		{name: "auth.nt_status_string", offset: 4, size: f, kind: "fstring"},
		{name: "auth.error_string", offset: 4 + f, size: f, kind: "fstring"},
		{name: "auth.pam_error", offset: 4 + f + f, size: 4, kind: "u32"},
		{name: "auth.user_session_key", offset: 4 + f + f + 4, size: 16, kind: "bytes"},
		{name: "auth.first_8_lm_hash", offset: 4 + f + f + 4 + 16, size: 8, kind: "bytes"},
		{name: "auth.krb5ccname", offset: 4 + f + f + 4 + 16 + 8, size: f, kind: "fstring"},
		{name: "auth.reject_reason", offset: 4 + f + f + 4 + 16 + 8 + f, size: 4, kind: "u32"},
		{name: "auth.authoritative", offset: 4 + f + f + 4 + 16 + 8 + f + 4, size: 1, kind: "u8"},
		{name: "auth.validation_level", offset: 4 + f + f + 4 + 16 + 8 + f + 4 + 2, size: 2, kind: "u16"},
		{name: "auth.policy.min_length_password", offset: 808, size: 4, kind: "u32"},
		{name: "auth.policy.password_history", offset: 812, size: 4, kind: "u32"},
		{name: "auth.policy.password_properties", offset: 816, size: 4, kind: "u32"},
		{name: "auth.policy.padding", offset: 820, size: 4, kind: "u32"},
		{name: "auth.policy.expire", offset: 824, size: 8, kind: "time64"},
		{name: "auth.policy.min_passwordage", offset: 832, size: 8, kind: "time64"},
		{name: "auth.info3.logon_time", offset: 840, size: 8, kind: "time64"},
		{name: "auth.info3.logoff_time", offset: 848, size: 8, kind: "time64"},
		{name: "auth.info3.kickoff_time", offset: 856, size: 8, kind: "time64"},
		{name: "auth.info3.pass_last_set_time", offset: 864, size: 8, kind: "time64"},
		{name: "auth.info3.pass_can_change_time", offset: 872, size: 8, kind: "time64"},
		{name: "auth.info3.pass_must_change_time", offset: 880, size: 8, kind: "time64"},
		{name: "auth.info3.logon_count", offset: 888, size: 4, kind: "u32"},
		{name: "auth.info3.bad_pw_count", offset: 892, size: 4, kind: "u32"},
		{name: "auth.info3.user_rid", offset: 896, size: 4, kind: "u32"},
		{name: "auth.info3.group_rid", offset: 900, size: 4, kind: "u32"},
		{name: "auth.info3.num_groups", offset: 904, size: 4, kind: "u32"},
		{name: "auth.info3.user_flgs", offset: 908, size: 4, kind: "u32"},
		{name: "auth.info3.acct_flags", offset: 912, size: 4, kind: "u32"},
		{name: "auth.info3.num_other_sids", offset: 916, size: 4, kind: "u32"},
		{name: "auth.info3.dom_sid", offset: 920, size: f, kind: "fstring"},
		{name: "auth.info3.user_name", offset: 920 + f, size: f, kind: "fstring"},
		{name: "auth.info3.full_name", offset: 920 + f*2, size: f, kind: "fstring"},
		{name: "auth.info3.logon_script", offset: 920 + f*3, size: f, kind: "fstring"},
		{name: "auth.info3.profile_path", offset: 920 + f*4, size: f, kind: "fstring"},
		{name: "auth.info3.home_dir", offset: 920 + f*5, size: f, kind: "fstring"},
		{name: "auth.info3.dir_drive", offset: 920 + f*6, size: f, kind: "fstring"},
		{name: "auth.info3.logon_srv", offset: 920 + f*7, size: f, kind: "fstring"},
		{name: "auth.info3.logon_dom", offset: 920 + f*8, size: f, kind: "fstring"},
		{name: "auth.info6.dns_domainname", offset: 3224, size: f, kind: "fstring"},
		{name: "auth.info6.principal_name", offset: 3224 + f, size: f, kind: "fstring"},
		{name: "auth.unix_username", offset: 3224 + f*2, size: f, kind: "fstring"},
	}
	return defs
}

func pamAuthFieldForOffset(offset int) (pamAuthFieldDef, bool) {
	for _, field := range pamAuthResponseFieldDefs {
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
	end := field.offset + field.size
	if end > len(payload) {
		end = len(payload)
	}
	if end <= field.offset {
		return ""
	}
	value := payload[field.offset:end]

	switch field.kind {
	case "fstring":
		text := protocol.ExtractString(value)
		if text == "" {
			return "text=\"\""
		}
		return fmt.Sprintf("text=%s", strconv.Quote(text))
	case "u32":
		if len(value) >= 4 {
			return fmt.Sprintf("u32=%d (0x%08X)", binary.LittleEndian.Uint32(value[:4]), binary.LittleEndian.Uint32(value[:4]))
		}
	case "u16":
		if len(value) >= 2 {
			v := binary.LittleEndian.Uint16(value[:2])
			return fmt.Sprintf("u16=%d (0x%04X)", v, v)
		}
	case "u8":
		if len(value) >= 1 {
			return fmt.Sprintf("u8=%d (0x%02X)", value[0], value[0])
		}
	case "time64":
		if len(value) >= 8 {
			v := binary.LittleEndian.Uint64(value[:8])
			return fmt.Sprintf("time64=0x%016X", v)
		}
	case "bytes":
		return fmt.Sprintf("hex=%s", hex.EncodeToString(value))
	}

	return fmt.Sprintf("hex=%s", hex.EncodeToString(value))
}

func parsePamAuthExtraEntries(lines []string) ([]pamAuthExtraEntry, int) {
	decoded := make([]pamAuthExtraEntry, 0, len(lines))
	malformed := 0
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		parts := strings.SplitN(line, ":", 2)
		if len(parts) != 2 {
			malformed++
			continue
		}
		principal := strings.TrimSpace(parts[0])
		maskText := strings.TrimSpace(parts[1])
		if principal == "" || maskText == "" {
			malformed++
			continue
		}
		mask64, err := strconv.ParseUint(maskText, 0, 32)
		if err != nil {
			malformed++
			continue
		}
		entry := pamAuthExtraEntry{
			principal: principal,
			attrMask:  uint32(mask64),
			flags:     decodeTokenGroupAttrFlags(uint32(mask64)),
		}
		if strings.HasPrefix(principal, "0x") || strings.HasPrefix(principal, "0X") {
			if rid64, err := strconv.ParseUint(principal, 0, 32); err == nil {
				entry.principalType = "rid"
				entry.rid = uint32(rid64)
				entry.hasRID = true
			} else {
				entry.principalType = "hex"
			}
		} else if strings.HasPrefix(principal, "S-") {
			entry.principalType = "sid"
		} else {
			entry.principalType = "unknown"
		}
		decoded = append(decoded, entry)
	}
	return decoded, malformed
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
	sort.Slice(masks, func(i, j int) bool { return masks[i] < masks[j] })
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

	// Field 0: dc_unc at offset 0, fixed 256-byte field
	if len(payload) > 0 {
		unc := protocol.ExtractString(payload[0:256])
		if unc != "" {
			attrs["dc_unc"] = unc
		}
	}

	// Field 1: dc_address at offset 256, fixed 256-byte field
	if len(payload) > 256 {
		addr := protocol.ExtractString(payload[256:512])
		if addr != "" {
			attrs["dc_address"] = addr
		}
	}

	// Field 2: dc_address_type at offset 512, fixed 256-byte field (1-byte value)
	if len(payload) > 512 {
		addrType := protocol.ExtractString(payload[512:768])
		if addrType != "" {
			attrs["dc_address_type"] = addrType
		}
	}

	// Field 3: domain_guid at offset 516, variable-length
	if len(payload) > 516 {
		guid := protocol.ExtractString(payload[516:])
		if guid != "" {
			attrs["domain_guid"] = guid
		}
	}

	// Field 4: domain_name at offset 772, variable-length
	if len(payload) > 772 {
		domain := protocol.ExtractString(payload[772:])
		if domain != "" {
			attrs["domain_name"] = domain
		}
	}

	// Field 5: forest_name at offset 1028, variable-length
	if len(payload) > 1028 {
		forest := protocol.ExtractString(payload[1028:])
		if forest != "" {
			attrs["forest_name"] = forest
		}
	}

	// Field 6: dc_flags at offset 1284, uint32 little-endian
	if len(payload) > 1288 {
		flags := binary.LittleEndian.Uint32(payload[1284:1288])
		attrs["dc_flags"] = fmt.Sprintf("0x%08x", flags)
	}

	// Field 7: dc_site_name at offset 1544, variable-length
	if len(payload) > 1544 {
		site := protocol.ExtractString(payload[1544:])
		if site != "" {
			attrs["dc_site_name"] = site
		}
	}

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
