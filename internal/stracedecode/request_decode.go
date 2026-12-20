package stracedecode

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"strconv"
	"strings"

	"github.com/fatih/color"

	"github.com/otuschhoff/adbind/internal/winbindxid"
	"github.com/otuschhoff/adbind/pkg/protocol"
)

// decodeRequest prints a field-by-field request breakdown and returns cmd.
func (r *reportOutput) decodeRequest(meta traceMetadata, data []byte, commonIDs *uidGidInfo) error {
	req, err := protocol.ParseRequest(data)
	if err != nil {
		return fmt.Errorf("decode winbind request: %w", err)
	}

	cmdName := commandNameForRequest(meta, req, data)
	cmdNameStyled := color.New(color.Bold, color.Underline).Sprintf("%s", cmdName)
	r.printf("  request: cmd=%d (%s)\n", req.Cmd, cmdNameStyled)
	if sensitiveCommand(meta, req.Cmd, cmdName) {
		r.printf("  credential-bearing or unclassified request: %d bytes [payload redacted]\n", len(data))
		return nil
	}

	r.printRequestHeader(req, len(data), cmdNameStyled)
	r.printRequestAgents(meta, req, data)
	r.printRequestBody(req, commonIDs)
	if r.dumpPacketHex {
		r.printPacketHexDump("request", data)
	}
	r.printRequestDerived(meta, req, data)
	return nil
}

func (r *reportOutput) printRequestHeader(req *protocol.WinbinddRequest, dataLen int, cmdNameStyled string) {
	if int(req.Length) == dataLen {
		r.printFieldGrey(0, "Length", "uint32", sizeUint32, strconv.FormatUint(uint64(req.Length), 10))
	} else {
		r.printField(0, "Length", "uint32", sizeUint32, strconv.FormatUint(uint64(req.Length), 10))
	}
	r.printField(reqOffCmd, "Cmd", "uint32", sizeUint32, fmt.Sprintf("%d (%s)", req.Cmd, cmdNameStyled))
	r.printFieldConditional(reqOffOrigCmd, "OrigCmd", "uint32", sizeUint32, fmt.Sprintf("%d (%s)", req.OrigCmd, commandName(req.OrigCmd)), req.OrigCmd == 0)
	r.printFieldGrey(reqOffPid, "Pid", "uint32", sizeUint32, strconv.FormatUint(uint64(req.Pid), 10))
	flagsHex := fmt.Sprintf("0x%08x", req.Flags)
	if req.Flags == 0 {
		r.printFieldGrey(reqOffFlags, "Flags", "uint32", sizeUint32, flagsHex)
	} else {
		flagsText := formatWinbindFlags(req.Flags)
		value := highlightNonZeroHex(flagsHex)
		if flagsText != "" {
			value = fmt.Sprintf("%s (%s)", value, flagsText)
		}
		r.printField(reqOffFlags, "Flags", "uint32", sizeUint32, value)
	}
	r.printFieldConditional(reqOffExtraLen, "ExtraLen", "uint32", sizeUint32, strconv.FormatUint(uint64(req.ExtraLen), 10), req.ExtraLen == 0)
}

func (r *reportOutput) printRequestAgents(meta traceMetadata, req *protocol.WinbinddRequest, data []byte) {
	domain := protocol.ExtractString(req.Domain[:])
	agent := protocol.ExtractString(req.Agent[:])
	agentExtra := protocol.ExtractString(req.AgentExtra[:])
	if domain == "" {
		r.printFieldGrey(reqOffDomain, "Domain", "fstring[256]", fstringBytes, formatString(domain))
	} else {
		domainValue := color.New(color.Bold, color.Underline).Sprintf("%s", formatString(domain))
		r.printField(reqOffDomain, "Domain", "fstring[256]", fstringBytes, domainValue)
	}
	if agent == agentWBInfo {
		r.printFieldGrey(reqHeaderSize+protocol.WinbindFixedStringLen, "Agent", "fstring[256]", fstringBytes, formatString(agent))
	} else {
		yellow := color.New(color.FgYellow)
		yellowValue := color.New(color.FgYellow, color.Bold, color.Underline).Sprintf("%s", formatString(agent))
		r.printFieldStyled(reqHeaderSize+protocol.WinbindFixedStringLen, "Agent", "fstring[256]", fstringBytes, yellowValue, yellow)
	}
	r.printRequestAgentDetails(meta, req, data)
	if agentExtra == "" {
		r.printFieldGrey(reqHeaderSize+protocol.WinbindFixedStringLen*2, "AgentExtra", "fstring[256]", fstringBytes, formatString(agentExtra))
	} else {
		groupValue := color.New(color.Bold, color.Underline).Sprintf("%s", formatString(agentExtra))
		r.printField(reqHeaderSize+protocol.WinbindFixedStringLen*2, "AgentExtra", "fstring[256]", fstringBytes, groupValue)
	}
}

func (r *reportOutput) printRequestAgentDetails(meta traceMetadata, req *protocol.WinbinddRequest, data []byte) {
	switch {
	case req.Cmd == protocol.WinbindCmdLookupName, req.Cmd == compatWinbinddLookupName, req.Cmd == protocol.WinbindCmdPAMAuth:
		r.printLookupRequestAgentDetails(meta, req, data)
	case req.Cmd == protocol.WinbindCmdCheckMachineAccount:
		if domainSID := extractCheckMachAccDomainSID(req); domainSID != "" {
			r.printSubField(reqHeaderSize+protocol.WinbindFixedStringLen+agentTargetOffset, "Agent[40:] domain_sid", "string", len(domainSID)+1, formatString(domainSID))
		}
	case req.Cmd == protocol.WinbindCmdGetGroups:
		r.printGetGroupsRequestAgentDetails(req)
	case req.Cmd == protocol.WinbindCmdPing:
		if sid, ok := extractSIDToUIDSideband(req, data); ok {
			r.printSubField(int(req.Length), "sideband SID", "string", len(sid)+1, formatString(sid))
		}
	case req.Cmd == protocol.WinbindCmdGetUserBySID, req.Cmd == compatWinbinddGetPwSid:
		r.printRequestAgentSID(req)
	case req.Cmd == protocol.WinbindCmdGetUserSIDs, req.Cmd == compatWinbinddGetUserSIDs,
		req.Cmd == compatWinbinddGetUserDomGroups, isCompatGetSidAliasesCmd(req.Cmd):
		if sid := extractGetUserSIDsSID(req, data); sid != "" {
			r.printSubField(reqHeaderSize+protocol.WinbindFixedStringLen+agentTargetOffset, "Agent[40:] sid", "string", len(sid)+1, formatString(sid))
		}
	case req.Cmd == protocol.WinbindCmdLookupSID, req.Cmd == compatWinbinddLookupSid:
		r.printRequestAgentSID(req)
	default:
		if lookup := extractLookupNameFromAgentField(meta, req); lookup != "" {
			r.printSubField(reqHeaderSize+protocol.WinbindFixedStringLen+agentTargetOffset, "Agent[40:]", "string", len(lookup)+1, formatString(lookup))
		}
	}
}

func (r *reportOutput) printRequestAgentSID(req *protocol.WinbinddRequest) {
	if sid := extractGetPwSidTargetSID(req); sid != "" {
		r.printSubField(reqHeaderSize+protocol.WinbindFixedStringLen+agentTargetOffset, "Agent[40:] sid", "string", len(sid)+1, formatString(sid))
	}
}

func (r *reportOutput) printLookupRequestAgentDetails(meta traceMetadata, req *protocol.WinbinddRequest, data []byte) {
	domain, name := extractLookupNameComponents(meta, req)
	if isCompatCmd13PamAuthRequest(meta, req) || req.Cmd == protocol.WinbindCmdPAMAuth {
		if user := extractCompatCmd13AuthUsername(req); user != "" {
			r.printSubField(reqHeaderSize+protocol.WinbindFixedStringLen+agentTargetOffset, "Username", "string", len(user)+1, formatString(user))
		}
		if pass := extractCompatCmd13AuthPassword(req, data); pass != "" {
			value := maskAuthPassword(pass)
			r.printSubField(reqHeaderSize+protocol.WinbindFixedStringLen*3+sizeUint64, "Password", "string", len(value)+1, formatString(value))
		}
		return
	}
	baseOffset := reqHeaderSize + protocol.WinbindFixedStringLen + agentTargetOffset
	if domain != "" {
		r.printSubField(baseOffset, "Agent[40:] domain", "string", len(domain)+1, formatString(domain))
	}
	if groupName := extractLookupNameFromAgentExtraField(req); groupName != "" {
		r.printSubField(reqHeaderSize+protocol.WinbindFixedStringLen*2+agentTargetOffset, "AgentExtra[40:] name", "string", len(groupName)+1, formatString(groupName))
		return
	}
	if name == "" {
		return
	}
	nameOffset := baseOffset
	if domain != "" {
		nameOffset += len(domain) + 1
	}
	r.printSubField(nameOffset, "Agent[...] name", "string", len(name)+1, formatString(name))
}

func (r *reportOutput) printGetGroupsRequestAgentDetails(req *protocol.WinbinddRequest) {
	if target := extractFieldValue(req.Agent[:], agentTargetOffset); target != "" && target != agentWBInfo {
		r.printSubField(reqHeaderSize+protocol.WinbindFixedStringLen+agentTargetOffset, "Agent[40:] target", "string", len(target)+1, formatString(target))
		return
	}
	if target := extractFieldValue(req.Agent[:], agentAltTargetOffset); target != "" && target != agentWBInfo {
		r.printSubField(reqHeaderSize+protocol.WinbindFixedStringLen+agentAltTargetOffset, "Agent[32:] target", "string", len(target)+1, formatString(target))
		return
	}
	if target := extractFieldValue(req.AgentExtra[:], agentTargetOffset); target != "" && target != agentWBInfo {
		r.printSubField(reqHeaderSize+protocol.WinbindFixedStringLen*2+agentTargetOffset, "AgentExtra[40:] target", "string", len(target)+1, formatString(target))
	}
}

func (r *reportOutput) printRequestBody(req *protocol.WinbinddRequest, commonIDs *uidGidInfo) {
	if commonIDs != nil {
		r.printFieldGrey(reqHeaderSize+protocol.WinbindFixedStringLen*3, "UID", "uint32", sizeUint32, strconv.FormatUint(uint64(req.UID), 10))
		r.printFieldGrey(reqHeaderSize+protocol.WinbindFixedStringLen*3+sizeUint32, "GID", "uint32", sizeUint32, strconv.FormatUint(uint64(req.GID), 10))
	} else {
		r.printField(reqHeaderSize+protocol.WinbindFixedStringLen*3, "UID", "uint32", sizeUint32, strconv.FormatUint(uint64(req.UID), 10))
		r.printField(reqHeaderSize+protocol.WinbindFixedStringLen*3+sizeUint32, "GID", "uint32", sizeUint32, strconv.FormatUint(uint64(req.GID), 10))
	}

	dataOffset := reqHeaderSize + protocol.WinbindFixedStringLen*3 + sizeUint64
	dataValue := formatDataValue(req.Data[:])
	if styledValue, allZeros, ok := styleDataZeros(dataValue); ok {
		if allZeros {
			r.printFieldGrey(dataOffset, "Data", "byte[1024]", reqDataSize, styledValue)
		} else {
			r.printField(dataOffset, "Data", "byte[1024]", reqDataSize, styledValue)
		}
	} else {
		r.printField(dataOffset, "Data", "byte[1024]", reqDataSize, dataValue)
	}

	extraOffset := dataOffset + reqDataSize
	if req.ExtraLen > 0 {
		r.printField(extraOffset, "ExtraData", fmt.Sprintf("byte[%d]", req.ExtraLen), int(req.ExtraLen), formatBytesPreview(req.ExtraData, reqDataPreviewBytes))
	}
}

func (r *reportOutput) printRequestDerived(meta traceMetadata, req *protocol.WinbinddRequest, raw []byte) {
	switch req.Cmd {
	case protocol.WinbindCmdGetUserByName, protocol.WinbindCmdGetGroupByName, protocol.WinbindCmdGetGroups:
		r.printDerivedString("target_name", extractRequestTargetName(meta, req))
	case protocol.WinbindCmdGetUserByUID, protocol.WinbindCmdGetGroupByGID:
		uid := binary.LittleEndian.Uint32(req.Agent[40:44])
		if uid == 0 {
			uid = req.UID
		}
		r.printf("  derived: target_id=%d\n", uid)
	case protocol.WinbindCmdDSGetDCName, protocol.WinbindCmdGetDCName, protocol.WinbindCmdGetUserEntry:
		if req.Cmd == protocol.WinbindCmdGetUserEntry && !isCompatGetDCNameRequest(meta, req) {
			break
		}
		r.printDerivedString("target_domain", extractGetDCNameTargetDomain(req))
	case protocol.WinbindCmdLookupName, compatWinbinddLookupName, protocol.WinbindCmdPAMAuth:
		r.printLookupOrAuthRequest(meta, req, raw)
	case protocol.WinbindCmdLookupSID, compatWinbinddLookupSid:
		r.printDerivedString("lookup_sid", protocol.ExtractString(req.Data[:]))
	case protocol.WinbindCmdGetUserBySID, compatWinbinddGetPwSid:
		r.printDerivedString("target_sid", extractGetPwSidTargetSID(req))
	case protocol.WinbindCmdCheckMachineAccount:
		r.printDerivedString("request_domain_sid", extractCheckMachAccDomainSID(req))
		if rid, ok := extractCheckMachAccRID(req, raw); ok {
			r.printf("  derived: target_rid=%d\n", rid)
		}
	case protocol.WinbindCmdPing:
		if sid, ok := extractSIDToUIDSideband(req, raw); ok {
			r.printf("  derived: lookup_sid=%s\n", formatString(sid))
		}
	case protocol.WinbindCmdGetUserSIDs, compatWinbinddGetUserSIDs, compatWinbinddGetUserDomGroups, compatWinbinddGetSidAliases, compatWinbinddGetSidAliasesV2:
		r.printDerivedString("target_sid", extractGetUserSIDsSID(req, raw))
	case compatWinbinddXIDsToSIDs:
		r.printRequestXIDs(req, raw)
	}
}

func (r *reportOutput) printDerivedString(field, value string) {
	if value != "" {
		r.printf("  derived: %s=%s\n", field, formatString(value))
	}
}

func (r *reportOutput) printLookupOrAuthRequest(meta traceMetadata, req *protocol.WinbinddRequest, raw []byte) {
	if isCompatCmd13PamAuthRequest(meta, req) || req.Cmd == protocol.WinbindCmdPAMAuth {
		r.printDerivedString("auth_username", extractCompatCmd13AuthUsername(req))
		if pass := extractCompatCmd13AuthPassword(req, raw); pass != "" {
			r.printf("  derived: auth_password=%s\n", formatString(maskAuthPassword(pass)))
		}
		return
	}
	_, name := extractLookupNameComponents(meta, req)
	if name == "" {
		name = extractRequestTargetName(meta, req)
	}
	if name == "" {
		name = protocol.ExtractString(req.Data[:])
	}
	r.printDerivedString("lookup_name", name)
}

func (r *reportOutput) printRequestXIDs(req *protocol.WinbinddRequest, raw []byte) {
	length := int(req.Length)
	if length <= 0 || len(raw) <= length {
		return
	}
	xids := parseXIDList(raw[length:])
	if len(xids) == 0 {
		return
	}
	r.printf("  derived: xids_count=%d sample=%s\n", len(xids), formatListSample(xids, samplePreviewLimit))
	if len(xids) != 1 {
		return
	}
	kind, id, ok := winbindxid.ParseToken(xids[0])
	if !ok {
		return
	}
	switch kind {
	case 'G':
		r.printf("  derived: target_gid=%d\n", id)
	case 'U':
		r.printf("  derived: target_uid=%d\n", id)
	case 'B':
		r.printf("  derived: target_uid_gid=%d\n", id)
	}
}

func extractLookupNameFromAgentField(meta traceMetadata, req *protocol.WinbinddRequest) string {
	_, lookup := extractLookupNameComponents(meta, req)
	if lookup == "" || lookup == agentWBInfo {
		return ""
	}
	return lookup
}

func extractLookupFieldValue(field []byte) string {
	for _, offset := range []int{agentTargetOffset, agentAltTargetOffset, 0} {
		if offset >= len(field) {
			continue
		}
		value := protocol.ExtractString(field[offset:])
		if value != "" && value != agentWBInfo {
			return value
		}
	}
	return ""
}

func extractLookupNameFromAgentExtraField(req *protocol.WinbinddRequest) string {
	return extractLookupFieldValue(req.AgentExtra[:])
}

func extractLookupNameComponents(meta traceMetadata, req *protocol.WinbinddRequest) (string, string) {
	if isCompatCmd13PamAuthRequest(meta, req) {
		return "", extractCompatCmd13AuthUsername(req)
	}

	domain := extractLookupFieldValue(req.Agent[:])

	if groupName := extractLookupNameFromAgentExtraField(req); groupName != "" {
		return domain, groupName
	}

	buf := req.Agent[agentTargetOffset:]
	first := protocol.ExtractString(buf)
	if first == "" || first == agentWBInfo {
		return domain, ""
	}

	if rest, ok := bytes.CutPrefix(buf[len(first):], []byte{0}); ok {
		for field := range bytes.SplitSeq(rest, []byte{0}) {
			if len(field) != 0 && !bytes.Equal(field, []byte(agentWBInfo)) {
				return first, string(field)
			}
		}
	}

	if idx := strings.LastIndex(first, "\\"); idx >= 0 {
		return first[:idx], first[idx+1:]
	}
	return domain, first
}

func parseXIDList(data []byte) []string {
	trimmed := bytes.TrimRight(data, "\x00")
	if len(trimmed) == 0 {
		return nil
	}

	parts := splitNonEmptyLines(string(trimmed))
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if _, _, ok := winbindxid.ParseToken(part); !ok {
			continue
		}
		out = append(out, strings.ToUpper(part))
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func appendRequestSideband(meta traceMetadata, packets []stracePacket, start int, data []byte, req *protocol.WinbinddRequest) ([]byte, int) {
	if req == nil {
		return data, start
	}
	if req.Cmd != compatWinbinddXIDsToSIDs && req.Cmd != protocol.WinbindCmdCheckMachineAccount && req.Cmd != protocol.WinbindCmdPing && !isCompatGetSidAliasesCmd(req.Cmd) && !isCompatCmd13PamAuthRequest(meta, req) {
		return data, start
	}
	if start+1 >= len(packets) || packets[start+1].op != dirWrite {
		return data, start
	}

	next := packets[start+1].data
	if len(next) == 0 {
		return data, start
	}
	if _, ok := packetDeclaredLength(next); ok {
		return data, start
	}

	validSideband := false
	switch req.Cmd {
	case compatWinbinddXIDsToSIDs:
		validSideband = len(parseXIDList(next)) > 0
	case protocol.WinbindCmdCheckMachineAccount:
		validSideband = len(parseRIDList(next)) > 0
	case protocol.WinbindCmdPing:
		// Some traces (e.g. wbinfo -S) carry SID lookup payload as newline sideband
		// immediately after cmd 25 requests.
		validSideband = isSIDSideband(next)
	case compatWinbinddGetSidAliases, compatWinbinddGetSidAliasesV2:
		validSideband = isSIDSideband(next)
	default:
		if isCompatCmd13PamAuthRequest(meta, req) {
			validSideband = strings.TrimSpace(strings.TrimRight(string(next), "\x00\r\n")) != ""
		}
	}
	if !validSideband {
		return data, start
	}

	merged := make([]byte, len(data), len(data)+len(next))
	copy(merged, data)
	merged = append(merged, next...)
	return merged, start + 1
}

func isSIDSideband(data []byte) bool {
	trimmed := strings.TrimSpace(strings.TrimRight(string(data), "\x00"))
	if trimmed == "" {
		return false
	}
	return strings.HasPrefix(trimmed, "S-")
}

func parseRIDList(data []byte) []uint32 {
	trimmed := bytes.TrimRight(data, "\x00")
	if len(trimmed) == 0 {
		return nil
	}

	parts := splitNonEmptyLines(string(trimmed))
	out := make([]uint32, 0, len(parts))
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		v, err := strconv.ParseUint(part, 10, 32)
		if err != nil {
			continue
		}
		out = append(out, uint32(v))
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func extractRequestTargetName(meta traceMetadata, req *protocol.WinbinddRequest) string {
	if lookup := extractLookupNameFromAgentField(meta, req); lookup != "" {
		return lookup
	}
	if user40 := extractFieldValue(req.Agent[:], agentTargetOffset); user40 != "" && user40 != agentWBInfo {
		return user40
	}
	if user32 := extractFieldValue(req.Agent[:], agentAltTargetOffset); user32 != "" && user32 != agentWBInfo {
		return user32
	}
	if group40 := extractFieldValue(req.AgentExtra[:], agentTargetOffset); group40 != "" && group40 != agentWBInfo {
		return group40
	}
	if user := protocol.ExtractString(req.Agent[:]); user != "" && user != agentWBInfo {
		return user
	}
	return protocol.ExtractString(req.Data[:])
}

func extractFieldValue(field []byte, offset int) string {
	if offset < 0 || offset >= len(field) {
		return ""
	}
	return protocol.ExtractString(field[offset:])
}

// decodeResponse prints a field-by-field response breakdown for a cmd.
