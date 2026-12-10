package main

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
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
