package main

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/fatih/color"

	"github.com/otuschhoff/adbind/pkg/protocol"
)

// decodeRequest prints a field-by-field request breakdown and returns cmd.
func (r *reportOutput) decodeRequest(meta traceMetadata, data []byte, _ uint32, commonIDs *uidGidInfo, showSensitive ...bool) (uint32, error) {
	showSensitiveOutput := len(showSensitive) > 0 && showSensitive[0]
	req, err := protocol.ParseRequest(data)
	if err != nil {
		return 0, fmt.Errorf("decode winbind request: %w", err)
	}

	cmdName := commandNameForRequest(meta, req, data)
	cmdNameStyled := color.New(color.Bold, color.Underline).Sprintf("%s", cmdName)
	r.printf("  request: cmd=%d (%s)\n", req.Cmd, cmdNameStyled)
	if sensitiveCommand(meta, req.Cmd, cmdName) {
		r.printf("  credential-bearing or unclassified request: %d bytes [payload redacted]\n", len(data))
		return req.Cmd, nil
	}

	if int(req.Length) == len(data) {
		r.printFieldGrey(0, "Length", "uint32", 4, fmt.Sprintf("%d", req.Length))
	} else {
		r.printField(0, "Length", "uint32", 4, fmt.Sprintf("%d", req.Length))
	}
	r.printField(4, "Cmd", "uint32", 4, fmt.Sprintf("%d (%s)", req.Cmd, cmdNameStyled))
	r.printFieldConditional(8, "OrigCmd", "uint32", 4, fmt.Sprintf("%d (%s)", req.OrigCmd, commandName(req.OrigCmd)), req.OrigCmd == 0)
	r.printFieldGrey(12, "Pid", "uint32", 4, fmt.Sprintf("%d", req.Pid))
	flagsHex := fmt.Sprintf("0x%08x", req.Flags)
	if req.Flags == 0 {
		r.printFieldGrey(16, "Flags", "uint32", 4, flagsHex)
	} else {
		flagsText := formatWinbindFlags(req.Flags)
		value := highlightNonZeroHex(flagsHex)
		if flagsText != "" {
			value = fmt.Sprintf("%s (%s)", value, flagsText)
		}
		r.printField(16, "Flags", "uint32", 4, value)
	}
	r.printFieldConditional(20, "ExtraLen", "uint32", 4, fmt.Sprintf("%d", req.ExtraLen), req.ExtraLen == 0)

	domain := protocol.ExtractString(req.Domain[:])
	agent := protocol.ExtractString(req.Agent[:])
	agentExtra := protocol.ExtractString(req.AgentExtra[:])
	if domain == "" {
		r.printFieldGrey(24, "Domain", "fstring[256]", 256, formatString(domain))
	} else {
		domainValue := color.New(color.Bold, color.Underline).Sprintf("%s", formatString(domain))
		r.printField(24, "Domain", "fstring[256]", 256, domainValue)
	}
	if agent == "wbinfo" {
		r.printFieldGrey(24+protocol.FSTRING_LEN, "Agent", "fstring[256]", 256, formatString(agent))
	} else {
		yellow := color.New(color.FgYellow)
		yellowValue := color.New(color.FgYellow, color.Bold, color.Underline).Sprintf("%s", formatString(agent))
		r.printFieldStyled(24+protocol.FSTRING_LEN, "Agent", "fstring[256]", 256, yellowValue, yellow)
	}
	if req.Cmd == protocol.WINBINDD_LOOKUPNAME || req.Cmd == compatWinbinddLookupName || req.Cmd == protocol.WINBINDD_PAM_AUTH {
		domain, name := extractLookupNameComponents(meta, req)
		if isCompatCmd13PamAuthRequest(meta, req) || req.Cmd == protocol.WINBINDD_PAM_AUTH {
			if user := extractCompatCmd13AuthUsername(req); user != "" {
				r.printSubField(24+protocol.FSTRING_LEN+40, "Username", "string", len(user)+1, formatString(user))
			}
			if pass := extractCompatCmd13AuthPassword(req, data); pass != "" {
				value := pass
				if !showSensitiveOutput {
					value = maskAuthPassword(pass)
				}
				r.printSubField(24+protocol.FSTRING_LEN*3+8, "Password", "string", len(value)+1, formatString(value))
			}
		} else {
			baseOffset := 24 + protocol.FSTRING_LEN + 40
			if domain != "" {
				r.printSubField(baseOffset, "Agent[40:] domain", "string", len(domain)+1, formatString(domain))
			}
			if groupName := extractLookupNameFromAgentExtraField(req); groupName != "" {
				r.printSubField(24+protocol.FSTRING_LEN*2+40, "AgentExtra[40:] name", "string", len(groupName)+1, formatString(groupName))
			} else if name != "" {
				nameOffset := baseOffset
				if domain != "" {
					nameOffset += len(domain) + 1
				}
				r.printSubField(nameOffset, "Agent[...] name", "string", len(name)+1, formatString(name))
			}
		}
	} else if req.Cmd == protocol.WINBINDD_CHECK_MACHACC {
		if domainSID := extractCheckMachAccDomainSID(req); domainSID != "" {
			r.printSubField(24+protocol.FSTRING_LEN+40, "Agent[40:] domain_sid", "string", len(domainSID)+1, formatString(domainSID))
		}
	} else if req.Cmd == protocol.WINBINDD_GETGROUPS {
		if target := extractFieldValue(req.Agent[:], 40); target != "" && target != "wbinfo" {
			r.printSubField(24+protocol.FSTRING_LEN+40, "Agent[40:] target", "string", len(target)+1, formatString(target))
		} else if target := extractFieldValue(req.Agent[:], 32); target != "" && target != "wbinfo" {
			r.printSubField(24+protocol.FSTRING_LEN+32, "Agent[32:] target", "string", len(target)+1, formatString(target))
		} else if target := extractFieldValue(req.AgentExtra[:], 40); target != "" && target != "wbinfo" {
			r.printSubField(24+protocol.FSTRING_LEN*2+40, "AgentExtra[40:] target", "string", len(target)+1, formatString(target))
		}
	} else if req.Cmd == protocol.WINBINDD_PING {
		if sid, ok := extractSIDToUIDSideband(req, data); ok {
			r.printSubField(int(req.Length), "sideband SID", "string", len(sid)+1, formatString(sid))
		}
	} else if req.Cmd == protocol.WINBINDD_GETPWSID || req.Cmd == compatWinbinddGetPwSid {
		if sid := extractGetPwSidTargetSID(req); sid != "" {
			r.printSubField(24+protocol.FSTRING_LEN+40, "Agent[40:] sid", "string", len(sid)+1, formatString(sid))
		}
	} else if req.Cmd == protocol.WINBINDD_GETUSERSIDS || req.Cmd == compatWinbinddGetUserSIDs || req.Cmd == compatWinbinddGetUserDomGroups || isCompatGetSidAliasesCmd(req.Cmd) {
		if sid := extractGetUserSIDsSID(req, data); sid != "" {
			r.printSubField(24+protocol.FSTRING_LEN+40, "Agent[40:] sid", "string", len(sid)+1, formatString(sid))
		}
	} else if req.Cmd == protocol.WINBINDD_LOOKUPSID || req.Cmd == compatWinbinddLookupSid {
		if sid := extractGetPwSidTargetSID(req); sid != "" {
			r.printSubField(24+protocol.FSTRING_LEN+40, "Agent[40:] sid", "string", len(sid)+1, formatString(sid))
		}
	} else if lookup := extractLookupNameFromAgentField(meta, req); lookup != "" {
		r.printSubField(24+protocol.FSTRING_LEN+40, "Agent[40:]", "string", len(lookup)+1, formatString(lookup))
	}
	if agentExtra == "" {
		r.printFieldGrey(24+protocol.FSTRING_LEN*2, "AgentExtra", "fstring[256]", 256, formatString(agentExtra))
	} else {
		groupValue := color.New(color.Bold, color.Underline).Sprintf("%s", formatString(agentExtra))
		r.printField(24+protocol.FSTRING_LEN*2, "AgentExtra", "fstring[256]", 256, groupValue)
	}
	if commonIDs != nil {
		r.printFieldGrey(24+protocol.FSTRING_LEN*3, "UID", "uint32", 4, fmt.Sprintf("%d", req.UID))
		r.printFieldGrey(24+protocol.FSTRING_LEN*3+4, "GID", "uint32", 4, fmt.Sprintf("%d", req.GID))
	} else {
		r.printField(24+protocol.FSTRING_LEN*3, "UID", "uint32", 4, fmt.Sprintf("%d", req.UID))
		r.printField(24+protocol.FSTRING_LEN*3+4, "GID", "uint32", 4, fmt.Sprintf("%d", req.GID))
	}

	dataOffset := 24 + protocol.FSTRING_LEN*3 + 8
	dataValue := formatDataValue(req.Data[:])
	if styledValue, allZeros, ok := styleDataZeros(dataValue); ok {
		if allZeros {
			r.printFieldGrey(dataOffset, "Data", "byte[1024]", 1024, styledValue)
		} else {
			r.printField(dataOffset, "Data", "byte[1024]", 1024, styledValue)
		}
	} else {
		r.printField(dataOffset, "Data", "byte[1024]", 1024, dataValue)
	}

	extraOffset := dataOffset + 1024
	if req.ExtraLen > 0 {
		r.printField(extraOffset, "ExtraData", fmt.Sprintf("byte[%d]", req.ExtraLen), int(req.ExtraLen), formatBytesPreview(req.ExtraData, 64))
	}

	if r.dumpPacketHex {
		r.printPacketHexDump("request", data)
	}

	r.printRequestDerived(meta, req, data, showSensitiveOutput)

	return req.Cmd, nil
}

func (r *reportOutput) printRequestDerived(meta traceMetadata, req *protocol.WinbinddRequest, raw []byte, showSensitive ...bool) {
	showSensitiveOutput := len(showSensitive) > 0 && showSensitive[0]
	switch req.Cmd {
	case protocol.WINBINDD_GETPWNAM, protocol.WINBINDD_GETGRNAM, protocol.WINBINDD_GETGROUPS:
		name := extractRequestTargetName(meta, req)
		if name != "" {
			r.printf("  derived: target_name=%s\n", formatString(name))
		}
	case protocol.WINBINDD_GETPWUID, protocol.WINBINDD_GETGRGID:
		uid := binary.LittleEndian.Uint32(req.Agent[40:44])
		if uid == 0 {
			uid = req.UID
		}
		r.printf("  derived: target_id=%d\n", uid)
	case protocol.WINBINDD_DSGETDCNAME, protocol.WINBINDD_GETDCNAME, protocol.WINBINDD_GETPWENT:
		if req.Cmd == protocol.WINBINDD_GETPWENT && !isCompatGetDCNameRequest(meta, req) {
			break
		}
		domain := extractGetDCNameTargetDomain(req)
		if domain != "" {
			r.printf("  derived: target_domain=%s\n", formatString(domain))
		}
	case protocol.WINBINDD_LOOKUPNAME, compatWinbinddLookupName, protocol.WINBINDD_PAM_AUTH:
		if isCompatCmd13PamAuthRequest(meta, req) || req.Cmd == protocol.WINBINDD_PAM_AUTH {
			if user := extractCompatCmd13AuthUsername(req); user != "" {
				r.printf("  derived: auth_username=%s\n", formatString(user))
			}
			if pass := extractCompatCmd13AuthPassword(req, raw); pass != "" {
				if showSensitiveOutput {
					r.printf("  derived: auth_password=%s\n", formatString(pass))
				} else {
					r.printf("  derived: auth_password=%s\n", formatString(maskAuthPassword(pass)))
				}
			}
			break
		}
		_, name := extractLookupNameComponents(meta, req)
		if name == "" {
			name = extractRequestTargetName(meta, req)
		}
		if name == "" {
			name = protocol.ExtractString(req.Data[:])
		}
		if name != "" {
			r.printf("  derived: lookup_name=%s\n", formatString(name))
		}
	case protocol.WINBINDD_LOOKUPSID, compatWinbinddLookupSid:
		sid := protocol.ExtractString(req.Data[:])
		if sid != "" {
			r.printf("  derived: lookup_sid=%s\n", formatString(sid))
		}
	case protocol.WINBINDD_GETPWSID, compatWinbinddGetPwSid:
		if sid := extractGetPwSidTargetSID(req); sid != "" {
			r.printf("  derived: target_sid=%s\n", formatString(sid))
		}
	case protocol.WINBINDD_CHECK_MACHACC:
		domainSID := extractCheckMachAccDomainSID(req)
		if domainSID != "" {
			r.printf("  derived: request_domain_sid=%s\n", formatString(domainSID))
		}
		if rid, ok := extractCheckMachAccRID(req, raw); ok {
			r.printf("  derived: target_rid=%d\n", rid)
		}
	case protocol.WINBINDD_PING:
		if sid, ok := extractSIDToUIDSideband(req, raw); ok {
			r.printf("  derived: lookup_sid=%s\n", formatString(sid))
		}
	case protocol.WINBINDD_GETUSERSIDS, compatWinbinddGetUserSIDs, compatWinbinddGetUserDomGroups, compatWinbinddGetSidAliases, compatWinbinddGetSidAliasesV2:
		if sid := extractGetUserSIDsSID(req, raw); sid != "" {
			r.printf("  derived: target_sid=%s\n", formatString(sid))
		}
	case compatWinbinddXIDsToSIDs:
		if int(req.Length) <= 0 || len(raw) <= int(req.Length) {
			return
		}
		xids := parseXIDList(raw[int(req.Length):])
		if len(xids) == 0 {
			return
		}
		r.printf("  derived: xids_count=%d sample=%s\n", len(xids), formatListSample(xids, 5))
		if len(xids) == 1 {
			if kind, id, ok := parseXIDToken(xids[0]); ok {
				switch kind {
				case 'G':
					r.printf("  derived: target_gid=%d\n", id)
				case 'U':
					r.printf("  derived: target_uid=%d\n", id)
				case 'B':
					r.printf("  derived: target_uid_gid=%d\n", id)
				}
			}
		}
	}
}

func extractLookupNameFromAgentField(meta traceMetadata, req *protocol.WinbinddRequest) string {
	_, lookup := extractLookupNameComponents(meta, req)
	if lookup == "" || lookup == "wbinfo" {
		return ""
	}
	return lookup
}

func extractLookupFieldValue(field []byte) string {
	for _, offset := range []int{40, 32, 0} {
		if offset >= len(field) {
			continue
		}
		value := protocol.ExtractString(field[offset:])
		if value != "" && value != "wbinfo" {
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

	buf := req.Agent[40:]
	first := protocol.ExtractString(buf)
	if first == "" || first == "wbinfo" {
		return domain, ""
	}

	searchFrom := len(first) + 1
	if searchFrom < len(buf) {
		for i := searchFrom; i < len(buf); {
			if buf[i] == 0 {
				i++
				continue
			}
			second := protocol.ExtractString(buf[i:])
			if second != "" && second != "wbinfo" {
				return first, second
			}
			for i < len(buf) && buf[i] != 0 {
				i++
			}
		}
	}

	if idx := strings.LastIndex(first, "\\"); idx >= 0 {
		if idx+1 < len(first) {
			return first[:idx], first[idx+1:]
		}
		return first[:idx], ""
	}

	if domain != "" {
		return domain, first
	}
	return "", first
}

func parseXIDList(data []byte) []string {
	trimmed := bytes.TrimRight(data, "\x00")
	if len(trimmed) == 0 {
		return nil
	}

	parts := splitNonEmpty(string(trimmed), "\n")
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if _, _, ok := parseXIDToken(part); !ok {
			continue
		}
		out = append(out, strings.ToUpper(part))
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func parseXIDToken(token string) (byte, uint32, bool) {
	if len(token) < 2 {
		return 0, 0, false
	}
	kind := token[0]
	if kind >= 'a' && kind <= 'z' {
		kind = kind - 'a' + 'A'
	}
	if kind != 'U' && kind != 'G' && kind != 'B' {
		return 0, 0, false
	}
	for i := 1; i < len(token); i++ {
		if token[i] < '0' || token[i] > '9' {
			return 0, 0, false
		}
	}
	v, err := strconv.ParseUint(token[1:], 10, 32)
	if err != nil {
		return 0, 0, false
	}
	return kind, uint32(v), true
}

func appendRequestSideband(meta traceMetadata, packets []stracePacket, start int, data []byte, req *protocol.WinbinddRequest) ([]byte, int) {
	if req == nil {
		return data, start
	}
	if req.Cmd != compatWinbinddXIDsToSIDs && req.Cmd != protocol.WINBINDD_CHECK_MACHACC && req.Cmd != protocol.WINBINDD_PING && !isCompatGetSidAliasesCmd(req.Cmd) && !isCompatCmd13PamAuthRequest(meta, req) {
		return data, start
	}
	if start+1 >= len(packets) || packets[start+1].op != "write" {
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
	case protocol.WINBINDD_CHECK_MACHACC:
		validSideband = len(parseRIDList(next)) > 0
	case protocol.WINBINDD_PING:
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

	parts := splitNonEmpty(string(trimmed), "\n")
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
	if user40 := extractFieldValue(req.Agent[:], 40); user40 != "" && user40 != "wbinfo" {
		return user40
	}
	if user32 := extractFieldValue(req.Agent[:], 32); user32 != "" && user32 != "wbinfo" {
		return user32
	}
	if group40 := extractFieldValue(req.AgentExtra[:], 40); group40 != "" && group40 != "wbinfo" {
		return group40
	}
	if user := protocol.ExtractString(req.Agent[:]); user != "" && user != "wbinfo" {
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
	if len(data) < 8 {
		return fmt.Errorf("response too short: %d bytes", len(data))
	}
	length := binary.LittleEndian.Uint32(data[0:4])
	structVersion := binary.LittleEndian.Uint32(data[4:8])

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
	hasLengthMismatch := int(length) != len(data)
	if hasLengthMismatch {
		lengthStr := fmt.Sprintf("%d", length)
		lengthStyled := color.New(color.Bold, color.Underline, color.FgRed).Sprint(lengthStr)
		lenDataStr := fmt.Sprintf("%d", len(data))
		lenDataStyled := color.New(color.Bold, color.Underline, color.FgRed).Sprint(lenDataStr)
		r.printf("  "+color.New(color.Bold, color.Underline, color.FgRed).Sprint("LENGTH MISMATCH")+" header=%s actual=%s\n", lengthStyled, lenDataStyled)
		r.printField(0, "Length", "uint32", 4, lengthStyled)
	} else {
		r.printFieldGrey(0, "Length", "uint32", 4, fmt.Sprintf("%d", length))
	}
	structValue := fmt.Sprintf("%d", structVersion)
	if structVersion != 2 {
		yellow := color.New(color.FgYellow, color.Bold, color.Underline)
		r.printFieldStyled(4, "StructVersion", "uint32", 4, structValue, yellow)
	} else {
		r.printFieldGrey(4, "StructVersion", "uint32", 4, structValue)
	}

	// Special handling for WINBINDD_LIST_TRUSTDOM: extract TrustdomCnt from first 4 bytes
	if lastCmd == protocol.WINBINDD_LIST_TRUSTDOM && len(payload) >= 4 {
		trustdomCnt := binary.LittleEndian.Uint32(payload[:4])
		r.printField(8, "TrustdomCnt", "uint32", 4, fmt.Sprintf("%d", trustdomCnt))
		// Print remaining Data bytes
		remainingData := payload[4:]
		dataValue := formatBytesPreview(remainingData, 64)
		if styledValue, allZeros, ok := styleDataZeros(dataValue); ok {
			if allZeros {
				r.printFieldGrey(12, "Data", fmt.Sprintf("byte[%d]", len(remainingData)), len(remainingData), styledValue)
			} else {
				r.printField(12, "Data", fmt.Sprintf("byte[%d]", len(remainingData)), len(remainingData), styledValue)
			}
		} else {
			r.printField(12, "Data", fmt.Sprintf("byte[%d]", len(remainingData)), len(remainingData), dataValue)
		}
	} else {
		// Standard Data field for other commands
		dataValue := formatBytesPreview(payload, 64)
		if styledValue, allZeros, ok := styleDataZeros(dataValue); ok {
			if allZeros {
				r.printFieldGrey(8, "Data", "byte[4000]", len(payload), styledValue)
			} else {
				r.printField(8, "Data", "byte[4000]", len(payload), styledValue)
			}
		} else {
			r.printField(8, "Data", "byte[4000]", len(payload), dataValue)
		}
	}

	if len(extra) > 0 {
		r.printField(4008, "ExtraData", fmt.Sprintf("byte[%d]", len(extra)), len(extra), formatBytesPreview(extra, 64))
	}

	if r.dumpPacketHex {
		r.printPacketHexDump("response", data)
	}

	r.printResponseSubstructure(meta, effectiveCmd, payload, extra)

	return nil
}

func (r *reportOutput) printResponseSubstructure(meta traceMetadata, cmd uint32, payload []byte, extra []byte) {
	switch cmd {
	case protocol.WINBINDD_INFO:
		if len(payload) >= 1+protocol.FSTRING_LEN {
			sep := payload[0]
			version := protocol.ExtractString(payload[1 : 1+protocol.FSTRING_LEN])
			r.printf("  info: separator=%q version=%s\n", sep, formatString(version))
		}
	case protocol.WINBINDD_DOMAIN_NAME, protocol.WINBINDD_NETBIOS_NAME:
		if len(payload) >= protocol.FSTRING_LEN {
			name := protocol.ExtractString(payload[:protocol.FSTRING_LEN])
			r.printf("  info: name=%s\n", formatString(name))
		}
	case protocol.WINBINDD_DOMAIN_INFO:
		if err := r.decodeDomainInfo(payload); err != nil {
			r.printf("  info: domain info decode failed: %v\n", err)
		}
	case protocol.WINBINDD_GETDCNAME:
		if err := r.decodeGetDCName(payload, extra); err != nil {
			r.printf("  info: dc_info decode failed: %v\n", err)
		}
	case protocol.WINBINDD_GETPWENT:
		if isGetDCNameCommand(meta, cmd) {
			if err := r.decodeGetDCName(payload, extra); err != nil {
				r.printf("  info: dc_info decode failed: %v\n", err)
			}
			break
		}
		if err := r.decodeWinpasswd(payload); err != nil {
			r.printf("  info: passwd decode failed: %v\n", err)
		}
	case protocol.WINBINDD_DSGETDCNAME:
		if err := r.decodeDsGetDCName(payload); err != nil {
			r.printf("  info: dsgetdcname decode failed: %v\n", err)
		}
	case protocol.WINBINDD_INTERFACE_VERSION_OP, protocol.WINBINDD_INTERFACE_VERSION_QUERY, protocol.WINBINDD_PING, protocol.WINBINDD_NULL:
		if cmd == protocol.WINBINDD_PING {
			if kind, xid, ok := parseSID2XIDExtra(extra); ok {
				switch kind {
				case 'U':
					r.printf("  info: xid_type_abbrev=%c xid_type=user xid=%d uid=%d\n", kind, xid, xid)
				case 'G':
					r.printf("  info: xid_type_abbrev=%c xid_type=group xid=%d gid=%d\n", kind, xid, xid)
				default:
					r.printf("  info: xid_type_abbrev=%c xid_type=unknown xid=%d\n", kind, xid)
				}
				break
			}
		}
		if len(payload) >= 4 {
			ver := binary.LittleEndian.Uint32(payload[:4])
			r.printf("  info: interface_version=%d\n", ver)
		}
	case protocol.WINBINDD_GETPWNAM, protocol.WINBINDD_GETPWUID, protocol.WINBINDD_GETPWSID:
		if err := r.decodeWinpasswd(payload); err != nil {
			r.printf("  info: passwd decode failed: %v\n", err)
		}
	case protocol.WINBINDD_GETGRNAM, protocol.WINBINDD_GETGRGID:
		if err := r.decodeWingroup(payload, extra); err != nil {
			r.printf("  info: group decode failed: %v\n", err)
		}
	case protocol.WINBINDD_PAM_AUTH:
		attrs := decodePamAuthResponseAttributes(payload, extra)
		if ntStatusCode, ok := attrs["nt_status_code"]; ok {
			r.printf("  info: nt_status_code=%s\n", ntStatusCode)
		}
		if pamError, ok := attrs["pam_error"]; ok {
			r.printf("  info: pam_error=%s\n", pamError)
		}
		if ntStatus, ok := attrs["nt_status"]; ok {
			r.printf("  info: nt_status=%s\n", ntStatus)
		}
		if pamMessage, ok := attrs["pam_message"]; ok {
			r.printf("  info: message=%s\n", pamMessage)
		}
		if extraEntries, ok := attrs["pam_extra_entries"]; ok {
			if sample, hasSample := attrs["pam_extra_sample"]; hasSample {
				r.printf("  info: extra_entries=%s sample=%s\n", extraEntries, sample)
			} else {
				r.printf("  info: extra_entries=%s\n", extraEntries)
			}
		}
		if counts, ok := attrs["pam_extra_attr_counts"]; ok {
			r.printf("  info: extra_attr_counts=%s\n", counts)
		}
		if decodedSample, ok := attrs["pam_extra_decoded_sample"]; ok {
			r.printf("  info: extra_decoded_sample=%s\n", decodedSample)
		}
		if malformed, ok := attrs["pam_extra_malformed"]; ok {
			r.printf("  info: extra_malformed=%s\n", malformed)
		}
		if regionCount, ok := attrs["pam_data_nonzero_regions"]; ok {
			r.printf("  info: data_nonzero_regions=%s\n", regionCount)
		}
		if tailRegionCount, ok := attrs["pam_data_tail_nonzero_regions"]; ok {
			r.printf("  info: data_tail_nonzero_regions=%s\n", tailRegionCount)
		}
		r.printPamAuthDataNonZeroRegions(payload)
	case compatWinbinddPingDC:
		if err := r.decodePingDC(payload, extra); err != nil {
			r.printf("  info: ping_dc decode failed: %v\n", err)
		}
	case protocol.WINBINDD_LIST_USERS, protocol.WINBINDD_LIST_GROUPS:
		if len(extra) > 0 {
			list := parseStringList(extra)
			r.printf("  info: list_count=%d sample=%s\n", len(list), formatListSample(list, 5))
		}
	case protocol.WINBINDD_CHECK_MACHACC:
		if len(payload) >= protocol.FSTRING_LEN {
			domain := protocol.ExtractString(payload[:protocol.FSTRING_LEN])
			if domain != "" {
				r.printf("  info: domain=%s\n", formatString(domain))
			}
		}
		entries := parseCheckMachAccExtra(extra)
		if len(entries) > 0 {
			sample := make([]string, 0, len(entries))
			for _, entry := range entries {
				sample = append(sample, entry.summary())
			}
			r.printf("  info: machine_account_entries=%d sample=%s\n", len(entries), formatListSample(sample, 5))
		}
	case compatWinbinddXIDsToSIDs:
		if len(extra) > 0 {
			sids := parseStringList(extra)
			r.printf("  info: sid_count=%d sample=%s\n", len(sids), formatListSample(sids, 5))
		}
	case protocol.WINBINDD_GETUSERSIDS:
		headerCount := 0
		if len(payload) >= 4 {
			headerCount = int(binary.LittleEndian.Uint32(payload[:4]))
			r.printf("  info: sid_count_header=%d\n", headerCount)
		}
		if len(extra) > 0 {
			sids := parseStringList(extra)
			r.printf("  info: sid_count=%d sample=%s\n", len(sids), formatListSample(sids, 5))
			if len(sids) > 0 {
				r.printf("  info: user_sid=%s\n", formatString(sids[0]))
			}
		}
	case compatWinbinddGetSidAliases, compatWinbinddGetSidAliasesV2:
		headerCount := 0
		if len(payload) >= 4 {
			headerCount = int(binary.LittleEndian.Uint32(payload[:4]))
			r.printf("  info: sid_count_header=%d\n", headerCount)
		}
		if len(extra) > 0 {
			sids := parseStringList(extra)
			r.printf("  info: sid_count=%d sample=%s\n", len(sids), formatListSample(sids, 5))
			if len(sids) > 0 {
				r.printf("  info: alias_sid=%s\n", formatString(sids[0]))
			}
		}
	case protocol.WINBINDD_GETGROUPS:
		headerCount := 0
		if len(payload) >= 4 {
			headerCount = int(binary.LittleEndian.Uint32(payload[:4]))
			r.printf("  info: gid_count_header=%d\n", headerCount)
			offset, tail := extractTrailingNonZeroSuffix(payload, 4)
			if len(tail) > 0 {
				r.printf("  info: data_tail_nonzero offset=%d len=%d hex=%s\n", offset, len(tail), formatBytesPreview(tail, 0))
				if len(tail)%4 == 0 {
					tailU32 := parseUint32ListLE(tail)
					r.printf("  info: data_tail_u32=%s\n", formatUint32List(tailU32))
					if headerCount > 0 && len(tailU32) == headerCount {
						r.printf("  info: gids_from_data_tail=%s\n", formatUint32List(tailU32))
					}
				}
				if len(tail) == 8 {
					r.printf("  info: data_tail_u64_le=0x%016x\n", binary.LittleEndian.Uint64(tail))
				}
			}
		}
		gids, err := parseGIDsFromExtra(extra)
		if err != nil {
			r.printf("  info: gid parse failed: %v\n", err)
		} else {
			r.printf("  info: gid_count_extra=%d gids=%s\n", len(gids), formatUint32List(gids))
		}
	case protocol.WINBINDD_LIST_TRUSTDOM:
		if len(payload) >= 4 {
			count := binary.LittleEndian.Uint32(payload[:4])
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
	case protocol.WINBINDD_LOOKUPNAME, compatWinbinddLookupName:
		if sid := protocol.ExtractString(payload); sid != "" {
			r.printf("  info: sid=%s\n", formatString(sid))
		}
		if len(payload) > 256 {
			r.printf("  info: account_type=%d\n", payload[256])
		}
	case protocol.WINBINDD_LOOKUPSID, compatWinbinddLookupSid:
		if len(payload) >= protocol.FSTRING_LEN {
			domain := protocol.ExtractString(payload[:protocol.FSTRING_LEN])
			if domain != "" {
				r.printf("  info: domain=%s\n", formatString(domain))
			}
		}
		if len(payload) >= protocol.FSTRING_LEN*2 {
			name := protocol.ExtractString(payload[protocol.FSTRING_LEN : protocol.FSTRING_LEN*2])
			if name != "" {
				r.printf("  info: name=%s\n", formatString(name))
			}
		}
		if len(payload) >= protocol.FSTRING_LEN*2+4 {
			r.printf("  info: account_type=%d\n", binary.LittleEndian.Uint32(payload[protocol.FSTRING_LEN*2:protocol.FSTRING_LEN*2+4]))
		}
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

	r.printf("  domain_info:\n")
	r.printSubField(0, "Name", "fstring[256]", 256, formatString(protocol.ExtractString(info.Name[:])))
	r.printSubField(256, "AltName", "fstring[256]", 256, formatString(protocol.ExtractString(info.AltName[:])))
	r.printSubField(512, "SID", "fstring[256]", 256, formatString(protocol.ExtractString(info.SID[:])))
	r.printSubField(768, "NativeMode", "uint8", 1, fmt.Sprintf("%d", info.NativeMode))
	r.printSubField(769, "ActiveDirectory", "uint8", 1, fmt.Sprintf("%d", info.ActiveDirectory))
	r.printSubField(770, "Primary", "uint8", 1, fmt.Sprintf("%d", info.Primary))

	return nil
}

func (r *reportOutput) decodeGetDCName(payload []byte, extra []byte) error {
	dcName, dcIP := parseGetDCNameResult(payload, extra)
	if dcName == "" {
		return fmt.Errorf("missing dc_name")
	}

	r.printf("  dc_info:\n")
	r.printSubField(0, "DCName", fmt.Sprintf("fstring[%d]", protocol.FSTRING_LEN), protocol.FSTRING_LEN, formatString(dcName))
	if dcIP != "" {
		r.printSubField(protocol.FSTRING_LEN, "DCIP", fmt.Sprintf("fstring[%d]", protocol.FSTRING_LEN), protocol.FSTRING_LEN, formatString(dcIP))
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
	if len(payload) > 516 {
		guidData := payload[516:]
		guid := protocol.ExtractString(guidData)
		r.printSubField(516, fieldNames[3], "string", len(guid), formatString(guid))
	}

	// Field 4: domain_name at offset 772
	if len(payload) > 772 {
		domainData := payload[772:]
		domain := protocol.ExtractString(domainData)
		r.printSubField(772, fieldNames[4], "string", len(domain), formatString(domain))
	}

	// Field 5: forest_name at offset 1028
	if len(payload) > 1028 {
		forestData := payload[1028:]
		forest := protocol.ExtractString(forestData)
		r.printSubField(1028, fieldNames[5], "string", len(forest), formatString(forest))
	}

	// Field 6: dc_flags at offset 1284 (4-byte uint32 in little-endian)
	if len(payload) > 1284+4 {
		flags := binary.LittleEndian.Uint32(payload[1284 : 1284+4])
		flagStr := decodeDCFlags(flags)
		r.printSubField(1284, fieldNames[6], "uint32", 4, flagStr)
	}

	// Field 7: site_name at offset 1544
	if len(payload) > 1544 {
		siteData := payload[1544:]
		site := protocol.ExtractString(siteData)
		r.printSubField(1544, fieldNames[7], "string", len(site), formatString(site))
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

	r.printf("  passwd:\n")
	r.printSubField(0, "PWName", "fstring[256]", 256, formatString(protocol.ExtractString(passwd.PWName[:])))
	r.printSubField(256, "PWPasswd", "fstring[256]", 256, formatString(protocol.ExtractString(passwd.PWPasswd[:])))
	r.printSubField(512, "PWUID", "uint32", 4, fmt.Sprintf("%d", passwd.PWUID))
	r.printSubField(516, "PWGID", "uint32", 4, fmt.Sprintf("%d", passwd.PWGID))
	r.printSubField(520, "PWGecos", "fstring[256]", 256, formatString(protocol.ExtractString(passwd.PWGecos[:])))
	r.printSubField(776, "PWDir", "fstring[256]", 256, formatString(protocol.ExtractString(passwd.PWDir[:])))
	r.printSubField(1032, "PWShell", "fstring[256]", 256, formatString(protocol.ExtractString(passwd.PWShell[:])))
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

	r.printf("  group:\n")
	r.printSubField(0, "GRName", "fstring[256]", 256, formatString(protocol.ExtractString(grp.GRName[:])))
	r.printSubField(256, "GRPasswd", "fstring[256]", 256, formatString(protocol.ExtractString(grp.GRPasswd[:])))
	r.printSubField(512, "GRGID", "uint32", 4, fmt.Sprintf("%d", grp.GRGID))
	r.printSubField(516, "NumGrMem", "uint32", 4, fmt.Sprintf("%d", grp.NumGrMem))

	if len(extra) > 0 {
		list := parseStringList(extra)
		r.printf("  group_members: count=%d sample=%s\n", len(list), formatListSample(list, 5))
	}

	return nil
}

func decodePingDCAttributes(payload []byte, extra []byte) map[string]string {
	attrs := make(map[string]string)

	if len(payload) >= 4 {
		attrs["dc_count_header"] = fmt.Sprintf("%d", binary.LittleEndian.Uint32(payload[:4]))
	}

	dcs := parseStringList(extra)
	if len(dcs) > 0 {
		attrs["dc_count"] = fmt.Sprintf("%d", len(dcs))
		attrs["dc_sample"] = formatListSample(dcs, 5)
		attrs["connected_dc"] = formatString(dcs[0])
	}

	return attrs
}

func (r *reportOutput) decodePingDC(_ []byte, extra []byte) error {
	dcs := parseStringList(extra)
	if len(dcs) == 0 {
		r.printf("  dc_info: connected_dc=%s\n", formatString(""))
		return nil
	}

	r.printf("  dc_info: connected_dc=%s\n", formatString(dcs[0]))
	r.printf("  dc_list: count=%d sample=%s\n", len(dcs), formatListSample(dcs, 5))
	return nil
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
		return splitNonEmpty(list[0], "\n")
	}
	return list
}

func splitNonEmpty(value string, sep string) []string {
	parts := strings.Split(value, sep)
	var out []string
	for _, p := range parts {
		if p != "" {
			out = append(out, p)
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

	r.printf("\n  cmd13 extra_entries diff:\n")
	if len(onlyRef) > 0 {
		r.printf("  only_in_ref: %d sample=%s\n", len(onlyRef), formatListSample(onlyRef, 10))
	} else {
		r.printf("  only_in_ref: 0\n")
	}
	if len(onlyLive) > 0 {
		r.printf("  only_in_live: %d sample=%s\n", len(onlyLive), formatListSample(onlyLive, 10))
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
	entry = strings.TrimSpace(entry)
	if entry == "" {
		return ""
	}

	parts := strings.SplitN(entry, ":", 2)
	if len(parts) != 2 {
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

	onlyRef := make([]string, 0)
	onlyLive := make([]string, 0)

	for entry, count := range refCount {
		delta := count - liveCount[entry]
		if delta > 0 {
			if delta == 1 {
				onlyRef = append(onlyRef, entry)
			} else {
				onlyRef = append(onlyRef, fmt.Sprintf("%s (x%d)", entry, delta))
			}
		}
	}
	for entry, count := range liveCount {
		delta := count - refCount[entry]
		if delta > 0 {
			if delta == 1 {
				onlyLive = append(onlyLive, entry)
			} else {
				onlyLive = append(onlyLive, fmt.Sprintf("%s (x%d)", entry, delta))
			}
		}
	}

	sort.Strings(onlyRef)
	sort.Strings(onlyLive)
	return onlyRef, onlyLive
}

func formatDataValue(data []byte) string {
	value := protocol.ExtractString(data)
	if isMostlyPrintable(value) {
		return formatString(value)
	}
	return formatBytesPreview(data, 64)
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
	return fmt.Sprintf("%x", data)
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
	nameWidth := 12 + 4
	if len(name) > nameWidth {
		nameWidth = len(name) + 4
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
		protocol.WBFLAG_PAM_INFO3_NDR:        "PAM_INFO3_NDR",
		protocol.WBFLAG_PAM_INFO3_TEXT:       "PAM_INFO3_TEXT",
		protocol.WBFLAG_PAM_USER_SESSION_KEY: "PAM_USER_SESSION_KEY",
		protocol.WBFLAG_PAM_LMKEY:            "PAM_LMKEY",
		protocol.WBFLAG_PAM_CONTACT_TRUSTDOM: "PAM_CONTACT_TRUSTDOM",
		protocol.WBFLAG_QUERY_ONLY:           "QUERY_ONLY",
		protocol.WBFLAG_PAM_UNIX_NAME:        "PAM_UNIX_NAME",
		protocol.WBFLAG_BIG_NTLMSSP_CHALL:    "BIG_NTLMSSP_CHALL",
		protocol.WBFLAG_PAM_AUTH_PAC:         "PAM_AUTH_PAC",
		protocol.WBFLAG_FROM_NSS:             "FROM_NSS",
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

func commandName(cmd uint32) string {
	switch cmd {
	case compatWinbinddGetPwSid:
		return "WINBINDD_GETPWSID"
	case compatWinbinddGetUserSIDs:
		return "WINBINDD_GETUSERSIDS"
	case compatWinbinddGetUserDomGroups:
		return "WINBINDD_GETUSERDOMGROUPS"
	case compatWinbinddGetSidAliases:
		return "WINBINDD_GETSIDALIASES"
	case compatWinbinddGetSidAliasesV2:
		return "WINBINDD_GETSIDALIASES"
	case compatWinbinddXIDsToSIDs:
		return "WINBINDD_XIDS_TO_SIDS"
	case compatWinbinddPingDC:
		return "WINBINDD_PING_DC"
	case protocol.WINBINDD_NULL:
		return "WINBINDD_NULL"
	case protocol.WINBINDD_GETPWNAM:
		return "WINBINDD_GETPWNAM"
	case protocol.WINBINDD_GETPWUID:
		return "WINBINDD_GETPWUID"
	case protocol.WINBINDD_GETGRNAM:
		return "WINBINDD_GETGRNAM"
	case protocol.WINBINDD_GETGRGID:
		return "WINBINDD_GETGRGID"
	case protocol.WINBINDD_GETGROUPS:
		return "WINBINDD_GETGROUPS"
	case protocol.WINBINDD_SETGRENT:
		return "WINBINDD_SETGRENT"
	case protocol.WINBINDD_PAM_AUTH:
		return "WINBINDD_PAM_AUTH"
	case protocol.WINBINDD_GETUSERSIDS:
		return "WINBINDD_GETUSERSIDS"
	case protocol.WINBINDD_LOOKUPSID:
		return "WINBINDD_LOOKUPSID"
	case protocol.WINBINDD_LOOKUPNAME:
		return "WINBINDD_LOOKUPNAME"
	case compatWinbinddLookupSid:
		return "WINBINDD_LOOKUPSID"
	case compatWinbinddLookupName:
		return "WINBINDD_LOOKUPNAME"
	case protocol.WINBINDD_SID_TO_UID:
		return "WINBINDD_SID_TO_UID"
	case protocol.WINBINDD_SID_TO_GID:
		return "WINBINDD_SID_TO_GID"
	case protocol.WINBINDD_UID_TO_SID:
		return "WINBINDD_UID_TO_SID"
	case protocol.WINBINDD_GID_TO_SID:
		return "WINBINDD_GID_TO_SID"
	case protocol.WINBINDD_LIST_USERS:
		return "WINBINDD_LIST_USERS"
	case protocol.WINBINDD_LIST_GROUPS:
		return "WINBINDD_LIST_GROUPS"
	case protocol.WINBINDD_LIST_TRUSTDOM:
		return "WINBINDD_LIST_TRUSTDOM"
	case protocol.WINBINDD_ALLOCATE_UID:
		return "WINBINDD_ALLOCATE_UID"
	case protocol.WINBINDD_CHECK_MACHACC:
		return "WINBINDD_LOOKUPRIDS"
	case protocol.WINBINDD_PING:
		return "WINBINDD_PING"
	case protocol.WINBINDD_INFO:
		return "WINBINDD_INFO"
	case protocol.WINBINDD_INTERFACE_VERSION_OP:
		return "WINBINDD_INTERFACE_VERSION_OP"
	case protocol.WINBINDD_DOMAIN_NAME:
		return "WINBINDD_DOMAIN_NAME"
	case protocol.WINBINDD_DOMAIN_INFO:
		return "WINBINDD_DOMAIN_INFO"
	case protocol.WINBINDD_GETDCNAME:
		return "WINBINDD_GETDCNAME"
	case protocol.WINBINDD_DSGETDCNAME:
		return "WINBINDD_DSGETDCNAME"
	case protocol.WINBINDD_NETBIOS_NAME:
		return "WINBINDD_NETBIOS_NAME"
	case protocol.WINBINDD_INTERFACE_VERSION_QUERY:
		return "WINBINDD_INTERFACE_VERSION_QUERY"
	case protocol.WINBINDD_GETPWENT:
		return "WINBINDD_GETPWENT"
	case protocol.WINBINDD_GETPWSID:
		return "WINBINDD_GETPWSID"
	default:
		return "UNKNOWN"
	}
}
