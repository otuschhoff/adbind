package stracedecode

import (
	"encoding/binary"
	"strings"

	"github.com/otuschhoff/adbind/internal/winbindxid"
	"github.com/otuschhoff/adbind/pkg/protocol"
)

// traceMetadata retains only classification hints, never the raw invocation.
type traceMetadata struct {
	version   uint32
	sidToUID  bool
	getDCName bool
	nameToSID bool
	pamAuth   bool
}

func recordingMetadata(args []string, packets []stracePacket) traceMetadata {
	version, _ := inferProtocolVersionFromPackets(packets)
	meta := traceMetadata{version: version}
	for _, arg := range args {
		meta.sidToUID = meta.sidToUID || arg == "-S" || strings.HasPrefix(arg, "--sid-to-uid")
		meta.getDCName = meta.getDCName || arg == "--getdcname" || strings.HasPrefix(arg, "--getdcname=")
		meta.nameToSID = meta.nameToSID || arg == "-n" || strings.HasPrefix(arg, "--name-to-sid")
		meta.pamAuth = meta.pamAuth || arg == "-a" || strings.HasPrefix(arg, "--authenticate") ||
			strings.HasPrefix(arg, "--krb5auth") || strings.HasPrefix(arg, "--pam-logon")
	}
	return meta
}

func inferProtocolVersionFromPackets(packets []stracePacket) (uint32, bool) {
	var lastWriteWasELF bool
	var lastCmd uint32

	for i := 0; i < len(packets); i++ {
		pkt := packets[i]
		data := pkt.data

		declaredLen, ok := packetDeclaredLength(data)
		if ok && int(declaredLen) > len(data) {
			data, i = appendFollowingPackets(packets, i, int(declaredLen))
		}

		if pkt.op == dirWrite {
			lastWriteWasELF = isELFMagic(data)
			if !lastWriteWasELF {
				lastCmd = requestCommandOr(data, lastCmd)
			}
			continue
		}

		if lastWriteWasELF {
			lastWriteWasELF = false
			continue
		}
		if ver, ok := readInterfaceVersion(lastCmd, data); ok {
			return ver, true
		}
	}

	return 0, false
}

func readInterfaceVersion(cmd uint32, data []byte) (uint32, bool) {
	if isEmptyRead(data) || !isInterfaceVersionResponseCommand(cmd) || len(data) < 12 {
		return 0, false
	}
	version := binary.LittleEndian.Uint32(data[8:12])
	return version, version >= 31 && version <= 33
}

func requestCommandOr(data []byte, fallback uint32) uint32 {
	req, err := protocol.ParseRequest(data)
	if err != nil {
		return fallback
	}
	return req.Cmd
}

func hasCompatCmd13PamAuthAgent(req *protocol.WinbinddRequest) bool {
	if req == nil {
		return false
	}
	agent := strings.ToLower(strings.TrimSpace(protocol.ExtractString(req.Agent[:])))
	if agent == "" {
		return false
	}
	return strings.Contains(agent, "pam_winbind")
}

func extractCompatCmd13AuthUsername(req *protocol.WinbinddRequest) string {
	if req == nil {
		return ""
	}
	for _, offset := range []int{40, 32} {
		if offset >= len(req.Agent) {
			continue
		}
		if user := strings.TrimSpace(protocol.ExtractString(req.Agent[offset:])); user != "" && user != agentWBInfo {
			return user
		}
	}
	return ""
}

func extractCompatCmd13AuthPasswordTail(req *protocol.WinbinddRequest) string {
	if req == nil {
		return ""
	}
	for _, offset := range []int{40, 32} {
		if offset >= len(req.AgentExtra) {
			continue
		}
		if passTail := strings.TrimSpace(protocol.ExtractString(req.AgentExtra[offset:])); passTail != "" && passTail != agentWBInfo {
			return passTail
		}
	}
	return ""
}

func extractCompatCmd13AuthPassword(req *protocol.WinbinddRequest, raw []byte) string {
	if req == nil {
		return ""
	}
	// Protocol 31 compat auth requests often carry full password at AgentExtra[32:].
	if full := strings.TrimSpace(protocol.ExtractString(req.AgentExtra[32:])); full != "" {
		return full
	}
	prefix := ""
	if int(req.Length) > 0 && len(raw) > int(req.Length) {
		rawPrefix := strings.TrimSpace(strings.TrimRight(string(raw[int(req.Length):]), "\x00\r\n"))
		if rawPrefix != "" {
			prefix = rawPrefix
		}
	}
	if prefix == "" {
		prefix = strings.TrimSpace(protocol.ExtractString(req.Data[:]))
	}
	tail := extractCompatCmd13AuthPasswordTail(req)

	if prefix == "" {
		return tail
	}
	if tail == "" {
		return prefix
	}
	return prefix + tail
}

func maskAuthPassword(value string) string {
	if strings.TrimSpace(value) == "" {
		return value
	}
	return "******"
}

func isCompatCmd13PamAuthRequest(meta traceMetadata, req *protocol.WinbinddRequest) bool {
	if req == nil || req.Cmd != protocol.WinbindCmdLookupName {
		return false
	}
	if meta.version == 31 {
		return true
	}
	if !meta.pamAuth && !hasCompatCmd13PamAuthAgent(req) {
		return false
	}
	return extractCompatCmd13AuthUsername(req) != ""
}

func isCompatCmd43NetbiosNameRequest(meta traceMetadata, req *protocol.WinbinddRequest) bool {
	if req == nil || req.Cmd != protocol.WinbindCmdAllocateUID {
		return false
	}
	if !meta.nameToSID {
		return false
	}
	user := strings.TrimSpace(protocol.ExtractString(req.Agent[:]))
	if user != "" && user != agentWBInfo {
		return false
	}
	return true
}

func remapRequestForLiveCompat(meta traceMetadata, raw []byte) []byte {
	if len(raw) < 8 {
		return raw
	}
	req, err := protocol.ParseRequest(raw)
	if err != nil {
		return raw
	}

	if isCompatCmd43NetbiosNameRequest(meta, req) {
		remapped := append([]byte(nil), raw...)
		binary.LittleEndian.PutUint32(remapped[4:8], protocol.WinbindCmdNetBIOSName)
		return remapped
	}

	if !isCompatCmd13PamAuthRequest(meta, req) {
		return raw
	}

	remapped := append([]byte(nil), raw...)
	binary.LittleEndian.PutUint32(remapped[4:8], protocol.WinbindCmdPAMAuth)

	password := extractCompatCmd13AuthPassword(req, raw)
	if password != "" {
		dataOffset := 24 + protocol.WinbindFixedStringLen*3 + 8
		if len(remapped) >= dataOffset+1024 {
			for i := range 1024 {
				remapped[dataOffset+i] = 0
			}
			protocol.SetString(remapped[dataOffset:dataOffset+1024], password)
		}
	}

	return remapped
}

func isCompatGetSidAliasesCmd(cmd uint32) bool {
	return cmd == compatWinbinddGetSidAliases || cmd == compatWinbinddGetSidAliasesV2
}

func extractGetDCNameTargetDomain(req *protocol.WinbinddRequest) string {
	if req == nil {
		return ""
	}

	domain := strings.TrimSpace(protocol.ExtractString(req.Domain[:]))
	if domain != "" && domain != agentWBInfo {
		return domain
	}

	domain = strings.TrimSpace(protocol.ExtractString(req.Data[:]))
	if domain != "" && domain != agentWBInfo {
		return domain
	}

	return ""
}

func isCompatGetDCNameRequest(meta traceMetadata, req *protocol.WinbinddRequest) bool {
	if req == nil || req.Cmd != protocol.WinbindCmdGetUserEntry {
		return false
	}
	if meta.getDCName {
		return true
	}
	user := protocol.ExtractString(req.Agent[:])
	if user != "" && user != agentWBInfo {
		return false
	}
	domain := extractGetDCNameTargetDomain(req)
	if domain == "" {
		return false
	}
	return strings.Contains(domain, ".")
}

func isGetDCNameCommand(meta traceMetadata, cmd uint32) bool {
	if cmd == protocol.WinbindCmdGetDCName {
		return true
	}
	return cmd == protocol.WinbindCmdGetUserEntry && meta.getDCName
}

func extractGetUserSIDsSID(req *protocol.WinbinddRequest, raw []byte) string {
	if req == nil {
		return ""
	}
	var sideband string
	if int(req.Length) > 0 && len(raw) > int(req.Length) {
		sideband = strings.TrimRight(string(raw[int(req.Length):]), "\x00")
	}

	var fallback string
	for _, candidate := range [...]string{
		sideband,
		protocol.ExtractString(req.Agent[32:]),
		protocol.ExtractString(req.Agent[40:]),
		protocol.ExtractString(req.Agent[:]),
		protocol.ExtractString(req.Data[:]),
	} {
		sid := strings.TrimSpace(candidate)
		if strings.HasPrefix(sid, "S-") {
			return sid
		}
		if fallback == "" && sid != agentWBInfo {
			fallback = sid
		}
	}
	return fallback
}

func extractGetPwSidTargetSID(req *protocol.WinbinddRequest) string {
	if req == nil {
		return ""
	}
	if sid := strings.TrimSpace(protocol.ExtractString(req.Agent[32:])); sid != "" && sid != agentWBInfo {
		return sid
	}
	if sid := strings.TrimSpace(protocol.ExtractString(req.Agent[40:])); sid != "" && sid != agentWBInfo {
		return sid
	}
	if sid := strings.TrimSpace(protocol.ExtractString(req.Agent[:])); sid != "" && sid != agentWBInfo {
		return sid
	}
	if sid := strings.TrimSpace(protocol.ExtractString(req.Data[:])); sid != "" && sid != agentWBInfo {
		return sid
	}
	return ""
}

func extractSIDToUIDSideband(req *protocol.WinbinddRequest, raw []byte) (string, bool) {
	if req == nil || req.Cmd != protocol.WinbindCmdPing {
		return "", false
	}
	if int(req.Length) <= 0 || len(raw) <= int(req.Length) {
		return "", false
	}
	trimmed := strings.TrimSpace(strings.TrimRight(string(raw[int(req.Length):]), "\x00"))
	if trimmed == "" || !strings.HasPrefix(trimmed, "S-") {
		return "", false
	}
	return trimmed, true
}

func parseSID2XIDExtra(extra []byte) (byte, uint32, bool) {
	if len(extra) == 0 {
		return 0, 0, false
	}
	token := strings.TrimSpace(strings.TrimRight(string(extra), "\x00"))
	if token == "" {
		return 0, 0, false
	}
	return winbindxid.ParseToken(token)
}

func commandNameForRequest(meta traceMetadata, req *protocol.WinbinddRequest, raw []byte) string {
	if req == nil {
		return "UNKNOWN"
	}
	if isCompatCmd13PamAuthRequest(meta, req) {
		return winbindCmdNamePAMAuth
	}
	if isCompatCmd43NetbiosNameRequest(meta, req) {
		return winbindCmdNameNetBIOSName
	}
	if req.Cmd == compatWinbinddGetPwSid {
		return winbindCmdNameGetPWSID
	}
	if req.Cmd == compatWinbinddGetUserSIDs {
		return winbindCmdNameGetUserSIDs
	}
	if req.Cmd == compatWinbinddGetUserDomGroups {
		return winbindCmdNameGetUserDomGroup
	}
	if isCompatGetSidAliasesCmd(req.Cmd) {
		return winbindCmdNameGetSIDAliases
	}
	if isCompatGetDCNameRequest(meta, req) {
		return winbindCmdNameGetDCName
	}
	if req.Cmd == protocol.WinbindCmdPing {
		if _, ok := extractSIDToUIDSideband(req, raw); ok || meta.sidToUID {
			return "WINBINDD_SID2XID"
		}
	}
	return commandName(req.Cmd)
}

func commandNameForResponse(meta traceMetadata, cmd uint32, extra []byte) string {
	if cmd == protocol.WinbindCmdLookupName && (meta.version == 31 || meta.pamAuth) {
		return winbindCmdNamePAMAuth
	}
	if isGetDCNameCommand(meta, cmd) {
		return winbindCmdNameGetDCName
	}
	if cmd == protocol.WinbindCmdAllocateUID && meta.nameToSID {
		return winbindCmdNameNetBIOSName
	}
	if cmd == compatWinbinddGetPwSid {
		return winbindCmdNameGetPWSID
	}
	if cmd == compatWinbinddGetUserSIDs {
		return winbindCmdNameGetUserSIDs
	}
	if cmd == compatWinbinddGetUserDomGroups {
		return winbindCmdNameGetUserDomGroup
	}
	if isCompatGetSidAliasesCmd(cmd) {
		return winbindCmdNameGetSIDAliases
	}
	if cmd == protocol.WinbindCmdPing {
		if _, _, ok := parseSID2XIDExtra(extra); ok || meta.sidToUID {
			return "WINBINDD_SID2XID"
		}
	}
	if cmd == 0 {
		return labelUnknown
	}
	return commandName(cmd)
}

func resolveEffectiveResponseCmd(meta traceMetadata, cmd uint32, cmdName string) uint32 {
	if cmdName == winbindCmdNamePAMAuth {
		return protocol.WinbindCmdPAMAuth
	}
	if cmdName == winbindCmdNameGetDCName {
		return protocol.WinbindCmdGetDCName
	}
	if cmdName == winbindCmdNameNetBIOSName {
		return protocol.WinbindCmdNetBIOSName
	}
	if cmdName == winbindCmdNameGetPWSID || cmd == compatWinbinddGetPwSid {
		return protocol.WinbindCmdGetUserBySID
	}
	if cmdName == winbindCmdNameGetUserSIDs || cmd == compatWinbinddGetUserSIDs {
		return protocol.WinbindCmdGetUserSIDs
	}
	if cmdName == winbindCmdNameGetUserDomGroup || cmd == compatWinbinddGetUserDomGroups {
		return protocol.WinbindCmdGetUserSIDs
	}
	if isGetDCNameCommand(meta, cmd) {
		return protocol.WinbindCmdGetDCName
	}
	return cmd
}
