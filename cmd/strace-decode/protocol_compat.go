package main

import (
	"encoding/binary"
	"strings"

	"github.com/otuschhoff/adbind/pkg/protocol"
)

func setCurrentTraceProtocolVersion(packets []stracePacket) {
	currentTraceProtocolVersion = 0
	if ver, ok := inferProtocolVersionFromPackets(packets); ok {
		currentTraceProtocolVersion = ver
	}
}

func inferProtocolVersionFromPackets(packets []stracePacket) (uint32, bool) {
	var lastWriteWasELF bool
	var lastCmd uint32

	for i := 0; i < len(packets); i++ {
		pkt := packets[i]
		data := pkt.data

		declaredLen, ok := packetDeclaredLength(data)
		consumedUntil := i
		if ok && int(declaredLen) > len(data) {
			data, consumedUntil = appendFollowingPackets(packets, i, int(declaredLen))
		}
		if consumedUntil > i {
			i = consumedUntil
		}

		if pkt.op == "write" {
			lastWriteWasELF = isELFMagic(data)
			if lastWriteWasELF {
				continue
			}
			if req, err := protocol.ParseRequest(data); err == nil {
				lastCmd = req.Cmd
			}
			continue
		}

		if lastWriteWasELF {
			lastWriteWasELF = false
			continue
		}
		if isEmptyRead(data) || !isInterfaceVersionResponseCommand(lastCmd) || len(data) < 12 {
			continue
		}

		ver := binary.LittleEndian.Uint32(data[8:12])
		if ver >= 31 && ver <= 33 {
			return ver, true
		}
	}

	return 0, false
}

func wbinfoInvocationHasSIDToUID() bool {
	for _, arg := range currentWbinfoInvocation {
		if arg == "-S" || strings.HasPrefix(arg, "--sid-to-uid") {
			return true
		}
	}
	return false
}

func wbinfoInvocationHasGetDCName() bool {
	for _, arg := range currentWbinfoInvocation {
		if arg == "--getdcname" || strings.HasPrefix(arg, "--getdcname=") {
			return true
		}
	}
	return false
}

func wbinfoInvocationHasNameToSid() bool {
	for _, arg := range currentWbinfoInvocation {
		if arg == "-n" || strings.HasPrefix(arg, "--name-to-sid") {
			return true
		}
	}
	return false
}

func wbinfoInvocationHasAuthenticate() bool {
	for _, arg := range currentWbinfoInvocation {
		if arg == "-a" || strings.HasPrefix(arg, "--authenticate") {
			return true
		}
	}
	return false
}

func wbinfoInvocationHasKrb5Auth() bool {
	for _, arg := range currentWbinfoInvocation {
		if strings.HasPrefix(arg, "--krb5auth") {
			return true
		}
	}
	return false
}

func wbinfoInvocationHasPamLogon() bool {
	for _, arg := range currentWbinfoInvocation {
		if strings.HasPrefix(arg, "--pam-logon") {
			return true
		}
	}
	return false
}

func wbinfoInvocationHasCompatCmd13PamAuth() bool {
	return wbinfoInvocationHasAuthenticate() || wbinfoInvocationHasKrb5Auth() || wbinfoInvocationHasPamLogon()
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
		if user := strings.TrimSpace(protocol.ExtractString(req.Agent[offset:])); user != "" && user != "wbinfo" {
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
		if passTail := strings.TrimSpace(protocol.ExtractString(req.AgentExtra[offset:])); passTail != "" && passTail != "wbinfo" {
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

func isCompatCmd13PamAuthRequest(req *protocol.WinbinddRequest) bool {
	if req == nil || req.Cmd != protocol.WINBINDD_LOOKUPNAME {
		return false
	}
	if currentTraceProtocolVersion == 31 {
		return true
	}
	if !wbinfoInvocationHasCompatCmd13PamAuth() && !hasCompatCmd13PamAuthAgent(req) {
		return false
	}
	return extractCompatCmd13AuthUsername(req) != ""
}

func isCompatCmd43NetbiosNameRequest(req *protocol.WinbinddRequest) bool {
	if req == nil || req.Cmd != protocol.WINBINDD_ALLOCATE_UID {
		return false
	}
	if !wbinfoInvocationHasNameToSid() {
		return false
	}
	user := strings.TrimSpace(protocol.ExtractString(req.Agent[:]))
	if user != "" && user != "wbinfo" {
		return false
	}
	return true
}

func remapRequestForLiveCompat(raw []byte) []byte {
	if len(raw) < 8 {
		return raw
	}
	req, err := protocol.ParseRequest(raw)
	if err != nil {
		return raw
	}

	if isCompatCmd43NetbiosNameRequest(req) {
		remapped := append([]byte(nil), raw...)
		binary.LittleEndian.PutUint32(remapped[4:8], protocol.WINBINDD_NETBIOS_NAME)
		return remapped
	}

	if !isCompatCmd13PamAuthRequest(req) {
		return raw
	}

	remapped := append([]byte(nil), raw...)
	binary.LittleEndian.PutUint32(remapped[4:8], protocol.WINBINDD_PAM_AUTH)

	password := extractCompatCmd13AuthPassword(req, raw)
	if password != "" {
		dataOffset := 24 + protocol.FSTRING_LEN*3 + 8
		if len(remapped) >= dataOffset+1024 {
			for i := 0; i < 1024; i++ {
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
	if domain != "" && domain != "wbinfo" {
		return domain
	}

	domain = strings.TrimSpace(protocol.ExtractString(req.Data[:]))
	if domain != "" && domain != "wbinfo" {
		return domain
	}

	return ""
}

func isCompatGetDCNameRequest(req *protocol.WinbinddRequest) bool {
	if req == nil || req.Cmd != protocol.WINBINDD_GETPWENT {
		return false
	}
	if wbinfoInvocationHasGetDCName() {
		return true
	}
	user := protocol.ExtractString(req.Agent[:])
	if user != "" && user != "wbinfo" {
		return false
	}
	domain := extractGetDCNameTargetDomain(req)
	if domain == "" {
		return false
	}
	return strings.Contains(domain, ".")
}

func isGetDCNameCommand(cmd uint32) bool {
	if cmd == protocol.WINBINDD_GETDCNAME {
		return true
	}
	return cmd == protocol.WINBINDD_GETPWENT && wbinfoInvocationHasGetDCName()
}

func extractGetUserSIDsSID(req *protocol.WinbinddRequest, raw []byte) string {
	if req == nil {
		return ""
	}
	candidates := make([]string, 0, 6)
	if int(req.Length) > 0 && len(raw) > int(req.Length) {
		if sid := strings.TrimSpace(strings.TrimRight(string(raw[int(req.Length):]), "\x00")); sid != "" && sid != "wbinfo" {
			candidates = append(candidates, sid)
		}
	}
	if sid := strings.TrimSpace(protocol.ExtractString(req.Agent[32:])); sid != "" && sid != "wbinfo" {
		candidates = append(candidates, sid)
	}
	if sid := strings.TrimSpace(protocol.ExtractString(req.Agent[40:])); sid != "" && sid != "wbinfo" {
		candidates = append(candidates, sid)
	}
	if sid := strings.TrimSpace(protocol.ExtractString(req.Agent[:])); sid != "" && sid != "wbinfo" {
		candidates = append(candidates, sid)
	}
	if sid := strings.TrimSpace(protocol.ExtractString(req.Data[:])); sid != "" && sid != "wbinfo" {
		candidates = append(candidates, sid)
	}

	for _, sid := range candidates {
		if strings.HasPrefix(sid, "S-") {
			return sid
		}
	}
	for _, sid := range candidates {
		if sid != "" {
			return sid
		}
	}
	return ""
}

func extractGetPwSidTargetSID(req *protocol.WinbinddRequest) string {
	if req == nil {
		return ""
	}
	if sid := strings.TrimSpace(protocol.ExtractString(req.Agent[32:])); sid != "" && sid != "wbinfo" {
		return sid
	}
	if sid := strings.TrimSpace(protocol.ExtractString(req.Agent[40:])); sid != "" && sid != "wbinfo" {
		return sid
	}
	if sid := strings.TrimSpace(protocol.ExtractString(req.Agent[:])); sid != "" && sid != "wbinfo" {
		return sid
	}
	if sid := strings.TrimSpace(protocol.ExtractString(req.Data[:])); sid != "" && sid != "wbinfo" {
		return sid
	}
	return ""
}

func extractSIDToUIDSideband(req *protocol.WinbinddRequest, raw []byte) (string, bool) {
	if req == nil || req.Cmd != protocol.WINBINDD_PING {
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
	return parseXIDToken(token)
}

func commandNameForRequest(req *protocol.WinbinddRequest, raw []byte) string {
	if req == nil {
		return "UNKNOWN"
	}
	if isCompatCmd13PamAuthRequest(req) {
		return "WINBINDD_PAM_AUTH"
	}
	if isCompatCmd43NetbiosNameRequest(req) {
		return "WINBINDD_NETBIOS_NAME"
	}
	if req.Cmd == compatWinbinddGetPwSid {
		return "WINBINDD_GETPWSID"
	}
	if req.Cmd == compatWinbinddGetUserSIDs {
		return "WINBINDD_GETUSERSIDS"
	}
	if req.Cmd == compatWinbinddGetUserDomGroups {
		return "WINBINDD_GETUSERDOMGROUPS"
	}
	if isCompatGetSidAliasesCmd(req.Cmd) {
		return "WINBINDD_GETSIDALIASES"
	}
	if isCompatGetDCNameRequest(req) {
		return "WINBINDD_GETDCNAME"
	}
	if req.Cmd == protocol.WINBINDD_PING {
		if _, ok := extractSIDToUIDSideband(req, raw); ok || wbinfoInvocationHasSIDToUID() {
			return "WINBINDD_SID2XID"
		}
	}
	return commandName(req.Cmd)
}

func commandNameForResponse(cmd uint32, extra []byte) string {
	if cmd == protocol.WINBINDD_LOOKUPNAME && (currentTraceProtocolVersion == 31 || wbinfoInvocationHasCompatCmd13PamAuth()) {
		return "WINBINDD_PAM_AUTH"
	}
	if isGetDCNameCommand(cmd) {
		return "WINBINDD_GETDCNAME"
	}
	if cmd == protocol.WINBINDD_ALLOCATE_UID && wbinfoInvocationHasNameToSid() {
		return "WINBINDD_NETBIOS_NAME"
	}
	if cmd == compatWinbinddGetPwSid {
		return "WINBINDD_GETPWSID"
	}
	if cmd == compatWinbinddGetUserSIDs {
		return "WINBINDD_GETUSERSIDS"
	}
	if cmd == compatWinbinddGetUserDomGroups {
		return "WINBINDD_GETUSERDOMGROUPS"
	}
	if isCompatGetSidAliasesCmd(cmd) {
		return "WINBINDD_GETSIDALIASES"
	}
	if cmd == protocol.WINBINDD_PING {
		if _, _, ok := parseSID2XIDExtra(extra); ok || wbinfoInvocationHasSIDToUID() {
			return "WINBINDD_SID2XID"
		}
	}
	if cmd == 0 {
		return "unknown"
	}
	return commandName(cmd)
}

func resolveEffectiveResponseCmd(cmd uint32, cmdName string) uint32 {
	if cmdName == "WINBINDD_PAM_AUTH" {
		return protocol.WINBINDD_PAM_AUTH
	}
	if cmdName == "WINBINDD_GETDCNAME" {
		return protocol.WINBINDD_GETDCNAME
	}
	if cmdName == "WINBINDD_NETBIOS_NAME" {
		return protocol.WINBINDD_NETBIOS_NAME
	}
	if cmdName == "WINBINDD_GETPWSID" || cmd == compatWinbinddGetPwSid {
		return protocol.WINBINDD_GETPWSID
	}
	if cmdName == "WINBINDD_GETUSERSIDS" || cmd == compatWinbinddGetUserSIDs {
		return protocol.WINBINDD_GETUSERSIDS
	}
	if cmdName == "WINBINDD_GETUSERDOMGROUPS" || cmd == compatWinbinddGetUserDomGroups {
		return protocol.WINBINDD_GETUSERSIDS
	}
	if isGetDCNameCommand(cmd) {
		return protocol.WINBINDD_GETDCNAME
	}
	return cmd
}
