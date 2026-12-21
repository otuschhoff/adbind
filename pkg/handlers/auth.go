package handlers

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/otuschhoff/adbind/pkg/ldapclient"
	"github.com/otuschhoff/adbind/pkg/protocol"
)

const (
	ntStatusNoSuchUser             = 0xC0000064
	ntStatusWrongPassword          = 0xC000006A
	pamErrUserUnknown              = 10
	pamErrAuthError                = 7
	pamCmdDataMinBytes             = 512
	pamAgentTargetOffset           = 40
	pamAgentAltTargetOffset        = 32
	pamValidationLevel6            = 6
	pamUserFlagsDefault            = 0x00000120
	pamUserFlagsWithKrb5CC         = 0x00000220
	pamAcctFlagsNormal             = 0x00000210
	pamSizeUint16                  = 2
	pamSizeUint32                  = 4
	pamSizeUint64                  = 8
	pamSizeSessionKey              = 16
	pamNeverTime            uint64 = 0x000000D4098444E5
)

// handlePamAuth performs PAM-style authentication for a user.
// It validates credentials against Active Directory via LDAP bind.
func (h *Handler) handlePamAuth(req *protocol.WinbinddRequest) (*protocol.WinbinddResponse, error) {
	defer clearPamAuthRequestCredentials(req)
	username := extractPamAuthUsername(req)
	password := extractPamAuthPassword(req)

	// Strip domain prefix
	if idx := strings.Index(username, "\\"); idx != -1 {
		username = username[idx+1:]
	} else if idx := strings.Index(username, "@"); idx != -1 {
		username = username[:idx]
	}

	if username == "" {
		return &protocol.WinbinddResponse{Result: protocol.WinbindResultError, StructVersion: protocol.WinbindResponseStructVersion}, errors.New("empty username in PAM auth request")
	}

	if h.logger != nil {
		h.logger.Infof("PAM authentication request for user: %s", username)
	}

	err := h.authenticateUser(username, password)
	if err != nil {
		if h.logger != nil {
			h.logger.Infof("Authentication failed for %s: %v", username, err)
		}
		resp := &protocol.WinbinddResponse{
			Result:        protocol.WinbindResultError,
			StructVersion: protocol.WinbindResponseStructVersion,
		}
		switch {
		case isNoSuchUserAuthError(err):
			resp.StructVersion = 0
			setPamAuthResponseData(resp, ntStatusNoSuchUser, pamErrUserUnknown, "NT_STATUS_NO_SUCH_USER", "The specified account does not exist.")
			setPamAuthAuthoritative(resp, 1)
		case isWrongPasswordAuthError(err):
			resp.StructVersion = 0
			setPamAuthResponseData(resp, ntStatusWrongPassword, pamErrAuthError, "NT_STATUS_WRONG_PASSWORD", "When trying to update a password, this return status indicates that the value provided as the current password is not correct.")
			setPamAuthAuthoritative(resp, 1)
		default:
			setPamAuthResponseData(resp, 1, 1, "NT_STATUS_LOGON_FAILURE", "Logon failure")
		}
		return resp, err
	}

	if h.logger != nil {
		h.logger.Infof("Authentication successful for user: %s", username)
	}

	resp := &protocol.WinbinddResponse{
		Result:        protocol.WinbindResultOK,
		StructVersion: protocol.WinbindResponseStructVersion,
	}
	setPamAuthResponseData(resp, 0, 0, "NT_STATUS_OK", "The operation completed successfully.")

	var pamExtraEntries []string
	if extraEntries, extraEntriesErr := h.buildPamAuthExtraEntries(username); extraEntriesErr != nil {
		if h.logger != nil {
			h.logger.Infof("PAM auth SID expansion unavailable for %s: %v", username, extraEntriesErr)
		}
	} else if len(extraEntries) > 0 {
		pamExtraEntries = extraEntries
		resp.ExtraData = formatPamAuthExtraData(pamExtraEntries)
	}

	h.populatePamAuthResponseFields(resp, req, username, pamExtraEntries)

	return resp, nil
}

func clearPamAuthRequestCredentials(req *protocol.WinbinddRequest) {
	if req == nil {
		return
	}
	if len(req.CommandData) > protocol.WinbindFixedStringLen {
		clear(req.CommandData[protocol.WinbindFixedStringLen:])
	}
	clear(req.Data[:])
	clear(req.AgentExtra[:])
}

func extractPamAuthUsername(req *protocol.WinbinddRequest) string {
	if req == nil {
		return ""
	}
	if len(req.CommandData) >= pamCmdDataMinBytes {
		return protocol.ExtractString(req.CommandData[:protocol.WinbindFixedStringLen])
	}

	candidateFromField := func(field []byte) string {
		candidate := strings.TrimSpace(protocol.ExtractString(field))
		if candidate == "" || isKnownWinbindClientTag(candidate) {
			return ""
		}
		return candidate
	}

	for _, field := range [][]byte{
		req.Agent[pamAgentTargetOffset:],
		req.Agent[pamAgentAltTargetOffset:],
		req.AgentExtra[pamAgentTargetOffset:],
		req.AgentExtra[pamAgentAltTargetOffset:],
		req.Data[protocol.WinbindFixedStringLen:],
	} {
		if username := candidateFromField(field); username != "" {
			if idx := strings.Index(username, "\\"); idx != -1 {
				username = username[idx+1:]
			} else if idx := strings.Index(username, "@"); idx != -1 {
				username = username[:idx]
			}
			username = strings.TrimSpace(username)
			if username != "" {
				return username
			}
		}
	}

	return ""
}

func extractPamAuthPassword(req *protocol.WinbinddRequest) string {
	if req == nil {
		return ""
	}
	if len(req.CommandData) >= pamCmdDataMinBytes {
		return protocol.ExtractString(req.CommandData[protocol.WinbindFixedStringLen:pamCmdDataMinBytes])
	}

	full := strings.TrimSpace(protocol.ExtractString(req.AgentExtra[pamAgentAltTargetOffset:]))
	if full != "" && !isKnownWinbindClientTag(full) {
		return full
	}

	prefix := strings.TrimSpace(protocol.ExtractString(req.Data[:]))
	tail := strings.TrimSpace(protocol.ExtractString(req.AgentExtra[pamAgentTargetOffset:]))
	if tail != "" && isKnownWinbindClientTag(tail) {
		tail = ""
	}

	if prefix == "" {
		return tail
	}
	if tail == "" {
		return prefix
	}
	return prefix + tail
}

func setPamAuthResponseData(resp *protocol.WinbinddResponse, ntStatusCode uint32, pamError uint32, ntStatus, message string) {
	if resp == nil {
		return
	}
	const (
		ntStatusStrOff = pamSizeUint32
		errStrOff      = ntStatusStrOff + protocol.WinbindFixedStringLen
		pamErrOff      = errStrOff + protocol.WinbindFixedStringLen
	)
	binary.LittleEndian.PutUint32(resp.Data[0:pamSizeUint32], ntStatusCode)
	protocol.SetString(resp.Data[ntStatusStrOff:errStrOff], ntStatus)
	protocol.SetString(resp.Data[errStrOff:pamErrOff], message)
	// Canonical pam_error field location in Samba auth_reply.
	binary.LittleEndian.PutUint32(resp.Data[pamErrOff:pamErrOff+pamSizeUint32], pamError)
}

func setPamAuthAuthoritative(resp *protocol.WinbinddResponse, authoritative uint8) {
	if resp == nil {
		return
	}
	const authAuthoritativeOffset = pamSizeUint32 + protocol.WinbindFixedStringLen*2 + pamSizeUint32 + pamSizeSessionKey + pamSizeUint64 + protocol.WinbindFixedStringLen + pamSizeUint32
	resp.Data[authAuthoritativeOffset] = authoritative
}

func isWrongPasswordAuthError(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "invalid credentials") ||
		strings.Contains(msg, "ldap error 49") ||
		strings.Contains(msg, "ldap result code 49") ||
		strings.Contains(msg, "wrong password") ||
		strings.Contains(msg, "data 52e")
}

func isNoSuchUserAuthError(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "not found") ||
		strings.Contains(msg, "no such user") ||
		strings.Contains(msg, "no such object") ||
		strings.Contains(msg, "ldap error 32") ||
		strings.Contains(msg, "ldap result code 32") ||
		strings.Contains(msg, "result code 32")
}

func writePamAuthInfo3Metadata(resp *protocol.WinbinddResponse, req *protocol.WinbinddRequest, userInfo *ldapclient.UserInfo, entries []string) bool {
	const (
		authOffset             = 0
		authKrb5CCNameOffset   = authOffset + pamSizeUint32 + protocol.WinbindFixedStringLen*2 + pamSizeUint32 + pamSizeSessionKey + pamSizeUint64
		authAuthoritative      = authKrb5CCNameOffset + protocol.WinbindFixedStringLen + pamSizeUint32
		authValidationLevel    = authAuthoritative + pamSizeUint16
		info3Offset            = 840
		info3LogonTime         = info3Offset + 0
		info3LogoffTime        = info3Offset + pamSizeUint64
		info3KickoffTime       = info3Offset + pamSizeUint64*2
		info3PassLastSetTime   = info3Offset + pamSizeUint64*3
		info3PassCanChangeTime = info3Offset + pamSizeUint64*4
		info3PassMustChange    = info3Offset + pamSizeUint64*5
		info3LogonCount        = info3Offset + pamSizeUint64*6
		info3UserRID           = info3Offset + pamSizeUint64*7
		info3GroupRID          = info3UserRID + pamSizeUint32
		info3NumGroups         = info3GroupRID + pamSizeUint32
		info3UserFlags         = info3NumGroups + pamSizeUint32
		info3AcctFlags         = info3UserFlags + pamSizeUint32
		info3NumOtherSIDs      = info3AcctFlags + pamSizeUint32
	)
	cc := derivePamAuthKrb5CCName(req)
	if cc != "" {
		protocol.SetString(resp.Data[authKrb5CCNameOffset:authKrb5CCNameOffset+protocol.WinbindFixedStringLen], cc)
	}
	resp.Data[authAuthoritative] = 1
	binary.LittleEndian.PutUint16(resp.Data[authValidationLevel:authValidationLevel+pamSizeUint16], pamValidationLevel6)

	var now [pamSizeUint64]byte
	if _, err := binary.Encode(now[:], binary.LittleEndian, time.Now().Unix()); err != nil {
		return false
	}
	copy(resp.Data[info3LogonTime:], now[:])
	binary.LittleEndian.PutUint64(resp.Data[info3LogoffTime:info3LogoffTime+pamSizeUint64], pamNeverTime)
	binary.LittleEndian.PutUint64(resp.Data[info3KickoffTime:info3KickoffTime+pamSizeUint64], pamNeverTime)
	copy(resp.Data[info3PassLastSetTime:], now[:])
	copy(resp.Data[info3PassCanChangeTime:], now[:])
	binary.LittleEndian.PutUint64(resp.Data[info3PassMustChange:info3PassMustChange+pamSizeUint64], pamNeverTime)
	binary.LittleEndian.PutUint32(resp.Data[info3LogonCount:info3LogonCount+pamSizeUint32], 1)

	if rid, ok := sidRID(userInfo.SID); ok {
		binary.LittleEndian.PutUint32(resp.Data[info3UserRID:info3UserRID+pamSizeUint32], rid)
	}
	binary.LittleEndian.PutUint32(resp.Data[info3GroupRID:info3GroupRID+pamSizeUint32], userInfo.GID)

	numGroups, numOther := countPamAuthEntryClasses(entries)
	binary.LittleEndian.PutUint32(resp.Data[info3NumGroups:info3NumGroups+pamSizeUint32], numGroups)
	binary.LittleEndian.PutUint32(resp.Data[info3NumOtherSIDs:info3NumOtherSIDs+pamSizeUint32], numOther)

	userFlags := uint32(pamUserFlagsDefault)
	if cc != "" {
		userFlags = pamUserFlagsWithKrb5CC
	}
	binary.LittleEndian.PutUint32(resp.Data[info3UserFlags:info3UserFlags+pamSizeUint32], userFlags)
	binary.LittleEndian.PutUint32(resp.Data[info3AcctFlags:info3AcctFlags+pamSizeUint32], pamAcctFlagsNormal)
	return true
}

func (h *Handler) populatePamAuthResponseFields(resp *protocol.WinbinddResponse, req *protocol.WinbinddRequest, username string, entries []string) {
	if resp == nil {
		return
	}

	userInfo, err := h.getUserByName(username)
	if err != nil || userInfo == nil {
		return
	}

	const (
		info3Offset        = 840
		info3DomSID        = info3Offset + 80
		info3UserName      = info3Offset + 80 + protocol.WinbindFixedStringLen
		info3FullName      = info3Offset + 80 + protocol.WinbindFixedStringLen*2
		info3LogonScript   = info3Offset + 80 + protocol.WinbindFixedStringLen*3
		info3HomeDir       = info3Offset + 80 + protocol.WinbindFixedStringLen*5
		info3LogonSrv      = info3Offset + 80 + protocol.WinbindFixedStringLen*7
		info3LogonDom      = info3Offset + 80 + protocol.WinbindFixedStringLen*8
		info6DNSDomain     = 3224
		info6PrincipalName = 3224 + protocol.WinbindFixedStringLen
		unixUsername       = 3224 + protocol.WinbindFixedStringLen*2
		unixUsernameEnd    = unixUsername + protocol.WinbindFixedStringLen
	)
	const _ = uint(len(protocol.WinbinddResponse{}.Data) - unixUsernameEnd)

	if !writePamAuthInfo3Metadata(resp, req, userInfo, entries) {
		return
	}

	if domainSID, err := h.getDomainSID(); err == nil {
		protocol.SetString(resp.Data[info3DomSID:info3DomSID+protocol.WinbindFixedStringLen], strings.TrimSpace(domainSID))
	}
	protocol.SetString(resp.Data[info3UserName:info3UserName+protocol.WinbindFixedStringLen], strings.TrimSpace(userInfo.Username))
	protocol.SetString(resp.Data[info3FullName:info3FullName+protocol.WinbindFixedStringLen], strings.TrimSpace(userInfo.Gecos))
	protocol.SetString(resp.Data[info3LogonScript:info3LogonScript+protocol.WinbindFixedStringLen], "logon_kix.bat")
	protocol.SetString(resp.Data[info3HomeDir:info3HomeDir+protocol.WinbindFixedStringLen], strings.TrimSpace(userInfo.HomeDirectory))

	if netbios, err := h.getNetbiosName(); err == nil {
		netbios = strings.TrimSpace(netbios)
		protocol.SetString(resp.Data[info3LogonDom:info3LogonDom+protocol.WinbindFixedStringLen], strings.ToUpper(netbios))
		if netbios != "" {
			protocol.SetString(resp.Data[info3LogonSrv:info3LogonSrv+protocol.WinbindFixedStringLen], strings.ToUpper(netbios)+"-PDC")
		}
	}

	if h.dnsDomain != "" {
		protocol.SetString(resp.Data[info6DNSDomain:info6DNSDomain+protocol.WinbindFixedStringLen], strings.ToUpper(strings.TrimSpace(h.dnsDomain)))
		protocol.SetString(resp.Data[info6PrincipalName:info6PrincipalName+protocol.WinbindFixedStringLen], strings.ToLower(strings.TrimSpace(userInfo.Username))+"@"+strings.ToLower(strings.TrimSpace(h.dnsDomain)))
	}
	protocol.SetString(resp.Data[unixUsername:unixUsername+protocol.WinbindFixedStringLen], strings.TrimSpace(userInfo.Username))
}

func derivePamAuthKrb5CCName(req *protocol.WinbinddRequest) string {
	if req == nil {
		return ""
	}

	tokens := parseStringListBytes(req.ExtraData)
	if len(tokens) == 0 {
		tokens = splitNonEmptyString(string(bytes.Trim(req.ExtraData, "\x00")), "\n")
	}

	ccType := ""
	for _, token := range tokens {
		t := strings.TrimSpace(token)
		if t == "" {
			continue
		}
		u := strings.ToUpper(t)
		switch {
		case u == "FILE", u == "WRFILE", u == "KEYRING", u == "KCM":
			ccType = u
		case strings.HasPrefix(u, "FILE:/"), strings.HasPrefix(u, "WRFILE:/"), strings.HasPrefix(u, "DIR:/"):
			return t
		}
		if ccType != "" {
			break
		}
	}

	if ccType == "" {
		return ""
	}

	uid := req.UID
	switch ccType {
	case "FILE":
		return fmt.Sprintf("FILE:/tmp/krb5cc_%d", uid)
	case "WRFILE":
		return fmt.Sprintf("WRFILE:/tmp/krb5cc_%d", uid)
	case "KEYRING":
		return fmt.Sprintf("KEYRING:persistent:%d", uid)
	case "KCM":
		return fmt.Sprintf("KCM:%d", uid)
	default:
		return ""
	}
}

func parseStringListBytes(data []byte) []string {
	trimmed := bytes.TrimRight(data, "\x00")
	if len(trimmed) == 0 {
		return nil
	}
	parts := bytes.Split(trimmed, []byte{0})
	list := make([]string, 0, len(parts))
	for _, p := range parts {
		if len(p) == 0 {
			continue
		}
		list = append(list, string(p))
	}
	if len(list) == 1 && strings.Contains(list[0], "\n") {
		return splitNonEmptyString(list[0], "\n")
	}
	return list
}

func splitNonEmptyString(value string, sep string) []string {
	parts := strings.Split(value, sep)
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p == "" {
			continue
		}
		out = append(out, p)
	}
	return out
}

func countPamAuthEntryClasses(entries []string) (uint32, uint32) {
	var numGroups, numOther uint32
	for _, entry := range entries {
		principal, _, _ := parsePamAuthTokenEntry(entry)
		principal = strings.TrimSpace(principal)
		if principal == "" {
			continue
		}
		if strings.HasPrefix(principal, "S-") {
			numOther++
			continue
		}
		numGroups++
	}
	return numGroups, numOther
}

func (h *Handler) buildPamAuthExtraEntries(username string) ([]string, error) {
	if strings.TrimSpace(username) == "" {
		return nil, errors.New("empty username")
	}

	userSID := h.pamAuthUserSID(username)
	if userSID == "" {
		return nil, fmt.Errorf("no SID found for user %s", username)
	}

	sids, err := h.collectUserSIDList(username, userSID, true)
	if err != nil {
		return nil, err
	}

	aliasSet := make(map[string]struct{}, 16)
	if aliasSIDs, aliasErr := h.collectUserSIDList(username, userSID, false); aliasErr == nil {
		for _, sid := range aliasSIDs {
			sid = strings.TrimSpace(sid)
			if sid == "" {
				continue
			}
			aliasSet[sid] = struct{}{}
		}
	}

	return formatPamAuthTokenEntries(userSID, sids, aliasSet), nil
}

func (h *Handler) pamAuthUserSID(username string) string {
	if userInfo, err := h.getUserByName(username); err == nil && userInfo != nil {
		if sid := strings.TrimSpace(userInfo.SID); sid != "" {
			return sid
		}
	}
	if h.ldapClient != nil {
		if userInfo, err := h.ldapClient.GetUserByName(username); err == nil && userInfo != nil {
			if sid := strings.TrimSpace(userInfo.SID); sid != "" {
				return sid
			}
		}
	}
	if sid, _, err := h.lookupName(username); err == nil {
		return strings.TrimSpace(sid)
	}
	return ""
}

func formatPamAuthExtraData(entries []string) []byte {
	if len(entries) == 0 {
		return nil
	}
	return []byte(strings.Join(entries, "\n") + "\n\x00")
}

func formatPamAuthTokenEntries(userSID string, sids []string, aliasSet map[string]struct{}) []string {
	if len(sids) == 0 {
		return nil
	}
	userRID, hasUserRID := sidRID(userSID)
	userDomain, hasUserDomain := sidDomain(userSID)
	seen := make(map[string]struct{}, len(sids))
	entries := make([]string, 0, len(sids))
	for _, token := range sids {
		principal, attr, hasExplicitAttr := parsePamAuthTokenEntry(token)
		principal = strings.TrimSpace(principal)
		if principal == "" {
			continue
		}

		attr = pamAuthTokenAttributes(principal, attr, hasExplicitAttr, aliasSet)

		rid, hasRID := sidRID(principal)
		isUserRID := hasUserRID && rid == userRID
		isBuiltinUsersAlias := rid == 545 && attr&0x20000000 != 0
		if hasRID && (isUserRID || isBuiltinUsersAlias) {
			continue
		}

		if hasRID && hasUserDomain {
			principal = shortenPamAuthTokenSID(principal, userDomain, rid)
		}

		entry := fmt.Sprintf("%s:0x%08X", principal, attr)
		if _, ok := seen[entry]; ok {
			continue
		}
		seen[entry] = struct{}{}
		entries = append(entries, entry)
	}

	return entries
}

func shortenPamAuthTokenSID(principal, userDomain string, rid uint32) string {
	if domain, ok := sidDomain(principal); ok && strings.EqualFold(domain, userDomain) {
		return fmt.Sprintf("0x%08X", rid)
	}
	return principal
}

func pamAuthTokenAttributes(principal string, attr uint32, explicit bool, aliases map[string]struct{}) uint32 {
	if explicit {
		return attr
	}
	if _, isAlias := aliases[principal]; isAlias {
		return 0x20000007
	}
	return 0x00000007
}

func parsePamAuthTokenEntry(raw string) (string, uint32, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", 0, false
	}

	parts := strings.SplitN(raw, ":", 2)
	if len(parts) != 2 {
		return raw, 0, false
	}

	principal := strings.TrimSpace(parts[0])
	attrRaw := strings.TrimSpace(parts[1])
	if principal == "" || attrRaw == "" {
		return raw, 0, false
	}

	base := 10
	if strings.HasPrefix(attrRaw, "0x") || strings.HasPrefix(attrRaw, "0X") {
		base = 16
		attrRaw = attrRaw[2:]
	}
	v, err := strconv.ParseUint(attrRaw, base, 32)
	if err != nil {
		return raw, 0, false
	}

	return principal, uint32(v), true
}

func sidRID(sid string) (uint32, bool) {
	sid = strings.TrimSpace(sid)
	if sid == "" {
		return 0, false
	}
	idx := strings.LastIndex(sid, "-")
	if idx <= 0 || idx >= len(sid)-1 {
		return 0, false
	}
	v, err := strconv.ParseUint(sid[idx+1:], 10, 32)
	if err != nil {
		return 0, false
	}
	return uint32(v), true
}

func sidDomain(sid string) (string, bool) {
	sid = strings.TrimSpace(sid)
	if sid == "" || !strings.HasPrefix(strings.ToUpper(sid), "S-") {
		return "", false
	}
	idx := strings.LastIndex(sid, "-")
	if idx <= 0 || idx >= len(sid)-1 {
		return "", false
	}
	if _, err := strconv.ParseUint(sid[idx+1:], 10, 32); err != nil {
		return "", false
	}
	return sid[:idx], true
}

// handleCheckMachineAccount verifies if the machine account can be resolved.
// It checks that both the domain SID and the local computer SID are available.
func (h *Handler) handleCheckMachineAccount(req *protocol.WinbinddRequest) (*protocol.WinbinddResponse, error) {
	if ridList := parseCmd23RIDList(req); len(ridList) > 0 {
		return h.handleLookupRIDsCompat(req, ridList)
	}

	h.logger.Infof("Machine account check requested")
	if h.domainObj == nil {
		return &protocol.WinbinddResponse{Result: protocol.WinbindResultError, StructVersion: protocol.WinbindResponseStructVersion}, errors.New("domain object is required")
	}

	domainSID, computerSID, err := h.domainObj.CheckMachineAccount(h.domain)
	if err != nil {
		return &protocol.WinbinddResponse{Result: protocol.WinbindResultError, StructVersion: protocol.WinbindResponseStructVersion}, fmt.Errorf("machine account check failed: %w", err)
	}

	h.logger.Infof("Machine account check ok: domainSID=%s computerSID=%s", domainSID, computerSID)
	return &protocol.WinbinddResponse{
		Result:        protocol.WinbindResultOK,
		StructVersion: protocol.WinbindResponseStructVersion,
	}, nil
}
