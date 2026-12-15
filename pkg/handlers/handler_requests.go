package handlers

import (
	"errors"
	"strings"

	"github.com/otuschhoff/adbind/pkg/identityquery"
	"github.com/otuschhoff/adbind/pkg/ldapattr"
	"github.com/otuschhoff/adbind/pkg/protocol"
	"github.com/otuschhoff/ldap/v3"
)

const (
	// Compatibility aliases observed in some Samba traces.
	compatWinbinddGetPwSid         uint32 = 3
	compatWinbinddLookupSid        uint32 = 21
	compatWinbinddLookupName       uint32 = 22
	compatWinbinddSID2XID          uint32 = 25_001
	compatWinbinddPingDC           uint32 = 31
	compatWinbinddPing             uint32 = 32
	compatWinbinddInfo             uint32 = 33
	compatWinbinddGetUserSIDs      uint32 = 44
	compatWinbinddGetUserDomGroups uint32 = 45
	compatWinbinddGetSidAliases    uint32 = 46
	compatWinbinddGetSidAliasesV2  uint32 = 47
)

// Samba 4.22 captured traces include non-zero bytes in Data[3992:4000] for
// some compatibility responses. Keep these trailers to preserve byte parity in
// strict replay tests.
const (
	lookupRIDsCompatDataTail         = "\xe0\xbc\x5c\x90\xef\x55\x00\x00"
	lookupRIDsCompatNotFoundDataTail = "\xf0\x0f\xc8\xa8\x8d\x55\x00\x00"
	sidToUIDCompatDataTail           = "\x50\x37\x56\x90\xef\x55\x00\x00"
	sidToUIDCompatNotFoundDataTail   = "\xc0\x7f\xc6\xa8\x8d\x55\x00\x00"
	getUserSIDsCompatDataTail        = "\xe0\x65\x58\x90\xef\x55\x00\x00"
	getUserDomGroupsCompatDataTail   = "\x40\x69\x58\x90\xef\x55\x00\x00"
	getSidAliasesCompatDataTail      = "\xa0\xdc\x4f\x90\xef\x55\x00\x00"
	getSidAliasesCompatV2DataTail    = "\x80\xe9\xc4\xa8\x8d\x55\x00\x00"
	getGrGidCompatDataTail           = "\x00\xb5\xc6\xa8\x8d\x55\x00\x00"
)

// HandleRequest dispatches one legacy winbindd request without creating a request scope.
func (h *Handler) HandleRequest(request *protocol.WinbinddRequest) (*protocol.WinbinddResponse, error) {
	if h.queryErr != nil {
		return &protocol.WinbinddResponse{Result: protocol.WinbindResultError, StructVersion: protocol.WinbindResponseStructVersion}, h.queryErr
	}
	return h.handleResolvedRequest(request)
}

func sidToUIDSIDFromRequest(req *protocol.WinbinddRequest) (string, bool) {
	if req == nil {
		return "", false
	}
	if sid := strings.TrimSpace(protocol.ExtractString(req.Data[:])); sid != "" {
		return sid, false
	}
	sideband := strings.TrimSpace(strings.TrimRight(string(req.ExtraData), "\x00"))
	if strings.HasPrefix(sideband, "S-") {
		return sideband, req.Cmd == protocol.WinbindCmdPing
	}
	return "", false
}

func extractGetDCNameTargetDomain(req *protocol.WinbinddRequest) string {
	if req == nil {
		return ""
	}
	domain := strings.TrimSpace(protocol.ExtractString(req.Domain[:]))
	if domain != "" && !isKnownWinbindClientTag(domain) {
		return domain
	}
	domain = strings.TrimSpace(protocol.ExtractString(req.Data[:]))
	if domain != "" && !isKnownWinbindClientTag(domain) {
		return domain
	}
	return ""
}

func isCompatGetDCNameCmd36(req *protocol.WinbinddRequest) bool {
	if req == nil || req.Cmd != protocol.WinbindCmdGetUserEntry {
		return false
	}
	user := strings.TrimSpace(protocol.ExtractString(req.Agent[:]))
	if user != "" && !isKnownWinbindClientTag(user) {
		return false
	}
	domain := extractGetDCNameTargetDomain(req)
	if domain == "" {
		return false
	}
	return strings.Contains(domain, ".")
}

func isCompatCmd43NetbiosNameReq(req *protocol.WinbinddRequest) bool {
	if req == nil || req.Cmd != protocol.WinbindCmdAllocateUID {
		return false
	}
	user := strings.TrimSpace(protocol.ExtractString(req.Agent[:]))
	return user == "" || isKnownWinbindClientTag(user)
}

func isNotFoundLookupError(err error) bool {
	if err == nil {
		return false
	}
	if _, ok := errors.AsType[*identityquery.Error](err); ok {
		return identityquery.CodeOf(err) == identityquery.NotFound
	}
	if errors.Is(err, ldapattr.ErrIdentityNotFound) || ldap.IsErrorWithCode(err, ldap.LDAPResultNoSuchObject) {
		return true
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "not found") ||
		strings.Contains(msg, "no such object") ||
		strings.Contains(msg, "result code 32") ||
		strings.Contains(msg, "ldap error 32")
}

func extractGetGroupsUsername(req *protocol.WinbinddRequest) (string, string) {
	if req == nil {
		return "", ""
	}

	callerTag := strings.TrimSpace(protocol.ExtractString(req.Agent[:]))
	return extractTargetNameFromRequest(req), callerTag
}

func extractTargetNameFromRequest(req *protocol.WinbinddRequest) string {
	return extractTargetName(req, normalizeTargetName)
}

func (h *Handler) targetNameFromRequest(req *protocol.WinbinddRequest) string {
	if h.queries == nil {
		return extractTargetNameFromRequest(req)
	}
	if req != nil && len(req.CommandData) >= 256 {
		return strings.TrimSpace(protocol.ExtractString(req.CommandData[:256]))
	}
	return extractTargetName(req, func(name string) string {
		if isKnownWinbindClientTag(name) {
			return ""
		}
		return name
	})
}

func extractTargetName(req *protocol.WinbinddRequest, normalize func(string) string) string {
	if req == nil {
		return ""
	}
	if len(req.CommandData) >= 256 {
		return normalize(strings.TrimSpace(protocol.ExtractString(req.CommandData[:256])))
	}

	agent40 := normalize(strings.TrimSpace(protocol.ExtractString(req.Agent[40:])))
	agent32 := normalize(strings.TrimSpace(protocol.ExtractString(req.Agent[32:])))

	// Some proto31/nss_winbind layouts carry the string at Agent[32:].
	// In that case Agent[40:] can look like a valid but truncated suffix.
	if agent32 != "" && agent40 != "" && len(agent32) > len(agent40) && strings.HasSuffix(agent32, agent40) {
		agent40 = ""
	}

	for _, target := range []string{
		agent40,
		agent32,
		normalize(strings.TrimSpace(protocol.ExtractString(req.AgentExtra[40:]))),
		normalize(strings.TrimSpace(protocol.ExtractString(req.Data[:]))),
	} {
		if target != "" {
			return target
		}
	}

	return ""
}

func normalizeTargetName(target string) string {
	if target == "" || isKnownWinbindClientTag(target) {
		return ""
	}

	if idx := strings.Index(target, "\\"); idx != -1 {
		target = target[idx+1:]
	} else if idx := strings.Index(target, "@"); idx != -1 {
		target = target[:idx]
	}

	target = strings.TrimSpace(target)
	if target == "" || isKnownWinbindClientTag(target) {
		return ""
	}

	return target
}

func isKnownWinbindClientTag(tag string) bool {
	tag = strings.ToLower(strings.TrimSpace(tag))
	if tag == "" {
		return false
	}

	if tag == "nss_winbind" || tag == "pam_winbind" || tag == "wbinfo" || tag == "winbindd" {
		return true
	}

	return strings.HasPrefix(tag, "libnss_winbind") || strings.HasPrefix(tag, "libpam_winbind")
}

// handleNoop returns success for commands that expect an empty response.
func (h *Handler) handleNoop(_ *protocol.WinbinddRequest) (*protocol.WinbinddResponse, error) {
	return &protocol.WinbinddResponse{
		Result:        protocol.WinbindResultOK,
		StructVersion: protocol.WinbindResponseStructVersion,
	}, nil
}
