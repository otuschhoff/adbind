package handlers

import (
	"errors"
	"fmt"
	"time"

	"github.com/otuschhoff/adbind/pkg/protocol"
)

func (h *Handler) handleResolvedRequest(request *protocol.WinbinddRequest) (*protocol.WinbinddResponse, error) {
	failed := func(err error) (*protocol.WinbinddResponse, error) {
		return &protocol.WinbinddResponse{Result: protocol.WinbindResultError, StructVersion: 2}, err
	}
	if request == nil {
		return failed(errors.New("nil request"))
	}
	if len(request.ExtraData) > protocol.WinbindMaxExtraData {
		return failed(errors.New("request sideband exceeds limit"))
	}
	info, err := protocol.ResolveCommand(h.EffectiveProtocolVersion(), request)
	if err != nil {
		return failed(err)
	}
	h.resolveLegacyCommand(request, &info)
	start := time.Now()
	h.beginCallStats(request)
	defer func() { h.finishCallStats(request, info.Stats, time.Since(start)) }()
	if !info.Supported {
		return failed(fmt.Errorf("unsupported command %s: %s", info.Name, info.Limitation))
	}

	switch info.Name {
	case "INTERFACE_VERSION":
		return h.handleInterfaceVersion(request)
	case "PING":
		return h.handlePing(request)
	case "PING_DC":
		return h.handlePingDC(request)
	case "INFO":
		return h.handleInfo(request)
	case "DOMAIN_NAME":
		return h.handleDomainName(request)
	case "DOMAIN_INFO":
		return h.handleDomainInfo(request)
	case "NETBIOS_NAME":
		return h.handleNetbiosName(request)
	case "GETDCNAME":
		return h.handleGetDCName(request)
	case "GETDCNAME_COMPAT":
		return h.handleGetDCNameCmd36Compat(request)
	case "DSGETDCNAME":
		return h.handleDsGetDCName(request)
	case "GETPWNAM":
		return h.handleGetPwNam(request)
	case "GETPWUID":
		return h.handleGetPwUID(request)
	case "GETPWSID":
		return h.handleGetPwSid(request)
	case "GETGRNAM":
		return h.handleGetGrNam(request)
	case "GETGRGID":
		return h.handleGetGrGid(request)
	case "GETGROUPS":
		return h.handleGetGroups(request)
	case "PAM_AUTH":
		return h.handlePamAuth(request)
	case "LIST_USERS":
		return h.handleListUsers(request)
	case "LIST_GROUPS":
		return h.handleListGroups(request)
	case "LIST_TRUSTDOM":
		return h.handleListTrustDom(request)
	case "GETUSERSIDS", "GETUSERDOMGROUPS":
		return h.handleGetUserSids(request)
	case "GETSIDALIASES":
		return h.handleGetSidAliases(request)
	case "LOOKUPSID":
		return h.handleLookupSid(request)
	case "LOOKUPNAME":
		return h.handleLookupName(request)
	case "LOOKUPRIDS":
		return h.handleLookupRIDsCompat(request, parseCmd23RIDList(request))
	case "SID_TO_UID":
		return h.handleSidToUID(request)
	case "SID_TO_GID":
		return h.handleSidToGid(request)
	case "UID_TO_SID":
		return h.handleUIDToSid(request)
	case "GID_TO_SID":
		return h.handleGidToSid(request)
	case "XIDS_TO_SIDS":
		return h.handleXIDsToSIDs(request)
	case "MACHINE_METADATA":
		return h.handleCheckMachineAccount(request)
	case "GETPWENT":
		return h.handleGetPwEnt(request)
	case "GETGRENT":
		return h.handleGetGrEnt(request)
	case "SETPWENT", "ENDPWENT", "SETGRENT", "ENDGRENT":
		return h.handleNoop(request)
	default:
		return failed(fmt.Errorf("command %s has no handler", info.Name))
	}
}

func (h *Handler) resolveLegacyCommand(request *protocol.WinbinddRequest, info *protocol.CommandInfo) {
	_, _, native := protocol.NativeRequestLayout(request.Length)
	if h.EffectiveProtocolVersion() == 31 || request.Length == 2096 || native {
		return
	}
	if request.Cmd == protocol.WinbindCmdPing {
		if sid, compat := sidToUIDSIDFromRequest(request); sid != "" && compat {
			info.Name, info.Stats, info.Supported = "SID_TO_UID", compatWinbinddSID2XID, true
		}
	}
	if isCompatCmd43NetbiosNameReq(request) {
		info.Name, info.Stats, info.Supported = "NETBIOS_NAME", protocol.WinbindCmdNetBIOSName, true
	}
	if isCompatGetDCNameCmd36(request) {
		info.Name, info.Stats = "GETDCNAME_COMPAT", protocol.WinbindCmdGetDCName
	}
}
