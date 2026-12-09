package handlers

import (
	"errors"
	"fmt"
	"time"

	"github.com/otuschhoff/adbind/pkg/protocol"
)

func (h *Handler) handleResolvedRequest(request *protocol.WinbinddRequest) (*protocol.WinbinddResponse, error) {
	failed := func(err error) (*protocol.WinbinddResponse, error) {
		return &protocol.WinbinddResponse{Result: protocol.WinbindResultError, StructVersion: protocol.WinbindResponseStructVersion}, err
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
	case protocol.CmdNameInterfaceVersion:
		return h.handleInterfaceVersion(request)
	case protocol.CmdNamePing:
		return h.handlePing(request)
	case protocol.CmdNamePingDC:
		return h.handlePingDC(request)
	case protocol.CmdNameInfo:
		return h.handleInfo(request)
	case protocol.CmdNameDomainName:
		return h.handleDomainName(request)
	case protocol.CmdNameDomainInfo:
		return h.handleDomainInfo(request)
	case protocol.CmdNameNetBIOSName:
		return h.handleNetbiosName(request)
	case protocol.CmdNameGetDCName:
		return h.handleGetDCName(request)
	case "GETDCNAME_COMPAT":
		return h.handleGetDCNameCmd36Compat(request)
	case protocol.CmdNameDSGetDCName:
		return h.handleDsGetDCName(request)
	case protocol.CmdNameGetPWName:
		return h.handleGetPwNam(request)
	case protocol.CmdNameGetPWUID:
		return h.handleGetPwUID(request)
	case protocol.CmdNameGetPWSID:
		return h.handleGetPwSid(request)
	case protocol.CmdNameGetGRName:
		return h.handleGetGrNam(request)
	case protocol.CmdNameGetGRGID:
		return h.handleGetGrGid(request)
	case protocol.CmdNameGetGroups:
		return h.handleGetGroups(request)
	case protocol.CmdNamePAMAuth:
		return h.handlePamAuth(request)
	case protocol.CmdNameListUsers:
		return h.handleListUsers(request)
	case protocol.CmdNameListGroups:
		return h.handleListGroups(request)
	case protocol.CmdNameListTrustDom:
		return h.handleListTrustDom(request)
	case protocol.CmdNameGetUserSIDs, protocol.CmdNameGetUserDomGroups:
		return h.handleGetUserSids(request)
	case protocol.CmdNameGetSIDAliases:
		return h.handleGetSidAliases(request)
	case protocol.CmdNameLookupSID:
		return h.handleLookupSid(request)
	case protocol.CmdNameLookupName:
		return h.handleLookupName(request)
	case protocol.CmdNameLookupRIDs:
		return h.handleLookupRIDsCompat(request, parseCmd23RIDList(request))
	case "SID_TO_UID":
		return h.handleSidToUID(request)
	case "SID_TO_GID":
		return h.handleSidToGid(request)
	case "UID_TO_SID":
		return h.handleUIDToSid(request)
	case "GID_TO_SID":
		return h.handleGidToSid(request)
	case protocol.CmdNameXIDsToSIDs:
		return h.handleXIDsToSIDs(request)
	case "MACHINE_METADATA":
		return h.handleCheckMachineAccount(request)
	case protocol.CmdNameGetPWEnt:
		return h.handleGetPwEnt(request)
	case protocol.CmdNameGetGREnt:
		return h.handleGetGrEnt(request)
	case protocol.CmdNameSetPWEnt, protocol.CmdNameEndPWEnt, protocol.CmdNameSetGREnt, protocol.CmdNameEndGREnt:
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
		info.Name, info.Stats, info.Supported = protocol.CmdNameNetBIOSName, protocol.WinbindCmdNetBIOSName, true
	}
	if isCompatGetDCNameCmd36(request) {
		info.Name, info.Stats = "GETDCNAME_COMPAT", protocol.WinbindCmdGetDCName
	}
}
