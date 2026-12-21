package handlers

import (
	"errors"
	"fmt"
	"time"

	"github.com/otuschhoff/adbind/pkg/protocol"
)

//nolint:gochecknoglobals // Immutable winbindd command dispatch table.
var resolvedRequestHandlers = map[string]func(*Handler, *protocol.WinbinddRequest) (*protocol.WinbinddResponse, error){
	protocol.CmdNameInterfaceVersion: (*Handler).handleInterfaceVersion,
	protocol.CmdNamePing:             (*Handler).handlePing,
	protocol.CmdNamePingDC:           (*Handler).handlePingDC,
	protocol.CmdNameInfo:             (*Handler).handleInfo,
	protocol.CmdNameDomainName:       (*Handler).handleDomainName,
	protocol.CmdNameDomainInfo:       (*Handler).handleDomainInfo,
	protocol.CmdNameNetBIOSName:      (*Handler).handleNetbiosName,
	protocol.CmdNameGetDCName:        (*Handler).handleGetDCName,
	"GETDCNAME_COMPAT":               (*Handler).handleGetDCNameCmd36Compat,
	protocol.CmdNameDSGetDCName:      (*Handler).handleDsGetDCName,
	protocol.CmdNameGetPWName:        (*Handler).handleGetPwNam,
	protocol.CmdNameGetPWUID:         (*Handler).handleGetPwUID,
	protocol.CmdNameGetPWSID:         (*Handler).handleGetPwSid,
	protocol.CmdNameGetGRName:        (*Handler).handleGetGrNam,
	protocol.CmdNameGetGRGID:         (*Handler).handleGetGrGid,
	protocol.CmdNameGetGroups:        (*Handler).handleGetGroups,
	protocol.CmdNamePAMAuth:          (*Handler).handlePamAuth,
	protocol.CmdNameListUsers:        (*Handler).handleListUsers,
	protocol.CmdNameListGroups:       (*Handler).handleListGroups,
	protocol.CmdNameListTrustDom:     (*Handler).handleListTrustDom,
	protocol.CmdNameGetUserSIDs:      (*Handler).handleGetUserSids,
	protocol.CmdNameGetUserDomGroups: (*Handler).handleGetUserSids,
	protocol.CmdNameGetSIDAliases:    (*Handler).handleGetSidAliases,
	protocol.CmdNameLookupSID:        (*Handler).handleLookupSid,
	protocol.CmdNameLookupName:       (*Handler).handleLookupName,
	protocol.CmdNameLookupRIDs: func(h *Handler, request *protocol.WinbinddRequest) (*protocol.WinbinddResponse, error) {
		return h.handleLookupRIDsCompat(request, parseCmd23RIDList(request))
	},
	"SID_TO_UID":               (*Handler).handleSidToUID,
	"SID_TO_GID":               (*Handler).handleSidToGid,
	"UID_TO_SID":               (*Handler).handleUIDToSid,
	"GID_TO_SID":               (*Handler).handleGidToSid,
	protocol.CmdNameXIDsToSIDs: (*Handler).handleXIDsToSIDs,
	"MACHINE_METADATA":         (*Handler).handleCheckMachineAccount,
	protocol.CmdNameGetPWEnt:   (*Handler).handleGetPwEnt,
	protocol.CmdNameGetGREnt:   (*Handler).handleGetGrEnt,
	protocol.CmdNameSetPWEnt:   (*Handler).handleNoop,
	protocol.CmdNameEndPWEnt:   (*Handler).handleNoop,
	protocol.CmdNameSetGREnt:   (*Handler).handleNoop,
	protocol.CmdNameEndGREnt:   (*Handler).handleNoop,
}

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
	fn, ok := resolvedRequestHandlers[info.Name]
	if !ok {
		return failed(fmt.Errorf("command %s has no handler", info.Name))
	}
	return fn(h, request)
}

const (
	winbindProtocolVersion31 = 31
	legacyWinbindRequestLen  = 2096
)

func (h *Handler) resolveLegacyCommand(request *protocol.WinbinddRequest, info *protocol.CommandInfo) {
	_, _, native := protocol.NativeRequestLayout(request.Length)
	if h.EffectiveProtocolVersion() == winbindProtocolVersion31 || request.Length == legacyWinbindRequestLen || native {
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
