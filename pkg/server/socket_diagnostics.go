//go:build !windows

package server

import (
	"fmt"
	"strings"

	"github.com/otuschhoff/adbind/pkg/protocol"
)

func requestSummary(req *protocol.WinbinddRequest) string {
	return requestSummaryWithProtocol(req, 0)
}

func requestSummaryWithProtocol(req *protocol.WinbinddRequest, protocolVersion int) string {
	b := strings.Builder{}

	b.WriteString("WinbinddRequest {\n")
	fmt.Fprintf(&b, "  %-11s %d (0x%08x)\n", "Length:", req.Length, req.Length)
	fmt.Fprintf(&b, "  %-11s %d (%s)\n", "Cmd:", req.Cmd, cmdNameForRequestWithProtocol(req, protocolVersion))
	fmt.Fprintf(&b, "  %-11s %d\n", "OrigCmd:", req.OrigCmd)
	fmt.Fprintf(&b, "  %-11s %d\n", "Pid:", req.Pid)
	fmt.Fprintf(&b, "  %-11s 0x%08x (%s)\n", "Flags:", req.Flags, formatFlags(req.Flags))
	fmt.Fprintf(&b, "  %-11s %d\n", "ExtraLen:", req.ExtraLen)

	b.WriteString("  Payload:    omitted\n")
	b.WriteString("}")

	return b.String()
}

func responseSummary(resp *protocol.WinbinddResponse, respData []byte) string {
	b := strings.Builder{}

	b.WriteString("WinbinddResponse {\n")
	fmt.Fprintf(&b, "  %-11s %d (0x%08x)\n", "Length:", resp.Length, resp.Length)
	fmt.Fprintf(&b, "  %-11s %d (%s)\n", "Result:", resp.Result, resultName(resp.Result))
	fmt.Fprintf(&b, "  %-11s %d\n", "ExtraLen:", resp.ExtraLen)

	fmt.Fprintf(&b, "  RawLength:  %d\n  Payload:    omitted\n", len(respData))
	b.WriteString("}")

	return b.String()
}

func cmdName(cmd uint32) string {
	switch cmd {
	case protocol.WinbindCmdNull:
		return "WINBINDD_NULL"
	case protocol.WinbindCmdGetUserByName:
		return "WINBINDD_GETPWNAM"
	case protocol.WinbindCmdGetUserByUID:
		return "WINBINDD_GETPWUID"
	case protocol.WinbindCmdGetGroupByName:
		return "WINBINDD_GETGRNAM"
	case protocol.WinbindCmdGetGroupByGID:
		return "WINBINDD_GETGRGID"
	case protocol.WinbindCmdPAMAuth:
		return "WINBINDD_PAM_AUTH"
	case protocol.WinbindCmdGetGroups:
		return "WINBINDD_GETGROUPS"
	case protocol.WinbindCmdSetGroupEntries:
		return "WINBINDD_SETGRENT"
	case protocol.WinbindCmdGetUserSIDs:
		return "WINBINDD_GETUSERSIDS"
	case protocol.WinbindCmdLookupSID:
		return "WINBINDD_LOOKUPSID"
	case 21:
		return "WINBINDD_LOOKUPSID"
	case protocol.WinbindCmdLookupName:
		return "WINBINDD_LOOKUPNAME"
	case 22:
		return "WINBINDD_LOOKUPNAME"
	case protocol.WinbindCmdSIDToUID:
		return "WINBINDD_SID_TO_UID"
	case protocol.WinbindCmdSIDToGID:
		return "WINBINDD_SID_TO_GID"
	case protocol.WinbindCmdUIDToSID:
		return "WINBINDD_UID_TO_SID"
	case protocol.WinbindCmdGIDToSID:
		return "WINBINDD_GID_TO_SID"
	case protocol.WinbindCmdAllocateUID:
		return "WINBINDD_ALLOCATE_UID"
	case protocol.WinbindCmdListUsers:
		return "WINBINDD_LIST_USERS"
	case protocol.WinbindCmdListGroups:
		return "WINBINDD_LIST_GROUPS"
	case protocol.WinbindCmdCheckMachineAccount:
		return "WINBINDD_LOOKUPRIDS"
	case protocol.WinbindCmdPing:
		return "WINBINDD_PING"
	case protocol.WinbindCmdUnixIDsToSIDs:
		return "WINBINDD_XIDS_TO_SIDS"
	case protocol.WinbindCmdInfo:
		return "WINBINDD_INFO"
	case protocol.WinbindCmdInterfaceVersion:
		return "WINBINDD_INTERFACE_VERSION_OP"
	case protocol.WinbindCmdDomainName:
		return "WINBINDD_DOMAIN_NAME"
	case protocol.WinbindCmdDomainInfo:
		return "WINBINDD_DOMAIN_INFO"
	case protocol.WinbindCmdDSGetDCName:
		return "WINBINDD_DSGETDCNAME"
	case protocol.WinbindCmdGetDCName:
		return "WINBINDD_GETDCNAME"
	case protocol.WinbindCmdNetBIOSName:
		return "WINBINDD_NETBIOS_NAME"
	case protocol.WinbindCmdGetGroupEntry:
		return "WINBINDD_GETGRENT"
	case protocol.WinbindCmdInterfaceVersionQuery:
		return "WINBINDD_INTERFACE_VERSION_QUERY"
	case protocol.WinbindCmdGetUserEntry:
		return "WINBINDD_GETPWENT"
	case protocol.WinbindCmdListTrustedDomains:
		return "WINBINDD_LIST_TRUSTDOM"
	case protocol.WinbindCmdGetUserBySID:
		return "WINBINDD_GETPWSID"
	default:
		return fmt.Sprintf("UNKNOWN_%d", cmd)
	}
}

func cmdNameForRequest(req *protocol.WinbinddRequest) string {
	return cmdNameForRequestWithProtocol(req, 0)
}

func cmdNameForRequestWithProtocol(req *protocol.WinbinddRequest, protocolVersion int) string {
	if req == nil {
		return "UNKNOWN"
	}
	if req.Cmd == protocol.WinbindCmdPing && sidToUIDSideband(req.ExtraData) != "" {
		return "WINBINDD_SID_TO_UID"
	}
	if protocolVersion == 31 {
		return protocol.Proto31CommandName(req.Cmd)
	}

	if req.Cmd == protocol.WinbindCmdAllocateUID {
		user := strings.TrimSpace(protocol.ExtractString(req.Agent[:]))
		if user == "" || user == "wbinfo" {
			return "WINBINDD_NETBIOS_NAME"
		}
	}
	return cmdName(req.Cmd)
}

func (s *Server) effectiveProtocolVersion() int {
	if s == nil || s.handler == nil {
		return 0
	}
	if provider, ok := s.handler.(interface{ EffectiveProtocolVersion() int }); ok {
		return provider.EffectiveProtocolVersion()
	}
	return 0
}

func resultName(result uint32) string {
	switch result {
	case protocol.WinbindResultError:
		return "WINBINDD_ERROR"
	case protocol.WinbindResultPending:
		return "WINBINDD_PENDING"
	case protocol.WinbindResultOK:
		return "WINBINDD_OK"
	case 32:
		return "PROTOCOL_VERSION_32"
	case 33:
		return "PROTOCOL_VERSION_33"
	default:
		return fmt.Sprintf("UNKNOWN_%d", result)
	}
}

func formatFlags(flags uint32) string {
	if flags == 0 {
		return "none"
	}

	var parts []string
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

	for flag, name := range flagMap {
		if flags&flag != 0 {
			parts = append(parts, name)
		}
	}

	if len(parts) == 0 {
		return fmt.Sprintf("0x%08x", flags)
	}

	return strings.Join(parts, " | ")
}
