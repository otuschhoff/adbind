//go:build !windows

package server

import (
	"fmt"
	"strings"

	"github.com/otuschhoff/adbind/pkg/protocol"
)

const (
	legacyCmdLookupSID       uint32 = 21
	legacyCmdLookupName      uint32 = 22
	winbindProtocolVersion31        = 31
	winbindProtocolVersion32 uint32 = 32
	winbindProtocolVersion33 uint32 = 33
)

func requestSummary(req *protocol.WinbinddRequest) string {
	return requestSummaryWithProtocol(req, 0)
}

func requestSummaryWithProtocol(req *protocol.WinbinddRequest, protocolVersion int) string {
	if req == nil {
		return "WinbinddRequest <nil>"
	}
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
	if resp == nil {
		return "WinbinddResponse <nil>"
	}
	b := strings.Builder{}

	b.WriteString("WinbinddResponse {\n")
	fmt.Fprintf(&b, "  %-11s %d (0x%08x)\n", "Length:", resp.Length, resp.Length)
	fmt.Fprintf(&b, "  %-11s %d (%s)\n", "Result:", resp.Result, resultName(resp.Result))
	fmt.Fprintf(&b, "  %-11s %d\n", "ExtraLen:", resp.ExtraLen)

	fmt.Fprintf(&b, "  RawLength:  %d\n  Payload:    omitted\n", len(respData))
	b.WriteString("}")

	return b.String()
}

//nolint:gochecknoglobals // Immutable socket-diagnostics command-name lookup table.
var socketDiagCommandNames = map[uint32]string{
	protocol.WinbindCmdNull:                  "WINBINDD_NULL",
	protocol.WinbindCmdGetUserByName:         "WINBINDD_GETPWNAM",
	protocol.WinbindCmdGetUserByUID:          "WINBINDD_GETPWUID",
	protocol.WinbindCmdGetGroupByName:        "WINBINDD_GETGRNAM",
	protocol.WinbindCmdGetGroupByGID:         "WINBINDD_GETGRGID",
	protocol.WinbindCmdPAMAuth:               "WINBINDD_PAM_AUTH",
	protocol.WinbindCmdGetGroups:             "WINBINDD_GETGROUPS",
	protocol.WinbindCmdSetGroupEntries:       "WINBINDD_SETGRENT",
	protocol.WinbindCmdGetUserSIDs:           "WINBINDD_GETUSERSIDS",
	protocol.WinbindCmdLookupSID:             "WINBINDD_LOOKUPSID",
	legacyCmdLookupSID:                       "WINBINDD_LOOKUPSID",
	protocol.WinbindCmdLookupName:            "WINBINDD_LOOKUPNAME",
	legacyCmdLookupName:                      "WINBINDD_LOOKUPNAME",
	protocol.WinbindCmdSIDToUID:              "WINBINDD_SID_TO_UID",
	protocol.WinbindCmdSIDToGID:              "WINBINDD_SID_TO_GID",
	protocol.WinbindCmdUIDToSID:              "WINBINDD_UID_TO_SID",
	protocol.WinbindCmdGIDToSID:              "WINBINDD_GID_TO_SID",
	protocol.WinbindCmdAllocateUID:           "WINBINDD_ALLOCATE_UID",
	protocol.WinbindCmdListUsers:             "WINBINDD_LIST_USERS",
	protocol.WinbindCmdListGroups:            "WINBINDD_LIST_GROUPS",
	protocol.WinbindCmdCheckMachineAccount:   "WINBINDD_LOOKUPRIDS",
	protocol.WinbindCmdPing:                  "WINBINDD_PING",
	protocol.WinbindCmdUnixIDsToSIDs:         "WINBINDD_XIDS_TO_SIDS",
	protocol.WinbindCmdInfo:                  "WINBINDD_INFO",
	protocol.WinbindCmdInterfaceVersion:      "WINBINDD_INTERFACE_VERSION_OP",
	protocol.WinbindCmdDomainName:            "WINBINDD_DOMAIN_NAME",
	protocol.WinbindCmdDomainInfo:            "WINBINDD_DOMAIN_INFO",
	protocol.WinbindCmdDSGetDCName:           "WINBINDD_DSGETDCNAME",
	protocol.WinbindCmdGetDCName:             "WINBINDD_GETDCNAME",
	protocol.WinbindCmdNetBIOSName:           "WINBINDD_NETBIOS_NAME",
	protocol.WinbindCmdGetGroupEntry:         "WINBINDD_GETGRENT",
	protocol.WinbindCmdInterfaceVersionQuery: "WINBINDD_INTERFACE_VERSION_QUERY",
	protocol.WinbindCmdGetUserEntry:          "WINBINDD_GETPWENT",
	protocol.WinbindCmdListTrustedDomains:    "WINBINDD_LIST_TRUSTDOM",
	protocol.WinbindCmdGetUserBySID:          "WINBINDD_GETPWSID",
}

func cmdName(cmd uint32) string {
	if name, ok := socketDiagCommandNames[cmd]; ok {
		return name
	}
	return fmt.Sprintf("UNKNOWN_%d", cmd)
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
	if protocolVersion == winbindProtocolVersion31 {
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
	case winbindProtocolVersion32:
		return "PROTOCOL_VERSION_32"
	case winbindProtocolVersion33:
		return "PROTOCOL_VERSION_33"
	default:
		return fmt.Sprintf("UNKNOWN_%d", result)
	}
}

type winbindFlagName struct {
	flag uint32
	name string
}

//nolint:gochecknoglobals // Immutable ordered flag-name lookup table.
var winbindFlagNames = [...]winbindFlagName{
	{protocol.WinbindFlagPAMInfo3NDR, "PAM_INFO3_NDR"},
	{protocol.WinbindFlagPAMInfo3Text, "PAM_INFO3_TEXT"},
	{protocol.WinbindFlagPAMUserSessionKey, "PAM_USER_SESSION_KEY"},
	{protocol.WinbindFlagPAMLMKey, "PAM_LMKEY"},
	{protocol.WinbindFlagPAMContactTrustedDomain, "PAM_CONTACT_TRUSTDOM"},
	{protocol.WinbindFlagQueryOnly, "QUERY_ONLY"},
	{protocol.WinbindFlagPAMUnixName, "PAM_UNIX_NAME"},
	{protocol.WinbindFlagBigNTLMSSPChallenge, "BIG_NTLMSSP_CHALL"},
	{protocol.WinbindFlagPAMAuthPAC, "PAM_AUTH_PAC"},
	{protocol.WinbindFlagFromNSS, "FROM_NSS"},
}

func formatFlags(flags uint32) string {
	if flags == 0 {
		return "none"
	}

	var parts []string
	for _, entry := range winbindFlagNames {
		if flags&entry.flag != 0 {
			parts = append(parts, entry.name)
		}
	}

	if len(parts) == 0 {
		return fmt.Sprintf("0x%08x", flags)
	}

	return strings.Join(parts, " | ")
}
