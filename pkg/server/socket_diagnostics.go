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
	case protocol.WINBINDD_PAM_AUTH:
		return "WINBINDD_PAM_AUTH"
	case protocol.WINBINDD_GETGROUPS:
		return "WINBINDD_GETGROUPS"
	case protocol.WINBINDD_SETGRENT:
		return "WINBINDD_SETGRENT"
	case protocol.WINBINDD_GETUSERSIDS:
		return "WINBINDD_GETUSERSIDS"
	case protocol.WINBINDD_LOOKUPSID:
		return "WINBINDD_LOOKUPSID"
	case 21:
		return "WINBINDD_LOOKUPSID"
	case protocol.WINBINDD_LOOKUPNAME:
		return "WINBINDD_LOOKUPNAME"
	case 22:
		return "WINBINDD_LOOKUPNAME"
	case protocol.WINBINDD_SID_TO_UID:
		return "WINBINDD_SID_TO_UID"
	case protocol.WINBINDD_SID_TO_GID:
		return "WINBINDD_SID_TO_GID"
	case protocol.WINBINDD_UID_TO_SID:
		return "WINBINDD_UID_TO_SID"
	case protocol.WINBINDD_GID_TO_SID:
		return "WINBINDD_GID_TO_SID"
	case protocol.WINBINDD_ALLOCATE_UID:
		return "WINBINDD_ALLOCATE_UID"
	case protocol.WINBINDD_LIST_USERS:
		return "WINBINDD_LIST_USERS"
	case protocol.WINBINDD_LIST_GROUPS:
		return "WINBINDD_LIST_GROUPS"
	case protocol.WINBINDD_CHECK_MACHACC:
		return "WINBINDD_LOOKUPRIDS"
	case protocol.WINBINDD_PING:
		return "WINBINDD_PING"
	case protocol.WINBINDD_XIDS_TO_SIDS:
		return "WINBINDD_XIDS_TO_SIDS"
	case protocol.WINBINDD_INFO:
		return "WINBINDD_INFO"
	case protocol.WINBINDD_INTERFACE_VERSION_OP:
		return "WINBINDD_INTERFACE_VERSION_OP"
	case protocol.WINBINDD_DOMAIN_NAME:
		return "WINBINDD_DOMAIN_NAME"
	case protocol.WINBINDD_DOMAIN_INFO:
		return "WINBINDD_DOMAIN_INFO"
	case protocol.WINBINDD_DSGETDCNAME:
		return "WINBINDD_DSGETDCNAME"
	case protocol.WINBINDD_GETDCNAME:
		return "WINBINDD_GETDCNAME"
	case protocol.WINBINDD_NETBIOS_NAME:
		return "WINBINDD_NETBIOS_NAME"
	case protocol.WINBINDD_GETGRENT:
		return "WINBINDD_GETGRENT"
	case protocol.WINBINDD_INTERFACE_VERSION_QUERY:
		return "WINBINDD_INTERFACE_VERSION_QUERY"
	case protocol.WINBINDD_GETPWENT:
		return "WINBINDD_GETPWENT"
	case protocol.WINBINDD_LIST_TRUSTDOM:
		return "WINBINDD_LIST_TRUSTDOM"
	case protocol.WINBINDD_GETPWSID:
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
	if req.Cmd == protocol.WINBINDD_PING && sidToUIDSideband(req.ExtraData) != "" {
		return "WINBINDD_SID_TO_UID"
	}
	if protocolVersion == 31 {
		return protocol.Proto31CommandName(req.Cmd)
	}

	if req.Cmd == protocol.WINBINDD_ALLOCATE_UID {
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
	case protocol.WINBINDD_ERROR:
		return "WINBINDD_ERROR"
	case protocol.WINBINDD_PENDING:
		return "WINBINDD_PENDING"
	case protocol.WINBINDD_OK:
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
