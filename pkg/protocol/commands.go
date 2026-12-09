package protocol

import (
	"errors"
	"fmt"
)

// CommandInfo describes a wire command, its statistics ID, and whether the
// adapter implements it. Limitation explains known restrictions.
type CommandInfo struct {
	Wire       uint32
	Name       string
	Stats      uint32
	Supported  bool
	Limitation string
}

// NativeRequestLayout returns the byte offsets of command data and the
// extra-data length field, followed by whether the native fixed request size
// was recognized.
func NativeRequestLayout(size uint32) (int, int, bool) {
	switch size {
	case 2128:
		return 312, 2120, true
	case 2136:
		return 320, 2128, true
	default:
		return 0, 0, false
	}
}

const (
	native31ShowSequence   = 39
	native31InitConnection = 48
	native31CommandCount   = 59
)

func commandStat(name string) (uint32, bool) {
	switch name {
	case "INTERFACE_VERSION":
		return WinbindCmdInterfaceVersion, true
	case "GETPWNAM":
		return WinbindCmdGetUserByName, true
	case "GETPWUID":
		return WinbindCmdGetUserByUID, true
	case "GETPWSID":
		return WinbindCmdGetUserBySID, true
	case "GETGRNAM":
		return WinbindCmdGetGroupByName, true
	case "GETGRGID":
		return WinbindCmdGetGroupByGID, true
	case "GETGROUPS":
		return WinbindCmdGetGroups, true
	case "SETPWENT", "ENDPWENT", "SETGRENT", "ENDGRENT":
		return WinbindCmdSetGroupEntries, true
	case "GETPWENT":
		return WinbindCmdGetUserEntry, true
	case "GETGRENT":
		return WinbindCmdGetGroupEntry, true
	case "PAM_AUTH":
		return WinbindCmdPAMAuth, true
	case "LIST_USERS":
		return WinbindCmdListUsers, true
	case "LIST_GROUPS":
		return WinbindCmdListGroups, true
	case "LIST_TRUSTDOM":
		return WinbindCmdListTrustedDomains, true
	case "LOOKUPSID":
		return WinbindCmdLookupSID, true
	case "LOOKUPNAME":
		return WinbindCmdLookupName, true
	case "LOOKUPRIDS":
		return 23, true
	case "XIDS_TO_SIDS":
		return WinbindCmdUnixIDsToSIDs, true
	case "PING_DC":
		return 31, true
	case "PING":
		return 32, true
	case "INFO":
		return WinbindCmdInfo, true
	case "DOMAIN_NAME":
		return WinbindCmdDomainName, true
	case "DOMAIN_INFO":
		return WinbindCmdDomainInfo, true
	case "GETDCNAME":
		return WinbindCmdGetDCName, true
	case "DSGETDCNAME":
		return WinbindCmdDSGetDCName, true
	case "NETBIOS_NAME":
		return WinbindCmdNetBIOSName, true
	case "GETUSERSIDS", "GETUSERDOMGROUPS":
		return WinbindCmdGetUserSIDs, true
	case "GETSIDALIASES":
		return 46, true
	case "SID_TO_UID":
		return WinbindCmdSIDToUID, true
	case "SID_TO_GID":
		return WinbindCmdSIDToGID, true
	case "UID_TO_SID":
		return WinbindCmdUIDToSID, true
	case "GID_TO_SID":
		return WinbindCmdGIDToSID, true
	case "MACHINE_METADATA":
		return WinbindCmdCheckMachineAccount, true
	default:
		return 0, false
	}
}

func commandInfo(raw uint32, name string) CommandInfo {
	stats, supported := commandStat(name)
	info := CommandInfo{Wire: raw, Name: name, Stats: stats, Supported: supported}
	switch name {
	case "GETPWENT", "GETGRENT", "SETPWENT", "ENDPWENT", "SETGRENT", "ENDGRENT":
		info.Limitation = "stateless batch snapshot; no connection-scoped enumeration cursor"
	case "PING_DC":
		info.Limitation = "selected DC metadata, not a NETLOGON ping"
	case "MACHINE_METADATA":
		info.Limitation = "domain/computer SID resolution, not machine password verification"
	default:
		if !supported {
			info.Limitation = "unsupported; never submit credentials or report success"
		}
	}
	return info
}

// NativeCommands returns a caller-owned command table in wire enum order
// for interface version 31, 32, or 33.
func NativeCommands(version int) ([]CommandInfo, error) {
	count := nativeCommandCount(version)
	if count == 0 {
		return nil, fmt.Errorf("unsupported protocol version %d", version)
	}
	commands := make([]CommandInfo, count)
	for raw := range count {
		commands[raw] = commandInfo(raw, nativeCommandName(version, raw))
	}
	return commands, nil
}

// NativeCommand looks up a wire enum in the specified native interface version.
// The boolean indicates recognition, not whether the adapter implements it.
func NativeCommand(version int, raw uint32) (CommandInfo, bool) {
	if raw >= nativeCommandCount(version) {
		return CommandInfo{}, false
	}
	return commandInfo(raw, nativeCommandName(version, raw)), true
}

func nativeCommandCount(version int) uint32 {
	switch version {
	case 31:
		return native31CommandCount
	case 32:
		return native31CommandCount - 1
	case 33:
		return native31CommandCount - 2
	default:
		return 0
	}
}

func nativeCommandName(version int, raw uint32) string {
	// Undo the deletions in version-31 order before looking up the name.
	if version >= 33 && raw >= native31ShowSequence {
		raw++
	}
	if version >= 32 && raw >= native31InitConnection {
		raw++
	}
	switch raw {
	case 0:
		return "INTERFACE_VERSION"
	case 1:
		return "GETPWNAM"
	case 2:
		return "GETPWUID"
	case 3:
		return "GETPWSID"
	case 4:
		return "GETGRNAM"
	case 5:
		return "GETGRGID"
	case 6:
		return "GETGROUPS"
	case 7:
		return "SETPWENT"
	case 8:
		return "ENDPWENT"
	case 9:
		return "GETPWENT"
	case 10:
		return "SETGRENT"
	case 11:
		return "ENDGRENT"
	case 12:
		return "GETGRENT"
	case 13:
		return "PAM_AUTH"
	case 14:
		return "PAM_AUTH_CRAP"
	case 15:
		return "PAM_CHAUTHTOK"
	case 16:
		return "PAM_LOGOFF"
	case 17:
		return "PAM_CHNG_PSWD_AUTH_CRAP"
	case 18:
		return "LIST_USERS"
	case 19:
		return "LIST_GROUPS"
	case 20:
		return "LIST_TRUSTDOM"
	case 21:
		return "LOOKUPSID"
	case 22:
		return "LOOKUPNAME"
	case 23:
		return "LOOKUPRIDS"
	case 24:
		return "LOOKUPSIDS"
	case 25:
		return "SIDS_TO_XIDS"
	case 26:
		return "XIDS_TO_SIDS"
	case 27:
		return "ALLOCATE_UID"
	case 28:
		return "ALLOCATE_GID"
	case 29:
		return "CHECK_MACHACC"
	case 30:
		return "CHANGE_MACHACC"
	case 31:
		return "PING_DC"
	case 32:
		return "PING"
	case 33:
		return "INFO"
	case 34:
		return "DOMAIN_NAME"
	case 35:
		return "DOMAIN_INFO"
	case 36:
		return "GETDCNAME"
	case 37:
		return "DSGETDCNAME"
	case 38:
		return "DC_INFO"
	case native31ShowSequence:
		return "SHOW_SEQUENCE"
	case 40:
		return "WINS_BYIP"
	case 41:
		return "WINS_BYNAME"
	case 42:
		return "GETGRLST"
	case 43:
		return "NETBIOS_NAME"
	case 44:
		return "PRIV_PIPE_DIR"
	case 45:
		return "GETUSERSIDS"
	case 46:
		return "GETUSERDOMGROUPS"
	case 47:
		return "GETSIDALIASES"
	case native31InitConnection:
		return "INIT_CONNECTION"
	case 49:
		return "DUAL_SID2UID"
	case 50:
		return "DUAL_SID2GID"
	case 51:
		return "DUAL_SIDS2XIDS"
	case 52:
		return "DUAL_UID2SID"
	case 53:
		return "DUAL_GID2SID"
	case 54:
		return "DUAL_USERINFO"
	case 55:
		return "DUAL_GETSIDALIASES"
	case 56:
		return "DUAL_NDRCMD"
	case 57:
		return "CCACHE_NTLMAUTH"
	case 58:
		return "CCACHE_SAVE"
	default:
		return ""
	}
}

// ResolveCommand interprets the command using the interface version and fixed
// request length, including legacy compatibility aliases. A zero version uses
// DefaultProtocolVersion.
func ResolveCommand(version int, request *WinbinddRequest) (CommandInfo, error) {
	if request == nil {
		return CommandInfo{}, errors.New("nil request")
	}
	if version == 0 {
		version = int(DefaultProtocolVersion)
	}
	if version != 31 && version != 32 && version != 33 {
		return CommandInfo{}, fmt.Errorf("unsupported protocol version %d", version)
	}
	_, _, native := NativeRequestLayout(request.Length)
	if version == 31 || request.Length == 2096 || native {
		if info, found := NativeCommand(version, request.Cmd); found {
			return info, nil
		}
		return CommandInfo{}, fmt.Errorf("unknown native command %d", request.Cmd)
	}
	legacy := map[uint32]string{
		0: "PING", 1: "GETPWNAM", 2: "GETPWUID", 3: "GETPWSID", 4: "GETGRNAM", 5: "GETGRGID", 6: "GETGROUPS", 7: "SETGRENT",
		8: "PAM_AUTH", 10: "GETUSERSIDS", 12: "LOOKUPSID", 13: "LOOKUPNAME", 14: "SID_TO_UID", 15: "SID_TO_GID", 16: "UID_TO_SID", 17: "GID_TO_SID",
		18: "LIST_USERS", 19: "LIST_GROUPS", 20: "LIST_TRUSTDOM", 21: "LOOKUPSID", 22: "LOOKUPNAME", 23: "MACHINE_METADATA", 25: "PING", 26: "XIDS_TO_SIDS",
		27: "INTERFACE_VERSION", 31: "PING_DC", 32: "PING", 33: "INFO", 34: "DOMAIN_NAME", 35: "DOMAIN_INFO", 36: "GETPWENT", 37: "DSGETDCNAME", 38: "GETDCNAME",
		42: "NETBIOS_NAME", 43: "ALLOCATE_UID", 44: "GETUSERSIDS", 45: "GETUSERDOMGROUPS", 46: "GETSIDALIASES", 47: "GETSIDALIASES", 49: "GETPWSID",
	}
	name, found := legacy[request.Cmd]
	if !found {
		return CommandInfo{}, fmt.Errorf("unknown compatibility command %d", request.Cmd)
	}
	info := commandInfo(request.Cmd, name)
	info.Stats = request.Cmd
	if request.Cmd == 3 {
		info.Stats = WinbindCmdGetUserBySID
	}
	if request.Cmd == 44 || request.Cmd == 45 {
		info.Stats = WinbindCmdGetUserSIDs
	}
	if request.Cmd == 47 {
		info.Stats = 46
	}
	return info, nil
}
