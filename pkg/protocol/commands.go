package protocol

import (
	"fmt"
	"strings"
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

const native31Names = `INTERFACE_VERSION GETPWNAM GETPWUID GETPWSID GETGRNAM GETGRGID GETGROUPS SETPWENT ENDPWENT GETPWENT SETGRENT ENDGRENT GETGRENT PAM_AUTH PAM_AUTH_CRAP PAM_CHAUTHTOK PAM_LOGOFF PAM_CHNG_PSWD_AUTH_CRAP LIST_USERS LIST_GROUPS LIST_TRUSTDOM LOOKUPSID LOOKUPNAME LOOKUPRIDS LOOKUPSIDS SIDS_TO_XIDS XIDS_TO_SIDS ALLOCATE_UID ALLOCATE_GID CHECK_MACHACC CHANGE_MACHACC PING_DC PING INFO DOMAIN_NAME DOMAIN_INFO GETDCNAME DSGETDCNAME DC_INFO SHOW_SEQUENCE WINS_BYIP WINS_BYNAME GETGRLST NETBIOS_NAME PRIV_PIPE_DIR GETUSERSIDS GETUSERDOMGROUPS GETSIDALIASES INIT_CONNECTION DUAL_SID2UID DUAL_SID2GID DUAL_SIDS2XIDS DUAL_UID2SID DUAL_GID2SID DUAL_USERINFO DUAL_GETSIDALIASES DUAL_NDRCMD CCACHE_NTLMAUTH CCACHE_SAVE`

var commandStats = map[string]uint32{
	"INTERFACE_VERSION": WINBINDD_INTERFACE_VERSION_OP, "GETPWNAM": WINBINDD_GETPWNAM, "GETPWUID": WINBINDD_GETPWUID,
	"GETPWSID": WINBINDD_GETPWSID, "GETGRNAM": WINBINDD_GETGRNAM, "GETGRGID": WINBINDD_GETGRGID, "GETGROUPS": WINBINDD_GETGROUPS,
	"SETPWENT": WINBINDD_SETGRENT, "ENDPWENT": WINBINDD_SETGRENT, "GETPWENT": WINBINDD_GETPWENT,
	"SETGRENT": WINBINDD_SETGRENT, "ENDGRENT": WINBINDD_SETGRENT, "GETGRENT": WINBINDD_GETGRENT,
	"PAM_AUTH": WINBINDD_PAM_AUTH, "LIST_USERS": WINBINDD_LIST_USERS, "LIST_GROUPS": WINBINDD_LIST_GROUPS,
	"LIST_TRUSTDOM": WINBINDD_LIST_TRUSTDOM, "LOOKUPSID": WINBINDD_LOOKUPSID, "LOOKUPNAME": WINBINDD_LOOKUPNAME,
	"LOOKUPRIDS": 23, "XIDS_TO_SIDS": WINBINDD_XIDS_TO_SIDS, "PING_DC": 31, "PING": 32, "INFO": WINBINDD_INFO,
	"DOMAIN_NAME": WINBINDD_DOMAIN_NAME, "DOMAIN_INFO": WINBINDD_DOMAIN_INFO, "GETDCNAME": WINBINDD_GETDCNAME,
	"DSGETDCNAME": WINBINDD_DSGETDCNAME, "NETBIOS_NAME": WINBINDD_NETBIOS_NAME,
	"GETUSERSIDS": WINBINDD_GETUSERSIDS, "GETUSERDOMGROUPS": WINBINDD_GETUSERSIDS, "GETSIDALIASES": 46,
	"SID_TO_UID": WINBINDD_SID_TO_UID, "SID_TO_GID": WINBINDD_SID_TO_GID, "UID_TO_SID": WINBINDD_UID_TO_SID, "GID_TO_SID": WINBINDD_GID_TO_SID,
	"MACHINE_METADATA": WINBINDD_CHECK_MACHACC,
}

func commandInfo(raw uint32, name string) CommandInfo {
	stats, supported := commandStats[name]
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

var nativeCommandTables = func() map[int][]CommandInfo {
	tables := make(map[int][]CommandInfo, 3)
	names := strings.Fields(native31Names)
	for _, version := range []int{31, 32, 33} {
		for _, name := range names {
			if version >= 32 && name == "INIT_CONNECTION" || version >= 33 && name == "SHOW_SEQUENCE" {
				continue
			}
			tables[version] = append(tables[version], commandInfo(uint32(len(tables[version])), name))
		}
	}
	return tables
}()

// NativeCommands returns a copy of the native command table in wire enum order
// for interface version 31, 32, or 33.
func NativeCommands(version int) ([]CommandInfo, error) {
	if version != 31 && version != 32 && version != 33 {
		return nil, fmt.Errorf("unsupported protocol version %d", version)
	}
	return append([]CommandInfo(nil), nativeCommandTables[version]...), nil
}

// NativeCommand looks up a wire enum in the specified native interface version.
// The boolean indicates recognition, not whether the adapter implements it.
func NativeCommand(version int, raw uint32) (CommandInfo, bool) {
	commands := nativeCommandTables[version]
	if uint64(raw) >= uint64(len(commands)) {
		return CommandInfo{}, false
	}
	return commands[raw], true
}

// ResolveCommand interprets the command using the interface version and fixed
// request length, including legacy compatibility aliases. A zero version uses
// DefaultProtocolVersion.
func ResolveCommand(version int, request *WinbinddRequest) (CommandInfo, error) {
	if request == nil {
		return CommandInfo{}, fmt.Errorf("nil request")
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
		info.Stats = WINBINDD_GETPWSID
	}
	if request.Cmd == 44 || request.Cmd == 45 {
		info.Stats = WINBINDD_GETUSERSIDS
	}
	if request.Cmd == 47 {
		info.Stats = 46
	}
	return info, nil
}
