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

// Canonical winbindd command names shared across protocol tables and responders.
const (
	CmdNameInterfaceVersion = "INTERFACE_VERSION"
	CmdNameGetPWName        = "GETPWNAM"
	CmdNameGetPWUID         = "GETPWUID"
	CmdNameGetPWSID         = "GETPWSID"
	CmdNameGetGRName        = "GETGRNAM"
	CmdNameGetGRGID         = "GETGRGID"
	CmdNameGetGroups        = "GETGROUPS"
	CmdNameSetPWEnt         = "SETPWENT"
	CmdNameEndPWEnt         = "ENDPWENT"
	CmdNameGetPWEnt         = "GETPWENT"
	CmdNameSetGREnt         = "SETGRENT"
	CmdNameEndGREnt         = "ENDGRENT"
	CmdNameGetGREnt         = "GETGRENT"
	CmdNamePAMAuth          = "PAM_AUTH"
	CmdNameListUsers        = "LIST_USERS"
	CmdNameListGroups       = "LIST_GROUPS"
	CmdNameListTrustDom     = "LIST_TRUSTDOM"
	CmdNameLookupSID        = "LOOKUPSID"
	CmdNameLookupName       = "LOOKUPNAME"
	CmdNameLookupRIDs       = "LOOKUPRIDS"
	CmdNameLookupSIDs       = "LOOKUPSIDS"
	CmdNameSIDsToXIDs       = "SIDS_TO_XIDS"
	CmdNameXIDsToSIDs       = "XIDS_TO_SIDS"
	CmdNameAllocateUID      = "ALLOCATE_UID"
	CmdNamePingDC           = "PING_DC"
	CmdNamePing             = "PING"
	CmdNameInfo             = "INFO"
	CmdNameDomainName       = "DOMAIN_NAME"
	CmdNameDomainInfo       = "DOMAIN_INFO"
	CmdNameGetDCName        = "GETDCNAME"
	CmdNameDSGetDCName      = "DSGETDCNAME"
	CmdNameWINSByIP         = "WINS_BYIP"
	CmdNameWINSByName       = "WINS_BYNAME"
	CmdNameGetGRLst         = "GETGRLST"
	CmdNameNetBIOSName      = "NETBIOS_NAME"
	CmdNameGetUserSIDs      = "GETUSERSIDS"
	CmdNameGetUserDomGroups = "GETUSERDOMGROUPS"
	CmdNameGetSIDAliases    = "GETSIDALIASES"
	CmdNameSIDToUID         = "SID_TO_UID"
	CmdNameSIDToGID         = "SID_TO_GID"
	CmdNameUIDToSID         = "UID_TO_SID"
	CmdNameGIDToSID         = "GID_TO_SID"
	CmdNameMachineMetadata  = "MACHINE_METADATA"
)

const (
	nativeLayout32Size         = 2128
	nativeLayout32DataOffset   = 312
	nativeLayout32ExtraOffset  = 2120
	nativeLayout64Size         = 2136
	nativeLayout64DataOffset   = 320
	nativeLayout64ExtraOffset  = 2128
	legacyFixedRequestLength   = 2096
	winbindStatLookupRIDs      = 23
	winbindStatPingDC          = 31
	winbindStatPing            = 32
	winbindStatGetSIDAliases   = 46
	native31ShowSequence       = 39
	native31InitConnection     = 48
	native31CommandCount       = 59
	native32DeletedCommands    = 1
	native33DeletedCommands    = 2
	legacyCmdGetUserBySIDAlias = 3
	legacyCmdGetUserSIDsAlias  = 44
	legacyCmdGetUserDomAlias   = 45
	legacyCmdGetSIDAliasAlt    = 47
)

// NativeRequestLayout returns the byte offsets of command data and the
// extra-data length field, followed by whether the native fixed request size
// was recognized.
func NativeRequestLayout(size uint32) (int, int, bool) {
	switch size {
	case nativeLayout32Size:
		return nativeLayout32DataOffset, nativeLayout32ExtraOffset, true
	case nativeLayout64Size:
		return nativeLayout64DataOffset, nativeLayout64ExtraOffset, true
	default:
		return 0, 0, false
	}
}

func commandStat(name string) (uint32, bool) {
	switch name {
	case CmdNameInterfaceVersion:
		return WinbindCmdInterfaceVersion, true
	case CmdNameGetPWName:
		return WinbindCmdGetUserByName, true
	case CmdNameGetPWUID:
		return WinbindCmdGetUserByUID, true
	case CmdNameGetPWSID:
		return WinbindCmdGetUserBySID, true
	case CmdNameGetGRName:
		return WinbindCmdGetGroupByName, true
	case CmdNameGetGRGID:
		return WinbindCmdGetGroupByGID, true
	case CmdNameGetGroups:
		return WinbindCmdGetGroups, true
	case CmdNameSetPWEnt, CmdNameEndPWEnt, CmdNameSetGREnt, CmdNameEndGREnt:
		return WinbindCmdSetGroupEntries, true
	case CmdNameGetPWEnt:
		return WinbindCmdGetUserEntry, true
	case CmdNameGetGREnt:
		return WinbindCmdGetGroupEntry, true
	case CmdNamePAMAuth:
		return WinbindCmdPAMAuth, true
	case CmdNameListUsers:
		return WinbindCmdListUsers, true
	case CmdNameListGroups:
		return WinbindCmdListGroups, true
	case CmdNameListTrustDom:
		return WinbindCmdListTrustedDomains, true
	case CmdNameLookupSID:
		return WinbindCmdLookupSID, true
	case CmdNameLookupName:
		return WinbindCmdLookupName, true
	case CmdNameLookupRIDs:
		return winbindStatLookupRIDs, true
	case CmdNameXIDsToSIDs:
		return WinbindCmdUnixIDsToSIDs, true
	case CmdNamePingDC:
		return winbindStatPingDC, true
	case CmdNamePing:
		return winbindStatPing, true
	case CmdNameInfo:
		return WinbindCmdInfo, true
	case CmdNameDomainName:
		return WinbindCmdDomainName, true
	case CmdNameDomainInfo:
		return WinbindCmdDomainInfo, true
	case CmdNameGetDCName:
		return WinbindCmdGetDCName, true
	case CmdNameDSGetDCName:
		return WinbindCmdDSGetDCName, true
	case CmdNameNetBIOSName:
		return WinbindCmdNetBIOSName, true
	case CmdNameGetUserSIDs, CmdNameGetUserDomGroups:
		return WinbindCmdGetUserSIDs, true
	case CmdNameGetSIDAliases:
		return winbindStatGetSIDAliases, true
	case CmdNameSIDToUID:
		return WinbindCmdSIDToUID, true
	case CmdNameSIDToGID:
		return WinbindCmdSIDToGID, true
	case CmdNameUIDToSID:
		return WinbindCmdUIDToSID, true
	case CmdNameGIDToSID:
		return WinbindCmdGIDToSID, true
	case CmdNameMachineMetadata:
		return WinbindCmdCheckMachineAccount, true
	default:
		return 0, false
	}
}

func commandInfo(raw uint32, name string) CommandInfo {
	stats, supported := commandStat(name)
	info := CommandInfo{Wire: raw, Name: name, Stats: stats, Supported: supported}
	switch name {
	case CmdNameGetPWEnt, CmdNameGetGREnt, CmdNameSetPWEnt, CmdNameEndPWEnt, CmdNameSetGREnt, CmdNameEndGREnt:
		info.Limitation = "stateless batch snapshot; no connection-scoped enumeration cursor"
	case CmdNamePingDC:
		info.Limitation = "selected DC metadata, not a NETLOGON ping"
	case CmdNameMachineMetadata:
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
	case ProtocolVersion31:
		return native31CommandCount
	case ProtocolVersion32:
		return native31CommandCount - native32DeletedCommands
	case ProtocolVersion33:
		return native31CommandCount - native33DeletedCommands
	default:
		return 0
	}
}

func nativeCommandName(version int, raw uint32) string {
	// Undo the deletions in version-31 order before looking up the name.
	if version >= ProtocolVersion33 && raw >= native31ShowSequence {
		raw++
	}
	if version >= ProtocolVersion32 && raw >= native31InitConnection {
		raw++
	}
	names := [native31CommandCount]string{
		CmdNameInterfaceVersion,
		CmdNameGetPWName,
		CmdNameGetPWUID,
		CmdNameGetPWSID,
		CmdNameGetGRName,
		CmdNameGetGRGID,
		CmdNameGetGroups,
		CmdNameSetPWEnt,
		CmdNameEndPWEnt,
		CmdNameGetPWEnt,
		CmdNameSetGREnt,
		CmdNameEndGREnt,
		CmdNameGetGREnt,
		CmdNamePAMAuth,
		"PAM_AUTH_CRAP",
		"PAM_CHAUTHTOK",
		"PAM_LOGOFF",
		"PAM_CHNG_PSWD_AUTH_CRAP",
		CmdNameListUsers,
		CmdNameListGroups,
		CmdNameListTrustDom,
		CmdNameLookupSID,
		CmdNameLookupName,
		CmdNameLookupRIDs,
		CmdNameLookupSIDs,
		CmdNameSIDsToXIDs,
		CmdNameXIDsToSIDs,
		CmdNameAllocateUID,
		"ALLOCATE_GID",
		"CHECK_MACHACC",
		"CHANGE_MACHACC",
		CmdNamePingDC,
		CmdNamePing,
		CmdNameInfo,
		CmdNameDomainName,
		CmdNameDomainInfo,
		CmdNameGetDCName,
		CmdNameDSGetDCName,
		"DC_INFO",
		"SHOW_SEQUENCE",
		CmdNameWINSByIP,
		CmdNameWINSByName,
		CmdNameGetGRLst,
		CmdNameNetBIOSName,
		"PRIV_PIPE_DIR",
		CmdNameGetUserSIDs,
		CmdNameGetUserDomGroups,
		CmdNameGetSIDAliases,
		"INIT_CONNECTION",
		"DUAL_SID2UID",
		"DUAL_SID2GID",
		"DUAL_SIDS2XIDS",
		"DUAL_UID2SID",
		"DUAL_GID2SID",
		"DUAL_USERINFO",
		"DUAL_GETSIDALIASES",
		"DUAL_NDRCMD",
		"CCACHE_NTLMAUTH",
		"CCACHE_SAVE",
	}
	if int(raw) >= len(names) {
		return ""
	}
	return names[raw]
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
	if version != ProtocolVersion31 && version != ProtocolVersion32 && version != ProtocolVersion33 {
		return CommandInfo{}, fmt.Errorf("unsupported protocol version %d", version)
	}
	_, _, native := NativeRequestLayout(request.Length)
	if version == ProtocolVersion31 || request.Length == legacyFixedRequestLength || native {
		if info, found := NativeCommand(version, request.Cmd); found {
			return info, nil
		}
		return CommandInfo{}, fmt.Errorf("unknown native command %d", request.Cmd)
	}
	legacy := map[uint32]string{
		WinbindCmdNull:                  CmdNamePing,
		WinbindCmdGetUserByName:         CmdNameGetPWName,
		WinbindCmdGetUserByUID:          CmdNameGetPWUID,
		legacyCmdGetUserBySIDAlias:      CmdNameGetPWSID,
		WinbindCmdGetGroupByName:        CmdNameGetGRName,
		WinbindCmdGetGroupByGID:         CmdNameGetGRGID,
		WinbindCmdGetGroups:             CmdNameGetGroups,
		WinbindCmdSetGroupEntries:       CmdNameSetGREnt,
		WinbindCmdPAMAuth:               CmdNamePAMAuth,
		WinbindCmdGetUserSIDs:           CmdNameGetUserSIDs,
		WinbindCmdLookupSID:             CmdNameLookupSID,
		WinbindCmdLookupName:            CmdNameLookupName,
		WinbindCmdSIDToUID:              CmdNameSIDToUID,
		WinbindCmdSIDToGID:              CmdNameSIDToGID,
		WinbindCmdUIDToSID:              CmdNameUIDToSID,
		WinbindCmdGIDToSID:              CmdNameGIDToSID,
		WinbindCmdListUsers:             CmdNameListUsers,
		WinbindCmdListGroups:            CmdNameListGroups,
		WinbindCmdListTrustedDomains:    CmdNameListTrustDom,
		21:                              CmdNameLookupSID,
		22:                              CmdNameLookupName,
		WinbindCmdCheckMachineAccount:   CmdNameMachineMetadata,
		WinbindCmdPing:                  CmdNamePing,
		WinbindCmdUnixIDsToSIDs:         CmdNameXIDsToSIDs,
		WinbindCmdInterfaceVersion:      CmdNameInterfaceVersion,
		WinbindCmdGetGroupEntry:         CmdNamePingDC,
		WinbindCmdInterfaceVersionQuery: CmdNamePing,
		WinbindCmdInfo:                  CmdNameInfo,
		WinbindCmdDomainName:            CmdNameDomainName,
		WinbindCmdDomainInfo:            CmdNameDomainInfo,
		WinbindCmdGetUserEntry:          CmdNameGetPWEnt,
		WinbindCmdDSGetDCName:           CmdNameDSGetDCName,
		WinbindCmdGetDCName:             CmdNameGetDCName,
		WinbindCmdNetBIOSName:           CmdNameNetBIOSName,
		WinbindCmdAllocateUID:           CmdNameAllocateUID,
		legacyCmdGetUserSIDsAlias:       CmdNameGetUserSIDs,
		legacyCmdGetUserDomAlias:        CmdNameGetUserDomGroups,
		winbindStatGetSIDAliases:        CmdNameGetSIDAliases,
		legacyCmdGetSIDAliasAlt:         CmdNameGetSIDAliases,
		WinbindCmdGetUserBySID:          CmdNameGetPWSID,
	}
	name, found := legacy[request.Cmd]
	if !found {
		return CommandInfo{}, fmt.Errorf("unknown compatibility command %d", request.Cmd)
	}
	info := commandInfo(request.Cmd, name)
	info.Stats = request.Cmd
	if request.Cmd == legacyCmdGetUserBySIDAlias {
		info.Stats = WinbindCmdGetUserBySID
	}
	if request.Cmd == legacyCmdGetUserSIDsAlias || request.Cmd == legacyCmdGetUserDomAlias {
		info.Stats = WinbindCmdGetUserSIDs
	}
	if request.Cmd == legacyCmdGetSIDAliasAlt {
		info.Stats = winbindStatGetSIDAliases
	}
	return info, nil
}
