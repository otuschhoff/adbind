package main

const (
	dirRead  = "read"
	dirWrite = "write"

	agentWBInfo  = "wbinfo"
	labelUnknown = "unknown"

	winbindCmdNameGetPWSID        = "WINBINDD_GETPWSID" // #nosec G101 -- Winbind wire command name, not a credential.
	winbindCmdNameGetUserSIDs     = "WINBINDD_GETUSERSIDS"
	winbindCmdNameGetUserDomGroup = "WINBINDD_GETUSERDOMGROUPS"
	winbindCmdNameGetSIDAliases   = "WINBINDD_GETSIDALIASES"
	winbindCmdNamePAMAuth         = "WINBINDD_PAM_AUTH"
	winbindCmdNameGetDCName       = "WINBINDD_GETDCNAME"
	winbindCmdNameNetBIOSName     = "WINBINDD_NETBIOS_NAME"

	sizeUint32          = 4
	sizeUint64          = 8
	reqHeaderSize       = 24
	reqDataPreviewBytes = 64
	fstringBytes        = 256
)
