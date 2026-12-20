package stracedecode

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

	sizeUint16          = 2
	sizeUint32          = 4
	sizeUint64          = 8
	sizeSessionKey      = 16
	reqHeaderSize       = 24
	reqDataSize         = 1024
	respHeaderSize      = 8
	respDataSize        = 4000
	reqDataPreviewBytes = 64
	fstringBytes        = 256
	samplePreviewLimit  = 5

	reqOffCmd      = 4
	reqOffOrigCmd  = 8
	reqOffPid      = 12
	reqOffFlags    = 16
	reqOffExtraLen = 20
	reqOffDomain   = 24

	agentTargetOffset    = 40
	agentAltTargetOffset = 32

	pamFieldKindU8      = "u8"
	pamFieldKindU16     = "u16"
	pamFieldKindU32     = "u32"
	pamFieldKindTime64  = "time64"
	pamFieldKindFString = "fstring"
	pamFieldKindBytes   = "bytes"

	pamPolicyMinLenOffset    = 808
	pamInfo3LogonTimeOffset  = 840
	pamInfo3LogonCountOffset = 888
	pamInfo3DomSIDOffset     = 920
	pamInfo6DNSDomainOffset  = 3224

	dsOffDomainGUID = 516
	dsOffDomainName = 772
	dsOffForestName = 1028
	dsOffDCFlags    = 1284
	dsOffSiteName   = 1544

	attrKeyDataPreview  = "data_preview"
	attrKeyExtraPreview = "extra_preview"
	attrKeyPID          = "pid"
	missingFieldMarker  = "<missing>"
)
