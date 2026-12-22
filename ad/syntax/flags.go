package syntax

import (
	"fmt"
	"math/bits"
	"strconv"
	"strings"
)

// FlagDef pairs a bitmask bit with its canonical Active Directory flag name.
type FlagDef struct {
	Bit  uint32
	Name string
}

// DecodeFlags returns the names of all bits from table that are set in mask,
// preserving table order.
func DecodeFlags(mask uint32, table []FlagDef) []string {
	if mask == 0 || len(table) == 0 {
		return nil
	}
	names := make([]string, 0, min(bits.OnesCount32(mask), len(table)))
	for _, entry := range table {
		if mask&entry.Bit != 0 {
			names = append(names, entry.Name)
		}
	}
	return names
}

// Active Directory userAccountControl bit flags ([MS-ADTS] §2.2.16).
const (
	UACScript                             uint32 = 0x00000001
	UACAccountDisable                     uint32 = 0x00000002
	UACHomeDirRequired                    uint32 = 0x00000008
	UACLockout                            uint32 = 0x00000010
	UACPasswdNotReqd                      uint32 = 0x00000020
	UACPasswdCantChange                   uint32 = 0x00000040
	UACEncryptedTextPasswordAllowed       uint32 = 0x00000080
	UACTempDuplicateAccount               uint32 = 0x00000100
	UACNormalAccount                      uint32 = 0x00000200
	UACInterdomainTrustAccount            uint32 = 0x00000800
	UACWorkstationTrustAccount            uint32 = 0x00001000
	UACServerTrustAccount                 uint32 = 0x00002000
	UACDontExpirePasswd                   uint32 = 0x00010000
	UACMNSLogonAccount                    uint32 = 0x00020000
	UACSmartcardRequired                  uint32 = 0x00040000
	UACTrustedForDelegation               uint32 = 0x00080000
	UACNotDelegated                       uint32 = 0x00100000
	UACUseDESKeyOnly                      uint32 = 0x00200000
	UACDontRequirePreauth                 uint32 = 0x00400000
	UACPasswordExpired                    uint32 = 0x00800000
	UACTrustedToAuthenticateForDelegation uint32 = 0x01000000
	UACPartialSecretsAccount              uint32 = 0x04000000
)

// UserAccountControl is a parsed Active Directory userAccountControl bitmask
// ([MS-ADTS] §2.2.16).
type UserAccountControl uint32

// ParseUserAccountControl parses a decimal userAccountControl LDAP attribute
// value into a [UserAccountControl] bitmask.
func ParseUserAccountControl(raw string) (UserAccountControl, error) {
	v, err := strconv.ParseUint(strings.TrimSpace(raw), decimalBase, uint32BitSize)
	if err != nil {
		return 0, fmt.Errorf("parse userAccountControl %q: %w", raw, ErrMalformed)
	}
	return UserAccountControl(v), nil
}

// Has reports whether all bits in flag are set in u.
func (u UserAccountControl) Has(flag uint32) bool { return uint32(u)&flag == flag }

// Disabled reports whether [UACAccountDisable] is set.
func (u UserAccountControl) Disabled() bool { return uint32(u)&UACAccountDisable != 0 }

// Enabled reports whether [UACAccountDisable] is clear.
func (u UserAccountControl) Enabled() bool { return !u.Disabled() }

// WithEnabled returns u with [UACAccountDisable] cleared (enabled=true) or set
// (enabled=false), preserving all other flags.
func (u UserAccountControl) WithEnabled(enabled bool) UserAccountControl {
	if enabled {
		return UserAccountControl(uint32(u) &^ UACAccountDisable)
	}
	return UserAccountControl(uint32(u) | UACAccountDisable)
}

// Flags returns the canonical names of all set userAccountControl bits.
func (u UserAccountControl) Flags() []string { return DecodeUserAccountControl(uint32(u)) }

// DecodeUserAccountControl returns the names of all set userAccountControl flags.
func DecodeUserAccountControl(mask uint32) []string {
	if mask == 0 {
		return nil
	}
	table := [...]FlagDef{
		{UACScript, "SCRIPT"},
		{UACAccountDisable, "ACCOUNTDISABLE"},
		{UACHomeDirRequired, "HOMEDIR_REQUIRED"},
		{UACLockout, "LOCKOUT"},
		{UACPasswdNotReqd, "PASSWD_NOTREQD"},
		{UACPasswdCantChange, "PASSWD_CANT_CHANGE"},
		{UACEncryptedTextPasswordAllowed, "ENCRYPTED_TEXT_PWD_ALLOWED"},
		{UACTempDuplicateAccount, "TEMP_DUPLICATE_ACCOUNT"},
		{UACNormalAccount, "NORMAL_ACCOUNT"},
		{UACInterdomainTrustAccount, "INTERDOMAIN_TRUST_ACCOUNT"},
		{UACWorkstationTrustAccount, "WORKSTATION_TRUST_ACCOUNT"},
		{UACServerTrustAccount, "SERVER_TRUST_ACCOUNT"},
		{UACDontExpirePasswd, "DONT_EXPIRE_PASSWORD"},
		{UACMNSLogonAccount, "MNS_LOGON_ACCOUNT"},
		{UACSmartcardRequired, "SMARTCARD_REQUIRED"},
		{UACTrustedForDelegation, "TRUSTED_FOR_DELEGATION"},
		{UACNotDelegated, "NOT_DELEGATED"},
		{UACUseDESKeyOnly, "USE_DES_KEY_ONLY"},
		{UACDontRequirePreauth, "DONT_REQ_PREAUTH"},
		{UACPasswordExpired, "PASSWORD_EXPIRED"},
		{UACTrustedToAuthenticateForDelegation, "TRUSTED_TO_AUTH_FOR_DELEGATION"},
		{UACPartialSecretsAccount, "PARTIAL_SECRETS_ACCOUNT"},
	}
	return DecodeFlags(mask, table[:])
}

// Active Directory groupType bit flags ([MS-ADTS] §2.2.14).
const (
	GroupTypeBuiltinLocal    uint32 = 0x00000001
	GroupTypeAccountGlobal   uint32 = 0x00000002
	GroupTypeResourceLocal   uint32 = 0x00000004
	GroupTypeUniversal       uint32 = 0x00000008
	GroupTypeAppBasic        uint32 = 0x00000010
	GroupTypeAppQuery        uint32 = 0x00000020
	GroupTypeSecurityEnabled uint32 = 0x80000000
)

func groupTypeFlags() [7]FlagDef {
	return [7]FlagDef{
		{GroupTypeBuiltinLocal, "BUILTIN_LOCAL_GROUP"},
		{GroupTypeAccountGlobal, "ACCOUNT_GROUP"},
		{GroupTypeResourceLocal, "RESOURCE_GROUP"},
		{GroupTypeUniversal, "UNIVERSAL_GROUP"},
		{GroupTypeAppBasic, "APP_BASIC_GROUP"},
		{GroupTypeAppQuery, "APP_QUERY_GROUP"},
		{GroupTypeSecurityEnabled, "SECURITY_ENABLED"},
	}
}

// DecodeGroupType returns the names of all set groupType flags.
func DecodeGroupType(mask uint32) []string {
	if mask == 0 {
		return nil
	}
	table := groupTypeFlags()
	return DecodeFlags(mask, table[:])
}

// Active Directory instanceType bit flags ([MS-ADTS] §3.1.1.1.4).
const (
	InstanceTypeIsNCHead       uint32 = 0x00000001
	InstanceTypeUninstantiated uint32 = 0x00000002
	InstanceTypeWrite          uint32 = 0x00000004
	InstanceTypeNCAbove        uint32 = 0x00000008
	InstanceTypeNCComing       uint32 = 0x00000010
	InstanceTypeNCGoing        uint32 = 0x00000020
)

// DecodeInstanceType returns the names of all set instanceType flags.
func DecodeInstanceType(mask uint32) []string {
	if mask == 0 {
		return nil
	}
	table := [...]FlagDef{
		{InstanceTypeIsNCHead, "IS_NC_HEAD"},
		{InstanceTypeUninstantiated, "UNINSTANT"},
		{InstanceTypeWrite, "WRITE"},
		{InstanceTypeNCAbove, "NC_ABOVE"},
		{InstanceTypeNCComing, "NC_COMING"},
		{InstanceTypeNCGoing, "NC_GOING"},
	}
	return DecodeFlags(mask, table[:])
}

// Active Directory msDS-SupportedEncryptionTypes bit flags ([MS-KILE] §2.2.7).
const (
	EncTypeDESCBCCRC         uint32 = 0x00000001
	EncTypeDESCBCMD5         uint32 = 0x00000002
	EncTypeRC4HMAC           uint32 = 0x00000004
	EncTypeAES128CTSHMACSHA1 uint32 = 0x00000008
	EncTypeAES256CTSHMACSHA1 uint32 = 0x00000010
	EncTypeFastSupported     uint32 = 0x00010000
	EncTypeCompoundIdentity  uint32 = 0x00020000
	EncTypeClaimsSupported   uint32 = 0x00040000
	EncTypeResourceSIDComp   uint32 = 0x00080000
)

// DecodeSupportedEncryptionTypes returns the names of all set
// msDS-SupportedEncryptionTypes flags.
func DecodeSupportedEncryptionTypes(mask uint32) []string {
	if mask == 0 {
		return nil
	}
	table := [...]FlagDef{
		{EncTypeDESCBCCRC, "DES_CBC_CRC"},
		{EncTypeDESCBCMD5, "DES_CBC_MD5"},
		{EncTypeRC4HMAC, "RC4_HMAC"},
		{EncTypeAES128CTSHMACSHA1, "AES128_CTS_HMAC_SHA1_96"},
		{EncTypeAES256CTSHMACSHA1, "AES256_CTS_HMAC_SHA1_96"},
		{EncTypeFastSupported, "FAST_SUPPORTED"},
		{EncTypeCompoundIdentity, "COMPOUND_IDENTITY_SUPPORTED"},
		{EncTypeClaimsSupported, "CLAIMS_SUPPORTED"},
		{EncTypeResourceSIDComp, "RESOURCE_SID_COMPRESSION_DISABLED"},
	}
	return DecodeFlags(mask, table[:])
}

// Active Directory systemFlags bit flags ([MS-ADTS] §2.2.10).
const (
	SystemFlagCRNTDSNC          uint32 = 0x00000001
	SystemFlagCRNTDSDomain      uint32 = 0x00000002
	SystemFlagAttrNotReplicated uint32 = 0x00000001
	SystemFlagAttrReqPartSet    uint32 = 0x00000002
	SystemFlagAttrIsConstructed uint32 = 0x00000004
	SystemFlagConfigAllowRename uint32 = 0x40000000
	SystemFlagConfigAllowMove   uint32 = 0x20000000
	SystemFlagDomainDisallowRen uint32 = 0x08000000
	SystemFlagDomainDisallowMov uint32 = 0x04000000
	SystemFlagDisallowDelete    uint32 = 0x80000000
)

func systemFlagsTable() [8]FlagDef {
	return [8]FlagDef{
		{SystemFlagCRNTDSNC, "CR_NTDS_NC"},
		{SystemFlagCRNTDSDomain, "CR_NTDS_DOMAIN"},
		{SystemFlagAttrIsConstructed, "ATTR_IS_CONSTRUCTED"},
		{SystemFlagDomainDisallowMov, "DOMAIN_DISALLOW_MOVE"},
		{SystemFlagDomainDisallowRen, "DOMAIN_DISALLOW_RENAME"},
		{SystemFlagConfigAllowMove, "CONFIG_ALLOW_MOVE"},
		{SystemFlagConfigAllowRename, "CONFIG_ALLOW_RENAME"},
		{SystemFlagDisallowDelete, "DISALLOW_DELETE"},
	}
}

// DecodeSystemFlags returns the names of all set systemFlags bits.
func DecodeSystemFlags(mask uint32) []string {
	if mask == 0 {
		return nil
	}
	table := systemFlagsTable()
	return DecodeFlags(mask, table[:])
}

// Active Directory sAMAccountType enumerated values ([MS-SAMR] §2.2.1.13).
const (
	SAMDomainObject        uint32 = 0x00000000
	SAMGroupObject         uint32 = 0x10000000
	SAMNonSecurityGroupObj uint32 = 0x10000001
	SAMAliasObject         uint32 = 0x20000000
	SAMNonSecurityAliasObj uint32 = 0x20000001
	SAMUserObject          uint32 = 0x30000000
	SAMMachineAccount      uint32 = 0x30000001
	SAMTrustAccount        uint32 = 0x30000002
	SAMAppBasicGroup       uint32 = 0x40000000
	SAMAppQueryGroup       uint32 = 0x40000001
	SAMAccountTypeMax      uint32 = 0x7fffffff
)

// DecodeSAMAccountType returns the canonical name for a sAMAccountType value,
// or a 0x-prefixed hex string for unknown values.
func DecodeSAMAccountType(value uint32) string {
	if name, ok := LookupSAMAccountType(value); ok {
		return name
	}
	return fmt.Sprintf("0x%08x", value)
}
