package ldapattr

import (
	"encoding/binary"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/otuschhoff/adbind/ad/schema"
	"github.com/otuschhoff/adbind/internal/homepath"
	"github.com/otuschhoff/ldap/v3"
)

// UserInfo represents POSIX user information from Active Directory.
type UserInfo struct {
	Username      string
	UID           uint32
	GID           uint32
	Gecos         string
	HomeDirectory string
	Shell         string
	DN            string
	SID           string
	// Domain identifies the semantic query owner, not an inferred DN suffix.
	Domain string `json:",omitempty"`
}

// GroupInfo represents POSIX group information from Active Directory.
type GroupInfo struct {
	Name    string
	GID     uint32
	Members []string
	DN      string
	SID     string
	Domain  string `json:",omitempty"`
}

// EntryToUserInfo converts an LDAP entry to UserInfo.
// Maps POSIX and AD attributes to application-level user information.
// Requires explicit, valid POSIX UID/GID attributes.
func EntryToUserInfo(entry *ldap.Entry) (*UserInfo, error) {
	return EntryToUserInfoWithHomeDirBase(entry, homepath.DefaultBase)
}

// EntryToUserInfoWithHomeDirBase converts an LDAP entry to UserInfo with a configurable fallback home directory base path.
func EntryToUserInfoWithHomeDirBase(entry *ldap.Entry, homeDirBasePath string) (*UserInfo, error) {
	uid, err := POSIXID(entry, schema.AttrUIDNumber)
	if err != nil {
		return nil, err
	}
	gid, err := POSIXID(entry, schema.AttrGIDNumber)
	if err != nil {
		return nil, err
	}
	username, err := SingleAttribute(entry, schema.AttrSAMAccountName)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(username) == "" {
		return nil, &MappingError{Attribute: schema.AttrSAMAccountName, Kind: ErrInvalidMapping}
	}
	userInfo := &UserInfo{
		Username: username,
		DN:       entry.DN,
		UID:      uid,
		GID:      gid,
	}

	userInfo.Gecos = entry.GetEqualFoldAttributeValue("displayName")
	if userInfo.Gecos == "" {
		userInfo.Gecos = entry.GetEqualFoldAttributeValue("cn")
	}

	userInfo.HomeDirectory = entry.GetEqualFoldAttributeValue("homeDirectory")
	if userInfo.HomeDirectory == "" {
		userInfo.HomeDirectory = entry.GetEqualFoldAttributeValue("unixHomeDirectory")
	}
	if userInfo.HomeDirectory == "" {
		userInfo.HomeDirectory = DeriveHomeDirectory(strings.ToLower(userInfo.Username), homeDirBasePath)
	}

	userInfo.Shell = entry.GetEqualFoldAttributeValue("loginShell")
	if userInfo.Shell == "" {
		userInfo.Shell = "/bin/bash"
	}

	userInfo.SID, err = EntrySID(entry)
	if err != nil && !errors.Is(err, ErrMissingMapping) {
		return nil, err
	}

	return userInfo, nil
}

// DeriveHomeDirectory builds a fallback home directory from username and base path.
func DeriveHomeDirectory(username string, homeDirBasePath string) string {
	base := homepath.NormalizeBase(homeDirBasePath)
	username = strings.TrimSpace(username)
	if username == "" {
		return base
	}
	if base == "/" {
		return "/" + username
	}
	return base + "/" + username
}

// EntryToGroupInfo maps a POSIX group and rejects repeated or ranged membership descriptions.
func EntryToGroupInfo(entry *ldap.Entry) (*GroupInfo, error) {
	membershipFields := []string{schema.AttrMember, "memberUid", "msSFU30MemberUid"}
	if err := RejectRangedAttributes(entry, membershipFields...); err != nil {
		return nil, err
	}
	gid, err := POSIXID(entry, schema.AttrGIDNumber)
	if err != nil {
		return nil, err
	}
	name, err := SingleAttribute(entry, schema.AttrSAMAccountName)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(name) == "" {
		return nil, &MappingError{Attribute: schema.AttrSAMAccountName, Kind: ErrInvalidMapping}
	}
	groupInfo := &GroupInfo{
		Name: name,
		DN:   entry.DN,
		GID:  gid,
	}

	for _, field := range membershipFields {
		attr, attributeErr := UniqueAttributeDescription(entry, field)
		if attributeErr != nil {
			return nil, attributeErr
		}
		if attr != nil && len(attr.Values) > 0 && len(groupInfo.Members) == 0 {
			groupInfo.Members = attr.Values
		}
	}
	groupInfo.SID, err = EntrySID(entry)
	if err != nil && !errors.Is(err, ErrMissingMapping) {
		return nil, err
	}

	return groupInfo, nil
}

// ExtractSID parses binary objectSid data into string format.
// Converts raw SID bytes to S-1-X-Y-Z... format per Windows SID spec.
func ExtractSID(sidBytes string) string {
	const (
		sidHeaderBytes     = 8
		sidMaxSubAuths     = 15
		sidSubAuthBytes    = 4
		sidMaxBinaryBytes  = sidHeaderBytes + sidMaxSubAuths*sidSubAuthBytes
		sidAuthBytes       = 6
		sidAuthOffset      = 2
		sidBitsPerByte     = 8
		sidDecimalBase     = 10
		sidMaxAuthDigits   = 15
		sidMaxSubAuthChars = 1 + 10
	)
	if len(sidBytes) < sidHeaderBytes || len(sidBytes) > sidMaxBinaryBytes {
		return ""
	}
	var raw [sidMaxBinaryBytes]byte
	data := raw[:copy(raw[:], sidBytes)]

	revision := data[0]
	subCount := int(data[1])
	if revision != 1 || subCount > sidMaxSubAuths || len(data) != sidHeaderBytes+(subCount*sidSubAuthBytes) {
		return ""
	}

	identifierAuthority := uint64(0)
	for i := range sidAuthBytes {
		identifierAuthority = (identifierAuthority << sidBitsPerByte) | uint64(data[sidAuthOffset+i])
	}

	// Prefix, 48-bit authority, and up to 15 hyphen-prefixed uint32 values.
	var scratch [len("S-1-") + sidMaxAuthDigits + sidMaxSubAuths*sidMaxSubAuthChars]byte
	text := append(scratch[:0], "S-1-"...)
	text = strconv.AppendUint(text, identifierAuthority, sidDecimalBase)
	for i := range subCount {
		offset := sidHeaderBytes + i*sidSubAuthBytes
		subAuth := binary.LittleEndian.Uint32(data[offset : offset+sidSubAuthBytes])
		text = strconv.AppendUint(append(text, '-'), uint64(subAuth), sidDecimalBase)
	}

	return string(text)
}

// FormatGUID converts binary GUID data to string format.
// Formats GUID as XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX using little-endian for first three components.
func FormatGUID(guidBytes []byte) string {
	const guidBinaryLen = 16
	if len(guidBytes) != guidBinaryLen {
		return ""
	}
	data1 := binary.LittleEndian.Uint32(guidBytes[0:4])
	data2 := binary.LittleEndian.Uint16(guidBytes[4:6])
	data3 := binary.LittleEndian.Uint16(guidBytes[6:8])
	data4 := guidBytes[8:16]
	return fmt.Sprintf("%08x-%04x-%04x-%02x%02x-%02x%02x%02x%02x%02x%02x",
		data1, data2, data3,
		data4[0], data4[1], data4[2], data4[3], data4[4], data4[5], data4[6], data4[7])
}

// ParseLDAPInt parses an integer string value from LDAP.
// Returns 0 if parsing fails.
func ParseLDAPInt(value string) int {
	if value == "" {
		return 0
	}
	parsed, err := strconv.Atoi(value)
	if err != nil {
		return 0
	}
	return parsed
}
