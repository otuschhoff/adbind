package ldapattr

import (
	"encoding/binary"
	"fmt"
	"strconv"
	"strings"

	"github.com/go-ldap/ldap/v3"
)

const defaultHomeDirBasePath = "/home"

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
}

// GroupInfo represents POSIX group information from Active Directory.
type GroupInfo struct {
	Name    string
	GID     uint32
	Members []string
	DN      string
	SID     string
}

// EntryToUserInfo converts an LDAP entry to UserInfo.
// Maps POSIX and AD attributes to application-level user information.
// Uses UID/GID from POSIX attributes if available, otherwise derives from SID RID.
func EntryToUserInfo(entry *ldap.Entry) *UserInfo {
	return EntryToUserInfoWithHomeDirBase(entry, defaultHomeDirBasePath)
}

// EntryToUserInfoWithHomeDirBase converts an LDAP entry to UserInfo with a configurable fallback home directory base path.
func EntryToUserInfoWithHomeDirBase(entry *ldap.Entry, homeDirBasePath string) *UserInfo {
	userInfo := &UserInfo{
		Username: entry.GetAttributeValue("sAMAccountName"),
		DN:       entry.DN,
	}

	if uidStr := entry.GetAttributeValue("uidNumber"); uidStr != "" {
		fmt.Sscanf(uidStr, "%d", &userInfo.UID)
	} else {
		userInfo.UID = RIDToUID(entry.GetAttributeValue("objectSid"))
	}

	if gidStr := entry.GetAttributeValue("gidNumber"); gidStr != "" {
		fmt.Sscanf(gidStr, "%d", &userInfo.GID)
	} else {
		userInfo.GID = 10000
	}

	userInfo.Gecos = entry.GetAttributeValue("displayName")
	if userInfo.Gecos == "" {
		userInfo.Gecos = entry.GetAttributeValue("cn")
	}

	userInfo.HomeDirectory = entry.GetAttributeValue("homeDirectory")
	if userInfo.HomeDirectory == "" {
		userInfo.HomeDirectory = entry.GetAttributeValue("unixHomeDirectory")
	}
	if userInfo.HomeDirectory == "" {
		userInfo.HomeDirectory = DeriveHomeDirectory(strings.ToLower(userInfo.Username), homeDirBasePath)
	}

	userInfo.Shell = entry.GetAttributeValue("loginShell")
	if userInfo.Shell == "" {
		userInfo.Shell = "/bin/bash"
	}

	userInfo.SID = ExtractSID(entry.GetAttributeValue("objectSid"))

	return userInfo
}

// DeriveHomeDirectory builds a fallback home directory from username and base path.
func DeriveHomeDirectory(username string, homeDirBasePath string) string {
	base := normalizeHomeDirBasePath(homeDirBasePath)
	username = strings.TrimSpace(username)
	if username == "" {
		return base
	}
	if base == "/" {
		return "/" + username
	}
	return base + "/" + username
}

func normalizeHomeDirBasePath(path string) string {
	path = strings.TrimSpace(path)
	if path == "" {
		return defaultHomeDirBasePath
	}
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	path = strings.TrimRight(path, "/")
	if path == "" {
		return "/"
	}
	return path
}

// EntryToGroupInfo converts an LDAP entry to GroupInfo.
// Maps group attributes and members list from LDAP entry.
func EntryToGroupInfo(entry *ldap.Entry) *GroupInfo {
	groupInfo := &GroupInfo{
		Name: entry.GetAttributeValue("sAMAccountName"),
		DN:   entry.DN,
	}

	if gidStr := entry.GetAttributeValue("gidNumber"); gidStr != "" {
		fmt.Sscanf(gidStr, "%d", &groupInfo.GID)
	} else {
		groupInfo.GID = RIDToGID(entry.GetAttributeValue("objectSid"))
	}

	if members := entry.GetAttributeValues("member"); len(members) > 0 {
		groupInfo.Members = members
	} else if memberUIDs := entry.GetAttributeValues("memberUid"); len(memberUIDs) > 0 {
		groupInfo.Members = memberUIDs
	} else if sfuMemberUIDs := entry.GetAttributeValues("msSFU30MemberUid"); len(sfuMemberUIDs) > 0 {
		groupInfo.Members = sfuMemberUIDs
	}
	groupInfo.SID = ExtractSID(entry.GetAttributeValue("objectSid"))

	return groupInfo
}

// ExtractSID parses binary objectSid data into string format.
// Converts raw SID bytes to S-1-X-Y-Z... format per Windows SID spec.
func ExtractSID(sidBytes string) string {
	if sidBytes == "" {
		return ""
	}
	data := []byte(sidBytes)
	if len(data) < 8 {
		return ""
	}

	revision := data[0]
	subCount := int(data[1])
	if revision != 1 || subCount > 15 || len(data) != 8+(subCount*4) {
		return ""
	}

	identifierAuthority := uint64(0)
	for i := 0; i < 6; i++ {
		identifierAuthority = (identifierAuthority << 8) | uint64(data[2+i])
	}

	parts := make([]string, 0, 2+subCount)
	parts = append(parts, fmt.Sprintf("S-%d-%d", revision, identifierAuthority))
	for i := 0; i < subCount; i++ {
		offset := 8 + i*4
		subAuth := binary.LittleEndian.Uint32(data[offset : offset+4])
		parts = append(parts, fmt.Sprintf("%d", subAuth))
	}

	return strings.Join(parts, "-")
}

// RIDToUID converts SID RID to UID.
// In production, this would extract the RID from the SID and map to POSIX UID range.
// Currently returns a standard AD range value.
func RIDToUID(sidBytes string) uint32 {
	// TODO: Extract RID from SID and implement proper mapping
	// For now, return a value in the typical AD range
	return 10000
}

// RIDToGID converts SID RID to GID.
// In production, this would extract the RID from the SID and map to POSIX GID range.
// Currently returns a standard AD range value.
func RIDToGID(sidBytes string) uint32 {
	return 10000
}

// FormatGUID converts binary GUID data to string format.
// Formats GUID as XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX using little-endian for first three components.
func FormatGUID(guidBytes []byte) string {
	if len(guidBytes) != 16 {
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
