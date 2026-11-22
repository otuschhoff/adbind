package windowsjoin

import (
	"encoding/binary"
	"errors"
	"strings"
	"testing"

	"github.com/go-ldap/ldap/v3"
)

func objectForTest() *ldap.Entry {
	sid := make([]byte, 28)
	sid[0], sid[1], sid[7] = 1, 5, 5
	for index, value := range []uint32{21, 5, 7, 6, 1001} {
		binary.LittleEndian.PutUint32(sid[8+4*index:], value)
	}
	return ldap.NewEntry("CN=ADBW20T01,CN=Computers,DC=ad,DC=example,DC=com",
		map[string][]string{
			"objectClass": {"top", "computer"}, "objectGUID": {string([]byte{
				0x33, 0x22, 0x11, 0, 0x55, 0x44, 0x77, 0x66, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
			})},
			"objectSid": {string(sid)}, "sAMAccountName": {"ADBW20T01$"}, "uSNChanged": {"123"},
			"userAccountControl": {"4096"}, "msDS-KeyVersionNumber": {"1"},
		})
}

func replaceAttribute(entry *ldap.Entry, name string, values []string) {
	for index, attribute := range entry.Attributes {
		if strings.EqualFold(attribute.Name, name) {
			replacement := ldap.NewEntry("", map[string][]string{name: values})
			entry.Attributes[index] = replacement.Attributes[0]
			return
		}
	}
}

func TestComputerObjectAuthorityProof(t *testing.T) {
	object, err := parseObject(objectForTest(), false)
	if err != nil || object.GUID != "00112233-4455-6677-8899-aabbccddeeff" ||
		object.SID != "S-1-5-21-5-7-6-1001" || object.KVNO != 1 || object.USN != "123" {
		t.Fatal("AD binary identity/KVNO proof failed", object, err)
	}
	for _, name := range []string{"disabled", "user", "dc", "flags", "guid", "sid", "missing usn", "bad usn", "bad kvno", "duplicate account"} {
		t.Run(name, func(t *testing.T) {
			entry := objectForTest()
			switch name {
			case "disabled":
				replaceAttribute(entry, "userAccountControl", []string{"4098"})
			case "user":
				replaceAttribute(entry, "objectClass", []string{"user"})
			case "dc":
				replaceAttribute(entry, "userAccountControl", []string{"8192"})
			case "flags":
				replaceAttribute(entry, "userAccountControl", []string{"4096\n"})
			case "guid":
				replaceAttribute(entry, "objectGUID", []string{string(make([]byte, 16))})
			case "sid":
				replaceAttribute(entry, "objectSid", []string{string(make([]byte, 28))})
			case "missing usn":
				replaceAttribute(entry, "uSNChanged", nil)
			case "bad usn":
				replaceAttribute(entry, "uSNChanged", []string{"-1"})
			case "bad kvno":
				replaceAttribute(entry, "msDS-KeyVersionNumber", []string{"0"})
			case "duplicate account":
				replaceAttribute(entry, "sAMAccountName", []string{"ADBW20T01$", "OTHER$"})
			}
			if _, err := parseObject(entry, false); err == nil {
				t.Fatal("unsafe identity proof accepted")
			}
		})
	}
	entry := objectForTest()
	replaceAttribute(entry, "userAccountControl", []string{"4098"})
	if _, err := parseObject(entry, true); err != nil {
		t.Fatal("new disabled-account creation proof rejected", err)
	}
}

func TestAdapterNeverSubstitutesReadThenDelete(t *testing.T) {
	if err := (*ldapRemote)(nil).CompareDelete(t.Context(), Plan{}, Identity{}, ""); !errors.Is(err, ErrConditionalCleanupUnavailable) {
		t.Fatal("unsupported conditional deletion did not explicitly require administrator cleanup", err)
	}
}
