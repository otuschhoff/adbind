package windowsjoin

import (
	"fmt"
	"strings"
	"testing"
)

func metadataForTest(attribute, usn string) string {
	return fmt.Sprintf("<DS_REPL_ATTR_META_DATA>\n<pszAttributeName>%s</pszAttributeName>"+
		"<usnLocalChange>%s</usnLocalChange>\n</DS_REPL_ATTR_META_DATA>\x00", attribute, usn)
}

func TestAuthenticationMetadataAdvance(t *testing.T) {
	unchanged := metadataForTest("unicodePwd", "100")
	logon := metadataForTest("lastLogonTimestamp", "124")
	if err := confirmAuthenticationAdvance("123", "124", []string{unchanged, logon}); err != nil {
		t.Fatal("proven server logon update rejected", err)
	}
	for _, name := range []string{
		"unicodePwd", "userAccountControl", "description", "sAMAccountName",
		"userPrincipalName", "msDS-SupportedEncryptionTypes", "objectClass", "pwdLastSet", "name",
	} {
		t.Run(name, func(t *testing.T) {
			if err := confirmAuthenticationAdvance("123", "125",
				[]string{logon, metadataForTest(name, "125")}); err == nil {
				t.Fatal("non-logon replicated change accepted")
			}
		})
	}
	for _, test := range []struct {
		name, before, after string
		values              []string
	}{
		{"missing", "123", "124", nil},
		{"unaccounted advance", "123", "125", []string{unchanged, logon}},
		{"future metadata", "123", "124", []string{metadataForTest("lastLogonTimestamp", "125")}},
		{"unchanged logon", "123", "124", []string{metadataForTest("lastLogonTimestamp", "122")}},
		{"duplicate", "123", "124", []string{logon, logon}},
		{"case duplicate", "123", "124", []string{logon, metadataForTest("LASTLOGONTIMESTAMP", "124")}},
		{"rollback", "125", "124", []string{logon}},
		{"same version", "124", "124", []string{logon}},
		{"bad old", "-1", "124", []string{logon}},
		{"overflow old", "18446744073709551616", "124", []string{logon}},
		{"overflow new", "123", "18446744073709551616", []string{logon}},
		{"oversized value", "123", "124", []string{strings.Repeat(" ", 16385)}},
		{"too many values", "123", "124", make([]string, 129)},
		{"missing logon", "123", "124", []string{metadataForTest("unicodePwd", "123")}},
	} {
		t.Run(test.name, func(t *testing.T) {
			if err := confirmAuthenticationAdvance(test.before, test.after, test.values); err == nil {
				t.Fatal("unproven version advance accepted")
			}
		})
	}
}

func TestReplicationMetadataXML(t *testing.T) {
	good := strings.TrimSuffix(metadataForTest("lastLogonTimestamp", "124"), "\x00")
	for _, value := range []string{good, good + "\x00", "\n" + good + "\n\x00"} {
		name, usn, err := parseReplicationMetadata(value)
		if err != nil || name != "lastLogonTimestamp" || usn != 124 {
			t.Fatal("valid bounded AD metadata rejected", name, usn, err)
		}
	}
	for _, value := range []string{
		"", "<wrong/>", good + good, good + "unexpected",
		strings.Replace(good, "124", "12\x004", 1),
		strings.Replace(good, "124", "-1", 1),
		strings.Replace(good, "124", "18446744073709551616", 1),
		strings.Replace(good, "lastLogonTimestamp", "lastLogonTimestamp ", 1),
		strings.Replace(good, "<usnLocalChange>", "<usnLocalChange>123</usnLocalChange><usnLocalChange>", 1),
		strings.Replace(good, "<pszAttributeName>", "<pszAttributeName>x</pszAttributeName><pszAttributeName>", 1),
		strings.Replace(good, "<usnLocalChange>", "<usnLocalChange><nested/>", 1),
		strings.Replace(good, "<DS_REPL_ATTR_META_DATA>", "<DS_REPL_ATTR_META_DATA xmlns='unexpected'>", 1),
		"<!DOCTYPE x [<!ENTITY e SYSTEM 'file:///unavailable'>]>" + good,
		strings.Replace(good, "124", "&unknown;", 1),
	} {
		if _, _, err := parseReplicationMetadata(value); err == nil {
			t.Fatal("malformed or ambiguous metadata accepted")
		}
	}
}
