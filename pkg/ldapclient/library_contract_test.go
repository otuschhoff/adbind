package ldapclient

import (
	"fmt"
	"testing"

	ber "github.com/go-asn1-ber/asn1-ber"

	"github.com/otuschhoff/adbind/internal/ldaptest"
	"github.com/otuschhoff/ldap/v3"
)

func TestLibraryMailReadWithoutPOSIXMapping(t *testing.T) {
	contractHostTrust(t)
	for _, mode := range []string{"mail", "absent", "duplicate", "missing-mail", "incomplete"} {
		t.Run(mode, func(t *testing.T) {
			account := "alice*)(objectClass=*)"
			filter := fmt.Sprintf("(&(objectClass=user)(sAMAccountName=%s))", ldap.EscapeFilter(account))
			client := contractReadClient(t, func(packet *ber.Packet) []byte {
				search := packet.Children[1]
				actual, err := ldap.DecompileFilter(search.Children[6])
				if err != nil || actual != filter || search.Children[0].Value != contractBaseDN ||
					len(search.Children[7].Children) != 3 || search.Children[7].Children[0].Value != "mail" ||
					search.Children[7].Children[1].Value != "objectClass" || search.Children[7].Children[2].Value != "objectGUID" {
					t.Errorf("mail read escaped its filter/base/attribute contract: %s %v", actual, err)
					return ldaptest.Result(packet, ldap.ApplicationSearchResultDone, ldap.LDAPResultProtocolError)
				}
				if mode == "absent" {
					return ldaptest.Search(packet)
				}
				attributes := map[string][]string{"mail": {"alice@example.test"}}
				if mode == "missing-mail" {
					attributes = map[string][]string{}
				}
				entry := ldap.NewEntry("CN=alice,"+contractBaseDN, attributes)
				if mode == "duplicate" {
					return ldaptest.Search(packet, entry, ldap.NewEntry("CN=other,"+contractBaseDN, attributes))
				}
				if mode == "incomplete" {
					return ldaptest.Result(packet, ldap.ApplicationSearchResultDone, ldap.LDAPResultSizeLimitExceeded)
				}
				return ldaptest.Search(packet, entry)
			})
			request := ldap.NewSearchRequest(contractBaseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases,
				2, 2, false, filter, []string{"mail"}, nil)
			result, err := client.WithContext(t.Context()).Search(request)
			if len(request.Attributes) != 1 || request.Attributes[0] != "mail" {
				t.Fatal("legacy projection expansion mutated the caller's request")
			}
			if mode == "incomplete" {
				if result != nil || !ldap.IsErrorWithCode(err, ldap.LDAPResultSizeLimitExceeded) {
					t.Fatalf("incomplete query became a directory result: %v %v", result, err)
				}
				return
			}
			if err != nil || result == nil {
				t.Fatal("schema-neutral read required POSIX data", result, err)
			}
			want := 1
			switch mode {
			case "absent":
				want = 0
			case "duplicate":
				want = 2
			}
			if len(result.Entries) != want {
				t.Fatal("raw search hid absent/duplicate results", len(result.Entries), want)
			}
			for _, entry := range result.Entries {
				wantMail := "alice@example.test"
				if mode == "missing-mail" {
					wantMail = ""
				}
				if entry.GetAttributeValue("mail") != wantMail || entry.GetAttributeValue("uidNumber") != "" ||
					entry.GetAttributeValue("gidNumber") != "" || entry.GetAttributeValue("objectSid") != "" {
					t.Fatal("unexpected mail/POSIX result shape")
				}
			}
		})
	}
}
