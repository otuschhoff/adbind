package windowsjoin

import (
	"encoding/binary"
	"errors"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"

	"github.com/otuschhoff/ldap/v3"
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

func TestConfirmRootSingleSearchAndNamingCardinality(t *testing.T) {
	for _, tt := range []struct {
		name   string
		values []string
		wantOK bool
	}{
		{"single", []string{"DC=EXAMPLE,DC=TEST"}, true},
		{"missing", nil, false},
		{"duplicate", []string{"DC=example,DC=test", "DC=example,DC=test"}, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			client, peer := net.Pipe()
			defer func() {
				if err := peer.Close(); err != nil {
					t.Error(err)
				}
			}()
			if err := peer.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
				t.Fatal(err)
			}
			conn := ldap.NewConn(client, false)
			conn.SetTimeout(5 * time.Second)
			conn.Start()
			result := make(chan error, 1)
			finished := make(chan struct{})
			defer func() {
				if err := conn.Close(); err != nil {
					t.Error(err)
				}
				<-finished
			}()
			go func() {
				defer close(finished)
				result <- confirmRoot(conn, Plan{BaseDN: "DC=example,DC=test", Server: "dc.example.test"})
			}()
			request, err := ber.ReadPacket(peer)
			if err != nil {
				t.Fatal(err)
			}
			if len(request.Children) != 2 || request.Children[1].Tag != ldap.ApplicationSearchRequest {
				t.Fatalf("want one unpaged LDAP search, got %#v", request.Children)
			}
			search := request.Children[1]
			if len(search.Children) != 8 || search.Children[0].Value != "" ||
				search.Children[1].Value != int64(ldap.ScopeBaseObject) ||
				search.Children[2].Value != int64(ldap.NeverDerefAliases) ||
				search.Children[3].Value != int64(2) || search.Children[4].Value != int64(5) ||
				search.Children[5].Value != false || !slices.EqualFunc(search.Children[7].Children,
				[]string{"defaultNamingContext", "dnsHostName"}, func(p *ber.Packet, name string) bool { return p.Value == name }) {
				t.Fatal("unexpected pinned join RootDSE request")
			}
			filter, err := ldap.DecompileFilter(search.Children[6])
			if err != nil || filter != "(objectClass=*)" {
				t.Fatalf("filter = %q, err=%v", filter, err)
			}
			entry := ber.Encode(ber.ClassApplication, ber.TypeConstructed, ldap.ApplicationSearchResultEntry, nil, "entry")
			entry.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", "DN"))
			attributes := ber.NewSequence("attributes")
			for _, attr := range []struct {
				name   string
				values []string
			}{
				{"defaultNamingContext", tt.values},
				{"dnsHostName", []string{"DC.EXAMPLE.TEST"}},
			} {
				field := ber.NewSequence("attribute")
				field.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, attr.name, "name"))
				values := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSet, nil, "values")
				for _, value := range attr.values {
					values.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, value, "value"))
				}
				field.AppendChild(values)
				attributes.AppendChild(field)
			}
			entry.AppendChild(attributes)
			done := ber.Encode(ber.ClassApplication, ber.TypeConstructed, ldap.ApplicationSearchResultDone, nil, "done")
			done.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagEnumerated, ldap.LDAPResultSuccess, "success"))
			for range 2 {
				done.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", ""))
			}
			for _, reply := range []*ber.Packet{entry, done} {
				message := ber.NewSequence("response")
				message.AppendChild(request.Children[0])
				message.AppendChild(reply)
				if _, err := peer.Write(message.Bytes()); err != nil {
					t.Fatal(err)
				}
			}
			select {
			case err := <-result:
				if (err == nil) != tt.wantOK {
					t.Fatalf("confirm root: %v, want success=%t", err, tt.wantOK)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("one reply did not complete RootDSE verification")
			}
		})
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
