package ldapclient

import (
	"context"
	"strings"
	"testing"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"

	"github.com/otuschhoff/adbind/internal/ldaptest"
	"github.com/otuschhoff/adbind/pkg/keytabutil"
	"github.com/otuschhoff/adbind/pkg/ldaptransport"
	"github.com/otuschhoff/ldap/v3"
)

func TestJoinedIdentityProtectedReadRejectsChangedAuthority(t *testing.T) {
	identity := keytabutil.JoinIdentity{
		Version: 1, Domain: "example.test", Principal: "ALT$@EXAMPLE.TEST",
		ObjectDN: "CN=ALT,CN=Computers,DC=example,DC=test", ObjectSID: "S-1-5-21-5-7-6-1000",
		ObjectGUID: "04030201-0605-0807-090a-0b0c0d0e0f10", FQDN: "physical.example.test", KVNO: 263,
	}
	for _, kind := range []string{"matching", "SID", "GUID", "account", "DNS", "DN", "KVNO", "missing", "duplicate"} {
		t.Run(kind, func(t *testing.T) {
			attributes := map[string][]string{
				"objectSid":      {string([]byte{1, 5, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0, 5, 0, 0, 0, 7, 0, 0, 0, 6, 0, 0, 0, 232, 3, 0, 0})},
				"objectGUID":     {string([]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16})},
				"sAMAccountName": {"ALT$"}, "dNSHostName": {"physical.example.test"},
				"msDS-KeyVersionNumber": {"263"},
			}
			switch kind {
			case "SID":
				attributes["objectSid"] = []string{"invalid"}
			case "GUID":
				attributes["objectGUID"] = []string{strings.Repeat("x", 16)}
			case "account":
				attributes["sAMAccountName"] = []string{"FOREIGN$"}
			case "DNS":
				attributes["dNSHostName"] = []string{"other.example.test"}
			case "KVNO":
				attributes["msDS-KeyVersionNumber"] = []string{"262"}
			}
			entry := ldap.NewEntry(identity.ObjectDN, attributes)
			if kind == "DN" {
				entry.DN = "CN=FOREIGN,CN=Computers,DC=example,DC=test"
			}
			server := ldaptest.Start(nil, t, "dc.example.test", func(packet *ber.Packet) []byte {
				if packet.Children[1].Tag != ldap.ApplicationSearchRequest {
					return nil
				}
				if packet.Children[1].Children[0].Value != "<GUID="+identity.ObjectGUID+">" {
					t.Error("identity read did not pin immutable GUID")
				}
				switch kind {
				case "missing":
					return ldaptest.Search(packet)
				case "duplicate":
					return ldaptest.Search(packet, entry, entry)
				default:
					return ldaptest.Search(packet, entry)
				}
			})
			tlsConfig, err := server.Trust.TLSConfig("dc.example.test")
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			conn, _, err := ldaptransport.Dial(ctx, server.URL, tlsConfig, server, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer func() {
				if closeErr := conn.Close(); closeErr != nil {
					t.Errorf("close LDAP connection: %v", closeErr)
				}
			}()
			err = verifyJoinedIdentity(ctx, conn, identity)
			if (err == nil) != (kind == "matching") || server.PlainOperations.Load() != 0 {
				t.Fatal("protected changed/missing identity was accepted", err)
			}
		})
	}
}

func TestJoinedIdentityCannotUseAnonymousAuthority(t *testing.T) {
	_, err := NewADClientContext(context.Background(), nil, Config{AllowAnonymousRootBind: true, JoinIdentity: &keytabutil.JoinIdentity{}})
	if err == nil || !strings.Contains(err.Error(), "machine-key authentication") {
		t.Fatal("ownership was checked without machine authentication", err)
	}
}
