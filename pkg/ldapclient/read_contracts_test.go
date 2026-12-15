package ldapclient

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	ber "github.com/go-asn1-ber/asn1-ber"

	"github.com/otuschhoff/adbind/internal/ldaptest"
	"github.com/otuschhoff/adbind/internal/testcert"
	"github.com/otuschhoff/ldap/v3"
)

const contractBaseDN = "DC=example,DC=test"

func contractHostTrust(t *testing.T) {
	t.Helper()
	directory := t.TempDir()
	bundle := filepath.Join(directory, "host-ca.pem")
	if err := os.WriteFile(bundle, testcert.NewAuthority(t, nil).PEM(), 0o600); err != nil {
		t.Fatal(err)
	}
	// Directory contracts should not repeatedly scan the machine's CA store.
	t.Setenv("SSL_CERT_FILE", bundle)
	t.Setenv("SSL_CERT_DIR", directory)
}

func contractReadClient(t *testing.T, handler func(*ber.Packet) []byte) *ADClient {
	t.Helper()
	server := ldaptest.Start(nil, t, "127.0.0.1", func(packet *ber.Packet) []byte {
		if packet.Children[1].Tag == ldap.ApplicationBindRequest {
			return ldaptest.Result(packet, ldap.ApplicationBindResponse, 0)
		}
		return handler(packet)
	})
	client, err := NewADClientContext(t.Context(), nil, Config{
		Server: server.URL, Trust: server.Trust, Dialer: server, BaseDN: contractBaseDN,
		Isolated: true, AllowAnonymousRootBind: true, PageSize: 2,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.Close)
	return client
}

func contractReadResponse(t *testing.T, packet *ber.Packet) []byte {
	t.Helper()
	base, ok := packet.Children[1].Children[0].Value.(string)
	if !ok {
		t.Fatal("search base has invalid type")
	}
	filter, err := ldap.DecompileFilter(packet.Children[1].Children[6])
	if err != nil {
		t.Error(err)
		return ldaptest.Result(packet, ldap.ApplicationSearchResultDone, ldap.LDAPResultProtocolError)
	}
	sid := func(id byte) string { return string([]byte{1, 1, 0, 0, 0, 0, 0, 5, id, 0, 0, 0}) }
	entry := ldap.NewEntry("CN=alice,"+contractBaseDN, map[string][]string{
		"sAMAccountName": {"alice"}, "uidNumber": {"65536"}, "gidNumber": {"65537"},
		"objectSid": {sid(42)}, "objectClass": {"user"}, "tokenGroups": {sid(43)}, "memberOf": {"CN=devs," + contractBaseDN},
	})
	switch {
	case base == "":
		entry = ldap.NewEntry("", map[string][]string{
			"defaultNamingContext": {contractBaseDN}, "configurationNamingContext": {"CN=Configuration," + contractBaseDN},
			"rootDomainNamingContext": {contractBaseDN},
		})
	case strings.HasPrefix(base, "CN=Partitions,"):
		entry = ldap.NewEntry("CN=ref,"+base, map[string][]string{"nETBIOSName": {"EXAMPLE"}})
	case strings.HasPrefix(base, "CN=System,"):
		entry = ldap.NewEntry("CN=trust,"+base, map[string][]string{"flatName": {"TRUST"}, "trustPartner": {"trusted.test"}})
	case strings.HasPrefix(base, "CN=Sites,"):
		entry = ldap.NewEntry("CN=Fixture-Site,"+base, map[string][]string{"cn": {"Fixture-Site"}})
	case strings.HasPrefix(base, "DC=") && filter == "(objectClass=*)":
		entry = ldap.NewEntry(base, map[string][]string{"objectGUID": {string(make([]byte, 16))}, "objectSid": {sid(21)}})
	case strings.Contains(filter, "objectClass=computer"):
		entry = ldap.NewEntry("CN=host,"+contractBaseDN, map[string][]string{"objectSid": {sid(50)}})
	case strings.Contains(filter, "objectClass=group") || strings.Contains(filter, "distinguishedName=CN=devs"):
		entry = ldap.NewEntry("CN=devs,"+contractBaseDN, map[string][]string{
			"sAMAccountName": {"devs"}, "gidNumber": {"65537"}, "objectSid": {sid(43)}, "objectClass": {"group"}, "groupType": {"-2147483644"},
		})
	}
	return ldaptest.Search(packet, entry)
}

func TestADClientReadContractMatrix(t *testing.T) {
	contractHostTrust(t)
	operations := []struct {
		name string
		call func(*ADClient) (bool, error)
	}{
		{"search", func(c *ADClient) (bool, error) { r, e := c.Search(contractRequest()); return r != nil, e }},
		{"paging", func(c *ADClient) (bool, error) { r, e := c.SearchWithPaging(contractRequest()); return len(r) != 0, e }},
		{"user-name", func(c *ADClient) (bool, error) {
			r, e := c.GetUserByName("alice")
			return r != nil && r.UID == 65536, e
		}},
		{"user-uid", func(c *ADClient) (bool, error) {
			r, e := c.GetUserByUID(65536)
			return r != nil && r.Username == "alice", e
		}},
		{"group-name", func(c *ADClient) (bool, error) {
			r, e := c.GetGroupByName("devs")
			return r != nil && r.GID == 65537, e
		}},
		{"group-gid", func(c *ADClient) (bool, error) {
			r, e := c.GetGroupByGID(65537)
			return r != nil && r.Name == "devs", e
		}},
		{"users", func(c *ADClient) (bool, error) { r, e := c.ListUsers(); return len(r) == 1 && r[0].UID == 65536, e }},
		{"groups", func(c *ADClient) (bool, error) { r, e := c.ListGroups(); return len(r) == 1 && r[0].GID == 65537, e }},
		{"netbios", func(c *ADClient) (bool, error) { r, e := c.GetNetbiosName(); return r == "EXAMPLE", e }},
		{"guid", func(c *ADClient) (bool, error) {
			r, e := c.GetDomainGUID("")
			return r == "00000000-0000-0000-0000-000000000000", e
		}},
		{"guid-override", func(c *ADClient) (bool, error) {
			r, e := c.GetDomainGUID("child.test")
			return r == "00000000-0000-0000-0000-000000000000", e
		}},
		{"forest", func(c *ADClient) (bool, error) { r, e := c.GetForestName(); return r == "example.test", e }},
		{"domain-sid", func(c *ADClient) (bool, error) { r, e := c.GetDomainSID(); return r == "S-1-5-21", e }},
		{"computer-sid", func(c *ADClient) (bool, error) { r, e := c.GetComputerSID("host"); return r == "S-1-5-50", e }},
		{"trusts", func(c *ADClient) (bool, error) {
			r, e := c.ListTrustedDomains()
			return len(r) == 1 && r[0].Domain == "TRUST", e
		}},
		{"sites", func(c *ADClient) (bool, error) {
			r, e := c.ListSites()
			return len(r) == 1 && r[0] == "Fixture-Site", e
		}},
		{"user-sid", func(c *ADClient) (bool, error) {
			r, e := c.GetUserBySID("S-1-5-42")
			return r != nil && r.UID == 65536, e
		}},
		{"user-groups", func(c *ADClient) (bool, error) {
			r, e := c.GetUserGroups("alice")
			return len(r) == 1 && r[0] == 65537, e
		}},
		{"token-sids", func(c *ADClient) (bool, error) {
			r, e := c.GetUserSIDsBySID("S-1-5-42")
			return len(r) == 2 && r[1] == "S-1-5-43", e
		}},
		{"alias-sids", func(c *ADClient) (bool, error) {
			r, e := c.GetUserAliasSIDsBySID("S-1-5-42")
			return len(r) == 1 && r[0] == "S-1-5-43", e
		}},
		{"lookup-sid", func(c *ADClient) (bool, error) { r, k, e := c.LookupSID("S-1-5-42"); return r == "alice" && k == 1, e }},
		{"lookup-name", func(c *ADClient) (bool, error) { r, k, e := c.LookupName("alice"); return r == "S-1-5-42" && k == 1, e }},
		{"sid-uid", func(c *ADClient) (bool, error) { r, e := c.SIDToUID("S-1-5-42"); return r == 65536, e }},
		{"sid-gid", func(c *ADClient) (bool, error) { r, e := c.SIDToGID("S-1-5-43"); return r == 65537, e }},
		{"uid-sid", func(c *ADClient) (bool, error) { r, e := c.UIDToSID(65536); return r == "S-1-5-42", e }},
		{"gid-sid", func(c *ADClient) (bool, error) { r, e := c.GIDToSID(65537); return r == "S-1-5-43", e }},
	}
	for _, operation := range operations {
		t.Run(operation.name, func(t *testing.T) {
			var searches atomic.Int32
			busy := atomic.Bool{}
			client := contractReadClient(t, func(packet *ber.Packet) []byte {
				searches.Add(1)
				if busy.Load() {
					return ldaptest.Result(packet, ldap.ApplicationSearchResultDone, ldap.LDAPResultBusy)
				}
				return contractReadResponse(t, packet)
			})
			t.Run("valid", func(t *testing.T) {
				if valid, err := operation.call(client.WithContext(t.Context())); err != nil || !valid {
					t.Fatalf("valid read = %v, %v", valid, err)
				}
			})
			t.Run("cancelled", func(t *testing.T) {
				before := searches.Load()
				ctx, cancel := context.WithCancel(t.Context())
				cancel()
				if valid, err := operation.call(client.WithContext(ctx)); valid || !errors.Is(err, context.Canceled) || searches.Load() != before {
					t.Fatalf("cancelled read = %v, %v; searches=%d -> %d", valid, err, before, searches.Load())
				}
			})
			t.Run("busy", func(t *testing.T) {
				busy.Store(true)
				if valid, err := operation.call(client.WithContext(t.Context())); valid || !ldap.IsErrorWithCode(err, ldap.LDAPResultBusy) {
					t.Fatalf("server failure = %v, %v", valid, err)
				}
				busy.Store(false)
			})
			t.Run("shared-session-survives", func(t *testing.T) {
				if valid, err := operation.call(client.WithContext(t.Context())); err != nil || !valid || client.conn.IsClosing() {
					t.Fatalf("scoped failure damaged shared connection: %v %v", valid, err)
				}
			})
			t.Run("closed", func(t *testing.T) {
				client.Close()
				if valid, err := operation.call(client.WithContext(t.Context())); valid || !ldap.IsErrorWithCode(err, ldap.ErrorNetwork) {
					t.Fatalf("closed connection read = %v, %v", valid, err)
				}
			})
		})
	}
}

func contractRequest() *ldap.SearchRequest {
	return ldap.NewSearchRequest(contractBaseDN, ldap.ScopeBaseObject, ldap.NeverDerefAliases, 0, 0, false, "(objectClass=*)", []string{"cn"}, nil)
}
