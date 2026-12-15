package ldapclient

import (
	"context"
	"sync/atomic"
	"testing"

	ber "github.com/go-asn1-ber/asn1-ber"

	"github.com/otuschhoff/adbind/internal/ldaptest"
	"github.com/otuschhoff/adbind/pkg/ldaptransport"
	"github.com/otuschhoff/ldap/v3"
)

func TestProxyBindNeverRebindsOrClosesTheExistingMachineConnection(t *testing.T) {
	var machineBinds, userBinds atomic.Int32
	server := ldaptest.Start(nil, t, "dc.example.test", func(packet *ber.Packet) []byte {
		if packet.Children[1].Tag == ldap.ApplicationBindRequest {
			name, _, err := ldaptest.BindPassword(packet)
			if err != nil {
				t.Error(err)
			}
			if name == "CN=machine" {
				machineBinds.Add(1)
			} else {
				userBinds.Add(1)
			}
			return ldaptest.Result(packet, ldap.ApplicationBindResponse, 0)
		}
		return ldaptest.Search(packet, ldap.NewEntry("CN=machine,DC=example,DC=test", map[string][]string{"cn": {"machine"}}))
	})
	trust, err := server.Trust.TLSConfig("dc.example.test")
	if err != nil {
		t.Fatal(err)
	}
	conn, _, err := ldaptransport.DialProxy(context.Background(), server.URL, trust, server, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if closeErr := conn.Close(); closeErr != nil {
			t.Errorf("close LDAP connection: %v", closeErr)
		}
	}()
	if bindErr := conn.Bind("CN=machine", "machine-fixture"); bindErr != nil {
		t.Fatal(bindErr)
	}
	machine := &ADClient{conn: conn, serverURL: server.URL, trust: server.Trust, dialer: server, proxySearch: true}
	user, err := machine.BindProxyUser(context.Background(), "canonical-user", "CN=user", []byte("user-fixture"))
	if err != nil {
		t.Fatal(err)
	}
	user.Close()
	result, err := machine.ProxyReadContext(context.Background(), ldap.NewSearchRequest("DC=example,DC=test", ldap.ScopeWholeSubtree,
		ldap.NeverDerefAliases, 1, 1, false, "(cn=machine)", []string{"cn"}, nil))
	if err != nil || len(result.Entries) != 1 || !machine.ProxyReadReady() || machineBinds.Load() != 1 || userBinds.Load() != 1 {
		t.Fatal("user authentication consumed the machine session", result, err, machineBinds.Load(), userBinds.Load())
	}
}
