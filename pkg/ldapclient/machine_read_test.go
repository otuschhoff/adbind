package ldapclient

import (
	"sync/atomic"
	"testing"

	ber "github.com/go-asn1-ber/asn1-ber"

	"github.com/otuschhoff/adbind/internal/ldaptest"
	"github.com/otuschhoff/ldap/v3"
)

func TestMachineReadRejectsUnboundedAndAnonymousSessions(t *testing.T) {
	request := ldap.NewSearchRequest("OU=Maps,DC=example,DC=test", ldap.ScopeBaseObject, ldap.NeverDerefAliases, 1, 0, false, "(objectClass=*)", []string{"objectClass"}, nil)
	for _, client := range []*ADClient{nil, {}} {
		if result, err := client.MachineReadContext(t.Context(), request); result != nil || !ldap.IsErrorWithCode(err, ldap.LDAPResultUnavailable) {
			t.Fatal("unprotected session provided a machine read", err)
		}
	}
	var searches atomic.Int32
	server := ldaptest.Start(nil, t, "dc.example.test", func(packet *ber.Packet) []byte {
		if packet.Children[1].Tag == ldap.ApplicationBindRequest {
			return ldaptest.Result(packet, ldap.ApplicationBindResponse, 0)
		}
		searches.Add(1)
		return ldaptest.Search(packet)
	})
	client, err := NewADClientContext(t.Context(), nil, Config{
		Server: server.URL, Dialer: server,
		Trust: server.Trust, Isolated: true, ProxySearch: true, AllowAnonymousRootBind: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if result, err := client.MachineReadContext(t.Context(), request); result != nil || !ldap.IsErrorWithCode(err, ldap.LDAPResultUnavailable) ||
		client.ProxyReadReady() || searches.Load() != 0 {
		t.Fatal("anonymous root override became positively authenticated machine authority", err)
	}
}
