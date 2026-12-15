package ldaptransport_test

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"

	"github.com/otuschhoff/adbind/internal/ldaptest"
	"github.com/otuschhoff/adbind/pkg/ldaptransport"
	"github.com/otuschhoff/ldap/v3"
)

type recordingDialer struct {
	fixture *ldaptest.Server
	socket  net.Conn
	address string
}

func (d *recordingDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	raw, err := d.fixture.DialContext(ctx, network, address)
	d.address, d.socket = address, raw
	return raw, err
}

func TestProtectedSocketHandoffAndFrameProfiles(t *testing.T) {
	t.Parallel()
	for _, mode := range []struct {
		name           string
		administrative bool
	}{
		{name: "proxy"},
		{name: "administrative", administrative: true},
	} {
		t.Run(mode.name, func(t *testing.T) {
			t.Parallel()
			const host = "dc.example.test"
			fixture := ldaptest.StartLDAPS(t, host, func(request *ber.Packet) ([][]byte, error) {
				if request.Children[1].Tag == ldap.ApplicationModifyRequest {
					return [][]byte{ldaptest.Result(request, ldap.ApplicationModifyResponse, ldap.LDAPResultSuccess)}, nil
				}
				return [][]byte{ldaptest.Search(request)}, nil
			})
			trust, err := fixture.Trust.TLSConfig(host)
			if err != nil {
				t.Fatal(err)
			}
			dialer := &recordingDialer{fixture: fixture}
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			var conn *ldap.Conn
			var raw net.Conn
			if mode.administrative {
				conn, raw, err = ldaptransport.DialAdministrative(ctx, "ldaps://"+host, trust, dialer)
			} else {
				conn, raw, err = ldaptransport.DialProxy(ctx, "ldaps://"+host, trust, dialer, func(c net.Conn) net.Conn {
					return &struct{ net.Conn }{Conn: c}
				})
			}
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = conn.Close() }()
			cancel()
			if raw != dialer.socket || raw.RemoteAddr().String() != fixture.Address || dialer.address != host+":636" {
				t.Fatalf("socket provenance: raw=%v dial address=%q physical=%q", raw, dialer.address, fixture.Address)
			}
			search := &ldap.SearchRequest{
				BaseDN: "DC=example,DC=test",
				Scope:  ldap.ScopeBaseObject,
				Filter: "(objectClass=*)",
			}
			if _, err := conn.Search(search); err != nil {
				t.Fatalf("search after setup context canceled: %v", err)
			}
			modify := ldap.NewModifyRequest("CN=fixture,DC=example,DC=test", nil)
			modify.Replace("description", []string{"offline fixture"})
			if err := conn.Modify(modify); (err == nil) != mode.administrative {
				t.Fatalf("modify response under %s framing: %v", mode.name, err)
			}
			if err := conn.Close(); err != nil {
				t.Fatal(err)
			}
			if err := raw.SetDeadline(time.Time{}); !errors.Is(err, net.ErrClosed) {
				t.Fatalf("physical socket after closing LDAP owner: %v", err)
			}
		})
	}
}
