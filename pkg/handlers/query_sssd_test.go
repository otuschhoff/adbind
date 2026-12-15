package handlers

import (
	"bytes"
	"context"
	"encoding/binary"
	"testing"

	"github.com/otuschhoff/adbind/pkg/config"
	"github.com/otuschhoff/adbind/pkg/identityquery"
	"github.com/otuschhoff/adbind/pkg/ldapcache"
	"github.com/otuschhoff/adbind/pkg/netutil"
	"github.com/otuschhoff/adbind/pkg/protocol"
	"github.com/otuschhoff/adbind/pkg/sssdquery"
	"github.com/otuschhoff/ldap/v3"
)

func TestProductionSSSDQueriesUseClosedOriginalProjection(t *testing.T) {
	h := productionQueryHandler(t)
	entry := ldap.NewEntry("CN=alice,DC=example,DC=test", map[string][]string{
		"objectClass": {"user"}, "sAMAccountName": {"alice"}, "uidNumber": {"1001"}, "gidNumber": {"2001"},
		"objectSid": {"S-1-5-21-5-7-6-1001"}, "displayName": {"private-display-value"},
		"unicodePwd": {"private-password-value"}, "nTSecurityDescriptor": {"private-security-value"},
	})
	if err := (ldapcache.Writer{State: h.domainObj.LDAPCacheState()}).SaveProjectedEntry("dc.example.test", entry, []string{"*"}); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{}
	cfg.Domain.DNSDomain = "example.test"
	cfg.Domain.NetbiosName = "EXAMPLE"
	service, err := NewDomainIdentityQueries(nil, h.domainObj, cfg)
	if err != nil {
		t.Fatal(err)
	}
	responder, err := sssdquery.New("debian12-amd64", func(ctx context.Context, read func(context.Context, *identityquery.Service) error) error {
		return read(ctx, service)
	}, netutil.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		command uint32
		name    string
		want    []byte
	}{
		{0x115, "EXAMPLE\\alice", []byte("originalDN\x00CN=alice,DC=example,DC=test\x00objectSIDString\x00S-1-5-21-5-7-6-1001\x00")},
		{0x11b, "extra@example.test", []byte("originalDN\x00CN=extra,DC=example,DC=test\x00objectSIDString\x00S-1-5-21-5-7-6-2002\x00")},
	} {
		reply, err := responder.Respond(t.Context(), &protocol.SSSDRequest{Command: test.command, Body: append([]byte(test.name), 0)})
		if err != nil || len(reply) < 28 || binary.LittleEndian.Uint32(reply[8:]) != 0 ||
			binary.LittleEndian.Uint32(reply[16:]) != 1 || !bytes.Equal(reply[28:], test.want) ||
			bytes.Contains(reply, []byte("private-")) {
			t.Fatalf("production original projection leaked/dropped data: %x %v", reply, err)
		}
	}
}
