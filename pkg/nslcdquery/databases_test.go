package nslcdquery

import (
	"bytes"
	"context"
	"errors"
	"net/netip"
	"testing"

	"github.com/otuschhoff/adbind/internal/querytest"
	"github.com/otuschhoff/adbind/pkg/identityquery"
	"github.com/otuschhoff/adbind/pkg/netgroup"
	"github.com/otuschhoff/adbind/pkg/netutil"
	"github.com/otuschhoff/adbind/pkg/nssdb"
	"github.com/otuschhoff/adbind/pkg/protocol"
)

func databaseFixture(t *testing.T) (*Responder, *identityquery.Service, *error) {
	t.Helper()
	var failure error
	service, err := identityquery.New([]identityquery.Scope{{
		DNSName: "example.test", Aliases: []string{"EXAMPLE"},
		Services: func(context.Context) ([]nssdb.Service, error) {
			return []nssdb.Service{{Name: "https", Aliases: []string{"secure"}, Port: 443, Protocol: "tcp"}}, failure
		},
		Hosts: func(context.Context) ([]nssdb.Host, error) {
			return []nssdb.Host{{Name: "host", Aliases: []string{"alias"}, Addresses: []netip.Addr{
				netip.MustParseAddr("192.0.2.10"), netip.MustParseAddr("2001:db8::10"),
			}}}, failure
		},
		Networks: func(context.Context) ([]nssdb.Network, error) {
			return []nssdb.Network{{Name: "net", Aliases: []string{"netalias"}, Address: netip.MustParseAddr("192.0.2.0")}}, failure
		},
		Netgroups: func(_ context.Context, name string) ([]netgroup.Triple, error) {
			if failure != nil {
				return nil, failure
			}
			switch name {
			case "wild":
				return []netgroup.Triple{{}, {Host: "-", User: "*", Domain: "EXAMPLE"}}, nil
			case "empty":
				return nil, nil
			default:
				return nil, netgroup.ErrNotFound
			}
		},
		DatabaseCheckpoint: func(context.Context) (func(context.Context) error, error) {
			return func(context.Context) error { return failure }, nil
		},
		Open: func(context.Context) (identityquery.Backend, func() error) {
			t.Error("optional nslcd database opened a POSIX backend")
			return nil, nil
		},
	}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(service.Retire)
	r, err := NewWithOptions("debian12-amd64", querytest.Borrow(service), netutil.Limits{}, Options{
		Enumeration: true, Netgroups: true, Services: true, Hosts: true, Networks: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	return r, service, &failure
}

func TestNSLCDExactOptionalProjectionAndEnumeration(t *testing.T) {
	r, _, failure := databaseFixture(t)
	address := func(ip string) []byte {
		a := netip.MustParseAddr(ip)
		family := uint32(10)
		if a.Is4() {
			family = 2
		}
		return bytes.Join([][]byte{word(family), word(querytest.WireSize32(t, len(a.AsSlice()), 0)), a.AsSlice()}, nil)
	}
	host := bytes.Join([][]byte{word(1), text(t, "host"), word(1), text(t, "alias"), word(2), address("192.0.2.10"), address("2001:db8::10")}, nil)
	network := bytes.Join([][]byte{word(1), text(t, "net"), word(1), text(t, "netalias"), word(1), address("192.0.2.0")}, nil)
	service := bytes.Join([][]byte{word(1), text(t, "https"), word(1), text(t, "secure"), word(443), text(t, "tcp")}, nil)
	for _, query := range []struct {
		request protocol.NSLCDRequest
		record  []byte
	}{
		{protocol.NSLCDRequest{Action: 0x50001, Name: "EXAMPLE\\alias"}, host},
		{protocol.NSLCDRequest{Action: 0x50002, Address: netip.MustParseAddr("192.0.2.10")}, host},
		{protocol.NSLCDRequest{Action: 0x50002, Address: netip.MustParseAddr("2001:db8::10")}, host},
		{protocol.NSLCDRequest{Action: 0x50008}, host},
		{protocol.NSLCDRequest{Action: 0x70001, Name: "netalias@example.test"}, network},
		{protocol.NSLCDRequest{Action: 0x70002, Address: netip.MustParseAddr("192.0.2.0")}, network},
		{protocol.NSLCDRequest{Action: 0x70008}, network},
		{protocol.NSLCDRequest{Action: 0xb0001, Name: "secure", Protocol: "tcp"}, service},
		{protocol.NSLCDRequest{Action: 0xb0002, ID: 443}, service},
		{protocol.NSLCDRequest{Action: 0xb0008}, service},
	} {
		reply, err := r.Respond(context.Background(), &query.request)
		expected := requestBytes(query.request.Action, append(bytes.Clone(query.record), word(2)...))
		if err != nil || !bytes.Equal(reply, expected) {
			t.Fatalf("%#v reply=%x expected=%x err=%v", query.request, reply, expected, err)
		}
		*failure = errors.New("authoritative source unavailable")
		if reply, err := r.Respond(context.Background(), &query.request); reply != nil || err == nil {
			t.Fatal("database failure became complete absence/enumeration", query.request, reply, err)
		}
		*failure = nil
	}
	for _, action := range []uint32{0x50001, 0x70001, 0xb0001} {
		reply, err := r.Respond(context.Background(), &protocol.NSLCDRequest{Action: action, Name: "missing"})
		if identityquery.CodeOf(err) != identityquery.NotFound || !bytes.Equal(reply, requestBytes(action, word(2))) {
			t.Fatal("absence not END", reply, err)
		}
	}
	if usage := identityquery.EnumerationUsage(); usage.Leases != 0 || usage.Bytes != 0 {
		t.Fatal("database preflight leaked enumeration", usage)
	}
}

func TestNSLCDNetgroupInnerEndWildcardsAndFailure(t *testing.T) {
	r, service, _ := databaseFixture(t)
	for _, name := range []string{"wild", "empty", "missing"} {
		reply, err := r.Respond(context.Background(), &protocol.NSLCDRequest{Action: 0x60001, Name: name})
		expected := requestBytes(0x60001, nil)
		if name != "missing" {
			expected = append(expected, word(1)...)
			expected = append(expected, text(t, name)...)
			if name == "wild" {
				for _, part := range [][]byte{word(2), text(t, ""), text(t, ""), text(t, ""), word(2), text(t, "-"), text(t, "*"), text(t, "EXAMPLE")} {
					expected = append(expected, part...)
				}
			}
			expected = append(expected, word(3)...)
		}
		expected = append(expected, word(2)...)
		if err != nil && identityquery.CodeOf(err) != identityquery.NotFound || !bytes.Equal(reply, expected) {
			t.Fatalf("inner/outer END or wildcard lost for %s: %x expected=%x err=%v", name, reply, expected, err)
		}
	}
	service.Retire()
	if reply, err := r.Respond(context.Background(), &protocol.NSLCDRequest{Action: 0x60001, Name: "missing"}); reply != nil || identityquery.CodeOf(err) != identityquery.Busy {
		t.Fatal("retired generation manufactured absence", reply, err)
	}
}
