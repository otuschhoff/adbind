package sssdquery

import (
	"bytes"
	"context"
	"encoding/binary"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/otuschhoff/adbind/internal/querytest"
	"github.com/otuschhoff/adbind/pkg/identityquery"
	"github.com/otuschhoff/adbind/pkg/netutil"
	"github.com/otuschhoff/adbind/pkg/nssdb"
)

func databaseResponder(t *testing.T) *Responder {
	t.Helper()
	service, err := identityquery.New([]identityquery.Scope{{
		DNSName: "example.test", Aliases: []string{"EXAMPLE"},
		Services: func(context.Context) ([]nssdb.Service, error) {
			return []nssdb.Service{{Name: "svc", Aliases: []string{"alias"}, Port: 443, Protocol: "tcp"}}, nil
		},
		Hosts: func(context.Context) ([]nssdb.Host, error) {
			return []nssdb.Host{{Name: "host", Addresses: []netip.Addr{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("2001:db8::1")}}}, nil
		},
		Networks: func(context.Context) ([]nssdb.Network, error) {
			return []nssdb.Network{{Name: "net", Address: netip.MustParseAddr("0.0.0.127")}}, nil
		},
		DatabaseCheckpoint: func(context.Context) (func(context.Context) error, error) {
			return func(context.Context) error { return nil }, nil
		},
		Open: func(context.Context) (identityquery.Backend, func() error) {
			t.Error("database opened POSIX backend")
			return nil, nil
		},
	}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(service.Retire)
	responder, err := NewWithOptions("debian12-amd64", querytest.Borrow(service), netutil.Limits{}, Options{Services: true, Hosts: true, Networks: true})
	if err != nil {
		t.Fatal(err)
	}
	return responder
}

func TestDatabaseWireShapesAndQualifierRouting(t *testing.T) {
	r := databaseResponder(t)
	port := make([]byte, 8)
	binary.BigEndian.PutUint16(port, 443)
	ip4 := append(append(word(inetFamily), word(4)...), 192, 0, 2, 1)
	ip6 := append(append(word(inet6Family), word(16)...), netip.MustParseAddr("2001:db8::1").AsSlice()...)
	network := append(append(word(inetFamily), word(4)...), 0, 0, 0, 127)
	for _, request := range []struct {
		command uint32
		body    []byte
	}{
		{0xa1, []byte("svc\x00tcp\x00")},
		{0xa1, []byte("alias@EXAMPLE\x00\x00")},
		{0xa2, append(port, []byte("tcp\x00")...)},
		{0x52, []byte("EXAMPLE\\host\x00")},
		{0x53, ip4},
		{0x53, ip6},
		{0x71, []byte("net@example.test\x00")},
		{0x72, network},
	} {
		reply, err := response(t, r, request.command, request.body)
		if err != nil || binary.LittleEndian.Uint32(reply[8:]) != 0 || binary.LittleEndian.Uint32(reply[16:]) != 1 {
			t.Fatal(request, reply, err)
		}
		if request.command == 0xa1 || request.command == 0xa2 {
			if !bytes.Equal(reply[24:28], []byte{1, 187, 0, 0}) {
				t.Fatal("service port not network-order uint16 inside native word", reply)
			}
		}
	}
	for _, command := range []uint32{0xa1, 0x52, 0x71} {
		body := text("absent")
		if command == 0xa1 {
			body = append(body, 0)
		}
		reply, err := response(t, r, command, body)
		if identityquery.CodeOf(err) != identityquery.NotFound || len(reply) != 24 || binary.LittleEndian.Uint32(reply[8:]) != 0 {
			t.Fatal("absence not successful zero count", reply, err)
		}
	}
}

func TestDatabaseWireRejectsMalformedOrInactiveOperations(t *testing.T) {
	r := databaseResponder(t)
	badPort := make([]byte, 9)
	badPort[2] = 1
	for _, request := range []struct {
		command uint32
		body    []byte
	}{
		{0xa1, []byte("svc\x00")},
		{0xa1, []byte("svc\x00tcp\x00extra")},
		{0xa1, []byte("svc\x00bad/proto\x00")},
		{0xa2, badPort},
		{0x53, append(word(inetFamily), word(16)...)},
		{0x53, append(append(word(inetFamily), word(4)...), 1, 2, 3)},
		{0x72, append(append(word(inet6Family), word(16)...), make([]byte, 16)...)},
		{0xa4, word(0)},
		{0x54, word(1)},
		{0x75, word(1)},
		{0x71, []byte("bad\x00extra")},
		{0x52, []byte("host")},
	} {
		reply, err := response(t, r, request.command, request.body)
		if identityquery.CodeOf(err) != identityquery.InvalidRequest || len(reply) != 16 || binary.LittleEndian.Uint32(reply[8:]) != errAgain {
			t.Fatal("malformed request returned data/negative success", request, reply, err)
		}
	}
	if _, err := response(t, r, 0x51, text("host")); identityquery.CodeOf(err) != identityquery.Unsupported {
		t.Fatal("inactive host request invented", err)
	}
}

func TestDatabaseFlagsReservationsAndWholeRecordCapacity(t *testing.T) {
	service, _ := querytest.New(t)
	for _, options := range []Options{{Services: true}, {Hosts: true}, {Networks: true}, {Enumeration: true, Netgroups: true, Services: true, Hosts: true, Networks: true}} {
		expected := ConnectionBytes
		if options.Enumeration {
			expected = EnumerationConnectionBytes
		}
		if options.Netgroups {
			expected += netutil.FramedQueryNetgroupWorkingBytes
		}
		for _, enabled := range []bool{options.Services, options.Hosts, options.Networks} {
			if enabled {
				expected += netutil.FramedQueryDatabaseWorkingBytes
			}
		}
		for _, budget := range []int64{expected - 1, expected} {
			responder, err := NewWithOptions("debian12-amd64", querytest.Borrow(service), netutil.Limits{MaxBytes: budget}, options)
			if (err == nil) != (budget == expected) || err == nil && responder.ConnectionReservation() != expected {
				t.Fatal(options, budget, err)
			}
		}
		capabilities, err := OptionsCapabilities("debian12-amd64", options)
		if err != nil || slices.Contains(capabilities, "GETSERVBYNAME") != options.Services || slices.Contains(capabilities, "GETHOSTBYNAME2") != options.Hosts ||
			slices.Contains(capabilities, "GETNETBYNAME") != options.Networks || slices.Contains(capabilities, "GETHOSTBYNAME") {
			t.Fatal(options, capabilities, err)
		}
	}
	disabled, err := NewWithOptions("debian12-amd64", func(context.Context, func(context.Context, *identityquery.Service) error) error {
		t.Error("disabled database borrowed a generation")
		return nil
	}, netutil.Limits{}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	for _, command := range []uint32{0xa1, 0x52, 0x71, 0xa3, 0x54, 0x73} {
		reply, responseErr := response(t, disabled, command, nil)
		if identityquery.CodeOf(responseErr) != identityquery.Unsupported || len(reply) != 16 || binary.LittleEndian.Uint32(reply[8:]) != errAgain {
			t.Fatal(reply, responseErr)
		}
	}
	r := databaseResponder(t)
	record := nssdb.Host{Name: "large", Addresses: []netip.Addr{netip.MustParseAddr("192.0.2.1")}}
	for i := range 150 {
		record.Aliases = append(record.Aliases, strings.Repeat("x", 1000)+strings.Repeat("y", i%20)+string(rune('A'+i/20))+string(rune('A'+i%20)))
	}
	source, err := identityquery.New([]identityquery.Scope{{
		DNSName: "example.test", Hosts: func(context.Context) ([]nssdb.Host, error) { return []nssdb.Host{record}, nil },
		Open: func(context.Context) (identityquery.Backend, func() error) { return nil, nil },
	}})
	if err != nil {
		t.Fatal(err)
	}
	defer source.Retire()
	r.borrow = querytest.Borrow(source)
	reply, err := response(t, r, 0x52, text("large"))
	if identityquery.CodeOf(err) != identityquery.TooLarge || len(reply) != 16 || binary.LittleEndian.Uint32(reply[8:]) != errAgain {
		t.Fatal("large record truncated", len(reply), err)
	}
}
