package sssdquery

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/otuschhoff/adbind/internal/querytest"
	"github.com/otuschhoff/adbind/pkg/identityquery"
	"github.com/otuschhoff/adbind/pkg/netutil"
	"github.com/otuschhoff/adbind/pkg/protocol"
	"github.com/otuschhoff/adbind/pkg/subidranges"
)

func subIDFixture(t *testing.T) *identityquery.Service {
	t.Helper()
	base, backend := querytest.New(t)
	t.Cleanup(base.Retire)
	service, err := identityquery.New([]identityquery.Scope{{
		DNSName: "example.test", Aliases: []string{"EXAMPLE"},
		SubIDs: func(context.Context) ([]subidranges.Record, error) {
			return []subidranges.Record{{
				OwnerDN: "CN=alice,DC=example,DC=test",
				UID:     subidranges.Range{Start: 2147483648, Count: 65536}, GID: subidranges.Range{Start: 3000000000, Count: 32768},
			}}, nil
		},
		DatabaseCheckpoint: func(context.Context) (func(context.Context) error, error) {
			return func(context.Context) error { return nil }, nil
		},
		Open: func(ctx context.Context) (identityquery.Backend, func() error) {
			scoped := *backend
			scoped.Context = ctx
			return &scoped, func() error { return nil }
		},
	}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(service.Retire)
	return service
}

func TestSubIDExactWireAndFrozenProfileGate(t *testing.T) {
	service := subIDFixture(t)
	for _, profile := range protocol.SSSDProfiles() {
		options := Options{SubIDs: true}
		r, err := NewWithOptions(profile.ID(), querytest.Borrow(service), netutil.Limits{}, options)
		capabilities, capErr := OptionsCapabilities(profile.ID(), options)
		if profile.ID() == "ubuntu2204-amd64" {
			if err == nil || capErr == nil || r != nil || capabilities != nil {
				t.Fatal("unqualified profile advertised subIDs", profile.ID())
			}
			continue
		}
		if err != nil || capErr != nil || !slices.Contains(capabilities, "GET_SUBID_RANGES") ||
			r.ConnectionReservation() != ConnectionBytes+netutil.FramedQuerySubIDWorkingBytes {
			t.Fatal(profile.ID(), err, capErr, capabilities)
		}
		for _, name := range []string{"alice", "EXAMPLE\\alice", "alice@example.test"} {
			reply, err := response(t, r, 0x130, text(name))
			want := []byte{}
			for _, value := range []uint32{40, 0x130, 0, 0, 1, 1, 2147483648, 65536, 3000000000, 32768} {
				want = binary.LittleEndian.AppendUint32(want, value)
			}
			if err != nil || !bytes.Equal(reply, want) {
				t.Fatal("native struct leaked onto wire", profile.ID(), reply, err)
			}
		}
		for _, name := range []string{"bob", "missing", "primary"} {
			reply, err := response(t, r, 0x130, text(name))
			if identityquery.CodeOf(err) != identityquery.NotFound || len(reply) != 24 ||
				binary.LittleEndian.Uint32(reply[8:]) != 0 || !bytes.Equal(reply[16:], make([]byte, 8)) {
				t.Fatal("absence was not original zero-pair success", name, reply, err)
			}
		}
		for _, command := range []uint32{0x116, 0x117, 0xc1, 0xb1} {
			reply, err := response(t, r, command, text("alice"))
			if identityquery.CodeOf(err) != identityquery.Unsupported || len(reply) != 16 {
				t.Fatal("subIDs enabled another optional family", command, reply, err)
			}
		}
	}
}

func TestSubIDDefaultDenyAndMalformedNamesNeverBorrow(t *testing.T) {
	var calls atomic.Int32
	borrow := func(context.Context, func(context.Context, *identityquery.Service) error) error {
		calls.Add(1)
		return errors.New("unexpected backend")
	}
	for _, enabled := range []bool{false, true} {
		r, err := NewWithOptions("debian12-amd64", borrow, netutil.Limits{}, Options{SubIDs: enabled})
		if err != nil {
			t.Fatal(err)
		}
		bodies := [][]byte{nil, {0}, []byte("alice"), {'a', 0, 'b', 0}, {0xff, 0}, text(strings.Repeat("x", 257)), text(" alice"), text("alice "), text("a\n")}
		if !enabled {
			bodies = append(bodies, text("alice"))
		}
		for _, body := range bodies {
			reply, err := response(t, r, 0x130, body)
			want := identityquery.Unsupported
			if enabled {
				want = identityquery.InvalidRequest
			}
			if identityquery.CodeOf(err) != want || len(reply) != 16 {
				t.Fatal(enabled, body, reply, err)
			}
		}
	}
	if calls.Load() != 0 {
		t.Fatal("refused request borrowed a generation", calls.Load())
	}
	reservation := ConnectionBytes + netutil.FramedQuerySubIDWorkingBytes
	if _, err := NewWithOptions("debian12-amd64", borrow, netutil.Limits{MaxBytes: reservation - 1}, Options{SubIDs: true}); err == nil {
		t.Fatal("underaccounted inventory reservation")
	}
}

func TestSubIDTransportFailureEnvelopes(t *testing.T) {
	for _, test := range []struct {
		name   string
		borrow identityquery.Borrow
		want   uint32
	}{
		{"no-callback", func(context.Context, func(context.Context, *identityquery.Service) error) error { return nil }, errIO},
		{"nil-service", querytest.Borrow(nil), errIO},
		{"outage", func(context.Context, func(context.Context, *identityquery.Service) error) error {
			return errors.New("private backend details")
		}, errIO},
		{"busy", func(context.Context, func(context.Context, *identityquery.Service) error) error {
			return &identityquery.Error{Code: identityquery.Busy}
		}, errAgain},
		{"denied", func(context.Context, func(context.Context, *identityquery.Service) error) error {
			return &identityquery.Error{Code: identityquery.Denied}
		}, errAccess},
		{"too-large", func(context.Context, func(context.Context, *identityquery.Service) error) error {
			return &identityquery.Error{Code: identityquery.TooLarge}
		}, errMessageSize},
	} {
		t.Run(test.name, func(t *testing.T) {
			r, err := NewWithOptions("debian12-amd64", test.borrow, netutil.Limits{}, Options{SubIDs: true})
			if err != nil {
				t.Fatal(err)
			}
			reply, err := response(t, r, 0x130, text("alice"))
			if err == nil || len(reply) != 16 || binary.LittleEndian.Uint32(reply[8:]) != test.want {
				t.Fatal("failure became range/absence or disclosed details", reply, err)
			}
		})
	}
}

func FuzzSubIDRequest(f *testing.F) {
	f.Add([]byte("alice\x00"))
	f.Add([]byte{0xff, 0})
	f.Add([]byte{'a', 0, 'b', 0})
	f.Fuzz(func(t *testing.T, body []byte) {
		r := &Responder{subIDs: true}
		query, err := r.parseSubID(body)
		if err == nil && (query.command != "GET_SUBID_RANGES" || len(query.name) == 0 || len(query.name) > subidranges.MaxName || len(body) != len(query.name)+1) {
			t.Fatal("invalid successful parser shape", query)
		}
	})
}
