package sssdquery

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/otuschhoff/adbind/internal/querytest"
	"github.com/otuschhoff/adbind/pkg/identityquery"
	"github.com/otuschhoff/adbind/pkg/netgroup"
	"github.com/otuschhoff/adbind/pkg/netutil"
)

func netgroupResponder(t *testing.T, provider func(context.Context, string) ([]netgroup.Triple, error)) *Responder {
	t.Helper()
	_, backend := querytest.New(t)
	service, err := identityquery.New([]identityquery.Scope{{
		DNSName: "example.test", Aliases: []string{"EXAMPLE"}, Netgroups: provider,
		Open: func(context.Context) (identityquery.Backend, func() error) {
			return backend, func() error { return nil }
		},
	}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(service.Retire)
	responder, err := NewWithOptions("debian12-amd64", querytest.Borrow(service), netutil.Limits{}, Options{Netgroups: true})
	if err != nil {
		t.Fatal(err)
	}
	return responder
}

func TestNetgroupWireFoundMarkerEmptyAndAbsent(t *testing.T) {
	responder := netgroupResponder(t, func(_ context.Context, name string) ([]netgroup.Triple, error) {
		switch name {
		case "root":
			return []netgroup.Triple{{}, {Host: "-", User: "*", Domain: "EXAMPLE"}}, nil
		case "empty":
			return nil, nil
		default:
			return nil, netgroup.ErrNotFound
		}
	})
	for name, want := range map[string][]byte{
		"root":  bytes.Join([][]byte{word(3), word(0), word(1), {0, 0, 0}, word(1), text("-"), text("*"), text("EXAMPLE")}, nil),
		"empty": append(word(1), word(0)...), "absent": make([]byte, 8),
	} {
		reply, err := response(t, responder, 0x61, text(name))
		if err != nil && identityquery.CodeOf(err) != identityquery.NotFound || !bytes.Equal(reply[16:], want) ||
			binary.LittleEndian.Uint32(reply[8:]) != 0 {
			t.Fatal("incorrect netgroup snapshot shape", name, reply, err)
		}
	}
	for _, command := range []uint32{0x62, 0x63} {
		if _, err := response(t, responder, command, nil); identityquery.CodeOf(err) != identityquery.Unsupported {
			t.Fatal("unused wire iteration command invented", command, err)
		}
	}
}

func TestNetgroupWireCapacityAndDisabledCapability(t *testing.T) {
	responder := netgroupResponder(t, func(context.Context, string) ([]netgroup.Triple, error) {
		result := make([]netgroup.Triple, 2000)
		for i := range result {
			result[i].Host = fmt.Sprintf("%s%d", strings.Repeat("x", 64), i)
		}
		return result, nil
	})
	reply, err := response(t, responder, 0x61, text("large"))
	if identityquery.CodeOf(err) != identityquery.TooLarge || len(reply) != 16 {
		t.Fatal("large result truncated or returned partial data", len(reply), err)
	}
	service, _ := querytest.New(t)
	disabled, err := NewWithEnumeration("debian12-amd64", querytest.Borrow(service), netutil.Limits{}, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := response(t, disabled, 0x61, text("root")); identityquery.CodeOf(err) != identityquery.Unsupported {
		t.Fatal("default endpoint enabled a provider", err)
	}
	for _, enabled := range []bool{false, true} {
		capabilities, err := OptionsCapabilities("debian12-amd64", Options{Netgroups: enabled})
		if err != nil || slices.Contains(capabilities, "SETNETGRENT") != enabled ||
			slices.Contains(capabilities, "GETNETGRENT") || slices.Contains(capabilities, "ENDNETGRENT") {
			t.Fatal("capabilities disagree with active client API", capabilities, err)
		}
	}
	for _, budget := range []int64{EnumerationConnectionBytes - 1, EnumerationConnectionBytes} {
		r, err := NewWithOptions("debian12-amd64", querytest.Borrow(service), netutil.Limits{MaxBytes: budget}, Options{Netgroups: true})
		if (err == nil) != (budget == EnumerationConnectionBytes) || err == nil && r.ConnectionReservation() != EnumerationConnectionBytes {
			t.Fatal("netgroup responder reservation boundary incorrect", budget, err)
		}
	}
	combined := EnumerationConnectionBytes + netutil.FramedQueryNetgroupWorkingBytes
	for _, budget := range []int64{combined - 1, combined} {
		r, err := NewWithOptions("debian12-amd64", querytest.Borrow(service), netutil.Limits{MaxBytes: budget},
			Options{Enumeration: true, Netgroups: true})
		if (err == nil) != (budget == combined) || err == nil && r.ConnectionReservation() != combined {
			t.Fatal("combined snapshot admission did not reserve live cursors and census scratch", budget, err)
		}
	}
}
