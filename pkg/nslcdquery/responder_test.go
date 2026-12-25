package nslcdquery

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/internal/querytest"
	"github.com/otuschhoff/adbind/pkg/identityquery"
	"github.com/otuschhoff/adbind/pkg/ldapattr"
	"github.com/otuschhoff/adbind/pkg/netutil"
	"github.com/otuschhoff/adbind/pkg/nssdb"
	"github.com/otuschhoff/adbind/pkg/protocol"
)

func fixture(t testing.TB, options Options) (*Responder, *querytest.Backend) {
	t.Helper()
	service, backend := querytest.New(t)
	t.Cleanup(service.Retire)
	r, err := NewWithOptions("debian12-amd64", func(ctx context.Context, f func(context.Context, *identityquery.Service) error) error {
		return f(ctx, service)
	}, netutil.Limits{}, options)
	if err != nil {
		t.Fatal(err)
	}
	return r, backend
}

func word(value uint32) []byte {
	var data [4]byte
	binary.BigEndian.PutUint32(data[:], value)
	return data[:]
}

func text(t testing.TB, value string) []byte {
	return append(word(querytest.WireSize32(t, len(value), 0)), value...)
}

func requestBytes(action uint32, body []byte) []byte {
	return append(append(word(2), word(action)...), body...)
}

func userRecord(t testing.TB) []byte {
	var result []byte
	for _, part := range [][]byte{
		word(1), text(t, "alice@example.test"), text(t, "*"), word(20001), word(21001),
		text(t, "Alice Example"), text(t, "/home/alice"), text(t, "/bin/bash"),
	} {
		result = append(result, part...)
	}
	return result
}

func TestNSLCDExactCoreProjectionAndAbsence(t *testing.T) {
	r, backend := fixture(t, Options{})
	for _, query := range []*protocol.NSLCDRequest{
		{Action: 0x80001, Name: "alice"},
		{Action: 0x80002, ID: 20001},
		{Action: 0x80001, Name: "EXAMPLE\\alice"},
		{Action: 0x80001, Name: "alice@example.test"},
	} {
		reply, err := r.Respond(context.Background(), query)
		expected := append(requestBytes(query.Action, userRecord(t)), word(2)...)
		if err != nil || !bytes.Equal(reply, expected) {
			t.Fatalf("%#v reply=%x expected=%x err=%v", query, reply, expected, err)
		}
	}
	group, err := r.Respond(context.Background(), &protocol.NSLCDRequest{Action: 0x40002, ID: 21002})
	var record []byte
	for _, part := range [][]byte{
		word(1), text(t, "extra@example.test"), text(t, "*"), word(21002), word(2),
		text(t, "alice@example.test"), text(t, "bob@example.test"), word(2),
	} {
		record = append(record, part...)
	}
	if err != nil || !bytes.Equal(group, requestBytes(0x40002, record)) {
		t.Fatalf("group %x err=%v", group, err)
	}
	membership, err := r.Respond(context.Background(), &protocol.NSLCDRequest{Action: 0x40006, Name: "alice"})
	var member []byte
	for _, part := range [][]byte{
		word(1), text(t, "primary@example.test"), text(t, "*"), word(21001), word(0),
		word(1), text(t, "extra@example.test"), text(t, "*"), word(21002), word(0), word(2),
	} {
		member = append(member, part...)
	}
	if err != nil || !bytes.Equal(membership, requestBytes(0x40006, member)) {
		t.Fatalf("membership was not minimal deduplicated records including directory primary: %x %v", membership, err)
	}
	for _, query := range []*protocol.NSLCDRequest{
		{Action: 0x80001, Name: "missing"},
		{Action: 0x80001, Name: "root"},
		{Action: 0x80002, ID: 25000},
		{Action: 0x40001, Name: "missing"},
		{Action: 0x40002, ID: 25000},
	} {
		reply, responseErr := r.Respond(context.Background(), query)
		if identityquery.CodeOf(responseErr) != identityquery.NotFound || !bytes.Equal(reply, requestBytes(query.Action, word(2))) {
			t.Fatal("absence was not explicit END", query, reply, responseErr)
		}
	}
	backend.Fail = errors.New("provider unavailable")
	reply, err := r.Respond(context.Background(), &protocol.NSLCDRequest{Action: 0x80001, Name: "alice"})
	if reply != nil || identityquery.CodeOf(err) != identityquery.Unavailable {
		t.Fatal("provider failure became valid END", reply, err)
	}
}

func TestNSLCDGatesBeforeBorrowAndTruthfulCapabilities(t *testing.T) {
	r, backend := fixture(t, Options{})
	for _, query := range []*protocol.NSLCDRequest{
		nil,
		{Action: 0x80001},
		{Action: 0x80001, Name: "a\x00"},
		{Action: 0x80002, Name: "alice", ID: 20001},
		{Action: 0x80008},
		{Action: 0x40008},
		{Action: 0x60001, Name: "ng"},
		{Action: 0x60008},
		{Action: 0x50001, Name: "host"},
		{Action: 0xb0002, ID: 65536},
		{Action: 0xc0001},
		{Action: 0xd0001},
		{Action: 0x10001},
		{Action: 0xffffffff},
	} {
		if reply, err := r.Respond(context.Background(), query); err == nil || reply != nil {
			t.Fatal("rejected action produced success", query, reply, err)
		}
	}
	if backend.Calls.Load() != 0 {
		t.Fatal("disabled/invalid/secret action touched provider")
	}
	caps, err := OptionsCapabilities("debian12-amd64", Options{})
	if err != nil || len(caps) != 5 {
		t.Fatal(caps, err)
	}
	for _, profile := range protocol.NSLCDProfiles() {
		caps, err := OptionsCapabilities(profile.ID(), Options{
			Enumeration: true, Netgroups: true, Services: true, Hosts: true, Networks: true,
		})
		if err != nil || len(caps) != 17 {
			t.Fatal(caps, err)
		}
	}
	for _, borrow := range []identityquery.Borrow{
		func(context.Context, func(context.Context, *identityquery.Service) error) error { return nil },
		func(context.Context, func(context.Context, *identityquery.Service) error) error {
			return queryError(identityquery.NotFound, "generation lookup is not a directory absence")
		},
		func(ctx context.Context, f func(context.Context, *identityquery.Service) error) error {
			return f(ctx, nil)
		},
	} {
		broken, err := New("debian12-amd64", borrow, netutil.Limits{})
		if err != nil {
			t.Fatal(err)
		}
		reply, err := broken.Respond(context.Background(), &protocol.NSLCDRequest{Action: 0x80001, Name: "alice"})
		if reply != nil || identityquery.CodeOf(err) != identityquery.Unavailable {
			t.Fatal("broken borrow manufactured empty success", reply, err)
		}
	}
	if _, err := New("auto", r.borrow, netutil.Limits{}); err == nil {
		t.Fatal("guessed profile accepted")
	}
	if _, err := New("debian12-amd64", nil, netutil.Limits{}); err == nil {
		t.Fatal("nil provider accepted")
	}
}

func TestNSLCDCompleteEnumerationAndBounds(t *testing.T) {
	r, backend := fixture(t, Options{Enumeration: true})
	for _, action := range []uint32{0x80008, 0x40008} {
		reply, err := r.Respond(context.Background(), &protocol.NSLCDRequest{Action: action})
		if err != nil || len(reply) <= 12 || binary.BigEndian.Uint32(reply[8:]) != 1 ||
			binary.BigEndian.Uint32(reply[len(reply)-4:]) != 2 {
			t.Fatal("complete enumeration failed", reply, err)
		}
		if usage := backend.EnumerationUsage(); usage.Leases != 0 || usage.Bytes != 0 {
			t.Fatal("preflight retained a detached lease", usage)
		}
	}
	backend.Users = nil
	reply, err := r.Respond(context.Background(), &protocol.NSLCDRequest{Action: 0x80008})
	if err != nil || !bytes.Equal(reply, requestBytes(0x80008, word(2))) {
		t.Fatal("complete empty inventory not END", reply, err)
	}
	r, backend = fixture(t, Options{Enumeration: true})
	backend.Users[1].Shell = strings.Repeat("x", protocol.NSLCDMaxString+1)
	reply, err = r.Respond(context.Background(), &protocol.NSLCDRequest{Action: 0x80008})
	if reply != nil || err == nil {
		t.Fatal("late invalid record published earlier valid records/END", reply, err)
	}
	var e encoder
	e.append(make([]byte, protocol.NSLCDMaxResponse))
	e.word(1)
	if identityquery.CodeOf(e.err) != identityquery.TooLarge {
		t.Fatal("aggregate stream budget not enforced", e.err)
	}
	for _, enumeration := range []bool{false, true} {
		options := Options{Enumeration: enumeration, Netgroups: true, Services: true, Hosts: true, Networks: true}
		reservation := int64(10 << 20)
		if enumeration {
			reservation += 2 << 20
		}
		for _, budget := range []int64{reservation - 1, reservation} {
			next, err := NewWithOptions("debian12-amd64", r.borrow, netutil.Limits{MaxBytes: budget}, options)
			if (err == nil) != (budget == reservation) || err == nil && next.ConnectionReservation() != reservation {
				t.Fatal("exact additive reservation mismatch", budget, err)
			}
		}
	}
}

func TestNSLCDMembershipDoesNotResolveUnrequestedGroupMembers(t *testing.T) {
	r, backend := fixture(t, Options{})
	backend.Groups[1].Members = []string{"unmapped-other-user"}
	reply, err := r.Respond(context.Background(), &protocol.NSLCDRequest{Action: 0x40006, Name: "alice"})
	if err != nil || len(reply) <= 12 {
		t.Fatal("membership resolved unrelated group member records", reply, err)
	}
	if reply, err := r.Respond(context.Background(), &protocol.NSLCDRequest{Action: 0x40002, ID: 21002}); reply != nil || err == nil {
		t.Fatal("full group lookup concealed invalid requested members", reply, err)
	}
}

func TestNSLCDAbsenceDoesNotBypassFinalBorrowFence(t *testing.T) {
	r, _ := fixture(t, Options{})
	borrow := r.borrow
	r.borrow = func(ctx context.Context, read func(context.Context, *identityquery.Service) error) error {
		if err := borrow(ctx, read); err != nil {
			return err
		}
		return errors.New("generation failed final publication fence")
	}
	for _, name := range []string{"alice", "missing"} {
		reply, err := r.Respond(context.Background(), &protocol.NSLCDRequest{Action: 0x80001, Name: name})
		if reply != nil || identityquery.CodeOf(err) != identityquery.Unavailable {
			t.Fatal("semantic absence bypassed final generation fence", name, reply, err)
		}
	}
}

func TestNSLCDInventoryNotFoundIsNotSuccessfulEOF(t *testing.T) {
	r, backend := fixture(t, Options{Enumeration: true})
	backend.Fail = ldapattr.ErrIdentityNotFound
	for _, action := range []uint32{0x80008, 0x40008} {
		reply, err := r.Respond(context.Background(), &protocol.NSLCDRequest{Action: action})
		if reply != nil || identityquery.CodeOf(err) != identityquery.Unavailable {
			t.Fatal("failed complete inventory became ordinary EOF", action, reply, err)
		}
	}
	backend.Fail = nil
	checks := 0
	service, err := identityquery.New([]identityquery.Scope{{
		DNSName: "example.test",
		Checkpoint: func(context.Context) (func(context.Context) error, error) {
			return func(ctx context.Context) error {
				checks++
				if checks > 1 {
					return ldapattr.ErrIdentityNotFound
				}
				return ctx.Err()
			}, nil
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
	r.borrow = querytest.Borrow(service)
	for _, action := range []uint32{0x80008, 0x40008} {
		checks = 0
		reply, err := r.Respond(context.Background(), &protocol.NSLCDRequest{Action: action})
		if reply != nil || identityquery.CodeOf(err) != identityquery.Unavailable {
			t.Fatal("disappearing enumeration checkpoint became ordinary EOF", action, reply, err)
		}
	}
}

func TestNSLCDServeOneRequestAndAbsenceNotFailure(t *testing.T) {
	r, _ := fixture(t, Options{})
	for _, name := range []string{"alice", "missing"} {
		server, client := net.Pipe()
		done := make(chan error, 1)
		go func() { done <- errors.Join(r.Serve(context.Background(), server), server.Close()) }()
		if err := client.SetDeadline(time.Now().Add(time.Second)); err != nil {
			t.Fatal(err)
		}
		if _, err := client.Write(requestBytes(0x80001, text(t, name))); err != nil {
			t.Fatal(err)
		}
		reply, err := io.ReadAll(client)
		if closeErr := client.Close(); closeErr != nil {
			t.Fatal(closeErr)
		}
		if err != nil || len(reply) < 12 || binary.BigEndian.Uint32(reply[len(reply)-4:]) != 2 {
			t.Fatal(reply, err)
		}
		if err := <-done; err != nil {
			t.Fatal("completed absence/response was logged as serve failure", err)
		}
	}
}

func TestNSLCDRequestDeadlineIncludesStalledWriter(t *testing.T) {
	r, _ := fixture(t, Options{})
	r.limits.RequestTimeout = 40 * time.Millisecond
	r.limits.IOTimeout = time.Second
	server, client := net.Pipe()
	defer func() {
		if closeErr := client.Close(); closeErr != nil {
			t.Error(closeErr)
		}
	}()
	done := make(chan error, 1)
	go func() { done <- errors.Join(r.Serve(context.Background(), server), server.Close()) }()
	if _, err := client.Write(requestBytes(0x80001, text(t, "alice"))); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatal("stalled write escaped request deadline classification", err)
		}
	case <-time.After(time.Second):
		t.Fatal("stalled response outlived request deadline")
	}
}

func TestNSLCDInvalidAddressAndLoopCancellation(t *testing.T) {
	if _, err := appendHost(nssdb.Host{Name: "web.example.test", Addresses: []netip.Addr{{}}}); identityquery.CodeOf(err) != identityquery.InvalidMapping {
		t.Fatalf("appendHost(invalid addr) = %v, want InvalidMapping", err)
	}
	if _, err := appendNetwork(nssdb.Network{Name: "corp", Address: netip.Addr{}}); identityquery.CodeOf(err) != identityquery.InvalidMapping {
		t.Fatalf("appendNetwork(invalid addr) = %v, want InvalidMapping", err)
	}

	service, _ := querytest.New(t)
	t.Cleanup(service.Retire)
	canceled, cancel := context.WithCancel(t.Context())
	cancel()

	var e encoder
	if err := appendGroup(canceled, service, &e, &ldapattr.GroupInfo{
		Name:    "devs",
		Domain:  "example.test",
		GID:     21001,
		Members: []string{"alice"},
	}); !errors.Is(err, context.Canceled) {
		t.Fatalf("appendGroup(canceled) = %v, want context.Canceled", err)
	}
	if err := appendMembershipGID(canceled, service, &e, 21001); !errors.Is(err, context.Canceled) {
		t.Fatalf("appendMembershipGID(canceled) = %v, want context.Canceled", err)
	}
}

func FuzzNSLCDSemanticRequest(f *testing.F) {
	f.Add(uint32(0x80001), "alice", uint32(0))
	f.Add(uint32(0xc0001), "private", uint32(0))
	r, _ := fixture(f, Options{Enumeration: true})
	f.Fuzz(func(t *testing.T, action uint32, name string, id uint32) {
		reply, err := r.Respond(context.Background(), &protocol.NSLCDRequest{Action: action, Name: name, ID: id})
		if reply != nil && (len(reply) < 12 || len(reply) > protocol.NSLCDMaxResponse ||
			binary.BigEndian.Uint32(reply[:4]) != 2 || binary.BigEndian.Uint32(reply[4:8]) != action ||
			binary.BigEndian.Uint32(reply[len(reply)-4:]) != 2 || err != nil && identityquery.CodeOf(err) != identityquery.NotFound) {
			t.Fatal("invalid bounded success stream", reply, err)
		}
	})
}
