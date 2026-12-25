package sssdautofs

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/internal/querytest"
	"github.com/otuschhoff/adbind/pkg/automountmap"
	"github.com/otuschhoff/adbind/pkg/identityquery"
	"github.com/otuschhoff/adbind/pkg/netutil"
	"github.com/otuschhoff/adbind/pkg/protocol"
)

func lq063Responder(t testing.TB, change func(*identityquery.Scope)) *Responder {
	t.Helper()
	return lq063ResponderWithAccounting(t, change, nil)
}

func lq063ResponderWithAccounting(t testing.TB, change func(*identityquery.Scope), accounting *identityquery.EnumerationAccounting) *Responder {
	t.Helper()
	scope := identityquery.Scope{
		DNSName: "example.test", Aliases: []string{"EXAMPLE"},
		Automount: func(context.Context) ([]automountmap.Map, error) {
			return []automountmap.Map{{Name: "auto.home", Entries: []automountmap.Entry{{Key: "alice", Information: "server:/home/alice"}, {Key: "bob", Information: "server:/home/bob"}}}, {Name: "auto.empty"}}, nil
		},
		DatabaseCheckpoint: func(context.Context) (func(context.Context) error, error) {
			return func(context.Context) error { return nil }, nil
		},
		Open: func(context.Context) (identityquery.Backend, func() error) {
			t.Error("autofs touched POSIX backend")
			return nil, nil
		},
	}
	if change != nil {
		change(&scope)
	}
	service, err := identityquery.NewWithEnumeration([]identityquery.Scope{scope}, accounting)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(service.Retire)
	r, err := New("debian12-amd64", func(ctx context.Context, fn func(context.Context, *identityquery.Service) error) error {
		return fn(ctx, service)
	}, netutil.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func lq063Sized(t testing.TB, value string) []byte {
	return append(append(word(querytest.WireSize32(t, len(value), 0)), value...), 0)
}

func lq063Call(t *testing.T, r *Responder, state *session, command uint32, body []byte) ([]byte, error) {
	t.Helper()
	reply, err := r.respond(t.Context(), &protocol.SSSDRequest{Command: command, Body: body}, state)
	if len(reply) < protocol.SSSDHeaderSize {
		t.Fatal("missing framed response", reply, err)
	}
	if len(reply) != int(binary.LittleEndian.Uint32(reply)) || binary.LittleEndian.Uint32(reply[4:]) != command {
		t.Fatal("invalid response framing", reply)
	}
	return reply, err
}

func TestExactAutofsLayoutsIndexedRetryAndIndependentMaps(t *testing.T) {
	r := lq063Responder(t, nil)
	state := &session{}
	defer state.close()
	for _, mapname := range []string{"auto.home", "auto.empty", "EXAMPLE\\auto.home"} {
		reply, err := lq063Call(t, r, state, setMap, append([]byte(mapname), 0))
		if err != nil || !slices.Equal(reply[16:], []byte{1, 0, 0, 0, 0, 0, 0, 0}) {
			t.Fatal("SET shape", reply, err)
		}
	}
	for _, index := range []uint32{1, 0, 1} {
		input := append(lq063Sized(t, "auto.home"), word(index)...)
		input = append(input, word(1)...)
		reply, err := lq063Call(t, r, state, getMap, input)
		if err != nil || binary.LittleEndian.Uint32(reply[16:]) != 1 {
			t.Fatal(reply, err)
		}
		data := reply[20:]
		if int(binary.LittleEndian.Uint32(data)) != len(data) {
			t.Fatal("record inclusive length", data)
		}
		keylen := int(binary.LittleEndian.Uint32(data[4:]))
		key := string(data[8 : 8+keylen-1])
		if key != []string{"alice", "bob"}[index] || data[8+keylen-1] != 0 {
			t.Fatal("client index ignored", index, key)
		}
	}
	lookup := append(lq063Sized(t, "auto.home"), lq063Sized(t, "alice")...)
	reply, err := lq063Call(t, r, state, getKey, lookup)
	value := "server:/home/alice"
	if err != nil || int(binary.LittleEndian.Uint32(reply[16:])) != 8+len(value)+1 ||
		int(binary.LittleEndian.Uint32(reply[20:])) != len(value)+1 || string(reply[24:]) != value+"\x00" {
		t.Fatal("key reply shape", reply, err)
	}
	for _, test := range []struct {
		command uint32
		body    []byte
	}{
		{setMap, []byte("missing\x00")},
		{getKey, append(lq063Sized(t, "auto.home"), lq063Sized(t, "missing")...)},
		{getMap, append(append(lq063Sized(t, "auto.home"), word(^uint32(0))...), word(512)...)},
		{getMap, append(append(lq063Sized(t, "auto.empty"), word(0)...), word(512)...)},
	} {
		reply, err := lq063Call(t, r, state, test.command, test.body)
		if (identityquery.CodeOf(err) != identityquery.NotFound && identityquery.CodeOf(err) != identityquery.EnumerationEnd) ||
			binary.LittleEndian.Uint32(reply[8:]) != 0 || !slices.Equal(reply[16:], make([]byte, 8)) {
			t.Fatal("absence/EOF wire", reply, err)
		}
	}
	if _, err := lq063Call(t, r, state, endMap, nil); err != nil || len(state.maps) != 0 {
		t.Fatal("END did not release maps", err)
	}
}

func TestAutofsStrictRequestsEndpointIsolationAndSourceErrors(t *testing.T) {
	r := lq063Responder(t, nil)
	for _, test := range []struct {
		command uint32
		body    []byte
	}{
		{setMap, nil},
		{setMap, []byte("a\x00tail\x00")},
		{setMap, []byte("a\n\x00")},
		{setMap, []byte(" a\x00")},
		{setMap, append([]byte(strings.Repeat("x", 256)), 0)},
		{getMap, nil},
		{getMap, append(lq063Sized(t, "auto.home"), make([]byte, 8)...)},
		{getMap, append(append(lq063Sized(t, "auto.home"), word(0)...), word(1)[:3]...)},
		{getMap, append(word(^uint32(0)), 0)},
		{getKey, lq063Sized(t, "auto.home")},
		{getKey, append(append(lq063Sized(t, "auto.home"), lq063Sized(t, "alice")...), 0)},
		{endMap, []byte{0}},
		{1, nil},
	} {
		state := &session{}
		reply, err := lq063Call(t, r, state, test.command, test.body)
		state.close()
		if identityquery.CodeOf(err) != identityquery.InvalidRequest || binary.LittleEndian.Uint32(reply[8:]) != 22 || len(reply) != 16 {
			t.Fatal(test, reply, err)
		}
	}
	for _, command := range []uint32{0x11, 0x61, 0xa1, 0xe1, 0xf1, 0xffff} {
		reply, err := lq063Call(t, r, &session{}, command, nil)
		if identityquery.CodeOf(err) != identityquery.Unsupported || binary.LittleEndian.Uint32(reply[8:]) != 95 || len(reply) != 16 {
			t.Fatal("unrelated family accepted", command, reply, err)
		}
	}
	for _, cause := range []error{
		errors.New("outage"), automountmap.ErrInvalid, automountmap.ErrTooLarge,
		&identityquery.Error{Code: identityquery.NotFound, Cause: errors.New("uncertified absence")},
	} {
		r := lq063Responder(t, func(scope *identityquery.Scope) {
			scope.Automount = func(context.Context) ([]automountmap.Map, error) { return nil, cause }
		})
		reply, err := lq063Call(t, r, &session{}, setMap, []byte("auto.home\x00"))
		want := uint32(5)
		if errors.Is(cause, automountmap.ErrTooLarge) {
			want = 90
		}
		if err == nil || binary.LittleEndian.Uint32(reply[8:]) != want || len(reply) != 16 {
			t.Fatal("source failure became absence", reply, err)
		}
	}
	caps, err := Capabilities("debian12-amd64")
	if err != nil || len(caps) != 5 || slices.Contains(caps, "GETPWNAM") {
		t.Fatal(caps, err)
	}
}

func TestAutofsMapCountAndAggregateByteCapacity(t *testing.T) {
	for _, mode := range []string{"maps", "bytes"} {
		t.Run(mode, func(t *testing.T) {
			r := lq063Responder(t, func(scope *identityquery.Scope) {
				scope.Automount = func(context.Context) ([]automountmap.Map, error) {
					var maps []automountmap.Map
					total := maxMaps + 1
					if mode == "bytes" {
						total = 2
					}
					for i := range total {
						m := automountmap.Map{Name: fmt.Sprintf("auto.%d", i)}
						if mode == "bytes" {
							for j := range 3 {
								m.Entries = append(m.Entries, automountmap.Entry{Key: fmt.Sprint(j), Information: strings.Repeat("v", 60<<10)})
							}
						}
						maps = append(maps, m)
					}
					return maps, nil
				}
			})
			state := &session{}
			defer state.close()
			for i := range maxMaps {
				mapname := fmt.Sprintf("auto.%d", i)
				if mode == "bytes" {
					mapname = []string{"auto.0", "auto.1", "EXAMPLE\\auto.0"}[min(i, 2)]
				}
				_, err := lq063Call(t, r, state, setMap, []byte(mapname+"\x00"))
				if err != nil && mode == "maps" {
					t.Fatal(err)
				}
				if err != nil && mode == "bytes" {
					if identityquery.CodeOf(err) != identityquery.TooLarge {
						t.Fatal(err)
					}
					return
				}
			}
			reply, err := lq063Call(t, r, state, setMap, []byte(fmt.Sprintf("auto.%d\x00", maxMaps)))
			if identityquery.CodeOf(err) != identityquery.TooLarge || binary.LittleEndian.Uint32(reply[8:]) != 90 {
				t.Fatal("unbounded map contexts", reply, err)
			}
		})
	}
	r := lq063Responder(t, nil)
	for _, budget := range []int64{r.ConnectionReservation() - 1, r.ConnectionReservation()} {
		_, err := New("debian12-amd64", r.borrow, netutil.Limits{MaxBytes: budget})
		if (err == nil) != (budget == r.ConnectionReservation()) {
			t.Fatal("admission threshold", budget, err)
		}
	}
}

func TestAutofsServeReleasesLeasesOnDisconnectAndFailure(t *testing.T) {
	for _, failure := range []bool{false, true} {
		t.Run(fmt.Sprint(failure), func(t *testing.T) {
			var accounting identityquery.EnumerationAccounting
			before := accounting.Usage()
			r := lq063ResponderWithAccounting(t, nil, &accounting)
			server, client := net.Pipe()
			done := make(chan error, 1)
			go func() { done <- r.Serve(t.Context(), server) }()
			t.Cleanup(func() {
				if err := server.Close(); err != nil && !errors.Is(err, net.ErrClosed) && !errors.Is(err, io.ErrClosedPipe) {
					t.Error(err)
				}
			})
			packet, err := protocol.MarshalSSSDResponse(setMap, 0, []byte("auto.home\x00"))
			if err != nil {
				t.Fatal(err)
			}
			if deadlineErr := client.SetDeadline(time.Now().Add(3 * time.Second)); deadlineErr != nil {
				t.Fatal(deadlineErr)
			}
			if _, writeErr := client.Write(packet); writeErr != nil {
				t.Fatal(writeErr)
			}
			response := make([]byte, 24)
			if _, readErr := io.ReadFull(client, response); readErr != nil {
				t.Fatal(readErr)
			}
			if failure {
				packet, err = protocol.MarshalSSSDResponse(0xf1, 0, nil)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := client.Write(packet); err != nil {
					t.Fatal(err)
				}
				if _, err := io.ReadFull(client, response[:16]); err != nil {
					t.Fatal(err)
				}
			}
			if err := client.Close(); err != nil {
				t.Fatal(err)
			}
			select {
			case err := <-done:
				if (err != nil) != failure {
					t.Fatal(err)
				}
			case <-time.After(3 * time.Second):
				t.Fatal("connection did not terminate")
			}
			if got := accounting.Usage(); got != before {
				t.Fatal("connection leaked leases", before, got)
			}
		})
	}
}

func TestAutofsLostContinuationRequiresResetWithoutSourceRead(t *testing.T) {
	reads := 0
	r := lq063Responder(t, func(scope *identityquery.Scope) {
		provider := scope.Automount
		scope.Automount = func(ctx context.Context) ([]automountmap.Map, error) {
			reads++
			return provider(ctx)
		}
	})
	state := &session{}
	defer state.close()
	input := append(append(lq063Sized(t, "auto.home"), word(1)...), word(512)...)
	for _, mode := range []string{"reconnect", "end", "lost-named-map"} {
		switch mode {
		case "end":
			if _, err := lq063Call(t, r, state, setMap, []byte("auto.home\x00")); err != nil {
				t.Fatal(err)
			}
			if _, err := lq063Call(t, r, state, endMap, nil); err != nil {
				t.Fatal(err)
			}
		case "lost-named-map":
			if _, err := lq063Call(t, r, state, setMap, []byte("auto.empty\x00")); err != nil {
				t.Fatal(err)
			}
		}
		before := reads
		reply, err := lq063Call(t, r, state, getMap, input)
		if identityquery.CodeOf(err) != identityquery.Busy || binary.LittleEndian.Uint32(reply[8:]) != 11 || reads != before {
			t.Fatal("lost continuation reread source or became EOF", mode, reply, err, before, reads)
		}
	}
	if _, err := lq063Call(t, r, state, setMap, []byte("auto.home\x00")); err != nil {
		t.Fatal(err)
	}
	if _, err := lq063Call(t, r, state, getMap, input); err != nil {
		t.Fatal("SET failed to restore indexed continuation", err)
	}
	state.close()
	input = append(append(lq063Sized(t, "auto.home"), word(0)...), word(512)...)
	if _, err := lq063Call(t, r, state, getMap, input); err != nil {
		t.Fatal("implicit initial GET rejected", err)
	}
}

func TestAutofsTypedErrorStatusesAndConstructorGuards(t *testing.T) {
	for code, expected := range map[identityquery.Code]uint32{
		identityquery.Unavailable: 5, identityquery.InvalidMapping: 5, identityquery.Ambiguous: 5,
		identityquery.Unsupported: 95, identityquery.Busy: 11, identityquery.Denied: 13,
		identityquery.TooLarge: 90, identityquery.Deadline: 110, identityquery.Cancelled: 125,
	} {
		r := lq063Responder(t, func(scope *identityquery.Scope) {
			scope.Automount = func(context.Context) ([]automountmap.Map, error) {
				return nil, &identityquery.Error{Code: code, Cause: errors.New("source")}
			}
		})
		reply, err := lq063Call(t, r, &session{}, setMap, []byte("auto.home\x00"))
		if identityquery.CodeOf(err) != code || binary.LittleEndian.Uint32(reply[8:]) != expected || len(reply) != 16 {
			t.Fatal(code, expected, reply, err)
		}
	}
	r := lq063Responder(t, nil)
	if _, err := New("unknown", r.borrow, netutil.Limits{}); err == nil {
		t.Fatal("unknown profile accepted")
	}
	if _, err := New("debian12-amd64", nil, netutil.Limits{}); err == nil {
		t.Fatal("nil generation provider accepted")
	}
	if _, err := New("debian12-amd64", r.borrow, netutil.Limits{MaxWorkers: -1}); err == nil {
		t.Fatal("invalid limits accepted")
	}
	if _, err := Capabilities("unknown"); err == nil {
		t.Fatal("unknown profile advertised")
	}
	for _, version := range []uint32{0, 1, 2} {
		reply, err := lq063Call(t, r, &session{}, 1, word(version))
		want := uint32(0)
		if version == 1 {
			want = 1
		}
		if err != nil || len(reply) != 20 || binary.LittleEndian.Uint32(reply[16:]) != want {
			t.Fatal("invalid version negotiation", version, reply, err)
		}
	}
}

func TestAutofsEmbeddedNULAndUninvokedBorrowGuards(t *testing.T) {
	if _, err := encodeEntry(automountmap.Entry{Key: "al\x00ice", Information: "-rw nfs:/home/alice"}); identityquery.CodeOf(err) != identityquery.InvalidMapping {
		t.Fatalf("encodeEntry(embedded NUL key) = %v, want InvalidMapping", err)
	}
	if _, err := encodeEntry(automountmap.Entry{Key: "alice", Information: "-rw\x00nfs:/home/alice"}); identityquery.CodeOf(err) != identityquery.InvalidMapping {
		t.Fatalf("encodeEntry(embedded NUL info) = %v, want InvalidMapping", err)
	}

	noop := &Responder{borrow: func(context.Context, func(context.Context, *identityquery.Service) error) error {
		return nil
	}}
	if _, err := noop.handle(t.Context(), &protocol.SSSDRequest{Command: setMap, Body: []byte("auto.home\x00")}, &session{}); identityquery.CodeOf(err) != identityquery.Unavailable {
		t.Fatalf("noop borrow autofs handle = %v, want Unavailable", err)
	}
}
