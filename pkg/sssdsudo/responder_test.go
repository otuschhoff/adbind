package sssdsudo

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/internal/querytest"
	"github.com/otuschhoff/adbind/pkg/identityquery"
	"github.com/otuschhoff/adbind/pkg/netutil"
	"github.com/otuschhoff/adbind/pkg/protocol"
	"github.com/otuschhoff/adbind/pkg/stats"
	"github.com/otuschhoff/adbind/pkg/sudorules"
)

func fixtureRule(name string) sudorules.Rule {
	return sudorules.Rule{Name: name, Attributes: []sudorules.Attribute{{Name: "sudoUser", Values: []string{"alice", "!bob"}}, {Name: "sudoHost", Values: []string{"ALL"}}, {Name: "sudoCommand", Values: []string{"/bin/id", "!/bin/sh"}}}}
}

func sudoResponder(t testing.TB, change func(*identityquery.Scope)) *Responder {
	t.Helper()
	base, backend := querytest.New(t)
	t.Cleanup(base.Retire)
	scope := identityquery.Scope{
		DNSName: "example.test", Aliases: []string{"EXAMPLE"},
		Sudo: func(context.Context) ([]sudorules.Rule, error) {
			return []sudorules.Rule{fixtureRule("a"), {Name: "defaults", Attributes: []sudorules.Attribute{{Name: "sudoOption", Values: []string{"authenticate"}}}}}, nil
		},
		DatabaseCheckpoint: func(context.Context) (func(context.Context) error, error) {
			return func(context.Context) error { return nil }, nil
		},
		Open: func(ctx context.Context) (identityquery.Backend, func() error) {
			view := *backend
			view.Context = ctx
			return &view, func() error { return nil }
		},
	}
	if change != nil {
		change(&scope)
	}
	service, err := identityquery.New([]identityquery.Scope{scope})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(service.Retire)
	r, err := NewWithRequestCounters("debian12-amd64", func(ctx context.Context, fn func(context.Context, *identityquery.Service) error) error {
		return fn(ctx, service)
	}, netutil.Limits{}, &stats.RequestCounters{})
	if err != nil {
		t.Fatal(err)
	}
	return r
}
func requestBody(name string, uid uint32) []byte { return append(append(word(uid), name...), 0) }
func call(t *testing.T, r *Responder, state *session, command uint32, body []byte) ([]byte, error) {
	t.Helper()
	reply, err := r.respond(t.Context(), &protocol.SSSDRequest{Command: command, Body: body}, state)
	if len(reply) < 16 || int(binary.LittleEndian.Uint32(reply)) != len(reply) || binary.LittleEndian.Uint32(reply[4:]) != command {
		t.Fatal("invalid frame", reply, err)
	}
	return reply, err
}

func TestSudoNegotiationExactLayoutsAndIdentityErrors(t *testing.T) {
	r := sudoResponder(t, nil)
	state := &session{}
	reply, err := call(t, r, state, getRules, requestBody("alice", 20001))
	if identityquery.CodeOf(err) != identityquery.InvalidRequest || binary.LittleEndian.Uint32(reply[8:]) != 0 || binary.LittleEndian.Uint32(reply[16:]) != 22 {
		t.Fatal("insecure unnegotiated sudo version accepted", reply, err)
	}
	for _, version := range []uint32{0, 2, 1} {
		reply, err = call(t, r, state, 1, word(version))
		if err != nil || !bytes.Equal(reply[16:], word(1)) || state.negotiated != (version == 1) {
			t.Fatal("version contract", reply, err)
		}
	}
	for _, name := range []string{"alice", "EXAMPLE\\alice", "alice@example.test"} {
		reply, err = call(t, r, state, getRules, requestBody(name, 20001))
		if err != nil || binary.LittleEndian.Uint32(reply[8:]) != 0 || binary.LittleEndian.Uint32(reply[16:]) != 0 || reply[20] != 0 || binary.LittleEndian.Uint32(reply[21:]) != 1 {
			t.Fatal("sudo body prefix", reply, err)
		}
		data := reply[25:]
		n := binary.LittleEndian.Uint32(data)
		data = data[4:]
		attrs := map[string][]string{}
		for i := uint32(0); i < n; i++ {
			end := bytes.IndexByte(data, 0)
			if end < 0 {
				t.Fatal("missing attribute terminator")
			}
			name := string(data[:end])
			data = data[end+1:]
			count := binary.LittleEndian.Uint32(data)
			data = data[4:]
			for j := uint32(0); j < count; j++ {
				end = bytes.IndexByte(data, 0)
				if end < 0 {
					t.Fatal("missing value terminator")
				}
				attrs[name] = append(attrs[name], string(data[:end]))
				data = data[end+1:]
			}
		}
		if len(data) != 0 || len(attrs) != 4 || len(attrs["cn"]) == 0 || len(attrs["sudoCommand"]) < 2 || attrs["cn"][0] != "a" || attrs["sudoCommand"][1] != "!/bin/sh" {
			t.Fatal("policy lost or malformed body", attrs, data)
		}
	}
	for _, cmd := range []uint32{getRules, getDefaults} {
		for _, query := range []struct {
			name        string
			uid, status uint32
		}{{"missing", 20001, 2}, {"alice", 20002, 13}} {
			queryReply, queryErr := call(t, r, state, cmd, requestBody(query.name, query.uid))
			if queryErr == nil || len(queryReply) != 20 || binary.LittleEndian.Uint32(queryReply[8:]) != 0 || binary.LittleEndian.Uint32(queryReply[16:]) != query.status {
				t.Fatal("transport and operation errno conflated", queryReply, queryErr)
			}
		}
	}
	reply, err = call(t, r, state, getDefaults, requestBody("alice", 20001))
	if err != nil || binary.LittleEndian.Uint32(reply[21:]) != 1 {
		t.Fatal("defaults query", reply, err)
	}
	empty := sudoResponder(t, func(scope *identityquery.Scope) {
		scope.Sudo = func(context.Context) ([]sudorules.Rule, error) { return nil, nil }
	})
	reply, err = call(t, empty, &session{negotiated: true}, getRules, requestBody("alice", 20001))
	if err != nil || len(reply) != 25 || !bytes.Equal(reply[16:], make([]byte, 9)) {
		t.Fatal("known user with no rules is not ENOENT", reply, err)
	}
}

func TestSudoMalformedRequestsFamilyIsolationAndOperationErrnos(t *testing.T) {
	r := sudoResponder(t, func(scope *identityquery.Scope) {
		scope.Sudo = func(context.Context) ([]sudorules.Rule, error) {
			t.Error("malformed request reached provider")
			return nil, nil
		}
	})
	for _, body := range [][]byte{
		nil, word(20001), requestBody("", 20001), requestBody("alice", ^uint32(0)), requestBody(" alice", 20001),
		requestBody("a\x00b", 20001), requestBody("a\nb", 20001), requestBody(string([]byte{0xff}), 20001),
		requestBody(strings.Repeat("x", sudorules.MaxName+1), 20001), append(requestBody("alice", 20001), 0),
	} {
		reply, err := call(t, r, &session{negotiated: true}, getRules, body)
		if identityquery.CodeOf(err) != identityquery.InvalidRequest || len(reply) != 20 || binary.LittleEndian.Uint32(reply[16:]) != 22 {
			t.Fatal(body, reply, err)
		}
	}
	for _, command := range []uint32{0x11, 0xa1, 0xd1, 0xe1, 0xf1, 0xffff} {
		reply, err := call(t, r, &session{negotiated: true}, command, nil)
		if identityquery.CodeOf(err) != identityquery.Unsupported || binary.LittleEndian.Uint32(reply[8:]) != 95 || len(reply) != 16 {
			t.Fatal("foreign family accepted", reply, err)
		}
	}
	for code, status := range map[identityquery.Code]uint32{identityquery.InvalidMapping: 5, identityquery.Unavailable: 5, identityquery.Busy: 11, identityquery.Denied: 13, identityquery.TooLarge: 90, identityquery.Unsupported: 95, identityquery.Cancelled: 125, identityquery.Deadline: 110} {
		r := sudoResponder(t, func(scope *identityquery.Scope) {
			scope.Sudo = func(context.Context) ([]sudorules.Rule, error) {
				return nil, &identityquery.Error{Code: code, Cause: errors.New("source failed")}
			}
		})
		reply, err := call(t, r, &session{negotiated: true}, getRules, requestBody("alice", 20001))
		if err == nil || binary.LittleEndian.Uint32(reply[8:]) != 0 || len(reply) != 20 || binary.LittleEndian.Uint32(reply[16:]) != status {
			t.Fatal(code, reply, err)
		}
	}
}

func TestSudoConstructionPacketBoundsAndFailedSocketMetrics(t *testing.T) {
	borrow := func(context.Context, func(context.Context, *identityquery.Service) error) error { return nil }
	if _, err := New("unknown", borrow, netutil.Limits{}); err == nil {
		t.Fatal("unknown profile")
	}
	if _, err := New("debian12-amd64", nil, netutil.Limits{}); err == nil {
		t.Fatal("nil source")
	}
	for _, n := range []int64{netutil.FramedQuerySudoConnectionBytes - 1, netutil.FramedQuerySudoConnectionBytes} {
		r, err := New("debian12-amd64", borrow, netutil.Limits{MaxBytes: n})
		if (err == nil) != (n == netutil.FramedQuerySudoConnectionBytes) {
			t.Fatal(n, err)
		}
		if err == nil && r.ConnectionReservation() != n {
			t.Fatal("reservation")
		}
	}
	large := fixtureRule("large")
	values := make([]string, 8)
	for i := range values {
		values[i] = strings.Repeat(string(rune('a'+i)), sudorules.MaxValue)
	}
	large.Attributes[2].Values = values
	valid, err := sudorules.Validate([]sudorules.Rule{large})
	if err != nil {
		t.Fatal(err)
	}
	if body, err := encode(valid); body != nil || identityquery.CodeOf(err) != identityquery.TooLarge {
		t.Fatal("oversized response truncated", len(body), err)
	}
	r := sudoResponder(t, func(scope *identityquery.Scope) {
		scope.Sudo = func(context.Context) ([]sudorules.Rule, error) {
			return nil, &identityquery.Error{Code: identityquery.Denied}
		}
	})
	server, client := net.Pipe()
	defer func() {
		if err := client.Close(); err != nil {
			t.Errorf("close sudo test client: %v", err)
		}
	}()
	done := make(chan error, 1)
	go func() { done <- errors.Join(r.Serve(t.Context(), server), server.Close()) }()
	if err := client.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	before := r.requestCounters.Snapshot()[5]
	for _, req := range []struct {
		cmd    uint32
		body   []byte
		status uint32
	}{{1, word(1), 1}, {getRules, requestBody("alice", 20001), 13}} {
		frame, err := protocol.MarshalSSSDResponse(req.cmd, 0, req.body)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := client.Write(frame); err != nil {
			t.Fatal(err)
		}
		var reply [20]byte
		if _, err := io.ReadFull(client, reply[:]); err != nil {
			t.Fatal(err)
		}
		if binary.LittleEndian.Uint32(reply[8:]) != 0 || binary.LittleEndian.Uint32(reply[16:]) != req.status {
			t.Fatal("socket errno", reply)
		}
	}
	var extra [1]byte
	if n, err := client.Read(extra[:]); n != 0 || !errors.Is(err, io.EOF) {
		t.Fatal("failed session not closed", n, err)
	}
	select {
	case err := <-done:
		if identityquery.CodeOf(err) != identityquery.Denied {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("serve stuck")
	}
	after := r.requestCounters.Snapshot()[5]
	if after.Service != "sudo" || after.Count != before.Count+2 || after.Errors != before.Errors+1 {
		t.Fatal("sudo metrics missing", before, after)
	}
}

func FuzzSudoRequests(f *testing.F) {
	f.Add(uint32(getRules), requestBody("alice", 20001), true)
	f.Add(uint32(1), word(1), false)
	f.Fuzz(func(t *testing.T, command uint32, body []byte, negotiated bool) {
		r := &Responder{borrow: func(context.Context, func(context.Context, *identityquery.Service) error) error {
			return problem(identityquery.Unavailable, "test source")
		}}
		reply, err := r.respond(t.Context(), &protocol.SSSDRequest{Command: command, Body: body}, &session{negotiated: negotiated})
		if len(reply) < 16 || int(binary.LittleEndian.Uint32(reply)) != len(reply) {
			t.Fatal("invalid response", err)
		}
		if err != nil && (command == getRules || command == getDefaults) && len(reply) != 20 {
			t.Fatal("error exposed partial policy")
		}
	})
}

func TestSudoEmbeddedNULAndUninvokedBorrowGuards(t *testing.T) {
	if _, err := encode([]sudorules.Rule{{
		Attributes: []sudorules.Attribute{{Name: "sudo\x00User", Values: []string{"alice"}}},
	}}); identityquery.CodeOf(err) != identityquery.InvalidMapping {
		t.Fatalf("encode(embedded NUL attr name) = %v, want InvalidMapping", err)
	}
	if _, err := encode([]sudorules.Rule{{
		Attributes: []sudorules.Attribute{{Name: "sudoUser", Values: []string{"al\x00ice"}}},
	}}); identityquery.CodeOf(err) != identityquery.InvalidMapping {
		t.Fatalf("encode(embedded NUL attr value) = %v, want InvalidMapping", err)
	}

	noop := &Responder{borrow: func(context.Context, func(context.Context, *identityquery.Service) error) error {
		return nil
	}}
	if _, err := noop.handle(t.Context(), &protocol.SSSDRequest{Command: getRules, Body: requestBody("alice", 20001)}, &session{negotiated: true}); identityquery.CodeOf(err) != identityquery.Unavailable {
		t.Fatalf("noop borrow sudo handle = %v, want Unavailable", err)
	}
}
