package sssdssh

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/otuschhoff/adbind/internal/querytest"
	"github.com/otuschhoff/adbind/pkg/identityquery"
	"github.com/otuschhoff/adbind/pkg/netutil"
	"github.com/otuschhoff/adbind/pkg/protocol"
	"github.com/otuschhoff/adbind/pkg/sshkeys"
	"github.com/otuschhoff/adbind/pkg/stats"
)

func sshResponder(t testing.TB, change func(*identityquery.Scope)) (*Responder, []byte) {
	t.Helper()
	public, err := ssh.NewPublicKey(ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, 32)).Public())
	if err != nil {
		t.Fatal(err)
	}
	key := public.Marshal()
	scope := identityquery.Scope{
		DNSName: "example.test", Aliases: []string{"EXAMPLE"},
		SSHUsers: func(context.Context) ([]sshkeys.Record, error) {
			return []sshkeys.Record{{Name: "alice", Keys: [][]byte{key}}, {Name: "keyless"}}, nil
		},
		SSHHosts: func(context.Context) ([]sshkeys.Record, error) {
			return []sshkeys.Record{{Name: "host.example.test", Aliases: []string{"alias"}, Keys: [][]byte{key}}}, nil
		},
		DatabaseCheckpoint: func(context.Context) (func(context.Context) error, error) {
			return func(context.Context) error { return nil }, nil
		},
		Open: func(context.Context) (identityquery.Backend, func() error) {
			t.Error("SSH opened POSIX backend")
			return nil, nil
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
	return r, key
}

func sshText(t testing.TB, value string) []byte {
	return append(append(word(querytest.WireSize32(t, len(value), 1)), value...), 0)
}

func sshRequest(t testing.TB, name, alias, domain string) []byte {
	flags := uint32(2)
	if alias != "" {
		flags |= 1
	}
	body := append(word(flags), sshText(t, name)...)
	if alias != "" {
		body = append(body, sshText(t, alias)...)
	}
	if domain == "" {
		return append(body, word(0)...)
	}
	return append(body, sshText(t, domain)...)
}

func sshCall(t *testing.T, r *Responder, command uint32, body []byte) ([]byte, error) {
	t.Helper()
	reply, err := r.respond(t.Context(), &protocol.SSSDRequest{Command: command, Body: body})
	if len(reply) < 16 || int(binary.LittleEndian.Uint32(reply)) != len(reply) || binary.LittleEndian.Uint32(reply[4:]) != command {
		t.Fatal("invalid frame", reply, err)
	}
	return reply, err
}

func TestSSHExactPublicBinaryLayoutsAndDefaultDomain(t *testing.T) {
	r, key := sshResponder(t, nil)
	for _, query := range []struct {
		cmd                            uint32
		name, alias, domain, canonical string
	}{
		{userKeys, "alice", "", "", "alice@example.test"},
		{userKeys, "EXAMPLE\\alice", "", "", "alice@example.test"},
		{userKeys, "alice", "", "EXAMPLE", "alice@example.test"},
		{hostKeys, "host.example.test", "alias", "", "host.example.test"},
	} {
		reply, err := sshCall(t, r, query.cmd, sshRequest(t, query.name, query.alias, query.domain))
		body := reply[16:]
		if err != nil || binary.LittleEndian.Uint32(reply[8:]) != 0 || len(body) < 16 || binary.LittleEndian.Uint32(body) != 1 || binary.LittleEndian.Uint32(body[4:]) != 0 || binary.LittleEndian.Uint32(body[8:]) != 0 {
			t.Fatal("SSH header", reply, err)
		}
		n := int(binary.LittleEndian.Uint32(body[12:]))
		if string(body[16:16+n]) != query.canonical+"\x00" {
			t.Fatal("inclusive name length", body)
		}
		body = body[16+n:]
		if int(binary.LittleEndian.Uint32(body)) != len(key) || !bytes.Equal(body[4:], key) {
			t.Fatal("SSH keys must be raw binary, not text/base64", body)
		}
	}
	for _, cmd := range []uint32{userKeys, hostKeys} {
		reply, err := sshCall(t, r, cmd, sshRequest(t, "missing", "", ""))
		if identityquery.CodeOf(err) != identityquery.NotFound || binary.LittleEndian.Uint32(reply[8:]) != 2 || len(reply) != 16 {
			t.Fatal("absent identity shape", reply, err)
		}
	}
	reply, err := sshCall(t, r, userKeys, sshRequest(t, "keyless", "", ""))
	if err != nil || !bytes.Equal(reply[16:], make([]byte, 8)) {
		t.Fatal("known keyless identity is not absence", reply, err)
	}
	for _, version := range []uint32{0, 1, 99} {
		reply, err := sshCall(t, r, 1, word(version))
		if err != nil || !bytes.Equal(reply[16:], word(0)) {
			t.Fatal("SSH version zero", reply, err)
		}
	}
	caps, capsErr := Capabilities("debian12-amd64", true, false)
	if capsErr != nil || !slices.Equal(caps, []string{"GET_VERSION", "SSH_GET_USER_PUBKEYS"}) {
		t.Fatal(caps, capsErr)
	}
}

func TestSSHStrictParsingIsolationAndExactErrors(t *testing.T) {
	r, _ := sshResponder(t, func(scope *identityquery.Scope) {
		scope.SSHUsers = func(context.Context) ([]sshkeys.Record, error) {
			t.Error("malformed input reached source")
			return nil, nil
		}
	})
	for _, body := range [][]byte{
		nil, word(3), append(word(4), sshText(t, "alice")...), append(word(0), word(^uint32(0))...),
		append(word(0), sshText(t, " alice")...), append(word(0), sshText(t, "a\x00b")...), append(word(0), sshText(t, "a\nb")...),
		append(word(0), sshText(t, string([]byte{0xff}))...), append(word(0), sshText(t, strings.Repeat("a", sshkeys.MaxName+1))...),
		append(sshRequest(t, "alice", "", ""), 0), sshRequest(t, "alice", "alias", ""), append(append(word(2), sshText(t, "alice")...), word(1)...),
	} {
		reply, err := sshCall(t, r, userKeys, body)
		if identityquery.CodeOf(err) != identityquery.InvalidRequest || len(reply) != 16 || binary.LittleEndian.Uint32(reply[8:]) != 22 {
			t.Fatal("malformed accepted", body, reply, err)
		}
	}
	for _, cmd := range []uint32{0x11, 0xa1, 0xd1, 0xf1, 0xdeadbeef} {
		reply, err := sshCall(t, r, cmd, nil)
		if identityquery.CodeOf(err) != identityquery.Unsupported || binary.LittleEndian.Uint32(reply[8:]) != 95 {
			t.Fatal("unrelated family accepted", reply, err)
		}
	}
	for code, status := range map[identityquery.Code]uint32{
		identityquery.InvalidMapping: 5, identityquery.Unavailable: 5, identityquery.Ambiguous: 5, identityquery.Unsupported: 95,
		identityquery.Denied: 13, identityquery.Busy: 11, identityquery.TooLarge: 90, identityquery.Deadline: 110, identityquery.Cancelled: 125,
	} {
		r, _ := sshResponder(t, func(scope *identityquery.Scope) {
			scope.SSHUsers = func(context.Context) ([]sshkeys.Record, error) {
				return nil, &identityquery.Error{Code: code, Cause: errors.New("source failure")}
			}
		})
		reply, err := sshCall(t, r, userKeys, sshRequest(t, "alice", "", ""))
		if err == nil || binary.LittleEndian.Uint32(reply[8:]) != status || len(reply) != 16 {
			t.Fatal(code, reply, err)
		}
	}
}

func TestSSHConstructionBudgetsServeMetricsAndCancellation(t *testing.T) {
	borrow := func(context.Context, func(context.Context, *identityquery.Service) error) error { return nil }
	if _, err := New("unknown", borrow, netutil.Limits{}); err == nil {
		t.Fatal("unknown profile")
	}
	if _, err := New("debian12-amd64", nil, netutil.Limits{}); err == nil {
		t.Fatal("nil source")
	}
	for _, n := range []int64{netutil.FramedQuerySSHConnectionBytes - 1, netutil.FramedQuerySSHConnectionBytes} {
		r, err := New("debian12-amd64", borrow, netutil.Limits{MaxBytes: n})
		if (err == nil) != (n == netutil.FramedQuerySSHConnectionBytes) {
			t.Fatal(n, err)
		}
		if err == nil && r.ConnectionReservation() != n {
			t.Fatal("reservation mismatch")
		}
	}
	r, _ := sshResponder(t, nil)
	before := r.requestCounters.Snapshot()[4]
	server, client := net.Pipe()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- errors.Join(r.Serve(ctx, server), server.Close()) }()
	if err := client.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	frame, err := protocol.MarshalSSSDResponse(userKeys, 0, sshRequest(t, "alice", "", ""))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.Write(frame); err != nil {
		t.Fatal(err)
	}
	var header [16]byte
	if _, err := io.ReadFull(client, header[:]); err != nil {
		t.Fatal(err)
	}
	body := make([]byte, int(binary.LittleEndian.Uint32(header[:]))-16)
	if _, err := io.ReadFull(client, body); err != nil {
		t.Fatal(err)
	}
	if after := r.requestCounters.Snapshot()[4]; after.Service != "ssh" || after.Count != before.Count+1 || after.Errors != before.Errors {
		t.Fatal("SSH metrics absent", before, after)
	}
	cancel()
	if closeErr := client.Close(); closeErr != nil {
		t.Fatal(closeErr)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("cancelled socket stuck")
	}
	//lint:ignore SA1012 Exercise explicit nil-lifecycle rejection.
	if err := r.Serve(nil, nil); err == nil { //nolint:staticcheck // SA1012: intentionally test nil-lifecycle refusal.
		t.Fatal("nil serve inputs")
	}
}

func FuzzSSHRequests(f *testing.F) {
	f.Add(uint32(userKeys), sshRequest(f, "alice", "", ""))
	f.Add(uint32(hostKeys), sshRequest(f, "host.example.test", "alias", "example.test"))
	f.Add(uint32(1), word(0))
	f.Fuzz(func(t *testing.T, command uint32, body []byte) {
		r := &Responder{borrow: func(context.Context, func(context.Context, *identityquery.Service) error) error {
			return problem(identityquery.Unavailable, "test source")
		}}
		reply, err := r.respond(t.Context(), &protocol.SSSDRequest{Command: command, Body: body})
		if len(reply) < 16 || int(binary.LittleEndian.Uint32(reply)) != len(reply) {
			t.Fatal("invalid framed result", err)
		}

		if binary.LittleEndian.Uint32(reply[8:]) != 0 && len(reply) != 16 {
			t.Fatal("error exposed partial keys")
		}
	})
}

func TestSSHFailedSocketReturnsExactErrorThenClosesAndCounts(t *testing.T) {
	r, _ := sshResponder(t, func(scope *identityquery.Scope) {
		scope.SSHUsers = func(context.Context) ([]sshkeys.Record, error) {
			return nil, &identityquery.Error{Code: identityquery.Denied, Cause: errors.New("source access denied")}
		}
	})
	server, client := net.Pipe()
	defer func() {
		if closeErr := client.Close(); closeErr != nil {
			t.Error(closeErr)
		}
	}()
	done := make(chan error, 1)
	go func() { done <- errors.Join(r.Serve(t.Context(), server), server.Close()) }()
	if err := client.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	frame, err := protocol.MarshalSSSDResponse(userKeys, 0, sshRequest(t, "alice", "", ""))
	if err != nil {
		t.Fatal(err)
	}
	before := r.requestCounters.Snapshot()[4]
	if _, err := client.Write(frame); err != nil {
		t.Fatal(err)
	}
	var header [16]byte
	if _, err := io.ReadFull(client, header[:]); err != nil {
		t.Fatal(err)
	}
	if binary.LittleEndian.Uint32(header[:]) != 16 || binary.LittleEndian.Uint32(header[8:]) != 13 {
		t.Fatal("denial flattened or keys exposed", header)
	}
	var extra [1]byte
	if n, err := client.Read(extra[:]); n != 0 || !errors.Is(err, io.EOF) {
		t.Fatal("failed session retained", n, err)
	}
	select {
	case err := <-done:
		if identityquery.CodeOf(err) != identityquery.Denied {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("failed serve stuck")
	}
	after := r.requestCounters.Snapshot()[4]
	if after.Count != before.Count+1 || after.Errors != before.Errors+1 {
		t.Fatal("source denial not observable", before, after)
	}
}

func TestSSHEmbeddedNULAndUninvokedBorrowGuards(t *testing.T) {
	if _, err := encode(sshkeys.Record{Name: "al\x00ice", Keys: [][]byte{[]byte("ssh-ed25519 AAAA")}}); identityquery.CodeOf(err) != identityquery.InvalidMapping {
		t.Fatalf("encode(embedded NUL name) = %v, want InvalidMapping", err)
	}

	noop := &Responder{borrow: func(context.Context, func(context.Context, *identityquery.Service) error) error {
		return nil
	}}
	if _, err := noop.handle(t.Context(), &protocol.SSSDRequest{Command: userKeys, Body: sshRequest(t, "alice", "", "")}); identityquery.CodeOf(err) != identityquery.Unavailable {
		t.Fatalf("noop borrow SSH handle = %v, want Unavailable", err)
	}
}
