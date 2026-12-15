package sssdquery

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/internal/querytest"
	"github.com/otuschhoff/adbind/pkg/identityquery"
	"github.com/otuschhoff/adbind/pkg/ldapattr"
	"github.com/otuschhoff/adbind/pkg/netutil"
	"github.com/otuschhoff/adbind/pkg/protocol"
	"github.com/otuschhoff/ldap/v3"
)

func word(value uint32) []byte {
	data := make([]byte, 4)
	binary.LittleEndian.PutUint32(data, value)
	return data
}

func text(value string) []byte { return append([]byte(value), 0) }

func response(t *testing.T, responder *Responder, command uint32, body []byte) ([]byte, error) {
	t.Helper()
	reply, err := responder.Respond(t.Context(), &protocol.SSSDRequest{Command: command, Body: body})
	if len(reply) < 16 || binary.LittleEndian.Uint32(reply) != querytest.WireSize32(t, len(reply), 0) ||
		binary.LittleEndian.Uint32(reply[4:]) != command || binary.LittleEndian.Uint32(reply[12:]) != 0 {
		t.Fatalf("invalid response envelope: %x %v", reply, err)
	}
	return reply, err
}

func TestSSSDCoreAndIDMap(t *testing.T) {
	for _, profile := range protocol.SSSDProfiles() {
		t.Run(profile.ID(), func(t *testing.T) {
			service, _ := querytest.New(t)
			responder, err := New(profile.ID(), querytest.Borrow(service), netutil.Limits{})
			if err != nil {
				t.Fatal(err)
			}
			for _, test := range []struct {
				command uint32
				body    []byte
				want    []byte
			}{
				{1, word(1), word(1)},
				{1, word(8), word(0)},
				{0x11, text("EXAMPLE\\alice"), bytes.Join([][]byte{
					word(1), word(0), word(20001), word(21001),
					text("alice@example.test"), text("*"), text("Alice Example"), text("/home/alice"), text("/bin/bash"),
				}, nil)},
				{0x21, text("extra@example.test"), bytes.Join([][]byte{
					word(1), word(0), word(21002), word(2),
					text("extra@example.test"), text("*"), text("alice@example.test"), text("bob@example.test"),
				}, nil)},
				{0x26, text("alice"), bytes.Join([][]byte{word(2), word(0), word(21001), word(21002)}, nil)},
				{0x111, text("alice"), bytes.Join([][]byte{word(1), word(0), word(1), text(querytest.SID + "-1000")}, nil)},
				{0x112, word(21002), bytes.Join([][]byte{word(1), word(0), word(2), text(querytest.SID + "-2001")}, nil)},
				{0x118, word(20001), bytes.Join([][]byte{word(1), word(0), word(1), text(querytest.SID + "-1000")}, nil)},
				{0x119, word(21002), bytes.Join([][]byte{word(1), word(0), word(2), text(querytest.SID + "-2001")}, nil)},
				{0x113, text(querytest.SID + "-1000"), bytes.Join([][]byte{word(1), word(0), word(1), text("alice@example.test")}, nil)},
				{0x114, text(querytest.SID + "-2001"), bytes.Join([][]byte{word(1), word(0), word(2), word(21002)}, nil)},
				{0x115, text("alice"), bytes.Join([][]byte{
					word(1), word(0), word(1),
					text("originalDN"), text("CN=alice,DC=example,DC=test"), text("objectSIDString"), text(querytest.SID + "-1000"),
				}, nil)},
			} {
				reply, err := response(t, responder, test.command, test.body)
				if err != nil || binary.LittleEndian.Uint32(reply[8:]) != 0 || !bytes.Equal(reply[16:], test.want) {
					t.Fatalf("command %#x: got %x %v; want %x", test.command, reply, err, test.want)
				}
			}
			for _, command := range []uint32{0x11a, 0x11b, 0x11c, 0x11d} {
				name := "alice"
				if command == 0x11b || command == 0x11d {
					name = "extra"
				}
				reply, err := response(t, responder, command, text(name))
				_, known := profile.Command(command)
				if known && err != nil || !known && identityquery.CodeOf(err) != identityquery.Unsupported {
					t.Fatalf("profile-specific command %#x: %x %v", command, reply, err)
				}
			}
			for _, test := range []struct {
				command uint32
				body    []byte
			}{
				{0x11, text("absent")},
				{0x12, word(29999)},
				{0x21, text("absent")},
				{0x22, word(29999)},
				{0x26, text("absent")},
				{0x111, text("absent")},
				{0x113, text(querytest.SID + "-9999")},
				{0x114, text(querytest.SID + "-9999")},
				{0x115, text("absent")},
			} {
				reply, err := response(t, responder, test.command, test.body)
				if identityquery.CodeOf(err) != identityquery.NotFound || !bytes.Equal(reply[8:], make([]byte, 16)) {
					t.Fatalf("absence must be zero-count, not header ENOENT: %x %v", reply, err)
				}
			}
		})
	}
}

func TestSSSDRefusalsNeverBorrow(t *testing.T) {
	var calls atomic.Int64
	responder, err := New("fedora44-amd64", func(context.Context, func(context.Context, *identityquery.Service) error) error {
		calls.Add(1)
		return errors.New("unexpected borrow")
	}, netutil.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		command uint32
		body    []byte
	}{
		{0xffff, nil},
		{0x13, nil},
		{0x14, word(1)},
		{0x15, nil},
		{0x23, nil},
		{0x24, word(1)},
		{0x25, nil},
		{0x51, text("host")},
		{0x116, text("certificate")},
		{0x117, text("certificate")},
		{0x130, nil},
		{0x11, nil},
		{0x11, []byte("unterminated")},
		{0x11, []byte{'a', 0, 'b', 0}},
		{0x11, []byte{0xff, 0}},
		{0x11, text(strings.Repeat("x", 1025))},
		{0x12, nil},
		{0x12, append(word(1), 0)},
		{1, nil},
		{0x19, text("alice")},
		{0x1a, word(20001)},
	} {
		reply, err := response(t, responder, test.command, test.body)
		if err == nil || binary.LittleEndian.Uint32(reply[8:]) == 0 || len(reply) != 16 {
			t.Fatalf("invalid request accepted: %x %v", reply, err)
		}
	}
	for _, command := range []uint32{0x19, 0x1a, 0x29, 0x2a, 0x2e} {
		for _, flags := range []uint32{1, 2, 3, 4, ^uint32(0)} {
			body := text("alice")
			if command == 0x1a || command == 0x2a {
				body = word(20001)
			}
			reply, err := response(t, responder, command, append(body, word(flags)...))
			if identityquery.CodeOf(err) != identityquery.Unsupported || binary.LittleEndian.Uint32(reply[8:]) != errNotSupport {
				t.Fatalf("cache-control flags accepted: %x %v", reply, err)
			}
		}
	}
	if calls.Load() != 0 {
		t.Fatal("refused command borrowed a generation")
	}
}

func TestSSSDErrorsAndCollisions(t *testing.T) {
	for _, test := range []struct {
		err    error
		status uint32
	}{
		{ldap.NewError(ldap.LDAPResultBusy, errors.New("busy")), errAgain},
		{ldap.NewError(ldap.LDAPResultInsufficientAccessRights, errors.New("denied")), errAccess},
		{context.DeadlineExceeded, errTimeout},
		{context.Canceled, errCancelled},
		{errors.New("directory unavailable"), errIO},
	} {
		service, backend := querytest.New(t)
		backend.Fail = test.err
		responder, err := New("debian12-amd64", querytest.Borrow(service), netutil.Limits{})
		if err != nil {
			t.Fatal(err)
		}
		reply, err := response(t, responder, 0x11, text("alice"))
		if err == nil || binary.LittleEndian.Uint32(reply[8:]) != test.status || len(reply) != 16 {
			t.Fatalf("error hidden: %x %v", reply, err)
		}
	}
	service, backend := querytest.New(t)
	backend.Groups[1].GID = 20001
	responder, err := New("debian12-amd64", querytest.Borrow(service), netutil.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	reply, err := response(t, responder, 0x112, word(20001))
	if identityquery.CodeOf(err) != identityquery.Ambiguous || binary.LittleEndian.Uint32(reply[8:]) != errIO {
		t.Fatal("UID/GID collision fabricated BOTH", err)
	}
	for _, command := range []uint32{0x118, 0x119} {
		if _, err := response(t, responder, command, word(20001)); err != nil {
			t.Fatal("typed collision lookup failed", err)
		}
	}
	backend.Users[0].DN = "CN=alice,DC=other,DC=test"
	if _, err := response(t, responder, 0x115, text("alice")); identityquery.CodeOf(err) != identityquery.InvalidMapping {
		t.Fatal("foreign original DN exposed", err)
	}
}

func TestSSSDExtendedReadOnlyAndPrivacy(t *testing.T) {
	service, backend := querytest.New(t)
	backend.Users[0].Gecos = "private-nonallowlisted-attribute"
	responder, err := New("debian12-amd64", querytest.Borrow(service), netutil.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		base, ex uint32
		body     []byte
	}{
		{0x11, 0x19, text("alice")},
		{0x12, 0x1a, word(20001)},
		{0x21, 0x29, text("extra")},
		{0x22, 0x2a, word(21002)},
		{0x26, 0x2e, text("alice")},
	} {
		a, baseErr := response(t, responder, test.base, test.body)
		if baseErr != nil {
			t.Fatal(baseErr)
		}
		b, extensionErr := response(t, responder, test.ex, append(append([]byte{}, test.body...), word(0)...))
		if extensionErr != nil {
			t.Fatal(extensionErr)
		}
		if !bytes.Equal(a[8:], b[8:]) {
			t.Fatal("zero flags changed read semantics")
		}
	}
	reply, err := response(t, responder, 0x115, text("alice"))
	if err != nil || bytes.Contains(reply, []byte("private-")) {
		t.Fatal("nonallowlisted attribute exposed", err)
	}
	backend.Users[0].Shell = strings.Repeat("x", protocol.SSSDMaxPacket)
	reply, err = response(t, responder, 0x11, text("alice"))
	if identityquery.CodeOf(err) != identityquery.TooLarge || len(reply) != 16 {
		t.Fatal("oversized record partially returned", err)
	}
}

func TestSSSDTransportWithoutNegotiationAndCancellation(t *testing.T) {
	service, _ := querytest.New(t)
	responder, err := New("debian12-amd64", querytest.Borrow(service), netutil.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	client, server := net.Pipe()
	defer closeSSSDFixture(t, client)
	defer closeSSSDFixture(t, server)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- responder.Serve(ctx, server) }()
	if err := client.SetDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	request, marshalErr := protocol.MarshalSSSDResponse(0x11, 0, text("alice"))
	if marshalErr != nil {
		t.Fatal(marshalErr)
	}
	wrote := make(chan error, 1)
	go func() {
		_, writeErr := client.Write(request)
		wrote <- writeErr
	}()
	header := make([]byte, 16)
	if _, err := io.ReadFull(client, header); err != nil {
		t.Fatal(err)
	}
	if writeErr := <-wrote; writeErr != nil {
		t.Fatal(writeErr)
	}
	size := binary.LittleEndian.Uint32(header)
	if size < 24 || size > protocol.SSSDMaxPacket {
		t.Fatalf("invalid passwd fixture reply size %d", size)
	}
	body := make([]byte, size-16)
	if _, err := io.ReadFull(client, body); err != nil {
		t.Fatal(err)
	}

	if binary.LittleEndian.Uint32(header[8:]) != 0 || !reflect.DeepEqual(body[:8], append(word(1), word(0)...)) {
		t.Fatal("invented negotiation gate")
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("idle transport ignored cancellation")
	}
}

func closeSSSDFixture(t *testing.T, closer io.Closer) {
	t.Helper()
	if err := closer.Close(); err != nil && !errors.Is(err, net.ErrClosed) && !errors.Is(err, io.ErrClosedPipe) {
		t.Errorf("close SSSD fixture: %v", err)
	}
}

type changingBackend struct {
	*querytest.Backend
	change func()
}

func (b changingBackend) GetUserByName(name string) (*ldapattr.UserInfo, error) {
	user, err := b.Backend.GetUserByName(name)
	b.change()
	return user, err
}

func TestSSSDProjectionRetriesWholeSourceFence(t *testing.T) {
	for _, always := range []bool{false, true} {
		_, backend := querytest.New(t)
		var opens, reads atomic.Int64
		service, err := identityquery.New([]identityquery.Scope{{
			DNSName: "example.test",
			Open: func(ctx context.Context) (identityquery.Backend, func() error) {
				opens.Add(1)
				before := backend.Revision.Load()
				view := *backend
				view.Context = ctx
				wrapped := changingBackend{
					Backend: &view,
					change: func() {
						if reads.Add(1) == 1 || always {
							backend.Revision.Add(1)
						}
					},
				}
				return wrapped, func() error {
					if before != backend.Revision.Load() {
						return ldapattr.ErrIdentityChanged
					}
					return nil
				}
			},
		}})
		if err != nil {
			t.Fatal(err)
		}
		responder, err := New("debian12-amd64", querytest.Borrow(service), netutil.Limits{})
		if err != nil {
			t.Fatal(err)
		}
		reply, err := response(t, responder, 0x115, text("alice"))
		if opens.Load() != 2 {
			t.Fatal("projection did not retry its whole source fence", opens.Load())
		}
		if always {
			if identityquery.CodeOf(err) != identityquery.Busy || len(reply) != 16 || binary.LittleEndian.Uint32(reply[8:]) != errAgain {
				t.Fatal("stale projection escaped", err)
			}
		} else if err != nil || binary.LittleEndian.Uint32(reply[16:]) != 1 {
			t.Fatal("stable retried projection failed", err)
		}
	}
}

func TestSSSDConstructorPolicyAndExactEncodingLimits(t *testing.T) {
	service, _ := querytest.New(t)
	borrow := querytest.Borrow(service)
	if _, err := New("auto", borrow, netutil.Limits{}); err == nil {
		t.Fatal("unknown profile accepted")
	}
	if _, err := New("debian12-amd64", nil, netutil.Limits{}); err == nil {
		t.Fatal("absent generation owner accepted")
	}
	if _, err := New("debian12-amd64", borrow, netutil.Limits{MaxBytes: ConnectionBytes - 1}); err == nil {
		t.Fatal("undersized reservation accepted")
	}
	if _, err := Capabilities("auto"); err == nil {
		t.Fatal("unknown capability profile accepted")
	}
	for _, profile := range protocol.SSSDProfiles() {
		caps, err := Capabilities(profile.ID())
		if err != nil {
			t.Fatal(err)
		}
		for _, capability := range caps {
			if strings.Contains(capability, "PWENT") || strings.Contains(capability, "GRENT") ||
				strings.Contains(capability, "CERT") || strings.Contains(capability, "SUBID") {
				t.Fatal("unimplemented capability advertised")
			}
		}
	}
	var e encoder
	e.text(strings.Repeat("x", maxBodySize-1))
	if e.err != nil || len(e.body) != maxBodySize {
		t.Fatal("exact encoder limit rejected", e.err)
	}
	e.word(0)
	if identityquery.CodeOf(e.err) != identityquery.TooLarge || len(e.body) != maxBodySize {
		t.Fatal("encoder overflow grew the body", e.err)
	}
	for _, value := range []string{"bad\x00value", "bad\nvalue", "bad\xffvalue"} {
		var bad encoder
		bad.text(value)
		if identityquery.CodeOf(bad.err) != identityquery.InvalidMapping || len(bad.body) != 0 {
			t.Fatal("invalid projected string accepted")
		}
	}
	responder, err := New("debian12-amd64", borrow, netutil.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	//lint:ignore SA1012 Verify explicit missing-context refusal at the public boundary.
	if reply, err := responder.Respond(nil, &protocol.SSSDRequest{Command: 1, Body: word(1)}); err == nil || len(reply) != 16 { //nolint:staticcheck // SA1012: intentionally test nil-context refusal.
		t.Fatal("missing request context accepted")
	}
	if reply, err := responder.Respond(t.Context(), nil); err == nil || reply != nil {
		t.Fatal("missing request accepted")
	}
}

func FuzzSSSDProjection(f *testing.F) {
	f.Add(uint32(0x11), text("alice"))
	f.Add(uint32(0x114), text(querytest.SID+"-1000"))
	f.Add(uint32(0x19), append(text("alice"), word(0)...))
	f.Fuzz(func(t *testing.T, command uint32, body []byte) {
		service, _ := querytest.New(t)
		responder, err := New("debian12-amd64", querytest.Borrow(service), netutil.Limits{})
		if err != nil {
			t.Fatal(err)
		}
		reply, _ := response(t, responder, command, body)
		if len(reply) > protocol.SSSDMaxPacket {
			t.Fatal("unbounded projection")
		}
		if binary.LittleEndian.Uint32(reply[8:]) != 0 && len(reply) != 16 {
			t.Fatal("error leaked body")
		}
	})
}
