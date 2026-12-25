package winbindquery

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"math"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/internal/querytest"
	"github.com/otuschhoff/adbind/pkg/identityquery"
	"github.com/otuschhoff/adbind/pkg/netutil"
	"github.com/otuschhoff/adbind/pkg/protocol"
)

func fixtureRequest(t testing.TB, p protocol.NativeWinbindProfile, name, text string, id uint32) *protocol.NativeWinbindRequest {
	t.Helper()
	for raw := uint32(0); ; raw++ {
		command, ok := p.Command(raw)
		if !ok {
			t.Fatalf("unknown fixture command %s", name)
		}
		if command == name {
			request := &protocol.NativeWinbindRequest{Command: raw, Data: make([]byte, protocol.NativeWinbindRequestData)}
			if text != "" {
				copy(request.Data, text)
			} else {
				binary.LittleEndian.PutUint32(request.Data, id)
			}
			return request
		}
	}
}

func mustResponder(t *testing.T, id string) (*Responder, *fixtureBackend) {
	t.Helper()
	service, backend := newFixture(t)
	responder, err := New(id, fixtureBorrow(service), netutil.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	return responder, backend
}

func successReply(t *testing.T, responder *Responder, request *protocol.NativeWinbindRequest) []byte {
	t.Helper()
	reply, err := responder.Respond(t.Context(), request)
	if err != nil || len(reply) < protocol.NativeWinbindResponseSize || binary.LittleEndian.Uint32(reply[4:]) != 2 {
		t.Fatalf("native query failed: %v", err)
	}
	if binary.LittleEndian.Uint32(reply) != querytest.WireSize32(t, len(reply), 0) || !bytes.Equal(reply[4000:4008], make([]byte, 8)) {
		t.Fatal("native reply length/pointer invalid")
	}
	return reply
}

func failureReply(t *testing.T, responder *Responder, request *protocol.NativeWinbindRequest, code identityquery.Code) {
	t.Helper()
	reply, err := responder.Respond(t.Context(), request)
	if identityquery.CodeOf(err) != code || len(reply) != protocol.NativeWinbindResponseSize ||
		!bytes.Equal(reply[4:], make([]byte, protocol.NativeWinbindResponseSize-4)) {
		t.Fatalf("failure was not an explicit empty native error: code=%s err=%v size=%d", code, err, len(reply))
	}
}

func TestNativePOSIXQueriesEveryFrozenProfile(t *testing.T) {
	for _, p := range protocol.NativeWinbindProfiles() {
		t.Run(p.ID(), func(t *testing.T) {
			responder, backend := mustResponder(t, p.ID())
			for _, command := range []string{"GETPWNAM", "GETPWUID", "GETPWSID"} {
				name, id := "", uint32(20001)
				switch command {
				case "GETPWNAM":
					name = "EXAMPLE\\alice"
				case "GETPWSID":
					name = fixtureSID + "-1000"
				}
				request := fixtureRequest(t, p, command, name, id)
				request.WBFlags = fromNSS
				request.Domain = "example.test"
				reply := successReply(t, responder, request)
				account, err := protocol.NativeWinbindString(reply[8:264])
				if err != nil || account != "EXAMPLE\\alice" ||
					binary.LittleEndian.Uint32(reply[520:]) != 20001 ||
					binary.LittleEndian.Uint32(reply[524:]) != 21001 {
					t.Fatal("incorrect native passwd projection", account, err)
				}
			}
			for _, command := range []string{"GETGRNAM", "GETGRGID"} {
				name := ""
				if command == "GETGRNAM" {
					name = "extra@example.test"
				}
				reply := successReply(t, responder, fixtureRequest(t, p, command, name, 21002))
				if binary.LittleEndian.Uint32(reply[520:]) != 21002 ||
					binary.LittleEndian.Uint32(reply[524:]) != 2 ||
					binary.LittleEndian.Uint32(reply[528:]) != 0 ||
					string(reply[4008:]) != "EXAMPLE\\alice,EXAMPLE\\bob\x00" {
					t.Fatal("incorrect native group/member projection")
				}
			}
			reply := successReply(t, responder, fixtureRequest(t, p, "GETGROUPS", "alice@EXAMPLE", 0))
			if len(reply) != 4016 || binary.LittleEndian.Uint32(reply[8:]) != 2 ||
				binary.LittleEndian.Uint32(reply[4008:]) != 21001 ||
				binary.LittleEndian.Uint32(reply[4012:]) != 21002 {
				t.Fatal("native initgroups omitted primary or duplicated membership")
			}
			failureReply(t, responder, fixtureRequest(t, p, "GETPWNAM", "absent", 0), identityquery.NotFound)
			for _, id := range []uint32{0, math.MaxUint32} {
				failureReply(t, responder, fixtureRequest(t, p, "GETPWUID", "", id), identityquery.InvalidRequest)
			}
			request := fixtureRequest(t, p, "GETPWUID", "", 20001)
			request.Domain = "foreign.test"
			failureReply(t, responder, request, identityquery.InvalidRequest)
			request = fixtureRequest(t, p, "GETPWNAM", "foreign\\alice", 0)
			request.Domain = "EXAMPLE"
			failureReply(t, responder, request, identityquery.InvalidRequest)
			before := backend.Calls.Load()
			for _, command := range []string{"PAM_AUTH", "PAM_AUTH_CRAP", "ALLOCATE_UID", "CHECK_MACHACC", "CHANGE_MACHACC", "SETPWENT", "GETPWENT", "GETGRENT", "PRIV_PIPE_DIR", "DUAL_NDRCMD", "CCACHE_SAVE"} {
				failureReply(t, responder, fixtureRequest(t, p, command, "never-dispatch", 0), identityquery.Unsupported)
			}
			failureReply(t, responder, &protocol.NativeWinbindRequest{Command: math.MaxUint32, Data: make([]byte, protocol.NativeWinbindRequestData)}, identityquery.Unsupported)
			if before != backend.Calls.Load() {
				t.Fatal("unsupported/native credential command reached semantic backend")
			}
		})
	}
}

func TestNativePOSIXRepresentationLimits(t *testing.T) {
	responder, backend := mustResponder(t, "debian12-amd64")
	p := responder.profile
	backend.Users[0].Gecos = strings.Repeat("g", 255)
	successReply(t, responder, fixtureRequest(t, p, "GETPWNAM", "alice", 0))
	backend.Users[0].Gecos += "g"
	failureReply(t, responder, fixtureRequest(t, p, "GETPWNAM", "alice", 0), identityquery.InvalidMapping)
	backend.Users[0].Gecos = "Alice"
	for _, delta := range []int{0, 1} {
		backend.Users[0].Username = strings.Repeat("a", protocol.NativeWinbindMaxExtra-9+delta)
		backend.Groups[0].Members = []string{backend.Users[0].Username}
		request := fixtureRequest(t, p, "GETGRGID", "", 21001)
		if delta == 0 {
			reply := successReply(t, responder, request)
			if len(reply)-protocol.NativeWinbindResponseSize != protocol.NativeWinbindMaxExtra {
				t.Fatal("exact native group payload threshold not exercised")
			}
		} else {
			failureReply(t, responder, request, identityquery.TooLarge)
		}
	}
}

func TestNativeVersionReply(t *testing.T) {
	data, extra, err := nativeVersionReply(32)
	if err != nil || len(extra) != 0 || !bytes.Equal(data, []byte{32, 0, 0, 0}) {
		t.Fatalf("nativeVersionReply(32) = %x, %x, %v; want a uint32 version and no extra data", data, extra, err)
	}
	data, extra, err = nativeVersionReply(-1)
	if data != nil || extra != nil || identityquery.CodeOf(err) != identityquery.InvalidMapping {
		t.Fatalf("nativeVersionReply(-1) = %x, %x, %v; want InvalidMapping and no data", data, extra, err)
	}
}

func TestNativeQueryValidationAndUnavailableProvider(t *testing.T) {
	responder, _ := mustResponder(t, "debian12-amd64")
	bootstrap := fixtureRequest(t, responder.profile, "INTERFACE_VERSION", "", 0)
	bootstrap.WBFlags = 0x800
	successReply(t, responder, bootstrap)
	notBootstrap := fixtureRequest(t, responder.profile, "PING", "", 0)
	notBootstrap.WBFlags = 0x800
	failureReply(t, responder, notBootstrap, identityquery.Unsupported)
	for _, request := range []*protocol.NativeWinbindRequest{nil, {}, {Data: make([]byte, protocol.NativeWinbindRequestData-1)}} {
		failureReply(t, responder, request, identityquery.InvalidRequest)
	}
	request := fixtureRequest(t, responder.profile, "GETPWNAM", "alice", 0)
	request.WBFlags = 0x400
	failureReply(t, responder, request, identityquery.Unsupported)
	request.WBFlags, request.Flags = 0, fromNSS
	failureReply(t, responder, request, identityquery.Unsupported)
	request.Flags, request.Extra = 0, []byte{1}
	failureReply(t, responder, request, identityquery.InvalidRequest)
	request.Extra = nil
	for i := 0; i < 256; i++ {
		request.Data[i] = 'x'
	}
	failureReply(t, responder, request, identityquery.InvalidRequest)
	responder.borrow = fixtureBorrow(nil)
	failureReply(t, responder, fixtureRequest(t, responder.profile, "GETPWNAM", "alice", 0), identityquery.Unavailable)
	for _, test := range []struct {
		id     string
		borrow identityquery.Borrow
		limits netutil.Limits
	}{
		{"32", fixtureBorrow(nil), netutil.Limits{}},
		{"debian12-amd64", nil, netutil.Limits{}},
		{"debian12-amd64", fixtureBorrow(nil), netutil.Limits{IOTimeout: -1}},
		{"debian12-amd64", fixtureBorrow(nil), netutil.Limits{MaxBytes: ConnectionBytes - 1}},
	} {
		if _, err := New(test.id, test.borrow, test.limits); err == nil {
			t.Fatal("accepted invalid native responder configuration")
		}
	}
}

func requestPacket(t testing.TB, p protocol.NativeWinbindProfile, request *protocol.NativeWinbindRequest) []byte {
	packet := make([]byte, p.RequestSize()+len(request.Extra))
	binary.LittleEndian.PutUint32(packet, querytest.WireSize32(t, p.RequestSize(), 0))
	binary.LittleEndian.PutUint32(packet[4:], request.Command)
	binary.LittleEndian.PutUint32(packet[16:], request.WBFlags)
	binary.LittleEndian.PutUint32(packet[20:], request.Flags)
	copy(packet[24:280], request.Domain)
	copy(packet[p.DataOffset():], request.Data)
	binary.LittleEndian.PutUint32(packet[p.ExtraLenOffset():], querytest.WireSize32(t, len(request.Extra), 0))
	copy(packet[p.RequestSize():], request.Extra)
	return packet
}

func readReply(reader io.Reader) ([]byte, error) {
	header := make([]byte, 4)
	if _, err := io.ReadFull(reader, header); err != nil {
		return nil, err
	}
	length := binary.LittleEndian.Uint32(header)
	if length < protocol.NativeWinbindResponseSize || length > protocol.NativeWinbindResponseSize+protocol.NativeWinbindMaxExtra {
		return nil, errors.New("invalid reply length")
	}
	reply := make([]byte, length)
	copy(reply, header)
	_, err := io.ReadFull(reader, reply[4:])
	return reply, err
}

func TestNativeServeNegotiationPrecedesAnyProviderWork(t *testing.T) {
	for _, negotiate := range []bool{false, true} {
		responder, backend := mustResponder(t, "debian12-amd64")
		server, client := net.Pipe()
		done := make(chan error, 1)
		go func() {
			defer func() {
				if err := server.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
					t.Error(err)
				}
			}()
			done <- responder.Serve(t.Context(), server)
		}()
		t.Cleanup(func() {
			if err := client.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
				t.Error(err)
			}
		})
		var packets []byte
		if negotiate {
			packets = requestPacket(t, responder.profile, fixtureRequest(t, responder.profile, "INTERFACE_VERSION", "", 0))
		}
		packets = append(packets, requestPacket(t, responder.profile, fixtureRequest(t, responder.profile, "GETPWNAM", "alice", 0))...)
		written := make(chan error, 1)
		go func() {
			_, err := client.Write(packets)
			written <- err
		}()
		if negotiate {
			reply, err := readReply(client)
			if err != nil || binary.LittleEndian.Uint32(reply[8:]) != 32 {
				t.Fatal("native interface negotiation failed", err)
			}
		}
		reply, err := readReply(client)
		if err != nil {
			t.Fatal(err)
		}
		if (binary.LittleEndian.Uint32(reply[4:]) == 2) != negotiate || (backend.Calls.Load() > 0) != negotiate {
			t.Fatal("native provider work occurred before negotiation or valid request failed")
		}
		if err := <-written; err != nil {
			t.Fatal(err)
		}
		if err := client.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			t.Error(err)
		}
		if err := <-done; negotiate && err != nil && !errors.Is(err, io.ErrClosedPipe) {
			t.Fatal(err)
		}
	}
}

func TestNativeProviderRequestTimeout(t *testing.T) {
	responder, _ := mustResponder(t, "debian12-amd64")
	responder.borrow = func(ctx context.Context, _ func(context.Context, *identityquery.Service) error) error {
		<-ctx.Done()
		return ctx.Err()
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Millisecond)
	defer cancel()
	response, err := responder.Respond(ctx, fixtureRequest(t, responder.profile, "GETPWUID", "", 20001))
	if response == nil || !errors.Is(err, context.DeadlineExceeded) || binary.LittleEndian.Uint32(response[4:]) != 0 {
		t.Fatal("native request deadline became identity success", err)
	}
}

func TestWinbindHardeningGuardsAndBatchCancellation(t *testing.T) {
	service, _ := newFixture(t)

	// Uninvoked Borrow callback must fail with Unavailable instead of WINBINDD_OK.
	noopBorrow := func(context.Context, func(context.Context, *identityquery.Service) error) error {
		return nil
	}
	responder, err := NewWithEnumeration("debian12-amd64", noopBorrow, netutil.Limits{MaxBytes: EnumerationConnectionBytes}, true)
	if err != nil {
		t.Fatal(err)
	}
	if _, checkErr := responder.Respond(t.Context(), fixtureRequest(t, responder.profile, protocol.CmdNameGetPWName, "alice", 0)); identityquery.CodeOf(checkErr) != identityquery.Unavailable {
		t.Fatalf("noop borrow Respond = %v, want Unavailable", checkErr)
	}
	var session identityquery.EnumerationSession
	defer session.Close()
	if _, _, checkErr := responder.enumerate(t.Context(), protocol.CmdNameSetPWEnt, fixtureRequest(t, responder.profile, protocol.CmdNameSetPWEnt, "", 0), &session); identityquery.CodeOf(checkErr) != identityquery.Unavailable {
		t.Fatalf("noop borrow enumerate = %v, want Unavailable", checkErr)
	}

	// Nil user/group records and truncated group enumeration rows must fail cleanly without panicking.
	if _, checkErr := nativeUserRecord(t.Context(), service, nil); identityquery.CodeOf(checkErr) != identityquery.InvalidMapping {
		t.Fatalf("nativeUserRecord(nil) = %v, want InvalidMapping", checkErr)
	}
	if _, checkErr := nativeGroupRecord(t.Context(), service, nil); identityquery.CodeOf(checkErr) != identityquery.InvalidMapping {
		t.Fatalf("nativeGroupRecord(nil) = %v, want InvalidMapping", checkErr)
	}
	if _, _, checkErr := appendNativeEnumerationPage(protocol.CmdNameGetGREnt, false, []identityquery.EnumerationRecord{{Data: make([]byte, 16)}}); identityquery.CodeOf(checkErr) != identityquery.InvalidMapping {
		t.Fatalf("appendNativeEnumerationPage(truncated group) = %v, want InvalidMapping", checkErr)
	}

	// Canceled context must abort SID batch encoding and lookup loops immediately.
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	if _, checkErr := encodeNativeSIDBatch(canceled, service, protocol.CmdNameSIDsToXIDs, "", []string{"S-1-5-21-5-7-6-1001"}, []string{"U20001"}); !errors.Is(checkErr, context.Canceled) {
		t.Fatalf("encodeNativeSIDBatch(canceled) = %v, want context.Canceled", checkErr)
	}
	if _, _, checkErr := lookupBatch(canceled, service, protocol.CmdNameLookupSIDs, fixtureRequest(t, responder.profile, protocol.CmdNameLookupSIDs, "", 0), "", []string{"S-1-5-21-5-7-6-1001"}); !errors.Is(checkErr, context.Canceled) {
		t.Fatalf("lookupBatch(canceled) = %v, want context.Canceled", checkErr)
	}

	// Verify NUL-terminated single-buffer SID set encoding.
	data, extra, err := nativeSIDSetResponse([]string{"S-1-5-21-5-7-6-1001", "S-1-5-21-5-7-6-2001"})
	if err != nil {
		t.Fatalf("nativeSIDSetResponse: %v", err)
	}
	if binary.LittleEndian.Uint32(data) != 2 || !bytes.Equal(extra, []byte("S-1-5-21-5-7-6-1001\nS-1-5-21-5-7-6-2001\n\x00")) {
		t.Fatalf("unexpected nativeSIDSetResponse output: count=%d extra=%q", binary.LittleEndian.Uint32(data), extra)
	}
}
