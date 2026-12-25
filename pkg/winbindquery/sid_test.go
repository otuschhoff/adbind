package winbindquery

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/otuschhoff/adbind/internal/querytest"
	"github.com/otuschhoff/adbind/pkg/identityquery"
	"github.com/otuschhoff/adbind/pkg/ldapattr"
	"github.com/otuschhoff/adbind/pkg/netutil"
	"github.com/otuschhoff/adbind/pkg/protocol"
)

func TestNativeSIDQueriesEveryFrozenProfile(t *testing.T) {
	for _, p := range protocol.NativeWinbindProfiles() {
		t.Run(p.ID(), func(t *testing.T) {
			responder, _ := mustResponder(t, p.ID())
			for _, test := range []struct {
				domain, name, sid string
				kind              uint32
			}{
				{"EXAMPLE", "alice", fixtureSID + "-1000", 1},
				{"example.test", "extra", fixtureSID + "-2001", 2},
				{"EXAMPLE", "", fixtureSID, 3},
			} {
				request := fixtureRequest(t, p, "LOOKUPNAME", test.domain, 0)
				copy(request.Data[256:512], test.name)
				reply := successReply(t, responder, request)
				sid, err := protocol.NativeWinbindString(reply[8:264])
				if err != nil || sid != test.sid || binary.LittleEndian.Uint32(reply[264:]) != test.kind {
					t.Fatal("incorrect native name/SID/type mapping", sid, err)
				}
				reply = successReply(t, responder, fixtureRequest(t, p, "LOOKUPSID", test.sid, 0))
				domain, err := protocol.NativeWinbindString(reply[8:264])
				if err != nil || domain != "EXAMPLE" || binary.LittleEndian.Uint32(reply[520:]) != test.kind {
					t.Fatal("incorrect native SID/name/type mapping", domain, err)
				}
			}
			for _, test := range []struct{ command, input, output string }{
				{"XIDS_TO_SIDS", "G21002\nU20001\nU29999\nU20001\n", fixtureSID + "-2001\n" + fixtureSID + "-1000\n-\n" + fixtureSID + "-1000\n"},
				{"SIDS_TO_XIDS", fixtureSID + "-1000\n" + fixtureSID + "-9999\n" + fixtureSID + "-2001\n", "U20001\n\nG21002\n"},
				{"LOOKUPRIDS", "1000\n9999\n2001\n", "1 alice\n8 \n2 extra\n"},
				{"LOOKUPSIDS", fixtureSID + "-1000\n" + fixtureSID + "-9999\n" + fixtureSID + "-2001\n", "1\n" + fixtureSID + " EXAMPLE\n3\n0 1 alice\n0 8 \n0 2 extra\n"},
			} {
				request := fixtureRequest(t, p, test.command, fixtureSID, 0)
				request.Domain = "EXAMPLE"
				request.Extra = append([]byte(test.input), 0)
				reply := successReply(t, responder, request)
				if string(reply[4008:]) != test.output+"\x00" {
					t.Fatalf("%s lost ordering/type/unmapped positions: %q", test.command, reply[4008:])
				}
			}
			for _, test := range []struct {
				command string
				want    []string
			}{
				{"GETUSERSIDS", []string{fixtureSID + "-1000", fixtureSID + "-2000", fixtureSID + "-2001"}},
				{"GETUSERDOMGROUPS", []string{fixtureSID + "-1000", fixtureSID + "-2000", fixtureSID + "-2001"}},
			} {
				reply := successReply(t, responder, fixtureRequest(t, p, test.command, fixtureSID+"-1000", 0))
				lines, err := nativeLines(reply[4008:])
				if err != nil || !reflect.DeepEqual(lines, test.want) || binary.LittleEndian.Uint32(reply[8:]) != querytest.WireSize32(t, len(test.want), 0) {
					t.Fatal("native token/domain SID sets were conflated", err, lines)
				}
			}
		})
	}
}

func TestNativeSIDBatchRefusesMalformedPartialAndForeignResults(t *testing.T) {
	responder, backend := mustResponder(t, "debian12-amd64")
	for _, payload := range [][]byte{nil, []byte("U20001\n"), []byte("U20001\x00hidden\n\x00"), []byte("U20001\x00"), []byte("\n\x00"), []byte(" U20001\n\x00"), []byte("U+20001\n\x00"), []byte("B20001\n\x00"), []byte("U4294967296\n\x00"), []byte("U0\n\x00")} {
		request := fixtureRequest(t, responder.profile, "XIDS_TO_SIDS", "", 0)
		request.Extra = payload
		failureReply(t, responder, request, identityquery.InvalidRequest)
	}
	request := fixtureRequest(t, responder.profile, "XIDS_TO_SIDS", "", 0)
	request.Extra = []byte(strings.Repeat("U29999\n", maxBatchItems) + "\x00")
	reply := successReply(t, responder, request)
	if string(reply[4008:]) != strings.Repeat("-\n", maxBatchItems)+"\x00" {
		t.Fatal("exact batch item threshold was not exercised")
	}
	request.Extra = []byte(strings.Repeat("U29999\n", maxBatchItems+1) + "\x00")
	failureReply(t, responder, request, identityquery.TooLarge)
	request.Extra = []byte("U20001\nU20002\n\x00")
	backend.Users[1].SID = fixtureSID + "-1000"
	failureReply(t, responder, request, identityquery.Ambiguous)
	backend.Users[1].SID = fixtureSID + "-1001"
	request.Domain = "foreign.test"
	failureReply(t, responder, request, identityquery.InvalidRequest)
	backend.Fail = errors.New("synthetic provider unavailable")
	request.Domain = ""
	reply, err := responder.Respond(t.Context(), request)
	if !errors.Is(err, backend.Fail) || identityquery.CodeOf(err) != identityquery.Unavailable ||
		!strings.Contains(err.Error(), "map Unix IDs to SIDs") {
		t.Fatalf("SID batch failure lost its operation, classification or cause: %v", err)
	}
	if len(reply) != protocol.NativeWinbindResponseSize ||
		!bytes.Equal(reply[4:], make([]byte, protocol.NativeWinbindResponseSize-4)) {
		t.Fatal("SID batch failure exposed data on the wire")
	}
}

func TestNativeSIDBatchAtomicFenceDiscardsEncodedResults(t *testing.T) {
	service, backend := newFixture(t)
	responder, err := New("debian12-amd64", func(ctx context.Context, read func(context.Context, *identityquery.Service) error) error {
		err := read(ctx, service)
		backend.Revision.Add(1)
		return errors.Join(err, ldapattr.ErrIdentityChanged)
	}, netutil.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	request := fixtureRequest(t, responder.profile, "XIDS_TO_SIDS", "", 0)
	request.Extra = []byte("U20001\nG21002\n\x00")
	failureReply(t, responder, request, identityquery.Busy)
}

func TestNativeSIDBatchesAllNegativeEmptyAndRepeatedPositions(t *testing.T) {
	responder, _ := mustResponder(t, "debian12-amd64")
	for _, test := range []struct{ command, input, output string }{
		{"XIDS_TO_SIDS", "U29999\nG21002\nU20001\nU20001\nG29999\n", "-\n" + fixtureSID + "-2001\n" + fixtureSID + "-1000\n" + fixtureSID + "-1000\n-\n"},
		{"SIDS_TO_XIDS", fixtureSID + "-9999\n" + fixtureSID + "-2001\n" + fixtureSID + "-1000\n" + fixtureSID + "-1000\nS-1-5-21-710-131-606-1234\n", "\nG21002\nU20001\nU20001\n\n"},
		{"XIDS_TO_SIDS", "U29999\nG29999\n", "-\n-\n"},
		{"SIDS_TO_XIDS", fixtureSID + "-9999\n" + fixtureSID + "-9998\n", "\n\n"},
		{"LOOKUPRIDS", "9999\n1000\n1000\n2001\n9998\n", "8 \n1 alice\n1 alice\n2 extra\n8 \n"},
		{"XIDS_TO_SIDS", "", ""},
		{"SIDS_TO_XIDS", "", ""},
		{"LOOKUPSIDS", "", "0\n0\n"},
		{"LOOKUPRIDS", "", ""},
	} {
		request := fixtureRequest(t, responder.profile, test.command, fixtureSID, 0)
		request.Extra = append([]byte(test.input), 0)
		got := successReply(t, responder, request)
		if string(got[4008:]) != test.output+"\x00" {
			t.Fatalf("%s positional/empty batch: %q, want %q", test.command, got[4008:], test.output+"\x00")
		}
	}
}

func TestNativeSIDBatchAndMembershipFailuresDiscardEveryEncodedByte(t *testing.T) {
	service, backend := newFixture(t)
	responder, err := New("debian12-amd64", func(ctx context.Context, read func(context.Context, *identityquery.Service) error) error {
		err := read(ctx, service)
		backend.Revision.Add(1)
		return errors.Join(err, ldapattr.ErrIdentityChanged)
	}, netutil.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct{ command, input string }{
		{"XIDS_TO_SIDS", "U29999\nG29999\n"},
		{"SIDS_TO_XIDS", fixtureSID + "-9999\n" + fixtureSID + "-1000\n"},
		{"LOOKUPRIDS", "1000\n9999\n"},
		{"LOOKUPSIDS", fixtureSID + "-1000\n" + fixtureSID + "-9999\n"},
		{"GETUSERSIDS", ""},
		{"GETUSERDOMGROUPS", ""},
	} {
		sid := fixtureSID
		if strings.HasPrefix(test.command, "GETUSER") {
			sid += "-1000"
		}
		request := fixtureRequest(t, responder.profile, test.command, sid, 0)
		if test.input != "" {
			request.Extra = append([]byte(test.input), 0)
		}
		failureReply(t, responder, request, identityquery.Busy)
	}
}

func TestNativeSIDLookupBatchRejectsUnownedUnknownWithoutOmittingRows(t *testing.T) {
	responder, _ := mustResponder(t, "debian12-amd64")
	request := fixtureRequest(t, responder.profile, "LOOKUPSIDS", "", 0)
	request.Extra = []byte(fixtureSID + "-1000\nS-1-5-21-710-131-606-9999\n\x00")
	failureReply(t, responder, request, identityquery.NotFound)
}

type nativeMembershipBackend struct {
	identityquery.Backend
	modes *[]bool
}

func (b nativeMembershipBackend) NativeUserSIDs(_ string, domainOnly bool) ([]string, error) {
	*b.modes = append(*b.modes, domainOnly)
	result := []string{fixtureSID + "-1000", fixtureSID + "-2000", "S-1-5-21-710-131-606-2000", fixtureSID + "-2000"}
	if !domainOnly {
		result = append(result, "S-1-5-32-544")
	}
	return result, nil
}

func TestNativeSIDMembershipModeRetainsPrimaryUserAndForeignNestedGroups(t *testing.T) {
	_, backend := newFixture(t)
	var modes []bool
	service, err := identityquery.New([]identityquery.Scope{{
		DNSName: "example.test", Aliases: []string{"EXAMPLE"},
		Open: func(ctx context.Context) (identityquery.Backend, func() error) {
			view := *backend
			view.Context = ctx
			return nativeMembershipBackend{Backend: &view, modes: &modes}, func() error { return nil }
		},
	}})
	if err != nil {
		t.Fatal(err)
	}

	responder, err := New("debian12-amd64", fixtureBorrow(service), netutil.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	for _, command := range []string{"GETUSERDOMGROUPS", "GETUSERSIDS"} {
		reply := successReply(t, responder, fixtureRequest(t, responder.profile, command, fixtureSID+"-1000", 0))
		lines, err := nativeLines(reply[4008:])
		want := []string{fixtureSID + "-1000", fixtureSID + "-2000", "S-1-5-21-710-131-606-2000"}
		if command == "GETUSERSIDS" {
			want = append(want, "S-1-5-32-544")
		}
		if err != nil || !reflect.DeepEqual(lines, want) || binary.LittleEndian.Uint32(reply[8:]) != querytest.WireSize32(t, len(want), 0) {
			t.Fatalf("native %s guessed prefix/primary/alias semantics: %v %v", command, lines, err)
		}
	}
	if !reflect.DeepEqual(modes, []bool{true, false}) {
		t.Fatalf("native membership mode was ignored: %v", modes)
	}
}

type nativeAliasBackend struct {
	identityquery.Backend
	input *[]string
	err   error
}

func (b nativeAliasBackend) NativeAliasSIDs(_ string, members []string) ([]string, error) {
	*b.input = append([]string(nil), members...)
	if b.err != nil {
		return nil, b.err
	}
	for _, sid := range members {
		if sid == fixtureSID+"-1000" || sid == fixtureSID+"-1001" {
			return []string{fixtureSID + "-2001"}, nil
		}
	}
	return nil, nil
}

func TestNativeSIDAliasSetWireIsDistinctFromUserTokenExpansion(t *testing.T) {
	_, backend := newFixture(t)
	var input []string
	service, err := identityquery.New([]identityquery.Scope{{
		DNSName: "example.test", Aliases: []string{"EXAMPLE"},
		Open: func(ctx context.Context) (identityquery.Backend, func() error) {
			view := *backend
			view.Context = ctx
			return nativeAliasBackend{Backend: &view, input: &input}, func() error { return nil }
		},
	}})
	if err != nil {
		t.Fatal(err)
	}
	responder, err := New("debian12-amd64", fixtureBorrow(service), netutil.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		payload string
		count   uint32
		output  string
	}{
		{fixtureSID + "-1000\n" + fixtureSID + "-1001\n" + fixtureSID + "-1000\n", 1, fixtureSID + "-2001\n\x00"},
		{fixtureSID + "-2000\n", 0, "\x00"},
		{"", 0, "\x00"},
	} {
		request := fixtureRequest(t, responder.profile, "GETSIDALIASES", fixtureSID, 0)
		if test.payload != "" {
			request.Extra = append([]byte(test.payload), 0)
		}
		data, extra, err := responder.sid(t.Context(), service, "GETSIDALIASES", request)
		if err != nil || binary.LittleEndian.Uint32(data) != test.count || string(extra) != test.output {
			t.Fatalf("native arbitrary alias wire response: %v %q %v", data, extra, err)
		}
	}
	request := fixtureRequest(t, responder.profile, "GETSIDALIASES", fixtureSID, 0)
	request.Extra = []byte("malformed\n\x00")
	if data, extra, err := responder.sid(t.Context(), service, "GETSIDALIASES", request); data != nil || extra != nil || identityquery.CodeOf(err) != identityquery.InvalidRequest {
		t.Fatalf("malformed arbitrary set produced alias result: %v %v %v", data, extra, err)
	}
}

func TestNativeSIDAliasSetMissingProviderNeverFakesEmptySuccess(t *testing.T) {
	_, backend := newFixture(t)
	service, err := identityquery.New([]identityquery.Scope{{
		DNSName: "example.test", Aliases: []string{"EXAMPLE"},
		Open: func(ctx context.Context) (identityquery.Backend, func() error) {
			view := *backend
			view.Context = ctx
			return struct{ identityquery.Backend }{&view}, func() error { return nil }
		},
	}})
	if err != nil {
		t.Fatal(err)
	}
	responder, _ := mustResponder(t, "debian12-amd64")
	request := fixtureRequest(t, responder.profile, "GETSIDALIASES", fixtureSID, 0)
	request.Extra = []byte(fixtureSID + "-1000\n\x00")
	if data, extra, err := responder.sid(t.Context(), service, "GETSIDALIASES", request); data != nil || extra != nil || identityquery.CodeOf(err) != identityquery.Unsupported {
		t.Fatalf("user token approximated arbitrary aliases: %v %v %v", data, extra, err)
	}
}

type nativeAliasNameBackend struct{ identityquery.Backend }

func (b nativeAliasNameBackend) NativeSIDNameType(sid string) (uint32, error) {
	if sid == fixtureSID+"-2001" {
		return 4, nil
	}
	return 1, nil
}

func TestNativeSIDAliasNameWireTypeDoesNotChangeUnixIDBatchType(t *testing.T) {
	_, backend := newFixture(t)
	service, err := identityquery.New([]identityquery.Scope{{
		DNSName: "example.test", Aliases: []string{"EXAMPLE"},
		Open: func(ctx context.Context) (identityquery.Backend, func() error) {
			view := *backend
			view.Context = ctx
			return nativeAliasNameBackend{&view}, func() error { return nil }
		},
	}})
	if err != nil {
		t.Fatal(err)
	}
	responder, err := New("debian12-amd64", fixtureBorrow(service), netutil.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	reply := successReply(t, responder, fixtureRequest(t, responder.profile, "LOOKUPSID", fixtureSID+"-2001", 0))
	if got := binary.LittleEndian.Uint32(reply[520:]); got != 4 {
		t.Fatalf("SID_NAME_ALIAS was conflated with semantic Group: %d", got)
	}
	nameRequest := fixtureRequest(t, responder.profile, "LOOKUPNAME", "EXAMPLE", 0)
	copy(nameRequest.Data[256:512], "extra")
	if reply := successReply(t, responder, nameRequest); binary.LittleEndian.Uint32(reply[264:]) != 4 {
		t.Fatalf("native name lookup lost alias type: %d", binary.LittleEndian.Uint32(reply[264:]))
	}
	for _, test := range []struct{ command, input, output string }{
		{"LOOKUPRIDS", "2001\n", "4 extra\n\x00"},
		{"LOOKUPSIDS", fixtureSID + "-2001\n", "1\n" + fixtureSID + " EXAMPLE\n1\n0 4 extra\n\x00"},
	} {
		request := fixtureRequest(t, responder.profile, test.command, fixtureSID, 0)
		request.Extra = append([]byte(test.input), 0)
		if reply := successReply(t, responder, request); string(reply[4008:]) != test.output {
			t.Fatalf("%s lost native alias type: %q", test.command, reply[4008:])
		}
	}
	request := fixtureRequest(t, responder.profile, "SIDS_TO_XIDS", "", 0)
	request.Extra = []byte(fixtureSID + "-2001\n\x00")
	if reply := successReply(t, responder, request); string(reply[4008:]) != "G21002\n\x00" {
		t.Fatalf("alias type leaked into POSIX ID batch: %q", reply[4008:])
	}
}

func TestNativeSIDBatchMemoizationAndControlCharRejection(t *testing.T) {
	responder, backend := mustResponder(t, "debian12-amd64")

	// Control characters inside batch elements must be rejected.
	for _, bad := range [][]byte{
		[]byte("S-1-5-21-5-7-6-1000\x1b\n\x00"),
		[]byte("S-1-5-21-5-7-6-\t1000\n\x00"),
		[]byte("S-1-5-21-5-7-6-1000\x7f\n\x00"),
	} {
		if _, err := nativeLines(bad); identityquery.CodeOf(err) != identityquery.InvalidRequest {
			t.Fatalf("nativeLines(%q) = %v, want InvalidRequest", bad, err)
		}
	}

	// Duplicate SIDs in one LOOKUPSIDS batch should be memoized rather than
	// re-querying the backend for every repetition.
	singleReq := fixtureRequest(t, responder.profile, protocol.CmdNameLookupSIDs, "", 0)
	singleReq.Domain = "EXAMPLE"
	singleReq.Extra = []byte(fixtureSID + "-1000\n\x00")
	backend.Calls.Store(0)
	_ = successReply(t, responder, singleReq)
	singleCalls := backend.Calls.Load()

	dupReq := fixtureRequest(t, responder.profile, protocol.CmdNameLookupSIDs, "", 0)
	dupReq.Domain = "EXAMPLE"
	dupReq.Extra = []byte(strings.Repeat(fixtureSID+"-1000\n", 8) + "\x00")
	backend.Calls.Store(0)
	reply := successReply(t, responder, dupReq)
	dupCalls := backend.Calls.Load()

	want := "1\n" + fixtureSID + " EXAMPLE\n8\n" + strings.Repeat("0 1 alice\n", 8) + "\x00"
	if string(reply[4008:]) != want {
		t.Fatalf("memoized LOOKUPSIDS output = %q, want %q", reply[4008:], want)
	}
	if dupCalls != singleCalls {
		t.Fatalf("duplicate LOOKUPSIDS batch made %d backend calls, want %d (memoized)", dupCalls, singleCalls)
	}

	// Duplicate SIDs in encodeNativeSIDBatch (SIDS_TO_XIDS with domain check)
	// should memoize domain-ownership lookups as well.
	service, singleBackend := newFixture(t)
	lines := make([]string, 8)
	results := make([]string, 8)
	for i := range lines {
		lines[i] = fixtureSID + "-1000"
		results[i] = "U20001"
	}
	singleBackend.Calls.Store(0)
	extra, err := encodeNativeSIDBatch(t.Context(), service, protocol.CmdNameSIDsToXIDs, "example.test", lines[:1], results[:1])
	if err != nil || string(extra) != "U20001\n\x00" {
		t.Fatalf("single encodeNativeSIDBatch = (%q, %v)", extra, err)
	}
	oneBatchCalls := singleBackend.Calls.Load()

	singleBackend.Calls.Store(0)
	extra, err = encodeNativeSIDBatch(t.Context(), service, protocol.CmdNameSIDsToXIDs, "example.test", lines, results)
	if err != nil || string(extra) != strings.Repeat("U20001\n", 8)+"\x00" {
		t.Fatalf("dup encodeNativeSIDBatch = (%q, %v)", extra, err)
	}
	if got := singleBackend.Calls.Load(); got != oneBatchCalls {
		t.Fatalf("duplicate encodeNativeSIDBatch made %d backend calls, want %d (memoized)", got, oneBatchCalls)
	}
}
