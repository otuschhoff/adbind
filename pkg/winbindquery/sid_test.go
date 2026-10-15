package winbindquery

import (
	"context"
	"encoding/binary"
	"errors"
	"reflect"
	"strings"
	"testing"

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
				{"GETUSERDOMGROUPS", []string{fixtureSID + "-2000", fixtureSID + "-2001"}},
			} {
				reply := successReply(t, responder, fixtureRequest(t, p, test.command, fixtureSID+"-1000", 0))
				lines, err := nativeLines(reply[4008:])
				if err != nil || !reflect.DeepEqual(lines, test.want) || binary.LittleEndian.Uint32(reply[8:]) != uint32(len(test.want)) {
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
	backend.users[1].SID = fixtureSID + "-1000"
	failureReply(t, responder, request, identityquery.Ambiguous)
	backend.users[1].SID = fixtureSID + "-1001"
	request.Domain = "foreign.test"
	failureReply(t, responder, request, identityquery.InvalidRequest)
	backend.fail = errors.New("synthetic provider unavailable")
	request.Domain = ""
	failureReply(t, responder, request, identityquery.Unavailable)
}

func TestNativeSIDBatchAtomicFenceDiscardsEncodedResults(t *testing.T) {
	service, backend := newFixture(t)
	responder, err := New("debian12-amd64", func(ctx context.Context, read func(context.Context, *identityquery.Service) error) error {
		err := read(ctx, service)
		backend.revision.Add(1)
		return errors.Join(err, ldapattr.ErrIdentityChanged)
	}, netutil.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	request := fixtureRequest(t, responder.profile, "XIDS_TO_SIDS", "", 0)
	request.Extra = []byte("U20001\nG21002\n\x00")
	failureReply(t, responder, request, identityquery.Busy)
}
