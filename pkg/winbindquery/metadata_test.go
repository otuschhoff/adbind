package winbindquery

import (
	"encoding/binary"
	"testing"

	"github.com/otuschhoff/adbind/pkg/identityquery"
	"github.com/otuschhoff/adbind/pkg/protocol"
)

func TestNativeControllerMetadataAndFlagLocationsEveryProfile(t *testing.T) {
	for _, profile := range protocol.NativeWinbindProfiles() {
		t.Run(profile.ID(), func(t *testing.T) {
			responder, _ := mustResponder(t, profile.ID())
			borrows := nativeBorrowCounter(responder)
			get := fixtureRequest(t, profile, "GETDCNAME", "", 0)
			get.Domain = "EXAMPLE"
			reply := successReply(t, responder, get)
			if got, _ := protocol.NativeWinbindString(reply[8:264]); got != "dc.example.test" {
				t.Fatal("GETDCNAME fabricated controller name", got)
			}
			for _, header := range []bool{false, true} {
				request := fixtureRequest(t, profile, "DSGETDCNAME", "example.test", 0)
				if header {
					request.Flags = dsDirectoryRequired | dsIPRequired | dsReturnDNSName
				} else {
					binary.LittleEndian.PutUint32(request.Data[768:], dsDirectoryRequired|dsIPRequired|dsReturnDNSName)
				}
				copy(request.Data[256:512], fixtureGUID)
				copy(request.Data[512:768], "Fixture-Site")
				reply := successReply(t, responder, request)
				for offset, want := range map[int]string{
					8: `\\dc.example.test`, 264: `\\192.0.2.10`,
					524: fixtureGUID, 780: "example.test", 1036: "example.test", 1296: "Fixture-Site", 1552: "",
				} {
					got, err := protocol.NativeWinbindString(reply[offset : offset+256])
					if err != nil || got != want {
						t.Fatalf("metadata offset %d: %q != %q (%v)", offset, got, want, err)
					}
				}
				if binary.LittleEndian.Uint32(reply[520:]) != 1 || binary.LittleEndian.Uint32(reply[1292:]) != dsObservedFlags {
					t.Fatal("address type or observed-only capabilities incorrect")
				}
			}
			for _, flags := range []uint32{1, 0x40, 0x400, 0x800, 0x1000, 0x80000000, dsIsDNSName | dsIsFlatName} {
				request := fixtureRequest(t, profile, "DSGETDCNAME", "example.test", 0)
				binary.LittleEndian.PutUint32(request.Data[768:], flags)
				before := borrows.Load()
				failureReply(t, responder, request, identityquery.Unsupported)
				if borrows.Load() != before {
					t.Fatal("unsupported rediscovery/GC/KDC/time/writable/flat semantics reached provider")
				}
			}
			for _, mutate := range []func(*protocol.NativeWinbindRequest){
				func(r *protocol.NativeWinbindRequest) { r.Domain = "foreign.test" },
				func(r *protocol.NativeWinbindRequest) { copy(r.Data[256:512], "87654321-1234-5678-9abc-123456789abc") },
				func(r *protocol.NativeWinbindRequest) { copy(r.Data[512:768], "Other-Site") },
			} {
				request := fixtureRequest(t, profile, "DSGETDCNAME", "example.test", 0)
				mutate(request)
				reply, err := responder.Respond(t.Context(), request)
				if err == nil || len(reply) != 4008 || binary.LittleEndian.Uint32(reply[4:]) != 0 {
					t.Fatal("unavailable domain/GUID/site became metadata success")
				}
			}
		})
	}
}

func TestEveryFrozenCommandHasPublicPolicyAndUnsupportedCannotBorrow(t *testing.T) {
	for _, profile := range protocol.NativeWinbindProfiles() {
		responder, _ := mustResponder(t, profile.ID())
		borrows := nativeBorrowCounter(responder)
		policies, err := CommandPolicies(profile.ID())
		if err != nil {
			t.Fatal(err)
		}
		commands, err := protocol.NativeCommands(profile.InterfaceVersion())
		if err != nil || len(policies) != len(commands) {
			t.Fatal("incomplete source command policy", err)
		}
		for _, policy := range policies {
			if policy.Name == "" || policy.Reason == "" {
				t.Fatal("source command has no explicit decision", policy)
			}
			if !policy.Supported {
				before := borrows.Load()
				failureReply(t, responder, fixtureRequest(t, profile, policy.Name, "", 0), identityquery.Unsupported)
				if borrows.Load() != before {
					t.Fatal("unsupported/credential/internal/mutating command reached provider", policy.Name)
				}
			}

		}
	}
}

func TestNativeControllerRefusesMalformedFlagsFieldsAndProviderFailure(t *testing.T) {
	responder, backend := mustResponder(t, "debian12-amd64")
	request := fixtureRequest(t, responder.profile, "DSGETDCNAME", "example.test", 0)
	request.Flags = dsDirectoryRequired
	binary.LittleEndian.PutUint32(request.Data[768:], dsIPRequired)
	failureReply(t, responder, request, identityquery.InvalidRequest)
	request.Flags = 0
	for i := 256; i < 512; i++ {
		request.Data[i] = 'x'
	}
	failureReply(t, responder, request, identityquery.InvalidRequest)
	request = fixtureRequest(t, responder.profile, "DSGETDCNAME", "example.test", 0)
	request.Extra = []byte("unexpected\x00")
	failureReply(t, responder, request, identityquery.InvalidRequest)
	request.Extra = nil
	backend.Fail = queryError(identityquery.Unavailable, "synthetic metadata provider failure")
	failureReply(t, responder, request, identityquery.Unavailable)
}
