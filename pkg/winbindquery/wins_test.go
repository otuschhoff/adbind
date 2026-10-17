package winbindquery

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/otuschhoff/adbind/pkg/identityquery"
	"github.com/otuschhoff/adbind/pkg/netutil"
	"github.com/otuschhoff/adbind/pkg/protocol"
	"github.com/otuschhoff/adbind/pkg/wins"
)

type winsFixture struct {
	addresses []netip.Addr
	names     []string
	cause     error
	calls     int
	cancel    context.CancelFunc
}

func (f *winsFixture) LookupName(_ context.Context, name string) ([]netip.Addr, error) {
	f.calls++
	if f.cancel != nil {
		f.cancel()
	}
	return f.addresses, f.cause
}

func (f *winsFixture) LookupAddress(_ context.Context, address netip.Addr) ([]string, error) {
	f.calls++
	if f.cancel != nil {
		f.cancel()
	}
	return f.names, f.cause
}

func winsResponder(t *testing.T, profile string, provider wins.Resolver) *Responder {
	t.Helper()
	responder, err := NewWithOptions(profile, func(context.Context, func(context.Context, *identityquery.Service) error) error {
		t.Error("NetBIOS query borrowed AD identity backend")
		return errors.New("directory unavailable")
	}, netutil.Limits{}, Options{WINS: provider})
	if err != nil {
		t.Fatal(err)
	}
	return responder
}

func TestWINSNativeProfilesExactTextAndNoADDependency(t *testing.T) {
	for _, profile := range protocol.NativeWinbindProfiles() {
		t.Run(profile.ID(), func(t *testing.T) {
			provider := &winsFixture{addresses: []netip.Addr{netip.MustParseAddr("192.0.2.8"), netip.MustParseAddr("192.0.2.7")}, names: []string{"Server", "ALIAS", "Server"}}
			responder := winsResponder(t, profile.ID(), provider)
			for command, input := range map[string]string{"WINS_BYNAME": "Server", "WINS_BYIP": "192.0.2.7"} {
				reply := successReply(t, responder, fixtureRequest(t, profile, command, input, 0))
				got, err := protocol.NativeWinbindString(reply[8:264])
				want := "192.0.2.8 192.0.2.7\tServer\n"
				if command == "WINS_BYIP" {
					want = "192.0.2.7\tServer ALIAS Server\n"
				}
				if err != nil || got != want || len(reply) != protocol.NativeWinbindResponseSize || !bytes.Equal(reply[264:], make([]byte, len(reply)-264)) {
					t.Fatal("native NetBIOS payload changed", command, got, err)
				}
			}
			provider.names = nil
			reply := successReply(t, responder, fixtureRequest(t, profile, "WINS_BYIP", "192.0.2.7", 0))
			got, err := protocol.NativeWinbindString(reply[8:264])
			if err != nil || got != "192.0.2.7\n" {
				t.Fatal("valid empty selection lost original success/no-tab contract", got, err)
			}
			active, err := OptionsCapabilities(profile.ID(), Options{WINS: provider})
			if err != nil || !slices.Contains(active, "WINS_BYNAME") || !slices.Contains(active, "WINS_BYIP") {
				t.Fatal(active, err)
			}
			inactive, err := Capabilities(profile.ID())
			if err != nil || slices.Contains(inactive, "WINS_BYNAME") || slices.Contains(inactive, "WINS_BYIP") {
				t.Fatal("default capabilities advertised absent provider", inactive, err)
			}
			disabled := winsResponder(t, profile.ID(), nil)
			failureReply(t, disabled, fixtureRequest(t, profile, "WINS_BYNAME", "Server", 0), identityquery.Unsupported)
			failureReply(t, disabled, fixtureRequest(t, profile, "WINS_BYIP", "192.0.2.7", 0), identityquery.Unsupported)
			if provider.calls != 3 {
				t.Fatal("disabled lookup reached provider", provider.calls)
			}
		})
	}
}

func TestWINSNativeTypedFailuresAndRequestRefusals(t *testing.T) {
	provider := &winsFixture{addresses: []netip.Addr{netip.MustParseAddr("192.0.2.7")}, names: []string{"Server"}}
	r := winsResponder(t, "debian12-amd64", provider)
	for _, command := range []string{"WINS_BYNAME", "WINS_BYIP"} {
		input := "Server"
		if command == "WINS_BYIP" {
			input = "192.0.2.7"
		}
		for cause, want := range map[error]identityquery.Code{
			wins.ErrNotFound: identityquery.NotFound, wins.ErrDenied: identityquery.Denied, wins.ErrTooLarge: identityquery.TooLarge,
			wins.ErrMalformed: identityquery.InvalidMapping, wins.ErrUnavailable: identityquery.Unavailable, wins.ErrInvalid: identityquery.InvalidRequest,
			context.Canceled: identityquery.Cancelled, context.DeadlineExceeded: identityquery.Deadline, errors.New("offline"): identityquery.Unavailable,
		} {
			provider.cause = cause
			failureReply(t, r, fixtureRequest(t, r.profile, command, input, 0), want)
		}
	}
	provider.cause = nil
	before := provider.calls
	for _, input := range []string{"", strings.Repeat("s", 16), " trailing", "trailing ", "\u00e9", "*", "Server\n"} {
		request := fixtureRequest(t, r.profile, "WINS_BYNAME", input, 0)
		failureReply(t, r, request, identityquery.InvalidRequest)
	}
	for _, input := range []string{"", "localhost", "::1", "::ffff:192.0.2.7", "224.0.0.1", "0.0.0.0", "255.255.255.255", "192.000.2.7"} {
		failureReply(t, r, fixtureRequest(t, r.profile, "WINS_BYIP", input, 0), identityquery.InvalidRequest)
	}
	for _, mode := range []string{"domain", "extra", "flags", "wbflags", "unterminated"} {
		request := fixtureRequest(t, r.profile, "WINS_BYNAME", "Server", 0)
		want := identityquery.InvalidRequest
		switch mode {
		case "domain":
			request.Domain = "example.test"
		case "extra":
			request.Extra = []byte{0}
		case "flags":
			request.Flags = 1
			want = identityquery.Unsupported
		case "wbflags":
			request.WBFlags = 1
			want = identityquery.Unsupported
		case "unterminated":
			copy(request.Data[:256], strings.Repeat("a", 256))
		}
		failureReply(t, r, request, want)
	}
	if provider.calls != before {
		t.Fatal("invalid input invoked NetBIOS provider", provider.calls, before)
	}
	for _, mode := range []string{"no-addresses", "duplicate", "ipv6", "too-many", "bad-name", "too-many-names"} {
		t.Run(mode, func(t *testing.T) {
			provider := &winsFixture{addresses: []netip.Addr{netip.MustParseAddr("192.0.2.7")}, names: []string{"Server"}}
			command, input, want := "WINS_BYNAME", "Server", identityquery.InvalidMapping
			switch mode {
			case "no-addresses":
				provider.addresses = nil
			case "duplicate":
				provider.addresses = append(provider.addresses, provider.addresses[0])
			case "ipv6":
				provider.addresses[0] = netip.MustParseAddr("::1")
			case "too-many":
				provider.addresses = make([]netip.Addr, wins.MaxAddresses+1)
				want = identityquery.TooLarge
			case "bad-name":
				provider.names = []string{"Server\n"}
				command, input = "WINS_BYIP", "192.0.2.7"
			case "too-many-names":
				provider.names = make([]string, wins.MaxNames+1)
				command, input, want = "WINS_BYIP", "192.0.2.7", identityquery.TooLarge
			}
			r := winsResponder(t, "debian12-amd64", provider)
			failureReply(t, r, fixtureRequest(t, r.profile, command, input, 0), want)
		})
	}
}

func TestWINSNativeExactStringCapacityAndFinalCancellation(t *testing.T) {
	provider := &winsFixture{}
	for index := range 16 {
		size := 14
		if index < 5 {
			size = 15
		}
		provider.names = append(provider.names, strings.Repeat("S", size))
	}
	r := winsResponder(t, "debian12-amd64", provider)
	request := fixtureRequest(t, r.profile, "WINS_BYIP", "192.0.2.7", 0)
	reply := successReply(t, r, request)
	text, err := protocol.NativeWinbindString(reply[8:264])
	if err != nil || len(text) != 255 || reply[262] != '\n' || reply[263] != 0 {
		t.Fatal("exact native string ceiling rejected or truncated", len(text), err)
	}
	provider.names[5] += "S"
	failureReply(t, r, request, identityquery.TooLarge)
	provider.addresses = []netip.Addr{netip.MustParseAddr("192.0.2.7")}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	provider.cancel = cancel
	reply, err = r.Respond(ctx, fixtureRequest(t, r.profile, "WINS_BYNAME", "Server", 0))
	if identityquery.CodeOf(err) != identityquery.Cancelled || len(reply) != protocol.NativeWinbindResponseSize || !bytes.Equal(reply[4:], make([]byte, len(reply)-4)) {
		t.Fatal("late cancellation published NetBIOS reply", reply, err)
	}
}

func FuzzWINSNativeRequest(f *testing.F) {
	f.Add("Server", false)
	f.Add("192.0.2.7", true)
	f.Fuzz(func(t *testing.T, value string, reverse bool) {
		provider := &winsFixture{addresses: []netip.Addr{netip.MustParseAddr("192.0.2.7")}, names: []string{"Server"}}
		r := winsResponder(t, "debian12-amd64", provider)
		command := "WINS_BYNAME"
		if reverse {
			command = "WINS_BYIP"
		}
		reply, _ := r.Respond(t.Context(), fixtureRequest(t, r.profile, command, value, 0))
		if len(reply) != protocol.NativeWinbindResponseSize ||
			(binary.LittleEndian.Uint32(reply[4:]) != 0 && binary.LittleEndian.Uint32(reply[4:]) != 2) {
			t.Fatal("invalid native result framing")
		}
	})
}
