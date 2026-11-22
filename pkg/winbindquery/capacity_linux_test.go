package winbindquery

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"strings"
	"testing"

	"github.com/otuschhoff/adbind/internal/querytest"
	"github.com/otuschhoff/adbind/pkg/identityquery"
	"github.com/otuschhoff/adbind/pkg/protocol"
	"github.com/otuschhoff/adbind/pkg/wins"
)

// Synthetic WINS-only public Respond measurements with resident fixture data;
// not stock-client, DNS/NetBIOS network, AD, host or full transport certification.
func BenchmarkQueryCapacity(b *testing.B) {
	for _, scenario := range []struct {
		name string
		code identityquery.Code
	}{
		{name: "byname_repeated_warm_fixture_addresses2"},
		{name: "byip_names16_text255"},
		{name: "denied_addresses2", code: identityquery.Denied},
		{name: "unavailable_addresses2", code: identityquery.Unavailable},
		{name: "byip_names16_text256_rejected", code: identityquery.TooLarge},
	} {
		b.Run(scenario.name, func(b *testing.B) {
			provider := &winsFixture{addresses: []netip.Addr{netip.MustParseAddr("192.0.2.8"), netip.MustParseAddr("192.0.2.7")}}
			command, input, text, cardinality := "WINS_BYNAME", "Server", "192.0.2.8 192.0.2.7\tServer\n", 2
			if scenario.name == "byip_names16_text255" || scenario.code == identityquery.TooLarge {
				for i := range 16 {
					size := 14
					if i < 5 {
						size = 15
					}
					provider.names = append(provider.names, strings.Repeat("S", size))
				}
				if scenario.code == identityquery.TooLarge {
					provider.names[5] += "S"
				}
				command, input, cardinality = "WINS_BYIP", "192.0.2.7", 16
				text = input + "\t" + strings.Join(provider.names, " ") + "\n"
			}
			switch scenario.code {
			case identityquery.Denied:
				provider.cause = wins.ErrDenied
			case identityquery.Unavailable:
				provider.cause = wins.ErrUnavailable
			case identityquery.Found, identityquery.NotFound, identityquery.Unsupported, identityquery.InvalidRequest,
				identityquery.InvalidMapping, identityquery.Ambiguous, identityquery.Busy, identityquery.TooLarge,
				identityquery.Cancelled, identityquery.Deadline, identityquery.EnumerationEnd:
			}
			r := winsResponder(b, "debian12-amd64", provider)
			request := fixtureRequest(b, r.profile, command, input, 0)
			want := make([]byte, protocol.NativeWinbindResponseSize)
			binary.LittleEndian.PutUint32(want, querytest.WireSize32(b, len(want), 0))
			if scenario.code == "" {
				binary.LittleEndian.PutUint32(want[4:], 2)
				copy(want[8:264], text)
			} else {
				cardinality = 0
			}
			run := func() {
				reply, err := r.Respond(b.Context(), request)
				if scenario.code == "" && err != nil || scenario.code != "" && identityquery.CodeOf(err) != scenario.code {
					b.Fatalf("classification: %v", err)
				}
				if !bytes.Equal(reply, want) {
					b.Fatal("complete native WINS text/count or empty failure mismatch")
				}
			}
			run()
			provider.calls = 0
			b.ReportAllocs()
			b.ResetTimer()
			for range b.N {
				run()
			}
			b.StopTimer()
			if provider.calls != b.N {
				b.Fatal("source work mismatch", provider.calls, b.N)
			}
			b.ReportMetric(float64(provider.calls)/float64(b.N), "source_calls/op")
			b.ReportMetric(float64(len(want)), "response_bytes/op")
			b.ReportMetric(float64(cardinality), "records/op")
			textBytes := 0
			if scenario.code == "" {
				textBytes = len(text)
			}
			b.ReportMetric(float64(textBytes), "text_bytes/op")
		})
	}
}
