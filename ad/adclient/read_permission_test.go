package adclient_test

import (
	"errors"
	"fmt"
	"net/netip"
	"sync/atomic"
	"testing"

	ber "github.com/go-asn1-ber/asn1-ber"

	"github.com/otuschhoff/adbind/ad/adclient"
	"github.com/otuschhoff/ldap/v3"
)

func TestPinnedPermissionFallbackRetainsOnlyConfirmedHealthySession(t *testing.T) {
	for _, mode := range []string{"tls", "gss_seal"} {
		for _, keep := range []bool{false, true} {
			for _, code := range []uint16{50, 10, 4, 3} {
				t.Run(fmt.Sprintf("%s/keep=%v/code=%d", mode, keep, code), func(t *testing.T) {
					var calls atomic.Int32
					client, broker, peer := profileClient(t, adclient.ReadProfile{
						Paging: adclient.PagingUnpaged, KeepPermissionRejectedSession: keep,
					}, mode, func(id int64, request *ber.Packet) []byte {
						if calls.Add(1) == 1 {
							return append(brokerEntry(id, request.Children[1].Children[0].Data.String()), brokerMessage(id, 5, int64(code), "")...)
						}
						return append(brokerEntry(id, request.Children[1].Children[0].Data.String()), brokerMessage(id, 5, 0, "")...)
					})
					client = pinClient(t, client, adclient.PinOptions{Endpoint: adclient.Endpoint{
						Hostname: "dc.example.test", Port: 1389, Addresses: []netip.Addr{netip.MustParseAddr("192.0.2.10")},
					}})
					rows, receipt, err := client.SearchWithProvenance(t.Context(), profileRequest(), adclient.SearchOptions{})
					if rows != nil || !ldap.IsErrorWithCode(err, code) {
						t.Fatal("failed query published partial rows or lost its typed rejection", rows, err)
					}
					allowed := keep && code == 50
					if errors.Is(err, adclient.ErrPermissionRejected) != allowed || errors.Is(err, adclient.ErrPinnedFailed) == allowed {
						t.Fatal("permission-retention policy changed terminal failure classification", err)
					}
					rows, after, err := client.SearchWithProvenance(t.Context(), profileRequest(), adclient.SearchOptions{})
					if allowed {
						if err != nil || len(rows) != 1 || after.ConnectionID != receipt.ConnectionID || after.ConnectionID == 0 || broker.acquired.Load() != 2 {
							t.Fatal("explicit fallback did not reuse the authenticated connection with fresh admission", err)
						}
					} else if rows != nil || !errors.Is(err, adclient.ErrPinnedFailed) || broker.acquired.Load() != 1 {
						t.Fatal("failed sequence was retried or admitted again", err)
					}
					expected := int32(1)
					if allowed {
						expected = 2
					}
					if peer.dials.Load() != 1 || calls.Load() != expected {
						t.Fatal("permission policy reconnected or replayed a request")
					}
				})
			}
		}
	}
}
