package adclient_test

import (
	"errors"
	"fmt"
	"testing"

	ber "github.com/go-asn1-ber/asn1-ber"

	"github.com/otuschhoff/adbind/ad/adclient"
	"github.com/otuschhoff/ldap/v3"
)

func TestReadProfileSearchReferencePolicyOnProtectedWire(t *testing.T) {
	for _, mode := range []string{"tls", "gss_seal"} {
		for _, sample := range []struct {
			ignore bool
			empty  bool
			code   uint16
		}{{}, {ignore: true}, {ignore: true, empty: true}, {ignore: true, code: 10}, {ignore: true, code: 50}} {
			t.Run(fmt.Sprintf("%s/ignore=%v/empty=%v/code=%d", mode, sample.ignore, sample.empty, sample.code), func(t *testing.T) {
				profile := adclient.ReadProfile{Paging: adclient.PagingUnpaged, IgnoreSearchReferences: sample.ignore}
				client, broker, peer := profileClient(t, profile, mode, func(id int64, request *ber.Packet) []byte {
					reference := ber.Encode(ber.ClassApplication, ber.TypeConstructed, 19, nil, "reference")
					reference.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "ldap://outside.invalid/DC=other", "URI"))
					message := ber.NewSequence("message")
					message.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, id, "id"))
					message.AppendChild(reference)
					reply := message.Bytes()
					if !sample.empty {
						reply = append(brokerEntry(id, request.Children[1].Children[0].Data.String()), reply...)
					}
					return append(reply, brokerMessage(id, 5, int64(sample.code), "")...)
				})
				if client.ReadProfile().IgnoreSearchReferences != sample.ignore {
					t.Fatal("child profile lost the explicit reference policy")
				}
				rows, err := client.Search(t.Context(), profileRequest())
				switch {
				case !sample.ignore:
					if rows != nil || !errors.Is(err, adclient.ErrReferralRejected) {
						t.Fatal("strict default did not discard partial rows", len(rows), err)
					}
				case sample.code != 0:
					if rows != nil || !ldap.IsErrorWithCode(err, sample.code) {
						t.Fatal("compatibility policy concealed a final server error", len(rows), err)
					}
				default:
					expected := 1
					if sample.empty {
						expected = 0
					}
					if err != nil || len(rows) != expected {
						t.Fatal("no-follow local result changed", len(rows), err)
					}
				}
				if broker.acquired.Load() != 1 || peer.dials.Load() != 1 {
					t.Fatal("reference policy chased, replayed or acquired another grant", broker.acquired.Load(), peer.dials.Load())
				}
			})
		}
	}
}
