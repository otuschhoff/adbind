package adclient_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"testing"

	ber "github.com/go-asn1-ber/asn1-ber"

	"github.com/otuschhoff/adbind/ad/adclient"
)

type sdkQueryClient interface {
	Query(context.Context, adclient.SearchRequest) ([]adclient.Entry, error)
	QueryWithProvenance(context.Context, adclient.SearchRequest, adclient.SearchOptions) ([]adclient.Entry, adclient.EndpointProvenance, error)
}

var (
	_ sdkQueryClient = (*adclient.Client)(nil)
	_ sdkQueryClient = (*adclient.RaceClient)(nil)
)

func TestSDKQueryControlsAndPaging(t *testing.T) {
	t.Parallel()
	const sdFlags = "1.2.840.113556.1.4.801"
	const domainScope = "1.2.840.113556.1.4.1339"
	const emptyOID = "1.2.3.4"
	sdValue := []byte{0x30, 0x03, 0x02, 0x01, 0x04}
	for _, scope := range []adclient.SearchScope{adclient.ScopeBaseObject, adclient.ScopeSingleLevel, adclient.ScopeWholeSubtree} {
		t.Run(fmt.Sprint(scope), func(t *testing.T) {
			paged := scope != adclient.ScopeBaseObject
			calls := 0
			client, _, _ := profileClient(t, adclient.ReadProfile{PageSize: 1}, "tls", func(id int64, packet *ber.Packet) []byte {
				calls++
				if len(packet.Children) != 3 || (requestPage(t, packet) != nil) != paged {
					t.Error("missing controls or incorrect paging policy")
					return brokerMessage(id, 5, 2, "")
				}
				fields := packet.Children[1].Children
				if fields[1].Value != int64(scope) || fields[2].Value != int64(adclient.DerefFindingBaseObj) ||
					fields[4].Value != int64(7) || fields[5].Value != true {
					t.Error("search fields changed on the wire")
				}
				sd := queryWireControl(packet, sdFlags)
				if len(sd) != 3 || sd[1].Value != true || !bytes.Equal(sd[2].Data.Bytes(), sdValue) {
					t.Error("critical SD flags changed")
				}
				domain := queryWireControl(packet, domainScope)
				if len(domain) != 2 || domain[1].Value != true {
					t.Error("single naming context was not requested critically and without a value")
				}
				empty := queryWireControl(packet, emptyOID)
				if len(empty) != 2 || empty[1].Tag != ber.TagOctetString || empty[1].Data.Len() != 0 {
					t.Error("explicit empty control value was omitted")
				}
				var cookie []byte
				if paged && calls == 1 {
					cookie = []byte("next")
				}
				return append(pinnedEntry(id, "CN=entry,DC=example,DC=test", nil), profileDone(id, cookie, paged)...)
			})
			base, err := adclient.ParseDN("DC=example,DC=test")
			if err != nil {
				t.Fatal(err)
			}
			filter := "(cn=" + adclient.EscapeFilter("sample*") + ")"
			if validationErr := adclient.ValidateFilter(filter); validationErr != nil {
				t.Fatal(validationErr)
			}
			request := adclient.SearchRequest{
				BaseDN: base.String(), Scope: scope, DerefAliases: adclient.DerefFindingBaseObj,
				TimeLimit: 7, TypesOnly: true, Filter: filter, Attributes: []string{"nTSecurityDescriptor;binary"},
				Controls: []adclient.SearchControl{{OID: sdFlags, Criticality: true, Value: bytes.Clone(sdValue)}, {OID: emptyOID, Value: []byte{}}},
			}
			rows, receipt, err := client.QueryWithProvenance(t.Context(), request, adclient.SearchOptions{SingleNamingContext: true})
			want := 1
			if paged {
				want = 2
			}
			if err != nil || len(rows) != want || calls != want {
				t.Fatalf("query returned %d rows in %d calls: %v", len(rows), calls, err)
			}
			if receipt.ConnectionID == 0 || receipt.Endpoint.Hostname == "" {
				t.Fatalf("query did not report endpoint provenance: %+v", receipt)
			}
			if len(request.Controls) != 2 || !bytes.Equal(request.Controls[0].Value, sdValue) {
				t.Fatal("query mutated caller controls")
			}
		})
	}
}

func TestSDKQueryResultCodesAndNoCriticalFallback(t *testing.T) {
	t.Parallel()
	for _, code := range []uint16{adclient.ResultNoSuchObject, adclient.ResultUnavailableCriticalExtension} {
		t.Run(fmt.Sprint(code), func(t *testing.T) {
			calls := 0
			client, _, _ := profileClient(t, adclient.ReadProfile{}, "tls", func(id int64, packet *ber.Packet) []byte {
				calls++
				control := queryWireControl(packet, "1.2.3.4")
				if len(control) != 3 || control[1].Value != true || !bytes.Equal(control[2].Data.Bytes(), []byte{0, 0xff}) {
					t.Error("critical binary control missing or changed")
				}
				return brokerMessage(id, 5, int64(code), "")
			})
			request := adclient.SearchRequest{
				BaseDN: "CN=missing,DC=example,DC=test", Scope: adclient.ScopeBaseObject, Filter: "(objectClass=*)",
				Controls: []adclient.SearchControl{{OID: "1.2.3.4", Criticality: true, Value: []byte{0, 0xff}}},
			}
			rows, err := client.Query(t.Context(), request)
			got, ok := adclient.ResultCode(errors.Join(context.Canceled, err))
			if rows != nil || !ok || got != code || !adclient.IsResultCode(err, code) || calls != 1 {
				t.Fatalf("got %v, code %d, %d calls, error %v", rows, got, calls, err)
			}
		})
	}
}

func queryWireControl(packet *ber.Packet, oid string) []*ber.Packet {
	if len(packet.Children) != 3 {
		return nil
	}
	for _, control := range packet.Children[2].Children {
		if len(control.Children) > 0 && control.Children[0].Data.String() == oid {
			return control.Children
		}
	}
	return nil
}
