package adclient_test

import (
	"bytes"
	"errors"
	"fmt"
	"reflect"
	"testing"

	ber "github.com/go-asn1-ber/asn1-ber"

	"github.com/otuschhoff/adbind/ad/adclient"
	"github.com/otuschhoff/ldap/v3"
)

func TestReadProfilePagingPoliciesAndMicrosoftControls(t *testing.T) {
	t.Parallel()
	flags := ber.NewSequence("")
	flags.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, 7, ""))
	sd := ldap.NewControlString("1.2.840.113556.1.4.801", true, string(flags.Bytes()))
	deleted := ldap.NewControlString("1.2.840.113556.1.4.417", true, "")
	for _, policy := range []adclient.PagingPolicy{adclient.PagingAutomatic, adclient.PagingUnpaged} {
		for _, scope := range []int{ldap.ScopeBaseObject, ldap.ScopeSingleLevel, ldap.ScopeWholeSubtree} {
			t.Run(fmt.Sprintf("%d/%d", policy, scope), func(t *testing.T) {
				profile := adclient.ReadProfile{Paging: policy}
				if policy == adclient.PagingAutomatic {
					profile.PageSize = 1
				}
				calls := 0
				client, _, _ := profileClient(t, profile, "tls", func(id int64, actual *ber.Packet) []byte {
					calls++
					paged := policy == adclient.PagingAutomatic && scope != ldap.ScopeBaseObject
					page := requestPage(t, actual)
					if (page != nil) != paged {
						t.Fatal("page policy was ignored", page, paged)
					}
					found := 0
					for _, control := range actual.Children[2].Children {
						if bytes.Equal(control.Bytes(), sd.Encode().Bytes()) || bytes.Equal(control.Bytes(), deleted.Encode().Bytes()) {
							found++
						}
					}
					if found != 2 || actual.Children[1].Children[7].Children[0].Data.String() != "nTSecurityDescriptor;binary" {
						t.Fatal("SD Flags/Show Deleted or attribute option changed on wire")
					}
					cookie := []byte(nil)
					if paged && calls == 1 {
						cookie = []byte("second")
					}
					return append(pinnedEntry(id, "CN=object,DC=example,DC=test",
						map[string][][]byte{"nTSecurityDescriptor;binary": {{0, 0xff, 0x80, byte(calls & 0xff)}}}),
						profileDone(id, cookie, paged)...)
				})
				request := profileRequest()
				request.Scope = scope
				request.Attributes, request.Controls = []string{"nTSecurityDescriptor;binary"}, []ldap.Control{sd, deleted}
				expected := *request
				expected.Attributes = append([]string(nil), request.Attributes...)
				expected.Controls = append([]ldap.Control(nil), request.Controls...)
				rows, err := client.Search(t.Context(), request)
				want := 1
				if policy == adclient.PagingAutomatic && scope != ldap.ScopeBaseObject {
					want = 2
				}
				if err != nil || len(rows) != want || calls != want || !reflect.DeepEqual(*request, expected) {
					t.Fatal("policy/control ownership or complete read failed", rows, err, calls)
				}
				for index, row := range rows {
					if !bytes.Equal(row.Attributes[0].Values[0], []byte{0, 0xff, 0x80, byte(index + 1)}) {
						t.Fatal("security-descriptor bytes changed")
					}
				}
			})
		}
	}
}

func TestReadProfileRejectsIncompletePagingAndUnsupportedResponses(t *testing.T) {
	t.Parallel()
	for _, scenario := range []string{"missing", "duplicate", "repeat", "stall", "oversize-page", "unsupported", "unsupported-name-only", "referral", "unpaged-cookie"} {
		t.Run(scenario, func(t *testing.T) {
			calls := 0
			profile := adclient.ReadProfile{PageSize: 1}
			if scenario == "unpaged-cookie" {
				profile.Paging, profile.PageSize = adclient.PagingUnpaged, 0
			}
			client, _, _ := profileClient(t, profile, "tls", func(id int64, _ *ber.Packet) []byte {
				calls++
				entry := pinnedEntry(id, "CN=object,DC=example,DC=test", map[string][][]byte{"guid": {{0, 0xff}}})
				switch scenario {
				case "missing":
					return append(entry, profileDone(id, nil, false)...)
				case "duplicate", "unsupported", "unsupported-name-only":
					done, err := ber.ReadPacket(bytes.NewReader(brokerMessage(id, 5, 0, "")))
					if err != nil {
						t.Fatal(err)
					}
					controls := ber.Encode(ber.ClassContext, ber.TypeConstructed, 0, nil, "")
					switch scenario {
					case "duplicate":
						controls.AppendChild(ldap.NewControlPaging(0).Encode())
						controls.AppendChild(ldap.NewControlPaging(0).Encode())
					case "unsupported":
						controls.AppendChild(ldap.NewControlString("1.2.3.4", true, "opaque").Encode())
					default:
						control := ber.NewSequence("")
						control.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "1.2.3.4", ""))
						controls.AppendChild(control)
					}
					done.AppendChild(controls)
					return append(entry, done.Bytes()...)
				case "repeat":
					return append(entry, profileDone(id, []byte("same"), true)...)
				case "stall":
					if calls == 1 {
						return append(entry, profileDone(id, []byte("next"), true)...)
					}
					return profileDone(id, []byte("different"), true)
				case "oversize-page":
					return append(append(entry, entry...), profileDone(id, nil, true)...)
				case "referral":
					ref := ber.Encode(ber.ClassApplication, ber.TypeConstructed, 19, nil, "")
					ref.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "ldap://other.test", ""))
					return append(brokerEnvelope(id, ref).Bytes(), profileDone(id, nil, true)...)
				default:
					return append(entry, profileDone(id, []byte("unexpected"), true)...)
				}
			})
			rows, err := client.Search(t.Context(), profileRequest())
			if err == nil || rows != nil || calls > 2 {
				t.Fatal("incomplete/unsupported response became partial success", rows, err, calls)
			}
			if (scenario == "unsupported" || scenario == "unsupported-name-only") && !errors.Is(err, adclient.ErrUnsupportedResponseControl) {
				t.Fatal("unsupported response control classification lost", err)
			}
		})
	}
}

func TestReadProfileCallerPagingControlsNeverCauseWireWork(t *testing.T) {
	t.Parallel()
	for _, policy := range []adclient.PagingPolicy{adclient.PagingAutomatic, adclient.PagingUnpaged} {
		client, _, peer := profileClient(t, adclient.ReadProfile{Paging: policy}, "tls", nil)
		request := profileRequest()
		request.Controls = []ldap.Control{ldap.NewControlPaging(0)}
		if rows, err := client.Search(t.Context(), request); rows != nil || err == nil || peer.dials.Load() != 0 {
			t.Fatal("caller-managed paging conflicted silently or started network work", rows, err)
		}
	}
}

func TestReadProfileAggregateEntriesAndBytesAcrossPages(t *testing.T) {
	t.Parallel()
	for _, kind := range []string{"entries", "bytes"} {
		client, _, _ := profileClient(t, adclient.ReadProfile{PageSize: 1, MaxEntries: 2, MaxBytes: 1024}, "tls",
			func(id int64, request *ber.Packet) []byte {
				page := requestPage(t, request)
				index := 0
				if page != nil && len(page.Cookie) != 0 {
					index = int(page.Cookie[0])
				}
				cookie := []byte{byte(index + 1)}
				if kind == "entries" && index == 2 || kind == "bytes" && index == 1 {
					cookie = nil
				}
				size := 1
				if kind == "bytes" {
					size = 200
				}
				return append(pinnedEntry(id, "CN=object,DC=example,DC=test",
					map[string][][]byte{"blob": {bytes.Repeat([]byte{0xff}, size)}}), profileDone(id, cookie, true)...)
			})
		if rows, err := client.Search(t.Context(), profileRequest()); rows != nil || err == nil {
			t.Fatal("aggregate multi-page limit became a per-page success", kind, rows, err)
		}
	}
}
