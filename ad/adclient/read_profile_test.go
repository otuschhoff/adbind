package adclient_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"

	"github.com/otuschhoff/adbind/ad/adclient"
	adldap "github.com/otuschhoff/adbind/ad/ldap"
	"github.com/otuschhoff/ldap/v3"
)

func profileClient(t *testing.T, profile adclient.ReadProfile, protection string,
	reply func(int64, *ber.Packet) []byte,
) (*adclient.Client, *broker, *brokerPeer) {
	t.Helper()
	b, peer := newBroker(t), newBrokerPeer(t, protection)
	peer.searchReply = reply
	parent, _ := brokerClient(t, b, peer, nil)
	client, err := parent.WithReadProfile(profile)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := client.Close(cleanup); err != nil {
			t.Error(err)
		}
	})
	return client, b, peer
}

func profileDone(id int64, cookie []byte, paged bool) []byte {
	result, err := ber.ReadPacket(bytes.NewReader(brokerMessage(id, 5, 0, "")))
	if err != nil {
		panic(err)
	}
	if paged {
		controls := ber.Encode(ber.ClassContext, ber.TypeConstructed, 0, nil, "")
		page := ldap.NewControlPaging(0)
		page.SetCookie(cookie)
		controls.AppendChild(page.Encode())
		result.AppendChild(controls)
	}
	return result.Bytes()
}

func profileRequest() *ldap.SearchRequest {
	return ldap.NewSearchRequest("DC=example,DC=test", ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false,
		"(objectClass=*)", []string{"objectGUID;binary"}, nil)
}

func requestPage(t *testing.T, request *ber.Packet) *ldap.ControlPaging {
	t.Helper()
	if len(request.Children) != 3 {
		return nil
	}
	for _, packet := range request.Children[2].Children {
		control, err := ldap.DecodeControl(packet)
		if err != nil {
			t.Fatal(err)
		}
		if page, ok := control.(*ldap.ControlPaging); ok {
			return page
		}
	}
	return nil
}

func TestReadProfileValidatesFiniteFieldsAndFrozenAPI(t *testing.T) {
	t.Parallel()
	b, peer := newBroker(t), newBrokerPeer(t, "tls")
	parent, _ := brokerClient(t, b, peer, nil)
	invalid := adclient.ReadProfile{OperationTimeout: -time.Second}
	for _, constructor := range []func() (*adclient.Client, error){
		func() (*adclient.Client, error) { return adclient.New(adclient.Options{ReadProfile: invalid}) },
		func() (*adclient.Client, error) { return adclient.NewAD(adclient.ADOptions{ReadProfile: invalid}) },
		func() (*adclient.Client, error) {
			return adclient.NewKeytab(adclient.KeytabOptions{ReadProfile: invalid})
		},
	} {
		if client, err := constructor(); client != nil || !errors.Is(err, adclient.ErrInvalidReadProfile) {
			t.Fatal("constructor did not reject the profile before constructing infrastructure", client, err)
		}
	}
	for _, edit := range []func(*adclient.ReadProfile){
		func(p *adclient.ReadProfile) { p.PageSize = -1 },
		func(p *adclient.ReadProfile) { p.PageSize = 4097 },
		func(p *adclient.ReadProfile) { p.PageSize, p.MaxEntries = 3, 2 },
		func(p *adclient.ReadProfile) { p.MaxEntries = -1 },
		func(p *adclient.ReadProfile) { p.MaxEntries = 100001 },
		func(p *adclient.ReadProfile) { p.MaxBytes = 1023 },
		func(p *adclient.ReadProfile) { p.MaxBytes = 256<<20 + 1 },
		func(p *adclient.ReadProfile) { p.MaxAttributes = -1 },
		func(p *adclient.ReadProfile) { p.MaxAttributes = 4097 },
		func(p *adclient.ReadProfile) { p.MaxValues = -1 },
		func(p *adclient.ReadProfile) { p.MaxValues = 1<<20 + 1 },
		func(p *adclient.ReadProfile) { p.MaxFrameBytes = 1023 },
		func(p *adclient.ReadProfile) { p.MaxFrameBytes = 64<<20 + 1 },
		func(p *adclient.ReadProfile) { p.OperationTimeout = -time.Second },
		func(p *adclient.ReadProfile) { p.OperationTimeout = 5*time.Minute + 1 },
		func(p *adclient.ReadProfile) { p.Paging = 255 },
		func(p *adclient.ReadProfile) { p.Paging, p.PageSize = adclient.PagingUnpaged, 1 },
	} {
		p := adclient.ReadProfile{}
		edit(&p)
		if client, err := parent.WithReadProfile(p); client != nil || !errors.Is(err, adclient.ErrInvalidReadProfile) {
			t.Fatal("invalid profile accepted", p, err)
		}
	}
	maximum := adclient.ReadProfile{
		PageSize: 4096, MaxEntries: 100000, MaxBytes: 256 << 20,
		MaxAttributes: 4096, MaxValues: 1 << 20, MaxFrameBytes: 64 << 20, OperationTimeout: 5 * time.Minute,
	}
	for _, profile := range []adclient.ReadProfile{{}, maximum, {Paging: adclient.PagingUnpaged}, {MaxEntries: 1}} {
		client, err := parent.WithReadProfile(profile)
		if err != nil {
			t.Fatal(profile, err)
		}
		if err := client.Close(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	if b.acquired.Load()+peer.dials.Load() != 0 || parent.ReadProfile() != adclient.DefaultReadProfile() {
		t.Fatal("construction did work or mutated the ordinary profile")
	}
	actual := reflect.TypeFor[adclient.ReadProfile]()
	names := []string{"PageSize", "MaxEntries", "MaxBytes", "MaxAttributes", "MaxValues", "MaxFrameBytes", "OperationTimeout", "Paging", "IgnoreSearchReferences", "KeepPermissionRejectedSession"}
	if actual.NumField() != len(names) {
		t.Fatal("profile field inventory changed")
	}
	for index, name := range names {
		if actual.Field(index).Name != name {
			t.Fatal("profile field order changed", name)
		}
	}
	if _, err := adldap.New(adldap.Options{
		Endpoint: "ldap://dc.example.test", Protection: "gss_seal",
		PageSize: 2, ReadProfile: adldap.ReadProfile{MaxEntries: 2000},
	}); err == nil {
		t.Fatal("mixed legacy/profile fields accepted")
	}
}

func TestReadProfileEntryAttributeValueAndByteBoundaries(t *testing.T) {
	t.Parallel()
	for _, kind := range []string{"entries", "attributes", "values", "bytes"} {
		for _, delta := range []int{-1, 0, 1} {
			t.Run(fmt.Sprintf("%s/%d", kind, delta), func(t *testing.T) {
				profile := adclient.ReadProfile{Paging: adclient.PagingUnpaged}
				request := profileRequest()
				count := 2 + delta
				if kind != "entries" {
					request.BaseDN, request.Scope = "", ldap.ScopeBaseObject
				}
				switch kind {
				case "entries":
					profile.MaxEntries = 2
				case "attributes":
					profile.MaxAttributes = 2
				case "values":
					profile.MaxValues = 2
				case "bytes":
					profile.MaxBytes = 1024
				}
				client, _, _ := profileClient(t, profile, "tls", func(id int64, _ *ber.Packet) []byte {
					attrs := map[string][][]byte{}
					entries := 1
					switch kind {
					case "entries":
						entries = count
					case "attributes":
						for i := range count {
							attrs[fmt.Sprintf("a%d", i)] = [][]byte{[]byte("v")}
						}
					case "values":
						attrs["member;range=0-*"] = make([][]byte, count)
						for i := range count {
							attrs["member;range=0-*"][i] = []byte{0, 0xff}
						}
					case "bytes":
						// Retained accounting: 128 + (name bytes + 96) +
						// both string/byte value representations (367 + 32).
						attrs[strings.Repeat("b", 2+delta)] = [][]byte{bytes.Repeat([]byte{0xff}, 367)}
					}
					var body []byte
					for i := range entries {
						base := ""
						if kind == "entries" {
							base = fmt.Sprintf("CN=%d,DC=example,DC=test", i)
						}
						body = append(body, pinnedEntry(id, base, attrs)...)
					}
					return append(body, profileDone(id, nil, false)...)
				})
				rows, err := client.Search(t.Context(), request)
				if delta <= 0 {
					if err != nil || len(rows) == 0 {
						t.Fatal("below/at permitted boundary failed", rows, err)
					}
				} else if rows != nil || !errors.Is(err, adldap.ErrCapacity) {
					t.Fatal("exceeded boundary returned partial success or lost capacity error", rows, err)
				}
			})
		}
	}
}

func TestReadProfileBulkPagingBinaryAndWideObjects(t *testing.T) {
	t.Parallel()
	for _, protection := range []string{"tls", "gss_seal"} {
		t.Run(protection, func(t *testing.T) {
			client, b, peer := profileClient(t, adclient.ReadProfile{
				PageSize: 750, MaxEntries: 1500,
				MaxAttributes: 200, MaxValues: 10000,
			}, protection, func(id int64, request *ber.Packet) []byte {
				page := requestPage(t, request)
				if page == nil || page.PagingSize != 750 {
					t.Fatal("permitted page size not on wire", page)
				}
				start, cookie := 0, []byte("next")
				if len(page.Cookie) != 0 {
					if string(page.Cookie) != "next" {
						t.Fatal("unexpected continuation")
					}
					start, cookie = 750, nil
				}
				var body []byte
				for i := start; i < start+750; i++ {
					body = append(body, pinnedEntry(id, fmt.Sprintf("CN=%d,DC=example,DC=test", i),
						map[string][][]byte{"objectGUID;binary": {{0, 0xff, byte(i & 0xff), 0x80}}})...)
				}
				return append(body, profileDone(id, cookie, true)...)
			})
			request := profileRequest()
			rows, err := client.Search(t.Context(), request)
			if err != nil || len(rows) != 1500 || peer.searches.Load() != 2 || b.acquired.Load() != 1 || b.released.Load() != 1 {
				t.Fatal("complete >1000-entry inventory failed", len(rows), err)
			}
			for i, row := range rows {
				if row.Attributes[0].Name != "objectGUID;binary" || !bytes.Equal(row.Attributes[0].Values[0], []byte{0, 0xff, byte(i), 0x80}) {
					t.Fatal("multi-page binary values/options changed", i)
				}
			}
			peer.mu.Lock()
			peer.searchReply = func(id int64, _ *ber.Packet) []byte {
				attrs := make(map[string][][]byte)
				for i := range 150 {
					attrs[fmt.Sprintf("a%d", i)] = [][]byte{{0, 0xff}}
				}
				attrs["member;range=0-*"] = make([][]byte, 9000)
				for i := range 9000 {
					attrs["member;range=0-*"][i] = []byte{byte(i)}
				}
				return append(pinnedEntry(id, "", attrs), profileDone(id, nil, false)...)
			}
			peer.mu.Unlock()
			rows, err = client.Search(t.Context(), pinnedRead("", "*"))
			if err != nil || len(rows) != 1 || len(rows[0].Attributes) != 151 {
				t.Fatal("wide object or >8192 values hit a hidden limit", rows, err)
			}
		})
	}
}

func TestReadProfileFrameBoundariesAndLargePermittedObject(t *testing.T) {
	t.Parallel()
	for _, size := range []int{1023, 1024, 1025, 1<<20 + 100} {
		t.Run(fmt.Sprint(size), func(t *testing.T) {
			frameLimit := 1024
			if size > 1025 {
				frameLimit = 2 << 20
			}
			client, _, _ := profileClient(t, adclient.ReadProfile{MaxFrameBytes: frameLimit, OperationTimeout: 30 * time.Second}, "tls",
				func(id int64, _ *ber.Packet) []byte {
					// Find the exact encoded message length, including BER headers.
					value := bytes.Repeat([]byte{0xff}, max(0, size-64))
					for {
						entry := pinnedEntry(id, "", map[string][][]byte{"b": {value}})
						if len(entry) == size {
							return append(entry, profileDone(id, nil, false)...)
						}
						if len(entry) < size {
							value = append(value, bytes.Repeat([]byte{0xff}, size-len(entry))...)
						} else {
							value = value[:len(value)-(len(entry)-size)]
						}
					}
				})
			rows, err := client.Search(t.Context(), pinnedRead("", "b"))
			if size <= frameLimit {
				if err != nil || len(rows) != 1 {
					t.Fatal("permitted decrypted frame failed", size, err)
				}
			} else if err == nil || rows != nil {
				t.Fatal("oversized frame became partial success", rows, err)
			}
		})
	}
}
