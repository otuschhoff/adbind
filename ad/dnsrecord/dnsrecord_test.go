package dnsrecord_test

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net/netip"
	"reflect"
	"strings"
	"testing"

	"github.com/otuschhoff/adbind/ad/dnsrecord"
)

func TestRecordRoundTripAllTypes(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		rec  dnsrecord.Record
	}{
		{
			name: "A",
			rec: dnsrecord.Record{
				Type:       dnsrecord.TypeA,
				Version:    dnsrecord.DefaultVersion,
				Rank:       dnsrecord.RankZone,
				Serial:     42,
				TTLSeconds: 3600,
				TimeStamp:  3720000,
				Addr:       netip.MustParseAddr("192.0.2.10"),
			},
		},
		{
			name: "AAAA",
			rec: dnsrecord.Record{
				Type:       dnsrecord.TypeAAAA,
				Version:    dnsrecord.DefaultVersion,
				Rank:       dnsrecord.RankZone,
				Serial:     43,
				TTLSeconds: 1800,
				Addr:       netip.MustParseAddr("2001:db8::1"),
			},
		},
		{
			name: "CNAME",
			rec: dnsrecord.Record{
				Type:       dnsrecord.TypeCNAME,
				Version:    dnsrecord.DefaultVersion,
				Rank:       dnsrecord.RankZone,
				TTLSeconds: 600,
				Target:     "web01.example.test",
			},
		},
		{
			name: "NS",
			rec: dnsrecord.Record{
				Type:       dnsrecord.TypeNS,
				Version:    dnsrecord.DefaultVersion,
				Rank:       dnsrecord.RankZone,
				TTLSeconds: 3600,
				Target:     "dc01.example.test",
			},
		},
		{
			name: "PTR",
			rec: dnsrecord.Record{
				Type:       dnsrecord.TypePTR,
				Version:    dnsrecord.DefaultVersion,
				Rank:       dnsrecord.RankZone,
				TTLSeconds: 1200,
				Target:     "host01.example.test",
			},
		},
		{
			name: "MX",
			rec: dnsrecord.Record{
				Type:       dnsrecord.TypeMX,
				Version:    dnsrecord.DefaultVersion,
				Rank:       dnsrecord.RankZone,
				TTLSeconds: 3600,
				MX:         &dnsrecord.MXData{Preference: 10, Exchange: "mail.example.test"},
			},
		},
		{
			name: "SRV",
			rec: dnsrecord.Record{
				Type:       dnsrecord.TypeSRV,
				Version:    dnsrecord.DefaultVersion,
				Rank:       dnsrecord.RankZone,
				TTLSeconds: 600,
				SRV:        &dnsrecord.SRVData{Priority: 0, Weight: 100, Port: 389, Target: "dc01.example.test"},
			},
		},
		{
			name: "TXT",
			rec: dnsrecord.Record{
				Type:       dnsrecord.TypeTXT,
				Version:    dnsrecord.DefaultVersion,
				Rank:       dnsrecord.RankZone,
				TTLSeconds: 300,
				TXT:        []string{"v=spf1 -all", "", "second chunk"},
			},
		},
		{
			name: "SOA",
			rec: dnsrecord.Record{
				Type:       dnsrecord.TypeSOA,
				Version:    dnsrecord.DefaultVersion,
				Rank:       dnsrecord.RankZone,
				TTLSeconds: 3600,
				SOA: &dnsrecord.SOAData{
					Serial:           1001,
					Refresh:          900,
					Retry:            600,
					Expire:           86400,
					MinimumTTL:       3600,
					PrimaryServer:    "dc01.example.test",
					ResponsibleParty: "hostmaster.example.test",
				},
			},
		},
		{
			name: "Tombstone",
			rec: dnsrecord.Record{
				Type:         dnsrecord.TypeZero,
				Version:      dnsrecord.DefaultVersion,
				Rank:         dnsrecord.RankZone,
				EntombedTime: 133500000000000000,
			},
		},
		{
			name: "UnknownType",
			rec: dnsrecord.Record{
				Type:       dnsrecord.RecordType(99),
				Version:    dnsrecord.DefaultVersion,
				Rank:       dnsrecord.RankZone,
				TTLSeconds: 60,
				RawData:    []byte{0xde, 0xad, 0xbe, 0xef},
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			raw, err := dnsrecord.Encode(tc.rec)
			if err != nil {
				t.Fatalf("Encode: %v", err)
			}
			// Verify big-endian TTL at wire offset 12..16 per MS-DNSP.
			if gotTTL := binary.BigEndian.Uint32(raw[12:16]); gotTTL != tc.rec.TTLSeconds {
				t.Fatalf("wire TTL = %d, want %d", gotTTL, tc.rec.TTLSeconds)
			}
			got, err := dnsrecord.Decode(raw)
			if err != nil {
				t.Fatalf("Decode: %v", err)
			}
			if !reflect.DeepEqual(got, tc.rec) {
				t.Fatalf("round-trip mismatch:\ngot:  %+v\nwant: %+v", got, tc.rec)
			}
		})
	}
}

func TestCountNameAndMalformedInputs(t *testing.T) {
	t.Parallel()

	root, err := dnsrecord.EncodeCountName(".")
	if err != nil || !bytes.Equal(root, []byte{1, 0, 0}) {
		t.Fatalf("EncodeCountName(.) = %x, %v", root, err)
	}
	name, consumed, err := dnsrecord.DecodeCountName(root)
	if err != nil || name != "." || consumed != 3 {
		t.Fatalf("DecodeCountName(root) = (%q, %d, %v)", name, consumed, err)
	}

	for _, bad := range [][]byte{
		nil,
		make([]byte, 23),
		// DataLength mismatch
		{0x04, 0x00, 0x01, 0x00, 5, 0xF0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 60, 0, 0, 0, 0, 0, 0, 0, 0, 1, 2, 3},
	} {
		if _, err := dnsrecord.Decode(bad); !errors.Is(err, dnsrecord.ErrMalformed) {
			t.Fatalf("Decode(%x) err = %v, want ErrMalformed", bad, err)
		}
	}
}

func FuzzDecode(f *testing.F) {
	a, _ := dnsrecord.Encode(dnsrecord.Record{
		Type:       dnsrecord.TypeA,
		Rank:       dnsrecord.RankZone,
		TTLSeconds: 600,
		Addr:       netip.MustParseAddr("198.51.100.1"),
	})
	srv, _ := dnsrecord.Encode(dnsrecord.Record{
		Type: dnsrecord.TypeSRV,
		SRV:  &dnsrecord.SRVData{Priority: 10, Weight: 20, Port: 389, Target: "dc1.example.test"},
	})
	f.Add(a)
	f.Add(srv)
	f.Fuzz(func(t *testing.T, data []byte) {
		rec, err := dnsrecord.Decode(data)
		if err != nil {
			return
		}
		reencoded, err := dnsrecord.Encode(rec)
		if err != nil {
			t.Fatalf("re-encode failed for decoded record %+v: %v", rec, err)
		}
		if _, err := dnsrecord.Decode(reencoded); err != nil {
			t.Fatalf("re-decode failed: %v", err)
		}
	})
}

func TestEncodeTXTOversizedRejected(t *testing.T) {
	t.Parallel()

	chunk := strings.Repeat("a", 255)
	items := make([]string, 260) // 260 * 256 = 66560 > math.MaxUint16
	for i := range items {
		items[i] = chunk
	}
	if _, err := dnsrecord.Encode(dnsrecord.Record{Type: dnsrecord.TypeTXT, TXT: items}); !errors.Is(err, dnsrecord.ErrMalformed) {
		t.Fatalf("Encode(oversized TXT) err = %v, want ErrMalformed", err)
	}
}
