package sssdquery

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/otuschhoff/adbind/internal/querytest"
	"github.com/otuschhoff/adbind/internal/testcert"
	"github.com/otuschhoff/adbind/pkg/certmapping"
	"github.com/otuschhoff/adbind/pkg/identityquery"
	"github.com/otuschhoff/adbind/pkg/netutil"
	"github.com/otuschhoff/adbind/pkg/protocol"
)

func TestCertificateResponseAccountsEmptySliceGuard(t *testing.T) {
	if _, err := certificateResponseAccounts(cmdGetNameByCert, nil); identityquery.CodeOf(err) != identityquery.NotFound {
		t.Fatalf("certificateResponseAccounts(empty) err = %v, want NotFound", err)
	}
}

func certificateFixture(t *testing.T, der []byte, multi bool) *identityquery.Service {
	t.Helper()
	base, backend := querytest.New(t)
	t.Cleanup(base.Retire)
	service, err := identityquery.New([]identityquery.Scope{{
		DNSName: "example.test",
		Certificates: func(context.Context) ([]certmapping.Record, error) {
			records := []certmapping.Record{{Name: "alice", OwnerDN: "CN=alice,DC=example,DC=test", Certificates: [][]byte{der}}}
			if multi {
				records = append(records, certmapping.Record{Name: "bob", OwnerDN: "CN=bob,DC=example,DC=test", Certificates: [][]byte{der}})
			}
			return records, nil
		},
		DatabaseCheckpoint: func(context.Context) (func(context.Context) error, error) {
			return func(context.Context) error { return nil }, nil
		},
		Open: func(ctx context.Context) (identityquery.Backend, func() error) {
			scoped := *backend
			scoped.Context = ctx
			return &scoped, func() error { return nil }
		},
	}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(service.Retire)
	return service
}

func TestCertificateFrozenProfilesExactPrefixesAndAmbiguity(t *testing.T) {
	der := testcert.DER(t, 0)
	for _, profile := range protocol.SSSDProfiles() {
		for _, multi := range []bool{false, true} {
			service := certificateFixture(t, der, multi)
			r, err := NewWithOptions(profile.ID(), querytest.Borrow(service), netutil.Limits{}, Options{Certificates: true})
			if err != nil {
				t.Fatal(err)
			}
			capabilities, err := OptionsCapabilities(profile.ID(), Options{Certificates: true})
			if err != nil || !slices.Contains(capabilities, "GETNAMEBYCERT") || !slices.Contains(capabilities, "GETLISTBYCERT") || slices.Contains(capabilities, "GET_SUBID_RANGES") ||
				r.ConnectionReservation() != ConnectionBytes+netutil.FramedQueryCertificateWorkingBytes {
				t.Fatal(profile.ID(), capabilities, err)
			}
			for _, command := range []uint32{0x116, 0x117} {
				reply, err := response(t, r, command, text(base64.StdEncoding.EncodeToString(der)))
				if multi && command == 0x116 {
					if identityquery.CodeOf(err) != identityquery.Ambiguous || len(reply) != 16 || binary.LittleEndian.Uint32(reply[8:]) != errExists {
						t.Fatal("selected-domain ambiguity not original EEXIST", reply, err)
					}
					continue
				}
				count := uint32(1)
				if multi {
					count = 2
				}
				want := append(append(word(count), word(0)...), word(1)...)
				want = append(want, text("alice@example.test")...)
				if multi {
					want = append(want, word(1)...)
					want = append(want, text("bob@example.test")...)
				}
				if err != nil || !bytes.Equal(reply[16:], want) {
					t.Fatal("wrong certificate list/single layout or string padding", profile.ID(), command, reply, err)
				}
				missing := bytes.Clone(der)
				missing[len(missing)-1] ^= 1
				reply, err = response(t, r, command, text(base64.StdEncoding.EncodeToString(missing)))
				if identityquery.CodeOf(err) != identityquery.NotFound || len(reply) != 24 || !bytes.Equal(reply[16:], make([]byte, 8)) {
					t.Fatal("absence was not complete zero-count success", reply, err)
				}
			}
		}
	}
}

func TestCertificateParserExactInclusiveBoundaryAndNoBorrowRefusals(t *testing.T) {
	var calls atomic.Int32
	borrow := func(context.Context, func(context.Context, *identityquery.Service) error) error {
		calls.Add(1)
		return errors.New("unexpected backend")
	}
	r, err := NewWithOptions("debian12-amd64", borrow, netutil.Limits{}, Options{Certificates: true})
	if err != nil {
		t.Fatal(err)
	}
	der := testcert.DER(t, certmapping.MaxDER)
	if len(der) < 12 {
		t.Fatal("certificate fixture is too short")
	}
	body := text(base64.StdEncoding.EncodeToString(der))
	if len(body) != 10241 {
		t.Fatal("not exact original inclusive ceiling", len(body))
	}
	query, err := r.parseCertificate("GETNAMEBYCERT", body)
	if err != nil || !bytes.Equal([]byte(query.name), der) {
		t.Fatal("exact ceiling refused", err)
	}
	for _, body := range [][]byte{
		nil,
		{0},
		[]byte("unterminated"), text("%%%"),
		{'a', 0, 'b', 0},
		text(base64.StdEncoding.EncodeToString([]byte("not DER"))), text(base64.StdEncoding.EncodeToString(append(bytes.Clone(der), 0))),
		text(strings.Repeat("A", maxCertificateText+1)), append(bytes.Clone(body), 0),
		text(base64.StdEncoding.EncodeToString(der[:12]) + "\n"), text(base64.RawStdEncoding.EncodeToString(testcert.DER(t, 7679))),
	} {
		reply, responseErr := response(t, r, 0x116, body)
		if identityquery.CodeOf(responseErr) != identityquery.InvalidRequest || len(reply) != 16 {
			t.Fatal("malformed certificate accepted", len(body), reply, responseErr)
		}
	}
	if calls.Load() != 0 {
		t.Fatal("malformed certificate borrowed generation")
	}
	disabled, err := New("debian12-amd64", borrow, netutil.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	reply, err := response(t, disabled, 0x116, body)
	if identityquery.CodeOf(err) != identityquery.Unsupported || len(reply) != 16 || calls.Load() != 0 {
		t.Fatal("default certificate provider activated", reply, err)
	}
	if _, err := NewWithOptions("debian12-amd64", borrow, netutil.Limits{MaxBytes: ConnectionBytes + netutil.FramedQueryCertificateWorkingBytes - 1}, Options{Certificates: true}); err == nil {
		t.Fatal("underaccounted certificate reservation")
	}
}

func FuzzCertificateRequest(f *testing.F) {
	f.Add(text(base64.StdEncoding.EncodeToString(testcert.DER(f, 0))))
	f.Add([]byte{0xff, 0})
	f.Fuzz(func(t *testing.T, body []byte) {
		r := &Responder{certificates: true}
		query, err := r.parseCertificate("GETLISTBYCERT", body)
		if err == nil && (len(query.name) == 0 || len(query.name) > certmapping.MaxDER || certmapping.ValidateDER([]byte(query.name)) != nil) {
			t.Fatal("successful malformed or unbounded certificate request")
		}
	})
}
