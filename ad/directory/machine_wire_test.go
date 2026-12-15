package directory_test

import (
	"context"
	"errors"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"

	"github.com/otuschhoff/adbind/ad/directory"
	"github.com/otuschhoff/adbind/ad/internal/testldap"
	adldap "github.com/otuschhoff/adbind/ad/ldap"
	"github.com/otuschhoff/ldap/v3"
)

func TestReadMachineAccountProtectedUnpagedWire(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name string
		code uint16
		ref  bool
	}{
		{name: "success"},
		{name: "partial size limit", code: ldap.LDAPResultSizeLimitExceeded},
		{name: "partial referral", ref: true},
		{name: "critical control denied", code: ldap.LDAPResultUnavailableCriticalExtension},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			row := machineEntry()
			attrs := make(map[string][]string, len(row.Attributes))
			for _, attr := range row.Attributes {
				if attr.Name != "description;lang-en" {
					for _, value := range attr.Values {
						attrs[attr.Name] = append(attrs[attr.Name], string(value))
					}
				}
			}
			var calls atomic.Int32
			peer := testldap.New(t, func(request *ber.Packet) ([][]byte, error) {
				calls.Add(1)
				id, err := testldap.RequestID(request)
				if err != nil {
					return nil, err
				}
				if !validMachineWireRequest(request) {
					return nil, errors.New("unexpected machine account wire request")
				}
				responses := [][]byte{testldap.Entry(id, row.DN, attrs)}
				if tt.ref {
					ref := ber.Encode(ber.ClassApplication, ber.TypeConstructed, 19, nil, "search reference")
					ref.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString,
						"ldap://elsewhere.example.test", "uri"))
					responses = append(responses, testldap.Message(id, ref, nil))
				}
				return append(responses, testldap.Done(id, int64(tt.code), nil)), nil
			})
			client := machineTLSReader(t, peer)
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			got, err := directory.ReadMachineAccount(ctx, client, machineBase, "a*)($")
			switch {
			case tt.ref:
				if !errors.Is(err, adldap.ErrReferralRejected) || got != (directory.MachineAccount{}) {
					t.Fatalf("referral returned %+v, %v", got, err)
				}
			case tt.code != 0:
				if !ldap.IsErrorWithCode(err, tt.code) || got != (directory.MachineAccount{}) {
					t.Fatalf("incomplete search returned %+v, %v", got, err)
				}
			default:
				want, decodeErr := directory.DecodeMachineAccount(&row)
				if err != nil || decodeErr != nil || got != want {
					t.Fatalf("wire read = %+v, %v; want %+v (%v)", got, err, want, decodeErr)
				}
			}
			if calls.Load() != 1 {
				t.Fatalf("wire search count = %d, want 1", calls.Load())
			}
		})
	}
}

func validMachineWireRequest(request *ber.Packet) bool {
	if len(request.Children) != 3 {
		return false
	}
	query, controls := request.Children[1], request.Children[2]
	if query.ClassType != ber.ClassApplication || query.Tag != ldap.ApplicationSearchRequest ||
		len(query.Children) != 8 || controls.ClassType != ber.ClassContext || controls.Tag != 0 ||
		len(controls.Children) != 1 {
		return false
	}
	fields := query.Children
	if fields[0].Data.String() != machineBase || fields[1].Value != int64(ldap.ScopeWholeSubtree) ||
		fields[2].Value != int64(ldap.NeverDerefAliases) || fields[3].Value != int64(2) ||
		fields[4].Value != int64(0) || fields[5].Value != false {
		return false
	}
	wantFilter, err := ldap.CompileFilter(`(&(objectClass=computer)(sAMAccountName=a\2a\29\28$))`)
	if err != nil || !slices.Equal(fields[6].Bytes(), wantFilter.Bytes()) {
		return false
	}
	names := make([]string, 0, len(fields[7].Children))
	for _, field := range fields[7].Children {
		names = append(names, field.Data.String())
	}
	control := controls.Children[0].Children
	return slices.Equal(names, []string{"objectClass", "objectGUID", "objectSid", "sAMAccountName", "userAccountControl"}) &&
		len(control) == 2 && control[0].Data.String() == "1.2.840.113556.1.4.1339" && control[1].Value == true
}

func machineTLSReader(t *testing.T, peer *testldap.Fixture) *adldap.Client {
	t.Helper()
	trust, err := adldap.NewTrustFromPEM(adldap.TrustPolicy{}, peer.CA)
	if err != nil {
		t.Fatal(err)
	}
	client, err := adldap.New(adldap.Options{
		Endpoint: "ldaps://dc.example.test:636", Trust: trust, Dialer: peer,
		ReadProfile: adldap.ReadProfile{Paging: adldap.PagingUnpaged},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if err := client.Close(ctx); err != nil {
			t.Error(err)
		}
	})
	return client
}
