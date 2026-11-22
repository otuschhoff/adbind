package sssdquery

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"strings"
	"testing"

	"github.com/otuschhoff/adbind/internal/querytest"
	"github.com/otuschhoff/adbind/internal/testcert"
	"github.com/otuschhoff/adbind/pkg/certmapping"
	"github.com/otuschhoff/adbind/pkg/identityquery"
	"github.com/otuschhoff/adbind/pkg/ldapattr"
	"github.com/otuschhoff/adbind/pkg/netutil"
)

func certificateDomain(t *testing.T, der []byte, domain string, offset uint32, count int) identityquery.Scope {
	t.Helper()
	base, backend := querytest.New(t)
	t.Cleanup(base.Retire)
	backend.Users = backend.Users[:count]
	var records []certmapping.Record
	for index, user := range backend.Users {
		scoped := *user
		scoped.UID += offset
		scoped.GID += offset
		scoped.SID = fmt.Sprintf("S-1-5-21-%d-2-3-%d", offset+1, scoped.UID)
		scoped.DN = "CN=" + scoped.Username + ",DC=" + strings.ReplaceAll(domain, ".", ",DC=")
		backend.Users[index] = &scoped
		records = append(records, certmapping.Record{Name: scoped.Username, OwnerDN: scoped.DN, Certificates: [][]byte{der}})
	}
	group := *backend.Groups[0]
	group.GID += offset
	group.SID = fmt.Sprintf("S-1-5-21-%d-2-3-%d", offset+1, group.GID)
	group.DN = "CN=primary,DC=" + strings.ReplaceAll(domain, ".", ",DC=")
	backend.Groups = []*ldapattr.GroupInfo{&group}
	return identityquery.Scope{
		DNSName:      domain,
		Certificates: func(context.Context) ([]certmapping.Record, error) { return records, nil },
		DatabaseCheckpoint: func(context.Context) (func(context.Context) error, error) {
			return func(context.Context) error { return nil }, nil
		},
		Open: func(ctx context.Context) (identityquery.Backend, func() error) {
			scoped := *backend
			scoped.Context = ctx
			return &scoped, func() error { return nil }
		},
	}
}

func TestCertificateSingleUsesFirstMatchingDomainNotGlobalUniqueness(t *testing.T) {
	der := testcert.DER(t, 0)
	for _, firstMatches := range []int{0, 1, 2} {
		service, err := identityquery.New([]identityquery.Scope{
			certificateDomain(t, der, "z.test", 0, firstMatches),
			certificateDomain(t, der, "a.test", 10000, 2),
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(service.Retire)
		r, err := NewWithOptions("debian12-amd64", querytest.Borrow(service), netutil.Limits{}, Options{Certificates: true})
		if err != nil {
			t.Fatal(err)
		}
		input := text(base64.StdEncoding.EncodeToString(der))
		reply, err := response(t, r, 0x116, input)
		if firstMatches != 1 {
			if identityquery.CodeOf(err) != identityquery.Ambiguous || binary.LittleEndian.Uint32(reply[8:]) != errExists {
				t.Fatal("selected-domain ambiguity was missed", firstMatches, reply, err)
			}
		} else if err != nil || !bytes.Equal(reply[16:], append(append(append(word(1), word(0)...), word(1)...), text("alice@z.test")...)) {
			t.Fatal("single certificate used lexical order or global uniqueness", reply, err)
		}
		reply, err = response(t, r, 0x117, input)
		if err != nil || binary.LittleEndian.Uint32(reply[16:]) != querytest.WireSize32(t, firstMatches, 2) || !bytes.Contains(reply, []byte("alice@a.test")) {
			t.Fatal("list did not retain all domain associations", reply, err)
		}
	}
}

func TestCertificateBorrowFailuresAreNotSuccessfulEmptyReplies(t *testing.T) {
	der := testcert.DER(t, 0)
	for _, borrow := range []func(context.Context, func(context.Context, *identityquery.Service) error) error{
		func(context.Context, func(context.Context, *identityquery.Service) error) error { return nil },
		func(ctx context.Context, read func(context.Context, *identityquery.Service) error) error {
			return read(ctx, nil)
		},
	} {
		r, err := NewWithOptions("debian12-amd64", borrow, netutil.Limits{}, Options{Certificates: true})
		if err != nil {
			t.Fatal(err)
		}
		reply, err := response(t, r, 0x117, text(base64.StdEncoding.EncodeToString(der)))
		if identityquery.CodeOf(err) != identityquery.Unavailable || len(reply) != 16 || binary.LittleEndian.Uint32(reply[8:]) != errIO {
			t.Fatal("missing generation borrowed into absence", reply, err)
		}
	}
}
