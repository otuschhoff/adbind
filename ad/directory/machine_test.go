package directory_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/otuschhoff/adbind/ad/directory"
	adldap "github.com/otuschhoff/adbind/ad/ldap"
	"github.com/otuschhoff/ldap/v3"
)

const machineBase = "DC=example,DC=test"

func machineEntry() adldap.Entry {
	return adldap.Entry{
		DN: "CN=Machine,OU=Computers,dc=EXAMPLE,dc=TEST",
		Attributes: []adldap.Attribute{
			{Name: "OBJECTclass", Values: [][]byte{[]byte("top"), []byte("Computer")}},
			{Name: "objectGUID", Values: [][]byte{{1, 2, 3, 4, 17, 18, 33, 34, 128, 0, 255, 0, 5, 6, 7, 8}}},
			{Name: "objectSid", Values: [][]byte{{
				1, 5, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0, 19, 2, 1, 0, 8, 7, 6, 5, 255, 0, 128, 0, 44, 1, 0, 0,
			}}},
			{Name: "SAMACCOUNTNAME", Values: [][]byte{[]byte("A*)($")}},
			{Name: "userAccountControl", Values: [][]byte{[]byte("4294967295")}},
			{Name: "description;lang-en", Values: [][]byte{[]byte("ignored")}},
		},
	}
}

func TestDecodeMachineAccountOwnsWireBytes(t *testing.T) {
	t.Parallel()
	entry := machineEntry()
	got, err := directory.DecodeMachineAccount(&entry)
	for _, field := range entry.Attributes {
		for _, raw := range field.Values {
			clear(raw)
		}
	}
	want := directory.MachineAccount{
		DN: entry.DN, SAMAccountName: "A*)($", UserAccountControl: 4294967295,
		GUID: [16]byte{1, 2, 3, 4, 17, 18, 33, 34, 128, 0, 255, 0, 5, 6, 7, 8},
		SID:  [28]byte{1, 5, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0, 19, 2, 1, 0, 8, 7, 6, 5, 255, 0, 128, 0, 44, 1, 0, 0},
	}
	if err != nil || got != want {
		t.Fatalf("decode = %+v, %v; want %+v", got, err, want)
	}
}

func TestDecodeMachineAccountRejectsInvalidProjection(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name string
		edit func(*adldap.Entry)
		want error
	}{
		{"root dn", func(e *adldap.Entry) { e.DN = "" }, directory.ErrMalformed},
		{"bad dn", func(e *adldap.Entry) { e.DN = "bad" }, directory.ErrMalformed},
		{"wrong class", func(e *adldap.Entry) { setMachineField(e, 0, "user") }, directory.ErrMalformed},
		{"missing class", func(e *adldap.Entry) { e.Attributes = e.Attributes[1:] }, directory.ErrMissingAttribute},
		{"empty class", func(e *adldap.Entry) { setMachineField(e, 0, "") }, directory.ErrMissingAttribute},
		{"short guid", func(e *adldap.Entry) { setMachineField(e, 1, "short") }, directory.ErrMalformed},
		{"zero guid", func(e *adldap.Entry) { setMachineField(e, 1, strings.Repeat("\x00", 16)) }, directory.ErrMalformed},
		{"repeated sid", func(e *adldap.Entry) { e.Attributes[2].Values = append(e.Attributes[2].Values, []byte("extra")) }, directory.ErrAmbiguousAttribute},
		{"optioned sid", func(e *adldap.Entry) { e.Attributes[2].Name = "OBJECTSID;binary" }, directory.ErrIncompleteAttribute},
		{"ranged class beside complete block", func(e *adldap.Entry) {
			e.Attributes = append(e.Attributes, adldap.Attribute{Name: "objectClass;range=0-1"})
		}, directory.ErrIncompleteAttribute},
		{"wrong sid length", func(e *adldap.Entry) { e.Attributes[2].Values[0] = e.Attributes[2].Values[0][:27] }, directory.ErrMalformed},
		{"wrong sid revision", func(e *adldap.Entry) { e.Attributes[2].Values[0][0] = 2 }, directory.ErrMalformed},
		{"wrong sid count", func(e *adldap.Entry) { e.Attributes[2].Values[0][1] = 4 }, directory.ErrMalformed},
		{"wrong sid authority", func(e *adldap.Entry) { e.Attributes[2].Values[0][7] = 4 }, directory.ErrMalformed},
		{"wrong sid prefix", func(e *adldap.Entry) { e.Attributes[2].Values[0][8] = 22 }, directory.ErrMalformed},
		{"invalid sam", func(e *adldap.Entry) { setMachineField(e, 3, "\xff$") }, directory.ErrMalformed},
		{"empty sam", func(e *adldap.Entry) { setMachineField(e, 3, "") }, directory.ErrMissingAttribute},
		{"duplicate sam block", func(e *adldap.Entry) {
			e.Attributes = append(e.Attributes, adldap.Attribute{Name: "sAMAccountName"})
		}, directory.ErrAmbiguousAttribute},
		{"uac sign", func(e *adldap.Entry) { setMachineField(e, 4, "+1") }, directory.ErrMalformed},
		{"uac overflow", func(e *adldap.Entry) { setMachineField(e, 4, "4294967296") }, directory.ErrMalformed},
		{"uac width", func(e *adldap.Entry) { setMachineField(e, 4, "00000000001") }, directory.ErrMalformed},
		{"uac whitespace", func(e *adldap.Entry) { setMachineField(e, 4, "4096\n") }, directory.ErrMalformed},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			entry := machineEntry()
			tt.edit(&entry)
			got, err := directory.DecodeMachineAccount(&entry)
			if got != (directory.MachineAccount{}) || !errors.Is(err, tt.want) {
				t.Fatalf("decode = %+v, %v; want zero result and %v", got, err, tt.want)
			}
		})
	}
}

func setMachineField(entry *adldap.Entry, index int, value string) {
	entry.Attributes[index].Values = [][]byte{[]byte(value)}
}

type machineSearcher func(context.Context, *ldap.SearchRequest) ([]adldap.Entry, error)

func (s machineSearcher) Search(ctx context.Context, req *ldap.SearchRequest) ([]adldap.Entry, error) {
	return s(ctx, req)
}

func TestReadMachineAccountExactRequest(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	calls := 0
	entry := machineEntry()
	search := machineSearcher(func(actual context.Context, req *ldap.SearchRequest) ([]adldap.Entry, error) {
		calls++
		if actual != ctx || req.BaseDN != machineBase || req.Scope != ldap.ScopeWholeSubtree ||
			req.DerefAliases != ldap.NeverDerefAliases || req.SizeLimit != 2 || req.TimeLimit != 0 || req.TypesOnly {
			t.Fatalf("unexpected request: %+v", req)
		}
		if req.Filter != `(&(objectClass=computer)(sAMAccountName=a\2a\29\28$))` ||
			!slices.Equal(req.Attributes, []string{"objectClass", "objectGUID", "objectSid", "sAMAccountName", "userAccountControl"}) {
			t.Fatalf("unexpected filter or projection: %+v", req)
		}
		if len(req.Controls) != 1 {
			t.Fatalf("unexpected controls: %v", req.Controls)
		}
		control, ok := req.Controls[0].(*ldap.ControlString)
		if !ok || control.ControlType != "1.2.840.113556.1.4.1339" || !control.Criticality || control.ControlValue != "" {
			t.Fatalf("unexpected domain-scope control: %v", req.Controls)
		}
		return []adldap.Entry{entry}, nil
	})
	got, err := directory.ReadMachineAccount(ctx, search, machineBase, "a*)($")
	if err != nil || got.SAMAccountName != "A*)($" || got.DN != entry.DN || calls != 1 {
		t.Fatalf("read = %+v, %v; calls = %d", got, err, calls)
	}
}

func TestReadMachineAccountRefusesInvalidOrIncompleteResults(t *testing.T) {
	t.Parallel()
	limited := ldap.NewError(ldap.LDAPResultSizeLimitExceeded, errors.New("incomplete search"))
	row := machineEntry()
	for _, tt := range []struct {
		name, base, sam, dn string
		count               int
		noCall, cancel      bool
		searchErr, want     error
	}{
		{name: "root base", sam: "A*)($", noCall: true, want: directory.ErrMalformed},
		{name: "unparseable base", base: "dc", sam: "A*)($", noCall: true, want: directory.ErrMalformed},
		{name: "missing suffix", base: machineBase, sam: "machine", noCall: true, want: directory.ErrMalformed},
		{name: "control byte", base: machineBase, sam: "mach\x00ine$", noCall: true, want: directory.ErrMalformed},
		{name: "oversized sam", base: machineBase, sam: strings.Repeat("a", 1024) + "$", noCall: true, want: directory.ErrMalformed},
		{name: "canceled before call", base: machineBase, sam: "A*)($", noCall: true, cancel: true, want: context.Canceled},
		{name: "canceled by search", base: machineBase, sam: "A*)($", count: 1, cancel: true, want: context.Canceled},
		{name: "canceled with search error", base: machineBase, sam: "A*)($", count: 1, cancel: true, searchErr: limited, want: limited},
		{name: "no entry", base: machineBase, sam: "A*)($", want: directory.ErrNotFound},
		{name: "two entries", base: machineBase, sam: "A*)($", count: 2, want: directory.ErrAmbiguous},
		{name: "incomplete entry", base: machineBase, sam: "A*)($", count: 1, searchErr: limited, want: limited},
		{name: "base itself", base: machineBase, sam: "A*)($", count: 1, dn: machineBase, want: directory.ErrMalformed},
		{name: "foreign dn", base: machineBase, sam: "A*)($", count: 1, dn: "CN=Machine,DC=else,DC=test", want: directory.ErrMalformed},
		{name: "wrong sam", base: machineBase, sam: "other$", count: 1, want: directory.ErrMalformed},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if tt.noCall && tt.cancel {
				cancel()
			}
			calls := 0
			search := machineSearcher(func(context.Context, *ldap.SearchRequest) ([]adldap.Entry, error) {
				calls++
				if tt.cancel {
					cancel()
				}
				entry := row
				if tt.dn != "" {
					entry.DN = tt.dn
				}
				return slices.Repeat([]adldap.Entry{entry}, tt.count), tt.searchErr
			})
			got, err := directory.ReadMachineAccount(ctx, search, tt.base, tt.sam)
			wantCalls := 1
			if tt.noCall {
				wantCalls = 0
			}
			if got != (directory.MachineAccount{}) || !errors.Is(err, tt.want) || calls != wantCalls {
				t.Fatalf("read = %+v, %v; calls = %d; want %v", got, err, calls, tt.want)
			}
		})
	}
}

func TestMachineAccountInclusiveBounds(t *testing.T) {
	t.Parallel()
	sam := strings.Repeat("a", 1023) + "$"
	entry := machineEntry()
	setMachineField(&entry, 3, sam)
	entry.DN = "CN=" + strings.Repeat("a", 2048-len("CN=,"+machineBase)) + "," + machineBase
	search := machineSearcher(func(context.Context, *ldap.SearchRequest) ([]adldap.Entry, error) {
		return []adldap.Entry{entry}, nil
	})
	got, err := directory.ReadMachineAccount(t.Context(), search, machineBase, sam)
	if err != nil || got.DN != entry.DN || got.SAMAccountName != sam {
		t.Fatal("inclusive machine account bounds rejected", err)
	}
	entry.DN = "CN=a" + entry.DN[len("CN="):]
	got, err = directory.ReadMachineAccount(t.Context(), search, machineBase, sam)
	if got != (directory.MachineAccount{}) || !errors.Is(err, directory.ErrMalformed) {
		t.Fatal("oversized entry dn accepted", err)
	}
	if _, err := directory.DecodeMachineAccount(nil); !errors.Is(err, directory.ErrMalformed) {
		t.Fatal("nil decoder input did not fail", err)
	}
}
