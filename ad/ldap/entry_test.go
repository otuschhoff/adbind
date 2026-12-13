package ldap_test

import (
	"bytes"
	"reflect"
	"testing"

	adldap "github.com/otuschhoff/adbind/ad/ldap"
	"github.com/otuschhoff/adbind/ad/secdesc"
)

func TestEntryTypedAccessors(t *testing.T) {
	t.Parallel()

	var nilEntry *adldap.Entry
	if nilEntry.Text("cn") != "" || nilEntry.Texts("cn") != nil || nilEntry.AllBytes("cn") != nil {
		t.Fatal("nil entry accessors should return zero values")
	}
	if _, ok := nilEntry.Bytes("cn"); ok {
		t.Fatal("nil entry Bytes returned ok")
	}
	if _, ok := nilEntry.GUID(); ok {
		t.Fatal("nil entry GUID returned ok")
	}
	if _, ok := nilEntry.SID(); ok {
		t.Fatal("nil entry SID returned ok")
	}

	sid, _ := secdesc.ParseSID("S-1-5-21-100-200-300-1001")
	sidWire, _ := secdesc.EncodeSID(sid)
	guidWire := []byte{0x70, 0x95, 0x29, 0x00, 0x6d, 0x24, 0xd0, 0x11, 0xa7, 0x68, 0x00, 0xaa, 0x00, 0x6e, 0x05, 0x29}

	entry := &adldap.Entry{
		DN: "CN=Alice,DC=example,DC=test",
		Attributes: []adldap.Attribute{
			{Name: "sAMAccountName", Values: [][]byte{[]byte("alice")}},
			{Name: "proxyAddresses", Values: [][]byte{[]byte("SMTP:alice@example.test"), []byte("smtp:a@example.test"), {0xff, 0xfe}}},
			{Name: "member;range=0-1", Values: [][]byte{[]byte("CN=U1,DC=example,DC=test")}},
			{Name: "badUTF8", Values: [][]byte{{0xff, 0xfe}}},
			{Name: "lastLogon", Values: [][]byte{[]byte("133801632000000000")}},
			{Name: "groupType", Values: [][]byte{[]byte("-2147483646")}},
			{Name: "userAccountControl", Values: [][]byte{[]byte("512")}},
			{Name: "objectGUID", Values: [][]byte{guidWire}},
			{Name: "objectSid", Values: [][]byte{sidWire}},
		},
	}

	if got := entry.Text("SAMACCOUNTNAME"); got != "alice" {
		t.Fatalf("Text = %q, want alice", got)
	}
	if got := entry.AccountOrCN(); got != "alice" {
		t.Fatalf("AccountOrCN(sam) = %q, want alice", got)
	}
	cnOnly := &adldap.Entry{Attributes: []adldap.Attribute{{Name: "cn", Values: [][]byte{[]byte("Alice")}}}}
	if got := cnOnly.AccountOrCN(); got != "Alice" {
		t.Fatalf("AccountOrCN(cn) = %q, want Alice", got)
	}
	if got := entry.Text("badUTF8"); got != "" {
		t.Fatalf("Text(badUTF8) = %q, want empty", got)
	}
	if got := entry.Text("proxyAddresses"); got != "" {
		t.Fatalf("Text(multivalued) = %q, want empty", got)
	}
	if got := entry.Texts("PROXYADDRESSES"); !reflect.DeepEqual(got, []string{"SMTP:alice@example.test", "smtp:a@example.test"}) {
		t.Fatalf("Texts = %v", got)
	}
	if _, ok := entry.Bytes("member"); ok {
		t.Fatal("Bytes(ranged member) must return false")
	}
	if raw, ok := entry.Bytes("badUTF8"); !ok || !bytes.Equal(raw, []byte{0xff, 0xfe}) {
		t.Fatalf("Bytes(badUTF8) = (%x, %v)", raw, ok)
	}
	if all := entry.AllBytes("proxyAddresses"); len(all) != 3 {
		t.Fatalf("AllBytes len = %d, want 3", len(all))
	}
	if v, ok := entry.Int64("lastLogon"); !ok || v != 133801632000000000 {
		t.Fatalf("Int64 = (%d, %v)", v, ok)
	}
	if v, ok := entry.Uint32("userAccountControl"); !ok || v != 512 {
		t.Fatalf("Uint32(uac) = (%d, %v)", v, ok)
	}
	if v, ok := entry.Uint32("groupType"); !ok || v != 0x80000002 {
		t.Fatalf("Uint32(signed groupType) = (0x%08x, %v), want 0x80000002", v, ok)
	}
	if g, ok := entry.GUID(); !ok || g.String() != "00299570-246d-11d0-a768-00aa006e0529" {
		t.Fatalf("GUID = (%v, %v)", g, ok)
	}
	if s, ok := entry.SID(); !ok || s.String() != "S-1-5-21-100-200-300-1001" {
		t.Fatalf("SID = (%v, %v)", s, ok)
	}

	// All-zero objectGUID must be rejected.
	zeroGUIDEntry := &adldap.Entry{
		DN:         "CN=Zero,DC=example,DC=test",
		Attributes: []adldap.Attribute{{Name: "objectGUID", Values: [][]byte{make([]byte, 16)}}},
	}
	if _, ok := zeroGUIDEntry.GUID(); ok {
		t.Fatal("all-zero objectGUID was accepted")
	}
}
