package ldap_test

import (
	"bytes"
	"errors"
	"fmt"
	"math"
	"testing"

	ber "github.com/go-asn1-ber/asn1-ber"

	"github.com/otuschhoff/adbind/ad/ldap"
	ldapwire "github.com/otuschhoff/ldap/v3"
)

func TestShowDeletedControl(t *testing.T) {
	t.Parallel()
	ctrl := ldap.ShowDeletedControl()
	if ctrl.OID != "1.2.840.113556.1.4.417" || !ctrl.Criticality || ctrl.Value != nil {
		t.Fatalf("unexpected ShowDeletedControl: %+v", ctrl)
	}
}

func TestSDFlagsControlRoundTrip(t *testing.T) {
	t.Parallel()
	for _, flags := range []int32{0, 1, 4, 7, 0x0F, 127, 128, 32767, math.MaxInt32, -1, -128, -129, math.MinInt32} {
		ctrl := ldap.SDFlagsControl(flags)
		if ctrl.OID != ldap.ControlOIDSDFlags || !ctrl.Criticality || len(ctrl.Value) == 0 {
			t.Fatalf("flags=%d: unexpected control %+v", flags, ctrl)
		}
		got, ok := ldap.DecodeSDFlagsControl(ctrl)
		if !ok || got != flags {
			t.Fatalf("flags=%d: DecodeSDFlagsControl = (%d, %v)", flags, got, ok)
		}
	}

	valid := ldap.SDFlagsControl(7)
	for _, tc := range []struct {
		name string
		ctrl ldap.SearchControl
	}{
		{name: "wrong oid", ctrl: ldap.SearchControl{OID: ldap.ControlOIDShowDeleted, Value: valid.Value}},
		{name: "empty value", ctrl: ldap.SearchControl{OID: ldap.ControlOIDSDFlags}},
		{name: "malformed asn1", ctrl: ldap.SearchControl{OID: ldap.ControlOIDSDFlags, Value: []byte{0x30, 0x05, 0x02}}},
		{name: "trailing bytes", ctrl: ldap.SearchControl{OID: ldap.ControlOIDSDFlags, Value: append(bytes.Clone(valid.Value), 0x00)}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got, ok := ldap.DecodeSDFlagsControl(tc.ctrl); ok || got != 0 {
				t.Fatalf("DecodeSDFlagsControl = (%d, %v), want (0, false)", got, ok)
			}
		})
	}
}

func TestObjectVersionAssertionControl(t *testing.T) {
	t.Parallel()
	guid := []byte{0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff}
	ctrl, err := ldap.ObjectVersionAssertionControl(guid, "987654")
	if err != nil {
		t.Fatalf("ObjectVersionAssertionControl: %v", err)
	}
	if ctrl.OID != ldap.ControlOIDAssertion || !ctrl.Criticality {
		t.Fatalf("unexpected control header: %+v", ctrl)
	}

	pkt, err := ber.DecodePacketErr(ctrl.Value)
	if err != nil {
		t.Fatalf("ber.DecodePacketErr: %v", err)
	}
	if len(pkt.Children) != 2 {
		t.Fatalf("AND filter children = %d, want 2", len(pkt.Children))
	}
	if gotAttr := pkt.Children[0].Children[0].Data.String(); gotAttr != "objectGUID" {
		t.Fatalf("child[0] attr = %q, want objectGUID", gotAttr)
	}
	if gotGUID := pkt.Children[0].Children[1].ByteValue; !bytes.Equal(gotGUID, guid) {
		t.Fatalf("child[0] guid = %x, want %x", gotGUID, guid)
	}
	if gotAttr := pkt.Children[1].Children[0].Data.String(); gotAttr != "uSNChanged" {
		t.Fatalf("child[1] attr = %q, want uSNChanged", gotAttr)
	}
	if gotUSN := pkt.Children[1].Children[1].Data.String(); gotUSN != "987654" {
		t.Fatalf("child[1] usn = %q, want 987654", gotUSN)
	}
	if _, err := ldapwire.DecompileFilter(pkt); err != nil {
		t.Fatalf("DecompileFilter: %v", err)
	}

	for _, tc := range []struct {
		name string
		guid []byte
		usn  string
	}{
		{name: "nil guid", guid: nil, usn: "1"},
		{name: "short guid", guid: make([]byte, 15), usn: "1"},
		{name: "long guid", guid: make([]byte, 17), usn: "1"},
		{name: "empty usn", guid: guid, usn: ""},
		{name: "control char usn", guid: guid, usn: "123\x00"},
		{name: "whitespace usn", guid: guid, usn: "123 456"},
		{name: "oversized usn", guid: guid, usn: string(bytes.Repeat([]byte{'9'}, 65))},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if _, err := ldap.EncodeObjectVersionAssertion(tc.guid, tc.usn); err == nil {
				t.Fatal("expected error for invalid assertion inputs")
			}
		})
	}
}

func TestEscapeDNValueAndFormatRDNs(t *testing.T) {
	t.Parallel()
	cases := []struct {
		in   string
		want string
	}{
		{in: "", want: ""},
		{in: "Alice", want: "Alice"},
		{in: " ", want: `\ `},
		{in: "  ", want: `\ \ `},
		{in: " Alice ", want: `\ Alice\ `},
		{in: "#admin", want: `\#admin`},
		{in: "user#1", want: "user#1"},
		{in: `a,b+c"d\e<f>g;h`, want: `a\,b\+c\"d\\e\<f\>g\;h`},
		{in: "ctrl\x00\x0a\x1f\x7fend", want: `ctrl\00\0a\1f\7fend`},
		{in: "München", want: "München"},
	}
	for _, tc := range cases {
		got := ldap.EscapeDNValue(tc.in)
		if got != tc.want {
			t.Errorf("EscapeDNValue(%q) = %q, want %q", tc.in, got, tc.want)
		}
		if tc.in != "" {
			parsed, err := ldap.ParseDN("cn=" + got + ",dc=example,dc=test")
			if err != nil {
				t.Errorf("ParseDN failed for escaped %q (%q): %v", tc.in, got, err)
				continue
			}
			if parsed.RDNs()[0].Attributes[0].Value != tc.in {
				t.Errorf("ParseDN round-trip value = %q, want %q", parsed.RDNs()[0].Attributes[0].Value, tc.in)
			}
		}
	}

	if got := ldap.FormatRDNs(nil); got != "" {
		t.Fatalf("FormatRDNs(nil) = %q, want empty", got)
	}
	rdns := []ldap.RelativeDN{
		{Attributes: []ldap.DNAttribute{
			{Type: "CN", Value: "Smith, Alice"},
			{Type: "UID", Value: "#42 "},
		}},
		{Attributes: []ldap.DNAttribute{{Type: "OU", Value: "People"}}},
		{Attributes: []ldap.DNAttribute{{Type: "DC", Value: "example"}}},
	}
	formatted := ldap.FormatRDNs(rdns)
	wantFormatted := `cn=Smith\, Alice+uid=\#42\ ,ou=People,dc=example`
	if formatted != wantFormatted {
		t.Fatalf("FormatRDNs = %q, want %q", formatted, wantFormatted)
	}
	parsed, err := ldap.ParseDN(formatted)
	if err != nil {
		t.Fatalf("ParseDN(FormatRDNs): %v", err)
	}
	if len(parsed.RDNs()) != 3 || parsed.RDNs()[0].Attributes[1].Value != "#42 " {
		t.Fatalf("unexpected parsed RDNs from FormatRDNs: %+v", parsed.RDNs())
	}
}

func TestDNParentAndParentDN(t *testing.T) {
	t.Parallel()
	dn := mustParseDN(t, "CN=Alice,OU=Users,DC=example,DC=test")
	parent, ok := dn.Parent()
	if !ok || parent.String() != "ou=Users,dc=example,dc=test" {
		t.Fatalf("Parent() = (%v, %v)", parent, ok)
	}
	// Detachment check: leaf DN unchanged.
	if dn.String() != "cn=Alice,ou=Users,dc=example,dc=test" {
		t.Fatalf("original DN mutated: %s", dn.String())
	}

	single := mustParseDN(t, "DC=test")
	if p, ok := single.Parent(); ok || p != nil {
		t.Fatalf("single-RDN Parent() = (%v, %v), want (nil, false)", p, ok)
	}
	var nilDN *ldap.DN
	if p, ok := nilDN.Parent(); ok || p != nil {
		t.Fatalf("nil DN Parent() = (%v, %v), want (nil, false)", p, ok)
	}

	got, err := ldap.ParentDN("CN=Alice,OU=Users,DC=example,DC=test")
	if err != nil || got != "ou=Users,dc=example,dc=test" {
		t.Fatalf("ParentDN = (%q, %v)", got, err)
	}
	got, err = ldap.ParentDN("DC=test")
	if err != nil || got != "" {
		t.Fatalf("ParentDN(single) = (%q, %v), want (\"\", nil)", got, err)
	}
	got, err = ldap.ParentDN("")
	if err != nil || got != "" {
		t.Fatalf("ParentDN(empty) = (%q, %v), want (\"\", nil)", got, err)
	}
	if _, err := ldap.ParentDN("CN"); err == nil {
		t.Fatal("ParentDN accepted malformed DN")
	}
}

func TestNewResultErrorAndCodes(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		code uint16
	}{
		{name: "no such attribute", code: ldap.ResultNoSuchAttribute},
		{name: "attribute or value exists", code: ldap.ResultAttributeOrValueExists},
		{name: "assertion failed", code: ldap.ResultAssertionFailed},
		{name: "no such object", code: ldap.ResultNoSuchObject},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := ldap.NewResultError(tc.code, errors.New("synthetic"))
			wrapped := fmt.Errorf("outer: %w", err)
			if got, ok := ldap.ResultCode(wrapped); !ok || got != tc.code {
				t.Fatalf("ResultCode = (%d, %v), want (%d, true)", got, ok, tc.code)
			}
			if !ldap.IsResultCode(wrapped, tc.code) {
				t.Fatalf("IsResultCode(%d) = false", tc.code)
			}
			nilCause := ldap.NewResultError(tc.code, nil)
			if !ldap.IsResultCode(nilCause, tc.code) || nilCause.Error() == "" {
				t.Fatalf("NewResultError(nil) failed: %v", nilCause)
			}
		})
	}
}

func TestMatchingRulesAndEscapeBinaryFilter(t *testing.T) {
	t.Parallel()

	if ldap.MatchingRuleBitAnd != "1.2.840.113556.1.4.803" ||
		ldap.MatchingRuleBitOr != "1.2.840.113556.1.4.804" ||
		ldap.MatchingRuleInChain != "1.2.840.113556.1.4.1941" {
		t.Fatal("unexpected AD matching rule OID constants")
	}
	if got := ldap.EscapeBinaryFilter(nil); got != "" {
		t.Fatalf("EscapeBinaryFilter(nil) = %q, want empty", got)
	}
	raw := []byte{0x00, 0x0a, 0x7f, 0x80, 0xff}
	want := `\00\0a\7f\80\ff`
	if got := ldap.EscapeBinaryFilter(raw); got != want {
		t.Fatalf("EscapeBinaryFilter = %q, want %q", got, want)
	}
	if err := ldap.ValidateFilter("(objectGUID=" + want + ")"); err != nil {
		t.Fatalf("ValidateFilter(binary): %v", err)
	}
}
