package secdesc_test

import (
	"errors"
	"reflect"
	"testing"

	"github.com/otuschhoff/adbind/ad/secdesc"
)

func TestWellKnownTablesAndFormatters(t *testing.T) {
	t.Parallel()

	if name, ok := secdesc.WellKnownSIDName("S-1-5-18"); !ok || name != "SYSTEM" {
		t.Fatalf("WellKnownSIDName(SYSTEM) = (%q, %v)", name, ok)
	}
	if name, ok := secdesc.WellKnownSIDName("S-1-1-0"); !ok || name != "Everyone" {
		t.Fatalf("WellKnownSIDName(Everyone) = (%q, %v)", name, ok)
	}
	if _, ok := secdesc.WellKnownSIDName("S-1-5-21-1-2-3-9999"); ok {
		t.Fatal("unknown SID matched")
	}

	for _, tc := range []struct {
		query    string
		wantSID  string
		wantName string
	}{
		{query: "everyone", wantSID: "S-1-1-0", wantName: "Everyone"},
		{query: "  SYSTEM ", wantSID: "S-1-5-18", wantName: "SYSTEM"},
		{query: "authenticated users", wantSID: "S-1-5-11", wantName: "Authenticated Users"},
		{query: "ADMINISTRATORS", wantSID: "S-1-5-32-544", wantName: "Administrators"},
	} {
		sid, canonical, ok := secdesc.LookupWellKnownSID(tc.query)
		if !ok || sid.String() != tc.wantSID || canonical != tc.wantName {
			t.Fatalf("LookupWellKnownSID(%q) = (%s, %q, %v), want (%s, %q, true)", tc.query, sid.String(), canonical, ok, tc.wantSID, tc.wantName)
		}
	}
	if _, _, ok := secdesc.LookupWellKnownSID("Not A Real SID"); ok {
		t.Fatal("unknown well-known SID name matched")
	}
	if _, _, ok := secdesc.LookupWellKnownSID("   "); ok {
		t.Fatal("blank well-known SID name matched")
	}

	if name, ok := secdesc.WellKnownSchemaGUIDName("{00299570-246D-11D0-A768-00AA006E0529}"); !ok || name != "User-Force-Change-Password" {
		t.Fatalf("WellKnownSchemaGUIDName = (%q, %v)", name, ok)
	}
	g, ok := secdesc.LookupSchemaGUID("member")
	if !ok || g.String() != "bf9679c0-0de6-11d0-a285-00aa003049e2" {
		t.Fatalf("LookupSchemaGUID(member) = (%v, %v)", g, ok)
	}
	if g2, ok := secdesc.LookupSchemaGUID("bf9679c0-0de6-11d0-a285-00aa003049e2"); !ok || g2 != g {
		t.Fatalf("LookupSchemaGUID(raw guid) = (%v, %v)", g2, ok)
	}

	mask, err := secdesc.ParseAccessMask("WriteProperty, ReadProperty, 0x00040000")
	wantMask := secdesc.RightWriteProperty | secdesc.RightReadProperty | secdesc.RightWriteDAC
	if err != nil || mask != wantMask {
		t.Fatalf("ParseAccessMask = (0x%x, %v), want 0x%x", mask, err, wantMask)
	}
	for _, bad := range []string{"", "WriteProperty,", "NotARight", "0xZZ"} {
		if _, err := secdesc.ParseAccessMask(bad); !errors.Is(err, secdesc.ErrMalformed) {
			t.Fatalf("ParseAccessMask(%q) err = %v, want ErrMalformed", bad, err)
		}
	}

	if got := secdesc.ACETypeName(secdesc.ACETypeAccessAllowedObject); got != "ACCESS_ALLOWED_OBJECT" {
		t.Fatalf("ACETypeName = %q", got)
	}
	flags := secdesc.FormatACEFlags(secdesc.ACEFlagContainerInherit | secdesc.ACEFlagInherited)
	if !reflect.DeepEqual(flags, []string{"CONTAINER_INHERIT", "INHERITED"}) {
		t.Fatalf("FormatACEFlags = %v", flags)
	}
}

func TestInspectDACLRights(t *testing.T) {
	t.Parallel()

	trustee, _ := secdesc.ParseSID("S-1-5-21-100-200-300-1001")
	other, _ := secdesc.ParseSID("S-1-5-21-100-200-300-1002")
	memberGUID, _ := secdesc.LookupSchemaGUID("member")
	pwdGUID, _ := secdesc.LookupSchemaGUID("User-Force-Change-Password")

	sd := secdesc.SecurityDescriptor{
		Control: secdesc.ControlSelfRelative | secdesc.ControlDACLPresent,
		DACL: &secdesc.ACL{
			ACEs: []secdesc.ACE{
				// Inherit-only deny should be ignored.
				{Type: secdesc.ACETypeAccessDenied, Flags: secdesc.ACEFlagInheritOnly, AccessMask: secdesc.RightGenericAll, SID: trustee},
				// Object allow on member GUID.
				{Type: secdesc.ACETypeAccessAllowedObject, AccessMask: secdesc.RightWriteProperty, HasObjectFields: true, ObjectType: &memberGUID, SID: trustee},
				// Callback allow on pwdGUID marks uncertain.
				{Type: secdesc.ACETypeAccessAllowedCallbackObject, AccessMask: secdesc.RightExtendedRight, HasObjectFields: true, ObjectType: &pwdGUID, SID: trustee},
				// Deny on other trustee should not affect trustee.
				{Type: secdesc.ACETypeAccessDenied, AccessMask: secdesc.RightGenericAll, SID: other},
			},
		},
	}

	allow, deny, uncertain := secdesc.InspectDACLRights(sd, trustee.String(), secdesc.RightWriteProperty, memberGUID)
	if !allow || deny || uncertain {
		t.Fatalf("member WriteProperty = (allow=%v, deny=%v, uncertain=%v), want (true, false, false)", allow, deny, uncertain)
	}

	allow, deny, uncertain = secdesc.InspectDACLRights(sd, trustee.String(), secdesc.RightExtendedRight, pwdGUID)
	if allow || deny || !uncertain {
		t.Fatalf("pwd ExtendedRight = (allow=%v, deny=%v, uncertain=%v), want (false, false, true)", allow, deny, uncertain)
	}

	// NULL DACL grants access.
	nullSD := secdesc.SecurityDescriptor{Control: secdesc.ControlSelfRelative | secdesc.ControlDACLPresent}
	allow, deny, uncertain = secdesc.InspectDACLRights(nullSD, trustee.String(), secdesc.RightWriteProperty)
	if !allow || deny || uncertain {
		t.Fatalf("NULL DACL = (allow=%v, deny=%v, uncertain=%v), want (true, false, false)", allow, deny, uncertain)
	}

	// Unknown ACE type with empty RawBody must still mark uncertain.
	unknownSD := secdesc.SecurityDescriptor{
		Control: secdesc.ControlSelfRelative | secdesc.ControlDACLPresent,
		DACL:    &secdesc.ACL{Revision: 2, ACEs: []secdesc.ACE{{Type: 0xFE}}},
	}
	allow, deny, uncertain = secdesc.InspectDACLRights(unknownSD, trustee.String(), secdesc.RightWriteProperty)
	if allow || deny || !uncertain {
		t.Fatalf("empty-body unknown ACE = (allow=%v, deny=%v, uncertain=%v), want (false, false, true)", allow, deny, uncertain)
	}
	if _, ok := secdesc.WellKnownSchemaGUIDName("{bf9679c0-0de6-11d0-a285-00aa003049e2"); ok {
		t.Fatal("WellKnownSchemaGUIDName accepted mismatched opening brace")
	}
}

func TestInspectMemberWriteRights(t *testing.T) {
	t.Parallel()

	if got := secdesc.SchemaGUIDMember.String(); got != "bf9679c0-0de6-11d0-a285-00aa003049e2" {
		t.Fatalf("SchemaGUIDMember = %q", got)
	}
	if got := secdesc.SchemaGUIDMembershipSet.String(); got != "bc0ac240-79a9-11d0-9020-00c04fc2d4cf" {
		t.Fatalf("SchemaGUIDMembershipSet = %q", got)
	}

	trustee, err := secdesc.ParseSID("S-1-5-21-100-200-300-1001")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, inspectErr := secdesc.InspectMemberWriteRights(nil, trustee.String()); !errors.Is(inspectErr, secdesc.ErrMalformed) {
		t.Fatalf("empty blob err = %v, want ErrMalformed", inspectErr)
	}

	memberGUID := secdesc.SchemaGUIDMember
	ace := secdesc.NewACE(false, secdesc.RightWriteProperty, trustee, &memberGUID, nil)
	raw, err := secdesc.Encode(secdesc.BuildDACL(secdesc.ControlSelfRelative|secdesc.ControlDACLPresent, []secdesc.ACE{ace}))
	if err != nil {
		t.Fatal(err)
	}
	allow, deny, uncertain, err := secdesc.InspectMemberWriteRights(raw, trustee.String())
	if err != nil || !allow || deny || uncertain {
		t.Fatalf("InspectMemberWriteRights = (allow=%v, deny=%v, uncertain=%v, err=%v)", allow, deny, uncertain, err)
	}
}
