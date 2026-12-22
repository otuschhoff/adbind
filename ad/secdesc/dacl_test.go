package secdesc_test

import (
	"bytes"
	"errors"
	"reflect"
	"testing"

	"github.com/otuschhoff/adbind/ad/secdesc"
)

func TestFormatAccessMaskAndGUIDHelpers(t *testing.T) {
	t.Parallel()

	got := secdesc.FormatAccessMask(secdesc.RightReadProperty | secdesc.RightWriteProperty | secdesc.RightExtendedRight | secdesc.RightWriteDAC | secdesc.RightGenericAll)
	want := []string{"READ_PROPERTY", "WRITE_PROPERTY", "EXTENDED_RIGHT", "WRITE_DAC", "GENERIC_ALL"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("FormatAccessMask = %v, want %v", got, want)
	}
	if empty := secdesc.FormatAccessMask(0); len(empty) != 0 {
		t.Fatalf("FormatAccessMask(0) = %v, want empty", empty)
	}

	raw := []byte{0x70, 0x95, 0x29, 0x00, 0x6d, 0x24, 0xd0, 0x11, 0xa7, 0x68, 0x00, 0xaa, 0x00, 0x6e, 0x05, 0x29}
	g, err := secdesc.DecodeGUID(raw)
	if err != nil {
		t.Fatalf("DecodeGUID: %v", err)
	}
	if !bytes.Equal(g.Bytes(), raw) {
		t.Fatalf("GUID.Bytes() = %x, want %x", g.Bytes(), raw)
	}
	if _, err := secdesc.DecodeGUID(raw[:8]); !errors.Is(err, secdesc.ErrMalformed) {
		t.Fatalf("short DecodeGUID err = %v, want ErrMalformed", err)
	}
}

func TestSortCanonicalDACL(t *testing.T) {
	t.Parallel()

	if sorted := secdesc.SortCanonicalDACL(nil); sorted != nil {
		t.Fatalf("SortCanonicalDACL(nil) = %v, want nil", sorted)
	}

	sid1, _ := secdesc.ParseSID("S-1-5-18")
	sid2, _ := secdesc.ParseSID("S-1-5-32-544")

	// Intentionally scrambled input with multiple items per bucket to verify stability.
	input := []secdesc.ACE{
		{Type: secdesc.ACETypeAccessAllowed, Flags: secdesc.ACEFlagInherited, AccessMask: 1, SID: sid1},
		{Type: secdesc.ACETypeAccessAllowed, Flags: 0, AccessMask: 2, SID: sid1},
		{Type: secdesc.ACETypeAccessDeniedObject, Flags: secdesc.ACEFlagInherited, AccessMask: 3, SID: sid2},
		{Type: secdesc.ACETypeAccessDenied, Flags: 0, AccessMask: 4, SID: sid1},
		{Type: secdesc.ACETypeAccessAllowedObject, Flags: 0, AccessMask: 5, SID: sid2},
		{Type: secdesc.ACETypeAccessDeniedObject, Flags: 0, AccessMask: 6, SID: sid2},
		{Type: secdesc.ACETypeAccessAllowed, Flags: secdesc.ACEFlagInherited, AccessMask: 7, SID: sid2},
		{Type: secdesc.ACETypeAccessDenied, Flags: secdesc.ACEFlagInherited, AccessMask: 8, SID: sid1},
	}

	sorted := secdesc.SortCanonicalDACL(input)
	// Expected order of AccessMask:
	// Explicit deny: 4, 6
	// Explicit allow: 2, 5
	// Inherited deny: 3, 8
	// Inherited allow: 1, 7
	var gotMasks []uint32
	for _, ace := range sorted {
		gotMasks = append(gotMasks, ace.AccessMask)
	}
	wantMasks := []uint32{4, 6, 2, 5, 3, 8, 1, 7}
	if !reflect.DeepEqual(gotMasks, wantMasks) {
		t.Fatalf("SortCanonicalDACL masks = %v, want %v", gotMasks, wantMasks)
	}

	// Mutating sorted output must not affect input.
	if len(sorted) == 0 {
		t.Fatal("expected non-empty sorted DACL")
	}
	sorted[0].SID.SubAuthorities[0] = 9999
	if input[3].SID.SubAuthorities[0] == 9999 {
		t.Fatal("SortCanonicalDACL aliased input SID slice")
	}
}

func TestACEHelpers(t *testing.T) {
	t.Parallel()

	for _, denyType := range []uint8{
		secdesc.ACETypeAccessDenied,
		secdesc.ACETypeAccessDeniedObject,
		secdesc.ACETypeAccessDeniedCallback,
		secdesc.ACETypeAccessDeniedCallbackObject,
	} {
		if !secdesc.IsDenyACEType(denyType) {
			t.Errorf("IsDenyACEType(0x%02x) = false, want true", denyType)
		}
	}
	for _, nonDeny := range []uint8{
		secdesc.ACETypeAccessAllowed,
		secdesc.ACETypeAccessAllowedObject,
		secdesc.ACETypeSystemAudit,
	} {
		if secdesc.IsDenyACEType(nonDeny) {
			t.Errorf("IsDenyACEType(0x%02x) = true, want false", nonDeny)
		}
	}

	sid, _ := secdesc.ParseSID("S-1-5-21-100-200-300-1001")
	objGUID, _ := secdesc.LookupSchemaGUID("member")
	inhGUID, _ := secdesc.LookupSchemaGUID("User-Force-Change-Password")

	stdAllow := secdesc.NewACE(false, secdesc.RightGenericRead, sid, nil, nil)
	if stdAllow.Type != secdesc.ACETypeAccessAllowed || stdAllow.HasObjectFields || stdAllow.ObjectFlags != 0 {
		t.Fatalf("NewACE(std allow) = %+v", stdAllow)
	}
	objDeny := secdesc.NewACE(true, secdesc.RightWriteProperty, sid, &objGUID, &inhGUID)
	if objDeny.Type != secdesc.ACETypeAccessDeniedObject || !objDeny.HasObjectFields ||
		objDeny.ObjectFlags != (secdesc.ObjectACEObjectTypePresent|secdesc.ObjectACEInheritedObjectTypePresent) ||
		objDeny.ObjectType == nil || *objDeny.ObjectType != objGUID ||
		objDeny.InheritedObjectType == nil || *objDeny.InheritedObjectType != inhGUID {
		t.Fatalf("NewACE(obj deny) = %+v", objDeny)
	}

	// EqualACE comparisons.
	objDeny2 := secdesc.NewACE(true, secdesc.RightWriteProperty, sid, &objGUID, &inhGUID)
	if !secdesc.EqualACE(objDeny, objDeny2) {
		t.Fatal("identical ACEs not equal")
	}
	objDeny2.ApplicationData = []byte{1, 2}
	if secdesc.EqualACE(objDeny, objDeny2) {
		t.Fatal("ACEs with different ApplicationData compared equal")
	}

	// BuildDACL selects ACL revision 4 when an object ACE type is present even if HasObjectFields is false.
	objNoFlag := secdesc.ACE{Type: secdesc.ACETypeAccessAllowedObject, AccessMask: secdesc.RightReadProperty, SID: sid}
	sd := secdesc.BuildDACL(0, []secdesc.ACE{objNoFlag})
	if sd.DACL == nil || sd.DACL.Revision != 4 {
		t.Fatalf("BuildDACL(object ACE without HasObjectFields) revision = %+v, want 4", sd.DACL)
	}

	// InsertACECanonical deduplicates non-inherited ACE and sorts canonically.
	inheritedAllow := stdAllow
	inheritedAllow.Flags = secdesc.ACEFlagInherited
	aces := []secdesc.ACE{inheritedAllow}

	// Adding explicit stdAllow succeeds even though inherited copy exists.
	aces, inserted := secdesc.InsertACECanonical(aces, stdAllow)
	if !inserted || len(aces) != 2 || aces[0].Flags != 0 || aces[1].Flags != secdesc.ACEFlagInherited {
		t.Fatalf("InsertACECanonical(explicit over inherited) = (%+v, %v)", aces, inserted)
	}
	// Adding identical explicit stdAllow again is a no-op.
	aces2, inserted := secdesc.InsertACECanonical(aces, stdAllow)
	if inserted || len(aces2) != 2 {
		t.Fatalf("InsertACECanonical(duplicate) = (%+v, %v), want false", aces2, inserted)
	}
	// Adding explicit deny sorts ahead of explicit allow.
	aces3, inserted := secdesc.InsertACECanonical(aces, objDeny)
	if !inserted || len(aces3) != 3 || !secdesc.IsDenyACEType(aces3[0].Type) {
		t.Fatalf("InsertACECanonical(deny) = (%+v, %v)", aces3, inserted)
	}
}

func TestBuildDACLAndRemoveACEs(t *testing.T) {
	t.Parallel()

	sid1, _ := secdesc.ParseSID("S-1-5-21-100-200-300-1001")
	sid2, _ := secdesc.ParseSID("S-1-5-18")
	memberObj, ok := secdesc.LookupSchemaGUID("member")
	if !ok {
		t.Fatal("expected member schema GUID")
	}
	resetPwd, ok := secdesc.LookupSchemaGUID("reset-password")
	if !ok || resetPwd.String() != "00299570-246d-11d0-a768-00aa006e0529" {
		t.Fatalf("LookupSchemaGUID(reset-password) = (%s, %v)", resetPwd, ok)
	}

	stdACE := secdesc.NewACE(false, secdesc.RightGenericRead, sid1, nil, nil)
	objACE := secdesc.NewACE(true, secdesc.RightWriteProperty, sid1, &memberObj, nil)
	inhACE := secdesc.NewACE(false, secdesc.RightGenericAll, sid2, nil, nil)
	inhACE.Flags |= secdesc.ACEFlagInherited

	sdStd := secdesc.BuildDACL(secdesc.ControlSACLPresent, []secdesc.ACE{stdACE})
	if sdStd.Revision != 1 || sdStd.DACL.Revision != 2 || sdStd.Control&secdesc.ControlSACLPresent != 0 || sdStd.Control&secdesc.ControlDACLPresent == 0 {
		t.Fatalf("BuildDACL(std) = %+v", sdStd)
	}
	sdObj := secdesc.BuildDACL(0, []secdesc.ACE{objACE, stdACE, inhACE})
	if sdObj.DACL.Revision != 4 || len(sdObj.DACL.ACEs) != 3 {
		t.Fatalf("BuildDACL(obj) = %+v", sdObj)
	}

	// RemoveACEsByIndex rejects out-of-range and inherited ACEs.
	if _, _, err := secdesc.RemoveACEsByIndex(sdObj.DACL.ACEs, []int{4}); !errors.Is(err, secdesc.ErrIndexOutOfRange) {
		t.Fatalf("out-of-range err = %v, want ErrIndexOutOfRange", err)
	}
	if _, _, err := secdesc.RemoveACEsByIndex(sdObj.DACL.ACEs, []int{3}); !errors.Is(err, secdesc.ErrInheritedACE) {
		t.Fatalf("inherited err = %v, want ErrInheritedACE", err)
	}
	kept, removed, err := secdesc.RemoveACEsByIndex(sdObj.DACL.ACEs, []int{2})
	if err != nil || len(kept) != 2 || len(removed) != 1 || removed[0].Index != 2 {
		t.Fatalf("RemoveACEsByIndex(2) = (kept=%d, removed=%+v, err=%v)", len(kept), removed, err)
	}

	// RemoveACEsMatching filters explicit ACEs and preserves inherited ACEs.
	denyTrue := true
	keptM, removedM := secdesc.RemoveACEsMatching(sdObj.DACL.ACEs, secdesc.ACEFilter{
		SID:        &sid1,
		Deny:       &denyTrue,
		AccessMask: secdesc.RightWriteProperty,
		ObjectType: &memberObj,
	})
	if len(keptM) != 2 || len(removedM) != 1 || removedM[0].Index != 1 {
		t.Fatalf("RemoveACEsMatching = (kept=%d, removed=%+v)", len(keptM), removedM)
	}
	keptInh, removedInh := secdesc.RemoveACEsMatching(sdObj.DACL.ACEs, secdesc.ACEFilter{SID: &sid2})
	if len(keptInh) != 3 || len(removedInh) != 0 {
		t.Fatalf("RemoveACEsMatching must preserve inherited ACEs: kept=%d removed=%d", len(keptInh), len(removedInh))
	}
}
