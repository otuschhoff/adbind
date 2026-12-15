package directory_test

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/ad/directory"
	adldap "github.com/otuschhoff/adbind/ad/ldap"
	"github.com/otuschhoff/adbind/ad/schema"
	"github.com/otuschhoff/adbind/ad/secdesc"
	"github.com/otuschhoff/adbind/ad/syntax"
	"github.com/otuschhoff/ldap/v3"
)

type recordingMutator struct {
	requests []adldap.MutationRequest
	// capturedPwd holds the exact slice pointer passed into Mutate so tests can
	// verify ResetUserPassword zeroes it after dispatch.
	capturedPwd []byte
}

func (m *recordingMutator) Mutate(_ context.Context, req adldap.MutationRequest) (adldap.MutationResult, error) {
	m.requests = append(m.requests, req)
	for _, ch := range req.Changes {
		if ch.Attribute.Name == "unicodePwd" && len(ch.Attribute.Values) == 1 {
			m.capturedPwd = ch.Attribute.Values[0]
		}
	}
	return adldap.MutationResult{Outcome: adldap.MutationApplied}, nil
}

func TestReadSecurityDescriptorAndWriteDACL(t *testing.T) {
	t.Parallel()

	sysSID, _ := secdesc.ParseSID("S-1-5-18")
	sd := secdesc.SecurityDescriptor{
		Control: secdesc.ControlSelfRelative | secdesc.ControlDACLPresent,
		DACL: &secdesc.ACL{
			ACEs: []secdesc.ACE{{Type: secdesc.ACETypeAccessAllowed, AccessMask: secdesc.RightGenericAll, SID: sysSID}},
		},
	}
	wire, err := secdesc.Encode(sd)
	if err != nil {
		t.Fatal(err)
	}

	searcher := rootSearcher(func(_ context.Context, req *ldap.SearchRequest) ([]adldap.Entry, error) {
		if len(req.Controls) != 1 || req.Controls[0].GetControlType() != adldap.ControlOIDSDFlags {
			t.Fatalf("expected SDFlags control, got %+v", req.Controls)
		}
		return []adldap.Entry{{
			DN:         "CN=Target,DC=example,DC=test",
			Attributes: []adldap.Attribute{enrollmentAttr("nTSecurityDescriptor", wire)},
		}}, nil
	})
	got, err := directory.ReadSecurityDescriptor(t.Context(), searcher, "CN=Target,DC=example,DC=test", 7)
	if err != nil || got.DACL == nil || len(got.DACL.ACEs) != 1 {
		t.Fatalf("ReadSecurityDescriptor = (%+v, %v)", got, err)
	}

	mut := &recordingMutator{}
	if err := directory.WriteDACL(t.Context(), mut, "CN=Target,DC=example,DC=test", got); err != nil {
		t.Fatalf("WriteDACL: %v", err)
	}
	if len(mut.requests) != 1 || len(mut.requests[0].Controls) != 1 || mut.requests[0].Controls[0].OID != adldap.ControlOIDSDFlags {
		t.Fatalf("unexpected WriteDACL request: %+v", mut.requests)
	}
	if flags, ok := adldap.DecodeSDFlagsControl(adldap.SearchControl{
		OID:         mut.requests[0].Controls[0].OID,
		Criticality: mut.requests[0].Controls[0].Critical,
		Value:       mut.requests[0].Controls[0].Value,
	}); !ok || flags != 4 {
		t.Fatalf("WriteDACL SDFlags = (%d, %v), want (4, true)", flags, ok)
	}

	saclSD := secdesc.SecurityDescriptor{
		Control: secdesc.ControlSelfRelative | secdesc.ControlSACLPresent,
		SACL: &secdesc.ACL{
			ACEs: []secdesc.ACE{{
				Type:       secdesc.ACETypeSystemAudit,
				Flags:      secdesc.ACEFlagSuccessfulAccess | secdesc.ACEFlagFailedAccess,
				AccessMask: secdesc.RightWriteDAC,
				SID:        sysSID,
			}},
		},
	}
	mut.requests = nil
	if err := directory.WriteSACL(t.Context(), mut, "CN=Target,DC=example,DC=test", saclSD); err != nil {
		t.Fatalf("WriteSACL: %v", err)
	}
	if len(mut.requests) != 1 || len(mut.requests[0].Controls) != 1 || mut.requests[0].Controls[0].OID != adldap.ControlOIDSDFlags {
		t.Fatalf("unexpected WriteSACL request: %+v", mut.requests)
	}
	if flags, ok := adldap.DecodeSDFlagsControl(adldap.SearchControl{
		OID:         mut.requests[0].Controls[0].OID,
		Criticality: mut.requests[0].Controls[0].Critical,
		Value:       mut.requests[0].Controls[0].Value,
	}); !ok || flags != 8 {
		t.Fatalf("WriteSACL SDFlags = (%d, %v), want (8, true)", flags, ok)
	}

	var typedNilMut *recordingMutator
	if nilErr := directory.WriteSACL(t.Context(), typedNilMut, "CN=Target,DC=example,DC=test", saclSD); !errors.Is(nilErr, directory.ErrMalformed) {
		t.Fatalf("WriteSACL(typed-nil mutator) err = %v, want ErrMalformed", nilErr)
	}
}

func TestMoveObjectRenameGroupAndUserMutations(t *testing.T) {
	t.Parallel()

	mut := &recordingMutator{}

	// MoveObject with escaped comma in CN.
	newDN, err := directory.MoveObject(t.Context(), mut, `CN=Smith\, Alice,OU=Old,DC=example,DC=test`, "OU=New,DC=example,DC=test")
	if err != nil {
		t.Fatalf("MoveObject: %v", err)
	}
	if newDN != `cn=Smith\, Alice,OU=New,DC=example,DC=test` {
		t.Fatalf("MoveObject newDN = %q", newDN)
	}
	if mut.requests[0].Operation != adldap.MutationModifyDN || !mut.requests[0].DeleteOldRDN || mut.requests[0].NewSuperior != "OU=New,DC=example,DC=test" {
		t.Fatalf("unexpected MoveObject mutation: %+v", mut.requests[0])
	}

	// Cross-domain MoveObject and move-into-self/descendant rejected.
	if _, moveErr := directory.MoveObject(t.Context(), mut, "CN=Alice,OU=Old,DC=example,DC=test", "OU=New,DC=other,DC=test"); !errors.Is(moveErr, directory.ErrMalformed) {
		t.Fatalf("cross-domain MoveObject err = %v, want ErrMalformed", moveErr)
	}
	if _, selfErr := directory.MoveObject(t.Context(), mut, "OU=Old,DC=example,DC=test", "OU=Child,OU=Old,DC=example,DC=test"); !errors.Is(selfErr, directory.ErrMalformed) {
		t.Fatalf("move-into-descendant err = %v, want ErrMalformed", selfErr)
	}
	if _, sameErr := directory.MoveObject(t.Context(), mut, "OU=Old,DC=example,DC=test", "OU=Old,DC=example,DC=test"); !errors.Is(sameErr, directory.ErrMalformed) {
		t.Fatalf("move-into-self err = %v, want ErrMalformed", sameErr)
	}

	// RenameGroup with sAMAccountName.
	mut.requests = nil
	renamed, err := directory.RenameGroup(t.Context(), mut, "CN=OldGrp,OU=Groups,DC=example,DC=test", "New, Grp", "new-grp")
	if err != nil || renamed != `CN=New\, Grp,ou=Groups,dc=example,dc=test` || len(mut.requests) != 2 {
		t.Fatalf("RenameGroup = (%q, %v, reqs=%d)", renamed, err, len(mut.requests))
	}

	// SetUserAccountState, UnlockUser, SetUserAccountExpiry.
	mut.requests = nil
	newUAC, err := directory.SetUserAccountState(t.Context(), mut, "CN=Alice,DC=example,DC=test", syntax.UACNormalAccount, false)
	if err != nil || newUAC != syntax.UACNormalAccount|syntax.UACAccountDisable {
		t.Fatalf("SetUserAccountState(disable) = (0x%x, %v)", newUAC, err)
	}
	if unlockErr := directory.UnlockUser(t.Context(), mut, "CN=Alice,DC=example,DC=test"); unlockErr != nil {
		t.Fatalf("UnlockUser: %v", unlockErr)
	}
	exp := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	if expErr := directory.SetUserAccountExpiry(t.Context(), mut, "CN=Alice,DC=example,DC=test", &exp); expErr != nil {
		t.Fatalf("SetUserAccountExpiry: %v", expErr)
	}
	if nilExpErr := directory.SetUserAccountExpiry(t.Context(), mut, "CN=Alice,DC=example,DC=test", nil); nilExpErr != nil {
		t.Fatalf("SetUserAccountExpiry(nil): %v", nilExpErr)
	}

	// ResetUserPassword atomically applies enable/unlock/mustChange and zeroes encoded buffer.
	mut.requests = nil
	mut.capturedPwd = nil
	err = directory.ResetUserPassword(t.Context(), mut, "CN=Alice,DC=example,DC=test", []byte("Tr0ub4dor&3"), directory.PasswordResetOptions{
		Enable:     true,
		CurrentUAC: syntax.UACNormalAccount | syntax.UACAccountDisable,
		Unlock:     true,
		MustChange: true,
	})
	if err != nil {
		t.Fatalf("ResetUserPassword: %v", err)
	}
	if len(mut.requests) != 1 || len(mut.requests[0].Changes) != 4 {
		t.Fatalf("unexpected ResetUserPassword request: %+v", mut.requests)
	}
	if len(mut.capturedPwd) == 0 || !bytes.Equal(mut.capturedPwd, make([]byte, len(mut.capturedPwd))) {
		t.Fatalf("ResetUserPassword did not zero encoded unicodePwd buffer: %x", mut.capturedPwd)
	}
	if mut.requests[0].Changes[1].Attribute.Name != schema.AttrUserAccountControl {
		t.Fatalf("expected userAccountControl change, got %+v", mut.requests[0].Changes[1])
	}

	// ResetUserPassword with Enable: true and CurrentUAC: 0 rejected.
	if zeroUACErr := directory.ResetUserPassword(t.Context(), mut, "CN=Alice,DC=example,DC=test", []byte("Tr0ub4dor&3"), directory.PasswordResetOptions{
		Enable: true,
	}); !errors.Is(zeroUACErr, directory.ErrMalformed) {
		t.Fatalf("Enable with zero CurrentUAC err = %v, want ErrMalformed", zeroUACErr)
	}
}

func TestResolveTrusteeSIDAndACESIDNames(t *testing.T) {
	t.Parallel()

	domainSID, _ := secdesc.ParseSID("S-1-5-21-100-200-300-1001")
	domainSIDWire, err := secdesc.EncodeSID(domainSID)
	if err != nil {
		t.Fatal(err)
	}
	everyoneSID, _ := secdesc.ParseSID("S-1-1-0")

	q := funcQuerier(func(_ context.Context, _ adldap.SearchRequest) ([]adldap.Entry, error) {
		return []adldap.Entry{{
			DN: "CN=adm_ops,OU=Groups,DC=example,DC=test",
			Attributes: []adldap.Attribute{
				{Name: "objectSid", Values: [][]byte{domainSIDWire}},
				{Name: "sAMAccountName", Values: [][]byte{[]byte("adm_ops")}},
			},
		}}, nil
	})

	// Raw well-known SID string.
	sid, label, err := directory.ResolveTrusteeSID(t.Context(), q, "DC=example,DC=test", "S-1-1-0")
	if err != nil || sid.String() != "S-1-1-0" || label != "Everyone" {
		t.Fatalf("ResolveTrusteeSID(S-1-1-0) = (%s, %q, %v)", sid, label, err)
	}
	// Well-known display name.
	sid, label, err = directory.ResolveTrusteeSID(t.Context(), q, "DC=example,DC=test", "SYSTEM")
	if err != nil || sid.String() != "S-1-5-18" || label != "SYSTEM" {
		t.Fatalf("ResolveTrusteeSID(SYSTEM) = (%s, %q, %v)", sid, label, err)
	}
	// Domain principal via ResolvePrincipal.
	sid, label, err = directory.ResolveTrusteeSID(t.Context(), q, "DC=example,DC=test", "adm_ops")
	if err != nil || sid.String() != domainSID.String() || label != "adm_ops" {
		t.Fatalf("ResolveTrusteeSID(adm_ops) = (%s, %q, %v)", sid, label, err)
	}

	// ResolveACESIDNames skips well-known SIDs and resolves domain SIDs.
	names, err := directory.ResolveACESIDNames(t.Context(), q, "DC=example,DC=test", []secdesc.ACE{
		secdesc.NewACE(false, secdesc.RightGenericRead, everyoneSID, nil, nil),
		secdesc.NewACE(false, secdesc.RightWriteProperty, domainSID, nil, nil),
		secdesc.NewACE(true, secdesc.RightDelete, domainSID, nil, nil),
	})
	if err != nil || len(names) != 1 || names[domainSID.String()] != "adm_ops" {
		t.Fatalf("ResolveACESIDNames = (%v, %v)", names, err)
	}

	// ResolveDNAccounts resolves sAMAccountName and falls back to cn.
	dnQ := funcQuerier(func(_ context.Context, _ adldap.SearchRequest) ([]adldap.Entry, error) {
		return []adldap.Entry{
			{
				DN: "CN=Alice,OU=Users,DC=example,DC=test",
				Attributes: []adldap.Attribute{
					{Name: "sAMAccountName", Values: [][]byte{[]byte("alice")}},
					{Name: "cn", Values: [][]byte{[]byte("Alice")}},
				},
			},
			{
				DN: "CN=Legacy Contact,OU=Contacts,DC=example,DC=test",
				Attributes: []adldap.Attribute{
					{Name: "cn", Values: [][]byte{[]byte("Legacy Contact")}},
				},
			},
		}, nil
	})
	accts, err := directory.ResolveDNAccounts(t.Context(), dnQ, "DC=example,DC=test", []string{
		"CN=Alice,OU=Users,DC=example,DC=test",
		"CN=Legacy Contact,OU=Contacts,DC=example,DC=test",
	})
	if err != nil || accts["cn=alice,ou=users,dc=example,dc=test"] != "alice" || accts["cn=legacy contact,ou=contacts,dc=example,dc=test"] != "Legacy Contact" {
		t.Fatalf("ResolveDNAccounts = (%v, %v)", accts, err)
	}
}

func TestListACL(t *testing.T) {
	t.Parallel()

	domainSID, _ := secdesc.ParseSID("S-1-5-21-100-200-300-1001")
	domainSIDWire, err := secdesc.EncodeSID(domainSID)
	if err != nil {
		t.Fatal(err)
	}
	systemSID, _ := secdesc.ParseSID("S-1-5-18")
	memberGUID, _ := secdesc.LookupSchemaGUID("member")

	explicitACE := secdesc.NewACE(false, secdesc.RightWriteProperty, domainSID, &memberGUID, nil)
	inheritedACE := secdesc.NewACE(false, secdesc.RightGenericAll, systemSID, nil, nil)
	inheritedACE.Flags |= secdesc.ACEFlagInherited

	sdWire, err := secdesc.Encode(secdesc.BuildDACL(0, []secdesc.ACE{explicitACE, inheritedACE}))
	if err != nil {
		t.Fatal(err)
	}

	q := funcQuerier(func(_ context.Context, req adldap.SearchRequest) ([]adldap.Entry, error) {
		if req.Scope == adldap.ScopeBaseObject {
			return []adldap.Entry{{
				DN:         req.BaseDN,
				Attributes: []adldap.Attribute{{Name: "nTSecurityDescriptor", Values: [][]byte{sdWire}}},
			}}, nil
		}
		return []adldap.Entry{{
			DN: "CN=adm_ops,OU=Groups,DC=example,DC=test",
			Attributes: []adldap.Attribute{
				{Name: "objectSid", Values: [][]byte{domainSIDWire}},
				{Name: "sAMAccountName", Values: [][]byte{[]byte("adm_ops")}},
			},
		}}, nil
	})

	all, err := directory.ListACL(t.Context(), q, "DC=example,DC=test", "CN=Target,DC=example,DC=test", directory.ListACLOptions{})
	if err != nil || len(all) != 2 {
		t.Fatalf("ListACL(all) = (%+v, %v)", all, err)
	}
	if all[0].Index != 1 || all[0].Trustee != "adm_ops" || all[0].ObjectType != "member" || all[0].Inherited {
		t.Fatalf("unexpected explicit entry: %+v", all[0])
	}
	if all[1].Index != 2 || all[1].Trustee != "SYSTEM" || !all[1].Inherited {
		t.Fatalf("unexpected inherited entry: %+v", all[1])
	}

	explicit, err := directory.ListACL(t.Context(), q, "DC=example,DC=test", "CN=Target,DC=example,DC=test", directory.ListACLOptions{
		ExplicitOnly:  true,
		TrusteeFilter: "ops",
	})
	if err != nil || len(explicit) != 1 || explicit[0].Trustee != "adm_ops" {
		t.Fatalf("ListACL(filtered) = (%+v, %v)", explicit, err)
	}

	// PlanACLChange: add new deny ACE -> Changed=true and ApplyACLChange writes DACL.
	addPlan, err := directory.PlanACLChange(t.Context(), q, "DC=example,DC=test", "CN=Target,DC=example,DC=test", directory.ACLChangeSpec{
		Action:  directory.ACLActionAdd,
		Trustee: "adm_ops",
		ACEType: "deny",
		Rights:  "Delete",
	})
	if err != nil || !addPlan.Changed || len(addPlan.Affected) != 1 || addPlan.UpdatedSD.DACL == nil || len(addPlan.UpdatedSD.DACL.ACEs) != 3 {
		t.Fatalf("PlanACLChange(add) = (%+v, %v)", addPlan, err)
	}
	mut := &recordingMutator{}
	if applyErr := directory.ApplyACLChange(t.Context(), mut, addPlan); applyErr != nil {
		t.Fatalf("ApplyACLChange: %v", applyErr)
	}
	if len(mut.requests) != 1 {
		t.Fatalf("expected 1 WriteDACL mutation, got %d", len(mut.requests))
	}

	// PlanACLChange: adding duplicate explicit ACE is a no-op; ApplyACLChange does not write.
	dupPlan, err := directory.PlanACLChange(t.Context(), q, "DC=example,DC=test", "CN=Target,DC=example,DC=test", directory.ACLChangeSpec{
		Action:     directory.ACLActionAdd,
		Trustee:    "adm_ops",
		ACEType:    "allow",
		Rights:     "WriteProperty",
		ObjectType: "member",
	})
	if err != nil || dupPlan.Changed {
		t.Fatalf("PlanACLChange(dup) = (changed=%v, err=%v), want false", dupPlan.Changed, err)
	}
	if applyErr := directory.ApplyACLChange(t.Context(), mut, dupPlan); applyErr != nil || len(mut.requests) != 1 {
		t.Fatalf("ApplyACLChange(no-op) wrote unexpectedly: err=%v count=%d", applyErr, len(mut.requests))
	}

	// PlanACLChange: remove inherited ACE by index fails with secdesc.ErrInheritedACE.
	if _, rmErr := directory.PlanACLChange(t.Context(), q, "DC=example,DC=test", "CN=Target,DC=example,DC=test", directory.ACLChangeSpec{
		Action:  directory.ACLActionRemove,
		Indexes: []int{2},
	}); !errors.Is(rmErr, secdesc.ErrInheritedACE) {
		t.Fatalf("PlanACLChange(remove inherited) err = %v, want ErrInheritedACE", rmErr)
	}

	// PlanACLChange: remove by trustee filter removes explicit ACE and preserves inherited.
	rmPlan, err := directory.PlanACLChange(t.Context(), q, "DC=example,DC=test", "CN=Target,DC=example,DC=test", directory.ACLChangeSpec{
		Action:     directory.ACLActionRemove,
		Trustee:    "adm_ops",
		ObjectType: "member",
	})
	if err != nil || !rmPlan.Changed || len(rmPlan.Affected) != 1 || len(rmPlan.UpdatedSD.DACL.ACEs) != 1 {
		t.Fatalf("PlanACLChange(remove filter) = (%+v, %v)", rmPlan, err)
	}
}
