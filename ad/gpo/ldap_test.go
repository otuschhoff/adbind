package gpo_test

import (
	"context"
	"errors"
	"testing"

	"github.com/otuschhoff/adbind/ad/directory"
	"github.com/otuschhoff/adbind/ad/gpo"
	adldap "github.com/otuschhoff/adbind/ad/ldap"
	"github.com/otuschhoff/adbind/ad/schema"
)

type fakeLDAP struct {
	entries   []adldap.Entry
	mutations []adldap.MutationRequest
}

func (f *fakeLDAP) Query(_ context.Context, _ adldap.SearchRequest) ([]adldap.Entry, error) {
	return f.entries, nil
}

func (f *fakeLDAP) Mutate(_ context.Context, req adldap.MutationRequest) (adldap.MutationResult, error) {
	f.mutations = append(f.mutations, req)
	return adldap.MutationResult{Outcome: adldap.MutationApplied}, nil
}

func attr(name, value string) adldap.Attribute {
	return adldap.Attribute{Name: name, Values: [][]byte{[]byte(value)}}
}

func TestLDAPListGetAndMutations(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	guid := "{31B2F340-016D-11D2-945F-00C04FB984F9}"
	gpoDN := "CN=" + guid + ",CN=Policies,CN=System,DC=example,DC=com"

	fake := &fakeLDAP{
		entries: []adldap.Entry{{
			DN: gpoDN,
			Attributes: []adldap.Attribute{
				attr(schema.AttrCN, guid),
				attr(schema.AttrDisplayName, "Default Domain Policy"),
				attr(schema.AttrGPCFileSysPath, `\\example.com\sysvol\example.com\Policies\`+guid),
				attr(schema.AttrFlags, "0"),
				attr(schema.AttrVersionNumber, "131075"), // user=2, computer=3
				attr(schema.AttrGPCMachineExtensionNames, "[{35378EAC-683F-11D2-A89A-00C04FBBCFA2}{0F6B957E-509E-11D1-A7CC-0000F87571E3}]"),
			},
		}},
	}

	list, err := gpo.List(ctx, fake, "DC=example,DC=com")
	if err != nil || len(list) != 1 {
		t.Fatalf("List = %#v, %v", list, err)
	}
	if list[0].UserVersion != 2 || list[0].ComputerVersion != 3 || list[0].Status != "Enabled" {
		t.Fatalf("decoded GPO = %#v", list[0])
	}

	one, err := gpo.GetByGUID(ctx, fake, "DC=example,DC=com", guid)
	if err != nil || one.DisplayName != "Default Domain Policy" {
		t.Fatalf("GetByGUID = %#v, %v", one, err)
	}

	byName, err := gpo.GetByName(ctx, fake, "DC=example,DC=com", "Default Domain Policy")
	if err != nil || byName.GUID != guid {
		t.Fatalf("GetByName = %#v, %v", byName, err)
	}

	nextVer, err := gpo.BumpVersion(ctx, fake, fake, gpoDN, false, true)
	if err != nil || nextVer != gpo.CombineVersion(2, 4) {
		t.Fatalf("BumpVersion = %d, %v", nextVer, err)
	}

	if err := gpo.SetDisplayName(ctx, fake, gpoDN, "Renamed Policy"); err != nil {
		t.Fatalf("SetDisplayName: %v", err)
	}
	if err := gpo.SetFlags(ctx, fake, gpoDN, gpo.FlagsUserDisabled); err != nil {
		t.Fatalf("SetFlags: %v", err)
	}
	if len(fake.mutations) != 3 {
		t.Fatalf("mutations = %d, want 3", len(fake.mutations))
	}
}

func TestLDAPLinkUnlinkAndBlockInheritance(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	containerDN := "OU=Workstations,DC=example,DC=com"
	gpoDN := "CN={31B2F340-016D-11D2-945F-00C04FB984F9},CN=Policies,CN=System,DC=example,DC=com"

	fake := &fakeLDAP{
		entries: []adldap.Entry{{
			DN: containerDN,
			Attributes: []adldap.Attribute{
				attr(schema.AttrGPLink, "[LDAP://"+gpoDN+";0]"),
				attr(schema.AttrGPOptions, "0"),
			},
		}},
	}

	links, opts, err := gpo.ReadLinks(ctx, fake, containerDN)
	if err != nil || len(links) != 1 || opts != 0 {
		t.Fatalf("ReadLinks = %#v, %d, %v", links, opts, err)
	}

	updated, err := gpo.LinkToContainer(ctx, fake, fake, containerDN, gpoDN, true, true)
	if err != nil || len(updated) != 1 || !updated[0].Enforced {
		t.Fatalf("LinkToContainer = %#v, %v", updated, err)
	}

	remaining, err := gpo.UnlinkFromContainer(ctx, fake, fake, containerDN, gpoDN)
	if err != nil || len(remaining) != 0 {
		t.Fatalf("UnlinkFromContainer = %#v, %v", remaining, err)
	}
	if fake.mutations[len(fake.mutations)-1].Changes[0].Operation != adldap.MutationDeleteValues {
		t.Fatalf("expected MutationDeleteValues when last link removed, got %#v", fake.mutations[len(fake.mutations)-1])
	}

	if blockErr := gpo.SetBlockInheritance(ctx, fake, containerDN, true); blockErr != nil {
		t.Fatalf("SetBlockInheritance: %v", blockErr)
	}

	empty := &fakeLDAP{}
	if _, getErr := gpo.GetByGUID(ctx, empty, "DC=example,DC=com", "{31B2F340-016D-11D2-945F-00C04FB984F9}"); !errors.Is(getErr, directory.ErrNotFound) {
		t.Fatalf("expected ErrNotFound, got %v", getErr)
	}
	if _, bumpErr := gpo.BumpVersion(ctx, fake, fake, "", false, true); !errors.Is(bumpErr, gpo.ErrMalformed) {
		t.Fatalf("expected ErrMalformed for empty BumpVersion DN, got %v", bumpErr)
	}

	// Canonical DN matching when RDN spacing differs from stored gPLink DN.
	spacedDN := "CN={31B2F340-016D-11D2-945F-00C04FB984F9}, CN=Policies, CN=System, DC=example, DC=com"
	updatedSpaced, err := gpo.LinkToContainer(ctx, fake, fake, containerDN, spacedDN, true, false)
	if err != nil || len(updatedSpaced) != 1 {
		t.Fatalf("LinkToContainer spaced DN = %#v, %v", updatedSpaced, err)
	}
	unlinkedSpaced, err := gpo.UnlinkFromContainer(ctx, fake, fake, containerDN, spacedDN)
	if err != nil || len(unlinkedSpaced) != 0 {
		t.Fatalf("UnlinkFromContainer spaced DN = %#v, %v", unlinkedSpaced, err)
	}

	if _, unlinkBadErr := gpo.UnlinkFromContainer(ctx, fake, fake, containerDN, ""); !errors.Is(unlinkBadErr, gpo.ErrMalformed) {
		t.Fatalf("expected ErrMalformed for empty UnlinkFromContainer gpoDN, got %v", unlinkBadErr)
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if _, listCancelErr := gpo.List(canceled, fake, "DC=example,DC=com"); !errors.Is(listCancelErr, context.Canceled) {
		t.Fatalf("expected context.Canceled from List, got %v", listCancelErr)
	}
}
