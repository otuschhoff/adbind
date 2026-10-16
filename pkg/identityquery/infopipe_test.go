package identityquery

import (
	"context"
	"testing"
)

func TestInfoPipeGroupIdentityDoesNotResolveUnrequestedMembers(t *testing.T) {
	backend := fixtureBackend()
	backend.groups[0].Members = []string{"missing"}
	service := serviceFor(t, backend)
	defer service.Retire()
	byName, err := service.GroupIdentityByName(t.Context(), "primary")
	if err != nil || byName.GID != 2001 || byName.Domain != "a.test" || byName.Members != nil {
		t.Fatal(byName, err)
	}
	byID, err := service.GroupIdentityByGID(t.Context(), 2001)
	if err != nil || byID.Name != byName.Name || byID.Domain != "a.test" || byID.Members != nil {
		t.Fatal(byID, err)
	}
	if _, err := service.GroupByGID(t.Context(), 2001); CodeOf(err) != InvalidMapping {
		t.Fatal("member corruption was hidden from requested full membership", err)
	}
	if _, err := service.GroupIdentityByGID(t.Context(), 0); CodeOf(err) != InvalidRequest {
		t.Fatal("invalid metadata ID", err)
	}
}

func TestInfoPipeConfiguredDomainsAndPublicationFences(t *testing.T) {
	backend := fixtureBackend()
	service := serviceFor(t, backend)
	defer service.Retire()
	names, err := service.DomainNames(t.Context())
	if err != nil || len(names) != 1 || names[0] != "a.test" || backend.calls.Load() != 0 {
		t.Fatal("configured domains invented backend health or opened providers", names, err)
	}
	names[0] = "changed"
	names, err = service.DomainNames(t.Context())
	if err != nil || names[0] != "a.test" {
		t.Fatal("domain projection aliased owner", names, err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if names, err := service.DomainNames(ctx); CodeOf(err) != Cancelled || names != nil {
		t.Fatal(names, err)
	}
	service.Retire()
	if names, err := service.DomainNames(t.Context()); CodeOf(err) != Busy || names != nil {
		t.Fatal(names, err)
	}
	var absent *Service
	if err := absent.CheckCurrent(t.Context()); CodeOf(err) != Unavailable {
		t.Fatal(err)
	}
}
