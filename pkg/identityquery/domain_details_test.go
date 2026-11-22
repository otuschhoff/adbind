package identityquery

import (
	"context"
	"errors"
	"testing"
)

type propertiesBackend struct {
	Backend
	properties DomainProperties
	err        error
}

func (b propertiesBackend) GetDomainProperties() (DomainProperties, error) {
	return b.properties, b.err
}

func TestDomainBySIDAndExplicitProperties(t *testing.T) {
	service := serviceFor(t, fixtureBackend())
	info, err := service.DomainBySID(t.Context(), "S-1-5-21-5-7-6")
	if err != nil || info.DNSName != "a.test" || info.NetbiosName != "A" {
		t.Fatal("domain SID lost its configured owner", info, err)
	}
	if _, lookupErr := service.DomainBySID(t.Context(), "S-1-5-21-2-2-71"); CodeOf(lookupErr) != NotFound {
		t.Fatal("unselected domain SID was fabricated", lookupErr)
	}
	if _, lookupErr := service.DomainBySID(t.Context(), "invalid"); CodeOf(lookupErr) != InvalidRequest {
		t.Fatal("invalid domain SID accepted", lookupErr)
	}
	if _, detailsErr := service.DomainDetails(t.Context(), "A"); CodeOf(detailsErr) != Unsupported {
		t.Fatal("missing native-mode/AD facts became implicit flags", detailsErr)
	}
	open := service.scopes[0].Open
	failure := error(nil)
	service.scopes[0].Primary = true
	service.scopes[0].Open = func(ctx context.Context) (Backend, func() error) {
		backend, fence := open(ctx)
		return propertiesBackend{Backend: backend, properties: DomainProperties{ActiveDirectory: true}, err: failure}, fence
	}
	details, err := service.DomainDetails(t.Context(), "A")
	if err != nil || details.NativeMode || !details.ActiveDirectory || !details.Primary {
		t.Fatal("domain flags did not reflect explicit provider facts", details, err)
	}
	failure = errors.New("synthetic domain properties failure")
	if _, err := service.DomainDetails(t.Context(), "A"); CodeOf(err) != Unavailable {
		t.Fatal("failed domain property query returned successful flags", err)
	}
	duplicate := serviceFor(t, fixtureBackend(), fixtureBackend())
	if _, err := duplicate.DomainBySID(t.Context(), "S-1-5-21-5-7-6"); CodeOf(err) != Ambiguous {
		t.Fatal("duplicate domain SID was resolved by first match", err)
	}
	scopes := append([]Scope(nil), duplicate.scopes...)
	scopes[0].Primary, scopes[1].Primary = true, true
	if _, err := New(scopes); CodeOf(err) != Ambiguous {
		t.Fatal("multiple primary domains accepted", err)
	}
}

func TestComputerNameIsExplicitAndNeverTheDomainFallback(t *testing.T) {
	service := serviceFor(t, fixtureBackend())
	if _, err := service.ComputerName(t.Context(), ""); CodeOf(err) != Unsupported {
		t.Fatal("missing machine identity became the domain name", err)
	}
	service.scopes[0].ComputerName = "LQHOST"
	if name, err := service.ComputerName(t.Context(), "A"); err != nil || name != "LQHOST" {
		t.Fatal("machine name did not use generation metadata", name, err)
	}
	for _, name := range []string{"LONG-COMPUTER-NAME", "host.domain", "host name", "host\x00other"} {
		service.scopes[0].ComputerName = name
		if _, err := service.ComputerName(t.Context(), "A"); CodeOf(err) != InvalidMapping {
			t.Fatal("invalid computer name was truncated or accepted", err)
		}
	}
}
