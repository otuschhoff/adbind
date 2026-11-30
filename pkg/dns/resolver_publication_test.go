package dns

import (
	"slices"
	"testing"
)

func TestResolverInstancesKeepIndependentTiers(t *testing.T) {
	t.Parallel()

	load := func() []string { return []string{"192.0.2.53"} }
	first := newResolverWithOSLoader(nil, ResolverOptions{PrimaryDomain: "first.invalid"}, load)
	second := newResolverWithOSLoader(nil, ResolverOptions{PrimaryDomain: "second.invalid"}, load)
	first.GetServerTierManager().SetDomainServers("first.invalid", []string{"192.0.2.1"})
	second.GetServerTierManager().SetDomainServers("first.invalid", []string{"192.0.2.2"})

	for _, tt := range []struct {
		resolver *CachingResolver
		domain   string
		ip       string
	}{
		{resolver: first, domain: "first.invalid", ip: "192.0.2.1"},
		{resolver: second, domain: "second.invalid", ip: "192.0.2.2"},
	} {
		if got := tt.resolver.PrimaryDomain(); got != tt.domain {
			t.Errorf("primary domain = %q, want %q", got, tt.domain)
		}
		if got := tt.resolver.GetServerTierManager().DomainServers("first.invalid"); !slices.Equal(got, []string{tt.ip}) {
			t.Errorf("%s tiers = %v, want [%s]", tt.domain, got, tt.ip)
		}
	}
}
