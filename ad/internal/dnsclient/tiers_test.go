package dnsclient

import (
	"slices"
	"testing"
)

func TestLookupPlanWithReasonMatchesLookupPlan(t *testing.T) {
	t.Parallel()

	tiers := NewTiers(0, nil)
	tiers.SetOSServers([]string{"192.0.2.53"})
	tiers.SetDomainServers("example.test", []string{"192.0.2.54", "192.0.2.55"})
	for _, tt := range []struct {
		name string
		want []string
		why  LookupPlanReason
	}{
		{
			name: "Host.Example.Test.",
			want: []string{"192.0.2.54", "192.0.2.55"},
			why:  LookupPlanReason{PreferredReason: "domain DCs", MatchedDomain: "example.test"},
		},
		{
			name: "other.test",
			want: []string{"192.0.2.53"},
			why:  LookupPlanReason{PreferredReason: "OS/bootstrap servers"},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			preferred, fallback, reason := tiers.LookupPlanWithReason(tt.name)
			if !slices.Equal(preferred, tt.want) || fallback != nil || reason == nil || *reason != tt.why {
				t.Fatalf("plan = %v, %v, %+v; want %v, nil, %+v", preferred, fallback, reason, tt.want, tt.why)
			}
			preferred[0] = "192.0.2.56"
			preferred, fallback = tiers.LookupPlan(tt.name)
			if !slices.Equal(preferred, tt.want) || fallback != nil {
				t.Fatalf("lookup after changing returned plan = %v, %v; want %v, nil", preferred, fallback, tt.want)
			}
		})
	}
}
