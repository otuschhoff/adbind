package dcrouter

import (
	"context"
	"errors"
	"net"
	"reflect"
	"testing"
)

func TestDiscoveryCompatibilityFallbackRetainsExistingPolicy(t *testing.T) {
	routing := NewOwner(nil)
	cause := errors.New("fixture SRV lookup failure")
	for _, test := range []struct {
		name   string
		lookup func(string, DiscoveryResolver) (string, error)
		want   string
	}{
		{"ldap", routing.DiscoverDCWithResolver, "ldap://compatibility.invalid:389"},
		{"kerberos", routing.DiscoverKDCWithResolver, "compatibility.invalid:88"},
	} {
		t.Run(test.name, func(t *testing.T) {
			value, err := test.lookup("compatibility.invalid", &failedDiscoveryResolver{err: cause})
			if value != test.want || err != nil {
				t.Fatalf("legacy best-effort fallback changed: %q %v", value, err)
			}
			value, err = test.lookup(" ", &failedDiscoveryResolver{err: cause})
			if value != "" || err == nil {
				t.Fatalf("invalid domain produced a fallback: %q %v", value, err)
			}
		})
	}
	value, err := routing.discoverDCWithResolverContext(t.Context(), "compatibility.invalid", &failedDiscoveryResolver{})
	if value != "ldap://compatibility.invalid:389" || err != nil {
		t.Fatalf("empty successful LDAP answer changed its direct-domain fallback: %q %v", value, err)
	}
}

func TestDiscoveryCancellationAfterResolverReturn(t *testing.T) {
	for _, role := range []string{"ldap", "kerberos"} {
		for _, lookupError := range []error{nil, errors.New("resolver failure after cancellation")} {
			t.Run(role+"/"+roleErrorLabel(lookupError), func(t *testing.T) {
				routing := NewOwner(nil)
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				resolver := &failedDiscoveryResolver{
					records: []*net.SRV{{Target: "dc.cancelled-discovery.invalid.", Port: 389}},
					err:     lookupError, afterLookup: cancel,
				}
				lookup := routing.discoverDCWithResolverContext
				if role == "kerberos" {
					lookup = routing.discoverKDCWithResolverContext
				}
				value, err := lookup(ctx, "cancelled-discovery.invalid", resolver)
				if value != "" || !errors.Is(err, context.Canceled) || resolver.calls != 1 {
					t.Fatalf("cancelled resolver result adopted: value=%q err=%v calls=%d", value, err, resolver.calls)
				}
				if dcs := routing.GetDomainRouter("cancelled-discovery.invalid").GetAllDCs(); len(dcs) != 0 {
					t.Fatalf("cancelled discovery published topology: %+v", dcs)
				}
			})
		}
	}
}

func roleErrorLabel(err error) string {
	if err != nil {
		return "error"
	}
	return "success"
}

func TestUniqueSRVRecordsKeepsValidSingletonsAndDistinctPreferences(t *testing.T) {
	first := &net.SRV{Target: "dc.test.", Port: 389, Priority: 1, Weight: 2}
	duplicate := &net.SRV{Target: "DC.TEST.", Port: 389, Priority: 1, Weight: 2}
	port := &net.SRV{Target: "dc.test.", Port: 636, Priority: 1, Weight: 2}
	priority := &net.SRV{Target: "dc.test.", Port: 389, Priority: 2, Weight: 2}
	weight := &net.SRV{Target: "dc.test.", Port: 389, Priority: 1, Weight: 3}
	for _, test := range []struct {
		name        string
		input, want []*net.SRV
	}{
		{"empty", nil, nil},
		{"nil singleton", []*net.SRV{nil}, []*net.SRV{}},
		{"valid singleton", []*net.SRV{first}, []*net.SRV{first}},
		{"nil and duplicate", []*net.SRV{nil, first, duplicate, nil}, []*net.SRV{first}},
		{"distinct preferences", []*net.SRV{first, port, priority, weight}, []*net.SRV{first, port, priority, weight}},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := uniqueSRVRecords(test.input); !reflect.DeepEqual(got, test.want) {
				t.Fatalf("SRV filtering changed records/order: got=%v want=%v", got, test.want)
			}
		})
	}
}
