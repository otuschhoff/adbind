package identityquery

import "testing"

func TestInfoPipeMembershipBoundsPrecedeMemberResolution(t *testing.T) {
	backend := fixtureBackend()
	backend.groups[0].Members = []string{"missing", "missing"}
	service := serviceFor(t, backend)
	defer service.Retire()
	if result, err := service.GroupByGIDBounded(t.Context(), 2001, 1); CodeOf(err) != TooLarge || result != nil {
		t.Fatal(result, err)
	}
	if _, err := service.GroupByGIDBounded(t.Context(), 2001, 2); CodeOf(err) != InvalidMapping {
		t.Fatal("exact bound suppressed member validation", err)
	}
	if _, err := service.GroupByGIDBounded(t.Context(), 2001, 0); CodeOf(err) != InvalidRequest {
		t.Fatal(err)
	}
	if _, err := service.GroupsBounded(t.Context(), "alice", 0); CodeOf(err) != InvalidRequest {
		t.Fatal(err)
	}
	if result, err := service.GroupsBounded(t.Context(), "alice", 1); CodeOf(err) != TooLarge || result != nil {
		t.Fatal(result, err)
	}
	if result, err := service.GroupsBounded(t.Context(), "alice", 4); err != nil || result == nil {
		t.Fatal(result, err)
	}
}
