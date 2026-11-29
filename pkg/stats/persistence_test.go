package stats

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	bolterrors "go.etcd.io/bbolt/errors"

	"github.com/otuschhoff/adbind/pkg/persist"
)

func TestPersistenceMetricsArePrivateAndCumulative(t *testing.T) {
	var before uint64
	for _, row := range persist.Health().Failures {
		if row.Area == "ldap_index" && row.Operation == "read" && row.ErrorCode == "closed" {
			before = row.Failures
		}
	}
	persist.ReportFailure(persist.LDAPIndex, persist.Read, fmt.Errorf("CN=private-identity: secret-value: %w", bolterrors.ErrDatabaseNotOpen))
	recorder := httptest.NewRecorder()
	new(Collector).ObserverHandler(nil, func() Observation { return Observation{Live: true, Ready: true} }).ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if recorder.Code != http.StatusOK || strings.Contains(recorder.Body.String(), "private-identity") || strings.Contains(recorder.Body.String(), "secret-value") {
		t.Fatalf("invalid metrics response: %d %s", recorder.Code, recorder.Body.String())
	}
	var status Observation
	if err := json.Unmarshal(recorder.Body.Bytes(), &status); err != nil {
		t.Fatal(err)
	}
	for _, row := range status.Persistence.Failures {
		if row.Area == "ldap_index" && row.Operation == "read" && row.ErrorCode == "closed" && row.Failures == before+1 {
			if !status.Ready {
				t.Fatal("historical durability failures silently changed readiness")
			}
			return
		}
	}
	t.Fatal("persistence failure counter missing from actual metrics", recorder.Body.String())
}

func TestPersistenceEntryCountsDistinguishUnknownDisabledAndZero(t *testing.T) {
	store, err := persist.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if got := persistedEntryCount(nil, ldapObjPrefix); got != "disabled" {
		t.Fatal("disabled storage misreported", got)
	}
	if got := persistedEntryCount(store, ldapObjPrefix); got != "0" {
		t.Fatal("empty healthy storage misreported", got)
	}
	for _, key := range []string{"ldap:obj:v2:record", "dns:wire:v1:record", dnsSRVPrefix + "record", dnsHostPrefix + "record"} {
		if err := store.SetJSON(key, 1); err != nil {
			t.Fatal(err)
		}
	}
	if got := persistedEntryCount(store, ldapObjPrefix); got != "1" {
		t.Fatal("current LDAP schema not counted", got)
	}
	if got := persistedEntryCount(store, dnsSRVPrefix, dnsHostPrefix, dnsWirePrefix); got != "3" {
		t.Fatal("wire DNS records not counted", got)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	if got := persistedEntryCount(store, ldapObjPrefix); got != "unknown" {
		t.Fatal("failed count appeared to be healthy zero", got)
	}
}
