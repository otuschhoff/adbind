package dcrouter

import (
	"context"
	"errors"
	"syscall"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/pkg/ldaptransport"
)

func TestProtectionRevisionLatchesAndCannotMasqueradeAsTransportBackoff(t *testing.T) {
	router := NewRouter()
	now := time.Now()
	router.healthClock = func() time.Time { return now }
	router.healthJitter = func() float64 { return .5 }
	attempt, _ := router.BeginAttempt("dc.test", DCRoleLDAP)
	router.FinishAttempt(attempt, syscall.ECONNRESET)
	if router.ProtectionRevision() != 0 {
		t.Fatal("network failure advanced security generation")
	}
	now = now.Add(time.Second)
	attempt, ok := router.BeginAttempt("dc.test", DCRoleLDAP)
	if !ok {
		t.Fatal("probe")
	}
	router.FinishAttempt(attempt, errors.Join(context.DeadlineExceeded, ldaptransport.ErrProxyProtocol))
	if revision := router.ProtectionRevision(); revision != 1 {
		t.Fatal("protocol evidence lost", revision)
	}
	if health := router.Health("dc.test", DCRoleLDAP); health.Reason != FailureProtection || health.Status == HealthUnavailable || !health.NextProbe.IsZero() {
		t.Fatal("protocol error became connectivity outage", health)
	}
	newer, ok := router.BeginAttempt("dc.test", DCRoleLDAP)
	if !ok {
		t.Fatal("security failure imposed retry backoff")
	}
	router.FinishAttempt(newer, nil)
	if router.ProtectionRevision() != 1 {
		t.Fatal("recovery cleared security fence")
	}
}
