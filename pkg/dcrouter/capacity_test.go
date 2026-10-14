package dcrouter

import (
	"fmt"
	"testing"
)

func BenchmarkHealthChurn(b *testing.B) {
	for i := 0; i < b.N; i++ {
		router := NewRouter()
		for hostID := 0; hostID < 2048; hostID++ {
			host := fmt.Sprintf("dc-%d.invalid", hostID)
			router.mu.Lock()
			router.entries[host] = &dcEntry{dc: DC{FQDN: host, Roles: DCRoleLDAP}}
			router.mu.Unlock()
			attempt, admitted := router.BeginAttempt(host, DCRoleLDAP)
			if !admitted {
				b.Fatal("fresh endpoint refused")
			}
			router.FinishAttempt(attempt, nil)
			router.mu.Lock()
			delete(router.entries, host)
			router.invalidateHealthLocked(host)
			router.mu.Unlock()
		}
		b.ReportMetric(float64(len(router.health)), "retained")
	}
}
