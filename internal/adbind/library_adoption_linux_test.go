//go:build linux

package adbind

import (
	"testing"
	"time"

	"github.com/otuschhoff/adbind/internal/ldaptest"
	"github.com/otuschhoff/adbind/pkg/domain"
	"github.com/otuschhoff/adbind/pkg/ldapclient"
	"github.com/otuschhoff/adbind/pkg/reconfigure"
	"github.com/otuschhoff/adbind/pkg/stats"
	"github.com/otuschhoff/gokrb5/v9/keytab"
)

func TestLinuxGenerationCredentialOwnersAreSharedAndRetiredIndependently(t *testing.T) {
	cfg, _ := runtimeFixture(t, false, true)
	kt, err := keytab.Load(cfg.Kerberos.Keytab)
	if err != nil {
		t.Fatal(err)
	}
	peer := ldaptest.StartMachine(nil, t, kt, protectedFixtureResponse)
	cfg = cfg.WithLDAPTrust(peer.Trust)
	cfg.LDAP.Server, cfg.LDAP.BaseDN = peer.URL, "dc=example,dc=test"
	cfg.Kerberos.KDCOverride = peer.KDC
	var metrics stats.Collector
	prepare := generationFactory(nil, ldapclient.Config{Metrics: &metrics}, domain.BootstrapOptions{NoLDAPAutoRefresh: true, Metrics: &metrics},
		nil, nil, false, false, time.Second, t.TempDir(), nil, nil)
	first, err := prepare(t.Context(), cfg)
	if err != nil {
		if first.Close != nil {
			if cleanupErr := first.Close(); cleanupErr != nil {
				t.Error(cleanupErr)
			}
		}
		t.Fatal("first application generation", err)
	}
	cleanup := func(candidate reconfigure.Candidate) {
		t.Cleanup(func() {
			if candidateCloseErr := candidate.Close(); candidateCloseErr != nil {
				t.Error(candidateCloseErr)
			}
		})
	}
	cleanup(first)
	if first.Ready == nil || !first.Ready() || peer.ASRequests.Load() != 1 {
		t.Fatal("bootstrap and domain did not share one credential cache", peer.ASRequests.Load())
	}
	firstAS := countASOperations(metrics.DCOperations())
	if firstAS == 0 {
		t.Fatal("first generation did not record Kerberos exchanges on the runtime collector")
	}
	second, err := prepare(t.Context(), cfg)
	if err != nil {
		if second.Close != nil {
			if cleanupErr := second.Close(); cleanupErr != nil {
				t.Error(cleanupErr)
			}
		}
		t.Fatal("replacement application generation", err)
	}
	cleanup(second)
	if peer.ASRequests.Load() != 2 {
		t.Fatal("replacement borrowed old generation or duplicated cache", peer.ASRequests.Load())
	}
	if err := first.Close(); err != nil {
		t.Fatal("retired generation did not drain", err)
	}
	if second.Ready == nil || !second.Ready() || peer.ASRequests.Load() != 2 {
		t.Fatal("retirement affected replacement readiness/cache")
	}
	if got := countASOperations(metrics.DCOperations()); got <= firstAS {
		t.Fatalf("runtime collector lost Kerberos observations on replacement: %d -> %d", firstAS, got)
	}
}

func countASOperations(operations []stats.DCOperationSnapshot) uint64 {
	var count uint64
	for _, operation := range operations {
		if operation.Service == "krb" && operation.Operation == "as" {
			count += operation.Count
		}
	}
	return count
}
