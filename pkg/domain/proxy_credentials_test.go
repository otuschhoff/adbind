package domain

import (
	"errors"
	"io"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/pkg/credentialbackend"
	"github.com/otuschhoff/adbind/pkg/dcrouter"
	"github.com/otuschhoff/adbind/pkg/ldaptransport"
)

func TestProxyCredentialGenerationSurvivesPoolChurnNotSecurityChanges(t *testing.T) {
	d, err := newFailoverDomain()
	if err != nil {
		t.Fatal(err)
	}
	generation := d.ProxyCredentialGeneration()
	readGeneration := d.ProxyReadCacheGeneration()
	d.cfg.CredentialBackend = credentialbackend.SSPI
	if d.ProxyCredentialGeneration() == generation || d.ProxyReadCacheGeneration() == readGeneration {
		t.Fatal("backend switch retained credential or query cache authority")
	}
	d.cfg.CredentialBackend = credentialbackend.Keytab
	generation = d.ProxyCredentialGeneration()
	d.ldapTopologyGeneration++
	d.ldapGeneration = map[string]uint64{"dc.test": 1}
	if d.ProxyCredentialGeneration() != generation {
		t.Fatal("transport topology churn discarded outage credentials")
	}
	d.cfg.KerberosPrincipal = "another$@REALM"
	if d.ProxyCredentialGeneration() == generation {
		t.Fatal("principal change retained credential authority")
	}
	generation = d.ProxyCredentialGeneration()
	attempt, ok := d.router.BeginAttempt("dc.test", dcrouter.DCRoleLDAP)
	if !ok {
		t.Fatal("attempt admission")
	}
	d.router.FinishAttempt(attempt, ldaptransport.ErrProxyProtocol)
	if d.ProxyCredentialGeneration() == generation {
		t.Fatal("observed protocol failure retained credential authority")
	}
	after := d.ProxyCredentialGeneration()
	next, ok := d.router.BeginAttempt("dc.test", dcrouter.DCRoleLDAP)
	if !ok {
		t.Fatal("security failure created transport backoff")
	}
	d.router.FinishAttempt(next, nil)
	if d.ProxyCredentialGeneration() != after {
		t.Fatal("recovery reset the security invalidation fence")
	}
	close(d.stopCh)
	if d.ProxyCredentialGeneration() == after || d.ProxyCredentialOutage() {
		t.Fatal("stopped domain retained authority/outage eligibility")
	}
}

func TestProxyCredentialConnectivityBackoffRequiresPositiveEvidence(t *testing.T) {
	now := time.Now()
	for _, test := range []struct {
		status   dcrouter.HealthStatus
		reason   dcrouter.FailureKind
		until    time.Time
		eligible bool
	}{
		{dcrouter.HealthUnavailable, dcrouter.FailureTransport, now.Add(time.Second), true},
		{dcrouter.HealthUnavailable, dcrouter.FailureTimeout, now.Add(time.Second), true},
		{dcrouter.HealthUnknown, dcrouter.FailureTransport, now.Add(time.Second), false},
		{dcrouter.HealthUnavailable, dcrouter.FailureProtection, now.Add(time.Second), false},
		{dcrouter.HealthUnavailable, dcrouter.FailureCredentials, now.Add(time.Second), false},
		{dcrouter.HealthUnavailable, dcrouter.FailureTransport, now, false},
	} {
		if got := connectivityHealth(dcrouter.HealthSnapshot{Status: test.status, Reason: test.reason, NextProbe: test.until}, now); got != test.eligible {
			t.Fatal("unknown/security/expired backoff qualified", test)
		}
	}
	d, err := newFailoverDomain()
	if err != nil {
		t.Fatal(err)
	}
	if d.ProxyCredentialOutage() {
		t.Fatal("empty unknown routes qualified as outage")
	}
	attempt, ok := d.router.BeginAttempt("dc.test", dcrouter.DCRoleLDAP)
	if !ok {
		t.Fatal("attempt admission")
	}
	d.router.FinishAttempt(attempt, io.EOF)
	health := d.router.Health("dc.test", dcrouter.DCRoleLDAP)
	if !connectivityHealth(health, now) {
		t.Fatal("transport failure did not record backoff", health)
	}
	// Concurrent older security evidence must retire authority even if the
	// newest attempt already published a transport failure.
	other, _ := d.router.BeginAttempt("other.test", dcrouter.DCRoleLDAP)
	d.router.FinishAttempt(other, errors.Join(ldaptransport.ErrProtection, io.EOF))
	if d.router.ProtectionRevision() == 0 {
		t.Fatal("security evidence was lost")
	}
}
