package domain

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/otuschhoff/adbind/pkg/credentialbackend"
	"github.com/otuschhoff/adbind/pkg/dcrouter"
)

// ErrProxyEligibility indicates that eligibility for a protected proxy operation was not established.
var ErrProxyEligibility = errors.New("protected proxy eligibility not established")

// ProxyBindSelectionError records why protected controller selection was
// incomplete and whether any usable bind candidates were found.
type ProxyBindSelectionError struct {
	Cause  error
	Usable bool
}

func (e *ProxyBindSelectionError) Error() string { return "protected DC selection incomplete" }
func (e *ProxyBindSelectionError) Unwrap() error { return e.Cause }

// EligibleBindCandidates reports whether incomplete selection still found usable bind candidates.
func (e *ProxyBindSelectionError) EligibleBindCandidates() bool { return e.Usable }

// ProxyCredentialGeneration returns an opaque identifier for credential
// authority. It survives transport and pool churn but tracks trust, principal,
// domain configuration, and whether the domain has stopped.
func (d *Domain) ProxyCredentialGeneration() string {
	d.mu.Lock()
	defer d.mu.Unlock()
	trust := ""
	if d.cfg.LDAPTrust != nil {
		trust = fmt.Sprintf("%x", d.cfg.LDAPTrust.Fingerprint())
	}
	var fingerprints []string
	for _, client := range d.dcClients {
		if fingerprint := client.ProxyCredentialTrustGeneration(); fingerprint != "" {
			fingerprints = append(fingerprints, fingerprint)
		}
	}
	if len(fingerprints) != 0 {
		slices.Sort(fingerprints)
		d.proxyCredentialTrust = strings.Join(slices.Compact(fingerprints), ":")
	}
	trust += ":" + d.proxyCredentialTrust
	stopped := false
	select {
	case <-d.stopCh:
		stopped = true
	default:
	}
	state := fmt.Sprintf("%s\x00%s\x00%s\x00%s\x00%s\x00%s\x00%s\x00%t\x00%d\x00%t", d.dnsDomain, d.baseDN,
		(credentialbackend.Identity{Backend: d.cfg.CredentialBackend, Principal: d.cfg.KerberosPrincipal}).Scope(),
		trust, d.cfg.TLSCAFile, d.cfg.TLSRevocation, d.cfg.Protection, stopped, d.router.ProtectionRevision(), d.cfg.LDAPProxyReads)
	return fmt.Sprintf("%x", sha256.Sum256([]byte(state)))
}

func connectivityHealth(health dcrouter.HealthSnapshot, now time.Time) bool {
	if health.Status != dcrouter.HealthUnavailable || !now.Before(health.NextProbe) {
		return false
	}
	return health.Reason == dcrouter.FailureTransport || health.Reason == dcrouter.FailureTimeout || health.Reason == dcrouter.FailureUnavailable
}

// ProxyCredentialOutage requires recorded backoff, not merely an empty route
// list or unknown health. Callers also require a previously validated generation.
func (d *Domain) ProxyCredentialOutage() bool {
	select {
	case <-d.stopCh:
		return false
	default:
	}
	dcs := d.router.GetAllDCs()
	now := time.Now()
	if len(dcs) == 0 {
		return connectivityHealth(d.router.ServiceHealth(dcrouter.DCRoleDNS), now)
	}
	eligible := 0
	for _, dc := range dcs {
		if dc.HasRole(dcrouter.DCRoleReadOnly) {
			continue
		}
		eligible++
		if !connectivityHealth(d.router.Health(dc.FQDN, dcrouter.DCRoleLDAP), now) {
			return false
		}
	}
	return eligible != 0
}
