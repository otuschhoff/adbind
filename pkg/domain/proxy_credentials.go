package domain

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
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
func (e *ProxyBindSelectionError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Cause
}

// EligibleBindCandidates reports whether incomplete selection still found usable bind candidates.
func (e *ProxyBindSelectionError) EligibleBindCandidates() bool { return e != nil && e.Usable }

// ProxyCredentialGeneration returns an opaque identifier for credential
// authority. It survives transport and pool churn but tracks trust, principal,
// domain configuration, and whether the domain has stopped.
func (d *Domain) ProxyCredentialGeneration() string {
	if d == nil || d.domainState == nil {
		return ""
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	var fingerprints []string
	for _, client := range d.dcClients {
		if client == nil {
			continue
		}
		if fingerprint := client.ProxyCredentialTrustGeneration(); fingerprint != "" {
			fingerprints = append(fingerprints, fingerprint)
		}
	}
	if len(fingerprints) != 0 {
		slices.Sort(fingerprints)
		d.proxyCredentialTrust = strings.Join(slices.Compact(fingerprints), ":")
	}
	stopped := false
	select {
	case <-d.stopCh:
		stopped = true
	default:
	}
	var protectionRev uint64
	if d.router != nil {
		protectionRev = d.router.ProtectionRevision()
	}

	// Stream directly into sha256 using io.WriteString and stack buffers so
	// hot-path credential-generation checks avoid fmt.Sprintf allocations.
	hasher := sha256.New()
	var sepBuf [1]byte
	var numBuf [8]byte
	writeBool := func(v bool) {
		if v {
			_, _ = hasher.Write([]byte{1})
		} else {
			_, _ = hasher.Write(sepBuf[:])
		}
	}
	_, _ = io.WriteString(hasher, d.dnsDomain)
	_, _ = hasher.Write(sepBuf[:])
	_, _ = io.WriteString(hasher, d.baseDN)
	_, _ = hasher.Write(sepBuf[:])
	_, _ = io.WriteString(hasher, (credentialbackend.Identity{Backend: d.cfg.CredentialBackend, Principal: d.cfg.KerberosPrincipal}).Scope())
	_, _ = hasher.Write(sepBuf[:])
	if d.cfg.LDAPTrust != nil {
		fp := d.cfg.LDAPTrust.Fingerprint()
		_, _ = hasher.Write(fp[:])
	}
	_, _ = hasher.Write(sepBuf[:])
	_, _ = io.WriteString(hasher, d.proxyCredentialTrust)
	_, _ = hasher.Write(sepBuf[:])
	_, _ = io.WriteString(hasher, d.cfg.TLSCAFile)
	_, _ = hasher.Write(sepBuf[:])
	_, _ = io.WriteString(hasher, d.cfg.TLSRevocation)
	_, _ = hasher.Write(sepBuf[:])
	_, _ = io.WriteString(hasher, d.cfg.Protection)
	_, _ = hasher.Write(sepBuf[:])
	writeBool(stopped)
	binary.BigEndian.PutUint64(numBuf[:], protectionRev)
	_, _ = hasher.Write(numBuf[:])
	writeBool(d.cfg.LDAPProxyReads)

	var sum [sha256.Size]byte
	hasher.Sum(sum[:0])
	return hex.EncodeToString(sum[:])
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
	if d == nil || d.domainState == nil || d.router == nil {
		return false
	}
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
