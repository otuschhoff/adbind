package dns

import (
	"context"
	"errors"
	"fmt"
	"net"
)

// FamilyFailureHandling controls whether a failed address family can coexist
// with independently validated addresses from the other family.
type FamilyFailureHandling uint8

const (
	AllowPartial FamilyFailureHandling = iota
	RejectPartial
)

type AddressPreference uint8

const (
	PreferIPv4 AddressPreference = iota
	PreferIPv6
)

// HostPolicy applies to LookupHost, not raw Query/SRV responses or qualification
// proofs. Zero values allow partial success and prefer IPv4. NODATA always
// permits the other family. OnFailure handles service and transport errors;
// timeouts, malformed/inconsistent family data and NXDOMAIN have separate rules.
// No policy can override cancellation, total deadlines, closure, namespace,
// publication/topology checks or resource limits.
type HostPolicy struct {
	OnFailure   FamilyFailureHandling
	OnTimeout   FamilyFailureHandling
	OnMalformed FamilyFailureHandling
	OnNXDOMAIN  FamilyFailureHandling
	Preference  AddressPreference
}

// HostPolicies is copied by value. Each purpose has independent settings;
// unconfigured purposes use liberal partial success with IPv4 first.
type HostPolicies struct {
	Application   HostPolicy
	Discovery     HostPolicy
	Bootstrap     HostPolicy
	Qualification HostPolicy
	Recursion     HostPolicy
	Diagnostic    HostPolicy
}

// ForPurpose selects a policy using the same purpose as DNS observations.
// Unknown purposes return ErrInvalidOptions rather than changing policy silently.
func (policies HostPolicies) ForPurpose(purpose SummaryPurpose) (HostPolicy, error) {
	switch purpose {
	case PurposeApplication:
		return policies.Application, nil
	case PurposeDiscovery:
		return policies.Discovery, nil
	case PurposeBootstrap:
		return policies.Bootstrap, nil
	case PurposeQualification:
		return policies.Qualification, nil
	case PurposeRecursion:
		return policies.Recursion, nil
	case PurposeDiagnostic:
		return policies.Diagnostic, nil
	default:
		return HostPolicy{}, fmt.Errorf("%w: unsupported DNS purpose %q", ErrInvalidOptions, purpose)
	}
}

// Validate checks all purposes, including those whose network work is lazy.
func (policies HostPolicies) Validate() error {
	for _, policy := range []HostPolicy{
		policies.Application, policies.Discovery, policies.Bootstrap,
		policies.Qualification, policies.Recursion, policies.Diagnostic,
	} {
		if policy.Preference > PreferIPv6 {
			return fmt.Errorf("%w: unsupported DNS address preference", ErrInvalidOptions)
		}
		for _, handling := range []FamilyFailureHandling{policy.OnFailure, policy.OnTimeout, policy.OnMalformed, policy.OnNXDOMAIN} {
			if handling > RejectPartial {
				return fmt.Errorf("%w: unsupported DNS family failure handling", ErrInvalidOptions)
			}
		}
	}
	return nil
}

func (policy HostPolicy) rejects(err error) bool {
	if err == nil || errors.Is(err, ErrNoData) {
		return false
	}
	if errors.Is(err, ErrNotFound) {
		return policy.OnNXDOMAIN == RejectPartial
	}
	switch cause := err.(type) {
	case negativeEvidence:
		return false
	case *Failure:
		return policy.rejects(cause.Cause)
	case interface{ Unwrap() []error }:
		for _, child := range cause.Unwrap() {
			// Query joins ErrUnavailable as an envelope around the actual
			// endpoint failures, not as an additional service failure.
			if child != ErrUnavailable && policy.rejects(child) {
				return true
			}
		}
		return false
	}
	if errors.Is(err, ErrMalformed) || errors.Is(err, ErrInconsistent) {
		return policy.OnMalformed == RejectPartial
	}
	var network net.Error
	if errors.Is(err, context.DeadlineExceeded) || errors.As(err, &network) && network.Timeout() {
		return policy.OnTimeout == RejectPartial
	}
	return policy.OnFailure == RejectPartial
}
