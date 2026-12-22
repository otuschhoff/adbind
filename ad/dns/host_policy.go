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

// Family failure policies permit or reject partial address results.
const (
	AllowPartial FamilyFailureHandling = iota
	RejectPartial
)

// AddressPreference determines which address family is queried and returned first.
type AddressPreference uint8

// Address preferences select which IP family is returned first.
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
	for _, policy := range [...]HostPolicy{
		policies.Application, policies.Discovery, policies.Bootstrap,
		policies.Qualification, policies.Recursion, policies.Diagnostic,
	} {
		if policy.Preference > PreferIPv6 {
			return fmt.Errorf("%w: unsupported DNS address preference", ErrInvalidOptions)
		}
		for _, handling := range [...]FamilyFailureHandling{policy.OnFailure, policy.OnTimeout, policy.OnMalformed, policy.OnNXDOMAIN} {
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
	// Strip the DNS endpoint wrapper, but leave transport wrappers intact
	// so their own timeout classification takes precedence over their cause.
	if failure, ok := errors.AsType[*Failure](err); ok && errors.Is(failure, err) {
		return policy.rejects(failure.Cause)
	}
	if errors.Unwrap(err) == nil {
		if joined, ok := errors.AsType[interface {
			error
			Unwrap() []error
		}](err); ok {
			return policy.rejectsJoined(joined.Unwrap())
		}
		if _, ok := errors.AsType[negativeEvidence](err); ok {
			return false
		}
	}
	return policy.rejectsLeaf(err)
}

func (policy HostPolicy) rejectsLeaf(err error) bool {
	if errors.Is(err, ErrMalformed) || errors.Is(err, ErrInconsistent) {
		return policy.OnMalformed == RejectPartial
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return policy.OnTimeout == RejectPartial
	}
	if network, ok := errors.AsType[net.Error](err); ok && network.Timeout() {
		return policy.OnTimeout == RejectPartial
	}
	return policy.OnFailure == RejectPartial
}

func (policy HostPolicy) rejectsJoined(children []error) bool {
	for _, child := range children {
		// Query's bare ErrUnavailable is an envelope, not another failure.
		// Match from the sentinel so wrapped endpoint failures are not skipped.
		if !errors.Is(ErrUnavailable, child) && policy.rejects(child) {
			return true
		}
	}
	return false
}
