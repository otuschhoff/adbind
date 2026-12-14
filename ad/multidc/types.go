// Package multidc provides multi-domain-controller orchestration primitives for
// Active Directory: per-controller mutation serialization, bounded fan-out,
// prepare/dispatch/verify membership flood writes, and USN-pinned group
// alignment diffing and drift checks.
package multidc

import (
	"errors"
	"time"
)

// Replica role constants.
const (
	RoleWritable = "writable"
	RoleRODC     = "rodc"
)

// WriteOutcome classifies the result of dispatching a single LDAP modification
// to one domain controller.
type WriteOutcome string

// WriteOutcome values.
const (
	WriteNotSent       WriteOutcome = "not_sent"
	WriteApplied       WriteOutcome = "applied"
	WriteNoop          WriteOutcome = "noop"
	WriteRejected      WriteOutcome = "rejected"
	WriteUnknown       WriteOutcome = "unknown"
	WriteNotApplicable WriteOutcome = "not_applicable"
)

// VerifyStatus classifies an independent read-back observation on one replica.
type VerifyStatus string

// VerifyStatus values.
const (
	VerifyVerified    VerifyStatus = "verified"
	VerifyMismatch    VerifyStatus = "mismatch"
	VerifyUnreachable VerifyStatus = "unreachable"
	VerifyUnverified  VerifyStatus = "unverified"
)

// MemberAction identifies whether a member link is being added or removed.
type MemberAction string

// MemberAction values.
const (
	ActionAdd    MemberAction = "add"
	ActionRemove MemberAction = "remove"
)

// Sentinel errors returned by multi-DC workflows.
var (
	// ErrNoop signals that a target controller already satisfies the desired
	// state and requires no modification.
	ErrNoop = errors.New("multidc: target already matches desired state")

	// ErrUnverified signals that at least one replica failed dispatch or did
	// not reach VerifyVerified within the verification window.
	ErrUnverified = errors.New("multidc: dispatch or verification incomplete")

	// ErrDrift signals that a controller's live state drifted to require an
	// action that was not part of the approved plan.
	ErrDrift = errors.New("multidc: fresh controller delta contains an unapproved action")

	// ErrUSNChanged signals that a group's uSNChanged moved while reading
	// ranged member pages, making the snapshot inconsistent.
	ErrUSNChanged = errors.New("multidc: group uSNChanged changed during ranged read")

	// ErrLinkLimit signals that observed or desired links exceed the configured
	// safety cap.
	ErrLinkLimit = errors.New("multidc: member links exceed configured limit")
)

// Replica identifies one domain controller in a frozen roster.
type Replica struct {
	Host string
	Site string
	Role string
}

// Identity is a GUID-anchored Active Directory object identity.
type Identity struct {
	GUID    string
	DN      string
	Account string
}

// WriteResult records the outcome of one write attempt on a domain controller.
type WriteResult struct {
	Outcome    WriteOutcome
	ResultCode *int
	Issue      string
	At         time.Time
}

// Observation records one independent read-back verification result.
type Observation struct {
	Status     VerifyStatus
	Residual   []string
	ObservedAt time.Time
}

// ValidWritableRoster reports whether replicas is a non-empty, duplicate-free
// classified roster containing only [RoleWritable] and [RoleRODC] entries and
// at least one [RoleWritable] controller.
func ValidWritableRoster(replicas []Replica) bool {
	seen := make(map[string]bool, len(replicas))
	var hasWritable bool
	for _, r := range replicas {
		host := CanonicalHost(r.Host)
		if host == "" || seen[host] {
			return false
		}
		switch r.Role {
		case RoleWritable:
			hasWritable = true
		case RoleRODC:
		default:
			return false
		}
		seen[host] = true
	}
	return hasWritable
}
