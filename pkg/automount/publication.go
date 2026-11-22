package automount

import (
	"context"
	"errors"
)

// StateDirectory holds the host publication lock and private state documents.
// The size bounds apply to those durable manifest and journal documents.
const (
	StateDirectory   = "/var/lib/adbind/automount-sync"
	MaxManifestBytes = 64 * 1024 * 1024
	MaxJournalBytes  = 2*MaxManifestBytes + 4096
)

// Publication errors distinguish uncertain durable state that requires
// recovery from host lock contention or lost ownership.
var (
	ErrRecoveryRequired = errors.New("automount publication requires recovery")
	ErrPublisherBusy    = errors.New("automount publication host lock is held")
	ErrOwnership        = errors.New("automount publication ownership was lost")
)

// PublicationChanges is a bounded immutable copy of the whole affected set.
// AM05 must check inactive mounts/jobs and confirmed removals, and quiesce old
// triggers before Apply. The publisher never provides a permissive default.
type PublicationChanges struct {
	Targets, RemovedUnits []string
	Changed               bool
}

// PublicationGuard enforces lifecycle and removal constraints for the entire
// affected set before the publisher proceeds.
type PublicationGuard interface {
	CheckPublication(context.Context, PublicationChanges) error
}

// PublicationGuardFunc adapts a check function to PublicationGuard.
type PublicationGuardFunc func(context.Context, PublicationChanges) error

// CheckPublication passes the context and affected set to the wrapped check.
func (f PublicationGuardFunc) CheckPublication(ctx context.Context, c PublicationChanges) error {
	return f(ctx, c)
}

// StagedVerifier must inspect native units without generators, AD, mount
// helpers or system-manager mutations. Nil selects the native verifier.
type StagedVerifier func(context.Context, string, []string) error

// PublisherDependencies configures the publication safety checks. Guard is
// mandatory; nil Systemd and Verify select native inspection and verification.
type PublisherDependencies struct {
	Systemd ReadOnlySystemd
	Guard   PublicationGuard
	Verify  StagedVerifier
}

// PublicationState summarizes the committed manifest without exposing its
// private contents. Pending indicates that a journal still exists.
type PublicationState struct {
	Serial                       uint64
	Hash, PolicyHash, SourceHash [32]byte
	Pending                      bool
}

// Manifest is private durable ownership evidence, not a public status payload.
// Its bytes/provenance must never be logged or stored with public permissions.
type Manifest struct {
	Version                                                     int
	Serial                                                      uint64
	Hash, CompilationHash, SnapshotHash, SourceHash, PolicyHash [32]byte
	Files                                                       []UnitFile
	Links                                                       []BootLink
	Metadata                                                    []UnitMetadata
	Credentials                                                 []string
	Identities                                                  []ArtifactIdentity
}

// ArtifactIdentity records the device and inode expected at a publication
// path so that replacement can be detected independently of contents.
type ArtifactIdentity struct {
	Path          string
	Device, Inode uint64
}

type publicationJournal struct {
	Version  int
	ID       string
	Exposed  bool
	Verified bool
	Stage    ArtifactIdentity
	Old, New Manifest
}

// PublicationPlan contains a preflighted change set tied to its publisher and
// current manifest. Do not mutate Changes before staging the plan.
type PublicationPlan struct {
	Changes   PublicationChanges
	publisher *Publisher
	old, next Manifest
	seal      [32]byte
}

// PublicationTransaction separates exposing files from acknowledging lifecycle
// success. A journaled change stays pending until commit or completed rollback.
type PublicationTransaction struct {
	publisher           *Publisher
	journal             publicationJournal
	applied, rolledBack bool
	noop                bool
}
