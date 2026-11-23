package windowsjoin

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"
)

// StatusOptions identifies protected local join evidence to inspect.
type StatusOptions struct {
	OwnershipRecord string
	OperationID     string
	Timeout         time.Duration
}

func (o StatusOptions) validate() error {
	if o.OwnershipRecord == "" || o.OperationID != "" && !operationID.MatchString(o.OperationID) ||
		o.Timeout < time.Second || o.Timeout > 30*time.Second {
		return errors.New("local status requires an ownership path, optional exact operation ID and timeout between one and 30 seconds")
	}
	return nil
}

// LocalStatus describes protected local evidence, never current AD health.
type LocalStatus struct {
	SchemaVersion        int      `json:"schema_version"`
	Scope                string   `json:"scope"`
	Status               string   `json:"status"`
	OperationID          string   `json:"operation_id"`
	Stage                Stage    `json:"stage"`
	Domain               string   `json:"domain"`
	Server               string   `json:"server"`
	Principal            string   `json:"principal"`
	Object               Identity `json:"recorded_object"`
	Generation           uint64   `json:"generation"`
	PublishedGeneration  uint64   `json:"published_generation,omitempty"`
	PublishedOperationID string   `json:"published_operation_id,omitempty"`
	OwnershipRecord      string   `json:"ownership_record"`
	Keytab               string   `json:"keytab"`
	CandidateState       string   `json:"candidate_state"`
	KeytabState          string   `json:"keytab_state"`
	ReadOnly             bool     `json:"read_only"`
	RemoteState          string   `json:"remote_state"`
	Replication          string   `json:"replication"`
	LiveJoin             string   `json:"live_join"`
	ServiceAction        string   `json:"service_action"`
	Guidance             string   `json:"guidance"`
}

func inspectArtifacts(ctx context.Context, r Record, ownership bool, published *Record, read func(string, int64) ([]byte, error)) (LocalStatus, error) {
	if err := ctx.Err(); err != nil {
		return LocalStatus{}, fmt.Errorf("start local join artifact inspection: %w", err)
	}
	if err := validateJournalRecord(r); err != nil {
		return LocalStatus{}, err
	}
	if err := validateInspectedOwnership(r, ownership, published); err != nil {
		return LocalStatus{}, err
	}
	v := LocalStatus{
		SchemaVersion: SchemaVersion, Scope: "operation", Status: "local_evidence",
		OperationID: r.OperationID, Stage: r.Stage, Domain: r.Plan.Domain, Server: r.Plan.Server,
		Principal: r.Plan.Principal, Object: r.Object, Generation: r.Generation,
		OwnershipRecord: r.Plan.OwnershipRecord, Keytab: r.Plan.Keytab, CandidateState: "not_staged",
		KeytabState: "not_checked", ReadOnly: true, RemoteState: "not_checked", Replication: "not_checked",
		LiveJoin: "unqualified", ServiceAction: "none",
		Guidance: "Local evidence only; use an exact operation ID to inspect recovery. No AD state or service readiness was checked.",
	}
	if published != nil {
		v.PublishedGeneration, v.PublishedOperationID = published.Generation, published.OperationID
	}
	if ownership {
		v.Scope = "published_ownership"
		v.CandidateState = "not_checked"
	} else if err := inspectCandidate(&v, r, read); err != nil {
		return invalidArtifactStatus(v, err)
	}
	if ownership || r.Stage == Published {
		if err := inspectPublishedKeytab(&v, r, published, read); err != nil {
			return invalidArtifactStatus(v, err)
		}
	}
	if err := ctx.Err(); err != nil {
		return LocalStatus{}, fmt.Errorf("finish local join artifact inspection: %w", err)
	}
	if v.Status == "recovery_required" {
		return v, ErrRecoveryRequired
	}
	return v, nil
}

func validateInspectedOwnership(r Record, ownership bool, published *Record) error {
	if ownership && (r.Stage != Published || validateRecord(r) != nil) {
		return errors.New("ownership metadata must describe a proven published generation")
	}
	if published != nil && !matchesInspectedRecord(*published, r) {
		return errors.New("published ownership conflicts with the inspected operation")
	}
	return nil
}

func matchesInspectedRecord(published, r Record) bool {
	return validateRecord(published) == nil && published.Stage == Published &&
		sameObject(published.Object, r.Object) && published.Plan.Domain == r.Plan.Domain &&
		strings.EqualFold(published.Plan.Keytab, r.Plan.Keytab) &&
		strings.EqualFold(published.Plan.OwnershipRecord, r.Plan.OwnershipRecord) &&
		(published.Generation != r.Generation ||
			published.OperationID == r.OperationID && published.KeytabSHA256 == r.KeytabSHA256) &&
		(published.Generation <= r.Generation || published.Object.KVNO > r.Object.KVNO)
}

func inspectCandidate(v *LocalStatus, r Record, read func(string, int64) ([]byte, error)) error {
	switch r.Stage {
	case Planned, Published:
	case Created, PasswordChanging, PasswordChanged, CandidateValidated, Publishing, RecoveryRequired, Creating, Compensating:
		v.Status = "recovery_required"
		v.Guidance = "Retain protected evidence; do not blindly recreate, reset or delete the account. Production resume remains gated."
	case Compensated:
		v.Status = "recorded_compensated"
		v.Guidance = "Recorded compensation only; current AD state was not checked."
	}
	candidate, err := read("w20-"+r.OperationID+".candidate", 65536)
	defer clear(candidate)
	if r.KeytabSHA256 == "" && errors.Is(err, os.ErrNotExist) {
		v.CandidateState = "not_staged"
		return nil
	}
	v.CandidateState, err = artifactState(r, candidate, err)
	return err
}

func inspectPublishedKeytab(v *LocalStatus, r Record, published *Record, read func(string, int64) ([]byte, error)) error {
	expected := r
	if published != nil {
		if published.Generation < r.Generation {
			return errors.New("recorded publication is newer than protected published ownership")
		}
		expected = *published
	}
	keytab, err := read(r.Plan.Keytab, 65536)
	v.KeytabState, err = artifactState(expected, keytab, err)
	clear(keytab)
	if err != nil {
		return err
	}
	v.Status = "published_local"
	if expected.Generation > r.Generation {
		v.Status = "superseded_local"
		v.KeytabState = "newer_published_generation"
		v.Guidance = "Historical operation superseded by a locally validated published generation; current AD state was not checked."
	}
	return nil
}

func invalidArtifactStatus(v LocalStatus, err error) (LocalStatus, error) {
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return LocalStatus{}, err
	}
	v.Status = "invalid_local_evidence"
	return v, err
}

func artifactState(r Record, data []byte, err error) (string, error) {
	if err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return "not_checked", err
		}
		if errors.Is(err, os.ErrNotExist) {
			return "missing", errors.New("required protected credential artifact is missing; retain evidence and do not blindly retry")
		}
		return "unreadable", errors.New("protected credential artifact cannot be safely read")
	}
	digest := sha256.Sum256(data)
	if hex.EncodeToString(digest[:]) != r.KeytabSHA256 {
		return "hash_mismatch", errors.New("protected credential artifact does not match its recorded generation")
	}
	if err := validateCandidate(r.Plan, r.Object, data); err != nil {
		return "invalid_aes", err
	}
	return "valid_aes_local", nil
}
