package windowsjoin

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/otuschhoff/gokrb5/v9/keytab"
)

// ErrRecoveryRequired indicates that protected operation evidence needs explicit recovery.
var ErrRecoveryRequired = errors.New("dedicated account recovery required")

// Stage records the durable phase of a dedicated-account lifecycle operation.
type Stage string

// Lifecycle stages.
const (
	Planned            Stage = "planned"
	Creating           Stage = "creating"
	Created            Stage = "created"
	PasswordChanging   Stage = "password_changing"
	PasswordChanged    Stage = "password_changed"
	CandidateValidated Stage = "candidate_validated"
	Publishing         Stage = "publishing"
	Published          Stage = "published"
	Compensating       Stage = "compensating"
	Compensated        Stage = "compensated"
	RecoveryRequired   Stage = "recovery_required"
)

// Record is non-secret recovery evidence, not a password escrow.
type Record struct {
	SchemaVersion int      `json:"schema_version"`
	OperationID   string   `json:"operation_id"`
	Plan          Plan     `json:"plan"`
	Host          Identity `json:"host"`
	Object        Identity `json:"object"`
	Stage         Stage    `json:"stage"`
	NewObject     bool     `json:"new_object"`
	KeytabSHA256  string   `json:"keytab_sha256,omitempty"`
	Generation    uint64   `json:"generation"`
}

// Remote owns one exact DC connection/authority. Writes are single attempts.
// CompareDelete must enforce the supplied identity/version at the mutation
// boundary, or refuse: a read-then-delete implementation is not sufficient.
type Remote interface {
	accountProvisioner
	accountVerifier
	accountCompensator
}

type accountProvisioner interface {
	Preflight(context.Context, Plan) (host Identity, existing *Identity, err error)
	Create(context.Context, Plan, string) (Identity, error)
	SetPassword(context.Context, Plan, Identity, []byte) (Identity, error)
}

type accountVerifier interface {
	DeriveKeytab(context.Context, Plan, Identity, []byte) ([]byte, error)
	// Validate returns the authenticated identity, allowing only independently
	// proven server-maintained logon metadata to advance its recorded USN.
	Validate(context.Context, Plan, Identity, []byte) (Identity, error)
}

type accountCompensator interface {
	ReadIdentity(context.Context, Plan, Identity) (Identity, error)
	CompareDelete(context.Context, Plan, Identity, string) error
}

// Store retains exclusive anchored ownership across the entire operation.
// Save must durably retain each intent before its corresponding mutation.
// Publish must enforce the expected prior generation/hash, preserve old inputs
// until validation and make publication recoverable across partial failures.
type Store interface {
	intentJournal
	candidateStore
}

type intentJournal interface {
	Begin(context.Context, Record) error
	Save(context.Context, Record) error
	Ownership(context.Context) (Record, error)
	Load(context.Context, string) (Record, []byte, error)
}

type candidateStore interface {
	StageCandidate(context.Context, Record, []byte) error
	Publish(context.Context, Record, []byte, *Record) error
}

// Lifecycle coordinates the remote and durable-store capabilities for one account operation.
type Lifecycle struct {
	Remote Remote
	Store  Store
}

// Result summarizes a lifecycle operation without disclosing credential material.
type Result struct {
	SchemaVersion int    `json:"schema_version"`
	Status        string `json:"status"`
	OperationID   string `json:"operation_id"`
	Stage         Stage  `json:"stage"`
	Principal     string `json:"principal"`
	AccountGUID   string `json:"account_guid"`
	AccountSID    string `json:"account_sid"`
	KVNO          uint32 `json:"kvno"`
	Keytab        string `json:"keytab"`
	Replication   string `json:"replication"`
	ServiceAction string `json:"service_action"`
}

// Failure records the last durable stage and whether recovery requires operator action.
type Failure struct {
	Stage            Stage
	RecoveryRequired bool
	cause            error
}

func (e *Failure) Error() string {
	if e == nil {
		return ""
	}
	if e.RecoveryRequired {
		return fmt.Sprintf("recovery_required at %s: retain protected operation evidence; do not blindly rerun join or reset the account", e.Stage)
	}
	return fmt.Sprintf("dedicated-account operation failed at %s; no usable keytab published", e.Stage)
}

func (e *Failure) Unwrap() []error {
	if e == nil {
		return nil
	}
	if e.RecoveryRequired {
		return []error{ErrRecoveryRequired, e.cause}
	}
	return []error{e.cause}
}

func result(r Record, status string) Result {
	return Result{
		SchemaVersion: SchemaVersion, Status: status, OperationID: r.OperationID,
		Stage: r.Stage, Principal: r.Plan.Principal, AccountGUID: r.Object.GUID, AccountSID: r.Object.SID,
		KVNO: r.Object.KVNO, Keytab: r.Plan.Keytab, Replication: "selected_dc_only",
		ServiceAction: "none",
	}
}

func sameObject(a, b Identity) bool {
	return a.GUID == b.GUID && a.SID == b.SID && a.DN == b.DN && a.Account == b.Account
}

func sameVersion(a, b Identity) bool {
	return sameObject(a, b) && a.USN == b.USN && a.KVNO == b.KVNO
}

// compensateCreation returns nil only after both the deletion and its journal update succeed.
func (l Lifecycle) compensateCreation(ctx context.Context, p Plan, r *Record, cause error) error {
	current, err := l.Remote.ReadIdentity(ctx, p, r.Object)
	if err != nil || !sameVersion(current, r.Object) {
		return errors.Join(cause, err, errors.New("object version no longer proven"))
	}
	r.Stage = Compensating
	if err := l.Store.Save(ctx, *r); err != nil {
		return errors.Join(cause, err)
	}
	if err := l.Remote.CompareDelete(ctx, p, r.Object, r.OperationID); err != nil {
		return errors.Join(cause, err)
	}
	r.Stage = Compensated
	if err := l.Store.Save(ctx, *r); err != nil {
		return errors.Join(cause, err)
	}
	return nil
}

func validateCandidate(p Plan, object Identity, data []byte) error {
	if len(data) == 0 || len(data) > maxCandidateBytes || object.KVNO == 0 {
		return errors.New("candidate requires a bounded keytab and confirmed nonzero KVNO")
	}
	k := keytab.New()
	if err := k.Unmarshal(data); err != nil {
		return errors.New("candidate keytab is invalid")
	}
	defer func() {
		for _, entry := range k.Entries {
			clear(entry.Key.KeyValue)
		}
	}()
	const maxAESKeyEntries = 2
	if len(k.Entries) < 1 || len(k.Entries) > maxAESKeyEntries {
		return errors.New("candidate must contain only usable AES machine keys")
	}
	seen := make(map[int32]bool, len(k.Entries))
	for _, entry := range k.Entries {
		keyType, keySize := entry.Key.KeyType, len(entry.Key.KeyValue)
		validAES := keyType == aes128Etype && keySize == aes128KeyBytes || keyType == aes256Etype && keySize == aes256KeyBytes
		if entry.Principal.String() != p.Principal || entry.KVNO != object.KVNO ||
			!validAES || seen[keyType] {
			return errors.New("candidate principal, KVNO or encryption type does not match the confirmed account")
		}
		seen[keyType] = true
	}
	return nil
}

func validateRecord(r Record) error {
	if err := validateJournalRecord(r); err != nil {
		return err
	}
	if r.Stage == Planned || r.Stage == Creating || r.Object == (Identity{}) {
		return errors.New("ownership/recovery object authority is unconfirmed")
	}
	return nil
}

func validateJournalRecord(r Record) error {
	const minUpdatedGeneration = 2
	if r.SchemaVersion != SchemaVersion || !operationID.MatchString(r.OperationID) ||
		r.Plan.SchemaVersion != SchemaVersion || r.Plan.DryRun || r.Plan.Mode == planModeResume ||
		r.Generation == 0 || r.NewObject != (r.Plan.Mode == planModeCreate) ||
		r.NewObject && r.Generation != 1 || !r.NewObject && r.Generation < minUpdatedGeneration ||
		!guidText.MatchString(r.Host.GUID) || !validSID(r.Host.SID) {
		return errors.New("ownership/recovery evidence is invalid")
	}
	if err := validateJournalObject(r); err != nil {
		return err
	}
	o := Options{
		Domain: r.Plan.Domain, Account: r.Plan.Account, OU: r.Plan.OU,
		Server: r.Plan.Server, Keytab: r.Plan.Keytab, User: r.Plan.Authority, Timeout: r.Plan.Timeout,
		OwnershipRecord: r.Plan.OwnershipRecord, AccountGUID: r.Object.GUID, AccountSID: r.Object.SID,
		AdoptExisting: r.Plan.Mode == planModeAdopt, Rotate: r.Plan.Mode == planModeRotate,
		AcknowledgeAccountChange: r.Plan.Mode == planModeAdopt || r.Plan.Mode == planModeRotate,
	}
	if r.Plan.Mode == planModeCreate {
		o.AccountGUID, o.AccountSID = "", ""
	}
	if p, err := BuildPlan(o, "confirmed-separate-host"); err != nil || p != r.Plan {
		return errors.New("ownership/recovery plan is invalid")
	}
	return validateJournalStage(r)
}

func validateJournalObject(r Record) error {
	if r.Object != (Identity{}) {
		if r.Object.Validate(r.Plan, r.Host) != nil {
			return errors.New("ownership/recovery object authority is invalid")
		}
		return nil
	}
	if !r.NewObject || r.KeytabSHA256 != "" ||
		r.Stage != Planned && r.Stage != Creating && r.Stage != RecoveryRequired {
		return errors.New("unconfirmed object has inconsistent operation evidence")
	}
	return nil
}

func validateJournalStage(r Record) error {
	switch r.Stage {
	case Planned, Creating, Created, PasswordChanging, PasswordChanged, CandidateValidated, Publishing, Published, Compensating, Compensated, RecoveryRequired:
	default:
		return errors.New("ownership/recovery stage is invalid")
	}
	if r.Stage == Creating && !r.NewObject {
		return errors.New("creation intent does not belong to a new object")
	}
	if r.NewObject && (r.Stage == Planned || r.Stage == Creating) && r.Object != (Identity{}) {
		return errors.New("creation intent must not claim a confirmed object")
	}
	if (r.Stage == CandidateValidated || r.Stage == Publishing || r.Stage == Published) &&
		(r.Object.KVNO == 0 || r.KeytabSHA256 == "") {
		return errors.New("validated/publication evidence requires a candidate and KVNO")
	}
	if r.KeytabSHA256 == "" {
		return nil
	}
	if r.Object.KVNO == 0 {
		return errors.New("candidate hash requires a confirmed key version")
	}
	bytes, err := hex.DecodeString(r.KeytabSHA256)
	if err != nil || len(bytes) != sha256.Size {
		return errors.New("invalid candidate generation hash")
	}
	return nil
}

// Run executes a validated live create, adopt, or rotate operation with compensation safeguards.
func (l Lifecycle) Run(parent context.Context, p Plan, o Options) (Result, error) {
	if p.DryRun || p.Mode == "resume" || l.Remote == nil || l.Store == nil {
		return Result{}, errors.New("lifecycle requires validated live options and owned remote/local capabilities")
	}
	checked, err := BuildPlan(o, "confirmed-separate-host")
	if err != nil || checked != p {
		return Result{}, errors.New("live plan does not match validated options")
	}
	ctx, cancel := context.WithTimeout(parent, p.Timeout)
	defer cancel()
	r := Record{SchemaVersion: SchemaVersion, Plan: p, Stage: Planned, Generation: 1, NewObject: p.Mode == "create"}
	failBeforeWrite := func(stage Stage, cause error) (Result, error) {
		r.Stage = stage
		return result(r, "failed"), &Failure{Stage: stage, cause: cause}
	}
	previous, _, err := l.prepareRun(ctx, &r, o)
	if err != nil {
		return failBeforeWrite(Planned, err)
	}
	id := make([]byte, 16)
	if _, readOperationIDErr := io.ReadFull(rand.Reader, id); readOperationIDErr != nil {
		return failBeforeWrite(Planned, readOperationIDErr)
	}
	r.OperationID = hex.EncodeToString(id)
	clear(id)
	if beginErr := l.Store.Begin(ctx, r); beginErr != nil {
		return failBeforeWrite(Planned, beginErr)
	}
	return l.runPrepared(parent, ctx, &r, previous)
}

func (l Lifecycle) prepareRun(ctx context.Context, r *Record, o Options) (*Record, bool, error) {
	p := r.Plan
	host, existing, err := l.Remote.Preflight(ctx, p)
	if err != nil || !guidText.MatchString(host.GUID) || !validSID(host.SID) {
		return nil, false, errors.Join(err, errors.New("host authority not proven"))
	}
	r.Host = host
	if r.NewObject {
		if existing != nil {
			return nil, false, errors.New("account already exists; creation never adopts or resets it")
		}
		return nil, false, nil
	}
	prior, readErr := l.Store.Ownership(ctx)
	if readErr != nil || existing == nil || validateRecord(prior) != nil || prior.Stage != Published ||
		prior.Plan.Domain != p.Domain || prior.Plan.Account != p.Account || prior.Plan.Keytab != p.Keytab ||
		prior.Plan.OwnershipRecord != p.OwnershipRecord ||
		prior.Plan.OU != p.OU || existing.GUID != o.AccountGUID || existing.SID != o.AccountSID ||
		!sameVersion(prior.Object, *existing) || existing.Validate(p, host) != nil || prior.Generation == ^uint64(0) {
		return nil, false, errors.Join(readErr, errors.New("existing account ownership/generation cannot be proven"))
	}
	r.Object, r.Generation = *existing, prior.Generation+1
	return &prior, true, nil
}

func (l Lifecycle) saveRunStage(ctx context.Context, r *Record, stage Stage) error {
	r.Stage = stage
	if err := l.Store.Save(ctx, *r); err != nil {
		return fmt.Errorf("save join stage %s: %w", stage, err)
	}
	return nil
}

func (l Lifecycle) runPrepared(parent, ctx context.Context, r *Record, previous *Record) (Result, error) {
	creationAttempted := false
	recoverOperation := func(cause error) (Result, error) {
		return l.recoverRun(parent, r, cause)
	}
	fail := func(cause error) (Result, error) {
		if creationAttempted {
			return recoverOperation(cause)
		}
		return result(*r, "failed"), &Failure{Stage: r.Stage, cause: cause}
	}
	if r.NewObject {
		if saveCreatingErr := l.saveRunStage(ctx, r, Creating); saveCreatingErr != nil {
			return fail(saveCreatingErr)
		}
		creationAttempted = true
		if createErr := l.createRunAccount(ctx, r); createErr != nil {
			return recoverOperation(createErr)
		}
	}
	secret, err := newRunSecret()
	if err != nil {
		return fail(err)
	}
	defer clear(secret)
	if savePasswordChangingErr := l.saveRunStage(ctx, r, PasswordChanging); savePasswordChangingErr != nil {
		return fail(savePasswordChangingErr)
	}
	if changeErr := l.changeRunPassword(ctx, r, secret); changeErr != nil {
		return recoverOperation(changeErr)
	}
	candidate, err := l.Remote.DeriveKeytab(ctx, r.Plan, r.Object, secret)
	clear(secret)
	defer clear(candidate)
	if err != nil || validateCandidate(r.Plan, r.Object, candidate) != nil {
		return recoverOperation(errors.Join(err, errors.New("AES candidate derivation failed")))
	}
	if proofErr := l.proveRunCandidate(ctx, r, candidate); proofErr != nil {
		return recoverOperation(proofErr)
	}
	if saveErr := l.saveRunStage(ctx, r, Publishing); saveErr != nil {
		return recoverOperation(saveErr)
	}
	return l.publishRun(parent, ctx, r, candidate, previous)
}

func (l Lifecycle) createRunAccount(ctx context.Context, r *Record) error {
	created, err := l.Remote.Create(ctx, r.Plan, r.OperationID)
	if err != nil || created.Validate(r.Plan, r.Host) != nil {
		// Failed writes never transfer an unconfirmed object to rollback.
		return errors.Join(err, errors.New("creation identity unconfirmed"))
	}
	r.Object = created
	return l.saveRunStage(ctx, r, Created)
}

func newRunSecret() ([]byte, error) {
	var random [48]byte
	defer clear(random[:])
	if _, err := io.ReadFull(rand.Reader, random[:]); err != nil {
		return nil, fmt.Errorf("generate join password bytes: %w", err)
	}
	secret := make([]byte, 4+base64.RawStdEncoding.EncodedLen(len(random)))
	copy(secret, "Aa1!")
	base64.RawStdEncoding.Encode(secret[4:], random[:])
	return secret, nil
}

func (l Lifecycle) changeRunPassword(ctx context.Context, r *Record, secret []byte) error {
	changed, err := l.Remote.SetPassword(ctx, r.Plan, r.Object, secret)
	if err != nil || changed.Validate(r.Plan, r.Host) != nil || !sameObject(r.Object, changed) ||
		changed.KVNO == 0 || changed.KVNO <= r.Object.KVNO {
		return errors.Join(err, errors.New("password write/version unconfirmed"))
	}
	r.Object = changed
	return l.saveRunStage(ctx, r, PasswordChanged)
}

func (l Lifecycle) recoverRun(parent context.Context, r *Record, cause error) (Result, error) {
	failedStage := r.Stage
	cleanup, stop := context.WithTimeout(context.WithoutCancel(parent), 30*time.Second)
	defer stop()
	if r.NewObject && r.Object.Validate(r.Plan, r.Host) == nil {
		compensationErr := l.compensateCreation(cleanup, r.Plan, r, cause)
		if compensationErr == nil {
			return result(*r, "failed"), &Failure{Stage: failedStage, cause: cause}
		}
		cause = compensationErr
	}
	r.Stage = RecoveryRequired
	cause = errors.Join(cause, l.Store.Save(cleanup, *r))
	return result(*r, "recovery_required"), &Failure{Stage: failedStage, RecoveryRequired: true, cause: cause}
}

func (l Lifecycle) proveRunCandidate(ctx context.Context, r *Record, candidate []byte) error {
	p, host := r.Plan, r.Host
	digest := sha256.Sum256(candidate)
	r.KeytabSHA256 = hex.EncodeToString(digest[:])
	if stageErr := l.Store.StageCandidate(ctx, *r, candidate); stageErr != nil {
		return fmt.Errorf("stage join candidate: %w", stageErr)
	}
	proven, err := l.Remote.Validate(ctx, p, r.Object, candidate)
	if err != nil || proven.Validate(p, host) != nil || !sameObject(proven, r.Object) ||
		proven.KVNO != r.Object.KVNO {
		return errors.Join(err, errors.New("authenticated candidate identity unconfirmed"))
	}
	r.Object = proven
	current, err := l.Remote.ReadIdentity(ctx, p, r.Object)
	if err != nil || !sameVersion(current, r.Object) {
		return errors.Join(err, errors.New("account changed during positive validation"))
	}
	return l.saveRunStage(ctx, r, CandidateValidated)
}

func (l Lifecycle) publishRun(parent, ctx context.Context, r *Record, candidate []byte, previous *Record) (Result, error) {
	// Once publication is attempted, deleting even a new remote account could
	// strand usable local artifacts. Reconciliation, never deletion, is required.
	if err := l.Store.Publish(ctx, *r, candidate, previous); err != nil {
		r.Stage = RecoveryRequired
		cleanup, stop := context.WithTimeout(context.WithoutCancel(parent), 30*time.Second)
		defer stop()
		cause := errors.Join(err, l.Store.Save(cleanup, *r))
		return result(*r, "recovery_required"), &Failure{Stage: Publishing, RecoveryRequired: true, cause: cause}
	}
	if err := l.saveRunStage(ctx, r, Published); err != nil {
		r.Stage = RecoveryRequired
		return result(*r, "recovery_required"), &Failure{Stage: Published, RecoveryRequired: true, cause: err}
	}
	return result(*r, "published"), nil
}

func (l Lifecycle) resolveRecoveryOwnership(ctx context.Context, r Record) (*Record, bool, error) {
	if !requiresRecoveryOwnership(r) {
		return nil, false, nil
	}
	prior, err := l.Store.Ownership(ctx)
	switch {
	case errors.Is(err, os.ErrNotExist) && r.Generation <= 1 && r.Stage != Published:
		// A first-generation recovery need not have published ownership yet.
		return nil, false, nil
	case err != nil:
		return nil, false, fmt.Errorf("read local ownership record: %w", err)
	case !matchesRecoveryOwnership(prior, r):
		return nil, false, errors.New("local generation changed; refuse recovery replacement")
	default:
		return &prior, true, nil
	}
}

// Resume never creates an object or changes its password. Lost/unproven
// candidates require an explicit new rotation/adoption decision by an operator.
func (l Lifecycle) Resume(parent context.Context, p Plan, id string) (Result, error) {
	if p.DryRun || p.Mode != "resume" || !operationID.MatchString(id) || l.Remote == nil || l.Store == nil {
		return Result{}, errors.New("resume requires validated live recovery options and owned capabilities")
	}
	o := Options{
		Domain: p.Domain, Server: p.Server, User: p.Authority, OwnershipRecord: p.OwnershipRecord,
		Timeout: p.Timeout, Resume: id,
	}
	if checked, err := BuildPlan(o, "confirmed-separate-host"); err != nil || checked != p {
		return Result{}, errors.New("resume plan does not match validated recovery options")
	}
	ctx, cancel := context.WithTimeout(parent, p.Timeout)
	defer cancel()
	r, candidate, err := l.Store.Load(ctx, id)
	defer clear(candidate)
	fail := func(cause error) (Result, error) {
		return recoveryFailure(r, cause)
	}
	if err != nil || !validRecoveryRecord(r, p, id) {
		return fail(errors.Join(err, errors.New("recovery evidence/stage cannot be proven")))
	}
	digest := sha256.Sum256(candidate)
	if hex.EncodeToString(digest[:]) != r.KeytabSHA256 || validateCandidate(r.Plan, r.Object, candidate) != nil {
		return fail(errors.New("candidate generation is missing or unproven; no password retry permitted"))
	}
	proven, err := l.proveRecoveryIdentity(ctx, r, candidate)
	if err != nil {
		return fail(err)
	}
	r.Object = proven
	current, err := l.Remote.ReadIdentity(ctx, r.Plan, r.Object)
	if err != nil || !sameVersion(current, r.Object) {
		return fail(errors.Join(err, errors.New("remote version changed during recovery validation")))
	}
	previous, hasPrevious, err := l.resolveRecoveryOwnership(ctx, r)
	if err != nil {
		return fail(err)
	}
	if !hasPrevious {
		previous = nil
	}
	return l.publishRecoveredCandidate(ctx, r, candidate, previous)
}

func (l Lifecycle) publishRecoveredCandidate(ctx context.Context, r Record, candidate []byte, previous *Record) (Result, error) {
	r.Stage = Publishing
	if err := l.Store.Save(ctx, r); err != nil {
		return recoveryFailure(r, err)
	}
	if err := l.Store.Publish(ctx, r, candidate, previous); err != nil {
		return recoveryFailure(r, err)
	}
	r.Stage = Published
	if err := l.Store.Save(ctx, r); err != nil {
		return recoveryFailure(r, err)
	}
	return result(r, "published"), nil
}

func recoveryFailure(r Record, cause error) (Result, error) {
	return result(r, "recovery_required"), &Failure{Stage: r.Stage, RecoveryRequired: true, cause: cause}
}

func validRecoveryRecord(r Record, p Plan, id string) bool {
	return validateRecord(r) == nil && r.OperationID == id && r.Plan.Domain == p.Domain &&
		r.Plan.Server == p.Server && (r.Stage == CandidateValidated || r.Stage == Publishing ||
		r.Stage == Published || r.Stage == RecoveryRequired)
}

func requiresRecoveryOwnership(r Record) bool {
	return r.Generation > 1 || r.Stage == Published || r.Stage == Publishing || r.Stage == RecoveryRequired
}

func (l Lifecycle) proveRecoveryIdentity(ctx context.Context, r Record, candidate []byte) (Identity, error) {
	host, existing, err := l.Remote.Preflight(ctx, r.Plan)
	if err != nil || existing == nil || host.GUID != r.Host.GUID || host.SID != r.Host.SID ||
		existing.Validate(r.Plan, host) != nil || !sameObject(*existing, r.Object) ||
		existing.KVNO != r.Object.KVNO {
		return Identity{}, errors.Join(err, errors.New("remote ownership/version no longer matches recovery evidence"))
	}
	proven, err := l.Remote.Validate(ctx, r.Plan, r.Object, candidate)
	if err != nil || proven.Validate(r.Plan, host) != nil || !sameObject(proven, r.Object) ||
		proven.KVNO != r.Object.KVNO {
		return Identity{}, errors.Join(err, errors.New("authenticated recovery identity unconfirmed"))
	}
	return proven, nil
}

func matchesRecoveryOwnership(prior, r Record) bool {
	return validateRecord(prior) == nil && sameObject(prior.Object, r.Object) &&
		prior.Plan.Domain == r.Plan.Domain && prior.Plan.Keytab == r.Plan.Keytab &&
		prior.Plan.OwnershipRecord == r.Plan.OwnershipRecord &&
		(prior.Generation == r.Generation-1 || prior.Generation == r.Generation) &&
		(prior.Generation != r.Generation || prior.KeytabSHA256 == r.KeytabSHA256)
}
