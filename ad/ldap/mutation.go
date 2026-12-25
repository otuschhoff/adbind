package ldap

import (
	"context"
	"errors"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	ber "github.com/go-asn1-ber/asn1-ber"

	"github.com/otuschhoff/adbind/ad/internal/conn"
	transport "github.com/otuschhoff/adbind/ad/internal/ldaptransport"
	"github.com/otuschhoff/adbind/ad/observe"
	ldapwire "github.com/otuschhoff/ldap/v3"
)

var (
	// ErrMutationDisabled indicates that the client has not enabled writes.
	ErrMutationDisabled = errors.New("LDAP mutations require explicit enablement")
	// ErrInvalidMutation indicates a malformed or unsupported request.
	ErrInvalidMutation = errors.New("invalid bounded LDAP mutation")
	// ErrMutationCapacity indicates that the request exceeds a profile limit.
	ErrMutationCapacity = errors.New("LDAP mutation request capacity exceeded")
	// ErrMutationOutcomeUnknown indicates that a write may have been applied.
	ErrMutationOutcomeUnknown = transport.ErrMutationOutcomeUnknown
	// ErrMutationReferral indicates a referral that was not followed.
	ErrMutationReferral = transport.ErrMutationReferral
)

// MutationOperation selects the kind of LDAP write.
type MutationOperation uint8

// Supported LDAP write operations.
const (
	MutationAdd MutationOperation = iota + 1
	MutationModify
	MutationDelete
	MutationModifyDN
)

// MutationChangeOperation selects how a modify request changes one attribute.
type MutationChangeOperation uint8

// Supported attribute change operations.
const (
	MutationAddValues MutationChangeOperation = iota
	MutationDeleteValues
	MutationReplaceValues
)

// MutationOutcome reports whether the server applied the write, independently
// of any error returned by the client.
type MutationOutcome string

// Outcomes distinguish unsent requests, definitive replies, and writes without
// a definitive reply that must not be replayed.
const (
	MutationNotSent  MutationOutcome = "not_sent"
	MutationApplied  MutationOutcome = "applied"
	MutationRejected MutationOutcome = "rejected"
	MutationUnknown  MutationOutcome = "possibly_applied"
)

// MutationControl preserves binary values. Nil means absent; a non-nil empty
// value means an explicitly present zero-length control value.
type MutationControl struct {
	OID      string
	Critical bool
	Value    []byte
}

// MutationChange describes one attribute change in a modify request.
type MutationChange struct {
	Operation MutationChangeOperation
	Attribute Attribute
}

// MutationRequest supplies exactly one operation. Add uses Attributes, Modify
// uses Changes, Delete uses neither, and ModifyDN uses NewRDN, DeleteOldRDN,
// and optional NewSuperior. Input is copied before network I/O.
type MutationRequest struct {
	Operation    MutationOperation
	DN           string
	Attributes   []Attribute
	Changes      []MutationChange
	NewRDN       string
	DeleteOldRDN bool
	NewSuperior  string
	Controls     []MutationControl
}

// Snapshot validates and copies a request without I/O. Zero profile fields use
// finite defaults. Callers must not mutate input concurrently with this call.
// MaxAttributes independently caps add attributes, modify changes and controls;
// MaxValues caps total attribute values. MaxFrameBytes caps a conservative
// encoding budget: DN+64, each name+32, each value+16, each control OID+32,
// plus every value/control byte. Equality is accepted.
func (request MutationRequest) Snapshot(profile ReadProfile) (MutationRequest, error) {
	profile, err := ValidateReadProfile(profile)
	if err != nil {
		return MutationRequest{}, err
	}
	if _, err := prepareMutationWithMode(request, profile, false); err != nil {
		return MutationRequest{}, err
	}
	request.Attributes = slices.Clone(request.Attributes)
	for index := range request.Attributes {
		request.Attributes[index].Values = cloneMutationValues(request.Attributes[index].Values)
	}
	request.Changes = slices.Clone(request.Changes)
	for index := range request.Changes {
		request.Changes[index].Attribute.Values = cloneMutationValues(request.Changes[index].Attribute.Values)
	}
	request.Controls = slices.Clone(request.Controls)
	for index := range request.Controls {
		request.Controls[index].Value = slices.Clone(request.Controls[index].Value)
	}
	return request, nil
}

func cloneMutationValues(input [][]byte) [][]byte {
	if input == nil {
		return nil
	}
	output := make([][]byte, len(input))
	for index := range input {
		output[index] = slices.Clone(input[index])
	}
	return output
}

// MutationResult remains authoritative even if cancellation, revocation or
// cleanup subsequently returns an error. Never replay a possibly-applied write.
type MutationResult struct {
	Outcome    MutationOutcome
	ResultCode uint16
}

var (
	mutationAttributeName = regexp.MustCompile(`^([A-Za-z][A-Za-z0-9-]*|(0|[1-9][0-9]*)(\.(0|[1-9][0-9]*))+)(;[A-Za-z0-9-]+)*$`)
	mutationOID           = regexp.MustCompile(`^(0|[1-9][0-9]*)(\.(0|[1-9][0-9]*))+$`)
)

type mutationBudget struct {
	bytes, values int
}

func (budget *mutationBudget) take(n int) error {
	if n < 0 || n > budget.bytes {
		return ErrMutationCapacity
	}
	budget.bytes -= n
	return nil
}

const (
	mutationAttrOverhead     = 32
	mutationValueOverhead    = 16
	mutationDNOverhead       = 64
	mutationControlOverhead  = 32
	maxMutationAttrNameBytes = 256
	maxMutationDNBytes       = 4096
	maxMutationOIDBytes      = 128
)

func (budget *mutationBudget) attribute(attribute Attribute, requireValues, buildWire bool) ([]string, error) {
	if len(attribute.Name) > maxMutationAttrNameBytes || !mutationAttributeName.MatchString(attribute.Name) || requireValues && len(attribute.Values) == 0 {
		return nil, ErrInvalidMutation
	}
	if err := budget.take(len(attribute.Name) + mutationAttrOverhead); err != nil {
		return nil, err
	}
	if len(attribute.Values) > budget.values {
		return nil, ErrMutationCapacity
	}
	budget.values -= len(attribute.Values)
	var values []string
	if buildWire {
		values = make([]string, len(attribute.Values))
	}
	for index, value := range attribute.Values {
		if err := budget.take(mutationValueOverhead); err != nil {
			return nil, err
		}
		if err := budget.take(len(value)); err != nil {
			return nil, err
		}
		if values != nil {
			values[index] = string(value)
		}
	}
	return values, nil
}

type ownedMutationControl struct{ value MutationControl }

func (control ownedMutationControl) GetControlType() string { return control.value.OID }
func (control ownedMutationControl) String() string         { return "bounded mutation control" }
func (control ownedMutationControl) Encode() *ber.Packet {
	packet := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "control")
	packet.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, control.value.OID, "OID"))
	if control.value.Critical {
		packet.AppendChild(ber.NewBoolean(ber.ClassUniversal, ber.TypePrimitive, ber.TagBoolean, true, "critical"))
	}
	if control.value.Value != nil {
		packet.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, string(control.value.Value), "value"))
	}
	return packet
}

type preparedMutation struct {
	run               func(*ldapwire.Conn) error
	request, response ber.Tag
	name              string
	controls          map[string]struct{}
}

func prepareMutation(input MutationRequest, profile ReadProfile) (preparedMutation, error) {
	return prepareMutationWithMode(input, profile, true)
}

func prepareMutationWithMode(input MutationRequest, profile ReadProfile, buildWire bool) (preparedMutation, error) {
	var prepared preparedMutation
	if len(input.DN) == 0 || len(input.DN) > maxMutationDNBytes || !utf8.ValidString(input.DN) || strings.ContainsRune(input.DN, 0) {
		return prepared, ErrInvalidMutation
	}
	dn, parseErr := ldapwire.ParseDN(input.DN)
	if parseErr != nil || len(dn.RDNs) == 0 {
		return prepared, errors.Join(ErrInvalidMutation, parseErr)
	}
	if len(input.Controls) > profile.MaxAttributes || len(input.Attributes) > profile.MaxAttributes || len(input.Changes) > profile.MaxAttributes {
		return prepared, ErrMutationCapacity
	}
	budget := mutationBudget{bytes: profile.MaxFrameBytes, values: profile.MaxValues}
	if err := budget.take(len(input.DN) + mutationDNOverhead); err != nil {
		return prepared, err
	}
	var seenControls map[string]struct{}
	if len(input.Controls) > 0 || buildWire {
		seenControls = make(map[string]struct{}, len(input.Controls))
	}
	prepared.controls = seenControls
	controls, err := budget.prepareControls(input.Controls, seenControls, buildWire)
	if err != nil {
		return prepared, err
	}
	switch input.Operation {
	case MutationAdd:
		if hasModifyDNFields(input) {
			return prepared, ErrInvalidMutation
		}
		err = prepared.prepareAdd(input, controls, &budget, buildWire)
	case MutationModify:
		if hasModifyDNFields(input) {
			return prepared, ErrInvalidMutation
		}
		err = prepared.prepareModify(input, controls, &budget, buildWire)
	case MutationDelete:
		if len(input.Attributes) != 0 || len(input.Changes) != 0 || hasModifyDNFields(input) {
			return prepared, ErrInvalidMutation
		}
		if buildWire {
			request := ldapwire.NewDelRequest(input.DN, controls)
			prepared.request, prepared.response, prepared.name = ldapwire.ApplicationDelRequest, ldapwire.ApplicationDelResponse, "delete"
			prepared.run = func(connection *ldapwire.Conn) error { return connection.Del(request) }
		}
	case MutationModifyDN:
		err = prepared.prepareModifyDN(input, controls, &budget, buildWire)
	default:
		return prepared, ErrInvalidMutation
	}
	return prepared, err
}

func hasModifyDNFields(input MutationRequest) bool {
	return input.NewRDN != "" || input.NewSuperior != "" || input.DeleteOldRDN
}

func (prepared *preparedMutation) prepareModifyDN(input MutationRequest, controls []ldapwire.Control, budget *mutationBudget, buildWire bool) error {
	if len(input.Attributes) != 0 || len(input.Changes) != 0 {
		return ErrInvalidMutation
	}
	if err := validateMutationDNPart(input.NewRDN, true, budget); err != nil {
		return err
	}
	if input.NewSuperior != "" {
		if err := validateMutationDNPart(input.NewSuperior, false, budget); err != nil {
			return err
		}
	}
	if buildWire {
		request := ldapwire.NewModifyDNRequest(input.DN, input.NewRDN, input.DeleteOldRDN, input.NewSuperior)
		request.Controls = controls
		prepared.request, prepared.response, prepared.name = ldapwire.ApplicationModifyDNRequest, ldapwire.ApplicationModifyDNResponse, "modify_dn"
		prepared.run = func(connection *ldapwire.Conn) error { return connection.ModifyDN(request) }
	}
	return nil
}

func validateMutationDNPart(raw string, singleRDN bool, budget *mutationBudget) error {
	if len(raw) == 0 || len(raw) > maxMutationDNBytes || !utf8.ValidString(raw) || strings.ContainsRune(raw, 0) {
		return ErrInvalidMutation
	}
	parsed, err := ldapwire.ParseDN(raw)
	if err != nil || len(parsed.RDNs) == 0 || (singleRDN && len(parsed.RDNs) != 1) {
		return errors.Join(ErrInvalidMutation, err)
	}
	return budget.take(len(raw) + mutationDNOverhead)
}

func (budget *mutationBudget) prepareControls(input []MutationControl, seen map[string]struct{}, buildWire bool) ([]ldapwire.Control, error) {
	if len(input) == 0 {
		if buildWire {
			return []ldapwire.Control{}, nil
		}
		return nil, nil
	}
	if seen == nil {
		seen = make(map[string]struct{}, len(input))
	}
	var controls []ldapwire.Control
	if buildWire {
		controls = make([]ldapwire.Control, len(input))
	}
	for index, control := range input {
		if len(control.OID) > maxMutationOIDBytes || !mutationOID.MatchString(control.OID) || control.OID == ldapwire.ControlTypePaging {
			return nil, ErrInvalidMutation
		}
		if _, duplicate := seen[control.OID]; duplicate {
			return nil, ErrInvalidMutation
		}
		if err := budget.take(len(control.OID) + mutationControlOverhead); err != nil {
			return nil, err
		}
		if err := budget.take(len(control.Value)); err != nil {
			return nil, err
		}
		seen[control.OID] = struct{}{}
		if controls != nil {
			control.Value = slices.Clone(control.Value)
			controls[index] = ownedMutationControl{value: control}
		}
	}
	return controls, nil
}

func (prepared *preparedMutation) prepareAdd(input MutationRequest, controls []ldapwire.Control, budget *mutationBudget, buildWire bool) error {
	if len(input.Attributes) == 0 || len(input.Changes) != 0 {
		return ErrInvalidMutation
	}
	var request *ldapwire.AddRequest
	if buildWire {
		request = ldapwire.NewAddRequest(input.DN, controls)
	}
	seen := make(map[string]struct{}, len(input.Attributes))
	for _, attribute := range input.Attributes {
		name := lowerASCIIIfNeeded(attribute.Name)
		if _, duplicate := seen[name]; duplicate {
			return ErrInvalidMutation
		}
		seen[name] = struct{}{}
		values, err := budget.attribute(attribute, true, buildWire)
		if err != nil {
			return err
		}
		if request != nil {
			request.Attribute(attribute.Name, values)
		}
	}
	if request != nil {
		prepared.request, prepared.response, prepared.name = ldapwire.ApplicationAddRequest, ldapwire.ApplicationAddResponse, "add"
		prepared.run = func(connection *ldapwire.Conn) error { return connection.Add(request) }
	}
	return nil
}

func lowerASCIIIfNeeded(s string) string {
	for i := range len(s) {
		if s[i] >= 'A' && s[i] <= 'Z' {
			return strings.ToLower(s)
		}
	}
	return s
}

func (prepared *preparedMutation) prepareModify(input MutationRequest, controls []ldapwire.Control, budget *mutationBudget, buildWire bool) error {
	if len(input.Attributes) != 0 || len(input.Changes) == 0 {
		return ErrInvalidMutation
	}
	var request *ldapwire.ModifyRequest
	if buildWire {
		request = ldapwire.NewModifyRequest(input.DN, controls)
	}
	for _, change := range input.Changes {
		if change.Operation > MutationReplaceValues {
			return ErrInvalidMutation
		}
		values, err := budget.attribute(change.Attribute, change.Operation == MutationAddValues, buildWire)
		if err != nil {
			return err
		}
		if request != nil {
			request.Changes = append(request.Changes, ldapwire.Change{
				Operation:    uint(change.Operation),
				Modification: ldapwire.PartialAttribute{Type: change.Attribute.Name, Vals: values},
			})
		}
	}
	if request != nil {
		prepared.request, prepared.response, prepared.name = ldapwire.ApplicationModifyRequest, ldapwire.ApplicationModifyResponse, "modify"
		prepared.run = func(connection *ldapwire.Conn) error { return connection.Modify(request) }
	}
	return nil
}

// Mutate executes one explicitly enabled fixed-endpoint operation, never a
// replay or referral chase. The read profile also bounds mutation attributes,
// values, frames and total operation time. An error alone is not an outcome.
//
//nolint:nonamedreturns // Preserve the public declaration and let deferred hooks observe the final returned error.
func (client *Client) Mutate(ctx context.Context, request MutationRequest) (result MutationResult, resultErr error) {
	result.Outcome = MutationNotSent
	if client == nil {
		return result, ErrClosed
	}
	if !client.options.EnableMutations {
		return result, ErrMutationDisabled
	}
	if ctx == nil {
		return result, errors.New("LDAP operation context is nil")
	}
	if err := ctx.Err(); err != nil {
		return result, err //nolint:wrapcheck // Preserve the exact caller context error before tracing or dialing.
	}
	prepared, err := prepareMutation(request, client.options.ReadProfile)
	if err != nil {
		return result, err
	}
	ctx, observed := client.options.Hooks.StartOperation(ctx, "ldap_"+prepared.name)
	defer func() { observed(transport.ObserveError(resultErr)) }()
	ctx, finish, err := client.begin(ctx)
	if err != nil {
		return result, err
	}
	defer finish()
	started := time.Now()
	defer func() {
		client.options.Hooks.Completed(ctx, "ldap_"+prepared.name, started, transport.ObserveError(resultErr))
	}()
	if err := client.connect(ctx); err != nil {
		return result, err
	}
	return client.executeMutation(ctx, prepared, started)
}

func (client *Client) executeMutation(ctx context.Context, prepared preparedMutation, started time.Time) (MutationResult, error) {
	if client.mutation == nil || client.session == nil {
		return MutationResult{Outcome: MutationNotSent}, ErrClosed
	}
	client.mutation.Begin(prepared.request, prepared.response, prepared.controls)
	stop := conn.CloseOnCancel(ctx, client.raw)
	client.session.SetTimeout(0)
	event := client.exchangeEvent(prepared.name)
	work, trace := client.options.Hooks.StartAttempt(ctx, observe.ExchangeTrace, event)
	resultErr := prepared.run(client.session)
	stop()
	if client.readError != nil {
		if recorded := client.readError.Load(); recorded != nil {
			resultErr = errors.Join(resultErr, *recorded)
		}
	}
	resultErr = errors.Join(resultErr, work.Err())
	if resultErr != nil {
		client.closeFailedMutation(&resultErr)
	}
	sent, replied, code, cause := client.mutation.Finish()
	resultErr = errors.Join(resultErr, cause)
	if cause != nil {
		client.closeFailedMutation(&resultErr)
	}
	if errors.Is(resultErr, ErrMutationReferral) {
		resultErr = errors.Join(resultErr, ErrReferralRejected)
	}
	result, resultErr := client.mutationOutcome(sent, replied, code, resultErr)
	observedErr := transport.ObserveError(resultErr)
	trace(event.Address, replied, observedErr)
	client.options.Hooks.Exchanged(ctx, event, started, observedErr)
	return result, resultErr
}

func (client *Client) closeFailedMutation(resultErr *error) {
	// Close the physical socket before joining the dependency producer: a
	// received protocol error can race a still-blocked protected Write.
	if client.raw != nil {
		*resultErr = errors.Join(*resultErr, client.raw.Close())
	}
	*resultErr = errors.Join(*resultErr, client.disconnect())
}

func (client *Client) mutationOutcome(sent, replied bool, code uint16, resultErr error) (MutationResult, error) {
	result := MutationResult{Outcome: MutationNotSent}
	switch {
	case replied:
		result.ResultCode = code
		if code == 0 {
			result.Outcome = MutationApplied
		} else {
			result.Outcome = MutationRejected
		}
	case sent:
		result.Outcome = MutationUnknown
		resultErr = errors.Join(resultErr, ErrMutationOutcomeUnknown, client.disconnect())
	default:
		if resultErr == nil {
			resultErr = errors.Join(transport.ErrProxyProtocol, client.disconnect())
		}
	}
	return result, resultErr
}
