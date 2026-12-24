package adclient

import (
	"context"
	"errors"
	"time"

	"github.com/otuschhoff/adbind/ad/directory"
	adldap "github.com/otuschhoff/adbind/ad/ldap"
)

type (
	// MutationRequest describes one bounded add, modify, or delete.
	MutationRequest = adldap.MutationRequest
	// MutationResult reports the write outcome independently of any later error.
	MutationResult = adldap.MutationResult
	// MutationControl carries a critical control and its optional binary value.
	MutationControl = adldap.MutationControl
	// MutationChange describes an attribute change in a modify request.
	MutationChange = adldap.MutationChange
	// MutationOperation selects the LDAP write to perform.
	MutationOperation = adldap.MutationOperation
	// MutationChangeOperation selects how a modify request changes an attribute.
	MutationChangeOperation = adldap.MutationChangeOperation
	// MutationOutcome identifies what is known about application of the write.
	MutationOutcome = adldap.MutationOutcome
	// MutationAttribute carries the name and binary values of an attribute.
	MutationAttribute = adldap.Attribute
)

// Mutation operations, attribute changes, and outcomes match the LDAP owner.
const (
	MutationAdd           = adldap.MutationAdd
	MutationModify        = adldap.MutationModify
	MutationDelete        = adldap.MutationDelete
	MutationModifyDN      = adldap.MutationModifyDN
	MutationAddValues     = adldap.MutationAddValues
	MutationDeleteValues  = adldap.MutationDeleteValues
	MutationReplaceValues = adldap.MutationReplaceValues
	MutationNotSent       = adldap.MutationNotSent
	MutationApplied       = adldap.MutationApplied
	MutationRejected      = adldap.MutationRejected
	MutationUnknown       = adldap.MutationUnknown
)

// Mutation errors match the LDAP owner so callers can inspect them with errors.Is.
var (
	ErrMutationDisabled       = adldap.ErrMutationDisabled
	ErrInvalidMutation        = adldap.ErrInvalidMutation
	ErrMutationCapacity       = adldap.ErrMutationCapacity
	ErrMutationOutcomeUnknown = adldap.ErrMutationOutcomeUnknown
	ErrMutationReferral       = adldap.ErrMutationReferral
)

type mutationKey struct{}

func (client *Client) prepareMutation(ctx context.Context, request MutationRequest) (MutationRequest, EndpointProvenance, error) {
	var provenance EndpointProvenance
	if client == nil {
		return MutationRequest{}, provenance, ErrClosed
	}
	if endpoint, ok := client.PinnedEndpoint(); ok {
		provenance = EndpointProvenance{Source: EndpointExplicit, Endpoint: endpoint}
	}
	if !client.options.EnableMutations {
		return MutationRequest{}, provenance, ErrMutationDisabled
	}
	if ctx == nil {
		return MutationRequest{}, provenance, errNilOperationContext
	}
	if err := ctx.Err(); err != nil {
		return MutationRequest{}, provenance, err //nolint:wrapcheck // Preserve the caller's context error.
	}
	snapshot, err := request.Snapshot(client.options.ReadProfile)
	if err != nil {
		return MutationRequest{}, provenance, err //nolint:wrapcheck // Preserve the LDAP validation error.
	}
	return snapshot, provenance, nil
}

// Mutate requires explicit enablement, a pinned endpoint and a broker lease for
// every operation. It performs no discovery failover or mutation replay.
// Provenance identifies the actual selected socket. A known reply remains
// authoritative when final authorization/cancellation/cleanup reports an error.
//
//nolint:nonamedreturns // Preserve the facade declaration; deferred cleanup sets provenance and the final error.
func (client *Client) Mutate(ctx context.Context, request MutationRequest) (result MutationResult, provenance EndpointProvenance, resultErr error) {
	result.Outcome = MutationNotSent
	var err error
	request, provenance, err = client.prepareMutation(ctx, request)
	if err != nil {
		return result, provenance, err
	}
	if ctx == nil {
		return result, provenance, errNilOperationContext
	}
	var finish func(error) error
	defer func() {
		if finish != nil {
			resultErr = finish(resultErr)
		}
	}()
	ctx, observed := client.options.Hooks.StartOperation(ctx, "ad_mutation")
	defer func() { observed(resultErr) }()
	ctx = context.WithValue(ctx, mutationKey{}, true)
	ctx, finish, err = client.begin(ctx)
	if err != nil {
		return result, provenance, err
	}
	started := time.Now()
	defer func() { client.options.Hooks.Completed(ctx, "ad_mutation", started, resultErr) }()
	endpoint, err := client.pinnedCandidate(ctx)
	if err != nil {
		return result, provenance, err
	}
	defer func() { provenance = client.provenance(endpoint) }()
	if err := client.selectSession(ctx, endpoint); err != nil {
		return result, provenance, err
	}
	result, resultErr = client.session.Mutate(ctx, request)
	if resultErr != nil {
		client.pinnedFailure = errors.Join(ErrPinnedFailed, resultErr, client.dropSession(ctx))
		resultErr = client.pinnedFailure
	}
	return result, provenance, resultErr
}

// DirectoryMutator returns a [directory.Mutator] adapter backed by client.
//
//nolint:ireturn // Returns the directory.Mutator interface for composition with ad/directory write helpers.
func (client *Client) DirectoryMutator() directory.Mutator {
	return directoryMutatorAdapter{client: client}
}

type directoryMutatorAdapter struct {
	client *Client
}

func (a directoryMutatorAdapter) Mutate(ctx context.Context, req MutationRequest) (MutationResult, error) {
	result, _, err := a.client.Mutate(ctx, req)
	return result, err
}
