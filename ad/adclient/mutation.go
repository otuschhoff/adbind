package adclient

import (
	"context"
	"errors"
	"fmt"
	"time"

	adldap "github.com/otuschhoff/adbind/ad/ldap"
)

type (
	MutationRequest         = adldap.MutationRequest
	MutationResult          = adldap.MutationResult
	MutationControl         = adldap.MutationControl
	MutationChange          = adldap.MutationChange
	MutationOperation       = adldap.MutationOperation
	MutationChangeOperation = adldap.MutationChangeOperation
	MutationOutcome         = adldap.MutationOutcome
	MutationAttribute       = adldap.Attribute
)

const (
	MutationAdd           = adldap.MutationAdd
	MutationModify        = adldap.MutationModify
	MutationDelete        = adldap.MutationDelete
	MutationAddValues     = adldap.MutationAddValues
	MutationDeleteValues  = adldap.MutationDeleteValues
	MutationReplaceValues = adldap.MutationReplaceValues
	MutationNotSent       = adldap.MutationNotSent
	MutationApplied       = adldap.MutationApplied
	MutationRejected      = adldap.MutationRejected
	MutationUnknown       = adldap.MutationUnknown
)

var (
	ErrMutationDisabled       = adldap.ErrMutationDisabled
	ErrInvalidMutation        = adldap.ErrInvalidMutation
	ErrMutationCapacity       = adldap.ErrMutationCapacity
	ErrMutationOutcomeUnknown = adldap.ErrMutationOutcomeUnknown
	ErrMutationReferral       = adldap.ErrMutationReferral
)

type mutationKey struct{}

// Mutate requires explicit enablement, a pinned endpoint and a broker lease for
// every operation. It performs no discovery failover or mutation replay.
// Provenance identifies the actual selected socket. A known reply remains
// authoritative when final authorization/cancellation/cleanup reports an error.
func (client *Client) Mutate(ctx context.Context, request MutationRequest) (result MutationResult, provenance EndpointProvenance, resultErr error) {
	result.Outcome = MutationNotSent
	if endpoint, ok := client.PinnedEndpoint(); ok {
		provenance = EndpointProvenance{Source: EndpointExplicit, Endpoint: endpoint}
	}
	if !client.options.EnableMutations {
		return result, provenance, ErrMutationDisabled
	}
	if ctx == nil {
		return result, provenance, fmt.Errorf("AD operation context is nil")
	}
	if err := ctx.Err(); err != nil {
		return result, provenance, err
	}
	ctx, cancel := context.WithTimeout(ctx, client.options.ReadProfile.OperationTimeout)
	defer cancel()
	var err error
	request, err = request.Snapshot(client.options.ReadProfile)
	if err != nil {
		return result, provenance, err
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
