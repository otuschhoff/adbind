package dns

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/otuschhoff/adbind/ad/internal/dnswire"
)

func malformedName(err error) error {
	// A bad response name is malformed wire data, not invalid caller options.
	return fmt.Errorf("%w: invalid response name: %s", ErrMalformed, err.Error())
}

func answerData(message *dnsmessage.Message, query dnsmessage.Question) ([]dnsmessage.Resource, string, error) {
	records, aliases := dnswire.Answers(message, query.Name.String(), query.Type)
	var alias string
	for _, resource := range aliases {
		if body, ok := resource.Body.(*dnsmessage.CNAMEResource); ok {
			normalized, err := question(body.CNAME.String(), query.Type)
			if err != nil {
				return nil, "", malformedName(err)
			}

			if alias != "" && alias != normalized.Name.String() {
				return nil, "", ErrInconsistent
			}
			alias = normalized.Name.String()
		}
	}
	if alias != "" && len(records) > 0 && query.Type != dnsmessage.TypeCNAME {
		return nil, "", ErrInconsistent
	}
	return records, alias, nil
}

// Check even inline CNAME evidence and raw Query responses: an external
// terminal record must not bypass namespace confinement without another dial.
func namespaceAliases(policy dnswire.QueryPolicy, message *dnsmessage.Message, query dnsmessage.Question, limit int) error {
	seen := make(map[string]bool)
	for {
		if err := policy.CheckQuestion(query); err != nil {
			return fmt.Errorf("check response alias namespace: %w", err)
		}
		if seen[query.Name.String()] {
			return ErrInconsistent
		}
		seen[query.Name.String()] = true
		_, alias, err := answerData(message, query)
		if err != nil || alias == "" {
			return err
		}
		if len(seen) > limit {
			return ErrCapacity
		}
		query, err = question(alias, query.Type)
		if err != nil {
			return malformedName(err)
		}
	}
}

func (client *Client) lookup(current *operation, name string, kind dnsmessage.Type, remaining *int) ([]dnsmessage.Resource, string, error) {
	query, err := question(name, kind)
	if err != nil {
		return nil, "", err
	}
	visited := map[string]bool{query.Name.String(): true}
	for {
		name = query.Name.String()
		message, queryErr := client.query(current, query)
		if queryErr != nil {
			return nil, name, queryErr
		}
		records, aliasErr := followResponseAliases(message, &query, visited, remaining)
		if aliasErr != nil {
			return nil, "", aliasErr
		}
		if len(records) == 0 {
			continue
		}
		if policyErr := checkTerminalPolicy(current, message, query); policyErr != nil {
			return nil, "", policyErr
		}
		return records, query.Name.String(), nil
	}
}

// followResponseAliases advances query through aliases in this answer. If the
// terminal records are not inline, query is ready for the next wire question.
func followResponseAliases(
	message *dnsmessage.Message,
	query *dnsmessage.Question,
	visited map[string]bool,
	remaining *int,
) ([]dnsmessage.Resource, error) {
	for {
		records, alias, err := answerData(message, *query)
		if err != nil || len(records) > 0 || alias == "" {
			return records, err
		}
		if visited[alias] {
			return nil, ErrInconsistent
		}
		if *remaining == 0 {
			return nil, ErrCapacity
		}
		*remaining--
		visited[alias] = true
		*query, err = question(alias, query.Type)
		if err != nil {
			return nil, err
		}
	}
}

func checkTerminalPolicy(current *operation, message *dnsmessage.Message, query dnsmessage.Question) error {
	policy, owned := dnswire.Policy(current.ctx)
	if !owned || policy.Recursive(message, query) {
		return nil
	}
	err := fmt.Errorf("%w: terminal alias data lacks recursive capability", ErrUnavailable)
	if policy.Failed != nil && len(current.meta.Answers) > 0 {
		policy.Failed(current.meta.Answers[len(current.meta.Answers)-1].Server, err)
	}
	return err
}

func hostPolicyFailure(err error) bool {
	return errors.Is(err, context.Canceled) ||
		errors.Is(err, ErrClosed) ||
		errors.Is(err, ErrTopologyChanged) ||
		errors.Is(err, ErrCapacity) ||
		errors.Is(err, dnswire.ErrNamespaceScope)
}

func familyEvidence(err error) error {
	if errors.Is(err, ErrNoData) || errors.Is(err, ErrNotFound) {
		return negativeEvidence{err}
	}
	return err
}

// LookupHost defaults to accepting validated addresses from either family when
// the other fails, retaining that failure in Metadata.Issues. HostPolicies can
// require complete family outcomes by error category and select IPv6 first.
// Lifecycle, namespace and capacity failures still reject the whole result.
// One pool, deadline and alias budget cover the whole operation.
func (client *Client) LookupHost(ctx context.Context, name string) (HostResult, error) {
	var result HostResult
	err := client.runLookup(ctx, name, "lookup_host", dnsmessage.TypeA, 0, func(current *operation, name string) error {
		value, err := client.lookupHost(current, name)
		result = value
		return err
	})
	if err != nil {
		return HostResult{}, err
	}
	return result, nil
}

// LookupSRV preserves wire priority/weight/port and does not resolve targets.
func (client *Client) LookupSRV(ctx context.Context, name string) (SRVResult, error) {
	var result SRVResult
	err := client.runLookup(ctx, name, "lookup_srv", dnsmessage.TypeSRV, dnsmessage.TypeSRV, func(current *operation, name string) error {
		value, err := client.lookupSRV(current, name)
		result = value
		return err
	})
	if err != nil {
		return SRVResult{}, err
	}
	return result, nil
}

func (client *Client) runLookup(
	ctx context.Context,
	name, stage string,
	admissionKind, finishKind dnsmessage.Type,
	lookup func(*operation, string) error,
) error {
	if client == nil {
		return ErrClosed
	}
	ctx, observed := client.options.Hooks.StartOperation(ctx, "dns_"+stage)
	var err error
	defer func() { observed(err) }()
	initial, current, err := client.startLookup(ctx, name, admissionKind, stage)
	if err != nil {
		return err
	}
	started := time.Now()
	// Complete and finish before returning the final error to the caller
	// and to the outer operation observer.
	func() {
		defer func() {
			err = client.complete(current, err)
			client.finish(current, stage, finishKind, started, err)
		}()
		err = lookup(current, initial.Name.String())
	}()
	return err
}

func (client *Client) lookupHost(current *operation, name string) (HostResult, error) {
	remaining := client.options.MaxAliases
	firstKind, secondKind := dnsmessage.TypeA, dnsmessage.TypeAAAA
	if current.hostPolicy.Preference == PreferIPv6 {
		firstKind, secondKind = secondKind, firstKind
	}
	current.hostKind = firstKind
	current.hostFailures = make(map[*endpoint]uint64, len(current.plan))
	first, canonicalFirst, errFirst := client.lookup(current, name, firstKind, &remaining)
	if hostPolicyFailure(errFirst) {
		return HostResult{}, errFirst
	}
	if errFirst == nil && len(first) > 0 {
		current.hostAnswers = make(map[netip.AddrPort]bool, len(current.used))
		for endpoint := range current.used {
			current.hostAnswers[endpoint.server] = true
		}
	}
	second, canonicalSecond, errSecond := client.lookup(current, name, secondKind, &remaining)
	if hostPolicyFailure(errSecond) {
		return HostResult{}, errSecond
	}
	if errFirst != nil && errSecond != nil {
		return HostResult{}, failedHostFamilies(canonicalFirst, canonicalSecond, errFirst, errSecond)
	}
	canonical := canonicalFirst
	switch {
	case errFirst != nil:
		canonical = canonicalSecond
		if partialErr := retainPartialFamily(current, firstKind, errFirst); partialErr != nil {
			return HostResult{}, partialErr
		}
	case errSecond != nil:
		if partialErr := retainPartialFamily(current, secondKind, errSecond); partialErr != nil {
			return HostResult{}, partialErr
		}
	case canonicalFirst != canonicalSecond:
		return HostResult{}, familyConflict()
	}
	addresses, err := hostAddresses(append(first, second...), client.options.MaxAddresses)
	if err != nil {
		return HostResult{}, err
	}
	return HostResult{Addresses: addresses, Canonical: canonical, Metadata: current.meta}, nil
}

func failedHostFamilies(first, second string, firstErr, secondErr error) error {
	firstNotFound, secondNotFound := errors.Is(firstErr, ErrNotFound), errors.Is(secondErr, ErrNotFound)
	firstNegative := errors.Is(firstErr, ErrNoData) || firstNotFound
	secondNegative := errors.Is(secondErr, ErrNoData) || secondNotFound
	if !firstNegative || !secondNegative {
		return errors.Join(familyEvidence(firstErr), familyEvidence(secondErr))
	}
	if firstNotFound != secondNotFound || first != second {
		return familyConflict(firstErr, secondErr)
	}
	return errors.Join(firstErr, secondErr)
}

func retainPartialFamily(current *operation, kind dnsmessage.Type, cause error) error {
	if current.hostPolicy.rejects(cause) {
		if errors.Is(cause, ErrNotFound) {
			return familyConflict(cause)
		}
		return cause
	}
	// Query issues retain endpoint evidence; also retain errors from alias
	// processing, which may occur after a successful wire question.
	current.meta.Issues = append(current.meta.Issues, Failure{Stage: "partial_family", Kind: kind, Cause: familyEvidence(cause)})
	return nil
}

func hostAddresses(records []dnsmessage.Resource, limit int) ([]netip.Addr, error) {
	const mapDedupThreshold = 8
	addresses := make([]netip.Addr, 0, min(len(records), limit))
	var seen map[netip.Addr]struct{}
	if len(records) > mapDedupThreshold {
		seen = make(map[netip.Addr]struct{}, min(len(records), limit))
	}
	for _, record := range records {
		var address netip.Addr
		switch body := record.Body.(type) {
		case *dnsmessage.AResource:
			address = netip.AddrFrom4(body.A)
		case *dnsmessage.AAAAResource:
			address = netip.AddrFrom16(body.AAAA)
		default:
			return nil, ErrMalformed
		}
		if seen != nil {
			if _, dup := seen[address]; dup {
				continue
			}
			seen[address] = struct{}{}
			addresses = append(addresses, address)
		} else if !slices.Contains(addresses, address) {
			addresses = append(addresses, address)
		}
		if len(addresses) > limit {
			return nil, ErrCapacity
		}
	}
	return addresses, nil
}

func (client *Client) lookupSRV(current *operation, name string) (SRVResult, error) {
	remaining := client.options.MaxAliases
	records, canonical, err := client.lookup(current, name, dnsmessage.TypeSRV, &remaining)
	if err != nil {
		return SRVResult{}, err
	}
	result := SRVResult{Records: make([]*net.SRV, 0, len(records))}
	disabled := false
	for _, record := range records {
		body, ok := record.Body.(*dnsmessage.SRVResource)
		if !ok {
			return SRVResult{}, ErrMalformed
		}
		if body.Target.String() == "." {
			disabled = true
		} else if _, err := question(body.Target.String(), dnsmessage.TypeA); err != nil {
			return SRVResult{}, malformedName(err)
		}
		result.Records = append(result.Records, &net.SRV{Target: body.Target.String(), Port: body.Port, Priority: body.Priority, Weight: body.Weight})
	}
	if disabled {
		if len(result.Records) != 1 {
			return SRVResult{}, ErrInconsistent
		}
		return SRVResult{}, &Failure{Stage: "service_disabled", Kind: dnsmessage.TypeSRV, Cause: ErrNoData}
	}
	result.Canonical, result.Metadata = canonical, current.meta
	return result, nil
}
