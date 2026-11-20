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
	return fmt.Errorf("%w: invalid response name: %v", ErrMalformed, err)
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
			return err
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
		message, err := client.query(current, query)
		if err != nil {
			return nil, name, err
		}
		for {
			records, alias, err := answerData(message, query)
			if err != nil {
				return nil, "", err
			}
			if len(records) > 0 {
				if policy, owned := dnswire.Policy(current.ctx); owned && !policy.Recursive(message, query) {
					err := fmt.Errorf("%w: terminal alias data lacks recursive capability", ErrUnavailable)
					if policy.Failed != nil && len(current.meta.Answers) > 0 {
						policy.Failed(current.meta.Answers[len(current.meta.Answers)-1].Server, err)
					}
					return nil, "", err
				}
				return records, query.Name.String(), nil
			}
			if alias == "" {
				break
			}
			if visited[alias] {
				return nil, "", ErrInconsistent
			}
			if *remaining == 0 {
				return nil, "", ErrCapacity
			}
			*remaining--
			visited[alias] = true
			query, err = question(alias, kind)
			if err != nil {
				return nil, "", err
			}
		}
	}
}

func hostPolicyFailure(err error) bool {
	for _, guard := range []error{context.Canceled, ErrClosed, ErrTopologyChanged, ErrCapacity, dnswire.ErrNamespaceScope} {
		if errors.Is(err, guard) {
			return true
		}
	}
	return false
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
func (client *Client) LookupHost(ctx context.Context, name string) (result HostResult, err error) {
	ctx, observed := client.options.Hooks.StartOperation(ctx, "dns_lookup_host")
	defer func() { observed(err) }()
	initial, current, err := client.startLookup(ctx, name, dnsmessage.TypeA, "lookup_host")
	if err != nil {
		return HostResult{}, err
	}
	started := time.Now()
	defer func() {
		err = client.complete(current, err)
		if err != nil {
			result = HostResult{}
		}
		client.finish(current, "lookup_host", 0, started, err)
	}()
	remaining := client.options.MaxAliases
	firstKind, secondKind := dnsmessage.TypeA, dnsmessage.TypeAAAA
	if current.hostPolicy.Preference == PreferIPv6 {
		firstKind, secondKind = secondKind, firstKind
	}
	current.hostKind = firstKind
	current.hostFailures = make(map[*endpoint]uint64)
	first, canonicalFirst, errFirst := client.lookup(current, initial.Name.String(), firstKind, &remaining)
	if hostPolicyFailure(errFirst) {
		return HostResult{}, errFirst
	}
	if errFirst == nil && len(first) > 0 {
		current.hostAnswers = make(map[netip.AddrPort]bool)
		for endpoint := range current.used {
			current.hostAnswers[endpoint.server] = true
		}
	}
	second, canonicalSecond, errSecond := client.lookup(current, initial.Name.String(), secondKind, &remaining)
	if hostPolicyFailure(errSecond) {
		return HostResult{}, errSecond
	}
	canonical := canonicalFirst
	if errFirst != nil && errSecond != nil {
		if !errors.Is(errFirst, ErrNoData) && !errors.Is(errFirst, ErrNotFound) ||
			!errors.Is(errSecond, ErrNoData) && !errors.Is(errSecond, ErrNotFound) {
			return HostResult{}, errors.Join(familyEvidence(errFirst), familyEvidence(errSecond))
		}
		if errors.Is(errFirst, ErrNotFound) != errors.Is(errSecond, ErrNotFound) || canonicalFirst != canonicalSecond {
			return HostResult{}, familyConflict(errFirst, errSecond)
		}
		return HostResult{}, errors.Join(errFirst, errSecond)
	}
	if errFirst != nil || errSecond != nil {
		// Query issues retain endpoint evidence; also retain errors from alias
		// processing, which may occur after a successful wire question.
		kind, cause := secondKind, errSecond
		if errFirst != nil {
			kind, cause, canonical = firstKind, errFirst, canonicalSecond
		}
		if current.hostPolicy.rejects(cause) {
			if errors.Is(cause, ErrNotFound) {
				return HostResult{}, familyConflict(cause)
			}
			return HostResult{}, cause
		}
		current.meta.Issues = append(current.meta.Issues, Failure{Stage: "partial_family", Kind: kind, Cause: familyEvidence(cause)})
	} else if canonicalFirst != canonicalSecond {
		return HostResult{}, familyConflict()
	}
	var addresses []netip.Addr
	for _, record := range append(first, second...) {
		var address netip.Addr
		switch body := record.Body.(type) {
		case *dnsmessage.AResource:
			address = netip.AddrFrom4(body.A)
		case *dnsmessage.AAAAResource:
			address = netip.AddrFrom16(body.AAAA)
		default:
			return HostResult{}, ErrMalformed
		}
		if !slices.Contains(addresses, address) {
			addresses = append(addresses, address)
		}
		if len(addresses) > client.options.MaxAddresses {
			return HostResult{}, ErrCapacity
		}
	}
	return HostResult{Addresses: addresses, Canonical: canonical, Metadata: current.meta}, nil
}

// LookupSRV preserves wire priority/weight/port and does not resolve targets.
func (client *Client) LookupSRV(ctx context.Context, name string) (result SRVResult, err error) {
	ctx, observed := client.options.Hooks.StartOperation(ctx, "dns_lookup_srv")
	defer func() { observed(err) }()
	initial, current, err := client.startLookup(ctx, name, dnsmessage.TypeSRV, "lookup_srv")
	if err != nil {
		return SRVResult{}, err
	}
	started := time.Now()
	defer func() {
		err = client.complete(current, err)
		if err != nil {
			result = SRVResult{}
		}
		client.finish(current, "lookup_srv", dnsmessage.TypeSRV, started, err)
	}()
	remaining := client.options.MaxAliases
	records, canonical, err := client.lookup(current, initial.Name.String(), dnsmessage.TypeSRV, &remaining)
	if err != nil {
		return SRVResult{}, err
	}
	result.Records = make([]*net.SRV, 0, len(records))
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
