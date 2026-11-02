package dns

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"time"

	"github.com/otuschhoff/adbind/ad/internal/dnswire"
	"golang.org/x/net/dns/dnsmessage"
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

// LookupHost completes both families without partial success. One pool,
// deadline and alias budget cover the whole operation, not each wire question.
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
	a, canonicalA, errA := client.lookup(current, initial.Name.String(), dnsmessage.TypeA, &remaining)
	if errA != nil && !errors.Is(errA, ErrNoData) && !errors.Is(errA, ErrNotFound) {
		return HostResult{}, errA
	}
	aaaa, canonicalAAAA, errAAAA := client.lookup(current, initial.Name.String(), dnsmessage.TypeAAAA, &remaining)
	if errAAAA != nil && !errors.Is(errAAAA, ErrNoData) && !errors.Is(errAAAA, ErrNotFound) {
		return HostResult{}, errAAAA
	}
	if errA != nil && errAAAA != nil {
		if errors.Is(errA, ErrNotFound) != errors.Is(errAAAA, ErrNotFound) || canonicalA != canonicalAAAA {
			return HostResult{}, familyConflict(errA, errAAAA)
		}
		return HostResult{}, errors.Join(errA, errAAAA)
	}
	if errors.Is(errA, ErrNotFound) || errors.Is(errAAAA, ErrNotFound) || canonicalA != canonicalAAAA {
		return HostResult{}, familyConflict(errA, errAAAA)
	}
	var addresses []netip.Addr
	for _, record := range append(a, aaaa...) {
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
	return HostResult{Addresses: addresses, Canonical: canonicalA, Metadata: current.meta}, nil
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
