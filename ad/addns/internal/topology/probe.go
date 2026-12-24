package topology

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/otuschhoff/adbind/ad/dns"
	"github.com/otuschhoff/adbind/ad/internal/dnswire"
	"github.com/otuschhoff/adbind/ad/observe"
)

type candidate struct {
	host      host
	address   netip.AddrPort
	qualified bool
}

type probeResult struct {
	candidate
	at  time.Time
	err error
}

func (owner *Owner) probe(ctx context.Context, hosts map[string]host, qualified map[netip.AddrPort]Server, hints *dnswire.TTLHints) []probeResult {
	selected := owner.selectProbeCandidates(hosts, qualified)
	jobs := make(chan candidate, len(selected))
	results := make(chan probeResult, len(selected))
	for _, current := range selected {
		jobs <- current
	}
	close(jobs)
	var workers sync.WaitGroup
	for range min(owner.options.ConcurrentProbes, len(selected)) {
		workers.Go(func() {
			for current := range jobs {
				if ctx.Err() != nil {
					results <- probeResult{candidate: current, err: ctx.Err()}
					continue
				}
				err := owner.qualify(dnswire.WithControl(ctx, owner.budget, hints), current.address)
				results <- probeResult{candidate: current, at: owner.options.Now(), err: err}
			}
		})
	}
	workers.Wait()
	close(results)
	outcomes := make([]probeResult, 0, len(selected))
	for result := range results {
		outcomes = append(outcomes, result)
	}
	return outcomes
}

func (owner *Owner) selectProbeCandidates(hosts map[string]host, qualified map[netip.AddrPort]Server) []candidate {
	known, unverified := owner.probeCandidates(hosts, qualified)
	limit := owner.options.DNS.MaxServers
	// Reserve one slot for rotating unverified addresses even when a healthy
	// preferred pool fills the selection limit.
	if len(unverified) > 0 && len(known) >= limit {
		known = known[:limit-1]
	}
	selected := slices.Clone(known[:min(len(known), limit)])
	if len(unverified) == 0 {
		return selected
	}
	start := owner.cursor % len(unverified)
	count := min(limit-len(selected), len(unverified))
	for offset := range count {
		selected = append(selected, unverified[(start+offset)%len(unverified)])
	}
	owner.cursor = (start + count) % len(unverified)
	return selected
}

func (owner *Owner) probeCandidates(hosts map[string]host, qualified map[netip.AddrPort]Server) ([]candidate, []candidate) {
	ordered := make([]host, 0, len(hosts))
	for _, entry := range hosts {
		ordered = append(ordered, entry)
	}
	slices.SortFunc(ordered, compareProbeHosts)

	var known, unverified []candidate
	seen := make(map[netip.AddrPort]bool)
	const defaultDNSPort = 53
	for _, entry := range ordered {
		for _, ip := range owner.orderedProbeAddresses(entry.addresses) {
			address := netip.AddrPortFrom(ip, defaultDNSPort)
			if seen[address] {
				continue
			}
			seen[address] = true
			server, exists := qualified[address]
			current := candidate{
				host: entry, address: address, qualified: exists && owner.options.Now().Before(server.Expires),
			}
			if current.qualified {
				known = append(known, current)
			} else {
				unverified = append(unverified, current)
			}
		}
	}
	return known, unverified
}

func compareProbeHosts(a, b host) int {
	if a.local && !b.local {
		return -1
	}
	if b.local && !a.local {
		return 1
	}
	if a.ns && !b.ns {
		return -1
	}
	if b.ns && !a.ns {
		return 1
	}
	return strings.Compare(a.name, b.name)
}

func (owner *Owner) orderedProbeAddresses(input []netip.Addr) []netip.Addr {
	addresses := slices.Clone(input)
	preferIPv6 := owner.options.DNS.HostPolicies.Bootstrap.Preference == dns.PreferIPv6
	slices.SortFunc(addresses, func(a, b netip.Addr) int {
		if preferIPv6 && a.Is6() != b.Is6() {
			if a.Is6() {
				return -1
			}
			return 1
		}
		return a.Compare(b)
	})
	return addresses
}

func (owner *Owner) startProbeSummary(
	ctx context.Context,
	name string,
	kind dnsmessage.Type,
	purpose dns.SummaryPurpose,
) (context.Context, *dns.SummaryEvent, func(*dnsmessage.Message, error)) {
	hook := owner.options.DNS.Summary
	if hook == nil {
		return ctx, nil, func(*dnsmessage.Message, error) {}
	}
	started := time.Now()
	counts := &dnswire.AttemptCounts{}
	ctx = dnswire.WithAttemptCounts(ctx, counts)
	summary := &dns.SummaryEvent{
		Scope: observe.ScopeFromContext(ctx), LookupID: dnswire.ObservationID(), QuestionID: dnswire.ObservationID(),
		Operation: "probe", Purpose: purpose, Name: name + ".", Type: kind,
	}
	return ctx, summary, func(message *dnsmessage.Message, err error) {
		summary.ServersQueried, summary.Attempts = counts.Snapshot()
		summary.Duration = time.Since(started)
		summary.Outcome = probeSummaryOutcome(message, summary.Name, kind, err)
		hook(*summary)
	}
}

func (owner *Owner) exchange(
	ctx context.Context,
	address netip.AddrPort,
	name string,
	kind dnsmessage.Type,
	purpose dns.SummaryPurpose,
) (*dnsmessage.Message, error) {
	var message *dnsmessage.Message
	var err error
	ctx = dns.WithPurpose(ctx, purpose)
	ctx, observed := owner.options.DNS.Hooks.StartOperation(ctx, "dns_"+string(purpose))
	defer func() { observed(err) }()
	ctx = dnswire.WithHooks(ctx, owner.options.DNS.Hooks)
	ctx, summary, finishSummary := owner.startProbeSummary(ctx, name, kind, purpose)
	defer func() { finishSummary(message, err) }()
	release, err := owner.budget.Acquire(ctx)
	if err != nil {
		return nil, fmt.Errorf("acquire dns probe budget: %w", err)
	}
	defer release()
	started := owner.options.Now()
	owner.mu.Lock()
	owner.state.LastAttempts++
	generation := owner.generation
	owner.mu.Unlock()
	defer func() {
		if hook := owner.options.DNS.Observe; hook != nil {
			hook(dns.Event{
				Stage: "probe_attempt", Kind: kind, Server: address,
				Generation: generation, Duration: owner.options.Now().Sub(started), Err: err,
			})
		}
	}()
	attempt, cancel := context.WithTimeout(ctx, owner.options.DNS.AttemptTimeout)
	defer cancel()
	questionName, err := dnsmessage.NewName(name + ".")
	if err != nil {
		err = errors.Join(dns.ErrInvalidOptions, err)
		return nil, err
	}
	wireStarted := time.Now()
	message, peer, err := dnswire.ExchangeWithPeer(attempt, address.String(),
		dnsmessage.Question{Name: questionName, Type: kind, Class: dnsmessage.ClassINET},
		dnswire.Dial(owner.options.DNS.DialContext),
		dnswire.Limits{MessageBytes: owner.options.DNS.MaxMessageBytes, Records: owner.options.DNS.MaxRecords})
	if err != nil {
		return message, fmt.Errorf("exchange dns probe: %w", err)
	}
	if summary != nil {
		summary.Winner = dns.SummaryResponse{
			Server: address, Address: peer.Address,
			Transport: peer.Transport, RCode: message.RCode,
		}
		summary.Responses = []dns.SummaryResponse{summary.Winner}
	}
	owner.options.DNS.Hooks.Exchanged(ctx, observe.ExchangeEvent{
		Protocol: "dns", Request: kind.String(),
		Server: address.String(), Address: peer.Address, Transport: peer.Transport,
	}, wireStarted, nil)
	return message, nil
}

func probeSummaryOutcome(message *dnsmessage.Message, name string, kind dnsmessage.Type, err error) dns.SummaryOutcome {
	switch {
	case errors.Is(err, context.Canceled):
		return dns.SummaryCanceled
	case errors.Is(err, context.DeadlineExceeded):
		return dns.SummaryDeadline
	case err != nil:
		return dns.SummaryFailed
	case message.RCode == dnsmessage.RCodeNameError:
		return dns.SummaryNotFound
	case message.RCode != dnsmessage.RCodeSuccess:
		return dns.SummaryFailed
	}
	records, aliases := dnswire.Answers(message, name, kind)
	if len(records) == 0 && len(aliases) == 0 {
		return dns.SummaryNoData
	}
	return dns.SummaryAnswered
}

func (owner *Owner) qualify(ctx context.Context, address netip.AddrPort) error {
	started := owner.options.Now()
	var err error
	defer func() {
		if hook := owner.options.DNS.Observe; hook != nil {
			owner.mu.Lock()
			generation := owner.generation
			owner.mu.Unlock()
			hook(dns.Event{
				Stage: "qualification", Kind: dnsmessage.TypeA, Server: address,
				Generation: generation, Duration: owner.options.Now().Sub(started), Err: err,
			})
		}
	}()
	err = owner.proveQualification(ctx, address)
	return err
}

func (owner *Owner) proveQualification(ctx context.Context, address netip.AddrPort) error {
	namespace, err := owner.exchange(ctx, address, owner.options.Domain, dnsmessage.TypeSOA, dns.PurposeQualification)
	if err != nil {
		return err
	}
	if proofErr := namespaceEvidence(namespace, owner.options.Domain); proofErr != nil {
		return proofErr
	}
	if owner.options.SkipRecursionProbe {
		return nil
	}
	label, err := owner.options.Label()
	if err != nil {
		return err
	}
	if len(label) == 0 || len(label) > 24 || !validHost(label) || strings.Contains(label, ".") {
		return fmt.Errorf("%w: invalid generated recursion label", dns.ErrInvalidOptions)
	}
	name := label + "." + owner.options.RecursionProbeZone
	kind := dnsmessage.TypeA
	if owner.options.DNS.HostPolicies.Recursion.Preference == dns.PreferIPv6 {
		kind = dnsmessage.TypeAAAA
	}
	response, err := owner.exchange(ctx, address, name, kind, dns.PurposeRecursion)
	if err != nil {
		return err
	}
	return RecursionEvidence(response, name, kind)
}

func namespaceEvidence(response *dnsmessage.Message, name string) error {
	if response.RCode != dnsmessage.RCodeSuccess {
		return fmt.Errorf("%w: candidate did not prove AD namespace DNS service", dns.ErrUnavailable)
	}
	var proved, alias bool
	for i := range response.Answers {
		record := &response.Answers[i]
		switch {
		case matchesProbeAnswer(&record.Header, name, dnsmessage.TypeCNAME):
			alias = true
		case matchesProbeAnswer(&record.Header, name, dnsmessage.TypeSOA):
			if _, ok := record.Body.(*dnsmessage.SOAResource); ok {
				proved = true
			}
		}
		if alias && proved {
			return dns.ErrInconsistent
		}
	}
	if !proved {
		return fmt.Errorf("%w: candidate did not prove AD namespace DNS service", dns.ErrUnavailable)
	}
	return nil
}

func matchesProbeAnswer(header *dnsmessage.ResourceHeader, name string, kind dnsmessage.Type) bool {
	return header.Class == dnsmessage.ClassINET && header.Type == kind && normalize(header.Name.String()) == name
}

// RecursionEvidence validates the same bounded probe contract for candidate
// qualification and supplementary diagnostics. It never mutates owner state.
func RecursionEvidence(response *dnsmessage.Message, name string, kind dnsmessage.Type) error {
	if kind != dnsmessage.TypeA && kind != dnsmessage.TypeAAAA {
		return dns.ErrInvalidOptions
	}
	if response == nil {
		return dns.ErrMalformed
	}
	if response.Authoritative || !response.RecursionAvailable {
		return fmt.Errorf("%w: candidate did not prove recursive service", dns.ErrUnavailable)
	}
	if response.RCode == dnsmessage.RCodeSuccess {
		if found, err := recursionAnswerEvidence(response.Answers, name, kind); found {
			return err
		}
	} else if response.RCode != dnsmessage.RCodeNameError {
		return fmt.Errorf("%w: recursive response code %d", dns.ErrUnavailable, response.RCode)
	}
	return recursionNegativeEvidence(response, name, kind)
}

func recursionAnswerEvidence(answers []dnsmessage.Resource, name string, kind dnsmessage.Type) (bool, error) {
	alias := false
	for i := range answers {
		if matchesProbeAnswer(&answers[i].Header, name, dnsmessage.TypeCNAME) {
			alias = true
			break
		}
	}
	for i := range answers {
		record := &answers[i]
		if !matchesProbeAnswer(&record.Header, name, kind) {
			continue
		}
		// The first matching address record decides the positive proof.
		address := recursionAnswerAddress(record.Body, kind).Unmap()
		switch {
		case !address.IsValid():
			return true, dns.ErrMalformed
		case alias:
			return true, dns.ErrInconsistent
		case address.IsUnspecified(), address.IsMulticast():
			return true, dns.ErrMalformed
		default:
			return true, nil
		}
	}
	return false, nil
}

func recursionAnswerAddress(body dnsmessage.ResourceBody, kind dnsmessage.Type) netip.Addr {
	switch body := body.(type) {
	case *dnsmessage.AResource:
		if kind == dnsmessage.TypeA {
			return netip.AddrFrom4(body.A)
		}
	case *dnsmessage.AAAAResource:
		if kind == dnsmessage.TypeAAAA {
			return netip.AddrFrom16(body.AAAA)
		}
	}
	return netip.Addr{}
}

func recursionNegativeEvidence(response *dnsmessage.Message, name string, kind dnsmessage.Type) error {
	// Alias-only probes are not proof of recursion for the terminal namespace.
	for i := range response.Answers {
		record := &response.Answers[i]
		if record.Header.Type == dnsmessage.TypeCNAME {
			return dns.ErrMalformed
		}
		if matchesProbeAnswer(&record.Header, name, kind) {
			return dns.ErrInconsistent
		}
	}
	for i := range response.Authorities {
		record := &response.Authorities[i]
		zone := normalize(record.Header.Name.String())
		if record.Header.Class == dnsmessage.ClassINET && record.Header.Type == dnsmessage.TypeSOA &&
			(zone == "" || name == zone || strings.HasSuffix(name, "."+zone)) {
			if _, ok := record.Body.(*dnsmessage.SOAResource); ok {
				return nil
			}
		}
	}
	return fmt.Errorf("%w: recursion probe lacks relevant SOA-backed evidence", dns.ErrMalformed)
}
