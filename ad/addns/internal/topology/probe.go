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
	var known, unverified []candidate
	seen := make(map[netip.AddrPort]bool)
	ordered := make([]host, 0, len(hosts))
	for _, entry := range hosts {
		ordered = append(ordered, entry)
	}
	slices.SortFunc(ordered, func(a, b host) int {
		if a.local != b.local {
			if a.local {
				return -1
			}
			return 1
		}
		if a.ns != b.ns {
			if a.ns {
				return -1
			}
			return 1
		}
		return strings.Compare(a.name, b.name)
	})
	for _, entry := range ordered {
		addresses := slices.Clone(entry.addresses)
		slices.SortFunc(addresses, func(a, b netip.Addr) int {
			if owner.options.DNS.HostPolicies.Bootstrap.Preference == dns.PreferIPv6 && a.Is6() != b.Is6() {
				if a.Is6() {
					return -1
				}
				return 1
			}
			return a.Compare(b)
		})
		for _, ip := range addresses {
			address := netip.AddrPortFrom(ip, 53)
			if seen[address] {
				continue
			}
			seen[address] = true
			server, exists := qualified[address]
			current := candidate{entry, address, exists && owner.options.Now().Before(server.Expires)}
			if current.qualified {
				known = append(known, current)
			} else {
				unverified = append(unverified, current)
			}
		}
	}
	limit := owner.options.DNS.MaxServers
	// Reserve one slot for rotating unverified addresses even when a healthy
	// preferred pool fills the selection limit.
	if len(unverified) > 0 && len(known) >= limit {
		known = known[:limit-1]
	}
	selected := slices.Clone(known[:min(len(known), limit)])
	remaining := limit - len(selected)
	if len(unverified) > 0 {
		start := owner.cursor % len(unverified)
		for offset := 0; offset < min(remaining, len(unverified)); offset++ {
			selected = append(selected, unverified[(start+offset)%len(unverified)])
		}
		owner.cursor = (start + min(remaining, len(unverified))) % len(unverified)
	}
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

func (owner *Owner) exchange(ctx context.Context, address netip.AddrPort, name string, kind dnsmessage.Type, purpose dns.SummaryPurpose) (message *dnsmessage.Message, err error) {
	ctx = dns.WithPurpose(ctx, purpose)
	ctx, observed := owner.options.DNS.Hooks.StartOperation(ctx, "dns_"+string(purpose))
	defer func() { observed(err) }()
	ctx = dnswire.WithHooks(ctx, owner.options.DNS.Hooks)
	var summary dns.SummaryEvent
	if hook := owner.options.DNS.Summary; hook != nil {
		started := time.Now()
		counts := &dnswire.AttemptCounts{}
		ctx = dnswire.WithAttemptCounts(ctx, counts)
		summary = dns.SummaryEvent{
			Scope: observe.ScopeFromContext(ctx), LookupID: dnswire.ObservationID(), QuestionID: dnswire.ObservationID(),
			Operation: "probe", Purpose: purpose, Name: name + ".", Type: kind,
		}
		defer func() {
			summary.ServersQueried, summary.Attempts = counts.Snapshot()
			summary.Duration = time.Since(started)
			switch {
			case errors.Is(err, context.Canceled):
				summary.Outcome = dns.SummaryCanceled
			case errors.Is(err, context.DeadlineExceeded):
				summary.Outcome = dns.SummaryDeadline
			case err != nil:
				summary.Outcome = dns.SummaryFailed
			case message.RCode == dnsmessage.RCodeNameError:
				summary.Outcome = dns.SummaryNotFound
			case message.RCode != dnsmessage.RCodeSuccess:
				summary.Outcome = dns.SummaryFailed
			default:
				summary.Outcome = dns.SummaryAnswered
				records, aliases := dnswire.Answers(message, summary.Name, kind)
				if len(records) == 0 && len(aliases) == 0 {
					summary.Outcome = dns.SummaryNoData
				}
			}
			hook(summary)
		}()
	}
	release, err := owner.budget.Acquire(ctx)
	if err != nil {
		return nil, err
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
		return nil, errors.Join(dns.ErrInvalidOptions, err)
	}
	wireStarted := time.Now()
	message, peer, err := dnswire.ExchangeWithPeer(attempt, address.String(),
		dnsmessage.Question{Name: questionName, Type: kind, Class: dnsmessage.ClassINET},
		dnswire.Dial(owner.options.DNS.DialContext),
		dnswire.Limits{MessageBytes: owner.options.DNS.MaxMessageBytes, Records: owner.options.DNS.MaxRecords})
	if err == nil {
		if owner.options.DNS.Summary != nil {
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
	}
	return message, err
}

func (owner *Owner) qualify(ctx context.Context, address netip.AddrPort) (err error) {
	started := owner.options.Now()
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
	namespace, err := owner.exchange(ctx, address, owner.options.Domain, dnsmessage.TypeSOA, dns.PurposeQualification)
	if err != nil {
		return err
	}
	proved := false
	alias := false
	if namespace.RCode == dnsmessage.RCodeSuccess {
		for _, record := range namespace.Answers {
			if record.Header.Class == dnsmessage.ClassINET && record.Header.Type == dnsmessage.TypeCNAME &&
				normalize(record.Header.Name.String()) == owner.options.Domain {
				alias = true
			}
			if record.Header.Class == dnsmessage.ClassINET && record.Header.Type == dnsmessage.TypeSOA &&
				normalize(record.Header.Name.String()) == owner.options.Domain {
				if _, ok := record.Body.(*dnsmessage.SOAResource); ok {
					proved = true
				}
			}
			if alias && proved {
				return dns.ErrInconsistent
			}
		}
	}
	if !proved {
		return fmt.Errorf("%w: candidate did not prove AD namespace DNS service", dns.ErrUnavailable)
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
		alias := false
		for _, record := range response.Answers {
			if record.Header.Class == dnsmessage.ClassINET && record.Header.Type == dnsmessage.TypeCNAME &&
				normalize(record.Header.Name.String()) == name {
				alias = true
			}
		}
		for _, record := range response.Answers {
			if record.Header.Class == dnsmessage.ClassINET && record.Header.Type == kind &&
				normalize(record.Header.Name.String()) == name {
				var address netip.Addr
				switch body := record.Body.(type) {
				case *dnsmessage.AResource:
					if kind == dnsmessage.TypeA {
						address = netip.AddrFrom4(body.A)
					}
				case *dnsmessage.AAAAResource:
					if kind == dnsmessage.TypeAAAA {
						address = netip.AddrFrom16(body.AAAA)
					}
				}
				if address.IsValid() {
					address = address.Unmap()
					if alias {
						return dns.ErrInconsistent
					}
					if !address.IsUnspecified() && !address.IsMulticast() {
						return nil
					}
				}
				return dns.ErrMalformed
			}
		}
	}
	if response.RCode != dnsmessage.RCodeSuccess && response.RCode != dnsmessage.RCodeNameError {
		return fmt.Errorf("%w: recursive response code %d", dns.ErrUnavailable, response.RCode)
	}
	// Alias-only probes are not proof of recursion for the terminal namespace.
	for _, record := range response.Answers {
		if record.Header.Type == dnsmessage.TypeCNAME {
			return dns.ErrMalformed
		}
		if record.Header.Class == dnsmessage.ClassINET && record.Header.Type == kind &&
			normalize(record.Header.Name.String()) == name {
			return dns.ErrInconsistent
		}
	}
	for _, record := range response.Authorities {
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
