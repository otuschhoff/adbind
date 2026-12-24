package topology

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"slices"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/otuschhoff/adbind/ad/discovery"
	"github.com/otuschhoff/adbind/ad/dns"
	"github.com/otuschhoff/adbind/ad/internal/dnswire"
)

func srvName(domain, site string) string {
	if site != "" {
		return "_ldap._tcp." + site + "._sites.dc._msdcs." + domain
	}
	return "_ldap._tcp.dc._msdcs." + domain
}

func absent(err error) bool {
	return errors.Is(err, dns.ErrNotFound) || errors.Is(err, dns.ErrNoData)
}

func (owner *Owner) discover(ctx context.Context, hints *dnswire.TTLHints) (map[string]host, bool, []Issue, error) {
	ctx = dns.WithPurpose(ctx, dns.PurposeBootstrap)
	found := make(map[string]host)
	var issues []Issue
	now := owner.options.Now()
	ns, nsErr := owner.control.Query(dnswire.WithControl(ctx, owner.budget, hints), owner.options.Domain, dnsmessage.TypeNS)
	nsComplete := true
	switch {
	case nsErr == nil:
		count, err := owner.mergeNSRecords(found, ns.Message.Answers, now)
		if err != nil {
			return nil, false, nil, err
		}
		if count == 0 {
			nsComplete = false
			issues = append(issues, Issue{
				Stage: "ns",
				Cause: fmt.Errorf("%w: NS query has no terminal NS records", dns.ErrMalformed),
			})
		}
	case !absent(nsErr):
		nsComplete = false
		issues = append(issues, Issue{Stage: "ns", Cause: nsErr})
	}
	owner.resolver.reset(hints)
	_, locateErr := owner.locator.Locate(ctx, discovery.Request{Role: discovery.RoleLDAP, Refresh: true})
	if siteIssue := owner.completeSiteLookup(ctx); siteIssue.Cause != nil {
		issues = append(issues, siteIssue)
	}
	dcComplete, dcIssues, err := owner.mergeDCEvidence(found, now)
	issues = append(issues, dcIssues...)
	if err != nil {
		return nil, false, issues, err
	}
	if errors.Is(locateErr, discovery.ErrCapacity) || len(found) > owner.options.MaxCandidates {
		return nil, false, issues, dns.ErrCapacity
	}
	return found, nsComplete && dcComplete && ctx.Err() == nil, issues, nil
}

func (owner *Owner) mergeNSRecords(found map[string]host, records []dnsmessage.Resource, now time.Time) (int, error) {
	count := 0
	for i := range records {
		record := &records[i]
		if record.Header.Type != dnsmessage.TypeNS || record.Header.Class != dnsmessage.ClassINET ||
			normalize(record.Header.Name.String()) != owner.options.Domain {
			continue
		}
		count++
		if count > owner.options.MaxCandidates {
			return 0, dns.ErrCapacity
		}
		body, ok := record.Body.(*dnsmessage.NSResource)
		if !ok {
			return 0, dns.ErrMalformed
		}
		name := normalize(body.NS.String())
		if _, ipErr := netip.ParseAddr(name); !validHost(name) || ipErr == nil {
			return 0, fmt.Errorf("%w: invalid NS target", dns.ErrMalformed)
		}
		found[name] = host{name: name, ns: true, membership: now}
	}
	return count, nil
}

func (owner *Owner) completeSiteLookup(ctx context.Context) Issue {
	// Domain absence or address failure can stop the locator before its site
	// lookup. Site membership still needs independent complete evidence.
	if owner.options.Site == "" || ctx.Err() != nil {
		return Issue{}
	}
	query := srvName(owner.options.Domain, owner.options.Site)
	owner.resolver.mu.Lock()
	_, queried := owner.resolver.srv[query]
	owner.resolver.mu.Unlock()
	if queried {
		return Issue{}
	}
	_, _, err := owner.resolver.LookupSRV(ctx, query)
	if err == nil || absent(err) {
		return Issue{}
	}
	// The adapter translates proven absence for the locator only.
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) && dnsErr.IsNotFound {
		return Issue{}
	}
	return Issue{Stage: "site-srv", Cause: err}
}

func (owner *Owner) mergeDCEvidence(found map[string]host, now time.Time) (bool, []Issue, error) {
	owner.resolver.mu.Lock()
	evidence := maps.Clone(owner.resolver.srv)
	owner.resolver.mu.Unlock()
	var issues []Issue
	dcComplete := true
	names := []string{srvName(owner.options.Domain, "")}
	if owner.options.Site != "" {
		names = append(names, srvName(owner.options.Domain, owner.options.Site))
	}
	raw := 0
	for _, query := range names {
		entry := evidence[query]
		if !entry.complete {
			dcComplete = false
			cause := entry.err
			if cause == nil {
				cause = fmt.Errorf("%w: interrupted DC membership", dns.ErrUnavailable)
			}
			issues = append(issues, Issue{Stage: "dc-srv", Cause: cause})
			continue
		}
		for _, record := range entry.records {
			raw++
			if raw > owner.options.MaxCandidates {
				return false, issues, dns.ErrCapacity
			}
			if err := mergeDCRecord(found, record, now, query != names[0]); err != nil {
				return false, issues, err
			}
		}
	}
	return dcComplete, issues, nil
}

func mergeDCRecord(found map[string]host, record *net.SRV, now time.Time, local bool) error {
	if record == nil {
		return dns.ErrMalformed
	}
	name := normalize(record.Target)
	if _, ipErr := netip.ParseAddr(name); !validHost(name) || ipErr == nil || record.Port == 0 {
		return fmt.Errorf("%w: invalid DC SRV target", dns.ErrMalformed)
	}
	current := found[name]
	current.name, current.membership = name, now
	current.local = current.local || local
	found[name] = current
	return nil
}

func (owner *Owner) beginRefresh(started time.Time) (map[string]host, map[netip.AddrPort]Server, error) {
	owner.mu.Lock()
	defer owner.mu.Unlock()
	if owner.closed {
		return nil, nil, dns.ErrClosed
	}
	owner.state.LastAttempt = started
	owner.state.LastAttempts = 0
	return maps.Clone(owner.hosts), cloneServers(owner.servers), nil
}

func (owner *Owner) finalizeProduce(
	ctx context.Context,
	found map[string]host,
	next map[netip.AddrPort]Server,
	complete bool,
	discoveryIssues []Issue,
	issues *[]Issue,
) error {
	unverified := owner.countUnverified(found, next)
	owner.mu.Lock()
	owner.state.Unverified = unverified
	eligible := len(owner.planLocked().Servers)
	owner.mu.Unlock()
	if unverified > 0 {
		*issues = append(*issues, Issue{Stage: "unverified", Cause: fmt.Errorf("%d candidate addresses remain unqualified", unverified)})
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		return fmt.Errorf("refresh topology: %w", ctxErr)
	}
	if eligible == 0 || !complete || len(discoveryIssues) > 0 || hasFailures(*issues) {
		return errors.Join(dns.ErrUnavailable, issueErrors(*issues))
	}
	return nil
}

func (owner *Owner) produce(ctx context.Context) (err error) {
	started := owner.options.Now()
	oldHosts, oldServers, err := owner.beginRefresh(started)
	if err != nil {
		return err
	}
	hints := &dnswire.TTLHints{}
	var issues []Issue
	var probes int
	defer func() {
		owner.finishRefresh(started, hints, issues, probes, err)
	}()
	bootstrapIssues, bootstrapErr := owner.bootstrap(ctx)
	issues = append(issues, bootstrapIssues...)
	if bootstrapErr != nil {
		return bootstrapErr
	}
	found, complete, discoveryIssues, discoverErr := owner.discover(ctx, hints)
	issues = append(issues, discoveryIssues...)
	if discoverErr != nil {
		issues = append(issues, Issue{Stage: "discovery", Cause: discoverErr})
		return discoverErr
	}
	if !complete {
		retainMembership(found, oldHosts)
	}
	if len(found) > owner.options.MaxCandidates {
		return dns.ErrCapacity
	}
	addressIssues, err := owner.resolveAddresses(ctx, found, oldHosts)
	issues = append(issues, addressIssues...)
	if err != nil {
		return err
	}
	next := owner.retainServers(found, oldServers)
	// Accepted withdrawals/address replacements precede probing. A failed or
	// interrupted replacement probe cannot resurrect the old snapshot.
	owner.publish(found, next, complete)
	outcomes := owner.probe(ctx, found, next, hints)
	probes = len(outcomes)
	issues = append(issues, owner.applyProbeResults(next, outcomes)...)
	owner.publish(found, next, complete)
	return owner.finalizeProduce(ctx, found, next, complete, discoveryIssues, &issues)
}

func (owner *Owner) finishRefresh(
	started time.Time,
	hints *dnswire.TTLHints,
	issues []Issue,
	probes int,
	err error,
) {
	owner.mu.Lock()
	now := owner.options.Now()
	owner.state.NextRetry = now.Add(owner.options.MinSpacing)
	owner.state.NextRefresh = now.Add(owner.options.Cadence)
	if ttl, set := hints.Minimum(); set {
		owner.state.NextRefresh = minTime(owner.state.NextRefresh, started.Add(ttl))
	}
	if err != nil {
		owner.state.NextRefresh = owner.state.NextRetry
	}
	owner.state.NextRefresh = maxTime(owner.state.NextRefresh, owner.state.NextRetry)
	for _, server := range owner.servers {
		owner.state.NextRefresh = maxTime(owner.state.NextRetry, minTime(owner.state.NextRefresh, server.Expires))
	}
	owner.state.LastError, owner.state.LastProbes = err, probes
	owner.state.Issues = slices.Clone(issues)
	if err == nil {
		owner.state.LastSuccess = now
	}
	generation := owner.generation
	owner.mu.Unlock()
	if hook := owner.options.DNS.Observe; hook != nil {
		hook(dns.Event{Stage: "topology_refresh", Generation: generation, Duration: owner.options.Now().Sub(started), Err: err})
	}
}

func retainMembership(found, oldHosts map[string]host) {
	for name, previous := range oldHosts {
		current, exists := found[name]
		if !exists {
			found[name] = previous
			continue
		}
		current.membership = previous.membership
		current.ns, current.local = current.ns || previous.ns, current.local || previous.local
		found[name] = current
	}
}

func (owner *Owner) resolveAddresses(ctx context.Context, found, oldHosts map[string]host) ([]Issue, error) {
	owner.resolver.mu.Lock()
	var unresolved []string
	for name := range found {
		if _, resolved := owner.resolver.addresses[name]; !resolved {
			unresolved = append(unresolved, name)
		}
	}
	owner.resolver.mu.Unlock()
	slices.Sort(unresolved)
	discovery.ResolveHosts(ctx, unresolved, owner.resolver.LookupHost)
	owner.resolver.mu.Lock()
	addresses := maps.Clone(owner.resolver.addresses)
	owner.resolver.mu.Unlock()
	return owner.mergeAddressEvidence(found, oldHosts, addresses)
}

func (owner *Owner) mergeAddressEvidence(found, oldHosts map[string]host, addresses map[string]addressEvidence) ([]Issue, error) {
	var issues []Issue
	total := 0
	for name, current := range found {
		evidence, resolved := addresses[name]
		if resolved && evidence.complete {
			current.addressAt = owner.options.Now()
			var err error
			current.addresses, err = validatedAddresses(evidence)
			if err != nil {
				return issues, err
			}
		} else {
			previous := oldHosts[name]
			current.addressAt, current.addresses = previous.addressAt, slices.Clone(previous.addresses)
			cause := evidence.err
			if cause == nil {
				cause = fmt.Errorf("%w: interrupted address lookup", dns.ErrUnavailable)
			}
			issues = append(issues, Issue{Stage: "address", Host: name, Cause: cause})
		}
		if len(current.addresses) > owner.options.MaxAddressesPerCandidate {
			return issues, dns.ErrCapacity
		}
		total += len(current.addresses)
		if total > owner.options.DNS.MaxAddresses {
			return issues, dns.ErrCapacity
		}
		found[name] = current
	}
	return issues, nil
}

func validatedAddresses(evidence addressEvidence) ([]netip.Addr, error) {
	var addresses []netip.Addr
	if evidence.err == nil {
		for _, address := range evidence.result.Addresses {
			address = address.Unmap()
			if !address.IsValid() || address.IsUnspecified() || address.IsMulticast() {
				return nil, fmt.Errorf("%w: unusable candidate address", dns.ErrMalformed)
			}
			if !slices.Contains(addresses, address) {
				addresses = append(addresses, address)
			}
		}
	}
	return addresses, nil
}

const topologyDNSPort = 53

func (owner *Owner) retainServers(found map[string]host, oldServers map[netip.AddrPort]Server) map[netip.AddrPort]Server {
	next := make(map[netip.AddrPort]Server)
	now := owner.options.Now()
	for _, current := range found {
		for _, address := range current.addresses {
			endpoint := netip.AddrPortFrom(address, topologyDNSPort)
			previous, retained := oldServers[endpoint]
			if !retained {
				continue
			}
			previous.MembershipAt, previous.AddressAt = current.membership, current.addressAt
			previous.Expires = eligibility(previous, owner.options.MaxStale)
			if !now.Before(previous.Expires) {
				continue
			}
			if existing, ok := next[endpoint]; !ok || existing.Expires.Before(previous.Expires) {
				next[endpoint] = previous
			}
		}
	}
	return next
}

func (owner *Owner) applyProbeResults(next map[netip.AddrPort]Server, outcomes []probeResult) []Issue {
	var issues []Issue
	for _, result := range outcomes {
		if result.err != nil {
			issues = append(issues, Issue{Stage: "qualification", Host: result.host.name, Server: result.address, Cause: result.err})
			continue
		}
		previous := next[result.address]
		previous.Address, previous.QualifiedAt = result.address, result.at
		previous.MembershipAt, previous.AddressAt = result.host.membership, result.host.addressAt
		previous.Expires = eligibility(previous, owner.options.MaxStale)
		next[result.address] = previous
	}
	return issues
}

func (owner *Owner) countUnverified(found map[string]host, next map[netip.AddrPort]Server) int {
	unverified := 0
	for _, current := range found {
		for _, address := range current.addresses {
			server, exists := next[netip.AddrPortFrom(address, topologyDNSPort)]
			if !exists || !owner.options.Now().Before(server.Expires) {
				unverified++
			}
		}
	}
	return unverified
}

func (owner *Owner) publish(hosts map[string]host, servers map[netip.AddrPort]Server, complete bool) {
	owner.mu.Lock()
	defer owner.mu.Unlock()
	if owner.closed {
		return
	}
	changed := len(servers) != len(owner.servers)
	for address, current := range servers {
		previous, exists := owner.servers[address]
		if !exists {
			owner.token++
			current.Token = owner.token
			changed = true
		} else {
			current.Token = previous.Token
		}
		servers[address] = current
	}
	for address := range owner.servers {
		if _, retained := servers[address]; !retained {
			owner.state.Retired++
		}
	}
	if changed {
		owner.generation++
	}
	owner.hosts, owner.servers = hosts, cloneServers(servers)
	owner.state.MembershipComplete = complete
}

func cloneServers(input map[netip.AddrPort]Server) map[netip.AddrPort]Server {
	result := make(map[netip.AddrPort]Server, len(input))
	maps.Copy(result, input)
	return result
}

func eligibility(server Server, stale time.Duration) time.Time {
	return minTime(server.QualifiedAt.Add(stale), minTime(server.MembershipAt.Add(stale), server.AddressAt.Add(stale)))
}

func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

func maxTime(a, b time.Time) time.Time {
	if a.After(b) {
		return a
	}
	return b
}

func hasFailures(issues []Issue) bool {
	for _, issue := range issues {
		if issue.Stage != "unverified" {
			return true
		}
	}
	return false
}

func issueErrors(issues []Issue) error {
	causes := make([]error, 0, len(issues))
	for _, issue := range issues {
		causes = append(causes, issue.Cause)
	}
	return errors.Join(causes...)
}
