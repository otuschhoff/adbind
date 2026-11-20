package topology

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/otuschhoff/adbind/ad/discovery"
	"github.com/otuschhoff/adbind/ad/dns"
	"github.com/otuschhoff/adbind/ad/internal/dnswire"
	"github.com/otuschhoff/adbind/ad/internal/route"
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
	ns, err := owner.control.Query(dnswire.WithControl(ctx, owner.budget, hints), owner.options.Domain, dnsmessage.TypeNS)
	nsComplete := err == nil || absent(err)
	if err == nil {
		count := 0
		for _, record := range ns.Message.Answers {
			if record.Header.Type != dnsmessage.TypeNS || record.Header.Class != dnsmessage.ClassINET ||
				normalize(record.Header.Name.String()) != owner.options.Domain {
				continue
			}
			count++
			if count > owner.options.MaxCandidates {
				return nil, false, nil, dns.ErrCapacity
			}
			body, ok := record.Body.(*dnsmessage.NSResource)
			if !ok {
				return nil, false, nil, dns.ErrMalformed
			}
			name := normalize(body.NS.String())
			if _, ipErr := netip.ParseAddr(name); !validHost(name) || ipErr == nil {
				return nil, false, nil, fmt.Errorf("%w: invalid NS target", dns.ErrMalformed)
			}
			found[name] = host{name: name, ns: true, membership: now}
		}
		if count == 0 {
			nsComplete = false
			issues = append(issues, Issue{Stage: "ns", Cause: fmt.Errorf("%w: NS query has no terminal NS records", dns.ErrMalformed)})
		}
	} else if !absent(err) {
		issues = append(issues, Issue{Stage: "ns", Cause: err})
	}
	owner.resolver.reset(hints)
	_, locateErr := owner.locator.Locate(ctx, discovery.Request{Role: discovery.RoleLDAP, Refresh: true})
	// Domain absence or address failure can stop the locator before its site
	// lookup. Site membership still needs independent complete evidence.
	if owner.options.Site != "" && ctx.Err() == nil {
		owner.resolver.mu.Lock()
		_, queried := owner.resolver.srv[srvName(owner.options.Domain, owner.options.Site)]
		owner.resolver.mu.Unlock()
		if !queried {
			_, _, siteErr := owner.resolver.LookupSRV(ctx, srvName(owner.options.Domain, owner.options.Site))
			if siteErr != nil && !absent(siteErr) {
				// The adapter translates proven absence for the locator only.
				var dnsErr *net.DNSError
				if !errors.As(siteErr, &dnsErr) || !dnsErr.IsNotFound {
					issues = append(issues, Issue{Stage: "site-srv", Cause: siteErr})
				}
			}
		}
	}
	owner.resolver.mu.Lock()
	evidence := make(map[string]srvEvidence, len(owner.resolver.srv))
	for name, entry := range owner.resolver.srv {
		evidence[name] = entry
	}
	owner.resolver.mu.Unlock()
	dcComplete := true
	names := []string{srvName(owner.options.Domain, "")}
	if owner.options.Site != "" {
		names = append(names, srvName(owner.options.Domain, owner.options.Site))
	}
	raw := 0
	for _, query := range names {
		entry, exists := evidence[query]
		if !exists || !entry.complete {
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
				return nil, false, issues, dns.ErrCapacity
			}
			if record == nil {
				return nil, false, issues, dns.ErrMalformed
			}
			name := normalize(record.Target)
			if _, ipErr := netip.ParseAddr(name); !validHost(name) || ipErr == nil || record.Port == 0 {
				return nil, false, issues, fmt.Errorf("%w: invalid DC SRV target", dns.ErrMalformed)
			}
			current := found[name]
			current.name, current.membership = name, now
			current.local = current.local || query != names[0]
			found[name] = current
		}
	}
	if errors.Is(locateErr, discovery.ErrCapacity) {
		return nil, false, issues, dns.ErrCapacity
	}
	if len(found) > owner.options.MaxCandidates {
		return nil, false, issues, dns.ErrCapacity
	}
	return found, nsComplete && dcComplete && ctx.Err() == nil, issues, nil
}

func (owner *Owner) produce(ctx context.Context) (err error) {
	started := owner.options.Now()
	owner.mu.Lock()
	if owner.closed {
		owner.mu.Unlock()
		return dns.ErrClosed
	}
	owner.state.LastAttempt = started
	owner.state.LastAttempts = 0
	oldHosts := make(map[string]host, len(owner.hosts))
	for name, entry := range owner.hosts {
		oldHosts[name] = entry
	}
	oldServers := make(map[netip.AddrPort]Server, len(owner.servers))
	for address, server := range owner.servers {
		oldServers[address] = server
	}
	owner.mu.Unlock()
	hints := &dnswire.TTLHints{}
	var issues []Issue
	var probes int
	defer func() {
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
		for name, previous := range oldHosts {
			if current, exists := found[name]; exists {
				current.membership = previous.membership
				current.ns, current.local = current.ns || previous.ns, current.local || previous.local
				found[name] = current
			} else {
				found[name] = previous
			}
		}
	}
	if len(found) > owner.options.MaxCandidates {
		return dns.ErrCapacity
	}
	owner.resolver.mu.Lock()
	var unresolved []string
	for name := range found {
		if _, resolved := owner.resolver.addresses[name]; !resolved {
			unresolved = append(unresolved, name)
		}
	}
	owner.resolver.mu.Unlock()
	slices.Sort(unresolved)
	route.ResolveHosts(ctx, unresolved, owner.resolver.LookupHost)
	owner.resolver.mu.Lock()
	addresses := make(map[string]addressEvidence, len(owner.resolver.addresses))
	for name, entry := range owner.resolver.addresses {
		addresses[name] = entry
	}
	owner.resolver.mu.Unlock()
	total := 0
	for name, current := range found {
		evidence, resolved := addresses[name]
		if resolved && evidence.complete {
			current.addressAt = owner.options.Now()
			current.addresses = nil
			if evidence.err == nil {
				for _, address := range evidence.result.Addresses {
					address = address.Unmap()
					if !address.IsValid() || address.IsUnspecified() || address.IsMulticast() {
						return fmt.Errorf("%w: unusable candidate address", dns.ErrMalformed)
					}
					if !slices.Contains(current.addresses, address) {
						current.addresses = append(current.addresses, address)
					}
				}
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
			return dns.ErrCapacity
		}
		total += len(current.addresses)
		if total > owner.options.DNS.MaxAddresses {
			return dns.ErrCapacity
		}
		found[name] = current
	}
	next := make(map[netip.AddrPort]Server)
	now := owner.options.Now()
	for _, current := range found {
		for _, address := range current.addresses {
			endpoint := netip.AddrPortFrom(address, 53)
			if previous, retained := oldServers[endpoint]; retained {
				previous.MembershipAt, previous.AddressAt = current.membership, current.addressAt
				previous.Expires = eligibility(previous, owner.options.MaxStale)
				if now.Before(previous.Expires) {
					if existing, ok := next[endpoint]; !ok || existing.Expires.Before(previous.Expires) {
						next[endpoint] = previous
					}
				}
			}
		}
	}
	// Accepted withdrawals/address replacements precede probing. A failed or
	// interrupted replacement probe cannot resurrect the old snapshot.
	owner.publish(found, next, complete)
	outcomes := owner.probe(ctx, found, next, hints)
	probes = len(outcomes)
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
	owner.publish(found, next, complete)
	unverified := 0
	for _, current := range found {
		for _, address := range current.addresses {
			server, exists := next[netip.AddrPortFrom(address, 53)]
			if !exists || !owner.options.Now().Before(server.Expires) {
				unverified++
			}
		}
	}
	owner.mu.Lock()
	owner.state.Unverified = unverified
	eligible := len(owner.planLocked().Servers)
	owner.mu.Unlock()
	if unverified > 0 {
		issues = append(issues, Issue{Stage: "unverified", Cause: fmt.Errorf("%d candidate addresses remain unqualified", unverified)})
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if eligible == 0 {
		return errors.Join(dns.ErrUnavailable, issueErrors(issues))
	}
	if !complete || len(discoveryIssues) > 0 || hasFailures(issues) {
		return errors.Join(dns.ErrUnavailable, issueErrors(issues))
	}
	return nil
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
	for address, server := range input {
		result[address] = server
	}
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
	var causes []error
	for _, issue := range issues {
		causes = append(causes, issue.Cause)
	}
	return errors.Join(causes...)
}
