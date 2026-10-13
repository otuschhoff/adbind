package dns

import (
	"context"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/otuschhoff/adbind/pkg/logging"
)

// lookupSRVWithServers performs SRV lookup using the registered DNS lookup plan.
// The servers parameter is ignored to enforce server-tier routing.
func lookupSRVWithServers(service string, servers []string) (string, []*net.SRV, error) {
	_ = servers
	domain := extractDomainFromService(service)
	resolver := GetResolver()
	preferred, fallback := resolver.GetServerTierManager().LookupPlan(domain)
	if len(preferred) == 0 && len(fallback) == 0 {
		return "", nil, fmt.Errorf("no DNS servers configured for %s", service)
	}
	if debugLookup {
		logging.Infof("[DNS-LOOKUP] SRV query=%s using tiered DNS servers (preferred=%v fallback=%v)", service, preferred, fallback)
	}
	return lookupSRVWithFallback(service, preferred, fallback)
}

// lookupHostWithServers performs host (A/AAAA) lookup against specific nameservers.
func lookupHostWithServers(hostname string, servers []string) ([]string, error) {
	dialServers := filterDialableDNSServers(servers)
	if len(dialServers) == 0 {
		ctx, cancel := context.WithTimeout(context.Background(), LookupTimeout)
		defer cancel()
		if debugLookup {
			logging.Infof("[DNS-LOOKUP] A/AAAA query=%s using system resolver", hostname)
		}
		return net.DefaultResolver.LookupHost(ctx, hostname)
	}
	ctx, cancel := context.WithTimeout(context.Background(), LookupTimeout)
	defer cancel()
	results := make(chan struct {
		addrs  []string
		err    error
		server string
	}, len(dialServers))
	if debugLookup {
		logging.Infof("[DNS-LOOKUP] A/AAAA query=%s servers=%s", hostname, strings.Join(dialServers, ", "))
	}
	for _, server := range dialServers {
		server := server
		go func() {
			resolver := resolverForServer(server)
			addrs, err := resolver.LookupHost(ctx, hostname)
			results <- struct {
				addrs  []string
				err    error
				server string
			}{addrs: addrs, err: err, server: server}
		}()
	}
	var lastErr error
	for i := 0; i < len(dialServers); i++ {
		select {
		case res := <-results:
			if debugLookup {
				if res.err != nil {
					logging.Infof("[DNS-LOOKUP] A/AAAA response server=%s error=%v", res.server, res.err)
				} else {
					logging.Infof("[DNS-LOOKUP] A/AAAA response server=%s addrs=%d", res.server, len(res.addrs))
				}
			}
			if res.err == nil && len(res.addrs) > 0 {
				return res.addrs, nil
			}
			if res.err != nil {
				lastErr = res.err
			}
		case <-ctx.Done():
			if debugLookup {
				logging.Infof("[DNS-LOOKUP] A/AAAA query=%s timeout=%v", hostname, ctx.Err())
			}
			return nil, ctx.Err()
		}
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("DNS A/AAAA lookup failed for %s", hostname)
	}
	return nil, lastErr
}

// lookupAddrWithServers performs reverse DNS (PTR) lookup against specific nameservers.
func lookupAddrWithServers(ipAddr string, servers []string) ([]string, error) {
	dialServers := filterDialableDNSServers(servers)
	if len(dialServers) == 0 {
		ctx, cancel := context.WithTimeout(context.Background(), LookupTimeout)
		defer cancel()
		if debugLookup {
			logging.Infof("[DNS-LOOKUP] PTR query=%s using system resolver", ipAddr)
		}
		return net.DefaultResolver.LookupAddr(ctx, ipAddr)
	}
	ctx, cancel := context.WithTimeout(context.Background(), LookupTimeout)
	defer cancel()
	results := make(chan struct {
		names  []string
		err    error
		server string
	}, len(dialServers))
	if debugLookup {
		logging.Infof("[DNS-LOOKUP] PTR query=%s servers=%s", ipAddr, strings.Join(dialServers, ", "))
	}
	for _, server := range dialServers {
		server := server
		go func() {
			resolver := resolverForServer(server)
			names, err := resolver.LookupAddr(ctx, ipAddr)
			results <- struct {
				names  []string
				err    error
				server string
			}{names: names, err: err, server: server}
		}()
	}
	var lastErr error
	for i := 0; i < len(dialServers); i++ {
		select {
		case res := <-results:
			if debugLookup {
				if res.err != nil {
					logging.Infof("[DNS-LOOKUP] PTR response server=%s error=%v", res.server, res.err)
				} else {
					logging.Infof("[DNS-LOOKUP] PTR response server=%s names=%d", res.server, len(res.names))
				}
			}
			if res.err == nil && len(res.names) > 0 {
				return res.names, nil
			}
			if res.err != nil {
				lastErr = res.err
			}
		case <-ctx.Done():
			if debugLookup {
				logging.Infof("[DNS-LOOKUP] PTR query=%s timeout=%v", ipAddr, ctx.Err())
			}
			return nil, ctx.Err()
		}
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("DNS PTR lookup failed for %s", ipAddr)
	}
	return nil, lastErr
}

// lookupSRVWithFallback performs SRV lookup with preferred and fallback nameservers.
func lookupSRVWithFallback(service string, preferred []string, fallback []string) (string, []*net.SRV, error) {
	preferred = filterDialableDNSServers(preferred)
	fallback = filterDialableDNSServers(fallback)

	if len(preferred) == 0 {
		preferred = fallback
		fallback = nil
	}

	ctx, cancel := context.WithTimeout(context.Background(), LookupTimeout)
	defer cancel()
	total := len(preferred)
	results := make(chan struct {
		cname  string
		addrs  []*net.SRV
		err    error
		server string
		tier   string
	}, len(preferred)+len(fallback))

	startLookups := func(servers []string, tier string) {
		for _, server := range servers {
			server := server
			go func() {
				resolver := resolverForServer(server)
				cname, addrs, err := resolver.LookupSRV(ctx, "", "", service)
				results <- struct {
					cname  string
					addrs  []*net.SRV
					err    error
					server string
					tier   string
				}{cname: cname, addrs: addrs, err: err, server: server, tier: tier}
			}()
		}
	}

	if debugLookup {
		logging.Infof("[DNS-LOOKUP] SRV query=%s preferred=%s fallback=%s wait=%s", service, strings.Join(preferred, ", "), strings.Join(fallback, ", "), FallbackWait)
	}
	startLookups(preferred, "preferred")

	fallbackStarted := false
	var timer *time.Timer
	if len(fallback) > 0 {
		if FallbackWait <= 0 {
			startLookups(fallback, "fallback")
			fallbackStarted = true
			total += len(fallback)
		} else {
			timer = time.NewTimer(FallbackWait)
		}
	}

	var lastErr error
	var timerC <-chan time.Time
	if timer != nil {
		timerC = timer.C
	}
	for total > 0 {
		select {
		case res := <-results:
			total--
			if debugLookup {
				if res.err != nil {
					logging.Infof("[DNS-LOOKUP] SRV response server=%s tier=%s error=%v", res.server, res.tier, res.err)
				} else {
					logging.Infof("[DNS-LOOKUP] SRV response server=%s tier=%s records=%d", res.server, res.tier, len(res.addrs))
				}
			}
			if res.err == nil && len(res.addrs) > 0 {
				if timer != nil {
					timer.Stop()
				}
				return res.cname, res.addrs, nil
			}
			if res.err != nil {
				lastErr = res.err
			}
		case <-ctx.Done():
			if timer != nil {
				timer.Stop()
			}
			if debugLookup {
				logging.Infof("[DNS-LOOKUP] SRV query=%s timeout=%v", service, ctx.Err())
			}
			return "", nil, ctx.Err()
		case <-timerC:
			if !fallbackStarted && len(fallback) > 0 {
				if debugLookup {
					logging.Infof("[DNS-LOOKUP] SRV fallback triggered after %s", FallbackWait)
				}
				startLookups(fallback, "fallback")
				fallbackStarted = true
				total += len(fallback)
			}
		}
	}

	if lastErr == nil {
		lastErr = fmt.Errorf("DNS SRV lookup failed for %s", service)
	}
	return "", nil, lastErr
}

// lookupHostWithFallback performs host (A/AAAA) lookup with preferred and fallback nameservers.
func lookupHostWithFallback(hostname string, preferred []string, fallback []string) ([]string, error) {
	if len(preferred) == 0 {
		preferred = fallback
		fallback = nil
	}

	ctx, cancel := context.WithTimeout(context.Background(), LookupTimeout)
	defer cancel()
	total := len(preferred)
	results := make(chan struct {
		addrs  []string
		err    error
		server string
		tier   string
	}, len(preferred)+len(fallback))

	startLookups := func(servers []string, tier string) {
		for _, server := range servers {
			server := server
			go func() {
				resolver := resolverForServer(server)
				addrs, err := resolver.LookupHost(ctx, hostname)
				results <- struct {
					addrs  []string
					err    error
					server string
					tier   string
				}{addrs: addrs, err: err, server: server, tier: tier}
			}()
		}
	}

	if debugLookup {
		logging.Infof("[DNS-LOOKUP] A/AAAA query=%s preferred=%s fallback=%s wait=%s", hostname, strings.Join(preferred, ", "), strings.Join(fallback, ", "), FallbackWait)
	}
	startLookups(preferred, "preferred")

	fallbackStarted := false
	var timer *time.Timer
	if len(fallback) > 0 {
		if FallbackWait <= 0 {
			startLookups(fallback, "fallback")
			fallbackStarted = true
			total += len(fallback)
		} else {
			timer = time.NewTimer(FallbackWait)
		}
	}

	var lastErr error
	var timerC <-chan time.Time
	if timer != nil {
		timerC = timer.C
	}
	for total > 0 {
		select {
		case res := <-results:
			total--
			if debugLookup {
				if res.err != nil {
					logging.Infof("[DNS-LOOKUP] A/AAAA response server=%s tier=%s error=%v", res.server, res.tier, res.err)
				} else {
					logging.Infof("[DNS-LOOKUP] A/AAAA response server=%s tier=%s addrs=%d", res.server, res.tier, len(res.addrs))
				}
			}
			if res.err == nil && len(res.addrs) > 0 {
				if timer != nil {
					timer.Stop()
				}
				return res.addrs, nil
			}
			if res.err != nil {
				lastErr = res.err
			}
		case <-ctx.Done():
			if timer != nil {
				timer.Stop()
			}
			if debugLookup {
				logging.Infof("[DNS-LOOKUP] A/AAAA query=%s timeout=%v", hostname, ctx.Err())
			}
			return nil, ctx.Err()
		case <-timerC:
			if !fallbackStarted && len(fallback) > 0 {
				if debugLookup {
					logging.Infof("[DNS-LOOKUP] A/AAAA fallback triggered after %s", FallbackWait)
				}
				startLookups(fallback, "fallback")
				fallbackStarted = true
				total += len(fallback)
			}
		}
	}

	if lastErr == nil {
		lastErr = fmt.Errorf("DNS A/AAAA lookup failed for %s", hostname)
	}
	return nil, lastErr
}

// lookupAddrWithFallback performs reverse DNS (PTR) lookup with preferred and fallback nameservers.
func lookupAddrWithFallback(ipAddr string, preferred []string, fallback []string) ([]string, error) {
	if len(preferred) == 0 {
		preferred = fallback
		fallback = nil
	}

	ctx, cancel := context.WithTimeout(context.Background(), LookupTimeout)
	defer cancel()
	total := len(preferred)
	results := make(chan struct {
		names  []string
		err    error
		server string
		tier   string
	}, len(preferred)+len(fallback))

	startLookups := func(servers []string, tier string) {
		for _, server := range servers {
			server := server
			go func() {
				resolver := resolverForServer(server)
				names, err := resolver.LookupAddr(ctx, ipAddr)
				results <- struct {
					names  []string
					err    error
					server string
					tier   string
				}{names: names, err: err, server: server, tier: tier}
			}()
		}
	}

	if debugLookup {
		logging.Infof("[DNS-LOOKUP] PTR query=%s preferred=%s fallback=%s wait=%s", ipAddr, strings.Join(preferred, ", "), strings.Join(fallback, ", "), FallbackWait)
	}
	startLookups(preferred, "preferred")

	fallbackStarted := false
	var timer *time.Timer
	if len(fallback) > 0 {
		if FallbackWait <= 0 {
			startLookups(fallback, "fallback")
			fallbackStarted = true
			total += len(fallback)
		} else {
			timer = time.NewTimer(FallbackWait)
		}
	}

	var lastErr error
	var timerC <-chan time.Time
	if timer != nil {
		timerC = timer.C
	}
	for total > 0 {
		select {
		case res := <-results:
			total--
			if debugLookup {
				if res.err != nil {
					logging.Infof("[DNS-LOOKUP] PTR response server=%s tier=%s error=%v", res.server, res.tier, res.err)
				} else {
					logging.Infof("[DNS-LOOKUP] PTR response server=%s tier=%s names=%d", res.server, res.tier, len(res.names))
				}
			}
			if res.err == nil && len(res.names) > 0 {
				if timer != nil {
					timer.Stop()
				}
				return res.names, nil
			}
			if res.err != nil {
				lastErr = res.err
			}
		case <-ctx.Done():
			if timer != nil {
				timer.Stop()
			}
			if debugLookup {
				logging.Infof("[DNS-LOOKUP] PTR query=%s timeout=%v", ipAddr, ctx.Err())
			}
			return nil, ctx.Err()
		case <-timerC:
			if !fallbackStarted && len(fallback) > 0 {
				if debugLookup {
					logging.Infof("[DNS-LOOKUP] PTR fallback triggered after %s", FallbackWait)
				}
				startLookups(fallback, "fallback")
				fallbackStarted = true
				total += len(fallback)
			}
		}
	}

	if lastErr == nil {
		lastErr = fmt.Errorf("DNS PTR lookup failed for %s", ipAddr)
	}
	return nil, lastErr
}
