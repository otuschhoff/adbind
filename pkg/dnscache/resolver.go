package dnscache

import (
	"context"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/otuschhoff/adbind/pkg/logging"
)

var (
	LookupTimeout = 2 * time.Second
	FallbackWait  = 20 * time.Millisecond
)

// SetLookupTimeout sets the DNS lookup timeout for all queries.
func SetLookupTimeout(timeout time.Duration) {
	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	LookupTimeout = timeout
}

// SetFallbackWait sets how long to wait before racing to fallback DNS servers.
func SetFallbackWait(wait time.Duration) {
	if wait <= 0 {
		wait = 20 * time.Millisecond
	}
	FallbackWait = wait
}

// resolverForServer creates a DNS resolver for a specific nameserver.
func resolverForServer(server string) *net.Resolver {
	addr := net.JoinHostPort(server, "53")
	return &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			dialer := net.Dialer{Timeout: LookupTimeout}
			return dialer.DialContext(ctx, network, addr)
		},
	}
}

// LookupSRVWithServers performs SRV lookup against specific nameservers.
func LookupSRVWithServers(service string, servers []string) (string, []*net.SRV, error) {
	if len(servers) == 0 {
		ctx, cancel := context.WithTimeout(context.Background(), LookupTimeout)
		defer cancel()
		if debugLookup {
			logging.Infof("[DNS-LOOKUP] SRV query=%s using system resolver", service)
		}
		return net.DefaultResolver.LookupSRV(ctx, "", "", service)
	}
	ctx, cancel := context.WithTimeout(context.Background(), LookupTimeout)
	defer cancel()
	results := make(chan struct {
		cname  string
		addrs  []*net.SRV
		err    error
		server string
	}, len(servers))
	if debugLookup {
		logging.Infof("[DNS-LOOKUP] SRV query=%s servers=%s", service, strings.Join(servers, ", "))
	}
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
			}{cname: cname, addrs: addrs, err: err, server: server}
		}()
	}
	var lastErr error
	for i := 0; i < len(servers); i++ {
		select {
		case res := <-results:
			if debugLookup {
				if res.err != nil {
					logging.Infof("[DNS-LOOKUP] SRV response server=%s error=%v", res.server, res.err)
				} else {
					logging.Infof("[DNS-LOOKUP] SRV response server=%s records=%d", res.server, len(res.addrs))
				}
			}
			if res.err == nil && len(res.addrs) > 0 {
				return res.cname, res.addrs, nil
			}
			if res.err != nil {
				lastErr = res.err
			}
		case <-ctx.Done():
			if debugLookup {
				logging.Infof("[DNS-LOOKUP] SRV query=%s timeout=%v", service, ctx.Err())
			}
			return "", nil, ctx.Err()
		}
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("DNS SRV lookup failed for %s", service)
	}
	return "", nil, lastErr
}

// LookupHostWithServers performs host (A/AAAA) lookup against specific nameservers.
func LookupHostWithServers(hostname string, servers []string) ([]string, error) {
	if len(servers) == 0 {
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
	}, len(servers))
	if debugLookup {
		logging.Infof("[DNS-LOOKUP] A/AAAA query=%s servers=%s", hostname, strings.Join(servers, ", "))
	}
	for _, server := range servers {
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
	for i := 0; i < len(servers); i++ {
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

// LookupAddrWithServers performs reverse DNS (PTR) lookup against specific nameservers.
func LookupAddrWithServers(ipAddr string, servers []string) ([]string, error) {
	if len(servers) == 0 {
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
	}, len(servers))
	if debugLookup {
		logging.Infof("[DNS-LOOKUP] PTR query=%s servers=%s", ipAddr, strings.Join(servers, ", "))
	}
	for _, server := range servers {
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
	for i := 0; i < len(servers); i++ {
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

// LookupSRVWithFallback performs SRV lookup with preferred and fallback nameservers.
func LookupSRVWithFallback(service string, preferred []string, fallback []string) (string, []*net.SRV, error) {
	if len(preferred) == 0 {
		return LookupSRVWithServers(service, fallback)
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

// LookupHostWithFallback performs host (A/AAAA) lookup with preferred and fallback nameservers.
func LookupHostWithFallback(hostname string, preferred []string, fallback []string) ([]string, error) {
	if len(preferred) == 0 {
		return LookupHostWithServers(hostname, fallback)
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

// LookupAddrWithFallback performs reverse DNS (PTR) lookup with preferred and fallback nameservers.
func LookupAddrWithFallback(ipAddr string, preferred []string, fallback []string) ([]string, error) {
	if len(preferred) == 0 {
		return LookupAddrWithServers(ipAddr, fallback)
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
