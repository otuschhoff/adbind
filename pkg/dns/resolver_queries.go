package dns

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/otuschhoff/adbind/pkg/logging"
	"github.com/otuschhoff/adbind/pkg/netutil"
)

const (
	dnsServerQueryTimeout         = 5 * time.Second
	dnsServerAttemptTimeout       = 2 * time.Second
	maxConcurrentDNSServerQueries = 4
)

// lookupSRVWithServers queries SRV records from explicit servers.
func (r *resolver) lookupSRVWithServers(ctx context.Context, service string, servers []string) (string, []*net.SRV, error) {
	ctx, cancel := context.WithTimeout(ctx, dnsServerQueryTimeout)
	var workers sync.WaitGroup
	defer workers.Wait()
	defer cancel()
	dialServers := filterDialableDNSServers(servers)
	if len(dialServers) == 0 {
		return "", nil, fmt.Errorf("no servers configured")
	}

	// Race queries to all servers with timing and server tracking
	type srvResult struct {
		server   string
		cname    string
		records  []*net.SRV
		err      error
		duration time.Duration
	}

	resultCh := make(chan srvResult)
	if r.debug {
		logging.Infof("[DNS-LOOKUP] SRV query %s: sending to %d servers: %v", service, len(dialServers), dialServers)
	}

	startTime := time.Now()
	jobs := make(chan string, len(dialServers))
	for _, server := range dialServers {
		jobs <- server
	}
	close(jobs)
	count := min(len(dialServers), maxConcurrentDNSServerQueries)
	for worker := 0; worker < count; worker++ {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for server := range jobs {
				if ctx.Err() != nil {
					return
				}
				s := server
				queryStart := time.Now()
				endpoint := normalizeDNSServerEndpoint(s, "53")
				if r.debug {
					logging.Debugf("[DNS-LOOKUP] SRV query %s -> %s (START)", service, endpoint)
				}
				resolver := &net.Resolver{
					PreferGo: true,
					Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
						d := net.Dialer{Timeout: dnsServerAttemptTimeout, Control: netutil.GuardLocalProxyDial}
						return d.DialContext(ctx, network, endpoint)
					},
				}
				complete, admitted := beginDNSAttempt(service, s)
				attemptCtx, cancelAttempt := context.WithTimeout(ctx, dnsServerAttemptTimeout)
				var cname string
				var records []*net.SRV
				var err error
				if admitted {
					cname, records, err = resolver.LookupSRV(attemptCtx, "", "", service)
				} else {
					err = &net.DNSError{Err: "DNS endpoint in backoff", IsTemporary: true, Name: service}
				}
				cancelAttempt()
				if admitted {
					if ctx.Err() != nil {
						complete(context.Canceled)
					} else {
						complete(err)
					}
				}
				duration := time.Since(queryStart)
				if err != nil {
					if r.debug {
						logging.Debugf("[DNS-LOOKUP] SRV query %s -> %s (ERROR in %v): %v", service, endpoint, duration, err)
					}
				} else {
					if r.debug {
						logging.Debugf("[DNS-LOOKUP] SRV query %s -> %s (OK in %v): %d records", service, endpoint, duration, len(records))
					}
				}
				result := srvResult{
					server:   s,
					cname:    cname,
					records:  records,
					err:      err,
					duration: duration,
				}
				select {
				case resultCh <- result:
				case <-ctx.Done():
					return
				}
			}
		}()
	}

	// Wait for first successful result or timeout
	timeout := time.After(dnsServerQueryTimeout)
	var receivedResults []srvResult
	for i := 0; i < len(dialServers); i++ {
		select {
		case result := <-resultCh:
			receivedResults = append(receivedResults, result)
			if result.err == nil && result.records != nil {
				totalDuration := time.Since(startTime)
				if r.debug {
					logging.Infof("[DNS-LOOKUP] SRV query %s: WINNER %s (%v response, %v total)", service, normalizeDNSServerEndpoint(result.server, "53"), result.duration, totalDuration)
				}
				return result.cname, result.records, nil
			}
		case <-timeout:
			if r.debug {
				var status []string
				for _, res := range receivedResults {
					if res.err != nil {
						status = append(status, fmt.Sprintf("%s (err in %v)", res.server, res.duration))
					} else {
						status = append(status, fmt.Sprintf("%s (ok in %v)", res.server, res.duration))
					}
				}
				logging.Infof("[DNS-LOOKUP] SRV query %s timeout: received %d/%d responses: %v", service, len(receivedResults), len(dialServers), status)
			}
			return "", nil, fmt.Errorf("SRV lookup timeout")
		case <-ctx.Done():
			return "", nil, ctx.Err()
		}
	}

	if r.debug && len(receivedResults) > 0 {
		var status []string
		for _, res := range receivedResults {
			if res.err != nil {
				status = append(status, fmt.Sprintf("%s (err in %v)", res.server, res.duration))
			} else {
				status = append(status, fmt.Sprintf("%s (ok in %v)", res.server, res.duration))
			}
		}
		logging.Infof("[DNS-LOOKUP] SRV query %s: all responses failed: %v", service, status)
	}
	failures := make([]error, 0, len(receivedResults))
	for _, result := range receivedResults {
		if result.err != nil {
			failures = append(failures, fmt.Errorf("%s: %w", result.server, result.err))
		}
	}
	return "", nil, errors.Join(failures...)
}

// lookupHostWithServers queries A/AAAA records from explicit servers.
func (r *resolver) lookupHostWithServers(ctx context.Context, hostname string, servers []string) ([]string, error) {
	ctx, cancel := context.WithTimeout(ctx, dnsServerQueryTimeout)
	var workers sync.WaitGroup
	defer workers.Wait()
	defer cancel()
	dialServers := filterDialableDNSServers(servers)
	if len(dialServers) == 0 {
		return nil, fmt.Errorf("no servers configured")
	}

	// Race queries to all servers with timing and server tracking
	type hostResult struct {
		server    string
		addresses []string
		err       error
		duration  time.Duration
	}

	resultCh := make(chan hostResult)
	if r.debug {
		logging.Infof("[DNS-LOOKUP] A/AAAA query %s: sending to %d servers: %v", hostname, len(dialServers), dialServers)
	}

	startTime := time.Now()
	jobs := make(chan string, len(dialServers))
	for _, server := range dialServers {
		jobs <- server
	}
	close(jobs)
	count := min(len(dialServers), maxConcurrentDNSServerQueries)
	for worker := 0; worker < count; worker++ {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for server := range jobs {
				if ctx.Err() != nil {
					return
				}
				s := server
				queryStart := time.Now()
				endpoint := normalizeDNSServerEndpoint(s, "53")
				if r.debug {
					logging.Debugf("[DNS-LOOKUP] A/AAAA query %s -> %s (START)", hostname, endpoint)
				}
				resolver := &net.Resolver{
					PreferGo: true,
					Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
						d := net.Dialer{Timeout: dnsServerAttemptTimeout, Control: netutil.GuardLocalProxyDial}
						return d.DialContext(ctx, network, endpoint)
					},
				}
				complete, admitted := beginDNSAttempt(hostname, s)
				attemptCtx, cancelAttempt := context.WithTimeout(ctx, dnsServerAttemptTimeout)
				var addresses []string
				var err error
				if admitted {
					addresses, err = resolver.LookupHost(attemptCtx, hostname)
				} else {
					err = &net.DNSError{Err: "DNS endpoint in backoff", IsTemporary: true, Name: hostname}
				}
				cancelAttempt()
				if admitted {
					if ctx.Err() != nil {
						complete(context.Canceled)
					} else {
						complete(err)
					}
				}
				duration := time.Since(queryStart)
				if err != nil {
					if r.debug {
						logging.Debugf("[DNS-LOOKUP] A/AAAA query %s -> %s (ERROR in %v): %v", hostname, endpoint, duration, err)
					}
				} else {
					if r.debug {
						logging.Debugf("[DNS-LOOKUP] A/AAAA query %s -> %s (OK in %v): %v", hostname, endpoint, duration, addresses)
					}
				}
				result := hostResult{
					server:    s,
					addresses: addresses,
					err:       err,
					duration:  duration,
				}
				select {
				case resultCh <- result:
				case <-ctx.Done():
					return
				}
			}
		}()
	}

	// Wait for first successful result or timeout
	timeout := time.After(dnsServerQueryTimeout)
	var receivedResults []hostResult
	for i := 0; i < len(dialServers); i++ {
		select {
		case result := <-resultCh:
			receivedResults = append(receivedResults, result)
			if result.err == nil && result.addresses != nil {
				totalDuration := time.Since(startTime)
				if r.debug {
					logging.Infof("[DNS-LOOKUP] A/AAAA query %s: WINNER %s (%v response, %v total)", hostname, normalizeDNSServerEndpoint(result.server, "53"), result.duration, totalDuration)
				}
				return result.addresses, nil
			}
		case <-timeout:
			if r.debug {
				var status []string
				for _, res := range receivedResults {
					if res.err != nil {
						status = append(status, fmt.Sprintf("%s (err in %v)", res.server, res.duration))
					} else {
						status = append(status, fmt.Sprintf("%s (ok in %v)", res.server, res.duration))
					}
				}
				logging.Infof("[DNS-LOOKUP] A/AAAA query %s timeout: received %d/%d responses: %v", hostname, len(receivedResults), len(dialServers), status)
			}
			return nil, fmt.Errorf("host lookup timeout")
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}

	if r.debug && len(receivedResults) > 0 {
		var status []string
		for _, res := range receivedResults {
			if res.err != nil {
				status = append(status, fmt.Sprintf("%s (err in %v)", res.server, res.duration))
			} else {
				status = append(status, fmt.Sprintf("%s (ok in %v)", res.server, res.duration))
			}
		}
		logging.Infof("[DNS-LOOKUP] A/AAAA query %s: all responses failed: %v", hostname, status)
	}
	failures := make([]error, 0, len(receivedResults))
	for _, result := range receivedResults {
		if result.err != nil {
			failures = append(failures, fmt.Errorf("%s: %w", result.server, result.err))
		}
	}
	return nil, errors.Join(failures...)
}

// lookupAddrWithServers queries PTR records from explicit servers.
func (r *resolver) lookupAddrWithServers(ctx context.Context, ipAddr string, servers []string) ([]string, error) {
	ctx, cancel := context.WithTimeout(ctx, dnsServerQueryTimeout)
	var workers sync.WaitGroup
	defer workers.Wait()
	defer cancel()
	dialServers := filterDialableDNSServers(servers)
	if len(dialServers) == 0 {
		return nil, fmt.Errorf("no servers configured")
	}

	// Race queries to all servers with timing and server tracking
	type addrResult struct {
		server   string
		names    []string
		err      error
		duration time.Duration
	}

	resultCh := make(chan addrResult)
	if r.debug {
		logging.Infof("[DNS-LOOKUP] PTR query %s: sending to %d servers: %v", ipAddr, len(dialServers), dialServers)
	}

	startTime := time.Now()
	jobs := make(chan string, len(dialServers))
	for _, server := range dialServers {
		jobs <- server
	}
	close(jobs)
	count := min(len(dialServers), maxConcurrentDNSServerQueries)
	for worker := 0; worker < count; worker++ {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for server := range jobs {
				if ctx.Err() != nil {
					return
				}
				s := server
				queryStart := time.Now()
				endpoint := normalizeDNSServerEndpoint(s, "53")
				if r.debug {
					logging.Debugf("[DNS-LOOKUP] PTR query %s -> %s (START)", ipAddr, endpoint)
				}
				resolver := &net.Resolver{
					PreferGo: true,
					Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
						d := net.Dialer{Timeout: dnsServerAttemptTimeout, Control: netutil.GuardLocalProxyDial}
						return d.DialContext(ctx, network, endpoint)
					},
				}
				complete, admitted := beginDNSAttempt(ipAddr, s)
				attemptCtx, cancelAttempt := context.WithTimeout(ctx, dnsServerAttemptTimeout)
				var names []string
				var err error
				if admitted {
					names, err = resolver.LookupAddr(attemptCtx, ipAddr)
				} else {
					err = &net.DNSError{Err: "DNS endpoint in backoff", IsTemporary: true, Name: ipAddr}
				}
				cancelAttempt()
				if admitted {
					if ctx.Err() != nil {
						complete(context.Canceled)
					} else {
						complete(err)
					}
				}
				duration := time.Since(queryStart)
				if err != nil {
					if r.debug {
						logging.Debugf("[DNS-LOOKUP] PTR query %s -> %s (ERROR in %v): %v", ipAddr, endpoint, duration, err)
					}
				} else {
					if r.debug {
						logging.Debugf("[DNS-LOOKUP] PTR query %s -> %s (OK in %v): %v", ipAddr, endpoint, duration, names)
					}
				}
				result := addrResult{
					server:   s,
					names:    names,
					err:      err,
					duration: duration,
				}
				select {
				case resultCh <- result:
				case <-ctx.Done():
					return
				}
			}
		}()
	}

	// Wait for first successful result or timeout
	timeout := time.After(dnsServerQueryTimeout)
	var receivedResults []addrResult
	for i := 0; i < len(dialServers); i++ {
		select {
		case result := <-resultCh:
			receivedResults = append(receivedResults, result)
			if result.err == nil && result.names != nil {
				totalDuration := time.Since(startTime)
				if r.debug {
					logging.Infof("[DNS-LOOKUP] PTR query %s: WINNER %s (%v response, %v total)", ipAddr, normalizeDNSServerEndpoint(result.server, "53"), result.duration, totalDuration)
				}
				return result.names, nil
			}
		case <-timeout:
			if r.debug {
				var status []string
				for _, res := range receivedResults {
					if res.err != nil {
						status = append(status, fmt.Sprintf("%s (err in %v)", res.server, res.duration))
					} else {
						status = append(status, fmt.Sprintf("%s (ok in %v)", res.server, res.duration))
					}
				}
				logging.Infof("[DNS-LOOKUP] PTR query %s timeout: received %d/%d responses: %v", ipAddr, len(receivedResults), len(dialServers), status)
			}
			return nil, fmt.Errorf("PTR lookup timeout")
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}

	if r.debug && len(receivedResults) > 0 {
		var status []string
		for _, res := range receivedResults {
			if res.err != nil {
				status = append(status, fmt.Sprintf("%s (err in %v)", res.server, res.duration))
			} else {
				status = append(status, fmt.Sprintf("%s (ok in %v)", res.server, res.duration))
			}
		}
		logging.Infof("[DNS-LOOKUP] PTR query %s: all responses failed: %v", ipAddr, status)
	}
	failures := make([]error, 0, len(receivedResults))
	for _, result := range receivedResults {
		if result.err != nil {
			failures = append(failures, fmt.Errorf("%s: %w", result.server, result.err))
		}
	}
	return nil, errors.Join(failures...)
}
