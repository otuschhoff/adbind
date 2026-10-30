package discovery

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"sync"

	locate "github.com/otuschhoff/adbind/ad/discovery"
	"github.com/otuschhoff/adbind/ad/internal/kdc"
)

// DialContext uses the locator's addresses, never an ambient DNS resolver.
// Credential owners select this automatically unless given an explicit dialer.
func (provider *Provider) DialContext(ctx context.Context, network, address string) (connection net.Conn, resultErr error) {
	if ctx == nil || network != "udp" && network != "tcp" {
		return nil, fmt.Errorf("bounded UDP/TCP dial context required")
	}
	snapshot, err := provider.locator.Snapshot(locate.RoleKerberos)
	if err != nil {
		return nil, err
	}
	var addresses []string
	for _, candidate := range snapshot.Candidates {
		if candidate.Address() == address {
			for _, ip := range candidate.Addresses {
				addresses = append(addresses, net.JoinHostPort(ip.String(), strconv.Itoa(int(candidate.Port))))
			}
			break
		}
	}
	if len(addresses) == 0 {
		return nil, fmt.Errorf("KDC address is not in the locator snapshot")
	}
	work, cancel := context.WithTimeout(ctx, kdc.DialTimeout)
	type result struct {
		connection net.Conn
		err        error
	}
	results, jobs := make(chan result, len(addresses)), make(chan string, len(addresses))
	for _, target := range addresses {
		jobs <- target
	}
	close(jobs)
	var workers sync.WaitGroup
	for range min(len(addresses), 2) {
		workers.Go(func() {
			for target := range jobs {
				if work.Err() != nil {
					return
				}
				conn, err := (&net.Dialer{}).DialContext(work, network, target)
				results <- result{conn, err}
			}
		})
	}
	defer func() {
		cancel()
		workers.Wait()
		close(results)
		var cleanupErr error
		for result := range results {
			if result.connection != nil {
				cleanupErr = errors.Join(cleanupErr, result.connection.Close())
			}
		}
		if cleanupErr != nil {
			if connection != nil {
				cleanupErr = errors.Join(cleanupErr, connection.Close())
				connection = nil
			}
			resultErr = errors.Join(resultErr, cleanupErr)
		}
	}()
	var failures []error
	for range addresses {
		select {
		case <-work.Done():
			return nil, errors.Join(append(failures, work.Err())...)
		case result := <-results:
			if result.err == nil {
				return result.connection, nil
			}
			failures = append(failures, result.err)
		}
	}
	return nil, errors.Join(failures...)
}
