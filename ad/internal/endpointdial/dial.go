// Package endpointdial dials explicit address sets with bounded, joined work.
package endpointdial

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/otuschhoff/adbind/ad/observe"
)

// DialObserved instruments only numeric dials that actually start. The
// enclosing protocol exchange remains a separate scope and counting category.
func DialObserved(ctx context.Context, network string, addresses []string, timeout time.Duration,
	dial func(context.Context, string, string) (net.Conn, error), hooks observe.Hooks, protocol string,
) (net.Conn, error) {
	if dial == nil {
		dial = (&net.Dialer{}).DialContext
	}
	return Dial(ctx, network, addresses, timeout, func(ctx context.Context, network, address string) (net.Conn, error) {
		ctx, finish := hooks.StartAttempt(ctx, observe.ConnectionTrace,
			observe.ExchangeEvent{Protocol: protocol, Request: "connect", Server: address, Transport: network})
		connection, err := dial(ctx, network, address)
		peer := ""
		if connection != nil && connection.RemoteAddr() != nil {
			peer = connection.RemoteAddr().String()
		}
		if connection == nil && err == nil {
			err = errors.New("dialer returned no connection")
		}
		finish(peer, false, err)
		return connection, err
	})
}

func Dial(ctx context.Context, network string, addresses []string, timeout time.Duration, dial func(context.Context, string, string) (net.Conn, error)) (connection net.Conn, resultErr error) {
	if ctx == nil || len(addresses) == 0 || timeout <= 0 || network != "udp" && network != "tcp" {
		return nil, fmt.Errorf("explicit bounded UDP/TCP addresses required")
	}
	if dial == nil {
		dial = (&net.Dialer{}).DialContext
	}
	work, cancel := context.WithTimeout(ctx, timeout)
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
				conn, err := dial(work, network, target)
				if conn == nil && err == nil {
					err = errors.New("dialer returned no connection")
				}
				results <- result{conn, err}
			}
		})
	}
	var cleanupErr error
	defer func() {
		cancel()
		workers.Wait()
		close(results)
		for result := range results {
			if result.connection != nil {
				cleanupErr = errors.Join(cleanupErr, result.connection.Close())
			}
		}
		resultErr = errors.Join(resultErr, ctx.Err())
		if cleanupErr != nil || resultErr != nil {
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
			if result.connection != nil {
				closeErr := result.connection.Close()
				cleanupErr = errors.Join(cleanupErr, closeErr)
				result.err = errors.Join(result.err, closeErr)
			}
			failures = append(failures, result.err)
		}
	}
	return nil, errors.Join(failures...)
}
