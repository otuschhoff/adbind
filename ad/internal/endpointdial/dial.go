// Package endpointdial dials explicit address sets with bounded, joined work.
package endpointdial

import (
	"context"
	"errors"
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

type dialResult struct {
	connection net.Conn
	err        error
}

// Dial tries the supplied UDP or TCP addresses with at most two concurrent
// attempts. It cancels and joins the workers and closes other connections
// before returning a selected connection to the caller.
func Dial(
	ctx context.Context,
	network string,
	addresses []string,
	timeout time.Duration,
	dial func(context.Context, string, string) (net.Conn, error),
) (net.Conn, error) {
	if ctx == nil || len(addresses) == 0 || timeout <= 0 || network != "udp" && network != "tcp" {
		return nil, errors.New("explicit bounded UDP/TCP addresses required")
	}
	if dial == nil {
		dial = (&net.Dialer{}).DialContext
	}
	work, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	// Reserve one result slot per address so workers can exit before the drain.
	results := make(chan dialResult, len(addresses))
	jobs := make(chan string, len(addresses))
	for _, target := range addresses {
		jobs <- target
	}
	close(jobs)
	const maxConcurrentDials = 2
	var workers sync.WaitGroup
	for range min(len(addresses), maxConcurrentDials) {
		workers.Go(func() {
			dialAddresses(work, network, jobs, results, dial)
		})
	}
	var selected dialResult
	func() {
		var cleanupErr error
		// Join and drain even if a losing connection's Close panics.
		defer func() {
			cancel()
			workers.Wait()
			close(results)
			selected.connection, selected.err = finishDial(ctx, selected, cleanupErr, results)
		}()
		selected, cleanupErr = selectConnection(work, results, len(addresses))
	}()
	return selected.connection, selected.err
}

func dialAddresses(
	ctx context.Context,
	network string,
	jobs <-chan string,
	results chan<- dialResult,
	dial func(context.Context, string, string) (net.Conn, error),
) {
	for target := range jobs {
		if ctx.Err() != nil {
			return
		}
		conn, err := dial(ctx, network, target)
		if conn == nil && err == nil {
			err = errors.New("dialer returned no connection")
		}
		results <- dialResult{connection: conn, err: err}
	}
}

func selectConnection(ctx context.Context, results <-chan dialResult, count int) (dialResult, error) {
	var cleanupErr error
	var failures []error
	for range count {
		select {
		case <-ctx.Done():
			return dialResult{err: errors.Join(append(failures, ctx.Err())...)}, cleanupErr
		case result := <-results:
			if result.err == nil {
				return result, cleanupErr
			}
			if result.connection != nil {
				closeErr := result.connection.Close()
				cleanupErr = errors.Join(cleanupErr, closeErr)
				result.err = errors.Join(result.err, closeErr)
			}
			failures = append(failures, result.err)
		}
	}
	return dialResult{err: errors.Join(failures...)}, cleanupErr
}

func finishDial(ctx context.Context, selected dialResult, cleanupErr error, results <-chan dialResult) (net.Conn, error) {
	for result := range results {
		if result.connection != nil {
			cleanupErr = errors.Join(cleanupErr, result.connection.Close())
		}
	}
	resultErr := errors.Join(selected.err, ctx.Err())
	if resultErr == nil && cleanupErr == nil {
		return selected.connection, nil
	}
	if selected.connection != nil {
		cleanupErr = errors.Join(cleanupErr, selected.connection.Close())
	}
	return nil, errors.Join(resultErr, cleanupErr)
}
