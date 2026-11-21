package adclient_test

import (
	"context"
	"crypto/x509"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/ad/adclient"
	"github.com/otuschhoff/adbind/ad/observe"
)

func TestBrokerRejectedGenerationReleaseIsJoinedByClose(t *testing.T) {
	b, peer := newBroker(t), newBrokerPeer(t, "tls")
	b.identity.Generation = 2
	owner, _ := brokerClient(t, b, peer, nil)
	if _, err := owner.Search(t.Context(), brokerSearch()); err != nil {
		t.Fatal(err)
	}
	entered, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	unblock := func() { once.Do(func() { close(release) }) }
	defer unblock()
	b.mu.Lock()
	b.identity.Generation = 1
	b.releaseHook = func() { close(entered); <-release }
	b.mu.Unlock()
	done := make(chan error, 1)
	go func() { _, err := owner.Search(t.Context(), brokerSearch()); done <- err }()
	<-entered
	cleanup, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()
	if err := owner.Close(cleanup); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("Close returned before rejected lease Release drained", err)
	}
	unblock()
	if err := <-done; !errors.Is(err, adclient.ErrAuthenticationInvalidated) {
		t.Fatal("rejected generation classification lost", err)
	}
	if err := owner.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
}

func TestBrokerLateCloseCannotPublishSuccessfulRead(t *testing.T) {
	b, peer := newBroker(t), newBrokerPeer(t, "tls")
	entered, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	unblock := func() { once.Do(func() { close(release) }) }
	defer unblock()
	owner, _ := brokerClient(t, b, peer, func(options *adclient.Options) {
		options.Hooks.Trace = func(_ context.Context, event observe.TraceEvent) {
			if event.Operation == "ad_search" && event.Phase == observe.TraceCompleted {
				close(entered)
				<-release
			}
		}
	})
	done := make(chan error, 1)
	go func() {
		rows, err := owner.Search(t.Context(), brokerSearch())
		if len(rows) != 0 {
			done <- errors.New("late Close leaked successful rows")
			return
		}
		done <- err
	}()
	<-entered
	cleanup, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()
	if err := owner.Close(cleanup); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("Close failed to join operation hook", err)
	}
	unblock()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatal("late closed operation reported success", err)
	}
	if err := owner.Close(t.Context()); err != nil || b.contexts.Load() != b.deleted.Load() || b.validity.Err() != nil {
		t.Fatal("late Close failed to clean only borrowed session", err)
	}
}

func TestBrokerTLSVerificationFailureNeverCreatesSecurityContext(t *testing.T) {
	t.Parallel()
	b, peer := newBroker(t), newBrokerPeer(t, "tls")
	peer.tcp = true
	other := newBrokerPeer(t, "tls")
	owner, _ := brokerClient(t, b, peer, func(options *adclient.Options) { options.Trust = other.trust })
	var authority x509.UnknownAuthorityError
	if rows, err := owner.Search(t.Context(), brokerSearch()); !errors.As(err, &authority) || rows != nil ||
		b.contexts.Load() != 0 || b.acquired.Load() != b.released.Load() || peer.searches.Load() != 0 {
		t.Fatal("TLS verification failure reached authentication/search", rows, err)
	}
}

type brokerAcquireFunc func(context.Context) (adclient.AuthenticationLease, error)

//nolint:ireturn // Implements the Authenticator contract.
func (acquire brokerAcquireFunc) Acquire(ctx context.Context) (adclient.AuthenticationLease, error) {
	return acquire(ctx)
}

func TestBrokerLeaseReturnedWithErrorIsReleasedWithoutNetworkWork(t *testing.T) {
	b, peer := newBroker(t), newBrokerPeer(t, "tls")
	owner, shared := brokerClient(t, b, peer, func(options *adclient.Options) {
		options.Authentication = brokerAcquireFunc(func(ctx context.Context) (adclient.AuthenticationLease, error) {
			lease, err := b.Acquire(ctx)
			return lease, errors.Join(err, errBrokerLocked)
		})
	})
	if rows, err := owner.Search(t.Context(), brokerSearch()); !errors.Is(err, errBrokerLocked) || rows != nil ||
		b.acquired.Load() != 1 || b.released.Load() != 1 || peer.dials.Load() != 0 || shared.Inventory().LDAP.Generation != 0 {
		t.Fatal("error-associated lease leaked or started discovery", rows, err)
	}
}

func TestBrokerRevocationDuringReleaseCannotPublishSuccessfulRead(t *testing.T) {
	b, peer := newBroker(t), newBrokerPeer(t, "tls")
	b.releaseHook = func() { b.cancel(errBrokerLocked) }
	owner, _ := brokerClient(t, b, peer, nil)
	if rows, err := owner.Search(t.Context(), brokerSearch()); !errors.Is(err, adclient.ErrAuthenticationInvalidated) ||
		!errors.Is(err, errBrokerLocked) || rows != nil || peer.searches.Load() != 1 ||
		b.acquired.Load() != 1 || b.released.Load() != 1 || b.contexts.Load() != b.deleted.Load() {
		t.Fatal("Release revocation leaked successful rows or context ownership", rows, err)
	}
}

func TestBrokerCooperativeAcquireCancellation(t *testing.T) {
	for _, deadline := range []bool{false, true} {
		t.Run(map[bool]string{false: "canceled", true: "deadline"}[deadline], func(t *testing.T) {
			b, peer := newBroker(t), newBrokerPeer(t, "tls")
			entered := make(chan struct{})
			owner, shared := brokerClient(t, b, peer, func(options *adclient.Options) {
				options.Authentication = brokerAcquireFunc(func(ctx context.Context) (adclient.AuthenticationLease, error) {
					close(entered)
					<-ctx.Done()
					return nil, ctx.Err()
				})
			})
			ctx, cancel := context.WithCancel(t.Context())
			want := context.Canceled
			if deadline {
				cancel()
				ctx, cancel = context.WithTimeout(t.Context(), time.Second)
				want = context.DeadlineExceeded
			}
			defer cancel()
			done := make(chan error, 1)
			go func() {
				rows, err := owner.Search(ctx, brokerSearch())
				if len(rows) != 0 {
					done <- errors.New("canceled Acquire published rows")
					return
				}
				done <- err
			}()
			<-entered
			if !deadline {
				cancel()
			}
			if err := <-done; !errors.Is(err, want) || peer.dials.Load() != 0 ||
				shared.Inventory().LDAP.Generation != 0 || b.acquired.Load() != 0 {
				t.Fatal("canceled Acquire performed discovery/authentication", err)
			}
			if err := owner.Close(t.Context()); err != nil || shared.Inventory().Closed || b.validity.Err() != nil {
				t.Fatal("canceled Acquire cleanup damaged borrowed owners", err)
			}
		})
	}
}
