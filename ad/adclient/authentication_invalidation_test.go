package adclient_test

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/ad/adclient"
	"github.com/otuschhoff/adbind/ad/directory"
	"github.com/otuschhoff/adbind/ad/observe"
)

func TestBrokerWarmSessionExpiry(t *testing.T) {
	b, peer := newBroker(t), newBrokerPeer(t, "tls")
	deadline, cancel := context.WithTimeout(b.validity, time.Second)
	defer cancel()
	b.validity = deadline
	owner, _ := brokerClient(t, b, peer, nil)
	if _, err := owner.Search(t.Context(), brokerSearch()); err != nil {
		t.Fatal(err)
	}
	<-deadline.Done()
	if rows, err := owner.Search(t.Context(), brokerSearch()); !errors.Is(err, adclient.ErrAuthenticationInvalidated) ||
		!errors.Is(err, context.DeadlineExceeded) || rows != nil || peer.dials.Load() != 1 || b.deleted.Load() != 1 {
		t.Fatal("expired warm authentication reused or error lost", rows, err)
	}
}

func TestBrokerFinalGuardsCoverTypedReadsAndRefresh(t *testing.T) {
	for _, stage := range []string{"ad_find_unique", "ad_refresh"} {
		t.Run(stage, func(t *testing.T) {
			b, peer := newBroker(t), newBrokerPeer(t, "tls")
			owner, _ := brokerClient(t, b, peer, func(options *adclient.Options) {
				options.Hooks.Trace = func(_ context.Context, event observe.TraceEvent) {
					if event.Operation == stage && event.Phase == observe.TraceCompleted {
						b.mu.Lock()
						b.cancel(errBrokerLocked)
						b.mu.Unlock()
					}
				}
			})
			switch stage {
			case "ad_refresh":
				result, err := owner.Refresh(t.Context())
				if !errors.Is(err, adclient.ErrAuthenticationInvalidated) || len(result.LDAP.Candidates)+len(result.Kerberos.Candidates) != 0 {
					t.Fatal("late refresh returned authorized topology", result, err)
				}
			default:
				selector, err := directory.UserBySAM("alice")
				if err != nil {
					t.Fatal(err)
				}
				entry, err := owner.FindUnique(t.Context(), selector, []string{"mail"})
				if !errors.Is(err, adclient.ErrAuthenticationInvalidated) || entry != nil {
					t.Fatal("late typed read published an entry", entry, err)
				}
			}
			if b.acquired.Load() != 1 || b.released.Load() != 1 || b.contexts.Load() != b.deleted.Load() {
				t.Fatal("typed read/refresh failed to release operation ownership")
			}
		})
	}
}

type blockedBroker struct {
	delegate *broker
	entered  chan struct{}
	release  chan struct{}
	once     sync.Once
}

//nolint:ireturn // Implements the Authenticator contract.
func (b *blockedBroker) Acquire(ctx context.Context) (adclient.AuthenticationLease, error) {
	b.once.Do(func() { close(b.entered) })
	<-b.release // Deliberately noncooperative consumer: cleanup must report it.
	return b.delegate.Acquire(ctx)
}

func TestBrokerCleanupDeadlineReportsUnfinishedBorrowedCallback(t *testing.T) {
	b, peer := newBroker(t), newBrokerPeer(t, "tls")
	blocked := &blockedBroker{delegate: b, entered: make(chan struct{}), release: make(chan struct{})}
	var release sync.Once
	unblock := func() { release.Do(func() { close(blocked.release) }) }
	defer unblock()
	owner, shared := brokerClient(t, b, peer, func(options *adclient.Options) { options.Authentication = blocked })
	done := make(chan error, 1)
	go func() { _, err := owner.Search(t.Context(), brokerSearch()); done <- err }()
	<-blocked.entered
	cleanup, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()
	if err := owner.Close(cleanup); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("unfinished callback drain hidden", err)
	}
	if _, err := owner.Search(t.Context(), brokerSearch()); !errors.Is(err, adclient.ErrClosed) {
		t.Fatal("expired Close reopened admission", err)
	}
	unblock()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatal("late broker completion admitted work", err)
	}
	if err := owner.Close(t.Context()); err != nil || b.validity.Err() != nil || shared.Inventory().Closed || peer.dials.Load() != 0 {
		t.Fatal("repeat cleanup failed or destroyed borrowed owners", err)
	}
}

func TestBrokerRefreshRequiresAuthorizationWithoutBinding(t *testing.T) {
	b, peer := newBroker(t), newBrokerPeer(t, "tls")
	owner, shared := brokerClient(t, b, peer, nil)
	result, err := owner.Refresh(t.Context())
	if err != nil || len(result.LDAP.Candidates) != 1 || len(result.Kerberos.Candidates) != 1 ||
		b.acquired.Load() != 1 || b.released.Load() != 1 || b.contexts.Load() != 0 || peer.dials.Load() != 0 {
		t.Fatal("Refresh authorization performed unnecessary authentication", result, err)
	}
	before := shared.Inventory()
	b.mu.Lock()
	b.locked = true
	b.mu.Unlock()
	if _, err := owner.Refresh(t.Context()); !errors.Is(err, errBrokerLocked) ||
		shared.Inventory().LDAP.Generation != before.LDAP.Generation || shared.Inventory().Kerberos.Generation != before.Kerberos.Generation {
		t.Fatal("denied Refresh bypassed operation admission", err)
	}
}
