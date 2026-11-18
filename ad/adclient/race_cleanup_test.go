package adclient_test

import (
	"context"
	"errors"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/ad/adclient"
	"github.com/otuschhoff/adbind/ad/observe"
)

type raceCloseConnection struct {
	net.Conn
	before func()
	once   sync.Once
	err    error
}

func TestRaceCancellationDuringBrokerRelease(t *testing.T) {
	t.Parallel()
	for _, protection := range []string{"tls", "gss_seal"} {
		for _, mode := range []string{"caller", "view", "parent", "live"} {
			t.Run(protection+"/"+mode, func(t *testing.T) {
				t.Parallel()
				testRaceBrokerRelease(t, protection, mode)
			})
		}
	}
}

func testRaceBrokerRelease(t *testing.T, protection, mode string) {
	t.Helper()
	fixture := newRaceFixture(t, protection, "")
	fixture.resolver.targets = fixture.resolver.targets[:1]
	entered, permit := make(chan struct{}), make(chan struct{})
	unblock := sync.OnceFunc(func() { close(permit) })
	defer unblock()
	fixture.broker.releaseHook = func() { close(entered); <-permit }
	racer, err := fixture.owner.WithRacing(adclient.RaceOptions{
		Mode: adclient.RacePooled, MaxCandidates: 1, MaxConcurrentOperations: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancelCause(t.Context())
	defer cancel(nil)
	type result struct {
		rows []adclient.Entry
		from adclient.EndpointProvenance
		err  error
	}
	done := make(chan result, 1)
	go func() {
		rows, from, err := racer.SearchWithProvenance(ctx, brokerSearch(), adclient.SearchOptions{})
		done <- result{rows: rows, from: from, err: err}
	}()
	awaitRaceSignal(t, entered, "broker release")
	cause := errors.New("caller canceled during release")
	switch mode {
	case "caller":
		cancel(cause)
	case "view":
		assertRaceCloseWaits(t, racer.Close)
	case "parent":
		assertRaceCloseWaits(t, fixture.owner.Close)
	}
	unblock()
	select {
	case got := <-done:
		if got.from.DialAddress != fixture.peers[0].address || got.from.ConnectionID == 0 {
			t.Fatalf("lost completed exchange provenance: %+v", got.from)
		}
		if mode == "live" {
			if got.err != nil || len(got.rows) != 1 {
				t.Fatalf("live read: rows=%v error=%v", got.rows, got.err)
			}
		} else if got.rows != nil || !errors.Is(got.err, context.Canceled) {
			t.Fatalf("canceled read: rows=%v error=%v", got.rows, got.err)
		}
		if mode == "caller" && !errors.Is(got.err, cause) {
			t.Fatalf("caller cause lost: %v", got.err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("read did not return after broker release")
	}
	if err := fixture.owner.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	if b := fixture.broker; b.acquired.Load() != 1 || b.released.Load() != 1 || b.contexts.Load() != b.deleted.Load() {
		t.Fatal("broker work was replayed or not joined")
	}
	if peer := fixture.peers[0]; peer.dials.Load() != 1 || peer.searches.Load() != 1 {
		t.Fatal("protected read was not issued exactly once")
	}
}

func assertRaceCloseWaits(t *testing.T, closeOwner func(context.Context) error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()
	if err := closeOwner(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Close returned before broker or wire drain: %v", err)
	}
}

func awaitRaceSignal(t *testing.T, signal <-chan struct{}, stage string) {
	t.Helper()
	select {
	case <-signal:
	case <-time.After(5 * time.Second):
		t.Fatalf("%s did not start", stage)
	}
}

func TestRaceParentCloseCancelsActiveCandidates(t *testing.T) {
	t.Parallel()
	fixture := newRaceFixture(t, "gss_seal", "")
	socketClosing, permitClose := make(chan struct{}), make(chan struct{})
	unblock := sync.OnceFunc(func() { close(permitClose) })
	defer unblock()
	fixture.wrap = func(address string, connection net.Conn) net.Conn {
		if address != fixture.peers[0].address {
			return connection
		}
		return &raceCloseConnection{Conn: connection, before: func() {
			close(socketClosing)
			<-permitClose
		}}
	}
	racer, err := fixture.owner.WithRacing(adclient.RaceOptions{
		Mode: adclient.RaceSingleUse, MaxCandidates: 2, MaxConcurrentOperations: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	entered, permits := fixture.round()
	defer func() {
		for _, permit := range permits {
			close(permit)
		}
	}()
	done := make(chan error, 1)
	go func() { _, err := racer.Search(t.Context(), brokerSearch()); done <- err }()
	awaitRace(t, entered, 2)
	assertRaceCloseWaits(t, fixture.owner.Close)
	awaitRaceSignal(t, socketClosing, "candidate socket cancellation")
	if got := fixture.broker.released.Load(); got != 0 {
		t.Fatalf("released %d broker grants before the socket close drained", got)
	}
	unblock()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if err := fixture.owner.Close(ctx); err != nil {
		t.Fatalf("parent Close did not cancel and join active candidates: %v", err)
	}
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("active race did not return cancellation: %v", err)
		}
	case <-ctx.Done():
		t.Fatal("active race did not return")
	}
	if b := fixture.broker; b.acquired.Load() != 1 || b.released.Load() != 1 || b.contexts.Load() != 2 || b.deleted.Load() != 2 {
		t.Fatal("parent Close returned before broker or security context cleanup")
	}
	for _, peer := range fixture.peers {
		if peer.dials.Load() != 1 || peer.searches.Load() != 1 {
			t.Fatal("protected candidate was not issued exactly once")
		}
	}
}

func TestRaceCloseDrainsParentTraceBeforeReleasingGrant(t *testing.T) {
	t.Parallel()
	entered, release := make(chan struct{}), make(chan struct{})
	var unblock sync.Once
	fixture := newRaceFixtureWithHooks(t, "gss_seal", "", observe.Hooks{
		Trace: func(_ context.Context, event observe.TraceEvent) {
			if event.Operation == "ad_race_search" && event.Phase == observe.TraceCompleted {
				close(entered)
				<-release
			}
		},
	})
	t.Cleanup(func() { unblock.Do(func() { close(release) }) })
	racer, err := fixture.owner.WithRacing(adclient.RaceOptions{MaxCandidates: 2})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { _, err := racer.Search(t.Context(), brokerSearch()); done <- err }()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("parent trace did not complete")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()
	if err := racer.Close(ctx); !errors.Is(err, context.DeadlineExceeded) || fixture.broker.released.Load() != 0 {
		t.Fatal("Close/Release did not drain parent observer", err, fixture.broker.released.Load())
	}
	unblock.Do(func() { close(release) })
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatal("Close did not invalidate published result", err)
	}
	if err := racer.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
}

func (connection *raceCloseConnection) Close() error {
	connection.once.Do(func() {
		connection.before()
		connection.err = connection.Conn.Close()
	})
	return connection.err
}

func TestRaceCancelsLoserBeforeSingleUseWinnerCleanup(t *testing.T) {
	t.Parallel()
	fixture := newRaceFixture(t, "gss_seal", "")
	cleanupEntered, releaseCleanup, loserClosed := make(chan struct{}), make(chan struct{}), make(chan struct{})
	var release sync.Once
	t.Cleanup(func() { release.Do(func() { close(releaseCleanup) }) })
	fixture.wrap = func(address string, connection net.Conn) net.Conn {
		return &raceCloseConnection{Conn: connection, before: func() {
			if address == fixture.peers[0].address {
				close(cleanupEntered)
				<-releaseCleanup
			} else {
				close(loserClosed)
			}
		}}
	}
	racer, err := fixture.owner.WithRacing(adclient.RaceOptions{Mode: adclient.RaceSingleUse, MaxCandidates: 2})
	if err != nil {
		t.Fatal(err)
	}
	entered, permits := fixture.round()
	done := make(chan error, 1)
	go func() { _, err := racer.Search(t.Context(), brokerSearch()); done <- err }()
	awaitRace(t, entered, 2)
	close(permits[0])
	select {
	case <-cleanupEntered:
	case <-time.After(5 * time.Second):
		t.Fatal("single-use winner cleanup did not start")
	}
	select {
	case <-loserClosed:
	case <-time.After(5 * time.Second):
		t.Fatal("winner cleanup delayed loser cancellation")
	}
	release.Do(func() { close(releaseCleanup) })
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	close(permits[1])
}
