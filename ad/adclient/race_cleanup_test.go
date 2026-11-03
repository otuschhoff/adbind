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
