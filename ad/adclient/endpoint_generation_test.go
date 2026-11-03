package adclient_test

import (
	"errors"
	"sync"
	"testing"

	"github.com/otuschhoff/adbind/ad/adclient"
)

func TestPinnedInterruptedGenerationRetainsFinalAuthorizationCause(t *testing.T) {
	for _, protection := range []string{"tls", "gss_seal"} {
		t.Run(protection, func(t *testing.T) {
			t.Parallel()
			broker, peer, _, parent := pinnedPeers(t, protection)
			client := pinClient(t, parent, pinA())
			if _, err := client.Search(t.Context(), brokerSearch()); err != nil {
				t.Fatal(err)
			}
			entered, release := make(chan struct{}), make(chan struct{})
			defer close(release)
			var once sync.Once
			peer.mu.Lock()
			peer.beforeReply = func() { once.Do(func() { close(entered) }); <-release }
			peer.mu.Unlock()
			done := make(chan error, 1)
			go func() { _, err := client.Search(t.Context(), brokerSearch()); done <- err }()
			<-entered
			broker.rotate(true)
			check := func(err error) {
				t.Helper()
				if !errors.Is(err, adclient.ErrPinnedFailed) || !errors.Is(err, adclient.ErrAuthenticationInvalidated) ||
					!errors.Is(err, errBrokerLocked) {
					t.Fatal("terminal sequence lost final authorization evidence", err)
				}
			}
			check(<-done)
			before := broker.acquired.Load()
			_, err := client.Search(t.Context(), brokerSearch())
			check(err)
			broker.rotate(false)
			_, err = client.Search(t.Context(), brokerSearch())
			check(err)
			if broker.acquired.Load() != before || peer.dials.Load() != 1 {
				t.Fatal("revocation recovery silently restarted a failed sequence")
			}
		})
	}
}
