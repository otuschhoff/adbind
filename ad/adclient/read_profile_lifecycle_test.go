package adclient_test

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"

	"github.com/otuschhoff/adbind/ad/adclient"
	"github.com/otuschhoff/adbind/ad/directory"
)

func TestReadProfileLongBudgetReallyExceedsLegacyFiveSeconds(t *testing.T) {
	t.Parallel()
	const delay = 5200 * time.Millisecond
	client, _, _ := profileClient(t, adclient.ReadProfile{OperationTimeout: 30 * time.Second}, "tls",
		func(id int64, _ *ber.Packet) []byte {
			time.Sleep(delay)
			return append(pinnedEntry(id, "", map[string][][]byte{"defaultNamingContext": {[]byte("DC=example,DC=test")}}),
				profileDone(id, nil, false)...)
		})
	start := time.Now()
	if rows, err := client.Search(t.Context(), brokerSearch()); err != nil || len(rows) != 1 || time.Since(start) < delay {
		t.Fatal("30-second profile retained a hidden two/five-second read ceiling", rows, err, time.Since(start))
	}
}

func TestReadProfileBulkAndOrdinaryLanesShareOwnersNotQueues(t *testing.T) {
	t.Parallel()
	b, a, bpeer, parent := pinnedPeers(t, "tls")
	ordinary := pinClient(t, parent, pinB())
	profile := adclient.ReadProfile{OperationTimeout: 30 * time.Second, MaxEntries: 2000}
	options := pinA()
	options.ReadProfile = &profile
	bulk := pinClient(t, parent, options)
	profile.OperationTimeout = time.Nanosecond
	if bulk.ReadProfile().OperationTimeout != 30*time.Second || ordinary.ReadProfile() != parent.ReadProfile() {
		t.Fatal("lane profile was borrowed/mutated rather than copied")
	}
	entered, release := make(chan struct{}), make(chan struct{})
	defer close(release)
	a.beforeReply = func() { close(entered); <-release }
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { _, err := bulk.Search(ctx, brokerSearch()); done <- err }()
	<-entered
	interactive, stop := context.WithTimeout(t.Context(), time.Second)
	defer stop()
	if _, err := ordinary.Search(interactive, brokerSearch()); err != nil || bpeer.searches.Load() != 1 {
		t.Fatal("stalled bulk lane blocked interactive read", err)
	}
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatal("bulk cancellation classification lost", err)
	}
	if err := bulk.Close(t.Context()); err != nil || b.validity.Err() != nil {
		t.Fatal("bulk Close destroyed shared authorization", err)
	}
	if _, err := ordinary.Search(t.Context(), brokerSearch()); err != nil {
		t.Fatal("ordinary sibling lost its session", err)
	}
}

func TestReadProfileDeadlineIncludesQueueAndAllPages(t *testing.T) {
	t.Parallel()
	for _, queue := range []bool{false, true} {
		t.Run(fmt.Sprint(queue), func(t *testing.T) {
			entered, release := make(chan struct{}), make(chan struct{})
			var once sync.Once
			defer close(release)
			client, _, peer := profileClient(t, adclient.ReadProfile{OperationTimeout: 30 * time.Second}, "tls",
				func(id int64, _ *ber.Packet) []byte {
					once.Do(func() { close(entered) })
					<-release
					return append(pinnedEntry(id, "", nil), profileDone(id, nil, false)...)
				})
			active, stopActive := context.WithCancel(t.Context())
			defer stopActive()
			done := make(chan error, 1)
			if queue {
				go func() { _, err := client.Search(active, brokerSearch()); done <- err }()
				<-entered
			}
			ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
			defer cancel()
			start := time.Now()
			if rows, err := client.Search(ctx, brokerSearch()); rows != nil || !errors.Is(err, context.DeadlineExceeded) ||
				time.Since(start) > time.Second {
				t.Fatal("earlier caller deadline was extended/restarted", rows, err, time.Since(start))
			}
			if queue {
				stopActive()
				if err := <-done; !errors.Is(err, context.Canceled) || peer.searches.Load() != 1 {
					t.Fatal("queued timeout affected another waiter or started a second wire read", err)
				}
			}
		})
	}
}

func TestReadProfileTypedProjectionCanExceed128(t *testing.T) {
	t.Parallel()
	names := make([]string, 150)
	for i := range names {
		names[i] = fmt.Sprintf("a%d", i)
	}
	client, _, _ := profileClient(t, adclient.ReadProfile{MaxAttributes: 200}, "tls",
		func(id int64, request *ber.Packet) []byte {
			query := request.Children[1]
			base := query.Children[0].Data.String()
			attrs := map[string][][]byte{}
			if base == "" {
				attrs["defaultNamingContext"] = [][]byte{[]byte("DC=example,DC=test")}
			} else {
				for _, name := range query.Children[7].Children {
					attrs[name.Data.String()] = [][]byte{[]byte("v")}
				}
			}
			return append(pinnedEntry(id, base, attrs), profileDone(id, nil, base != "")...)
		})
	selector, err := directory.UserBySAM("alice")
	if err != nil {
		t.Fatal(err)
	}
	if entry, err := client.FindUnique(t.Context(), selector, names); err != nil || entry == nil || len(entry.Attributes) != 150 {
		t.Fatal("typed facade retained a hidden 128-attribute projection ceiling", entry, err)
	}
	for _, searcher := range []directory.Searcher{client, client.WithSearchOptions(adclient.SearchOptions{})} {
		if entry, err := directory.FindUnique(t.Context(), searcher, "DC=example,DC=test", selector, names); err != nil ||
			entry == nil || len(entry.Attributes) != 150 {
			t.Fatal("direct typed reader failed to inherit the searcher's profile", entry, err)
		}
	}
}
