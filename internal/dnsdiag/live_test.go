package dnsdiag

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	sdkdns "github.com/otuschhoff/adbind/ad/dns"
	"github.com/otuschhoff/adbind/ad/observe"
	"github.com/otuschhoff/adbind/pkg/dns"
)

func TestLifecycleOrderingAndDelays(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		p := lifecycle{
			joined: "home.test", trusted: "child.home.test",
			bootstrap: []string{"192.0.2.1:53"}, domain: []string{"192.0.2.2:53"},
			site: []string{"192.0.2.3:53"}, trust: []string{"192.0.2.4:53"},
			domainAt: 4 * time.Second, siteAt: time.Second, trustAt: 2 * time.Second,
		}
		start := time.Now()
		names := []string{}
		times := []time.Duration{}
		out := new(bytes.Buffer)
		lookup := func(tiers *dns.ServerTierManager) lookupSRV {
			return func(_ context.Context, name string) (string, []*net.SRV, error) {
				names = append(names, name)
				times = append(times, time.Since(start))
				if len(names) == 1 {
					time.Sleep(50 * time.Millisecond)
				}
				if len(names) == 4 {
					time.Sleep(75 * time.Millisecond)
				}
				if len(names) == 3 && !slices.Equal(tiers.SiteServers(p.joined, siteName), p.site) {
					t.Error("site metadata not installed")
				}
				return "", fixtureSRV(), nil
			}
		}
		if err := p.run(t.Context(), out, lookup); err != nil {
			t.Fatal(err)
		}
		wantNames := []string{
			srvName("_ldap", p.joined), srvName("_ldap", p.joined), srvName("_kerberos", p.joined),
			srvName("_ldap", p.trusted), srvName("_ldap", p.trusted),
		}
		base := 4*time.Second + 50*time.Millisecond
		wantTimes := []time.Duration{0, base, base, base, base + 175*time.Millisecond}
		if !slices.Equal(names, wantNames) || !slices.Equal(times, wantTimes) {
			t.Fatalf("got %v at %v, want %v at %v", names, times, wantNames, wantTimes)
		}
		if !strings.HasSuffix(out.String(), successReport) {
			t.Fatal("missing final report")
		}
	})
}

func TestLifecycleCancellationDuringDelay(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		p := testLifecycle()
		p.domainAt = time.Hour
		cause := errors.New("stop lifecycle wait")
		ctx, cancel := context.WithCancelCause(t.Context())
		defer cancel(nil)
		var out bytes.Buffer
		calls := 0
		result := make(chan error, 1)
		go func() {
			result <- p.run(ctx, &out, func(*dns.ServerTierManager) lookupSRV {
				return func(context.Context, string) (string, []*net.SRV, error) {
					calls++
					return "", fixtureSRV(), nil
				}
			})
		}()
		synctest.Wait()
		cancel(cause)
		err := <-result
		if !errors.Is(err, cause) || !errors.Is(err, context.Canceled) {
			t.Fatalf("missing typed cancellation: %v", err)
		}
		if calls != 1 || strings.Contains(out.String(), "Stage 2") || strings.Contains(out.String(), successReport) {
			t.Fatalf("work continued after cancellation: %d calls, %s", calls, &out)
		}
	})
}

func TestLifecycleLookupFailureStopsSubsequentStages(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name string
		err  error
		srv  []*net.SRV
	}{
		{name: "negative dns reply", err: &net.DNSError{IsNotFound: true}},
		{name: "no data"},
		{name: "service unavailable", srv: []*net.SRV{{Target: "."}}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			p := testLifecycle()
			calls := 0
			var out bytes.Buffer
			err := p.run(t.Context(), &out, func(*dns.ServerTierManager) lookupSRV {
				return func(context.Context, string) (string, []*net.SRV, error) {
					calls++
					return "", tt.srv, tt.err
				}
			})
			if dnsErr, ok := errors.AsType[*net.DNSError](err); !ok || !dnsErr.IsNotFound {
				t.Fatalf("expected typed DNS failure: %v", err)
			}
			if calls != 1 || strings.Contains(out.String(), successReport) {
				t.Fatalf("false success or later lookup: %d calls, %s", calls, &out)
			}
		})
	}
}

func TestLifecycleOutputFailure(t *testing.T) {
	t.Parallel()
	writeErr := errors.New("destination failed")
	for _, tt := range []struct {
		name    string
		onFinal bool
		err     error
		want    error
	}{
		{name: "progress failure", err: writeErr, want: writeErr},
		{name: "final failure", onFinal: true, err: writeErr, want: writeErr},
		{name: "short final write", onFinal: true, want: io.ErrShortWrite},
	} {
		t.Run(tt.name, func(t *testing.T) {
			p := testLifecycle()
			calls, attempts := 0, 0
			out := diagnosticWriter(func(b []byte) (int, error) {
				if !tt.onFinal || string(b) == successReport {
					attempts++
					return 0, tt.err
				}
				return len(b), nil
			})
			err := p.run(t.Context(), out, func(*dns.ServerTierManager) lookupSRV {
				return func(context.Context, string) (string, []*net.SRV, error) {
					calls++
					return "", fixtureSRV(), nil
				}
			})
			wantCalls := 0
			if tt.onFinal {
				wantCalls = 2
			}
			if !errors.Is(err, tt.want) || calls != wantCalls || attempts != 1 {
				t.Fatalf("got error %v and %d lookups/%d failed writes", err, calls, attempts)
			}
		})
	}
}

func TestQueryStageBudgetAndCancellationCauses(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		dnsErr := &net.DNSError{Err: "fixture failure", IsTemporary: true}
		start := time.Now()
		err := queryStage(t.Context(), io.Discard, "fixture.test.", func(ctx context.Context, _ string) (string, []*net.SRV, error) {
			<-ctx.Done()
			return "", nil, dnsErr
		})
		if !errors.Is(err, dnsErr) || !errors.Is(err, context.DeadlineExceeded) || time.Since(start) != queryTimeout {
			t.Fatalf("expected joined timeout at the diagnostic budget, got %v after %v", err, time.Since(start))
		}
	})
}

func TestSDKLookupObservabilityAndSummaryContext(t *testing.T) {
	t.Parallel()
	type ctxKey struct{}
	peer := listenUDP(t)
	query := srvName("_ldap", "home.test")
	done := make(chan error, 1)
	go func() {
		done <- replySRV(peer, query, func(msg *dnsmessage.Message) {
			setSRVAnswer(msg, "dc.home.test.")
		})
	}()

	var mu sync.Mutex
	var exchanges []observe.ExchangeEvent
	var traces []observe.TraceEvent
	var summaries []sdkdns.SummaryEvent
	var gotCtxValue any
	hooks := observe.Hooks{
		Exchange: func(_ context.Context, event observe.ExchangeEvent) {
			mu.Lock()
			defer mu.Unlock()
			exchanges = append(exchanges, event)
		},
		Trace: func(_ context.Context, event observe.TraceEvent) {
			mu.Lock()
			defer mu.Unlock()
			traces = append(traces, event)
		},
	}
	opts := diagnosticDNSOptions(nil, &hooks, func(ctx context.Context, event sdkdns.SummaryEvent) {
		mu.Lock()
		defer mu.Unlock()
		gotCtxValue = ctx.Value(ctxKey{})
		summaries = append(summaries, event)
	})
	ap := netip.MustParseAddrPort(peer.LocalAddr().String())
	ctx := context.WithValue(t.Context(), ctxKey{}, "dnsdiag-corr-1")
	_, records, err := lookupSRVWithSDK(ctx, query, []netip.AddrPort{ap}, opts)
	if peerErr := <-done; peerErr != nil {
		t.Fatal(peerErr)
	}
	if err != nil || len(records) != 1 || records[0].Target != "dc.home.test." || records[0].Port != 389 {
		t.Fatalf("unexpected SRV result: records=%v err=%v", records, err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(exchanges) != 1 || exchanges[0].Protocol != "dns" || exchanges[0].Outcome != observe.Success {
		t.Fatalf("expected 1 successful DNS exchange event, got %+v", exchanges)
	}
	if len(traces) == 0 {
		t.Fatal("expected SDK trace events")
	}
	if len(summaries) != 1 || summaries[0].Outcome != sdkdns.SummaryAnswered || gotCtxValue != "dnsdiag-corr-1" {
		t.Fatalf("SummaryContext mismatch: value=%v summaries=%+v", gotCtxValue, summaries)
	}
}

func fixtureSRV() []*net.SRV { return []*net.SRV{{Target: "dc.home.test.", Port: 389}} }

func testLifecycle() lifecycle {
	return lifecycle{joined: "home.test", bootstrap: []string{"192.0.2.1:53"}, domain: []string{"192.0.2.2:53"}}
}

type diagnosticWriter func([]byte) (int, error)

func (w diagnosticWriter) Write(b []byte) (int, error) { return w(b) }
