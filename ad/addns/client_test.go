package addns

import (
	"context"
	"errors"
	"testing"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/otuschhoff/adbind/ad/observe"
)

func TestClientFailedPreparationCompletesTraceAfterDrain(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		name      string
		operation string
		call      func(context.Context, *Client) error
	}{
		{
			name: "query", operation: "ad_dns_query",
			call: func(ctx context.Context, client *Client) error {
				_, err := client.Query(ctx, d3Domain, dnsmessage.TypeA)
				return err
			},
		},
		{
			name: "host", operation: "ad_dns_lookup_host",
			call: func(ctx context.Context, client *Client) error {
				_, err := client.LookupHost(ctx, d3Domain)
				return err
			},
		},
		{
			name: "service", operation: "ad_dns_lookup_srv",
			call: func(ctx context.Context, client *Client) error {
				_, err := client.LookupSRV(ctx, "_ldap._tcp."+d3Domain)
				return err
			},
		},
		{
			name: "refresh", operation: "ad_dns_refresh",
			call: func(ctx context.Context, client *Client) error {
				_, err := client.Refresh(ctx)
				return err
			},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			fixture := d3NewFixture(t)
			client := d3Client(t, fixture, nil)
			if err := client.topology.Close(t.Context()); err != nil {
				t.Fatal(err)
			}
			var reports []observe.TraceEvent
			active := -1
			client.options.DNS.Hooks.Trace = func(_ context.Context, event observe.TraceEvent) {
				if event.Operation != tt.operation {
					return
				}
				reports = append(reports, event)
				if event.Phase == observe.TraceCompleted {
					active = client.Snapshot().ActiveOperations
				}
			}
			if err := tt.call(t.Context(), client); !errors.Is(err, ErrClosed) {
				t.Fatalf("operation error = %v, want %v", err, ErrClosed)
			}
			if len(reports) != 2 || active != 0 || fixture.dials.Load() != 0 {
				t.Fatalf("traces = %v, active at completion = %d, dials = %d", reports, active, fixture.dials.Load())
			}
			start, finish := reports[0], reports[1]
			if start.Phase != observe.TraceStarted || finish.Phase != observe.TraceCompleted ||
				start.ID == 0 || finish.ID != start.ID || finish.Outcome != observe.Failed {
				t.Fatalf("unexpected trace pair: %+v, %+v", start, finish)
			}
		})
	}
}
