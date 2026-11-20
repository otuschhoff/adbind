package addns

import (
	"context"
	"errors"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/otuschhoff/adbind/ad/dns"
)

func TestLookupRejectionSummary(t *testing.T) {
	t.Parallel()

	const host = "outside.example.test"
	for _, tt := range []struct {
		name        string
		input       string
		configure   func(*testing.T, *Client) context.Context
		wantErr     error
		wantOutcome dns.SummaryOutcome
		wantName    string
	}{
		{
			name: "invalid question", input: "bad..name", wantErr: ErrInvalidOptions,
			wantOutcome: dns.SummaryFailed, wantName: "bad..name",
		},
		{
			name: "namespace rejection", input: host, wantErr: ErrNamespaceScope,
			wantOutcome: dns.SummaryFailed, wantName: host + ".",
		},
		{
			name: "canceled admission", input: d3Domain, wantErr: context.Canceled,
			wantOutcome: dns.SummaryCanceled, wantName: d3Domain + ".",
			configure: func(t *testing.T, _ *Client) context.Context {
				t.Helper()
				ctx, cancel := context.WithCancel(t.Context())
				cancel()
				return ctx
			},
		},
		{
			name: "expired admission", input: d3Domain, wantErr: context.DeadlineExceeded,
			wantOutcome: dns.SummaryDeadline, wantName: d3Domain + ".",
			configure: func(t *testing.T, _ *Client) context.Context {
				t.Helper()
				ctx, cancel := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
				t.Cleanup(cancel)
				return ctx
			},
		},
		{
			name: "failed preparation", input: d3Domain, wantErr: ErrClosed,
			wantOutcome: dns.SummaryFailed, wantName: d3Domain + ".",
			configure: func(t *testing.T, client *Client) context.Context {
				t.Helper()
				if err := client.topology.Close(t.Context()); err != nil {
					t.Fatal(err)
				}
				return t.Context()
			},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			fixture := d3NewFixture(t)
			var reports []dns.SummaryEvent
			var activeAtSummary int
			client := d3Client(t, fixture, func(options *Options) {
				options.QualificationPolicy = QualificationNamespaceOnly
			})
			client.options.DNS.Summary = func(event dns.SummaryEvent) {
				client.mu.Lock()
				activeAtSummary = len(client.active)
				client.mu.Unlock()
				reports = append(reports, event)
			}
			ctx := t.Context()
			if tt.configure != nil {
				ctx = tt.configure(t, client)
			}
			_, err := client.Query(ctx, tt.input, dnsmessage.TypeA)
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("Query error = %v, want %v", err, tt.wantErr)
			}
			if len(reports) != 1 || fixture.dials.Load() != 0 || activeAtSummary != 0 {
				t.Fatalf("reports = %v, dials = %d, active at summary = %d", reports, fixture.dials.Load(), activeAtSummary)
			}
			event := reports[0]
			if event.Outcome != tt.wantOutcome || event.Name != tt.wantName || event.Operation != "query" ||
				event.Type != dnsmessage.TypeA || event.Purpose != dns.PurposeApplication || event.Attempts != 0 ||
				event.LookupID == 0 || event.QuestionID == 0 {
				t.Fatalf("unexpected rejection summary: %+v", event)
			}
		})
	}
}
