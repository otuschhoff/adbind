package addns

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func TestDiagnosticProbeOutcomesDoNotReplaceFailure(t *testing.T) {
	for _, mode := range []string{"refused", "servfail", "malformed", "transport", "timeout", "nxdomain", "nodata", "fallback"} {
		t.Run(mode, func(t *testing.T) {
			f := d3NewFixture(t)
			optimisticFixture(f, func(ctx context.Context, q d3Question, m *dnsmessage.Message) error {
				if q.name == externalHost {
					m.RCode = dnsmessage.RCodeRefused
				}
				if strings.HasSuffix(q.name, "."+diagnosticZone) {
					switch mode {
					case "refused":
						m.RCode = dnsmessage.RCodeRefused
					case "servfail":
						m.RCode = dnsmessage.RCodeServerFailure
					case "malformed":
						m.ID++
					case "transport":
						return errors.New("synthetic transport failure")
					case "timeout":
						<-ctx.Done()
						return ctx.Err()
					case "nxdomain", "nodata":
						m.Answers = nil
						m.Authorities = []dnsmessage.Resource{d3SOA(diagnosticZone)}
						if mode == "nxdomain" {
							m.RCode = dnsmessage.RCodeNameError
						}
					case "fallback":
						if q.network == "udp" {
							m.Truncated = true
						}
					}
				}
				return nil
			})
			c, log := optimisticClient(t, f, true, func(o *Options) {
				if mode == "timeout" {
					o.Diagnostics.Timeout = 50 * time.Millisecond
				}
			})
			_, original := c.LookupHost(t.Context(), externalHost)
			cause := receipt(t, original).cause
			snapshot := c.Snapshot()
			report := c.Diagnose(t.Context(), original)
			wantOutcome, wantFailure := DiagnosticFailed, FailureKind(mode)
			switch mode {
			case "timeout":
				wantOutcome, wantFailure = DiagnosticDeadlineOutcome, FailureTimeout
			case "nxdomain":
				wantOutcome, wantFailure = DiagnosticNotFound, ""
			case "nodata":
				wantOutcome, wantFailure = DiagnosticNoData, ""
			case "fallback":
				wantOutcome, wantFailure = DiagnosticAnswered, ""
			}
			attempts := 1
			if mode == "fallback" {
				attempts = 2
			}
			if !report.Ran || report.Outcome != wantOutcome || report.ProbeFailure != wantFailure ||
				report.Attempts != attempts || report.ServersQueried != 1 || report.Duration < 0 ||
				report.Original.Kind != FailureRefused || !errors.Is(original, cause) ||
				!equalSnapshots(snapshot, c.Snapshot()) {
				t.Fatal("probe changed original failure/health or lost outcome", report)
			}
			if mode == "timeout" && report.Duration <= 0 {
				t.Fatal("deadline probe did not measure elapsed work", report)
			}
			if mode == "fallback" && report.Transport != "tcp" {
				t.Fatal(report)
			}
			log.mu.Lock()
			defer log.mu.Unlock()
			if len(log.results) != 1 {
				t.Fatal(log.results)
			}
		})
	}
}

func TestDiagnosticRespectsOriginalDeadlineEvenWithNewContext(t *testing.T) {
	f := d3NewFixture(t)
	optimisticFixture(f, func(_ context.Context, q d3Question, m *dnsmessage.Message) error {
		if q.name == externalHost {
			m.RCode = dnsmessage.RCodeRefused
		}
		return nil
	})
	c, _ := optimisticClient(t, f, true, nil)
	ctx, cancel := context.WithTimeout(t.Context(), 150*time.Millisecond)
	defer cancel()
	_, original := c.LookupHost(ctx, externalHost)
	_ = receipt(t, original)
	<-ctx.Done()
	before := f.dials.Load()
	if report := c.Diagnose(t.Context(), original); report.Ran || report.Skip != DiagnosticDeadline ||
		f.dials.Load() != before {
		t.Fatal("fresh context extended original deadline", report)
	}
}

func TestDiagnosticCancellationCloseAndRetirement(t *testing.T) {
	for _, mode := range []string{"cancel", "original-cancel", "close", "retire", "deadline"} {
		t.Run(mode, func(t *testing.T) {
			f := d3NewFixture(t)
			entered, release := make(chan struct{}), make(chan struct{})
			var once sync.Once
			t.Cleanup(func() { once.Do(func() { close(release) }) })
			optimisticFixture(f, func(ctx context.Context, q d3Question, m *dnsmessage.Message) error {
				if q.name == externalHost {
					m.RCode = dnsmessage.RCodeRefused
				}
				if strings.HasSuffix(q.name, "."+diagnosticZone) {
					close(entered)
					select {
					case <-release:
					case <-ctx.Done():
						return ctx.Err()
					}
				}
				return nil
			})
			c, _ := optimisticClient(t, f, true, func(o *Options) {
				if mode == "deadline" {
					o.Diagnostics.Timeout = 30 * time.Millisecond
				}
			})
			originalContext, cancelOriginal := context.WithCancel(t.Context())
			defer cancelOriginal()
			_, original := c.LookupHost(originalContext, externalHost)
			_ = receipt(t, original)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			done := make(chan DiagnosticResult, 1)
			go func() { done <- c.Diagnose(ctx, original) }()
			d3Await(t, entered, "diagnostic in flight")
			switch mode {
			case "cancel":
				cancel()
			case "original-cancel":
				cancelOriginal()
			case "close":
				if err := c.Close(t.Context()); err != nil {
					t.Fatal(err)
				}
			case "retire":
				f.setMembers(d3Two)
				f.advance(2 * time.Second)
				d3Warm(t, c)
				once.Do(func() { close(release) })
			}
			select {
			case report := <-done:
				if !report.Ran || report.Attempts != 1 || !errors.Is(original, ErrUnavailable) {
					t.Fatal(report, original)
				}
				switch {
				case mode == "retire" && report.Skip != DiagnosticRetired:
					t.Fatal("late probe accepted", report)
				case mode == "deadline" && report.Outcome != DiagnosticDeadlineOutcome:
					t.Fatal(report)
				case mode != "retire" && mode != "deadline" && report.Outcome != DiagnosticCanceledOutcome:
					t.Fatal("diagnostic did not cancel/drain", report)
				}
			case <-time.After(d3Wait):
				t.Fatal("diagnostic failed to drain")
			}
			if c.Snapshot().ActiveOperations != 0 || c.Snapshot().ActiveAttempts != 0 {
				t.Fatal("diagnostic retained owner capacity")
			}
		})
	}
}

func TestDiagnosticSkipsRetiredEndpointAndAdmissionCapacity(t *testing.T) {
	for _, mode := range []string{"retired", "capacity", "namespace"} {
		t.Run(mode, func(t *testing.T) {
			f := d3NewFixture(t)
			optimisticFixture(f, func(_ context.Context, q d3Question, m *dnsmessage.Message) error {
				if q.name == externalHost {
					m.RCode = dnsmessage.RCodeRefused
				}
				return nil
			})
			c, _ := optimisticClient(t, f, true, func(o *Options) {
				if mode == "namespace" {
					o.QualificationPolicy = QualificationNamespaceOnly
				}
				if mode == "capacity" {
					o.DNS.MaxOperations = 1
				}
			})
			_, original := c.LookupHost(t.Context(), externalHost)
			var expected DiagnosticSkipReason
			switch mode {
			case "retired":
				_ = receipt(t, original)
				f.setMembers(d3Two)
				f.advance(2 * time.Second)
				d3Warm(t, c)
				expected = DiagnosticRetired
			case "capacity":
				_ = receipt(t, original)
				current, err := c.begin(t.Context(), false)
				if err != nil {
					t.Fatal(err)
				}
				defer c.finish(current)
				expected = DiagnosticCapacity
			case "namespace":
				if !errors.Is(original, ErrNamespaceScope) {
					t.Fatal(original)
				}
				expected = DiagnosticPolicy
			}
			before := f.dials.Load()
			if report := c.Diagnose(t.Context(), original); report.Ran || report.Skip != expected || f.dials.Load() != before {
				t.Fatal(report, expected)
			}
		})
	}
}

func TestDiagnosticNeedsFailedWholeExternalQuestion(t *testing.T) {
	f := d3NewFixture(t)
	optimisticFixture(f, func(_ context.Context, q d3Question, m *dnsmessage.Message) error {
		if q.name == "alias."+d3Domain {
			m.Answers = []dnsmessage.Resource{d3RR(q.name, &dnsmessage.CNAMEResource{CNAME: d3Name(externalHost)})}
		}
		if q.name == externalHost {
			m.RCode = dnsmessage.RCodeServerFailure
		}
		return nil
	})
	c, _ := optimisticClient(t, f, true, func(o *Options) { o.DNS.Summary = nil })
	_, original := c.LookupHost(t.Context(), "alias."+d3Domain)
	details := receipt(t, original).Details()
	if len(details.Endpoints) != 1 || details.Endpoints[0].Kind != FailureSERVFAIL || details.LookupID == 0 ||
		details.Endpoints[0].QuestionID == 0 {
		t.Fatal("external alias failure lost", details)
	}
	if report := c.Diagnose(t.Context(), original); !report.Ran || report.Original.Kind != FailureSERVFAIL {
		t.Fatal("external alias failure could not be diagnosed without summary hook", report)
	}
}

func TestDiagnosticCannotBypassOriginalCallerCancellation(t *testing.T) {
	f := d3NewFixture(t)
	optimisticFixture(f, func(_ context.Context, q d3Question, m *dnsmessage.Message) error {
		if q.name == externalHost {
			m.RCode = dnsmessage.RCodeRefused
		}
		return nil
	})
	c, _ := optimisticClient(t, f, true, nil)
	ctx, cancel := context.WithCancel(t.Context())
	_, original := c.LookupHost(ctx, externalHost)
	_ = receipt(t, original)
	cancel()
	before := f.dials.Load()
	if report := c.Diagnose(t.Context(), original); report.Ran || report.Skip != DiagnosticCanceled || f.dials.Load() != before {
		t.Fatal("fresh context bypassed original cancellation", report)
	}
	if report := c.Diagnose(t.Context(), &ResolutionError{}); report.Ran || report.Skip != DiagnosticNoEvidence {
		t.Fatal("empty receipt accepted", report)
	}
}
