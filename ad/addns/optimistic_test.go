package addns

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/otuschhoff/adbind/ad/dns"
)

const (
	diagnosticZone = "probe.example.test"
	externalHost   = "relay.external.example.test"
)

type diagnosticLog struct {
	mu        sync.Mutex
	summaries []dns.SummaryEvent
	results   []DiagnosticResult
}

func (log *diagnosticLog) summary(event dns.SummaryEvent) {
	log.mu.Lock()
	defer log.mu.Unlock()
	log.summaries = append(log.summaries, event)
}

func (log *diagnosticLog) observe(result DiagnosticResult) {
	log.mu.Lock()
	defer log.mu.Unlock()
	log.results = append(log.results, result)
}

func optimisticClient(t *testing.T, f *d3Fixture, enabled bool, change func(*Options)) (*Client, *diagnosticLog) {
	t.Helper()
	log := &diagnosticLog{}
	client := d3Client(t, f, func(options *Options) {
		options.QualificationPolicy = QualificationOptimistic
		options.RecursionProbeZone = ""
		if enabled {
			options.RecursionProbeZone = diagnosticZone
		}
		options.Diagnostics = DiagnosticOptions{Enabled: enabled, Observe: log.observe}
		options.DNS.Summary = log.summary
		if change != nil {
			change(options)
		}
	})
	return client, log
}

func optimisticFixture(f *d3Fixture, hook func(context.Context, d3Question, *dnsmessage.Message) error) {
	f.setHook(func(ctx context.Context, question d3Question, message *dnsmessage.Message) error {
		if question.server != d3Bootstrap {
			message.Authoritative, message.RecursionAvailable = true, false
		}
		if question.kind == dnsmessage.TypeAAAA && len(message.Answers) == 0 &&
			(question.name == externalHost || strings.HasSuffix(question.name, ".example.test")) {
			message.Authorities = []dnsmessage.Resource{d3SOA("example.test")}
		}
		if strings.HasSuffix(question.name, "."+diagnosticZone) {
			message.Authoritative, message.RecursionAvailable = false, true
		}
		if hook != nil {
			return hook(ctx, question, message)
		}
		return nil
	})
}

func receipt(t *testing.T, err error) *ResolutionError {
	t.Helper()
	var failure *ResolutionError
	if !errors.As(err, &failure) || failure == nil {
		t.Fatal("missing whole-lookup failure receipt", err)
	}
	return failure
}

func TestOptimisticSuccessfulResolutionNeverProbes(t *testing.T) {
	for _, diagnostics := range []bool{false, true} {
		for _, inline := range []bool{false, true} {
			t.Run(fmt.Sprintf("diagnostics=%v/inline=%v", diagnostics, inline), func(t *testing.T) {
				f := d3NewFixture(t)
				origin := "alias." + d3Domain
				optimisticFixture(f, func(_ context.Context, q d3Question, m *dnsmessage.Message) error {
					if strings.HasSuffix(q.name, "."+diagnosticZone) || strings.HasSuffix(q.name, "."+d3Probe) {
						t.Error("successful operation probed recursion", q)
					}
					if q.name == origin {
						m.Answers = []dnsmessage.Resource{d3RR(origin, &dnsmessage.CNAMEResource{CNAME: d3Name(externalHost)})}
						if inline && q.kind == dnsmessage.TypeA {
							m.Answers = append(m.Answers, d3RR(externalHost, &dnsmessage.AResource{A: [4]byte{192, 0, 2, 80}}))
						}
					}
					return nil
				})
				c, log := optimisticClient(t, f, diagnostics, nil)
				for _, host := range []string{"relay." + d3Domain, externalHost, origin} {
					result, err := c.LookupHost(t.Context(), host)
					if err != nil || len(result.Addresses) != 1 {
						t.Fatal("authoritative-only lookup failed", host, result, err)
					}
					if report := c.Diagnose(t.Context(), err); report.Ran ||
						diagnostics && report.Skip != DiagnosticNoFailure || !diagnostics && report.Skip != DiagnosticDisabled {
						t.Fatal("success triggered diagnostics", report)
					}
				}
				for range 2 {
					f.advance(2 * time.Second)
					if _, err := c.Refresh(t.Context()); err != nil {
						t.Fatal(err)
					}
				}
				if f.labels.Load() != 0 {
					t.Fatal("optimistic qualification generated random labels")
				}
				log.mu.Lock()
				defer log.mu.Unlock()
				var qualifications int
				for _, event := range log.summaries {
					if event.Purpose == dns.PurposeRecursion || event.Purpose == dns.PurposeDiagnostic {
						t.Fatal("fabricated probe work", event)
					}
					if event.Purpose == dns.PurposeQualification {
						qualifications++
					}
				}
				if qualifications != 3 {
					t.Fatal("namespace proof lost on refresh", qualifications)
				}
			})
		}
	}
}

func TestOptimisticFailureDiagnosticsAreSupplementary(t *testing.T) {
	for _, mode := range []string{"refused", "servfail", "malformed", "transport", "timeout", "unusable"} {
		t.Run(mode, func(t *testing.T) {
			f := d3NewFixture(t)
			optimisticFixture(f, func(ctx context.Context, q d3Question, m *dnsmessage.Message) error {
				if q.name != externalHost {
					return nil
				}
				m.Answers, m.Authorities = nil, nil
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
				case "unusable":
					m.Authoritative, m.RecursionAvailable = false, false
				}
				return nil
			})
			c, log := optimisticClient(t, f, true, func(o *Options) {
				if mode == "timeout" {
					o.DNS.AttemptTimeout = 250 * time.Millisecond
				}
			})
			_, original := c.LookupHost(t.Context(), externalHost)
			failure := receipt(t, original)
			details := failure.Details()
			want := map[string]FailureKind{
				"refused": FailureRefused, "servfail": FailureSERVFAIL,
				"malformed": FailureMalformed, "transport": FailureTransport, "timeout": FailureTimeout, "unusable": FailureUnusable,
			}[mode]
			if details.Kind != want || len(details.Endpoints) != 1 || details.Endpoints[0].Kind != want {
				t.Fatal("original evidence classification lost", details, original)
			}
			if mode == "refused" || mode == "servfail" {
				if !details.Endpoints[0].HasResponse || details.Endpoints[0].Address != "pipe" ||
					details.Endpoints[0].Transport != "udp" {
					t.Fatal("failure responder attribution lost", details)
				}
			}
			snapshot := c.Snapshot()
			before, text := f.dials.Load(), original.Error()
			report := c.Diagnose(t.Context(), original)
			if !report.Ran || report.Skip != DiagnosticNotSkipped || report.Outcome != DiagnosticAnswered ||
				report.Attempts != 1 || report.ServersQueried != 1 || report.Server != d3One ||
				report.Address != "pipe" || report.Transport != "udp" || report.Failure != want ||
				report.LookupID != details.LookupID || report.Original.QuestionID != details.Endpoints[0].QuestionID ||
				report.QuestionID == report.Original.QuestionID || report.QuestionID == 0 ||
				f.dials.Load() != before+1 || report.Duration < 0 {
				t.Fatal("wrong supplementary report", report, details)
			}
			if !equalSnapshots(snapshot, c.Snapshot()) || original.Error() != text || !errors.Is(original, failure.cause) {
				t.Fatal("diagnostics changed routing/health/original error")
			}
			details.Endpoints[0].Server = netip.AddrPort{}
			if !failure.Details().Endpoints[0].Server.IsValid() {
				t.Fatal("mutable failure snapshot")
			}
			repeat := c.Diagnose(t.Context(), original)
			if repeat.Ran || repeat.Skip != DiagnosticAlreadyUsed {
				t.Fatal("receipt replayed a probe", repeat)
			}
			log.mu.Lock()
			defer log.mu.Unlock()
			var summary *dns.SummaryEvent
			var originalSummary bool
			for i := range log.summaries {
				event := &log.summaries[i]
				if event.QuestionID == report.Original.QuestionID {
					originalSummary = event.LookupID == report.LookupID && event.Outcome != dns.SummaryAnswered
				}
				if event.Purpose == dns.PurposeDiagnostic {
					if summary != nil {
						t.Fatal("duplicate diagnostic summary")
					}
					summary = event
				}
			}
			if !originalSummary || summary == nil || summary.QuestionID != report.QuestionID ||
				summary.LookupID != report.LookupID || summary.Attempts != 1 || len(log.results) != 2 {
				t.Fatal("missing/duplicate correlation", log.summaries, log.results)
			}
			if log.results[0] != report || log.results[1] != repeat {
				t.Fatal("observer reports differ from returned reports", log.results, report, repeat)
			}
		})
	}
}

func TestDiagnosticSkipsNegativesAndInternalFailures(t *testing.T) {
	for _, mode := range []string{"nxdomain", "nodata", "internal", "disabled"} {
		t.Run(mode, func(t *testing.T) {
			f := d3NewFixture(t)
			host := externalHost
			if mode == "internal" {
				host = "failed." + d3Domain
			}
			optimisticFixture(f, func(_ context.Context, q d3Question, m *dnsmessage.Message) error {
				if q.name == host {
					m.Answers = nil
					m.Authorities = []dnsmessage.Resource{d3SOA("example.test")}
					if mode == "nxdomain" {
						m.RCode = dnsmessage.RCodeNameError
					}
					if mode == "internal" || mode == "disabled" {
						m.RCode = dnsmessage.RCodeServerFailure
					}
				}
				return nil
			})
			c, _ := optimisticClient(t, f, mode != "disabled", nil)
			_, err := c.LookupHost(t.Context(), host)
			if err == nil {
				t.Fatal("expected whole lookup failure")
			}
			before := f.dials.Load()
			report := c.Diagnose(t.Context(), err)
			want := DiagnosticNegativeAnswer
			switch mode {
			case "disabled":
				want = DiagnosticDisabled
			case "internal":
				want = DiagnosticNotRelevant
			}
			if report.Ran || report.Skip != want || f.dials.Load() != before {
				t.Fatal("irrelevant failure launched diagnostics", report)
			}
			if mode == "disabled" {
				var failure *ResolutionError
				if errors.As(err, &failure) {
					t.Fatal("disabled diagnostics changed error shape")
				}
			} else if report.LookupID != receipt(t, err).Details().LookupID {
				t.Fatal("skipped negative/internal lookup lost correlation", report)
			}
		})
	}
}

func TestDiagnosticInvalidConfiguration(t *testing.T) {
	for _, change := range []func(*Options){
		func(o *Options) { o.RecursionProbeZone = "" },
		func(o *Options) { o.Diagnostics.Timeout = 3 * time.Second },
		func(o *Options) { o.Diagnostics.MinInterval = time.Millisecond },
		func(o *Options) { o.Diagnostics.Timeout = -time.Second },
		func(o *Options) { o.Diagnostics.Enabled = false; o.Diagnostics.Timeout = time.Second },
	} {
		f := d3NewFixture(t)
		o := f.options()
		o.QualificationPolicy, o.RecursionProbeZone = QualificationOptimistic, diagnosticZone
		o.Diagnostics.Enabled = true
		change(&o)
		c, err := New(o)
		if c != nil || !errors.Is(err, ErrInvalidOptions) || f.dials.Load() != 0 {
			t.Fatal("invalid diagnostic settings accepted or did I/O", c, err)
		}
	}
}

func TestDiagnosticConcurrentFailuresAreBounded(t *testing.T) {
	const count = 8
	f := d3NewFixture(t)
	entered, probe := make(chan struct{}, count), make(chan struct{})
	releaseFailures, releaseProbe := make(chan struct{}), make(chan struct{})
	var failureOnce, probeOnce sync.Once
	t.Cleanup(func() {
		failureOnce.Do(func() { close(releaseFailures) })
		probeOnce.Do(func() { close(releaseProbe) })
	})
	optimisticFixture(f, func(ctx context.Context, q d3Question, m *dnsmessage.Message) error {
		switch {
		case q.name == externalHost:
			entered <- struct{}{}
			select {
			case <-releaseFailures:
			case <-ctx.Done():
				return ctx.Err()
			}
			m.RCode = dnsmessage.RCodeServerFailure
		case strings.HasSuffix(q.name, "."+diagnosticZone):
			close(probe)
			select {
			case <-releaseProbe:
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		return nil
	})
	c, _ := optimisticClient(t, f, true, nil)
	d3Warm(t, c)
	failures := make(chan error, count)
	for range count {
		go func() { _, err := c.LookupHost(t.Context(), externalHost); failures <- err }()
	}
	for range count {
		d3Await(t, entered, "concurrent failed wire question")
	}
	failureOnce.Do(func() { close(releaseFailures) })
	receipts := make([]error, count)
	for i := range receipts {
		select {
		case receipts[i] = <-failures:
		case <-time.After(d3Wait):
			t.Fatal("lookup drain")
		}
		_ = receipt(t, receipts[i]) // Assert the type without inspecting the receipt.
	}
	snapshot, before := c.Snapshot(), f.dials.Load()
	reports := make(chan DiagnosticResult, count)
	go func() { reports <- c.Diagnose(t.Context(), receipts[0]) }()
	d3Await(t, probe, "single diagnostic probe")
	for _, err := range receipts[1:] {
		go func() { reports <- c.Diagnose(t.Context(), err) }()
	}
	for range count - 1 {
		select {
		case report := <-reports:
			if report.Ran || report.Skip != DiagnosticThrottled {
				t.Fatal(report)
			}
		case <-time.After(d3Wait):
			t.Fatal("throttled diagnostic waited for owner")
		}
	}
	probeOnce.Do(func() { close(releaseProbe) })
	select {
	case report := <-reports:
		if !report.Ran || report.Attempts != 1 {
			t.Fatal(report)
		}
	case <-time.After(d3Wait):
		t.Fatal("probe drain")
	}
	if f.dials.Load() != before+1 || !equalSnapshots(snapshot, c.Snapshot()) {
		t.Fatal("probe storm or diagnostic health changes", f.dials.Load(), before)
	}
}

func TestDiagnosticCallerDeadlineLocalErrorsAndOwnership(t *testing.T) {
	f := d3NewFixture(t)
	optimisticFixture(f, func(_ context.Context, q d3Question, m *dnsmessage.Message) error {
		if q.name == externalHost {
			m.RCode = dnsmessage.RCodeRefused
		}
		return nil
	})
	c, _ := optimisticClient(t, f, true, nil)
	_, original := c.LookupHost(t.Context(), externalHost)
	_ = receipt(t, original)
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	expired, expire := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
	defer expire()
	for _, test := range []struct {
		ctx  context.Context
		err  error
		skip DiagnosticSkipReason
	}{
		{nil, original, DiagnosticInvalidContext},
		{canceled, original, DiagnosticCanceled},
		{expired, original, DiagnosticDeadline},
		{t.Context(), ErrCapacity, DiagnosticLocalFailure},
		{t.Context(), ErrInvalidOptions, DiagnosticLocalFailure},
		{t.Context(), ErrNamespaceScope, DiagnosticLocalFailure},
		{t.Context(), context.Canceled, DiagnosticCanceled},
		{t.Context(), ErrClosed, DiagnosticLocalFailure},
		{t.Context(), errors.New("unrelated failure"), DiagnosticNoEvidence},
	} {
		before := f.dials.Load()
		report := c.Diagnose(test.ctx, test.err)
		if report.Ran || report.Skip != test.skip || f.dials.Load() != before {
			t.Fatal(report, test.skip)
		}
	}
	otherFixture := d3NewFixture(t)
	other, _ := optimisticClient(t, otherFixture, true, nil)
	if report := other.Diagnose(t.Context(), original); report.Skip != DiagnosticForeignFailure || report.Ran || otherFixture.dials.Load() != 0 {
		t.Fatal("cross-owner receipt accepted", report)
	}
	if err := c.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	if report := c.Diagnose(t.Context(), original); report.Skip != DiagnosticClosed || report.Ran {
		t.Fatal("closed owner launched work", report)
	}
}

func TestOptimisticRequiresNamespaceProofAndCompleteResponses(t *testing.T) {
	for _, mode := range []string{"missing-namespace", "irrelevant-namespace", "bare-negative", "irrelevant-negative", "nxdomain-positive"} {
		t.Run(mode, func(t *testing.T) {
			f := d3NewFixture(t)
			optimisticFixture(f, func(_ context.Context, q d3Question, m *dnsmessage.Message) error {
				if q.server != d3Bootstrap && q.kind == dnsmessage.TypeSOA {
					switch mode {
					case "missing-namespace":
						m.Answers = nil
					case "irrelevant-namespace":
						m.Answers = []dnsmessage.Resource{d3SOA("other.example.test")}
					}
				}
				if q.name == externalHost {
					switch mode {
					case "bare-negative":
						m.Answers, m.Authorities = nil, nil
					case "irrelevant-negative":
						m.Answers = nil
						m.Authorities = []dnsmessage.Resource{d3SOA("irrelevant.example.test")}
					case "nxdomain-positive":
						m.RCode = dnsmessage.RCodeNameError
					}
				}
				return nil
			})
			c, _ := optimisticClient(t, f, false, nil)
			result, err := c.LookupHost(t.Context(), externalHost)
			expected := ErrMalformed
			if strings.HasSuffix(mode, "namespace") {
				expected = ErrUnavailable
			}
			if mode == "nxdomain-positive" {
				expected = ErrInconsistent
			}
			if !errors.Is(err, expected) || len(result.Addresses) != 0 || f.labels.Load() != 0 {
				t.Fatal("optimistic policy weakened evidence/completeness", result, err)
			}
		})
	}
}

func TestOptimisticLateRetiredDataIsRejectedWithoutReplay(t *testing.T) {
	f := d3NewFixture(t)
	entered, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	t.Cleanup(func() { once.Do(func() { close(release) }) })
	optimisticFixture(f, func(ctx context.Context, q d3Question, _ *dnsmessage.Message) error {
		if q.name == externalHost {
			close(entered)
			select {
			case <-release:
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		return nil
	})
	c, _ := optimisticClient(t, f, false, nil)
	d3Warm(t, c)
	done := d3QueryAsync(c, t.Context(), externalHost)
	d3Await(t, entered, "optimistic external response")
	f.setMembers(d3Two)
	f.advance(2 * time.Second)
	d3Warm(t, c)
	once.Do(func() { close(release) })
	result := d3Receive(t, done)
	if !errors.Is(result.err, ErrTopologyChanged) || result.result.Message != nil ||
		f.count(externalHost, dnsmessage.TypeA) != 1 || f.labels.Load() != 0 {
		t.Fatal("late optimistic data published or replayed", result, f.trace())
	}
}
