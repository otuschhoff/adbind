package adbench

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/otuschhoff/adbind/pkg/stats"
)

func testEvidenceLimits() evidenceLimits {
	return evidenceLimits{
		Schema: "adbind-daemon-limits-v1", Platform: "linux",
		MinDurationNS: 1e9, MaxSampleGapNS: 1e9,
		MaxRSSBytes: 1000, MaxHeapBytes: 500, MaxCPU: 1,
		MaxGoroutines: 10, MaxFDs: 10, MaxConnections: 10,
		MaxWorkers: 10, MaxReservedBytes: 100, MaxRecoveryNS: 2e9,
		Services: map[string]serviceLimits{"nss": {MinRequests: 1, MaxP99NS: 1e6}},
	}
}

func testEvidenceSamples() []evidenceSample {
	sample := evidenceSample{
		Schema: "adbind-daemon-sample-v1", Instance: "sensitive-instance",
		Observation: stats.Observation{
			Live: true, Ready: true, Generation: 1,
			Process:  stats.ProcessSnapshot{RSSBytes: 1000, HeapBytes: 500, Goroutines: 10, FDs: 10},
			Requests: []stats.RequestSnapshot{{Service: "nss", Count: 100, Latency: [6]uint64{100}}},
			Runtime:  map[string]any{"secret": "sensitive-runtime"},
		},
	}
	second := sample
	second.ElapsedNS = 1e9
	second.Observation.Requests = []stats.RequestSnapshot{{Service: "nss", Count: 101, Latency: [6]uint64{101}}}
	second.Observation.Process.UserCPUSeconds = 1
	return []evidenceSample{sample, second}
}

func encodeEvidence(t *testing.T, value any) []byte {
	t.Helper()
	body, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return body
}

func evidenceStream(t *testing.T, samples []evidenceSample) []byte {
	t.Helper()
	var stream bytes.Buffer
	for _, sample := range samples {
		stream.Write(encodeEvidence(t, sample))
		stream.WriteByte('\n')
	}
	return stream.Bytes()
}

func changeJSONField(t *testing.T, body []byte, path []string, value any, remove bool) []byte {
	t.Helper()
	if len(path) == 0 {
		t.Fatal("empty JSON path")
		return nil
	}
	type jsonLevel struct {
		object map[string]json.RawMessage
		key    string
	}
	parents := make([]jsonLevel, 0, len(path)-1)
	current := body
	var encoded []byte
	for i, key := range path {
		var object map[string]json.RawMessage
		if err := json.Unmarshal(current, &object); err != nil {
			t.Fatal(err)
		}
		if i == len(path)-1 {
			if remove {
				delete(object, key)
			} else {
				object[key] = encodeEvidence(t, value)
			}
			encoded = encodeEvidence(t, object)
			break
		}
		child, ok := object[key]
		if !ok {
			t.Fatalf("missing JSON path component %q", key)
		}
		parents = append(parents, jsonLevel{object: object, key: key})
		current = child
	}
	for _, parent := range slices.Backward(parents) {
		parent.object[parent.key] = encoded
		encoded = encodeEvidence(t, parent.object)
	}
	return encoded
}

func TestEvidenceValidBoundariesAndPrivacy(t *testing.T) {
	limits := testEvidenceLimits()
	body := evidenceStream(t, testEvidenceSamples())
	report, err := analyzeEvidence(context.Background(), bytes.NewReader(body), limits)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(body)
	if !report.ChecksPass || report.ReleaseQualified || report.FullDaemonSoak ||
		report.Samples != 2 || report.ElapsedNS != 1e9 || report.CPU != 1 ||
		report.EvidenceSHA256 != hex.EncodeToString(digest[:]) {
		t.Fatalf("unexpected report: %+v", report)
	}
	requests := report.Services["nss"]
	if requests.Requests != 1 || requests.P99UpperNS == nil || *requests.P99UpperNS != 1e6 ||
		requests.Errors != 0 || len(report.Unverified) == 0 {
		t.Fatalf("incorrect interval/qualification evidence: %+v", report)
	}
	output := string(encodeEvidence(t, report))
	for _, forbidden := range []string{"sensitive-instance", "sensitive-runtime", `"runtime"`, `"dc_operations"`} {
		if strings.Contains(output, forbidden) {
			t.Fatalf("private input leaked into aggregate output: %s", forbidden)
		}
	}
}

func TestEvidenceThresholds(t *testing.T) {
	cases := []struct {
		name string
		code string
		edit func(*evidenceLimits, []evidenceSample)
	}{
		{"duration", "duration_limit", func(l *evidenceLimits, _ []evidenceSample) { l.MinDurationNS++ }},
		{"cadence", "sample_gap_limit", func(l *evidenceLimits, _ []evidenceSample) { l.MaxSampleGapNS-- }},
		{"rss", "rss_limit", func(l *evidenceLimits, _ []evidenceSample) { l.MaxRSSBytes-- }},
		{"heap", "heap_limit", func(l *evidenceLimits, _ []evidenceSample) { l.MaxHeapBytes-- }},
		{"cpu", "cpu_limit", func(l *evidenceLimits, _ []evidenceSample) { l.MaxCPU = 0.99 }},
		{"goroutines", "goroutine_limit", func(l *evidenceLimits, _ []evidenceSample) { l.MaxGoroutines-- }},
		{"fds", "descriptor_limit", func(l *evidenceLimits, _ []evidenceSample) { l.MaxFDs-- }},
		{"connections", "connection_limit", func(_ *evidenceLimits, s []evidenceSample) { s[1].Observation.Admission.Connections = 11 }},
		{"workers", "worker_limit", func(_ *evidenceLimits, s []evidenceSample) { s[1].Observation.Admission.Workers = 11 }},
		{"reserved", "reserved_bytes_limit", func(_ *evidenceLimits, s []evidenceSample) { s[1].Observation.Admission.ReservedBytes = 101 }},
		{"retired", "retired_generation_limit", func(_ *evidenceLimits, s []evidenceSample) { s[1].Observation.Retired = 1 }},
		{"queue", "unexpected_nss_queue", func(_ *evidenceLimits, s []evidenceSample) { s[1].Observation.Admission.QueueDepth = 1 }},
		{"live", "sample_not_live", func(_ *evidenceLimits, s []evidenceSample) { s[1].Observation.Live = false }},
		{"stopped", "sample_not_live", func(_ *evidenceLimits, s []evidenceSample) { s[1].Observation.Admission.Stopped = true }},
		{"rss growth", "rss_growth_limit", func(l *evidenceLimits, s []evidenceSample) {
			s[0].Observation.Process.RSSBytes--
			l.MaxRSSGrowthBytes = 0
		}},
		{"heap growth", "heap_growth_limit", func(l *evidenceLimits, s []evidenceSample) {
			s[0].Observation.Process.HeapBytes--
			l.MaxHeapGrowthBytes = 0
		}},
		{"requests", "nss_request_limit", func(l *evidenceLimits, _ []evidenceSample) {
			l.Services["nss"] = serviceLimits{MinRequests: 2, MaxP99NS: 1e6}
		}},
		{"errors", "nss_error_limit", func(_ *evidenceLimits, s []evidenceSample) { s[1].Observation.Requests[0].Errors = 1 }},
		{"p99", "nss_p99_limit", func(l *evidenceLimits, _ []evidenceSample) {
			l.Services["nss"] = serviceLimits{MinRequests: 1, MaxP99NS: 999999}
		}},
		{"rejected connections", "rejected_connections_limit", func(_ *evidenceLimits, s []evidenceSample) { s[1].Observation.Admission.RejectedConnections = 1 }},
		{"rejected work", "rejected_work_limit", func(_ *evidenceLimits, s []evidenceSample) { s[1].Observation.Admission.RejectedWork = 1 }},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			limits, samples := testEvidenceLimits(), testEvidenceSamples()
			test.edit(&limits, samples)
			report, err := analyzeEvidence(context.Background(), bytes.NewReader(evidenceStream(t, samples)), limits)
			if !errors.Is(err, errEvidenceChecks) || report.ChecksPass || report.ReleaseQualified ||
				!slices.Contains(report.Findings, test.code) {
				t.Fatalf("missing %s: %+v, %v", test.code, report, err)
			}
		})
	}
}

func TestEvidenceWindowsAccounting(t *testing.T) {
	limits, samples := testEvidenceLimits(), testEvidenceSamples()
	limits.Platform, limits.MaxFDs, limits.MaxHandles = "windows", 0, 20
	for index := range samples {
		samples[index].Observation.Process.FDs = 0
		samples[index].Observation.Process.Handles = 20
	}
	report, err := analyzeEvidence(context.Background(), bytes.NewReader(evidenceStream(t, samples)), limits)
	if err != nil || report.Peaks.Handles != 20 || report.ReleaseQualified {
		t.Fatalf("Windows accounting: %+v, %v", report, err)
	}
	limits.MaxHandles--
	report, err = analyzeEvidence(context.Background(), bytes.NewReader(evidenceStream(t, samples)), limits)
	if !errors.Is(err, errEvidenceChecks) || !slices.Contains(report.Findings, "handle_limit") {
		t.Fatalf("Windows threshold not enforced: %+v, %v", report, err)
	}
	samples[1].Observation.Process.Handles = 0
	if _, err := analyzeEvidence(context.Background(), bytes.NewReader(evidenceStream(t, samples)), limits); err == nil || errors.Is(err, errEvidenceChecks) {
		t.Fatalf("missing Windows accounting accepted: %v", err)
	}
}

func TestEvidenceInteriorPeaksAndInclusiveBudgets(t *testing.T) {
	limits, samples := testEvidenceLimits(), testEvidenceSamples()
	limits.MaxRSSGrowthBytes, limits.MaxHeapGrowthBytes = 100, 50
	limits.MaxRetired, limits.MaxRejectedConnections, limits.MaxRejectedWork = 1, 2, 3
	samples[0].Observation.Process.RSSBytes = 900
	samples[0].Observation.Process.HeapBytes = 450
	samples[1].Observation.Admission.Connections = limits.MaxConnections
	samples[1].Observation.Admission.Workers = limits.MaxWorkers
	samples[1].Observation.Admission.ReservedBytes = limits.MaxReservedBytes
	samples[1].Observation.Admission.RejectedConnections = limits.MaxRejectedConnections
	samples[1].Observation.Admission.RejectedWork = limits.MaxRejectedWork
	samples[1].Observation.Retired = limits.MaxRetired
	report, err := analyzeEvidence(context.Background(), bytes.NewReader(evidenceStream(t, samples)), limits)
	if err != nil || report.RSSGrowth != 100 || report.HeapGrowth != 50 {
		t.Fatalf("inclusive budgets failed: %+v, %v", report, err)
	}
	third := samples[1]
	third.ElapsedNS = 2e9
	third.Observation.Process.RSSBytes = 800
	samples[1].Observation.Process.RSSBytes = 1001
	samples = append(samples, third)
	report, err = analyzeEvidence(context.Background(), bytes.NewReader(evidenceStream(t, samples)), limits)
	if !errors.Is(err, errEvidenceChecks) || !slices.Contains(report.Findings, "rss_limit") || report.RSSGrowth != 0 {
		t.Fatalf("interior peak hidden by lower endpoint: %+v, %v", report, err)
	}
}

func TestEvidenceMultipleServicesAndLargeCounters(t *testing.T) {
	limits, samples := testEvidenceLimits(), testEvidenceSamples()
	for _, service := range []string{"dns", "kerberos"} {
		limits.Services[service] = serviceLimits{MinRequests: 1, MaxErrors: 1, MaxP99NS: 1e6}
		samples[0].Observation.Requests = append(samples[0].Observation.Requests,
			stats.RequestSnapshot{Service: service, Count: math.MaxUint64 - 1, Latency: [6]uint64{math.MaxUint64 - 1}})
		samples[1].Observation.Requests = append(samples[1].Observation.Requests,
			stats.RequestSnapshot{Service: service, Count: math.MaxUint64, Errors: 1, Timeouts: 1, Latency: [6]uint64{math.MaxUint64}})
	}
	report, err := analyzeEvidence(context.Background(), bytes.NewReader(evidenceStream(t, samples)), limits)
	if err != nil || len(report.Services) != 3 || report.Services["dns"].Requests != 1 || report.Services["kerberos"].Timeouts != 1 {
		t.Fatalf("incorrect multi-service/large-counter deltas: %+v, %v", report, err)
	}
}

func TestEvidenceRecovery(t *testing.T) {
	for _, test := range []struct {
		name  string
		ready []bool
		limit int64
		code  string
	}{
		{"exact conservative bound", []bool{true, false, true}, 2e9, ""},
		{"over limit", []bool{true, false, true}, 2e9 - 1, "observed_recovery_limit"},
		{"initial unready", []bool{false, true, true}, 2e9, "initial_readiness_unbounded"},
		{"never recovered", []bool{true, false, false}, 2e9, "unrecovered_at_end"},
	} {
		t.Run(test.name, func(t *testing.T) {
			limits := testEvidenceLimits()
			limits.MaxRecoveryNS = test.limit
			base := testEvidenceSamples()[0]
			var samples []evidenceSample
			for index, ready := range test.ready {
				sample := base
				sample.ElapsedNS = int64(index) * 1e9
				sample.Observation.Ready = ready
				sample.Observation.Requests = []stats.RequestSnapshot{{Service: "nss", Count: uint64(100 + index), Latency: [6]uint64{uint64(100 + index)}}}
				samples = append(samples, sample)
			}
			report, err := analyzeEvidence(context.Background(), bytes.NewReader(evidenceStream(t, samples)), limits)
			if test.code == "" {
				if err != nil || report.RecoveryUpperNS != 2e9 || report.RecoveryEpisodes != 1 {
					t.Fatalf("incorrect recovery bound: %+v, %v", report, err)
				}
			} else if !errors.Is(err, errEvidenceChecks) || !slices.Contains(report.Findings, test.code) {
				t.Fatalf("missing %s: %+v, %v", test.code, report, err)
			}
		})
	}
}

func TestEvidenceRejectsInvalidSequences(t *testing.T) {
	cases := map[string]func([]evidenceSample){
		"instance":   func(s []evidenceSample) { s[1].Instance = "another" },
		"time":       func(s []evidenceSample) { s[1].ElapsedNS = 0 },
		"generation": func(s []evidenceSample) { s[1].Observation.Generation = 0 },
		"cpu":        func(s []evidenceSample) { s[0].Observation.Process.UserCPUSeconds = 2 },
		"count": func(s []evidenceSample) {
			s[1].Observation.Requests[0].Count = 99
			s[1].Observation.Requests[0].Latency[0] = 99
		},
		"errors": func(s []evidenceSample) { s[0].Observation.Requests[0].Errors = 1 },
		"timeouts": func(s []evidenceSample) {
			s[0].Observation.Requests[0].Errors = 1
			s[0].Observation.Requests[0].Timeouts = 1
			s[1].Observation.Requests[0].Errors = 1
		},
		"canceled": func(s []evidenceSample) {
			s[0].Observation.Requests[0].Errors = 1
			s[0].Observation.Requests[0].Canceled = 1
			s[1].Observation.Requests[0].Errors = 1
		},
		"total":                func(s []evidenceSample) { s[0].Observation.Requests[0].TotalNS = 1 },
		"bucket":               func(s []evidenceSample) { s[1].Observation.Requests[0].Latency = [6]uint64{99, 2} },
		"disappearance":        func(s []evidenceSample) { s[1].Observation.Requests = nil },
		"rejected connections": func(s []evidenceSample) { s[0].Observation.Admission.RejectedConnections = 1 },
		"rejected work":        func(s []evidenceSample) { s[0].Observation.Admission.RejectedWork = 1 },
		"interval errors":      func(s []evidenceSample) { s[1].Observation.Requests[0].Errors = 2 },
	}
	for name, edit := range cases {
		t.Run(name, func(t *testing.T) {
			samples := testEvidenceSamples()
			edit(samples)
			if _, err := analyzeEvidence(context.Background(), bytes.NewReader(evidenceStream(t, samples)), testEvidenceLimits()); err == nil || errors.Is(err, errEvidenceChecks) {
				t.Fatalf("invalid input not rejected: %v", err)
			}
		})
	}
}

func TestEvidenceRejectsMalformedJSONAndMissingFields(t *testing.T) {
	limits := testEvidenceLimits()
	body := encodeEvidence(t, testEvidenceSamples()[0])
	for _, path := range [][]string{
		{"schema"},
		{"instance_id"},
		{"elapsed_ns"},
		{"observation"},
		{"observation", "ready"},
		{"observation", "live"},
		{"observation", "generation"},
		{"observation", "retired_generations"},
		{"observation", "preparing"},
		{"observation", "reload_failed"},
		{"observation", "requests"},
		{"observation", "process"},
		{"observation", "admission"},
		{"observation", "process", "rss_bytes"},
		{"observation", "process", "go_heap_bytes"},
		{"observation", "process", "goroutines"},
		{"observation", "process", "file_descriptors"},
		{"observation", "process", "user_cpu_seconds"},
		{"observation", "process", "system_cpu_seconds"},
		{"observation", "admission", "connections"},
		{"observation", "admission", "workers"},
		{"observation", "admission", "reserved_bytes"},
		{"observation", "admission", "queue_depth"},
		{"observation", "admission", "rejected_connections"},
		{"observation", "admission", "rejected_work"},
		{"observation", "admission", "stopped"},
	} {
		for _, remove := range []bool{true, false} {
			if _, err := parseSample(changeJSONField(t, body, path, nil, remove), limits); err == nil {
				t.Fatalf("accepted missing/null field %v (remove=%v)", path, remove)
			}
		}
	}
	invalid := [][]byte{
		nil, []byte("null"), []byte("{}"), append(append([]byte{}, body...), []byte(" {}")...),
		body[:len(body)-1], []byte(`{"schema":"x","schema":"x"}`),
		[]byte(`{"x":` + strings.Repeat("[", 34) + "0" + strings.Repeat("]", 34) + "}"),
		append([]byte(`{"x":"`), 0xff, '"', '}'),
		changeJSONField(t, body, []string{"elapsed_ns"}, -1, false),
		changeJSONField(t, body, []string{"schema"}, "unsupported", false),
		changeJSONField(t, body, []string{"unexpected"}, true, false),
		changeJSONField(t, body, []string{"observation", "process", "rss_bytes"}, 0, false),
		changeJSONField(t, body, []string{"observation", "process", "handles"}, 1, false),
		changeJSONField(t, body, []string{"observation", "admission", "workers"}, -1, false),
	}
	for index, value := range invalid {
		if _, err := parseSample(value, limits); err == nil {
			t.Fatalf("accepted invalid sample %d", index)
		}
	}
	for _, request := range []string{
		`{"service":"nss","count":1,"errors":0,"timeouts":0,"canceled":0,"total_ns":0,"latency_buckets":[1]}`,
		`{"service":"nss","count":1,"errors":0,"timeouts":0,"canceled":0,"total_ns":0,"latency_buckets":[1,0,0,0,0,0,0]}`,
		`{"service":"nss","count":1,"errors":0,"timeouts":0,"canceled":0,"total_ns":0,"latency_buckets":[0,0,0,0,0,0]}`,
		`{"service":"nss","count":18446744073709551615,"errors":0,"timeouts":0,"canceled":0,"total_ns":0,"latency_buckets":[18446744073709551615,1,0,0,0,0]}`,
		`{"service":"unknown","count":0,"errors":0,"timeouts":0,"canceled":0,"total_ns":0,"latency_buckets":[0,0,0,0,0,0]}`,
		`{"service":"nss","count":0,"errors":1,"timeouts":0,"canceled":0,"total_ns":0,"latency_buckets":[0,0,0,0,0,0]}`,
		`{"service":"nss","count":0,"errors":0,"timeouts":1,"canceled":0,"total_ns":0,"latency_buckets":[0,0,0,0,0,0]}`,
		`{"service":"nss","count":0,"errors":0,"timeouts":0,"canceled":1,"total_ns":0,"latency_buckets":[0,0,0,0,0,0]}`,
		`{"service":"nss","count":0,"errors":0,"timeouts":0,"canceled":0,"total_ns":0,"latency_buckets":[null,0,0,0,0,0]}`,
		`null`,
	} {
		modified := changeJSONField(t, body, []string{"observation", "requests"}, json.RawMessage("["+request+"]"), false)
		if _, err := parseSample(modified, limits); err == nil {
			t.Fatalf("accepted invalid request: %s", request)
		}
	}
	request := encodeEvidence(t, testEvidenceSamples()[0].Observation.Requests[0])
	var requestFields map[string]json.RawMessage
	if err := json.Unmarshal(request, &requestFields); err != nil {
		t.Fatal(err)
	}
	for field := range requestFields {
		for _, remove := range []bool{true, false} {
			modified := changeJSONField(t, request, []string{field}, nil, remove)
			sample := changeJSONField(t, body, []string{"observation", "requests"}, []json.RawMessage{modified}, false)
			if _, err := parseSample(sample, limits); err == nil {
				t.Fatalf("accepted missing/null request field %s", field)
			}
		}
	}
	duplicate := changeJSONField(t, body, []string{"observation", "requests"}, json.RawMessage("["+string(request)+","+string(request)+"]"), false)
	if _, err := parseSample(duplicate, limits); err == nil {
		t.Fatal("duplicate series accepted")
	}
}

func TestEvidenceExplicitLimits(t *testing.T) {
	body := encodeEvidence(t, testEvidenceLimits())
	if _, err := parseLimits(body); err != nil {
		t.Fatal(err)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(body, &fields); err != nil {
		t.Fatal(err)
	}
	for field := range fields {
		for _, remove := range []bool{true, false} {
			if _, err := parseLimits(changeJSONField(t, body, []string{field}, nil, remove)); err == nil {
				t.Fatalf("accepted unspecified/null limit %s", field)
			}
		}
	}
	for _, path := range [][]string{{"services", "nss", "min_requests"}, {"services", "nss", "max_errors"}, {"services", "nss", "max_p99_upper_ns"}} {
		if _, err := parseLimits(changeJSONField(t, body, path, nil, true)); err == nil {
			t.Fatalf("accepted unspecified service policy: %v", path)
		}
	}
	for _, field := range []string{
		"min_duration_ns", "max_sample_gap_ns", "max_rss_bytes", "max_heap_bytes",
		"max_cpu_cores", "max_goroutines", "max_file_descriptors", "max_connections", "max_workers",
		"max_reserved_bytes", "max_observed_recovery_upper_ns",
	} {
		if _, err := parseLimits(changeJSONField(t, body, []string{field}, 0, false)); err == nil {
			t.Fatalf("accepted invalid zero %s", field)
		}
	}
	for _, test := range []struct {
		path  []string
		value any
	}{
		{[]string{"schema"}, "unknown"},
		{[]string{"platform"}, "darwin"},
		{[]string{"max_handles"}, 1},
		{[]string{"max_retired_generations"}, -1},
		{[]string{"services"}, map[string]serviceLimits{}},
		{[]string{"services"}, map[string]serviceLimits{"ldap": {MinRequests: 1, MaxP99NS: 1e6}}},
		{[]string{"services", "nss", "min_requests"}, 0},
		{[]string{"services", "nss", "max_p99_upper_ns"}, 0},
	} {
		if _, err := parseLimits(changeJSONField(t, body, test.path, test.value, false)); err == nil {
			t.Fatalf("accepted invalid policy %v", test.path)
		}
	}
	windows := testEvidenceLimits()
	windows.Platform, windows.MaxFDs, windows.MaxHandles = "windows", 0, 10
	if _, err := parseLimits(encodeEvidence(t, windows)); err != nil {
		t.Fatalf("valid Windows limits rejected: %v", err)
	}
}

func TestEvidencePercentilesAndOpenBucket(t *testing.T) {
	for _, test := range []struct {
		buckets              [6]uint64
		count, percent, want uint64
	}{
		{[6]uint64{50, 45, 4, 1}, 100, 50, 1e6},
		{[6]uint64{50, 45, 4, 1}, 100, 95, 1e7},
		{[6]uint64{50, 45, 4, 1}, 100, 99, 1e8},
		{[6]uint64{0, 0, 0, 1}, 1, 99, 1e9},
		{[6]uint64{0, 0, 0, 0, 1}, 1, 99, 5e9},
		{[6]uint64{math.MaxUint64}, math.MaxUint64, 99, 1e6},
	} {
		got := evidencePercentile(test.buckets, test.count, test.percent)
		if got == nil || *got != test.want {
			t.Fatalf("incorrect percentile: %+v => %v", test, got)
		}
	}
	if evidencePercentile([6]uint64{}, 0, 99) != nil || evidencePercentile([6]uint64{0, 0, 0, 0, 0, 1}, 1, 99) != nil {
		t.Fatal("empty/open-ended histogram produced a finite bound")
	}
	samples := testEvidenceSamples()
	samples[1].Observation.Requests[0].Latency = [6]uint64{100, 0, 0, 0, 0, 1}
	report, err := analyzeEvidence(context.Background(), bytes.NewReader(evidenceStream(t, samples)), testEvidenceLimits())
	if !errors.Is(err, errEvidenceChecks) || report.Services["nss"].P99UpperNS != nil {
		t.Fatalf("unbounded p99 passed: %+v, %v", report, err)
	}
}

type evidenceReadFailure struct{}

func (evidenceReadFailure) Read([]byte) (int, error) { return 0, io.ErrUnexpectedEOF }

type evidenceWriteFailure struct{}

func (evidenceWriteFailure) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }

func TestEvidenceBoundsAndReadFailures(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for _, test := range []struct {
		name   string
		ctx    context.Context
		reader io.Reader
	}{
		{"empty", context.Background(), strings.NewReader("")},
		{"single", context.Background(), bytes.NewReader(evidenceStream(t, testEvidenceSamples()[:1]))},
		{"read failure", context.Background(), evidenceReadFailure{}},
		{"cancellation", ctx, bytes.NewReader(evidenceStream(t, testEvidenceSamples()))},
		{"oversized", context.Background(), strings.NewReader(strings.Repeat(" ", maxEvidenceLineBytes+1))},
		{"blank line", context.Background(), strings.NewReader("\n")},
	} {
		t.Run(test.name, func(t *testing.T) {
			if _, err := analyzeEvidence(test.ctx, test.reader, testEvidenceLimits()); err == nil || errors.Is(err, errEvidenceChecks) {
				t.Fatalf("invalid input not rejected: %v", err)
			}
		})
	}
}

func TestAnalyzeCLI(t *testing.T) {
	dir := t.TempDir()
	inputPath, limitsPath := filepath.Join(dir, "samples.jsonl"), filepath.Join(dir, "limits.json")
	write := func(path string, body []byte) {
		t.Helper()
		if err := os.WriteFile(path, body, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(inputPath, evidenceStream(t, testEvidenceSamples()))
	limitBody := encodeEvidence(t, testEvidenceLimits())
	write(limitsPath, limitBody)
	args := []string{"--input", inputPath, "--limits", limitsPath}
	var output, diagnostics bytes.Buffer
	if err := runAnalyzeCLI(context.Background(), args, &output, &diagnostics); err != nil {
		t.Fatal(err)
	}
	var report evidenceReport
	if err := json.Unmarshal(output.Bytes(), &report); err != nil || !report.ChecksPass || report.ReleaseQualified {
		t.Fatalf("incorrect CLI JSON: %s, %v", output.String(), err)
	}
	digest := sha256.Sum256(limitBody)
	if report.LimitsSHA256 != hex.EncodeToString(digest[:]) {
		t.Fatal("wrong limit artifact digest")
	}
	if err := runAnalyzeCLI(context.Background(), args, evidenceWriteFailure{}, &diagnostics); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("output error lost: %v", err)
	}
	limits := testEvidenceLimits()
	limits.MaxRSSBytes--
	write(limitsPath, encodeEvidence(t, limits))
	output.Reset()
	if err := runAnalyzeCLI(context.Background(), args, &output, &diagnostics); !errors.Is(err, errEvidenceChecks) || output.Len() == 0 {
		t.Fatalf("failed thresholds need a report and failure: %v", err)
	}
	write(inputPath, []byte(`{"malformed":true}`))
	output.Reset()
	if err := runAnalyzeCLI(context.Background(), args, &output, &diagnostics); err == nil || output.Len() != 0 {
		t.Fatalf("invalid input produced success-shaped output: %s, %v", output.String(), err)
	}
	for _, invalid := range [][]string{nil, {"--input", inputPath}, {"--unknown"}, append(slices.Clone(args), "extra")} {
		if err := runAnalyzeCLI(context.Background(), invalid, &output, &diagnostics); err == nil {
			t.Fatalf("accepted invalid flags %v", invalid)
		}
	}
	if err := runAnalyzeCLI(context.Background(), []string{"--help"}, &output, &diagnostics); !errors.Is(err, flag.ErrHelp) {
		t.Fatalf("help: %v", err)
	}
	write(limitsPath, bytes.Repeat([]byte(" "), maxLimitsBytes+1))
	if err := runAnalyzeCLI(context.Background(), args, &output, &diagnostics); err == nil {
		t.Fatal("oversized limits accepted")
	}
	write(limitsPath, limitBody)
	write(inputPath, evidenceStream(t, testEvidenceSamples()))
	if runtime.GOOS != "windows" {
		publicArgs := []string{"--input", nonPrivateAnalyzeFixture(t, dir), "--limits", limitsPath}
		if err := runAnalyzeCLI(context.Background(), publicArgs, &output, &diagnostics); err == nil ||
			!strings.Contains(err.Error(), "open private input") {
			t.Fatalf("expected a refusal to open non-private input, got %v", err)
		}
	}
	if err := runAnalyzeCLI(context.Background(), []string{"--input", filepath.Join(dir, "missing"), "--limits", limitsPath}, &output, &diagnostics); err == nil {
		t.Fatal("missing input accepted")
	}
	if err := runAnalyzeCLI(context.Background(), []string{"--input", inputPath, "--limits", filepath.Join(dir, "missing")}, &output, &diagnostics); err == nil {
		t.Fatal("missing limits accepted")
	}
	write(limitsPath, []byte("{}"))
	if err := runAnalyzeCLI(context.Background(), args, &output, &diagnostics); err == nil {
		t.Fatal("invalid limits accepted")
	}
}

func nonPrivateAnalyzeFixture(t *testing.T, dir string) string {
	t.Helper()
	const name = "non-private.jsonl"
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := root.Close(); err != nil {
			t.Error(err)
		}
	})
	if err := root.WriteFile(name, []byte("synthetic negative control\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := root.Chmod(name, 0o644); err != nil {
		t.Fatal(err)
	}
	return filepath.Join(dir, name)
}

func TestEvidenceSampleCountBound(t *testing.T) {
	for _, test := range []struct {
		count, bytes int
		valid        bool
	}{
		{99999, 1 << 20, true},
		{100000, 1 << 20, false},
		{99999, (1 << 20) + 1, false},
	} {
		if err := checkEvidenceBudget(test.count, test.bytes); (err == nil) != test.valid {
			t.Fatalf("incorrect exact sample/line budget for %+v: %v", test, err)
		}
	}
}

func TestEvidenceExactLineBound(t *testing.T) {
	samples := testEvidenceSamples()
	samples[0].Observation.Runtime = ""
	base := encodeEvidence(t, samples[0])
	samples[0].Observation.Runtime = strings.Repeat("x", (1<<20)-len(base))
	line := encodeEvidence(t, samples[0])
	if len(line) != 1<<20 {
		t.Fatal("incorrect exact-boundary fixture")
	}
	for _, separator := range []string{"\n", "\r\n"} {
		body := append(slices.Clone(line), separator...)
		body = append(body, encodeEvidence(t, samples[1])...)
		if _, err := analyzeEvidence(context.Background(), bytes.NewReader(body), testEvidenceLimits()); err != nil {
			t.Fatalf("exact-sized line rejected (%q): %v", separator, err)
		}
	}
}

func TestEvidenceDocumentationExamples(t *testing.T) {
	body, err := os.ReadFile("../../docs/R8_QUALIFICATION.md")
	if err != nil {
		t.Fatal(err)
	}
	_, section, found := strings.Cut(string(body), "## Offline Daemon Evidence Analysis")
	if !found {
		t.Fatal("missing analyzer documentation")
	}
	section, _, _ = strings.Cut(section, "## Security And Release")
	var examples []string
	for {
		_, remainder, found := strings.Cut(section, "```json\n")
		if !found {
			break
		}
		example, next, closed := strings.Cut(remainder, "```")
		if !closed {
			t.Fatal("unterminated JSON example")
		}
		examples = append(examples, example)
		section = next
	}
	if len(examples) != 2 {
		t.Fatalf("expected sample and limits examples, got %d", len(examples))
	}
	limits, err := parseLimits([]byte(examples[1]))
	if err != nil {
		t.Fatalf("documented limits: %v", err)
	}
	if _, err := parseSample([]byte(examples[0]), limits); err != nil {
		t.Fatalf("documented sample: %v", err)
	}
}

func FuzzEvidenceSample(f *testing.F) {
	f.Add([]byte(`{}`))
	f.Add([]byte(`{"schema":"adbind-daemon-sample-v1","instance_id":"fixture","elapsed_ns":0,"observation":{}}`))
	f.Fuzz(func(_ *testing.T, body []byte) {
		if len(body) > maxLimitsBytes {
			return
		}
		_, _ = parseSample(body, testEvidenceLimits())
	})
}
