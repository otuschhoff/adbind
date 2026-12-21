// Package adbench provides synthetic component benchmarks and offline release-evidence analysis.
package adbench

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"slices"

	"github.com/otuschhoff/adbind/pkg/netutil"
	"github.com/otuschhoff/adbind/pkg/stats"
)

var errEvidenceChecks = errors.New("offline evidence checks failed; release qualification remains blocked")

func checkEvidenceBudget(samples, lineBytes int) error {
	if samples >= maxEvidenceSamples || lineBytes > maxEvidenceLineBytes {
		return errors.New("daemon evidence exceeds bounded sample/line limits")
	}
	return nil
}

type serviceEvidence struct {
	Requests   uint64  `json:"requests"`
	Errors     uint64  `json:"errors"`
	Timeouts   uint64  `json:"timeouts"`
	Canceled   uint64  `json:"canceled"`
	P50UpperNS *uint64 `json:"p50_upper_ns"`
	P95UpperNS *uint64 `json:"p95_upper_ns"`
	P99UpperNS *uint64 `json:"p99_upper_ns"`
}

type evidencePeaks struct {
	RSSBytes      uint64 `json:"rss_bytes"`
	HeapBytes     uint64 `json:"go_heap_bytes"`
	Goroutines    int    `json:"goroutines"`
	FDs           int    `json:"file_descriptors,omitempty"`
	Handles       uint32 `json:"handles,omitempty"`
	Connections   int    `json:"nss_connections"`
	Workers       int    `json:"nss_workers"`
	ReservedBytes int64  `json:"nss_reserved_bytes"`
	QueueDepth    int    `json:"nss_queue_depth"`
	Retired       int    `json:"retired_generations"`
}

type evidenceReport struct {
	Schema              string                     `json:"schema"`
	Kind                string                     `json:"kind"`
	EvidenceSHA256      string                     `json:"evidence_sha256"`
	LimitsSHA256        string                     `json:"limits_sha256"`
	Platform            string                     `json:"platform"`
	Samples             int                        `json:"samples"`
	ElapsedNS           int64                      `json:"elapsed_ns"`
	MaxGapNS            int64                      `json:"max_sample_gap_ns"`
	Peaks               evidencePeaks              `json:"sampled_peaks"`
	CPU                 float64                    `json:"average_cpu_cores"`
	RSSGrowth           uint64                     `json:"endpoint_rss_growth_bytes"`
	HeapGrowth          uint64                     `json:"endpoint_heap_growth_bytes"`
	RecoveryUpperNS     int64                      `json:"max_observed_recovery_upper_ns"`
	RecoveryEpisodes    int                        `json:"observed_recovery_episodes"`
	Unrecovered         bool                       `json:"unrecovered_at_end"`
	RejectedConnections uint64                     `json:"nss_rejected_connections"`
	RejectedWork        uint64                     `json:"nss_rejected_work"`
	Services            map[string]serviceEvidence `json:"services"`
	Limits              evidenceLimits             `json:"limits"`
	Findings            []string                   `json:"findings"`
	ChecksPass          bool                       `json:"evidence_checks_pass"`
	ReleaseQualified    bool                       `json:"release_qualified"`
	FullDaemonSoak      bool                       `json:"full_daemon_soak"`
	Unverified          []string                   `json:"unverified"`
}

func requestSeries(observation stats.Observation) map[string]stats.RequestSnapshot {
	result := make(map[string]stats.RequestSnapshot, len(observation.Requests))
	for _, series := range observation.Requests {
		result[series.Service] = series
	}
	return result
}

func validateSequence(previous, current evidenceSample) error {
	if current.Instance != previous.Instance || current.ElapsedNS <= previous.ElapsedNS {
		return errors.New("mixed instances or non-increasing evidence timestamps")
	}
	before, after := previous.Observation, current.Observation
	if after.Generation < before.Generation || after.Process.UserCPUSeconds < before.Process.UserCPUSeconds ||
		after.Process.SystemCPUSeconds < before.Process.SystemCPUSeconds ||
		after.Admission.RejectedConnections < before.Admission.RejectedConnections ||
		after.Admission.RejectedWork < before.Admission.RejectedWork {
		return errors.New("process/generation counter reset in evidence")
	}
	prior := requestSeries(before)
	next := requestSeries(after)
	for service, old := range prior {
		value, present := next[service]
		if !present || value.Count < old.Count || value.Errors < old.Errors || value.Timeouts < old.Timeouts ||
			value.Canceled < old.Canceled || value.TotalNS < old.TotalNS {
			return errors.New("request series disappeared or counters decreased")
		}
		if err := validateRequestDeltas(old, value); err != nil {
			return err
		}
	}
	return nil
}

func validateRequestDeltas(old, current stats.RequestSnapshot) error {
	requests, failures := current.Count-old.Count, current.Errors-old.Errors
	invalidOutcomes := failures > requests ||
		current.Timeouts-old.Timeouts > failures || current.Canceled-old.Canceled > failures
	for index, count := range old.Latency {
		if current.Latency[index] < count {
			return errors.New("latency counters decreased")
		}
		if invalidOutcomes {
			return errors.New("request outcome deltas exceed interval counts")
		}
	}
	return nil
}

// The production bins are disjoint. A percentile in the open-ended bin has no finite upper bound.
func evidencePercentile(buckets [expectedLatencyBuckets]uint64, count, percent uint64) *uint64 {
	if count == 0 {
		return nil
	}
	threshold := count/percentileScale*percent + (count%percentileScale*percent+percentileCeilBias)/percentileScale
	var seen uint64
	for index, upper := range [5]uint64{1e6, 1e7, 1e8, 1e9, 5e9} {
		seen += buckets[index]
		if seen >= threshold {
			return &upper
		}
	}
	return nil
}

func analyzeEvidence(ctx context.Context, input io.Reader, limits evidenceLimits) (evidenceReport, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if input == nil {
		return evidenceReport{}, errors.New("daemon evidence input reader is nil")
	}
	const (
		evidenceScanInitBuf = 64 << 10
		evidenceCRLFSlack   = 2
		minEvidenceSamples  = 2
	)
	report := evidenceReport{
		Schema: "adbind-daemon-analysis-v1", Kind: "offline_evidence_analysis",
		Platform: limits.Platform, Limits: limits, Services: make(map[string]serviceEvidence),
		Findings: []string{},
		Unverified: []string{
			"capture_authenticity_and_process_identity", "peaks_and_events_between_samples",
			"bbolt_mapping_bytes", "cache_cardinality_and_non_nss_queues", "ldap_request_latency",
			"native_ad_trust_and_tls_interoperability", "am07_systemd_mount_and_reboot",
			"w17_native_windows", "authorized_fault_injection_and_recovery_causality",
			"signed_provenance_canary_and_rollback", "full_daemon_24_hour_soak",
		},
	}
	hash := sha256.New()
	scanner := bufio.NewScanner(io.TeeReader(input, hash))
	scanner.Buffer(make([]byte, evidenceScanInitBuf), maxEvidenceLineBytes+evidenceCRLFSlack) // Allow a CRLF delimiter at the line limit.
	var samples evidenceSeries
	findings := make(map[string]bool)
	if err := ctx.Err(); err != nil {
		return report, fmt.Errorf("start reading daemon evidence: %w", err)
	}
	for scanner.Scan() {
		if err := ctx.Err(); err != nil {
			return report, fmt.Errorf("read daemon evidence: %w", err)
		}
		if err := checkEvidenceBudget(report.Samples, len(scanner.Bytes())); err != nil {
			return report, err
		}
		current, err := parseSample(scanner.Bytes(), limits)
		if err != nil {
			return report, fmt.Errorf("invalid daemon evidence at sample %d: %w", report.Samples+1, err)
		}
		if err := samples.record(&report, current, findings); err != nil {
			return report, fmt.Errorf("invalid daemon evidence at sample %d: %w", report.Samples+1, err)
		}
	}
	if err := scanner.Err(); err != nil {
		return report, fmt.Errorf("cannot read bounded daemon evidence stream: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return report, fmt.Errorf("finish reading daemon evidence: %w", err)
	}
	if report.Samples < minEvidenceSamples {
		return report, errors.New("at least two daemon samples are required")
	}
	report.EvidenceSHA256 = hex.EncodeToString(hash.Sum(nil))
	report.Unrecovered = samples.outage
	return finishEvidence(report, samples.first, samples.last, findings)
}

type evidenceSeries struct {
	first, last evidenceSample
	outageStart int64
	outage      bool
}

func (s *evidenceSeries) record(report *evidenceReport, current evidenceSample, findings map[string]bool) error {
	first := report.Samples == 0
	if !first {
		if err := s.recordGap(report, current, findings); err != nil {
			return err
		}
	}
	if first {
		s.first = current
	}
	if first && !current.Observation.Ready {
		findings["initial_readiness_unbounded"] = true
		s.outage, s.outageStart = true, current.ElapsedNS
	}
	if s.outage {
		report.RecoveryUpperNS = max(report.RecoveryUpperNS, current.ElapsedNS-s.outageStart)
		if current.Observation.Ready {
			report.RecoveryEpisodes++
			s.outage = false
		}
	}
	status := current.Observation
	if !status.Live || status.Admission.Stopped {
		findings["sample_not_live"] = true
	}
	updateEvidencePeaks(report, current)
	s.last = current
	report.Samples++
	return nil
}

func (s *evidenceSeries) recordGap(report *evidenceReport, current evidenceSample, findings map[string]bool) error {
	if err := validateSequence(s.last, current); err != nil {
		return err
	}
	gap := current.ElapsedNS - s.last.ElapsedNS
	report.MaxGapNS = max(report.MaxGapNS, gap)
	if gap > report.Limits.MaxSampleGapNS {
		findings["sample_gap_limit"] = true
	}
	if !current.Observation.Ready && !s.outage {
		s.outage, s.outageStart = true, s.last.ElapsedNS
	}
	return nil
}

func updateEvidencePeaks(report *evidenceReport, current evidenceSample) {
	status := current.Observation
	process, admission := status.Process, status.Admission
	peak := &report.Peaks
	peak.RSSBytes = max(peak.RSSBytes, process.RSSBytes)
	peak.HeapBytes = max(peak.HeapBytes, process.HeapBytes)
	peak.Goroutines = max(peak.Goroutines, process.Goroutines)
	peak.FDs = max(peak.FDs, process.FDs)
	peak.Handles = max(peak.Handles, process.Handles)
	peak.Connections = max(peak.Connections, admission.Connections)
	peak.Workers = max(peak.Workers, admission.Workers)
	peak.ReservedBytes = max(peak.ReservedBytes, admission.ReservedBytes)
	peak.QueueDepth = max(peak.QueueDepth, admission.QueueDepth)
	peak.Retired = max(peak.Retired, status.Retired)
}

func finishEvidence(report evidenceReport, first, last evidenceSample, findings map[string]bool) (evidenceReport, error) {
	limits := report.Limits
	report.ElapsedNS = last.ElapsedNS - first.ElapsedNS
	beforeAdmission, afterAdmission := first.Observation.Admission, last.Observation.Admission
	report.RejectedConnections = afterAdmission.RejectedConnections - beforeAdmission.RejectedConnections
	report.RejectedWork = afterAdmission.RejectedWork - beforeAdmission.RejectedWork
	const nanosPerSecond = 1e9
	report.CPU = ((last.Observation.Process.UserCPUSeconds - first.Observation.Process.UserCPUSeconds) +
		(last.Observation.Process.SystemCPUSeconds - first.Observation.Process.SystemCPUSeconds)) /
		(float64(report.ElapsedNS) / nanosPerSecond)
	if !finiteNonnegative(report.CPU) {
		return report, errors.New("invalid CPU accounting interval")
	}
	if last.Observation.Process.RSSBytes > first.Observation.Process.RSSBytes {
		report.RSSGrowth = last.Observation.Process.RSSBytes - first.Observation.Process.RSSBytes
	}
	if last.Observation.Process.HeapBytes > first.Observation.Process.HeapBytes {
		report.HeapGrowth = last.Observation.Process.HeapBytes - first.Observation.Process.HeapBytes
	}
	for code, failed := range map[string]bool{
		"duration_limit":             report.ElapsedNS < limits.MinDurationNS,
		"rss_limit":                  report.Peaks.RSSBytes > limits.MaxRSSBytes,
		"heap_limit":                 report.Peaks.HeapBytes > limits.MaxHeapBytes,
		"rss_growth_limit":           report.RSSGrowth > limits.MaxRSSGrowthBytes,
		"heap_growth_limit":          report.HeapGrowth > limits.MaxHeapGrowthBytes,
		"cpu_limit":                  report.CPU > limits.MaxCPU,
		"goroutine_limit":            report.Peaks.Goroutines > limits.MaxGoroutines,
		"descriptor_limit":           limits.Platform == "linux" && report.Peaks.FDs > limits.MaxFDs,
		"handle_limit":               limits.Platform == "windows" && report.Peaks.Handles > limits.MaxHandles,
		"connection_limit":           report.Peaks.Connections > limits.MaxConnections,
		"worker_limit":               report.Peaks.Workers > limits.MaxWorkers,
		"reserved_bytes_limit":       report.Peaks.ReservedBytes > limits.MaxReservedBytes,
		"unexpected_nss_queue":       report.Peaks.QueueDepth != 0,
		"retired_generation_limit":   report.Peaks.Retired > limits.MaxRetired,
		"observed_recovery_limit":    report.RecoveryUpperNS > limits.MaxRecoveryNS,
		"unrecovered_at_end":         report.Unrecovered,
		"rejected_connections_limit": report.RejectedConnections > limits.MaxRejectedConnections,
		"rejected_work_limit":        report.RejectedWork > limits.MaxRejectedWork,
	} {
		if failed {
			findings[code] = true
		}
	}
	recordServiceEvidence(&report, first, last, findings)
	report.Findings = make([]string, 0, len(findings))
	for code := range findings {
		report.Findings = append(report.Findings, code)
	}
	slices.Sort(report.Findings)
	report.ChecksPass = len(report.Findings) == 0
	if !report.ChecksPass {
		return report, errEvidenceChecks
	}
	return report, nil
}

func recordServiceEvidence(report *evidenceReport, first, last evidenceSample, findings map[string]bool) {
	before, after := requestSeries(first.Observation), requestSeries(last.Observation)
	for service, policy := range report.Limits.Services {
		start, end := before[service], after[service]
		count := end.Count - start.Count
		var buckets [expectedLatencyBuckets]uint64
		for index := range buckets {
			buckets[index] = end.Latency[index] - start.Latency[index]
		}
		result := serviceEvidence{
			Requests: count, Errors: end.Errors - start.Errors,
			Timeouts: end.Timeouts - start.Timeouts, Canceled: end.Canceled - start.Canceled,
			P50UpperNS: evidencePercentile(buckets, count, percentileP50),
			P95UpperNS: evidencePercentile(buckets, count, percentileP95),
			P99UpperNS: evidencePercentile(buckets, count, percentileP99),
		}
		report.Services[service] = result
		if count < policy.MinRequests {
			findings[service+"_request_limit"] = true
		}
		if result.Errors > policy.MaxErrors {
			findings[service+"_error_limit"] = true
		}
		if result.P99UpperNS == nil || *result.P99UpperNS > policy.MaxP99NS {
			findings[service+"_p99_limit"] = true
		}
	}
}

func runAnalyzeCLI(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	flags := flag.NewFlagSet("adbench analyze", flag.ContinueOnError)
	flags.SetOutput(stderr)
	inputPath := flags.String("input", "", "Private JSONL daemon sample artifact (no network access)")
	limitsPath := flags.String("limits", "", "Explicit JSON limits; no inferred capacity defaults")
	if err := flags.Parse(args); err != nil {
		return fmt.Errorf("parse analyze flags: %w", err)
	}
	if *inputPath == "" || *limitsPath == "" || flags.NArg() != 0 {
		return errors.New("analyze requires --input and --limits, with no positional arguments")
	}
	limitsFile, err := netutil.OpenPrivateInput(*limitsPath)
	if err != nil {
		return fmt.Errorf("open daemon evidence limits: %w", err)
	}
	body, readErr := io.ReadAll(io.LimitReader(limitsFile, maxLimitsBytes+1))
	if joinErr := errors.Join(readErr, limitsFile.Close()); joinErr != nil {
		return joinErr
	}
	if len(body) > maxLimitsBytes {
		return errors.New("limits exceed bounded JSON size")
	}
	limits, err := parseLimits(body)
	if err != nil {
		return err
	}
	input, err := netutil.OpenPrivateInput(*inputPath)
	if err != nil {
		return fmt.Errorf("open daemon evidence input: %w", err)
	}
	report, analyzeErr := analyzeEvidence(ctx, input, limits)
	closeErr := input.Close()
	if analyzeErr != nil && !errors.Is(analyzeErr, errEvidenceChecks) {
		return errors.Join(analyzeErr, closeErr)
	}
	if closeErr != nil {
		return errors.Join(analyzeErr, closeErr)
	}
	digest := sha256.Sum256(body)
	report.LimitsSHA256 = hex.EncodeToString(digest[:])
	if err := json.NewEncoder(stdout).Encode(report); err != nil {
		return errors.Join(analyzeErr, err)
	}
	return analyzeErr
}
