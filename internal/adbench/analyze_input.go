package adbench

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"unicode/utf8"

	"github.com/otuschhoff/adbind/pkg/stats"
)

const (
	maxEvidenceLineBytes   = 1 << 20
	maxEvidenceSamples     = 100000
	maxLimitsBytes         = 64 << 10
	maxJSONDepth           = 32
	maxEvidenceServices    = 3
	maxInstanceIDLen       = 128
	expectedLatencyBuckets = 6
)

type serviceLimits struct {
	MinRequests uint64 `json:"min_requests"`
	MaxErrors   uint64 `json:"max_errors"`
	MaxP99NS    uint64 `json:"max_p99_upper_ns"`
}

type evidenceLimits struct {
	Schema                 string                   `json:"schema"`
	Platform               string                   `json:"platform"`
	MinDurationNS          int64                    `json:"min_duration_ns"`
	MaxSampleGapNS         int64                    `json:"max_sample_gap_ns"`
	MaxRSSBytes            uint64                   `json:"max_rss_bytes"`
	MaxHeapBytes           uint64                   `json:"max_heap_bytes"`
	MaxRSSGrowthBytes      uint64                   `json:"max_rss_growth_bytes"`
	MaxHeapGrowthBytes     uint64                   `json:"max_heap_growth_bytes"`
	MaxCPU                 float64                  `json:"max_cpu_cores"`
	MaxGoroutines          int                      `json:"max_goroutines"`
	MaxFDs                 int                      `json:"max_file_descriptors"`
	MaxHandles             uint32                   `json:"max_handles"`
	MaxConnections         int                      `json:"max_connections"`
	MaxWorkers             int                      `json:"max_workers"`
	MaxReservedBytes       int64                    `json:"max_reserved_bytes"`
	MaxRetired             int                      `json:"max_retired_generations"`
	MaxRecoveryNS          int64                    `json:"max_observed_recovery_upper_ns"`
	MaxRejectedConnections uint64                   `json:"max_rejected_connections"`
	MaxRejectedWork        uint64                   `json:"max_rejected_work"`
	Services               map[string]serviceLimits `json:"services"`
}

type evidenceSample struct {
	Schema      string            `json:"schema"`
	Instance    string            `json:"instance_id"`
	ElapsedNS   int64             `json:"elapsed_ns"`
	Observation stats.Observation `json:"observation"`
}

// Reject duplicate keys and excessive nesting before decoding typed evidence.
func checkJSON(decoder *json.Decoder, depth int) error {
	if depth > maxJSONDepth {
		return errors.New("JSON nesting exceeds evidence limit")
	}
	value, err := decoder.Token()
	if err != nil {
		return fmt.Errorf("read evidence JSON token: %w", err)
	}
	delim, container := value.(json.Delim)
	if !container {
		return nil
	}
	switch delim {
	case '{':
		if err := checkJSONObject(decoder, depth); err != nil {
			return err
		}
	case '[':
		for decoder.More() {
			if checkJSONErr := checkJSON(decoder, depth+1); checkJSONErr != nil {
				return checkJSONErr
			}
		}
	default:
		return errors.New("unexpected JSON delimiter")
	}
	if _, err := decoder.Token(); err != nil {
		return fmt.Errorf("read evidence JSON closing delimiter: %w", err)
	}
	return nil
}

func checkJSONObject(decoder *json.Decoder, depth int) error {
	keys := make(map[string]bool)
	for decoder.More() {
		value, err := decoder.Token()
		if err != nil {
			return fmt.Errorf("read evidence JSON object key: %w", err)
		}
		key, ok := value.(string)
		if !ok || keys[key] {
			return errors.New("duplicate or invalid JSON key")
		}
		keys[key] = true
		if err := checkJSON(decoder, depth+1); err != nil {
			return err
		}
	}
	return nil
}

func decodeEvidenceJSON(body []byte, target any) error {
	if !utf8.Valid(body) {
		return errors.New("evidence must be valid UTF-8")
	}
	check := json.NewDecoder(bytes.NewReader(body))
	check.UseNumber()
	if err := checkJSON(check, 0); err != nil {
		return errors.New("invalid, duplicate-key or over-nested JSON evidence")
	}
	if _, err := check.Token(); !errors.Is(err, io.EOF) {
		return errors.New("expected exactly one JSON value")
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return errors.New("JSON evidence does not match the supported schema")
	}
	return nil
}

func requiredFields(body []byte, names ...string) (map[string]json.RawMessage, error) {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(body, &fields); err != nil || fields == nil {
		return nil, errors.New("expected an evidence object")
	}
	for _, name := range names {
		value, present := fields[name]
		if !present || bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
			return nil, fmt.Errorf("required evidence field %q is missing or null", name)
		}
	}
	return fields, nil
}

func knownEvidenceService(service string) bool {
	return service == "nss" || service == "dns" || service == "kerberos"
}

func parseLimits(body []byte) (evidenceLimits, error) {
	var limits evidenceLimits
	if err := decodeEvidenceJSON(body, &limits); err != nil {
		return limits, err
	}
	fields, err := requiredFields(body, "schema", "platform", "min_duration_ns", "max_sample_gap_ns",
		"max_rss_bytes", "max_heap_bytes", "max_rss_growth_bytes", "max_heap_growth_bytes",
		"max_cpu_cores", "max_goroutines", "max_file_descriptors", "max_handles",
		"max_connections", "max_workers", "max_reserved_bytes", "max_retired_generations",
		"max_observed_recovery_upper_ns", "max_rejected_connections", "max_rejected_work", "services")
	if err != nil {
		return limits, err
	}
	if !limits.valid() {
		return limits, errors.New("invalid explicit daemon evidence limits")
	}
	var services map[string]json.RawMessage
	if err := json.Unmarshal(fields["services"], &services); err != nil {
		return limits, errors.New("invalid service limits")
	}
	for service, policy := range limits.Services {
		if !knownEvidenceService(service) || policy.MinRequests == 0 || policy.MaxP99NS == 0 {
			return limits, errors.New("unsupported service or invalid request/latency limit")
		}
		if _, err := requiredFields(services[service], "min_requests", "max_errors", "max_p99_upper_ns"); err != nil {
			return limits, err
		}
	}
	return limits, nil
}

func (limits evidenceLimits) validCoreBounds() bool {
	return limits.Schema == "adbind-daemon-limits-v1" &&
		limits.MinDurationNS > 0 && limits.MaxSampleGapNS > 0 &&
		limits.MaxRSSBytes != 0 && limits.MaxHeapBytes != 0 &&
		finiteNonnegative(limits.MaxCPU) && limits.MaxCPU != 0 &&
		limits.MaxGoroutines > 0 && limits.MaxConnections > 0 && limits.MaxWorkers > 0 &&
		limits.MaxReservedBytes > 0 && limits.MaxRetired >= 0 && limits.MaxRecoveryNS > 0 &&
		len(limits.Services) > 0 && len(limits.Services) <= maxEvidenceServices
}

func (limits evidenceLimits) valid() bool {
	if !limits.validCoreBounds() {
		return false
	}
	switch limits.Platform {
	case "linux":
		return limits.MaxFDs > 0 && limits.MaxHandles == 0
	case "windows":
		return limits.MaxFDs == 0 && limits.MaxHandles != 0
	default:
		return false
	}
}

func finiteNonnegative(value float64) bool {
	return value >= 0 && !math.IsInf(value, 0) && !math.IsNaN(value)
}

func parseSample(body []byte, limits evidenceLimits) (evidenceSample, error) {
	var sample evidenceSample
	if err := decodeEvidenceJSON(body, &sample); err != nil {
		return sample, err
	}
	fields, err := requiredFields(body, "schema", "instance_id", "elapsed_ns", "observation")
	if err != nil {
		return sample, err
	}
	observation, err := requiredFields(fields["observation"], "live", "ready", "generation", "retired_generations",
		"preparing", "reload_failed", "process", "admission", "requests")
	if err != nil {
		return sample, err
	}
	accounting := "file_descriptors"
	if limits.Platform == "windows" {
		accounting = "handles"
	}
	if _, err := requiredFields(observation["process"], "go_heap_bytes", "rss_bytes", "goroutines",
		"user_cpu_seconds", "system_cpu_seconds", accounting); err != nil {
		return sample, err
	}
	if _, err := requiredFields(observation["admission"], "connections", "workers", "reserved_bytes",
		"queue_depth", "rejected_connections", "rejected_work", "stopped"); err != nil {
		return sample, err
	}
	if !sample.valid(limits.Platform) {
		return sample, errors.New("invalid daemon evidence sample")
	}
	return sample, checkSampleRequests(sample, observation["requests"], limits)
}

func (sample evidenceSample) validCoreFields() bool {
	status := sample.Observation
	process, admission := status.Process, status.Admission
	if sample.Schema != "adbind-daemon-sample-v1" || len(sample.Instance) < 1 || len(sample.Instance) > maxInstanceIDLen ||
		sample.ElapsedNS < 0 || process.RSSBytes == 0 || process.HeapBytes == 0 || process.Goroutines <= 0 {
		return false
	}
	return finiteNonnegative(process.UserCPUSeconds) && finiteNonnegative(process.SystemCPUSeconds) &&
		admission.Connections >= 0 && admission.Workers >= 0 && admission.ReservedBytes >= 0 && admission.QueueDepth >= 0 &&
		status.Retired >= 0 && len(status.Requests) <= maxEvidenceServices
}

func (sample evidenceSample) valid(platform string) bool {
	if !sample.validCoreFields() {
		return false
	}
	process := sample.Observation.Process
	switch platform {
	case "linux":
		return process.FDs > 0 && process.Handles == 0
	case "windows":
		return process.FDs == 0 && process.Handles != 0
	default:
		return process.FDs >= 0
	}
}

func checkSampleRequests(sample evidenceSample, raw json.RawMessage, limits evidenceLimits) error {
	var requests []json.RawMessage
	if err := json.Unmarshal(raw, &requests); err != nil {
		return errors.New("invalid request evidence")
	}
	seen := make(map[string]bool, len(sample.Observation.Requests))
	for index, request := range sample.Observation.Requests {
		fields, err := requiredFields(requests[index], "service", "count", "errors", "timeouts", "canceled", "total_ns", "latency_buckets")
		if err != nil {
			return err
		}
		var buckets []json.RawMessage
		if err := json.Unmarshal(fields["latency_buckets"], &buckets); err != nil || len(buckets) != expectedLatencyBuckets {
			return errors.New("expected six non-cumulative latency buckets")
		}
		if !knownEvidenceService(request.Service) || seen[request.Service] ||
			request.Errors > request.Count || request.Timeouts > request.Errors || request.Canceled > request.Errors {
			return errors.New("invalid or duplicate request series")
		}
		seen[request.Service] = true
		if err := checkLatencyBuckets(buckets, request.Latency[:], request.Count); err != nil {
			return err
		}
	}
	for service := range limits.Services {
		if !seen[service] {
			return fmt.Errorf("configured %s service has no request evidence", service)
		}
	}
	return nil
}

func checkLatencyBuckets(rawBuckets []json.RawMessage, buckets []uint64, requests uint64) error {
	var count uint64
	for index, raw := range rawBuckets {
		if bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
			return errors.New("latency buckets must be explicit unsigned integers")
		}
		bucket := buckets[index]
		if ^uint64(0)-count < bucket {
			return errors.New("latency histogram overflow")
		}
		count += bucket
	}
	if count != requests {
		return errors.New("latency histogram does not match request count")
	}
	return nil
}
