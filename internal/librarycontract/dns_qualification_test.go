package librarycontract

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"
)

type dnsMeasurement struct {
	Name               string `json:"name"`
	Samples            int    `json:"samples"`
	Passed             int    `json:"passed"`
	UnexpectedFailures int    `json:"unexpected_failures"`
	SuccessfulQueries  int    `json:"successful_queries"`
	ExpectedErrors     int    `json:"expected_errors"`
	MinNS              int64  `json:"min_ns"`
	MedianNS           int64  `json:"median_ns"`
	P95NS              int64  `json:"p95_ns"`
	MaxNS              int64  `json:"max_ns"`
	TotalNS            int64  `json:"total_ns"`
	AllocatedBytes     uint64 `json:"allocated_bytes"`
	Allocations        uint64 `json:"allocations"`
	Packets            int    `json:"packets"`
	DataPackets        int    `json:"data_packets"`
	ControlPackets     int    `json:"control_packets"`
	PeakAttempts       int    `json:"peak_attempts"`
	PeakOperations     int    `json:"peak_operations"`
	PeakConnections    int    `json:"peak_connections"`
	DrainSamples       int    `json:"drain_samples"`
	DrainMinNS         int64  `json:"drain_min_ns"`
	DrainMedianNS      int64  `json:"drain_median_ns"`
	DrainP95NS         int64  `json:"drain_p95_ns"`
	DrainMaxNS         int64  `json:"drain_max_ns"`
}

type dnsQualificationReport struct {
	SchemaVersion         int              `json:"schema_version"`
	Scope                 string           `json:"scope"`
	GoVersion             string           `json:"go_version"`
	GOOS                  string           `json:"goos"`
	GOARCH                string           `json:"goarch"`
	CPUs                  int              `json:"cpus"`
	GOMAXPROCS            int              `json:"gomaxprocs"`
	SDKVersion            string           `json:"sdk_version"`
	SDKReplaced           bool             `json:"sdk_replaced"`
	Transport             string           `json:"transport"`
	AllocationScope       string           `json:"allocation_scope"`
	TimeoutNS             int64            `json:"timeout_ns"`
	AttemptTimeoutNS      int64            `json:"attempt_timeout_ns"`
	MaxOperations         int              `json:"max_operations"`
	MaxAttempts           int              `json:"max_attempts"`
	ConcurrentServers     int              `json:"concurrent_servers"`
	RefreshSpacingNS      int64            `json:"refresh_spacing_ns"`
	NonrecursiveSpacingNS int64            `json:"nonrecursive_spacing_ns"`
	Packets               int              `json:"packets"`
	SetupPackets          int              `json:"setup_packets"`
	Dials                 int              `json:"dials"`
	FinalConnections      int              `json:"final_connections"`
	AdmissionDataSlots    int              `json:"admission_data_slots"`
	Measurements          []dnsMeasurement `json:"measurements"`
}

type dnsScenario struct {
	name                                             string
	samples, queries, errors, packets, data, control int
	peak                                             int
}

var dnsScenarios = []dnsScenario{
	{"core.cold", 8, 8, 0, 8, 8, 0, 1},
	{"core.warm", 16, 16, 0, 16, 16, 0, 1},
	{"core.negative", 8, 0, 8, 8, 8, 0, 1},
	{"core.racing", 8, 8, 0, 16, 16, 0, 2},
	{"core.failover", 8, 8, 0, 16, 16, 0, 2},
	{"facade.cold", 8, 8, 0, 56, 8, 48, 1},
	{"facade.warm", 16, 16, 0, 16, 16, 0, 1},
	{"facade.refresh", 8, 0, 0, 48, 0, 48, 1},
	{"facade.reload", 8, 8, 0, 56, 8, 48, 1},
	{"facade.retire_positive", 4, 0, 4, 28, 4, 24, 2},
	{"facade.retire_negative", 4, 0, 4, 28, 4, 24, 2},
	{"facade.nonrecursive", 4, 4, 4, 44, 4, 40, 2},
	{"facade.admission_shutdown", 8, 0, 40, 72, 24, 48, 3},
}

func decodeDNSQualification(body []byte) (dnsQualificationReport, error) {
	var report dnsQualificationReport
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&report); err != nil {
		return report, err
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		return report, fmt.Errorf("DNS report has trailing data: %w", err)
	}
	if err := dnsQualificationFields(body, reflect.TypeFor[dnsQualificationReport]()); err != nil {
		return report, err
	}
	var raw struct {
		Measurements []json.RawMessage `json:"measurements"`
	}
	if err := json.Unmarshal(body, &raw); err != nil {
		return report, err
	}
	for index, measurement := range raw.Measurements {
		if err := dnsQualificationFields(measurement, reflect.TypeFor[dnsMeasurement]()); err != nil {
			return report, fmt.Errorf("DNS measurement %d: %w", index, err)
		}
	}
	return report, validateDNSQualification(report)
}

func dnsQualificationFields(body []byte, schema reflect.Type) error {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(body, &fields); err != nil {
		return err
	}
	for index := range schema.NumField() {
		name := schema.Field(index).Tag.Get("json")
		value, present := fields[name]
		if !present || bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
			return fmt.Errorf("DNS receipt field %s missing or null", name)
		}
	}
	return nil
}

func validateDNSQualification(report dnsQualificationReport) error {
	if report.SchemaVersion != 1 || report.Scope != "offline-native-private-fixture" ||
		report.GoVersion != runtime.Version() || report.GOOS != runtime.GOOS || report.GOARCH != runtime.GOARCH ||
		report.CPUs < 1 || report.GOMAXPROCS < 1 || report.SDKVersion != candidateSDKVersion || report.SDKReplaced ||
		report.Transport != "numeric-mapped-loopback-udp" ||
		report.AllocationScope != "process-client-fixture-and-snapshot-instrumentation" ||
		report.TimeoutNS != int64(2*time.Second) || report.AttemptTimeoutNS != int64(time.Second) ||
		report.MaxOperations != 4 || report.MaxAttempts != 4 || report.ConcurrentServers != 2 ||
		report.RefreshSpacingNS != 1 || report.NonrecursiveSpacingNS != int64(time.Minute) {
		return fmt.Errorf("invalid DNS provenance/measurement configuration")
	}
	if len(report.Measurements) != len(dnsScenarios) || report.Packets != 418 || report.Dials != 418 ||
		report.SetupPackets != 6 || report.FinalConnections != 0 || report.AdmissionDataSlots != 3 {
		return fmt.Errorf("incomplete DNS matrix or leaked/unaccounted work")
	}
	packets := report.SetupPackets
	for index, expected := range dnsScenarios {
		value := report.Measurements[index]
		if value.Name != expected.name || value.Samples != expected.samples || value.Passed != value.Samples ||
			value.UnexpectedFailures != 0 || value.SuccessfulQueries != expected.queries || value.ExpectedErrors != expected.errors ||
			value.Packets != expected.packets || value.DataPackets != expected.data || value.ControlPackets != expected.control ||
			value.PeakAttempts < expected.peak || value.PeakAttempts > report.MaxAttempts ||
			value.PeakOperations < 1 || value.PeakOperations > report.MaxOperations ||
			value.PeakConnections < 1 || value.PeakConnections > value.PeakAttempts ||
			value.Allocations == 0 || value.AllocatedBytes == 0 {
			return fmt.Errorf("invalid DNS outcome/bounds/allocation measurement %s", expected.name)
		}
		if value.MinNS <= 0 || value.MinNS > value.MedianNS || value.MedianNS > value.P95NS ||
			value.P95NS > value.MaxNS || value.MaxNS > int64(30*time.Second) ||
			value.TotalNS < int64(value.Samples)*value.MinNS || value.TotalNS < value.MaxNS ||
			value.TotalNS > int64(value.Samples)*value.MaxNS {
			return fmt.Errorf("invalid DNS timing measurement %s", expected.name)
		}
		if expected.name == "facade.admission_shutdown" {
			if value.PeakAttempts != 3 || value.PeakOperations != 3 || value.PeakConnections != 3 ||
				value.DrainSamples != 8 || value.DrainMinNS <= 0 || value.DrainMinNS > value.DrainMedianNS ||
				value.DrainMedianNS > value.DrainP95NS || value.DrainP95NS > value.DrainMaxNS ||
				value.DrainMaxNS > int64(time.Second) {
				return fmt.Errorf("invalid exact DNS admission/drain measurement")
			}
		} else if value.DrainSamples != 0 || value.DrainMinNS != 0 || value.DrainMedianNS != 0 ||
			value.DrainP95NS != 0 || value.DrainMaxNS != 0 {
			return fmt.Errorf("unexpected DNS drain region in %s", expected.name)
		}
		packets += value.Packets
	}
	if packets != report.Packets {
		return fmt.Errorf("DNS measurement packets do not account for the fixture")
	}
	return nil
}

func archiveDNSRuntime(t *testing.T, directory, leaf string) []dnsQualificationReport {
	t.Helper()
	readonly := filepath.Join(directory, "readonly")
	if err := os.Mkdir(readonly, 0o500); err != nil {
		t.Fatal(err)
	}
	run := func(command *exec.Cmd) []byte {
		t.Helper()
		command.Dir = readonly
		command.Env = libraryEnvironment(map[string]string{
			"HOME": readonly, "TMPDIR": readonly, "LOCALAPPDATA": readonly,
			"GOWORK": "off", "GOPROXY": "off", "HTTP_PROXY": "http://127.0.0.1:1", "HTTPS_PROXY": "http://127.0.0.1:1",
		})
		output, err := command.CombinedOutput()
		if err != nil {
			t.Fatal("archived private DNS runtime failed", leaf, command.Args, err, string(output))
		}
		return output
	}
	expected := "independent cache-free DNS consumer passed"
	if leaf == "ad-dns" {
		expected = "independent AD-aware cache-free DNS consumer passed"
	}
	const consumer = "../consumer-" + runtime.GOOS + ".exe"
	if output := run(exec.CommandContext(t.Context(), consumer)); strings.TrimSpace(string(output)) != expected {
		t.Fatal("unexpected archived DNS runtime output", leaf, string(output))
	}
	var reports []dnsQualificationReport
	if leaf == "ad-dns" {
		for repeat := range 3 {
			report, err := decodeDNSQualification(run(exec.CommandContext(t.Context(), consumer, "--qualify")))
			if err != nil {
				t.Fatal("invalid archived DNS measurement receipt", err)
			}
			reports = append(reports, report)
			t.Logf("native DNS matrix run%d: 13 scenarios/108 samples; queries76 expected-errors60 packets418; final-connections0", repeat+1)
		}
	}
	if entries, err := os.ReadDir(readonly); err != nil || len(entries) != 0 {
		t.Fatal("archived DNS runtime wrote host state", err, entries)
	}
	return reports
}

func dnsQualificationOutputError(output string) error {
	if output == "" {
		return nil
	}
	if !filepath.IsAbs(output) {
		return fmt.Errorf("DNS qualification output must be a new absolute file")
	}
	parent, err := os.OpenRoot(filepath.Dir(output))
	if err != nil {
		return fmt.Errorf("DNS qualification output inspection: %w", err)
	}
	_, inspectErr := parent.Lstat(filepath.Base(output))
	if closeErr := parent.Close(); closeErr != nil {
		return fmt.Errorf("DNS qualification output inspection: %w", errors.Join(inspectErr, closeErr))
	}
	if os.IsNotExist(inspectErr) {
		return nil
	}
	if inspectErr != nil {
		return fmt.Errorf("DNS qualification output inspection: %w", inspectErr)
	}
	return fmt.Errorf("DNS qualification output already exists")
}

func exportDNSQualification(t *testing.T, proxy archiveProxy, reports []dnsQualificationReport) {
	t.Helper()
	if len(reports) != 3 {
		t.Fatal("DNS archive gate did not execute the repeated native matrix")
	}
	output := os.Getenv("ADBIND_DNS_QUALIFICATION_OUTPUT")
	if output == "" {
		return
	}
	if err := dnsQualificationOutputError(output); err != nil {
		t.Fatal(err)
	}
	command := exec.CommandContext(t.Context(), "git", "rev-parse", "HEAD")
	command.Dir = proxy.root
	commit, err := command.Output()
	if err != nil {
		t.Fatal(err)
	}
	command = exec.CommandContext(t.Context(), "git", "status", "--porcelain=v1")
	command.Dir = proxy.root
	status, err := command.Output()
	if err != nil {
		t.Fatal(err)
	}
	archiveRoot := openFixtureRoot(t, proxy.proxy)
	body, err := archiveRoot.ReadFile(filepath.Join(filepath.FromSlash(sdkModule), "@v", candidateSDKVersion+".zip"))
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(body)
	evidence := struct {
		SchemaVersion    int                      `json:"schema_version"`
		SourceCommit     string                   `json:"source_commit"`
		WorktreeDirty    bool                     `json:"worktree_dirty"`
		SDKArchiveSHA256 string                   `json:"sdk_archive_sha256"`
		Runs             []dnsQualificationReport `json:"runs"`
	}{1, strings.TrimSpace(string(commit)), len(status) != 0, hex.EncodeToString(digest[:]), reports}
	body, err = json.MarshalIndent(evidence, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	writeArchiveFile(t, output, append(body, '\n'))
}

func TestDNSQualificationReceiptRejectionControls(t *testing.T) {
	valid := dnsQualificationReport{
		SchemaVersion: 1, Scope: "offline-native-private-fixture",
		GoVersion: runtime.Version(), GOOS: runtime.GOOS, GOARCH: runtime.GOARCH, CPUs: 1, GOMAXPROCS: 1,
		SDKVersion: candidateSDKVersion, Transport: "numeric-mapped-loopback-udp",
		AllocationScope: "process-client-fixture-and-snapshot-instrumentation",
		TimeoutNS:       int64(2 * time.Second), AttemptTimeoutNS: int64(time.Second), MaxOperations: 4, MaxAttempts: 4,
		ConcurrentServers: 2, RefreshSpacingNS: 1, NonrecursiveSpacingNS: int64(time.Minute),
		Packets: 418, Dials: 418, SetupPackets: 6, AdmissionDataSlots: 3,
	}
	for _, spec := range dnsScenarios {
		value := dnsMeasurement{
			Name: spec.name, Samples: spec.samples, Passed: spec.samples,
			SuccessfulQueries: spec.queries, ExpectedErrors: spec.errors, Packets: spec.packets,
			DataPackets: spec.data, ControlPackets: spec.control, PeakAttempts: spec.peak,
			PeakOperations: 1, PeakConnections: spec.peak, Allocations: 1, AllocatedBytes: 1,
			MinNS: 1, MedianNS: 1, P95NS: 1, MaxNS: 1, TotalNS: int64(spec.samples),
		}
		if spec.name == "facade.admission_shutdown" {
			value.PeakOperations, value.DrainSamples = 3, 8
			value.DrainMinNS, value.DrainMedianNS, value.DrainP95NS, value.DrainMaxNS = 1, 1, 1, 1
		}
		valid.Measurements = append(valid.Measurements, value)
	}
	if err := validateDNSQualification(valid); err != nil {
		t.Fatal("valid receipt rejected", err)
	}
	for name, mutate := range map[string]func(*dnsQualificationReport){
		"replacement": func(report *dnsQualificationReport) { report.SDKReplaced = true },
		"version":     func(report *dnsQualificationReport) { report.SDKVersion = "v0.0.0" },
		"platform":    func(report *dnsQualificationReport) { report.GOOS = "other" },
		"missing":     func(report *dnsQualificationReport) { report.Measurements = report.Measurements[:12] },
		"unexpected":  func(report *dnsQualificationReport) { report.Measurements[0].UnexpectedFailures++ },
		"cached":      func(report *dnsQualificationReport) { report.Measurements[1].Packets-- },
		"attempts":    func(report *dnsQualificationReport) { report.Measurements[0].PeakAttempts = 5 },
		"admission":   func(report *dnsQualificationReport) { report.Measurements[12].PeakOperations = 4 },
		"drain":       func(report *dnsQualificationReport) { report.Measurements[12].DrainSamples = 1 },
		"allocations": func(report *dnsQualificationReport) { report.Measurements[1].AllocatedBytes = 0 },
		"percentile":  func(report *dnsQualificationReport) { report.Measurements[0].MedianNS = 2 },
		"leak":        func(report *dnsQualificationReport) { report.FinalConnections = 1 },
	} {
		t.Run(name, func(t *testing.T) {
			value := valid
			value.Measurements = append([]dnsMeasurement(nil), valid.Measurements...)
			mutate(&value)
			if err := validateDNSQualification(value); err == nil {
				t.Fatal("invalid receipt accepted")
			}
		})
	}
	body, err := json.Marshal(valid)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := decodeDNSQualification(body); err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"sdk_replaced", "final_connections"} {
		t.Run("missing-"+field, func(t *testing.T) {
			var fields map[string]json.RawMessage
			if err := json.Unmarshal(body, &fields); err != nil {
				t.Fatal(err)
			}
			delete(fields, field)
			omitted, err := json.Marshal(fields)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := decodeDNSQualification(omitted); err == nil {
				t.Fatal("missing zero-valued evidence accepted", field)
			}
		})
	}
	t.Run("null-evidence", func(t *testing.T) {
		null := bytes.Replace(body, []byte(`"sdk_replaced":false`), []byte(`"sdk_replaced":null`), 1)
		if _, err := decodeDNSQualification(null); err == nil {
			t.Fatal("null evidence accepted as false")
		}
	})
	t.Run("missing-measurement-evidence", func(t *testing.T) {
		omitted := bytes.Replace(body, []byte(`"unexpected_failures":0,`), nil, 1)
		if _, err := decodeDNSQualification(omitted); err == nil {
			t.Fatal("missing measurement failures accepted as zero")
		}
	})
	for _, malformed := range [][]byte{append(append([]byte(nil), body...), []byte("{}")...), []byte(`{"unknown":true}`), []byte(`{`)} {
		if _, err := decodeDNSQualification(malformed); err == nil {
			t.Fatal("malformed/trailing/unknown receipt accepted")
		}
	}
}

func TestDNSQualificationOutputGuard(t *testing.T) {
	path := filepath.Join(t.TempDir(), "receipt.json")
	if err := dnsQualificationOutputError(path); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("existing"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, invalid := range []string{path, "relative.json", filepath.Dir(path)} {
		if err := dnsQualificationOutputError(invalid); err == nil {
			t.Fatal("output would overwrite or accept a relative path", invalid)
		}
	}
	if err := dnsQualificationOutputError(""); err != nil {
		t.Fatal("optional output flag should not be required", err)
	}
}
