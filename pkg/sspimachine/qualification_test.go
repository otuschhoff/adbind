package sspimachine

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/pkg/credentialbackend"
)

type qualificationCase struct {
	DC, Transport, Binding, Probe string
	Repeat                        int
}

type qualificationTiming struct {
	Stage       string
	Nanoseconds int64
}

type qualificationRecord struct {
	Case                              qualificationCase
	Identity                          credentialbackend.Identity
	Machine                           Identity
	Proof                             attributes
	TLSVerified, Acquired, Closed     bool
	BindingsProvided, InitializeCalls int
	EncryptedWrites, EncryptedReads   int
	RefusalCode                       uint32
	ProbeRejected                     bool
	HandlesBefore, HandlesAfter       uint32
	Duration                          time.Duration
	Calls                             []qualificationTiming
	Error                             string
}

type qualificationReport struct {
	ServiceName, Domain, OS, Version string
	Started                          time.Time
	Warmup                           []qualificationRecord
	BaselineHandles                  uint32
	Records                          []qualificationRecord
	Passed                           bool
	Error                            string
}

func qualificationWarmup(ctx context.Context, domain string, dcs []string,
	run func(context.Context, qualificationCase) qualificationRecord,
) ([]qualificationRecord, uint32, error) {
	if _, err := qualificationPlan(domain, "adbind-w19-warmup", dcs); err != nil {
		return nil, 0, err
	}
	var records []qualificationRecord
	var counts []uint32
	var authority credentialbackend.Identity
	for cycle := range 3 {
		for _, dc := range dcs {
			for _, transport := range []string{"starttls", "ldaps", "gss_seal"} {
				if err := ctx.Err(); err != nil {
					return records, 0, err
				}
				test := qualificationCase{DC: dc, Transport: transport, Binding: "valid", Repeat: cycle}
				record := run(ctx, test)
				records = append(records, record)
				check := record
				check.HandlesBefore = check.HandlesAfter
				if record.Case != test {
					return records, 0, errors.New("warmup returned evidence for another case")
				}
				if err := validateQualificationRecord(check, domain); err != nil {
					return records, 0, fmt.Errorf("native warmup %s/%s: %w", dc, transport, err)
				}
				if authority.Principal != "" && authority != record.Identity {
					return records, 0, errors.New("native warmup changed computer authority")
				}
				authority = record.Identity
			}
		}
		if len(records) == 0 {
			return records, 0, errors.New("qualification warmup produced no evidence")
		}
		counts = append(counts, records[len(records)-1].HandlesAfter)
	}
	if len(records) == 0 || len(counts) < 3 {
		return records, 0, errors.New("qualification warmup produced incomplete evidence")
	}
	if uint64(counts[1]) > uint64(counts[0])+16 || uint64(counts[2]) > uint64(counts[0])+16 {
		return records, 0, errors.New("native cold initialization did not settle within +16 handles across two additional complete warmup cycles")
	}
	return records, counts[2], nil
}

func qualificationPlan(domain, name string, dcs []string) ([]qualificationCase, error) {
	if !strings.HasPrefix(name, "adbind-w19-") || len(name) <= len("adbind-w19-") || len(dcs) == 0 || len(dcs) > 4 {
		return nil, errors.New("qualification requires an isolated adbind-w19-* identity and one to four explicitly approved DCs")
	}
	seen := make(map[string]bool)
	var plan []qualificationCase
	for _, dc := range dcs {
		if err := validateOptions(Options{Domain: domain, DC: dc, ServiceName: name, Protection: "tls"}); err != nil {
			return nil, err
		}
		if seen[dc] {
			return nil, errors.New("qualification DCs must be distinct")
		}
		seen[dc] = true
		for _, transport := range []string{"starttls", "ldaps", "gss_seal"} {
			for repeat := range 3 {
				probe := ""
				if transport == "gss_seal" {
					probe = []string{"", "replay", "tamper"}[repeat]
				}
				plan = append(plan, qualificationCase{DC: dc, Transport: transport, Binding: "valid", Probe: probe, Repeat: repeat})
			}
			if transport != "gss_seal" {
				for _, binding := range []string{"missing", "wrong"} {
					plan = append(plan, qualificationCase{DC: dc, Transport: transport, Binding: binding})
				}
			}
		}
	}
	return plan, nil
}

func validateQualificationRecord(record qualificationRecord, domain string) error {
	if record.Error != "" {
		return errors.New(record.Error)
	}
	if !record.Acquired || !record.Closed || record.InitializeCalls == 0 ||
		record.Duration <= 0 || record.Duration > 10*time.Second || uint64(record.HandlesAfter) > uint64(record.HandlesBefore)+16 {
		return errors.New("qualification failed acquisition, cleanup, timing or the +16 process-handle bound")
	}
	stages := make(map[string]bool)
	for _, call := range record.Calls {
		if call.Nanoseconds < 0 || call.Nanoseconds > int64(5*time.Second) {
			return errors.New("native API call exceeded the measured five-second limit")
		}
		stages[call.Stage] = true
	}
	if !stages["acquire"] || !stages["initialize"] || !stages["close"] {
		return errors.New("qualification omitted native acquisition, context or cleanup timing evidence")
	}
	if record.Case.Binding != "valid" {
		if record.RefusalCode != 49 || !record.TLSVerified {
			return errors.New("channel-binding enforcement requires an actual LDAP invalid-credentials refusal over verified TLS, not a local/network failure")
		}
		return nil
	}
	proof, identity := record.Proof, record.Identity
	guid, err := hex.DecodeString(identity.ObjectGUID)
	server := strings.TrimSuffix(strings.ToLower(proof.Server), "@"+domain)
	if err != nil || len(guid) != 16 || identity.ObjectGUID == strings.Repeat("0", 32) || identity.Backend != credentialbackend.SSPI ||
		!strings.HasSuffix(identity.Principal, "$@"+strings.ToUpper(domain)) ||
		!strings.HasPrefix(identity.ObjectSID, "S-1-5-21-") ||
		record.Machine.Domain != domain || !strings.HasPrefix(record.Machine.ServiceSID, "S-1-5-80-") ||
		record.Machine.Principal() != identity.Principal ||
		!record.Machine.matches(proof.Client) || server != "ldap/"+record.Case.DC ||
		!strings.EqualFold(proof.Package, "Kerberos") || !proof.Mutual || !proof.Replay || !proof.Sequence || !proof.Integrity ||
		proof.Delegated || (proof.KeyBits != 128 && proof.KeyBits != 256) || !proof.Expires.After(time.Now()) {
		return errors.New("qualification lacks confirmed machine-object authority and native modern Kerberos context proof")
	}
	if record.Case.Transport == "gss_seal" {
		if record.TLSVerified || !proof.Confidential || record.EncryptedWrites < 3 || record.EncryptedReads < 3 ||
			(record.Case.Probe != "" && !record.ProbeRejected) {
			return errors.New("qualification lacks actual native sealed queries/responses or replay/tamper refusal")
		}
	} else if !record.TLSVerified || record.BindingsProvided != record.InitializeCalls {
		return errors.New("qualification lacks verified TLS and channel binding on every native context step")
	}
	return nil
}

func runQualification(ctx context.Context, domain, name string, dcs []string,
	run func(context.Context, qualificationCase) qualificationRecord,
) qualificationReport {
	report := qualificationReport{ServiceName: name, Domain: domain, Started: time.Now().UTC()}
	plan, err := qualificationPlan(domain, name, dcs)
	if err != nil {
		report.Error = err.Error()
		return report
	}
	var authority credentialbackend.Identity
	controls := make(map[string]bool)
	var failures []error
	for _, test := range plan {
		if err := ctx.Err(); err != nil {
			report.Error = err.Error()
			return report
		}
		key := test.DC + "/" + test.Transport
		record := qualificationRecord{Case: test, Error: "negative channel-binding test withheld because its positive control failed"}
		if test.Binding == "valid" || controls[key] {
			record = run(ctx, test)
		}
		report.Records = append(report.Records, record)
		if record.Case != test {
			report.Error = "qualification executor returned evidence for a different case"
			return report
		}
		if err := validateQualificationRecord(record, domain); err != nil {
			failures = append(failures, fmt.Errorf("%s/%s/%s: %w", test.DC, test.Transport, test.Binding, err))
			if test.Binding == "valid" {
				controls[key] = false
			}
			continue
		}
		if test.Binding == "valid" {
			if test.Repeat == 0 {
				controls[key] = true
			}
			if authority.Principal != "" && authority != record.Identity {
				report.Error = "qualification transferred authority between different computer objects"
				return report
			}
			authority = record.Identity
		}
	}
	if err := ctx.Err(); err != nil {
		report.Error = err.Error()
		return report
	}
	if len(failures) > 0 {
		report.Error = errors.Join(failures...).Error()
	} else {
		report.Passed = true
	}
	return report
}

func syntheticQualificationRecord(test qualificationCase) qualificationRecord {
	record := qualificationRecord{
		Case: test, Acquired: true, Closed: true, InitializeCalls: 2,
		Duration: time.Millisecond, HandlesBefore: 40, HandlesAfter: 40,
		Calls: []qualificationTiming{{Stage: "acquire"}, {Stage: "initialize"}, {Stage: "close"}},
	}
	record.TLSVerified = test.Transport != "gss_seal"
	if test.Binding != "valid" {
		record.RefusalCode = 49
		return record
	}
	record.Identity = credentialbackend.Identity{
		Backend: credentialbackend.SSPI, Principal: "HOST$@EXAMPLE.TEST",
		ObjectSID: "S-1-5-21-5-7-6-123", ObjectGUID: "0102030405060708090a0b0c0d0e0f10",
	}
	record.Machine = Identity{Domain: "example.test", Computer: "HOST", ServiceSID: "S-1-5-80-1"}
	record.Proof = attributes{
		Package: "Kerberos", Mutual: true, Replay: true, Sequence: true, Integrity: true,
		Client: record.Identity.Principal, Server: "ldap/" + test.DC, KeyBits: 256, Expires: time.Now().Add(time.Hour),
	}
	record.BindingsProvided = 2
	if test.Transport == "gss_seal" {
		record.Proof.Confidential = true
		record.EncryptedWrites, record.EncryptedReads = 3, 3
		record.ProbeRejected = test.Probe != ""
	}
	return record
}

func TestQualificationPlanAndProofAreFailClosed(t *testing.T) {
	plan, err := qualificationPlan("example.test", "adbind-w19-example", []string{"dc.example.test", "dc2.example.test"})
	if err != nil || len(plan) != 26 {
		t.Fatal("qualification must cover three repeated transports and both channel-binding refusals per TLS endpoint", len(plan), err)
	}
	for _, invalid := range []struct {
		domain, name string
		dcs          []string
	}{
		{"example.test", "adbind", []string{"dc.example.test"}},
		{"example.test", "adbind-w19-", []string{"dc.example.test"}},
		{"example.test", "adbind-w19-test", nil},
		{"example.test", "adbind-w19-test", []string{"dc.example.test", "dc.example.test"}},
		{"example.test", "adbind-w19-test", []string{"127.0.0.1"}},
		{"EXAMPLE.TEST", "adbind-w19-test", []string{"dc.example.test"}},
	} {
		if _, err := qualificationPlan(invalid.domain, invalid.name, invalid.dcs); err == nil {
			t.Fatal("unsafe qualification plan accepted", invalid)
		}
	}
	good := syntheticQualificationRecord(plan[0])
	for name, mutate := range map[string]func(*qualificationRecord){
		"failed acquisition":      func(r *qualificationRecord) { r.Acquired = false },
		"failed cleanup":          func(r *qualificationRecord) { r.Closed = false },
		"missing native calls":    func(r *qualificationRecord) { r.InitializeCalls = 0 },
		"missing timing evidence": func(r *qualificationRecord) { r.Calls = nil },
		"handle leak":             func(r *qualificationRecord) { r.HandlesAfter += 17 },
		"late native API": func(r *qualificationRecord) {
			r.Calls = []qualificationTiming{{Stage: "acquire", Nanoseconds: int64(5*time.Second) + 1}}
		},
		"late handshake": func(r *qualificationRecord) { r.Duration = 10*time.Second + 1 },
		"wrong backend":  func(r *qualificationRecord) { r.Identity.Backend = credentialbackend.Keytab },
		"user":           func(r *qualificationRecord) { r.Identity.Principal = "USER@EXAMPLE.TEST" },
		"no GUID":        func(r *qualificationRecord) { r.Identity.ObjectGUID = "" },
		"zero GUID":      func(r *qualificationRecord) { r.Identity.ObjectGUID = strings.Repeat("0", 32) },
		"wrong client":   func(r *qualificationRecord) { r.Proof.Client = "USER@EXAMPLE.TEST" },
		"no virtual SID": func(r *qualificationRecord) { r.Machine.ServiceSID = "" },
		"wrong target":   func(r *qualificationRecord) { r.Proof.Server = "ldap/other.example.test" },
		"weak key":       func(r *qualificationRecord) { r.Proof.KeyBits = 64 },
		"NTLM":           func(r *qualificationRecord) { r.Proof.Package = "NTLM" },
		"delegation":     func(r *qualificationRecord) { r.Proof.Delegated = true },
		"expired":        func(r *qualificationRecord) { r.Proof.Expires = time.Now().Add(-time.Second) },
		"unbound TLS":    func(r *qualificationRecord) { r.BindingsProvided-- },
		"unverified TLS": func(r *qualificationRecord) { r.TLSVerified = false },
		"hidden error":   func(r *qualificationRecord) { r.Error = "synthetic failure" },
	} {
		t.Run(name, func(t *testing.T) {
			bad := good
			mutate(&bad)
			if err := validateQualificationRecord(bad, "example.test"); err == nil {
				t.Fatal("incomplete native proof accepted")
			}
		})
	}
}

func TestQualificationCampaignRequiresEveryCaseAndSameAuthority(t *testing.T) {
	dcs := []string{"dc.example.test", "dc2.example.test"}
	run := func(_ context.Context, test qualificationCase) qualificationRecord {
		return syntheticQualificationRecord(test)
	}

	report := runQualification(t.Context(), "example.test", "adbind-w19-test", dcs, run)
	if !report.Passed || len(report.Records) != 26 {
		t.Fatal("complete synthetic campaign refused", report.Error)
	}
	for _, mode := range []string{"network refusal", "wrong result", "changed object", "accepted replay", "no encryption", "wrong case"} {
		t.Run(mode, func(t *testing.T) {
			localReport := runQualification(t.Context(), "example.test", "adbind-w19-test", dcs,
				func(_ context.Context, test qualificationCase) qualificationRecord {
					record := syntheticQualificationRecord(test)
					switch mode {
					case "network refusal":
						if test.Binding != "valid" {
							record.RefusalCode = 0
						}
					case "wrong result":
						if test.Binding != "valid" {
							record.RefusalCode = 14
						}
					case "changed object":
						if test.DC == dcs[1] {
							record.Identity.ObjectGUID = "0202030405060708090a0b0c0d0e0f10"
						}
					case "accepted replay":
						if test.Probe == "replay" {
							record.ProbeRejected = false
						}
					case "no encryption":
						if test.Transport == "gss_seal" {
							record.EncryptedWrites = 0
						}
					case "wrong case":
						record.Case.DC = "other.example.test"
					}
					return record
				})
			if localReport.Passed || localReport.Error == "" {
				t.Fatal("incomplete campaign accepted", mode)
			}
		})
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	report = runQualification(ctx, "example.test", "adbind-w19-test", dcs, run)
	if report.Passed || len(report.Records) != 0 || report.Error == "" {
		t.Fatal("cancelled campaign ran live work")
	}
}

func TestQualificationRejectsInvalidCampaignBeforeRunningCases(t *testing.T) {
	for _, tt := range []struct {
		label, domain, service string
	}{
		{label: "invalid domain", domain: "bad domain", service: "adbind-w19-test"},
		{label: "non-isolated service", domain: "example.test", service: "adbind-production"},
	} {
		t.Run(tt.label, func(t *testing.T) {
			report := runQualification(t.Context(), tt.domain, tt.service, []string{"dc.example.test"},
				func(context.Context, qualificationCase) qualificationRecord {
					t.Fatal("invalid campaign ran a qualification case")
					return qualificationRecord{}
				})
			if report.Passed || report.Error == "" || len(report.Records) != 0 {
				t.Fatal("invalid campaign was not rejected at admission", report)
			}
		})
	}
}

func TestQualificationWithholdsNegativeRequestsWithoutPositiveControls(t *testing.T) {
	count := 0
	report := runQualification(t.Context(), "example.test", "adbind-w19-test", []string{"dc.example.test"},
		func(_ context.Context, test qualificationCase) qualificationRecord {
			count++
			if test.Binding != "valid" {
				t.Fatal("negative live request ran without a successful control")
			}
			record := syntheticQualificationRecord(test)
			if test.Transport != "gss_seal" {
				record.Error = "synthetic TLS policy failure"
			}
			return record
		})
	if report.Passed || count != 9 || len(report.Records) != 13 || report.Error == "" {
		t.Fatal("campaign did not retain all scoped evidence while withholding unsafe negatives", count, report.Error)
	}
}

func TestQualificationWarmupCannotHideContinuingHandleGrowth(t *testing.T) {
	for _, leak := range []bool{false, true} {
		var index uint32
		records, baseline, err := qualificationWarmup(t.Context(), "example.test", []string{"dc.example.test", "dc2.example.test"},
			func(_ context.Context, test qualificationCase) qualificationRecord {
				record := syntheticQualificationRecord(test)
				index++
				record.HandlesBefore = 100
				record.HandlesAfter = 278
				if leak {
					record.HandlesAfter += index * 4
				}
				return record
			})
		if len(records) != 18 || (leak && err == nil) || (!leak && (err != nil || baseline != 278)) {
			t.Fatal("warmup confused bounded cold initialization with ongoing growth", leak, baseline, err)
		}
	}
	if _, _, err := qualificationWarmup(t.Context(), "example.test", nil, nil); err == nil {
		t.Fatal("empty warmup plan accepted")
	}
}
