package domain

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"

	"github.com/otuschhoff/adbind/pkg/ldapattr"
	"github.com/otuschhoff/adbind/pkg/ldapcache"
	"github.com/otuschhoff/ldap/v3"
)

const availabilityBudget = 5 * time.Second

type availabilityLatency struct {
	Samples int    `json:"samples"`
	P50NS   *int64 `json:"p50_ns"`
	P95NS   *int64 `json:"p95_ns"`
	MaxNS   *int64 `json:"max_ns"`
}

func availabilityPercentiles(values []int64) availabilityLatency {
	result := availabilityLatency{Samples: len(values)}
	if len(values) == 0 {
		return result
	}
	slices.Sort(values)
	p50, p95, maximum := values[(len(values)*50+99)/100-1], values[(len(values)*95+99)/100-1], values[len(values)-1]
	result.P50NS, result.P95NS, result.MaxNS = &p50, &p95, &maximum
	return result
}

type availabilityReads struct {
	Attempts          int                 `json:"attempts"`
	Positive          int                 `json:"positive"`
	Negative          int                 `json:"negative"`
	Ambiguous         int                 `json:"expected_ambiguous"`
	Fenced            int                 `json:"revision_fenced"`
	Deadline          int                 `json:"deadline_exceeded"`
	OverBudget        int                 `json:"over_budget"`
	ValidatedLatency  availabilityLatency `json:"validated_latency"`
	FencedLatency     availabilityLatency `json:"fenced_latency"`
	RefusalLatency    availabilityLatency `json:"expected_ambiguous_latency"`
	AllLatency        availabilityLatency `json:"all_latency"`
	SemanticAvailable float64             `json:"semantic_available_fraction"`
}

type availabilityRefresh struct {
	Domain     string `json:"domain"`
	Mode       string `json:"mode"`
	Entries    int    `json:"entries"`
	Epoch      uint64 `json:"epoch"`
	DurationNS int64  `json:"duration_ns"`
	Outcome    string `json:"outcome"`
}

type availabilityUsage struct {
	Objects         int                     `json:"objects"`
	ObjectBytes     int                     `json:"object_persisted_bytes"`
	Indexes         int                     `json:"secondary_indexes"`
	IndexBytes      int                     `json:"secondary_index_persisted_bytes"`
	Candidates      []IdentityCapacityStats `json:"per_domain_candidates"`
	DatabaseBytes   int64                   `json:"database_bytes"`
	HeapAllocBytes  uint64                  `json:"process_heap_alloc_bytes"`
	TotalAllocBytes uint64                  `json:"process_total_alloc_bytes"`
}

type availabilityWorkload struct {
	Name               string                `json:"name"`
	DurationNS         int64                 `json:"duration_ns"`
	Reads              availabilityReads     `json:"reads"`
	Refreshes          []availabilityRefresh `json:"refreshes"`
	Before             availabilityUsage     `json:"before"`
	After              availabilityUsage     `json:"after"`
	AllocatedBytes     uint64                `json:"allocated_bytes"`
	CandidateRebuilds  uint64                `json:"candidate_rebuilds"`
	RecoveryNS         []int64               `json:"quiescent_recovery_lookup_ns"`
	OperationBudgetMet bool                  `json:"operation_budget_met"`
}

type availabilityTrial struct {
	ColdNS    []int64                `json:"cold_lookup_ns"`
	RestartNS []int64                `json:"restart_lookup_ns"`
	Workloads []availabilityWorkload `json:"workloads"`
}

type availabilityProfile struct {
	Name    string              `json:"name"`
	Policy  ldapcache.Policy    `json:"policy"`
	Records int                 `json:"records"`
	Trials  []availabilityTrial `json:"trials"`
}

type availabilityReceipt struct {
	SchemaVersion    int                   `json:"schema_version"`
	SourceCommit     string                `json:"source_commit"`
	WorktreeDirty    bool                  `json:"worktree_dirty"`
	GoVersion        string                `json:"go_version"`
	GOOS             string                `json:"goos"`
	GOARCH           string                `json:"goarch"`
	GOMAXPROCS       int                   `json:"gomaxprocs"`
	Race             bool                  `json:"race"`
	ReleaseQualified bool                  `json:"release_qualified"`
	ProductionSLO    bool                  `json:"production_slo"`
	OperationBudget  int64                 `json:"operation_budget_ns"`
	Readers          int                   `json:"readers"`
	ReadInterval     int64                 `json:"per_reader_interval_ns"`
	RefreshCadence   int64                 `json:"refresh_cadence_ns"`
	RefreshRounds    int                   `json:"refresh_rounds"`
	DeltaPercent     int                   `json:"delta_percent_per_domain"`
	StressWindow     int64                 `json:"continuous_write_window_ns"`
	Profiles         []availabilityProfile `json:"profiles"`
}

type availabilityFixture struct {
	domains   []*Domain
	entries   [][]*ldap.Entry
	started   [2]atomic.Uint64
	completed [2]atomic.Uint64
	policy    ldapcache.Policy
}

func newAvailabilityFixture(t testing.TB, count int, policy ldapcache.Policy) *availabilityFixture {
	t.Helper()
	if count < 16 || count%4 != 0 || count > policy.MaxEntries {
		t.Fatal("availability fixture needs balanced, bounded domain populations")
	}
	f := &availabilityFixture{policy: policy}
	var all []*ldap.Entry
	for domainIndex, name := range []string{"example.test", "other.test"} {
		var entries []*ldap.Entry
		base := "DC=" + strings.ReplaceAll(name, ".", ",DC=")
		for i := 0; i < count/2; i++ {
			class := "user"
			if i%2 == 1 {
				class = "group"
			}
			label := fmt.Sprintf("%s%06d", class, i)
			if i >= count/2-2 {
				class, label = "user", fmt.Sprintf("collision%d", i%2)
			}
			id := 100000 + domainIndex*(count/2) + i
			entry := posixEntry(label, class, strconv.Itoa(id), strconv.Itoa(id+100000), fmt.Sprintf("S-1-5-21-5-7-6-%d", id))
			entry.DN = "CN=" + label + "," + base
			if strings.HasPrefix(label, "collision") {
				for _, attribute := range entry.Attributes {
					if strings.EqualFold(attribute.Name, "sAMAccountName") {
						attribute.Values = []string{"collision"}
					}
				}
			}
			entry.Attributes = append(entry.Attributes, &ldap.EntryAttribute{Name: "uSNChanged", Values: []string{"1"}})
			// USNs are per-DC metadata, so use a returned identity field as the freshness oracle.
			entry.Attributes = append(entry.Attributes, &ldap.EntryAttribute{Name: "displayName", Values: []string{"1"}})
			entries = append(entries, entry)
		}
		f.entries = append(f.entries, entries)
		all = append(all, entries...)
		f.started[domainIndex].Store(1)
		f.completed[domainIndex].Store(1)
	}
	first := capacityDomainWithEntries(t, all, policy)
	f.domains = append(f.domains, first, availabilityDomain(t, "other.test", first.LDAPCacheState()))
	f.seedCheckpoints(t)
	return f
}

func availabilityDomain(t testing.TB, name string, cache *ldapcache.State) *Domain {
	t.Helper()
	d, err := New(nil, Config{
		DNSDomain: name, KerberosKeytab: "unused", KerberosPrincipal: "unused",
		ExternalInfrastructure: true, CacheWriter: ldapcache.Writer{State: cache},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(d.lifecycleCancel)
	return d
}

func (f *availabilityFixture) seedCheckpoints(t testing.TB) {
	t.Helper()
	for _, d := range f.domains {
		host := "dc." + d.dnsDomain
		value := refreshCheckpoint{2, host, d.baseDN, hex.EncodeToString([]byte("availability")), 1, time.Now().UTC()}
		if err := d.identityStore().SetCBOR(checkpointPrefix+d.dnsDomain+":"+host+":"+strings.ToLower(d.baseDN), value); err != nil {
			t.Fatal(err)
		}
	}
}

func (f *availabilityFixture) restart(t testing.TB) {
	t.Helper()
	directory := f.domains[0].identityStore().Dir()
	for _, d := range f.domains {
		d.lifecycleCancel()
	}
	state := f.domains[0].LDAPCacheState()
	stores := state.Persistence()
	if err := stores.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := stores.Open(directory); err != nil {
		t.Fatal(err)
	}
	f.domains = []*Domain{availabilityDomain(t, "example.test", state), availabilityDomain(t, "other.test", state)}
}

func (f *availabilityFixture) usage(t testing.TB) availabilityUsage {
	t.Helper()
	result := availabilityUsage{}
	store := f.domains[0].identityStore()
	for _, domain := range f.domains {
		candidate := domain.IdentityCapacity()
		if candidate.AccountedBytes > f.policy.MaxBytes/identityCandidateBudgetShare {
			t.Fatal("candidate owner exceeded its byte policy", candidate)
		}
		result.Candidates = append(result.Candidates, candidate)
	}
	for _, prefix := range []string{"ldap:obj:v2:", "ldap:idx:v2:"} {
		count, size := 0, 0
		err := store.IterateCBORPrefix(prefix, func() any { return new(cbor.RawMessage) }, func(key string, value any) error {
			body, ok := value.(*cbor.RawMessage)
			if !ok {
				return errors.New("unexpected persisted accounting value")
			}
			count++
			// Persistence accounts the key, uint64 expiry header and CBOR bytes.
			size += len(key) + binary.Size(uint64(0)) + len(*body)
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		if prefix == "ldap:obj:v2:" {
			result.Objects, result.ObjectBytes = count, size
			if count > f.policy.MaxEntries || size > f.policy.MaxBytes {
				t.Fatal("object retention exceeded its policy", count, size)
			}
		} else {
			result.Indexes, result.IndexBytes = count, size
			if count > f.policy.MaxEntries*6 || size > f.policy.MaxBytes/4 {
				t.Fatal("secondary retention exceeded its policy", count, size)
			}
		}
	}
	info, err := os.Stat(store.Dir())
	if err != nil {
		t.Fatal(err)
	}
	result.DatabaseBytes = info.Size()
	var memory runtime.MemStats
	runtime.ReadMemStats(&memory)
	result.HeapAllocBytes, result.TotalAllocBytes = memory.HeapAlloc, memory.TotalAlloc
	return result
}

func (f *availabilityFixture) read(ctx context.Context, domainIndex, operation int) (string, error) {
	d := f.domains[domainIndex].WithContext(ctx)
	id := 100000 + domainIndex*len(f.entries[domainIndex])
	class, attribute, value := "user", "sAMAccountName", "user000000"
	switch operation {
	case 1:
		attribute, value = "uidNumber", strconv.Itoa(id)
	case 2:
		class, attribute, value = "group", "gidNumber", strconv.Itoa(id+100001)
	case 3:
		attribute, value = "objectSid", fmt.Sprintf("S-1-5-21-5-7-6-%d", id)
	case 4:
		value = "absent"
	case 5:
		value = "collision"
	}
	minimum := f.completed[domainIndex].Load()
	entry, found, err := d.cachedMappedEntry(class, attribute, value)
	switch {
	case errors.Is(err, ldapattr.ErrIdentityChanged):
		if entry != nil {
			return "", errors.New("revision-fenced read exposed a partial identity")
		}
		return "fenced", nil
	case errors.Is(err, context.DeadlineExceeded):
		if entry != nil {
			return "", errors.New("expired read exposed a partial identity")
		}
		return "deadline", nil
	case operation == 5 && errors.Is(err, ldapattr.ErrAmbiguousMapping) && entry == nil:
		return "ambiguous", nil
	case err != nil:
		return "", fmt.Errorf("availability read %s/%d: %w", d.dnsDomain, operation, err)
	case operation == 4:
		if found || entry != nil {
			return "", errors.New("negative lookup exposed an identity")
		}
		return "negative", nil
	case operation == 5:
		return "", errors.New("ambiguous lookup became a successful identity")
	}
	if !found || entry == nil || !strings.EqualFold(ldapcache.DomainForDN(entry.DN), d.dnsDomain) {
		return "", errors.New("valid lookup missing or escaped its domain")
	}
	expectedID := id
	if class == "group" {
		expectedID++
	}
	if entry.GetAttributeValue("uidNumber") != strconv.Itoa(expectedID) ||
		entry.GetAttributeValue("gidNumber") != strconv.Itoa(expectedID+100000) ||
		entry.GetAttributeValue("objectSid") != fmt.Sprintf("S-1-5-21-5-7-6-%d", expectedID) {
		return "", errors.New("lookup returned an incorrect POSIX identity")
	}
	epoch, err := strconv.ParseUint(entry.GetAttributeValue("displayName"), 10, 64)
	if err != nil {
		return "", fmt.Errorf("parse returned identity epoch: %w", err)
	}
	if epoch < minimum || epoch > f.started[domainIndex].Load() {
		return "", fmt.Errorf("lookup returned a stale/future identity epoch: %d minimum=%d", epoch, minimum)
	}
	return "positive", nil
}

func (f *availabilityFixture) probe(t testing.TB) []int64 {
	t.Helper()
	var durations []int64
	for domain := range f.domains {
		for operation := 0; operation < 6; operation++ {
			ctx, cancel := context.WithTimeout(t.Context(), availabilityBudget)
			start := time.Now()
			outcome, err := f.read(ctx, domain, operation)
			elapsed := time.Since(start)
			cancel()
			if err != nil || outcome == "fenced" || outcome == "deadline" || elapsed > availabilityBudget {
				t.Fatalf("quiescent recovery/control failed: outcome=%s elapsed=%s error=%v", outcome, elapsed, err)
			}
			if operation == 0 {
				durations = append(durations, elapsed.Nanoseconds())
			}
		}
	}
	return durations
}

func (f *availabilityFixture) refresh(ctx context.Context, domainIndex, count int, full bool) (availabilityRefresh, error) {
	d := f.domains[domainIndex]
	result := availabilityRefresh{Domain: d.dnsDomain, Mode: "delta", Entries: count}
	host := "dc." + d.dnsDomain
	key := checkpointPrefix + d.dnsDomain + ":" + host + ":" + strings.ToLower(d.baseDN)
	if full {
		if err := d.identityStore().Delete(key); err != nil {
			return result, err
		}
	}
	var checkpoint refreshCheckpoint
	found, err := d.identityStore().GetCBOR(key, &checkpoint)
	if err != nil {
		return result, err
	}
	result.Epoch = f.started[domainIndex].Add(1)
	minimum := checkpoint.USN + 1
	if !found || checkpoint.Version != 2 || checkpoint.DC != host ||
		checkpoint.Invocation != hex.EncodeToString([]byte("availability")) ||
		!strings.EqualFold(checkpoint.NamingContext, d.baseDN) || checkpoint.USN > result.Epoch ||
		checkpoint.LastFullAt.After(time.Now()) || time.Since(checkpoint.LastFullAt) >= f.policy.TTL {
		result.Mode, result.Entries = "full", len(f.entries[domainIndex])
		if !full {
			result.Mode = "full_recovery"
		}
		minimum = 0
	}
	entries := f.entries[domainIndex][:result.Entries]
	for _, entry := range entries {
		for _, attribute := range entry.Attributes {
			if strings.EqualFold(attribute.Name, "uSNChanged") || strings.EqualFold(attribute.Name, "displayName") {
				attribute.Values = []string{strconv.FormatUint(result.Epoch, 10)}
			}
		}
	}
	search := func(ctx context.Context, request *ldap.SearchRequest) (*ldap.SearchResult, error) {
		if contextErr := ctx.Err(); contextErr != nil {
			return nil, contextErr
		}
		if request.BaseDN == "" {
			return &ldap.SearchResult{Entries: []*ldap.Entry{ldap.NewEntry("", map[string][]string{
				"highestCommittedUSN": {strconv.FormatUint(result.Epoch, 10)}, "defaultNamingContext": {d.baseDN}, "invocationId": {"availability"},
			})}}, nil
		}
		if request.BaseDN != d.baseDN {
			return nil, errors.New("refresh search escaped its naming context")
		}
		expectedFilter := fmt.Sprintf("(&(|(objectClass=user)(objectClass=group)(isDeleted=TRUE))(uSNChanged>=%d)(uSNChanged<=%d))", minimum, result.Epoch)
		if request.Filter != expectedFilter {
			return nil, errors.New("synthetic source disagrees with actual full/delta refresh selection")
		}
		control, ok := ldap.FindControl(request.Controls, ldap.ControlTypePaging).(*ldap.ControlPaging)
		if !ok {
			return nil, errors.New("refresh request has no paging control")
		}
		start := 0
		if len(control.Cookie) != 0 {
			var parseErr error
			start, parseErr = strconv.Atoi(string(control.Cookie))
			if parseErr != nil || start < 0 || start >= len(entries) {
				return nil, errors.New("invalid synthetic paging position")
			}
		}
		end := min(start+500, len(entries))
		paging := ldap.NewControlPaging(500)
		if end < len(entries) {
			paging.SetCookie([]byte(strconv.Itoa(end)))
		}
		return &ldap.SearchResult{Entries: entries[start:end], Controls: []ldap.Control{paging}}, nil
	}
	work, cancel := context.WithTimeout(ctx, availabilityBudget)
	start := time.Now()
	err = d.refreshWithSearcher(work, host, search, func() bool { return true })
	result.DurationNS = time.Since(start).Nanoseconds()
	cancel()
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		result.Outcome = "deadline_exceeded"
	case err != nil:
		return result, err
	default:
		result.Outcome = "committed"
		f.completed[domainIndex].Store(result.Epoch)
	}
	return result, nil
}

type availabilityReader struct {
	counts    map[string]int
	all       []int64
	validated []int64
	fenced    []int64
	ambiguous []int64
	over      int
	err       error
}

func (f *availabilityFixture) workload(t testing.TB, name string, interval, quiet time.Duration, readers int, write func() ([]availabilityRefresh, error)) availabilityWorkload {
	t.Helper()
	result := availabilityWorkload{Name: name, Before: f.usage(t), OperationBudgetMet: true}
	results := make([]availabilityReader, readers)
	stop, start := make(chan struct{}), make(chan struct{})
	var ready, joined sync.WaitGroup
	ready.Add(readers)
	joined.Add(readers)
	for worker := range results {
		go func() {
			defer joined.Done()
			reader := &results[worker]
			reader.counts = make(map[string]int)
			ticker := time.NewTicker(interval)
			defer ticker.Stop()
			ready.Done()
			<-start
			for sequence := worker; ; sequence++ {
				ctx, cancel := context.WithTimeout(t.Context(), availabilityBudget)
				began := time.Now()
				outcome, err := f.read(ctx, sequence%2, (sequence/2)%6)
				elapsed := time.Since(began).Nanoseconds()
				cancel()
				if err != nil {
					reader.err = err
					return
				}
				reader.counts[outcome]++
				reader.all = append(reader.all, elapsed)
				if elapsed > availabilityBudget.Nanoseconds() {
					reader.over++
				}
				switch outcome {
				case "positive", "negative":
					reader.validated = append(reader.validated, elapsed)
				case "fenced":
					reader.fenced = append(reader.fenced, elapsed)
				case "ambiguous":
					reader.ambiguous = append(reader.ambiguous, elapsed)
				}
				select {
				case <-stop:
					return
				case <-ticker.C:
				}
			}
		}()
	}
	ready.Wait()
	var beforeMemory runtime.MemStats
	runtime.ReadMemStats(&beforeMemory)
	began := time.Now()
	close(start)
	var writeErr error
	result.Refreshes, writeErr = write()
	timer := time.NewTimer(quiet)
	<-timer.C
	close(stop)
	joined.Wait()
	result.DurationNS = time.Since(began).Nanoseconds()
	var afterMemory runtime.MemStats
	runtime.ReadMemStats(&afterMemory)
	if writeErr != nil {
		t.Fatal(writeErr)
	}
	var all, validated, fenced, ambiguous []int64
	for _, reader := range results {
		if reader.err != nil {
			t.Fatal(reader.err)
		}
		result.Reads.Positive += reader.counts["positive"]
		result.Reads.Negative += reader.counts["negative"]
		result.Reads.Ambiguous += reader.counts["ambiguous"]
		result.Reads.Fenced += reader.counts["fenced"]
		result.Reads.Deadline += reader.counts["deadline"]
		result.Reads.OverBudget += reader.over
		all = append(all, reader.all...)
		validated = append(validated, reader.validated...)
		fenced = append(fenced, reader.fenced...)
		ambiguous = append(ambiguous, reader.ambiguous...)
	}
	result.Reads.Attempts = len(all)
	if len(all) == 0 {
		t.Fatal("availability workload made no read attempts")
	}
	result.Reads.SemanticAvailable = float64(result.Reads.Positive+result.Reads.Negative+result.Reads.Ambiguous) / float64(len(all))
	result.Reads.AllLatency = availabilityPercentiles(all)
	result.Reads.ValidatedLatency = availabilityPercentiles(validated)
	result.Reads.FencedLatency = availabilityPercentiles(fenced)
	result.Reads.RefusalLatency = availabilityPercentiles(ambiguous)
	if result.Reads.Deadline != 0 || result.Reads.OverBudget != 0 {
		result.OperationBudgetMet = false
	}
	for _, refresh := range result.Refreshes {
		if refresh.Outcome != "committed" || refresh.DurationNS > availabilityBudget.Nanoseconds() {
			result.OperationBudgetMet = false
		}
	}
	result.After = f.usage(t)
	result.Before.HeapAllocBytes, result.Before.TotalAllocBytes = beforeMemory.HeapAlloc, beforeMemory.TotalAlloc
	result.After.HeapAllocBytes, result.After.TotalAllocBytes = afterMemory.HeapAlloc, afterMemory.TotalAlloc
	result.AllocatedBytes = afterMemory.TotalAlloc - beforeMemory.TotalAlloc
	for i := range result.After.Candidates {
		result.CandidateRebuilds += result.After.Candidates[i].Builds - result.Before.Candidates[i].Builds
	}
	result.RecoveryNS = f.probe(t)
	return result
}

func availabilityTrialRun(t testing.TB, count int, policy ldapcache.Policy, cadence, quiet, stress, interval time.Duration, readers int) availabilityTrial {
	t.Helper()
	f := newAvailabilityFixture(t, count, policy)
	result := availabilityTrial{ColdNS: f.probe(t)}
	f.restart(t)
	result.RestartNS = f.probe(t)
	result.Workloads = append(result.Workloads, f.workload(t, "warm", interval, quiet, readers, func() ([]availabilityRefresh, error) { return nil, nil }))
	result.Workloads = append(result.Workloads, f.workload(t, "minute_delta", interval, quiet, readers, func() ([]availabilityRefresh, error) {
		var jobs []availabilityRefresh
		start := time.Now()
		for round := 0; round < 2; round++ {
			if round != 0 {
				timer := time.NewTimer(time.Until(start.Add(cadence)))
				<-timer.C
			}
			for domain := range f.domains {
				job, err := f.refresh(t.Context(), domain, max(2, len(f.entries[domain])/100), false)
				jobs = append(jobs, job)
				if err != nil {
					return jobs, err
				}
			}
		}
		return jobs, nil
	}))
	result.Workloads = append(result.Workloads, f.workload(t, "continuous_delta", interval, quiet, readers, func() ([]availabilityRefresh, error) {
		var jobs []availabilityRefresh
		until := time.Now().Add(stress)
		for time.Now().Before(until) {
			for domain := range f.domains {
				job, err := f.refresh(t.Context(), domain, 2, false)
				jobs = append(jobs, job)
				if err != nil {
					return jobs, err
				}
			}
		}
		return jobs, nil
	}))
	result.Workloads = append(result.Workloads, f.workload(t, "full_refresh", interval, quiet, readers, func() ([]availabilityRefresh, error) {
		var jobs []availabilityRefresh
		for domain := range f.domains {
			job, err := f.refresh(t.Context(), domain, 0, true)
			jobs = append(jobs, job)
			if err != nil {
				return jobs, err
			}
		}
		return jobs, nil
	}))
	return result
}

func TestIdentityAvailabilityContract(t *testing.T) {
	result := availabilityTrialRun(t, 40, ldapcache.DefaultPolicy(), 20*time.Millisecond, 20*time.Millisecond, 20*time.Millisecond, time.Millisecond, 4)
	for _, workload := range result.Workloads {
		reads := workload.Reads
		if reads.Attempts != reads.Positive+reads.Negative+reads.Ambiguous+reads.Fenced+reads.Deadline ||
			reads.Attempts != reads.AllLatency.Samples ||
			reads.ValidatedLatency.Samples != reads.Positive+reads.Negative ||
			reads.FencedLatency.Samples != reads.Fenced || reads.RefusalLatency.Samples != reads.Ambiguous ||
			workload.AllocatedBytes != workload.After.TotalAllocBytes-workload.Before.TotalAllocBytes ||
			len(workload.RecoveryNS) != 2 || !workload.OperationBudgetMet {
			t.Fatalf("incorrect availability accounting: %+v", workload)
		}
	}
	if len(result.Workloads[1].Refreshes) != 4 || len(result.Workloads[3].Refreshes) != 2 {
		t.Fatal("periodic/full refresh scenarios did not execute")
	}
	for _, refresh := range result.Workloads[2].Refreshes {
		if refresh.Mode != "delta" {
			t.Fatal("continuous delta scenario was contaminated by full recovery", refresh)
		}
	}
}

func BenchmarkIdentityAvailabilityMaintenance(b *testing.B) {
	for _, count := range []int{10000, 100000} {
		for _, operation := range []string{"persist_2", "persist_500", "legacy_rebuild", "candidate_rebuild"} {
			b.Run(fmt.Sprintf("%d/%s", count, operation), func(b *testing.B) {
				policy := ldapcache.DefaultPolicy()
				if count == 100000 {
					policy.MaxEntries, policy.MaxBytes = count, 512<<20
				}
				f := newAvailabilityFixture(b, count, policy)
				f.probe(b)
				d := f.domains[0]
				b.ReportAllocs()
				b.ResetTimer()
				for i := 0; i < b.N; i++ {
					switch operation {
					case "persist_2", "persist_500":
						size := 2
						if operation == "persist_500" {
							size = 500
						}
						if err := d.cfg.CacheWriter.SaveProjectedEntries("dc.example.test", f.entries[0][:size], refreshProjection()); err != nil {
							b.Fatal(err)
						}
					case "legacy_rebuild":
						d.rebuildIndexesFromCache()
					case "candidate_rebuild":
						d.LDAPCacheState().InvalidateQueries()
						if _, err := d.identitySnapshot(b.Context()); err != nil {
							b.Fatal(err)
						}
					}
				}
				b.StopTimer()
				f.probe(b)
				if usage := f.usage(b); usage.Objects != count {
					b.Fatal("component measurement lost authoritative records", usage)
				}
			})
		}
	}
}

func TestIdentityAvailabilityEmptyLatencyIsNotZeroSuccess(t *testing.T) {
	value := availabilityPercentiles(nil)
	if value.Samples != 0 || value.P50NS != nil || value.P95NS != nil || value.MaxNS != nil {
		t.Fatal("empty outcome category fabricated latency", value)
	}
}

func TestIdentityAvailabilityFullRecoverySource(t *testing.T) {
	for _, missing := range []bool{false, true} {
		t.Run(strconv.FormatBool(missing), func(t *testing.T) {
			f := newAvailabilityFixture(t, 40, ldapcache.DefaultPolicy())
			d := f.domains[0]
			key := checkpointPrefix + d.dnsDomain + ":dc." + d.dnsDomain + ":" + strings.ToLower(d.baseDN)
			prepareFullRecoveryCheckpoint(t, d, key, f.policy.TTL, missing)
			result, err := f.refresh(t.Context(), 0, 2, false)
			if err != nil || result.Mode != "full_recovery" || result.Entries != 20 || result.Outcome != "committed" {
				t.Fatal("missing/expired checkpoint did not recover from the full source", result, err)
			}

			f.probe(t)
			if usage := f.usage(t); usage.Objects != 40 {
				t.Fatal("full recovery pruned source records", usage)
			}
		})
	}
}

func prepareFullRecoveryCheckpoint(t *testing.T, d *Domain, key string, ttl time.Duration, missing bool) {
	t.Helper()
	if missing {
		if err := d.identityStore().Delete(key); err != nil {
			t.Fatal(err)
		}
		return
	}
	var checkpoint refreshCheckpoint
	found, err := d.identityStore().GetCBOR(key, &checkpoint)
	if err != nil || !found {
		t.Fatal("missing initial checkpoint", err)
	}
	checkpoint.LastFullAt = time.Now().Add(-ttl)
	if err := d.identityStore().SetCBOR(key, checkpoint); err != nil {
		t.Fatal(err)
	}
}

type availabilityRevisionContext struct {
	context.Context
	state                *ldapcache.State
	checks, invalidateAt int
}

func (c *availabilityRevisionContext) Err() error {
	c.checks++
	if c.checks == c.invalidateAt {
		c.state.InvalidateQueries()
	}
	return c.Context.Err()
}

func TestIdentityAvailabilityRevisionCauseIsSpecific(t *testing.T) {
	d := identityDomain(t, posixEntry("alice", "user", "1001", "2001", "S-1-5-21-5-7-6-1001"))
	if _, _, err := d.cachedMappedEntry("user", "sAMAccountName", "alice"); err != nil {
		t.Fatal(err)
	}
	control := &availabilityRevisionContext{Context: t.Context()}
	if _, _, err := d.WithContext(control).cachedMappedEntry("user", "sAMAccountName", "alice"); err != nil {
		t.Fatal(err)
	}
	for trigger := 1; trigger < control.checks; trigger++ {
		if _, _, err := d.cachedMappedEntry("user", "sAMAccountName", "alice"); err != nil {
			t.Fatal(err)
		}
		ctx := &availabilityRevisionContext{Context: t.Context(), state: d.LDAPCacheState(), invalidateAt: trigger}
		entry, _, err := d.WithContext(ctx).cachedMappedEntry("user", "sAMAccountName", "alice")
		if entry != nil || !errors.Is(err, ldapattr.ErrIdentityChanged) || !errors.Is(err, ldapattr.ErrInvalidMapping) {
			t.Errorf("revision change at check %d lacks its specific fence cause: entry=%v error=%v", trigger, entry, err)
		}
	}
}

func TestIdentityAvailabilityMalformedIdentityIsNotFenced(t *testing.T) {
	f := newAvailabilityFixture(t, 40, ldapcache.DefaultPolicy())
	entry := f.entries[0][0]
	for _, attribute := range entry.Attributes {
		if strings.EqualFold(attribute.Name, "uidNumber") {
			attribute.Values = []string{"malformed"}
		}
	}
	if err := f.domains[0].cfg.CacheWriter.SaveProjectedEntry("fixture.invalid", entry, []string{"*"}); err != nil {
		t.Fatal(err)
	}
	if outcome, err := f.read(t.Context(), 0, 0); outcome != "" || !errors.Is(err, ldapattr.ErrInvalidMapping) {
		t.Fatalf("malformed identity appeared available or revision-fenced: outcome=%s error=%v", outcome, err)
	}
}

func TestIdentityAvailabilityEnvelope(t *testing.T) {
	if os.Getenv("ADBIND_IDENTITY_AVAILABILITY") != "1" {
		t.Skip("explicit offline capacity qualification; run make identity-availability")
	}
	path, source := os.Getenv("ADBIND_IDENTITY_AVAILABILITY_OUTPUT"), os.Getenv("ADBIND_IDENTITY_AVAILABILITY_SOURCE")
	commit, err := hex.DecodeString(source)
	if err != nil || len(commit) != 20 || !filepath.IsAbs(path) {
		t.Fatal("qualification requires exact source commit and absolute receipt path")
	}
	receiptDir, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if closeErr := receiptDir.Close(); closeErr != nil {
			t.Error(closeErr)
		}
	})
	receiptName := filepath.Base(path)
	if _, statErr := receiptDir.Lstat(receiptName); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatal("receipt path must not already exist", statErr)
	}
	dirty := os.Getenv("ADBIND_IDENTITY_AVAILABILITY_DIRTY")
	if dirty != "true" && dirty != "false" {
		t.Fatal("qualification requires explicit source dirty-state metadata")
	}
	receipt := availabilityReceipt{
		SchemaVersion: 1, SourceCommit: source, WorktreeDirty: dirty == "true",
		GoVersion: runtime.Version(), GOOS: runtime.GOOS, GOARCH: runtime.GOARCH, GOMAXPROCS: runtime.GOMAXPROCS(0),
		OperationBudget: availabilityBudget.Nanoseconds(), Readers: 4, ReadInterval: (50 * time.Millisecond).Nanoseconds(),
		RefreshCadence: time.Minute.Nanoseconds(), RefreshRounds: 2, DeltaPercent: 1, StressWindow: (2 * time.Second).Nanoseconds(),
	}
	info, ok := debug.ReadBuildInfo()
	if !ok {
		t.Fatal("qualification build identity unavailable")
	}
	for _, setting := range info.Settings {
		if setting.Key == "-race" {
			receipt.Race = setting.Value == "true"
		}
	}
	for _, count := range []int{10000, 100000} {
		policy := ldapcache.DefaultPolicy()
		name := "default"
		if count == 100000 {
			name, policy.MaxEntries, policy.MaxBytes = "enlarged", count, 512<<20
		}
		profile := availabilityProfile{Name: name, Policy: policy, Records: count}
		for trial := 0; trial < 3; trial++ {
			if !t.Run(fmt.Sprintf("%s/%d", name, trial+1), func(t *testing.T) {
				profile.Trials = append(profile.Trials, availabilityTrialRun(t, count, policy,
					time.Minute, time.Second, 2*time.Second, 50*time.Millisecond, 4))
			}) {
				t.FailNow()
			}
		}
		receipt.Profiles = append(receipt.Profiles, profile)
	}
	body, err := json.MarshalIndent(receipt, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	file, err := receiptDir.OpenFile(receiptName, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	_, writeErr := file.Write(append(body, '\n'))
	syncErr, closeErr := file.Sync(), file.Close()
	if err := errors.Join(writeErr, syncErr, closeErr); err != nil {
		t.Fatal("publish availability receipt", err)
	}
	t.Log("offline identity availability receipt:", path)
}
