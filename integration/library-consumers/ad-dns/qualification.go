package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"runtime"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/otuschhoff/adbind/ad/addns"
	"github.com/otuschhoff/adbind/ad/dns"
)

const qualificationSamples = 8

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

type sampleOutcome struct {
	queries, expectedErrors int
	drainNS                 int64
}

func measureDNS(report *dnsQualificationReport, fixture *qualificationFixture, name string, samples int,
	action func() (sampleOutcome, error),
) error {
	if err := fixture.resetPeaks(); err != nil {
		return err
	}
	measurement := dnsMeasurement{Name: name, Samples: samples}
	durations := make([]int64, 0, samples)
	drains := make([]int64, 0, samples)
	before := fixture.snapshot()
	runtime.GC()
	var memoryBefore, memoryAfter runtime.MemStats
	runtime.ReadMemStats(&memoryBefore)
	for range samples {
		started := time.Now()
		outcome, err := action()
		elapsed := time.Since(started).Nanoseconds()
		if err != nil {
			return fmt.Errorf("DNS measurement %s: %w", name, err)
		}
		durations = append(durations, elapsed)
		measurement.TotalNS += elapsed
		measurement.Passed++
		measurement.SuccessfulQueries += outcome.queries
		measurement.ExpectedErrors += outcome.expectedErrors
		if outcome.drainNS > 0 {
			drains = append(drains, outcome.drainNS)
		}
	}
	runtime.ReadMemStats(&memoryAfter)
	after := fixture.snapshot()
	if after.ActiveConnections != 0 || after.PeakAttempts > report.MaxAttempts || after.PeakOperations > report.MaxOperations {
		return fmt.Errorf("%s exceeded work/drain bounds: %+v", name, after)
	}
	measurement.AllocatedBytes = memoryAfter.TotalAlloc - memoryBefore.TotalAlloc
	measurement.Allocations = memoryAfter.Mallocs - memoryBefore.Mallocs
	measurement.Packets = after.Packets - before.Packets
	measurement.DataPackets = after.DataPackets - before.DataPackets
	measurement.ControlPackets = after.ControlPackets - before.ControlPackets
	measurement.PeakAttempts, measurement.PeakOperations, measurement.PeakConnections = after.PeakAttempts, after.PeakOperations, after.PeakConnections
	slices.Sort(durations)
	measurement.MinNS, measurement.MaxNS = durations[0], durations[len(durations)-1]
	measurement.MedianNS = durations[(samples*50+99)/100-1]
	measurement.P95NS = durations[(samples*95+99)/100-1]
	if len(drains) > 0 {
		slices.Sort(drains)
		measurement.DrainSamples = len(drains)
		measurement.DrainMinNS, measurement.DrainMaxNS = drains[0], drains[len(drains)-1]
		measurement.DrainMedianNS = drains[(len(drains)*50+99)/100-1]
		measurement.DrainP95NS = drains[(len(drains)*95+99)/100-1]
	}
	report.Measurements = append(report.Measurements, measurement)
	return nil
}

func qualificationCore(fixture *qualificationFixture, servers []int) (*dns.Client, error) {
	var client *dns.Client
	options := dns.Options{
		Timeout: 2 * time.Second, AttemptTimeout: time.Second,
		MaxOperations: 4, MaxAttempts: 4, ConcurrentServers: 2, MaxServers: 2, Observe: fixture.observe,
	}
	for _, server := range servers {
		options.Servers = append(options.Servers, qualificationServers()[server-1])
	}
	options.DialContext = func(ctx context.Context, transport, server string) (net.Conn, error) {
		if client == nil {
			return nil, errors.New("DNS constructor performed unexpected I/O")
		}
		snapshot := client.Snapshot()
		fixture.usage(snapshot.ActiveAttempts, snapshot.ActiveOperations)
		return fixture.dial(ctx, transport, server)
	}
	var err error
	client, err = dns.New(options)
	if err != nil {
		return client, fmt.Errorf("construct qualification DNS core: %w", err)
	}
	return client, nil
}

func qualificationAD(fixture *qualificationFixture, spacing time.Duration) (*addns.Client, error) {
	var client *addns.Client
	options := addns.Options{
		Domain: "ad.example", RecursionProbeZone: "recursion.example",
		QualificationPolicy: addns.QualificationNamespaceAndRecursion,
		Bootstrap:           []netip.AddrPort{fixture.bootstrap()}, MinSpacing: spacing,
		Cadence: time.Minute, MaxStale: time.Minute, RefreshTimeout: 2 * time.Second,
		MaxCandidates: 2, MaxAddressesPerCandidate: 1, ConcurrentProbes: 2,
		DNS: dns.Options{
			Timeout: 2 * time.Second, AttemptTimeout: time.Second,
			MaxOperations: 4, MaxAttempts: 4, ConcurrentServers: 2, MaxServers: 2,
		},
	}
	options.DNS.DialContext = func(ctx context.Context, transport, server string) (net.Conn, error) {
		if client == nil {
			return nil, errors.New("AD DNS constructor performed unexpected I/O")
		}
		snapshot := client.Snapshot()
		fixture.usage(snapshot.ActiveAttempts, snapshot.ActiveOperations)
		return fixture.dial(ctx, transport, server)
	}
	var err error
	client, err = addns.New(options)
	if err != nil {
		return client, fmt.Errorf("construct qualification AD DNS facade: %w", err)
	}
	return client, nil
}

type dnsCloser interface{ Close(context.Context) error }

func closeQualification(client dnsCloser) error {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := client.Close(ctx); err != nil {
		return fmt.Errorf("close qualification DNS owner: %w", err)
	}
	switch owner := client.(type) {
	case *dns.Client:
		snapshot := owner.Snapshot()
		if !snapshot.Closed || snapshot.ActiveOperations != 0 || snapshot.ActiveAttempts != 0 {
			return fmt.Errorf("core Close returned before drain: %+v", snapshot)
		}
	case *addns.Client:
		snapshot := owner.Snapshot()
		if !snapshot.Closed || snapshot.ActiveOperations != 0 || snapshot.ActiveAttempts != 0 {
			return fmt.Errorf("facade Close returned before drain: %+v", snapshot)
		}
	default:
		return errors.New("unsupported qualification owner")
	}
	return nil
}

func checkDNSResult(result dns.Result, server int, records int) error {
	if result.Message == nil || len(result.Message.Answers) != records || len(result.Answers) != 1 ||
		result.Answers[0].Server != qualificationServers()[server-1] || result.Generation == 0 ||
		result.Answers[0].Generation != result.Generation || result.Answers[0].Kind != dnsmessage.TypeA {
		return fmt.Errorf("unexpected qualified RRset/contributor: %+v", result)
	}
	if !result.Message.Response || !result.Message.RecursionAvailable || result.Message.RCode != dnsmessage.RCodeSuccess ||
		len(result.Message.Questions) != 1 || result.Message.Questions[0].Type != dnsmessage.TypeA ||
		result.Message.Questions[0].Class != dnsmessage.ClassINET {
		return errors.New("qualification returned an invalid recursive A response")
	}
	var racingAddresses [2][4]byte
	for index := range result.Message.Answers {
		record := &result.Message.Answers[index]
		address, ok := record.Body.(*dnsmessage.AResource)
		if !ok || address == nil || record.Header.Type != dnsmessage.TypeA ||
			record.Header.Class != dnsmessage.ClassINET || !strings.EqualFold(record.Header.Name.String(), result.Message.Questions[0].Name.String()) {
			return errors.New("qualification returned non-A data")
		}
		if records == 2 {
			racingAddresses[index] = address.A
		}
	}
	if records == 2 {
		first, second := racingAddresses[0], racingAddresses[1]
		if first != [4]byte{198, 51, 100, second[3]} || second != [4]byte{203, 0, 113, first[3]} {
			return errors.New("racing returned a modified or merged RRset")
		}
	}
	return nil
}

func qualificationFailure(message string, cause error) error {
	if cause == nil {
		return errors.New(message + " <nil>")
	}
	return fmt.Errorf("%s %w", message, cause)
}

type dnsQualification struct {
	report  dnsQualificationReport
	fixture *qualificationFixture
	core    *dns.Client
	facade  *addns.Client
}

func newDNSQualificationReport() dnsQualificationReport {
	report := dnsQualificationReport{
		SchemaVersion: 1, Scope: "offline-native-private-fixture",
		GoVersion: runtime.Version(), GOOS: runtime.GOOS, GOARCH: runtime.GOARCH,
		CPUs: runtime.NumCPU(), GOMAXPROCS: runtime.GOMAXPROCS(0), Transport: "numeric-mapped-loopback-udp",
		AllocationScope: "process-client-fixture-and-snapshot-instrumentation",
		TimeoutNS:       int64(2 * time.Second), AttemptTimeoutNS: int64(time.Second),
		MaxOperations: 4, MaxAttempts: 4, ConcurrentServers: 2, RefreshSpacingNS: 1,
		NonrecursiveSpacingNS: int64(time.Minute),
	}
	if info, ok := debug.ReadBuildInfo(); ok {
		for _, dependency := range info.Deps {
			if dependency.Path == "github.com/otuschhoff/adbind/ad" {
				report.SDKVersion, report.SDKReplaced = dependency.Version, dependency.Replace != nil
			}
		}
	}
	return report
}

func runDNSQualification() (dnsQualificationReport, error) {
	run := dnsQualification{report: newDNSQualificationReport()}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	fixture, err := newQualificationFixture(ctx)
	if err != nil {
		return run.report, err
	}
	run.fixture = fixture
	err = run.run(ctx)
	return run.report, err
}

func (q *dnsQualification) run(ctx context.Context) (runErr error) {
	defer func() {
		runErr = errors.Join(runErr, q.fixture.close())
		runErr = q.accountForFixture(runErr)
	}()
	// Keep the fallback closes in reverse construction order, even after an explicit close between phases.
	defer func() {
		if q.core != nil {
			runErr = errors.Join(runErr, closeQualification(q.core))
		}
	}()
	defer func() {
		if q.facade != nil {
			runErr = errors.Join(runErr, closeQualification(q.facade))
		}
	}()
	if err := q.measureCore(ctx); err != nil {
		return err
	}
	if err := q.measureFacade(ctx); err != nil {
		return err
	}
	if err := q.measureNonrecursive(ctx); err != nil {
		return err
	}
	return measureDNS(&q.report, q.fixture, "facade.admission_shutdown", qualificationSamples, func() (sampleOutcome, error) {
		return collectSample(func(outcome *sampleOutcome) error { return q.measureShutdown(ctx, outcome) })
	})
}

func (q *dnsQualification) accountForFixture(runErr error) error {
	counts := q.fixture.snapshot()
	report := &q.report
	report.Packets, report.Dials, report.FinalConnections = counts.Packets, counts.Dials, counts.ActiveConnections
	report.SetupPackets = report.Packets
	for _, measurement := range report.Measurements {
		report.SetupPackets -= measurement.Packets
	}
	if report.Packets != report.Dials || report.SetupPackets < 0 {
		return errors.Join(runErr, errors.New("unaccounted qualification dial/packet work"))
	}
	return runErr
}

func collectSample(action func(*sampleOutcome) error) (sampleOutcome, error) {
	var outcome sampleOutcome
	err := action(&outcome)
	return outcome, err
}

func (q *dnsQualification) measureCore(ctx context.Context) error {
	if err := q.measureCoreOwner(ctx, "core.cold", []int{1}); err != nil {
		return err
	}
	core, err := qualificationCore(q.fixture, []int{1})
	if err != nil {
		return err
	}
	q.core = core
	if err := q.measureCoreReuse(ctx); err != nil {
		return err
	}
	if err := closeQualification(core); err != nil {
		return err
	}
	return q.measureCoreOwner(ctx, "core.failover", []int{1, 2})
}

func (q *dnsQualification) measureCoreOwner(ctx context.Context, name string, servers []int) error {
	fixture := q.fixture
	return measureDNS(&q.report, fixture, name, qualificationSamples, func() (sampleOutcome, error) {
		return collectSample(func(outcome *sampleOutcome) (err error) {
			// Construct and close the owner inside the sample, not the measurement setup.
			client, err := qualificationCore(fixture, servers)
			if err != nil {
				return err
			}
			defer func() { err = errors.Join(err, closeQualification(client)) }()
			if name == "core.failover" {
				fixture.armGate()
				result, queryErr := client.Query(ctx, "failover.example", dnsmessage.TypeA)
				if queryErr != nil {
					return fmt.Errorf("query core failover answer: %w", queryErr)
				}
				outcome.queries = 1
				return checkDNSResult(result, 2, 1)
			}
			result, err := client.Query(ctx, "cold.example", dnsmessage.TypeA)
			if err != nil {
				return fmt.Errorf("query cold core answer: %w", err)
			}
			outcome.queries = 1
			return checkDNSResult(result, 1, 1)
		})
	})
}

func (q *dnsQualification) measureCoreReuse(ctx context.Context) error {
	core, fixture := q.core, q.fixture
	var previous [4]byte
	if err := measureDNS(&q.report, fixture, "core.warm", 2*qualificationSamples, func() (sampleOutcome, error) {
		result, err := core.Query(ctx, "warm.example", dnsmessage.TypeA)
		if err != nil {
			return sampleOutcome{}, fmt.Errorf("query warm core answer: %w", err)
		}
		if err := checkDNSResult(result, 1, 1); err != nil {
			return sampleOutcome{}, err
		}
		address, addressErr := firstIPv4Answer(result.Message.Answers)
		if addressErr != nil {
			return sampleOutcome{}, addressErr
		}
		if address == previous {
			return sampleOutcome{}, errors.New("warm core answer was reused")
		}
		previous = address
		return sampleOutcome{queries: 1}, nil
	}); err != nil {
		return err
	}
	if err := measureDNS(&q.report, fixture, "core.negative", qualificationSamples, func() (sampleOutcome, error) {
		result, err := core.Query(ctx, "absent.example", dnsmessage.TypeA)
		if !errors.Is(err, dns.ErrNotFound) || result.Message != nil {
			return sampleOutcome{}, qualificationFailure("unproved or successful negative:", err)
		}
		return sampleOutcome{expectedErrors: 1}, nil
	}); err != nil {
		return err
	}
	return q.measureCoreRacing(ctx)
}

func (q *dnsQualification) measureCoreRacing(ctx context.Context) error {
	core, fixture := q.core, q.fixture
	if err := core.SetServers(qualificationServers()); err != nil {
		return fmt.Errorf("set core racing servers: %w", err)
	}
	return measureDNS(&q.report, fixture, "core.racing", qualificationSamples, func() (sampleOutcome, error) {
		fixture.armGate()
		result, err := core.Query(ctx, "race.example", dnsmessage.TypeA)
		if err != nil {
			return sampleOutcome{}, fmt.Errorf("query racing core answer: %w", err)
		}
		return sampleOutcome{queries: 1}, checkDNSResult(result, 2, 2)
	})
}

func (q *dnsQualification) measureFacade(ctx context.Context) error {
	fixture := q.fixture
	if err := measureDNS(&q.report, fixture, "facade.cold", qualificationSamples, func() (sampleOutcome, error) {
		return collectSample(func(outcome *sampleOutcome) (err error) {
			client, err := qualificationAD(fixture, time.Nanosecond)
			if err != nil {
				return err
			}
			defer func() { err = errors.Join(err, closeQualification(client)) }()
			result, err := client.Query(ctx, "cold.example", dnsmessage.TypeA)
			if err != nil {
				return fmt.Errorf("query cold facade answer: %w", err)
			}
			outcome.queries = 1
			return checkDNSResult(result, 1, 1)
		})
	}); err != nil {
		return err
	}
	ad, err := qualificationAD(fixture, time.Nanosecond)
	if err != nil {
		return err
	}
	q.facade = ad
	if _, err = ad.Refresh(ctx); err != nil {
		return fmt.Errorf("prime qualification facade topology: %w", err)
	}
	if err = q.measureFacadeReuse(ctx); err != nil {
		return err
	}
	if err = q.measureFacadeMembership(ctx); err != nil {
		return err
	}
	return closeQualification(ad)
}

func (q *dnsQualification) measureFacadeReuse(ctx context.Context) error {
	ad, fixture := q.facade, q.fixture
	var previous [4]byte
	if err := measureDNS(&q.report, fixture, "facade.warm", 2*qualificationSamples, func() (sampleOutcome, error) {
		result, err := ad.Query(ctx, "warm.example", dnsmessage.TypeA)
		if err != nil {
			return sampleOutcome{}, fmt.Errorf("query warm facade answer: %w", err)
		}
		if err := checkDNSResult(result, 1, 1); err != nil {
			return sampleOutcome{}, err
		}
		address, addressErr := firstIPv4Answer(result.Message.Answers)
		if addressErr != nil {
			return sampleOutcome{}, addressErr
		}
		if address == previous {
			return sampleOutcome{}, errors.New("warm facade answer was reused")
		}
		previous = address
		return sampleOutcome{queries: 1}, nil
	}); err != nil {
		return err
	}
	return measureDNS(&q.report, fixture, "facade.refresh", qualificationSamples, func() (sampleOutcome, error) {
		result, err := ad.Refresh(ctx)
		if err != nil || result.Qualified != 1 || result.LastProbes != 1 || !result.MembershipComplete {
			return sampleOutcome{}, qualificationFailure(fmt.Sprintf("incomplete explicit refresh: %+v", result), err)
		}
		return sampleOutcome{}, nil
	})
}

func (q *dnsQualification) measureFacadeMembership(ctx context.Context) error {
	ad, fixture := q.facade, q.fixture
	member := 1
	tokens := make(map[int]uint64)
	if err := measureDNS(&q.report, fixture, "facade.reload", qualificationSamples, func() (sampleOutcome, error) {
		member = 3 - member
		fixture.configure([]int{member}, true)
		topology, err := ad.Refresh(ctx)
		if err != nil || len(topology.Servers) != 1 || topology.Servers[0].Address != qualificationServers()[member-1] {
			return sampleOutcome{}, qualificationFailure(fmt.Sprintf("membership replacement: %+v", topology), err)
		}
		token := topology.Servers[0].Token
		if prior, found := tokens[member]; found && prior == token {
			return sampleOutcome{}, errors.New("reintroduced endpoint reused a retired token")
		}
		tokens[member] = token
		result, err := ad.Query(ctx, "reload.example", dnsmessage.TypeA)
		if err != nil {
			return sampleOutcome{}, fmt.Errorf("query reloaded facade answer: %w", err)
		}
		return sampleOutcome{queries: 1}, checkDNSResult(result, member, 1)
	}); err != nil {
		return err
	}
	for _, name := range []string{"positive", "negative"} {
		if err := measureDNS(&q.report, fixture, "facade.retire_"+name, qualificationSamples/2, func() (sampleOutcome, error) {
			return q.measureRetiredReply(ctx, name, &member)
		}); err != nil {
			return err
		}
	}
	return nil
}

func (q *dnsQualification) measureRetiredReply(ctx context.Context, name string, member *int) (sampleOutcome, error) {
	ad, fixture := q.facade, q.fixture
	if err := fixture.resetHeld(); err != nil {
		return sampleOutcome{}, err
	}
	type answer struct {
		result dns.Result
		err    error
	}
	done := make(chan answer, 1)
	go func() {
		result, err := ad.Query(ctx, "blocked-"+name+".example", dnsmessage.TypeA)
		done <- answer{result, err}
	}()
	if err := fixture.waitHeld(ctx, 1); err != nil {
		return sampleOutcome{}, err
	}
	*member = 3 - *member
	fixture.configure([]int{*member}, true)
	if _, err := ad.Refresh(ctx); err != nil {
		return sampleOutcome{}, fmt.Errorf("refresh facade before releasing retired %s reply: %w", name, err)
	}
	if err := fixture.releaseHeld(true); err != nil {
		return sampleOutcome{}, err
	}
	select {
	case result := <-done:
		if !errors.Is(result.err, dns.ErrTopologyChanged) || result.result.Message != nil ||
			errors.Is(result.err, dns.ErrNotFound) {
			return sampleOutcome{}, qualificationFailure(fmt.Sprintf("late retired %s reply published: %+v", name, result.result), result.err)
		}
	case <-ctx.Done():
		// The measurement adds scenario context; keep the existing diagnostic text.
		return sampleOutcome{}, fmt.Errorf("%w", ctx.Err())
	}
	return sampleOutcome{expectedErrors: 1}, nil
}

func (q *dnsQualification) measureNonrecursive(ctx context.Context) error {
	return measureDNS(&q.report, q.fixture, "facade.nonrecursive", qualificationSamples/2, func() (sampleOutcome, error) {
		return collectSample(func(outcome *sampleOutcome) error { return q.sampleNonrecursive(ctx, outcome) })
	})
}

func (q *dnsQualification) sampleNonrecursive(ctx context.Context, outcome *sampleOutcome) (err error) {
	fixture := q.fixture
	fixture.configure([]int{1, 2}, false)
	client, err := qualificationAD(fixture, time.Minute)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, closeQualification(client)) }()
	topology, err := client.Refresh(ctx)
	if !errors.Is(err, dns.ErrUnavailable) || topology.Qualified != 1 || topology.Unverified != 1 || len(topology.Servers) != 1 ||
		topology.Servers[0].Address != qualificationServers()[0] {
		return qualificationFailure(fmt.Sprintf("nonrecursive candidate was qualified: %+v", topology), err)
	}
	result, err := client.Query(ctx, "filtered.example", dnsmessage.TypeA)
	if err != nil {
		return fmt.Errorf("query after filtering nonrecursive server: %w", err)
	}
	*outcome = sampleOutcome{queries: 1, expectedErrors: 1}
	return checkDNSResult(result, 1, 1)
}

func (q *dnsQualification) measureShutdown(ctx context.Context, outcome *sampleOutcome) (sampleErr error) {
	fixture := q.fixture
	fixture.configure([]int{1}, true)
	draining, setupErr := qualificationAD(fixture, time.Nanosecond)
	if setupErr != nil {
		return setupErr
	}
	work, stop := context.WithTimeout(ctx, 2*time.Second)
	var workers sync.WaitGroup
	defer func() {
		stop()
		sampleErr = errors.Join(sampleErr, closeQualification(draining))
		workers.Wait()
	}()
	if _, err := draining.Refresh(work); err != nil {
		return fmt.Errorf("prime facade for admission and shutdown: %w", err)
	}
	if err := fixture.resetHeld(); err != nil {
		return err
	}
	results := make(chan error, 3)
	for range 3 {
		workers.Go(func() {
			result, err := draining.Query(work, "hold-0.example", dnsmessage.TypeA)
			if result.Message != nil {
				err = errors.Join(err, errors.New("blocked shutdown query returned a payload"))
			}
			results <- err
		})
	}
	if err := fixture.waitHeld(work, 3); err != nil {
		return err
	}
	snapshot := draining.Snapshot()
	if snapshot.ActiveOperations != 3 || snapshot.ActiveAttempts != 3 {
		return fmt.Errorf("reserved admission threshold: %+v", snapshot)
	}
	q.report.AdmissionDataSlots = snapshot.ActiveOperations
	result, capacityErr := draining.Query(work, "warm.example", dnsmessage.TypeA)
	if !errors.Is(capacityErr, dns.ErrCapacity) || result.Message != nil {
		return qualificationFailure(fmt.Sprintf("excess data admission: %+v", result), capacityErr)
	}
	drainNS, err := finishShutdown(work, draining, fixture, results)
	if err != nil {
		return err
	}
	*outcome = sampleOutcome{expectedErrors: 5, drainNS: drainNS}
	return nil
}

func finishShutdown(work context.Context, draining *addns.Client, fixture *qualificationFixture, results <-chan error) (int64, error) {
	closeCtx, closeCancel := context.WithTimeout(context.Background(), time.Second)
	started := time.Now()
	closeErr := draining.Close(closeCtx)
	drainNS := time.Since(started).Nanoseconds()
	closeCancel()
	if closeErr != nil {
		return 0, fmt.Errorf("close facade with admitted work: %w", closeErr)
	}
	for range 3 {
		if err := <-results; !errors.Is(err, dns.ErrClosed) {
			return 0, qualificationFailure("shutdown lost closed cause:", err)
		}
	}
	snapshot := draining.Snapshot()
	if !snapshot.Closed || snapshot.ActiveAttempts != 0 || snapshot.ActiveOperations != 0 {
		return 0, fmt.Errorf("shutdown did not drain: %+v", snapshot)
	}
	if err := fixture.releaseHeld(false); err != nil {
		return 0, err
	}
	result, closedErr := draining.Query(work, "warm.example", dnsmessage.TypeA)
	if !errors.Is(closedErr, dns.ErrClosed) || result.Message != nil {
		return 0, qualificationFailure("closed owner admitted work:", closedErr)
	}
	return drainNS, nil
}
