package adbench

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"math/bits"
	"os"
	"os/signal"
	"runtime"
	"runtime/debug"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/otuschhoff/adbind/pkg/logging"
	"github.com/otuschhoff/adbind/pkg/persist"
	"github.com/otuschhoff/adbind/pkg/stats"
)

type settings struct {
	Duration time.Duration
	Workers  int
	Entries  int
	Warmup   time.Duration
}
type histogram struct{ buckets [64]atomic.Uint64 }

func (hist *histogram) observe(duration time.Duration) {
	bucket := 1
	if duration > 0 {
		bucket = min(bits.Len64(uint64(duration)), len(hist.buckets)-1)
	}
	hist.buckets[bucket].Add(1)
}

const (
	percentileScale         = 100
	percentileCeilBias      = 99
	percentileP50           = 50
	percentileP95           = 95
	percentileP99           = 99
	benchSampleCapacity     = 128
	benchSeedBatchSize      = 500
	benchTelemetryDCModulus = 128
	benchTelemetryInterval  = 1000
	benchWriteModulus       = 20
	benchMissModulus        = 10
	benchMaxP99Latency      = 10 * time.Millisecond
	benchDefaultDuration    = 10 * time.Second
	benchDefaultWorkers     = 4
	benchDefaultEntries     = 10000
	benchMaxAllowedFDsDelta = 4
	maxBenchWorkers         = 64
	maxBenchDuration        = 48 * time.Hour
	maxBenchEntries         = 100000
)

func (hist *histogram) percentile(percent uint64) uint64 {
	var count uint64
	for index := range hist.buckets {
		count += hist.buckets[index].Load()
	}
	threshold := (count*percent + percentileCeilBias) / percentileScale
	var seen uint64
	for index := range hist.buckets {
		seen += hist.buckets[index].Load()
		if threshold > 0 && seen >= threshold {
			return uint64(1) << index
		}
	}
	return 0
}

func benchmarkWorkerCount(config settings) (uint64, error) {
	workerCount := config.Workers
	if workerCount < 1 || workerCount > maxBenchWorkers {
		return 0, errors.New("invalid bounded duration/workers/entries/warmup")
	}
	if config.Duration <= 0 || config.Duration > maxBenchDuration || config.Entries < 1 || config.Entries > maxBenchEntries || config.Warmup < 0 || config.Warmup >= config.Duration {
		return 0, errors.New("invalid bounded duration/workers/entries/warmup")
	}
	return uint64(workerCount), nil
}

func run(ctx context.Context, appLogger *logging.Logger, config settings, encoder *json.Encoder) (err error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if encoder == nil {
		return errors.New("benchmark requires an output encoder")
	}
	workerCount, err := benchmarkWorkerCount(config)
	if err != nil {
		return err
	}
	directory, err := os.MkdirTemp("", "adbind-capacity-")
	if err != nil {
		return fmt.Errorf("create benchmark storage directory: %w", err)
	}
	defer func() {
		if cleanupErr := os.RemoveAll(directory); cleanupErr != nil {
			err = errors.Join(err, fmt.Errorf("remove benchmark storage: %w", cleanupErr))
		}
	}()
	store, err := persist.Open(appLogger, directory)
	if err != nil {
		return fmt.Errorf("open benchmark store: %w", err)
	}
	defer func() {
		if closeErr := store.Close(); closeErr != nil {
			err = errors.Join(err, fmt.Errorf("close benchmark store: %w", closeErr))
		}
	}()
	keys, err := seedBenchmarkStore(store, config.Entries)
	if err != nil {
		return err
	}
	if manifestErr := writeBenchmarkManifest(encoder, config); manifestErr != nil {
		return manifestErr
	}
	before, err := stats.Process()
	if err != nil {
		return fmt.Errorf("capture initial benchmark process metrics: %w", err)
	}
	var initial runtime.MemStats
	runtime.ReadMemStats(&initial)
	return measureBenchmark(ctx, encoder, config, workerCount, keys, benchmarkSummary{
		store: store, entries: config.Entries, before: before, initial: &initial,
	})
}

func measureBenchmark(
	ctx context.Context, encoder *json.Encoder, config settings,
	workerCount uint64, keys []string, summary benchmarkSummary,
) error {
	started := time.Now()
	summary.started = started
	budget, cancel := context.WithTimeout(ctx, config.Duration)
	defer cancel()
	var counters benchmarkCounters
	var workers sync.WaitGroup
	store := summary.store
	for worker := range workerCount {
		workers.Go(func() {
			counters.runWorker(budget, store, keys, worker, started, config.Warmup)
		})
	}
	done := make(chan struct{})
	go func() { workers.Wait(); close(done) }()
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	samples := make([]stats.ProcessSnapshot, 0, benchSampleCapacity)
	for {
		select {
		case <-done:
			summary.samples = len(samples)
			return counters.writeSummary(ctx, encoder, summary)
		case <-ticker.C:
			var err error
			samples, err = counters.sample(encoder, started, samples)
			if err != nil {
				cancel()
				<-done
				return err
			}
		}
	}
}

func seedBenchmarkStore(store *persist.Store, entries int) ([]string, error) {
	keys := make([]string, entries)
	for index := range keys {
		keys[index] = fmt.Sprintf("fixture:%06d", index)
	}
	for first := 0; first < len(keys); first += benchSeedBatchSize {
		end := min(first+benchSeedBatchSize, len(keys))
		if storeUpdateErr := store.Update(func(transaction *persist.Transaction) error {
			for _, key := range keys[first:end] {
				if writeErr := transaction.SetCBORWithExpiry(key, uint64(1), time.Time{}); writeErr != nil {
					return fmt.Errorf("write benchmark fixture record: %w", writeErr)
				}
			}
			return nil
		}); storeUpdateErr != nil {
			return nil, fmt.Errorf("seed benchmark store: %w", storeUpdateErr)
		}
	}
	return keys, nil
}

func writeBenchmarkManifest(encoder *json.Encoder, config settings) error {
	information, _ := debug.ReadBuildInfo()
	var build any
	if information != nil {
		build = information.Settings
	}
	cpu, err := os.ReadFile("/proc/cpuinfo")
	if err != nil {
		return fmt.Errorf("read benchmark CPU information: %w", err)
	}
	memory, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return fmt.Errorf("read benchmark memory information: %w", err)
	}
	if encoderEncodeErr := encoder.Encode(map[string]any{"kind": "manifest", "schema": "r8-storage-v1", "toolchain": runtime.Version(), "build": build, "cpu_info": string(cpu), "ram_info": string(memory), "gomaxprocs": runtime.GOMAXPROCS(0), "config": config, "dataset": "synthetic bounded integer records", "mix": "95% reads (including misses), 5% fixed-key writes; DC telemetry churn per 1000 requests", "cache_state": "seeded bbolt; Go JSON decode each hit; OS page cache not flushed", "queue_depth": 0}); encoderEncodeErr != nil {
		return fmt.Errorf("write benchmark manifest: %w", encoderEncodeErr)
	}
	return nil
}

type benchmarkCounters struct {
	metrics                      stats.Collector
	requests, failures, measured atomic.Uint64
	latencies                    histogram
}

func (c *benchmarkCounters) runWorker(
	budget context.Context, store *persist.Store, keys []string,
	worker uint64, started time.Time, warmup time.Duration,
) {
	keyCount := uint64(len(keys))
	if keyCount == 0 {
		return
	}
	for budget.Err() == nil {
		index := c.requests.Add(1)
		began := time.Now()
		key := keys[(index%keyCount+worker)%keyCount]
		if !benchmarkRequestOK(store, key, index) {
			c.failures.Add(1)
		}
		if time.Since(started) >= warmup {
			c.measured.Add(1)
			c.latencies.observe(time.Since(began))
		}
		if index%benchTelemetryInterval == 0 {
			c.metrics.ObserveDCTCPHandshake(fmt.Sprintf("dc-%d.invalid", index/benchTelemetryInterval%benchTelemetryDCModulus), "connect", time.Millisecond, nil)
		}
	}
}

func benchmarkRequestOK(store *persist.Store, key string, index uint64) bool {
	if index%benchWriteModulus == 0 {
		return store.SetCBOR(key, index) == nil
	}
	if index%benchMissModulus == 1 {
		key = "absent"
	}
	var record uint64
	found, err := store.GetCBOR(key, &record)
	return err == nil && found == (key != "absent")
}

func (c *benchmarkCounters) sample(
	encoder *json.Encoder, started time.Time, samples []stats.ProcessSnapshot,
) ([]stats.ProcessSnapshot, error) {
	process, err := stats.Process()
	if err != nil {
		return samples, fmt.Errorf("sample benchmark process metrics: %w", err)
	}
	if len(samples) == cap(samples) {
		copy(samples, samples[1:])
		samples = samples[:len(samples)-1]
	}
	samples = append(samples, process)
	if err := encoder.Encode(map[string]any{"kind": "sample", "elapsed_ns": time.Since(started).Nanoseconds(), "requests": c.requests.Load(), "errors": c.failures.Load(), "process": process, "dc_series": len(c.metrics.DCOperations())}); err != nil {
		return samples, fmt.Errorf("write benchmark sample: %w", err)
	}
	return samples, nil
}

type benchmarkSummary struct {
	store   *persist.Store
	entries int
	started time.Time
	before  stats.ProcessSnapshot
	initial *runtime.MemStats
	samples int
}

func (c *benchmarkCounters) writeSummary(ctx context.Context, encoder *json.Encoder, state benchmarkSummary) error {
	final, err := stats.Process()
	if err != nil {
		return fmt.Errorf("capture final benchmark process metrics: %w", err)
	}
	var current runtime.MemStats
	runtime.ReadMemStats(&current)
	count, err := state.store.CountPrefix("fixture:")
	if err != nil {
		return fmt.Errorf("count benchmark fixture records: %w", err)
	}
	p50, p95, p99 := c.latencies.percentile(percentileP50), c.latencies.percentile(percentileP95), c.latencies.percentile(percentileP99)
	successful := c.failures.Load() == 0 && count == state.entries && p99 > 0 && p99 <= uint64(benchMaxP99Latency) && final.FDs <= state.before.FDs+benchMaxAllowedFDsDelta && final.Goroutines <= state.before.Goroutines+benchMaxAllowedFDsDelta
	summary := map[string]any{"kind": "summary", "elapsed_ns": time.Since(state.started).Nanoseconds(), "requests": c.requests.Load(), "measured_requests": c.measured.Load(), "errors": c.failures.Load(), "p50_upper_ns": p50, "p95_upper_ns": p95, "p99_upper_ns": p99, "process_before": state.before, "process_after": final, "alloc_bytes": current.TotalAlloc - state.initial.TotalAlloc, "alloc_objects": current.Mallocs - state.initial.Mallocs, "cache_entries": count, "queue_depth": 0, "samples_retained": state.samples, "component_checks_pass": successful, "full_daemon_soak": false}
	if err := encoder.Encode(summary); err != nil {
		return fmt.Errorf("write benchmark summary: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("run benchmark: %w", err)
	}
	if !successful {
		return errors.New("component latency/resource/cardinality checks failed")
	}
	return nil
}

// Main executes the adbench CLI and returns the process exit code.
//
//nolint:nonamedreturns // Named return lets deferred panic recovery set exitCode = 1.
func Main() (exitCode int) {
	logger := logging.NewStartupLogger(false)
	defer func() {
		if recovered := recover(); recovered != nil {
			fmt.Fprintf(os.Stderr, "adbench: unexpected panic: %v\n", recovered)
			exitCode = 1
		}
		logger.DrainStartup()
	}()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if len(os.Args) > 1 && os.Args[1] == "analyze" {
		if err := runAnalyzeCLI(ctx, os.Args[2:], os.Stdout, os.Stderr); err != nil && !errors.Is(err, flag.ErrHelp) {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		return 0
	}
	duration := flag.Duration("duration", benchDefaultDuration, "Measured component run duration")
	warmup := flag.Duration("warmup", time.Second, "Excluded latency warmup")
	workers := flag.Int("workers", benchDefaultWorkers, "Bounded concurrency (1-64)")
	entries := flag.Int("entries", benchDefaultEntries, "Fixed synthetic records (1-100000)")
	flag.Parse()
	if err := run(ctx, logger, settings{Duration: *duration, Warmup: *warmup, Workers: *workers, Entries: *entries}, json.NewEncoder(os.Stdout)); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	return 0
}
