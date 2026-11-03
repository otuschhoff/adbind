# R8 Qualification And Delivery

Date: 2026-10-07. **R8 is PARTIAL, not production-qualified.** This delivery supplies bounded observability, reproducible component measurement, patched dependencies and release/deployment preparation. It does not replace the required two-DC/trusted-realm failure lab, full-daemon 24-hour soak or signed canary rollback rehearsal.

**Record scope, reviewed 2026-10-18:** retain the dated measurements below as
historical evidence and the analyzer section as its maintained input contract.
The current project assessment and authorized external gates are consolidated
in [REFACTORING.md](REFACTORING.md#f6--p1-offline-checks-do-not-close-release-qualification).
Later Domain and query capacity work supersedes the original measurement gaps
where explicitly noted; it does not close live production qualification.

## Observability Contract

`adbind --observe-addr 127.0.0.1:9090` enables `/livez`, `/readyz` and `/metrics`; omission disables them. Addresses must be literal loopback IPs. HTTP diagnostics and opt-in pprof have at most 16 accepted connections, bounded headers and deadlines, own shutdown and reject unsafe addresses/bind failures. The observer uses its own mux and does not expose pprof. Failed process accounting returns 503 instead of fabricated zero values.

Liveness means the daemon/server/generation owner has not stopped. Readiness requires a validated active generation and no observed unavailable/stopped LDAP or Kerberos service; snapshot reads do not perform network probes. Unknown health after validation is not a fresh health certificate; degraded health with alternatives remains ready. Rejected reloads expose a failure boolean while retaining the current generation. Error text, credentials and arbitrary identifiers are not returned.

JSON metrics include generation/retirement/preparation, NSS admission workers/connections/reserved buffer bytes/rejections, fixed-cardinality listener request outcomes and latency buckets, bounded per-DC operations and process accounting. There is no admission queue: queue depth is zero, not an estimate of hidden LDAP waiters. Request latency bins are <=1 ms, <=10 ms, <=100 ms, <=1 s, <=5 s and above 5 s. Errors measure handler/forwarding outcomes, not comprehensive parsing of Kerberos error replies or DNS rcodes. Admission is currently the NSS listener; per-proxy/cache-freshness/retry-reason telemetry remains qualification follow-up.

Historical DC ratings retain at most 64 DCs and evict the least recently observed DC together with its interval/cumulative series. Service/operation/method classes are finite; query names, usernames, SPNs and request IDs are never retained as labels. Snapshots are copies. This trades old operation-string detail for bounded, identity-free telemetry. Existing logging is reused; no new network collector or external endpoint is enabled by default.

Process samples report Go heap bytes/objects, GC cycles, goroutines, Linux RSS, descriptors, and user/system CPU seconds separately. RSS includes bbolt mmap/native memory; Go heap is not a process-memory limit. Unsupported process accounting is an error, not a portable measurement claim.

## Reproducible Components

Install pinned tools with `make tools`. `make bench BENCH_OUTPUT=/private/path/bench.txt` runs eight repetitions, 100 ms timed samples and `-cpu=4`, reporting allocations/op. `benchstat before.txt after.txt` compares samples. Fixtures cover 10,000-record warm/missing/cold-decoded bbolt reads, 95/5 concurrent reads/writes, 500-record atomic page writes, 100/10,000-member wire buffers, and 128-name DC telemetry churn against the 64-DC cap. Seed writes are batched outside the timed region.

"Cold decode" rotates among seeded records; it does not flush the OS page cache or emulate a cold LDAP/DC lookup. Page writes measure store transactions, not full LDAP paging/checkpoint recovery. Large-group buffers measure serialization, not membership resolution.
At this historical R8 baseline, Domain-level lookup and complete transport
measurements were still absent. Later
[Phase 10](REFACTORING.md#phase-10--establish-and-enforce-capacity-ownership-q8)
and [LQ08.1](LINUX_QUERY_PROTOCOL_DESIGN.md#720-lq081-offline-capacity-and-reliability)
add owner/transport capacity evidence with explicit limitations. None of these
component or synthetic measurements establishes live LDAP refresh, complete
topology-recovery or production load/soak SLOs.

The measured baseline is source `c9d9588`, with the exact same new benchmark fixtures copied into an isolated clean export and Go 1.26.8 used for both sides. Reference environment: Linux amd64, QEMU Virtual CPU version 2.5+, `GOMAXPROCS=4`. Eight-sample results: warm reads 5.269 us before / 5.141 us after; missing 1.821 / 1.860 us; cold decode 6.019 / 5.872 us; concurrent mix 4.151 / 4.167 us. Lookup differences were not statistically significant. Page-write variation is not claimed as an optimization because its owning implementation did not change. Bounded DC-churn cost is explicitly measured rather than treated as free. Raw files and benchstat tables are local generated artifacts, not real AD captures.

`go run ./cmd/adbench --duration=10s --warmup=1s --workers=4 --entries=10000` emits JSONL manifest, one-second resource samples and a summary. It owns a temporary store, cleans it up, uses fixed-key integer records and a 95/5 read/write mix with misses, and churns DC telemetry every 1000 operations. Concurrency, records and duration are bounded. Per-operation logarithmic latency histograms have fixed memory; percentile values are upper bounds, not exact samples. The runner records toolchain/build metadata, CPU/RAM, cache state, dataset, concurrency, total allocations, latency, resources, cache cardinality and queue semantics. Retained in-memory resource samples cap at 128; stdout retention is the caller's responsibility.

Its component checks require zero unexpected errors, unchanged cardinality, p99 upper bound <=10 ms, and bounded final descriptor/goroutine counts. This does not prove resource slopes over 24 hours, peak RSS/heap budgets, AD recovery duration or complete service SLOs. Use `umask 077` and a private output directory. `--duration=24h` can measure a storage component soak, but the summary deliberately says `full_daemon_soak: false`; it never certifies the required daemon steady-load/churn soak.

## Offline Daemon Evidence Analysis

Phase 5 preparation is authorized **offline only**. No live capture, load
generator, AD contact, host mutation or release certification is included.
`go run ./cmd/adbench analyze --input samples.jsonl --limits limits.json`
reads existing local private artifacts and writes one aggregate JSON report to
stdout. Use `umask 077` and a private output directory. Both inputs must satisfy
the repository's private-file checks (on Unix: owned regular files, no
group/other permissions, symlinks or multiple hard links; Windows uses the
existing private-file/DACL checks). Native Windows execution remains unqualified.
The existing storage-component invocation above is unchanged.

Input is JSONL, one `adbind-daemon-sample-v1` wrapper per observation:

```json
{"schema":"adbind-daemon-sample-v1","instance_id":"opaque-process-instance","elapsed_ns":0,"observation":{"live":true,"ready":true,"generation":1,"retired_generations":0,"preparing":false,"reload_failed":false,"requests":[{"service":"nss","count":100,"errors":0,"timeouts":0,"canceled":0,"total_ns":100000,"latency_buckets":[100,0,0,0,0,0]},{"service":"dns","count":0,"errors":0,"timeouts":0,"canceled":0,"total_ns":0,"latency_buckets":[0,0,0,0,0,0]},{"service":"kerberos","count":0,"errors":0,"timeouts":0,"canceled":0,"total_ns":0,"latency_buckets":[0,0,0,0,0,0]}],"admission":{"connections":0,"workers":0,"reserved_bytes":0,"rejected_connections":0,"rejected_work":0,"queue_depth":0,"stopped":false},"process":{"go_heap_bytes":1000000,"rss_bytes":10000000,"goroutines":10,"file_descriptors":10,"user_cpu_seconds":0,"system_cpu_seconds":0}}}
```

This is a **synthetic format example, not qualification evidence**. Supply at
least two samples with strictly increasing nonnegative monotonic `elapsed_ns`.
The opaque instance identifier must stay unchanged throughout a single process
capture; it is an assertion by the capture producer, not verified process
identity. For Windows, replace `file_descriptors` with positive `handles`.
Observations follow the current `/metrics` JSON contract; optional runtime,
DC-operation and persistence details are accepted but never echoed in the report.
A future, separately authorized capture must record failed/missing observations
rather than inventing healthy zero values. Capture collection is not implemented
by this command.

Limits are mandatory and versioned. The following values are **illustrative,
not calibrated production SLOs**; select and record deployment-specific budgets:

```json
{
  "schema": "adbind-daemon-limits-v1",
  "platform": "linux",
  "min_duration_ns": 86400000000000,
  "max_sample_gap_ns": 2000000000,
  "max_rss_bytes": 536870912,
  "max_heap_bytes": 268435456,
  "max_rss_growth_bytes": 16777216,
  "max_heap_growth_bytes": 8388608,
  "max_cpu_cores": 2,
  "max_goroutines": 256,
  "max_file_descriptors": 512,
  "max_handles": 0,
  "max_connections": 128,
  "max_workers": 64,
  "max_reserved_bytes": 67108864,
  "max_retired_generations": 1,
  "max_observed_recovery_upper_ns": 10000000000,
  "max_rejected_connections": 0,
  "max_rejected_work": 0,
  "services": {
    "nss": {"min_requests": 100000, "max_errors": 0, "max_p99_upper_ns": 10000000},
    "dns": {"min_requests": 100000, "max_errors": 0, "max_p99_upper_ns": 10000000},
    "kerberos": {"min_requests": 100000, "max_errors": 0, "max_p99_upper_ns": 100000000}
  }
}
```

Every shown limit field is required, including explicit zero budgets. Linux
requires positive descriptor and zero handle limits; Windows requires the
reverse. Select at least one supported service (`nss`, `dns`, `kerberos`), each
present in every sample. Unselected services receive no latency/error-budget
qualification. Request minimums and p99 budgets must be positive. Maximum
budgets are inclusive; duration/request minimums are inclusive.

The analyzer rejects malformed/trailing JSON, duplicate keys, unknown schema
fields, null/missing measured fields, nonfinite/negative accounting, inconsistent
histogram shapes/counts, mixed instances, missing series and counter resets.
Evidence is streamed with a 1 MiB line cap, 100,000-sample cap and 32-level JSON
nesting limit; limits input is capped at 64 KiB. It retains no sample history.
An unchanged cadence of one second fits a 24-hour capture within the sample cap.

Reports use `adbind-daemon-analysis-v1` and include input/limits SHA-256 digests,
the exact explicit limits, sorted fixed finding codes, configured service
interval results, sampled resource peaks, positive-only endpoint RSS/heap
growth, interval CPU core usage and readiness observations. CPU is elapsed
process user+system CPU seconds divided by capture seconds, not machine CPU
percentage or a sampled CPU peak. Admission/rejection budgets cover **NSS only**;
a nonzero NSS queue fails because the current listener has no admission queue.
Request/error/rejection counters and disjoint histogram bins are cumulative:
the first sample is subtracted, excluding work before capture. Percentiles are
bucket upper bounds, not exact latencies; `null` means no finite bound (no
requests or the open-ended >5-second bin), and a null p99 fails its budget.
Timeouts/cancellations are reported as subsets of handler failures, not
independent protocol-level error classifications.

Readiness recovery is conservatively bounded from the last ready sample to the
first recovered sample, including sampling uncertainty. Initial unready state,
terminal unrecovered state, excessive gaps and over-budget observed intervals
fail checks. Zero observed recovery episodes does **not** establish failover.
Readiness is not a fresh DC probe and cannot establish fault/recovery causality.
Sampled peaks miss inter-sample spikes; endpoint growth is not a leak slope.
RSS minus Go heap is **not** a bbolt mapping measurement.

Exit zero means only `evidence_checks_pass: true`; failed thresholds emit the
report and exit nonzero. Invalid/unreadable input emits a diagnostic, exits
nonzero and emits no report; output failures also propagate. Every report says
`release_qualified: false` and `full_daemon_soak: false`, even for a 24-hour input
whose checks pass. Digests identify bytes, not authenticity. Explicit unverified
gates retain capture provenance, inter-sample events, bbolt mapping, cache/non-NSS
queue bounds, LDAP latency, native AD/trust/TLS interoperability, AM07/W17,
authorized fault injection, signed provenance, canary/rollback and the actual
full-daemon 24-hour workload/soak. Synthetic tests and cross-builds cannot close
these gates.

## Security And Release

The original Go 1.26.3 pin had eight reachable known standard-library advisories: GO-2026-6218, 6090, 6089, 5972, 5856, 5039, 5037 and 5026. That remediation selected Go 1.26.8; the current module/build/CI pin is Go 1.26.9, without raising the 1.26.0 minimum. The benchmark measurements above retain their original Go 1.26.8 provenance. Azure go-ntlmssp was upgraded to v0.1.1 for imported GO-2026-5543. `make security` pins govulncheck v1.1.4 and its subprocess PATH to the actual selected toolchain, avoiding the host's Go 1.27 development source tree.

Final scoped scanning reports zero reachable and zero imported-package findings. The remaining module advisory GO-2026-5932 concerns unused, unmaintained `golang.org/x/crypto/openpgp`; there is no fixed version and the application does not import/call it. Do not add OpenPGP use. Forked LDAP/Kerberos module paths may lack upstream advisory coverage; a clean registered-path scan is not a security audit or equivalence proof.

F7 maintenance updates `github.com/godbus/dbus/v5` from v5.0.4 to v5.2.4,
including upstream [godbus/dbus#437](https://github.com/godbus/dbus/pull/437).
Closed/truncated header-padding reads now return errors rather than crashing
the daemon. Deterministic decoder regressions and repeated private-bus
integration tests qualify this dependency correction without broad recovery
or host-service access; see [F7 evidence](REFACTORING.md). This does not close
the blocked live/platform/soak gates.

`RELEASE_VERSION=vX.Y.Z make release` builds trimmed/VCS-stamped candidates, generates CycloneDX with cyclonedx-gomod v1.9.0 and creates SHA256SUMS. Versions are read from recipe environment and allowlisted before linking, never interpolated as arbitrary shell text. `dist/` is ignored. Local artifacts were built with `r8-unqualified`, not labeled production-ready.

Normal CI runs the offline and reachable-vulnerability gates. Candidate CI additionally builds inventory/checksums and requests GitHub OIDC build-provenance attestations. Verified immutable revisions pin checkout v4.2.2, setup-go v5.5.0, upload-artifact v4.6.2 and attest-build-provenance v2.4.0. No hosted workflow or OIDC attestation ran locally; signed provenance and release promotion remain unqualified. Attestation proves build identity, not AD capacity/failure correctness.

GitHub does not support artifact attestations for user-owned private repositories.
Only that unsupported context skips hosted attestation, with an explicit warning,
an UNATTESTED workflow summary and `-unattested` artifact group names. Other
contexts require attestation; errors remain fatal. Qualification, vulnerability
and exact-delivery checks are unchanged. These private candidates cannot satisfy
signed provenance or promotion gates; checksums/SBOMs are not substitutes.

Phase 11 aligns candidate delivery with the [exact seven-file contract](README.md#complete-candidate-delivery):
all three platform ZIPs, legacy raw Linux amd64 commands, module inventory and
external checksums are required. All seven are direct provenance subjects;
platform uploads select exact paths from the same packager-owned allowlist,
never globs. Complete-set validation rejects individually missing/nonregular
files, wrong commands/architectures/versions, unrelated inventories, stale
operator documents and noncanonical ZIP/checksum bytes before publication.
Pinned tools are installed before the unchanged offline gate. These are local
and configured-CI controls, not evidence of a hosted run or signed promotion.

## Deployment And Rollback

`deploy/adbind.socket` uses the native Samba socket path, root ownership required by native clients and world-connectable socket mode. `deploy/adbind.service` uses a root-owned socket-activated daemon, no new privileges, a restricted capability set, read-only system/home, private tmp/devices, protected kernel/control groups, finite descriptor/task/memory limits and syscall/address-family restrictions. Host integration must stay disabled for this baseline; DNS/Kerberos/SSH policy is administrator-managed. MemoryMax=512M is a deployment guardrail, not measured capacity. Installation paths/config/keytab/CA are under administrator ownership, with private state under `/var/lib/adbind`.

Units passed `systemd-analyze verify` against a private staged root with the actual candidate binary and minimal target fixtures. No host units were installed or activated. Actual syscall-filter compatibility, socket activation, resource limits, SSH/platform integration and service restart must be rehearsed on the designated disposable deployment platform before rollout.

Install verified candidates into immutable versioned directories and atomically select `/usr/local/lib/adbind/current`; keep the previous signed, supported-schema candidate/config. Canary first; check native passwd/group requests, readiness, error/latency/resource metrics and generation health. Roll back binary and configuration together, restart and verify again. Existing v2 cache schema is unchanged by R8; preserve a private pre-upgrade state backup. Do not reuse state from an incompatible future schema, overwrite administrator host state or silently bypass journal conflicts. No real signed canary/rollback rehearsal was performed in this delivery.

## Completion Review

Offline regressions cover DC/label churn, bounded request registries/copy isolation, service health loss/recovery/closed lifecycle, diagnostic mux isolation, loopback rejection, admission overload and drain. Existing failure suites cover safe read failover, deadlines, overload, generation leases, invalid reload, checkpoint/write failures and temporary host-file recovery; they remain offline evidence only.

Open gates: authorized disposable two-DC/trusted-realm AD mutations and Samba comparison; actual cold/domain/paging/recovery datasets; full daemon 24-hour steady/churn soak with explicit RSS/heap/FD/goroutine slope and calibrated SLOs; activated hardened service/canary/rollback; hosted provenance. The current read-only restriction was not relaxed while the user was unavailable. No real AD account/password/trust/join, host resolver/SSH/service change, push/tag or production deployment occurred. R8 must remain PARTIAL until these gates have evidence; there is no next completed phase implied.