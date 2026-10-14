# Consolidated Code Review and Refactoring Plan

Reassessed 2026-10-14 at `0dc199e`; Phases 6-9 subsequently implemented.
This is the canonical implementation summary,
quality assessment and remediation roadmap. Detailed execution narratives
remain in Git history. Phases 6-9 are **DONE**; Phases 10-11 remain **PENDING**.

## Executive summary

adbind has credible package ownership, extensive offline failure tests and
substantially better identity, persistence and lifecycle contracts than the
original review baseline. A wholesale redesign is not justified. However,
completion of the previous phases did not establish that every owner is
race-free, cancellable, scalable or release-qualified.

**Phases 6-7 address synchronization, cancellation and failure truthfulness.**
Router callbacks/debug state are synchronized and notification snapshots are
owned. Cached identity work observes request cancellation without bypassing
mapping validation. Self-managed Unix listener setup uses bounded commands and
reports restoration/cleanup failures; Unix DNS bootstrap rejects partial reads
and reports bounded diagnostics. Owner regressions and the complete unchanged
offline gate pass. Phase 8 adds deterministic shutdown completion, paired
daemon-port startup verification and pinned formatter/module/SA lint gates.
Phase 9 adds a public read-contract matrix, direct helper tests and one-shot
trusted-session ownership, correcting error loss and malformed/closed-session
false results. The next quality priority is measured capacity, not a wholesale
redesign; Phase 9 passes the complete unchanged offline gate.
Aggregate coverage and a green gate are not completeness proofs.

| Dimension | Current assessment | Next improvement |
|---|---|---|
| Correctness | Identity/revision checks, router synchronization, cancellation and strict metadata/SID membership now have direct controls | Retain identity validation and measure Q8 workloads |
| Maintainability | Major responsibilities already have owners; residual large LDAP, decoder, router and platform files are not by themselves defects | Test behavior first; extract only cohesive responsibilities |
| Error handling | Persistence/socket/resolver causes are retained; LDAP metadata, membership and owned authentication preserve cancellation and distinguish closed connections from empty results | Retain explicit failure/ownership contracts |
| Tests | Reassessment coverage was 60.33%; Phase 9 compares old/new tests on identical source and directly covers selected LDAP/helper failure contracts, not every AD behavior | Preserve direct controls and explicit live/platform boundaries |
| Scalability | Store iteration is paged, but mapped cache hits perform repeated full scans; retired health history is retained | Q8 workload measurements and bounded ownership |
| Debuggability | Fixed-cardinality persistence diagnostics, service-health generations and stage-only Unix resolver warnings expose failures without dumping resolver contents | Preserve bounded, non-sensitive diagnostics |
| Go practices | Read-only formatting/tidy and pinned Staticcheck SA checks pass; 34 initial Linux and 30 Windows diagnostics reviewed; native CI checks configured | Preserve scoped triage rather than blanket suppression |
| Documentation/release | Canonical guides exist; this update removes repeated history and corrects toolchain wording; Linux ZIP delivery is incomplete in CI configuration | Q9 exact artifact/attestation contract |

**Next:** Phase 10 measured capacity, followed by
Phase 11 delivery consistency. Phase 5 live qualification remains separately
**BLOCKED / UNQUALIFIED**.

## Review scope and evidence

The reassessment inventories the entire maintained tree and examines selected
production paths, call sites, tests, coverage, CI, packaging and documentation.
It is not an inspection of every function, a security audit, or live
certification. No credentials, AD targets, privileged repair or host-service
changes were used. Temporary reassessment probes were removed after execution;
their source and logs remain local artifacts. Phase 6 adds permanent router
regressions and compatibility controls. Phase 7 adds cancellation, rollback
and resolver-input failure controls without host repair or privileged tests.
Phase 8 adds quality-gate negative controls and reviews the complete selected
Staticcheck diagnostic inventory; it is not an all-checks lint certification.
Phase 9 uses actual loopback TLS/LDAP fixtures and injected searchers, not a
successful fake Kerberos bind. Its matching-source coverage baseline runs the
145 parent Test/Fuzz entrypoints against the same production statements as the
expanded suite. The maintained selection still has 62 packages; the current
inventory is 722 maintained Go files (361 tests / 361 production), plus four
excluded root scratch programs.

- Reassessment inventory (`0dc199e`): 706 tracked Go files overall; 702 in
  `pkg/`, `cmd/`, `internal/`, including
  344 test files and 358 production files; approximately 140K maintained Go
  lines including tests. That maintained Linux selection contained 61 packages;
  Phase 8 adds the Linux-only `internal/qualitygate` test owner, giving 62.
- Four root scratch programs are intentionally outside the maintained scope.
  Do not substitute `go test ./...` without first resolving that distinction.
- Selected toolchain: Go 1.26.9; module minimum: Go 1.26.0.

| Evidence | Result and limitation |
|---|---|
| Reassessment `go test -short -coverprofile=... ./pkg/... ./cmd/... ./internal/...` with pinned toolchain and `GOPROXY=off` | Pass at `0dc199e`; owner-local statement coverage **22,048 / 36,547 = 60.33%**; not a post-Phase-6 aggregate |
| Fresh maintained `go vet` | Pass; not a staticcheck/golangci-lint result |
| Maintained `gofmt -l` inventory | Zero offenders |
| Reassessment `go mod tidy -diff` | Previously nonempty; Phase 8 corrects only `gofork`/`pflag` direct classification, with no version/checksum change |
| Phase 8 quality gates | Read-only format/tidy and Staticcheck **2026.2.2 / v0.8.2**, complete `SA*` family, pass for Linux and Windows build selections; no claim about optional style/unused checks |
| Phase 8 negative controls | Eight cases: clean input passes; cross-platform format drift/syntax errors, direct/indirect drift, missing/wrong-version tool, failed version-command status and analyzer failure reject without rewriting inputs; real SA4006/SA4017 defect probe rejects offline |
| Phase 8 fixture controls | Final 100 shuffled race repetitions pass: four concurrent actual-daemon enablement cases plus 16-way paired-reservation pressure; daemon owner **164.994s** |
| Phase 8 cross-builds | Windows amd64 netutil/release tests and all commands compile; Windows SA analysis covers selected shared/native tests, not native execution |
| Phase 8 complete clean-export `GOPROXY=off make check` | **Pass, 894s**; new quality checks plus unchanged build/test/vet, both fixed seeds count2 and random races count3; automount random count3 **232.505s**, unchanged budgets |
| Phase 9 matched-source owner coverage | Old versus expanded tests on identical final production statements: LDAP client **24.6% -> 36.7%**, query **83.5% -> 89.0%**, SID lookup **53.6% -> 86.0%**, LDAP utilities **32.5% -> 57.1%**; metadata/SID/trust helpers **0% -> 100%**, site query **0% -> 75.0%** |
| Phase 9 compatibility/portability | Affected caller suites and maintained vet pass; decoder owner remains **1,184 / 2,872 = 41.2%** with unchanged source/goldens; Windows amd64 owner test binaries and all commands cross-compile, Windows SA selection passes; no native execution claim |
| Phase 9 repeated races | All eight selected owners pass **100** shuffled race repetitions; LDAP client **676.211s**, command **677s**; scoped synthetic host-CA fixtures preserve real TLS and wrong-CA refusal |
| Phase 9 complete clean-export `GOPROXY=off make check` | **Pass, 882s**; quality/resources/build/test/vet, both fixed seeds count2 and random races count3; automount random count3 **223.655s**, daemon **111.683s**; unchanged scope and budgets |
| Parent callback/debug regressions, `-race` | **Fail** on `0dc199e`: DNS callback access, router debug reads and global registry iteration race |
| Phase 6 focused regressions and controls | **Pass**, nine tests repeated 100 times with race detection and random shuffle in **18.396s**; owner suite/vet pass, coverage **68.0%** |
| Phase 6 Windows amd64 | Router test binary and all maintained commands cross-compile; no native execution |
| Phase 7 parent controls at `d1dfff5` | Cached/timed/reverse/enumeration calls return payloads after cancellation; socket cleanup discards an independent removal failure |
| Phase 7 focused regressions and controls | **Pass**, 100 shuffled race repetitions across domain, persistence, server and DNS; owner suites/vet pass; separate 100-repeat command/restore deadline control passes |
| Phase 7 Windows amd64 | Domain, LDAP-cache, persistence and DNS test binaries plus all maintained commands cross-compile; no native execution |
| Phase 7 Linux arm64 | Unix server test binary and all maintained commands cross-compile; no native execution |
| Phase 7 complete clean-export `GOPROXY=off make check` | **Pass, 888s**; unchanged resources/build/test/vet, both fixed seeds count2 and random races count3; automount random count3 **231.221s** |
| Synthetic health retirement probe | 2,048 attempted/inactivated hosts leave 2,048 health states with zero active router entries; capacity impact not measured |
| Phase 6 complete clean-export `GOPROXY=off make check` | **Pass, 902s**: builds, resources, short tests, vet, both fixed race seeds twice and random races three times; automount random count3 **245.326s**, unchanged budgets |
| First Phase 6 gate attempt | Failed at unchanged Q5 `TestWorkReportsShutdownTimeout`; the same 1ms second-wait failure reproduced in 200 repetitions on the unchanged parent; separate logs retained, no test weakening |
| Existing hosted CI configuration | Linux gate/advisory checks and native Windows 2022/2025 build/test/race jobs exist; their execution results were not inspected here |
| Live AD, native platform certification, daemon load/24h soak | Not performed; offline analyzer output remains explicitly unqualified |

Representative reassessment owner coverage, with scoped Phase 6-7 updates:

| Owner | Statements covered |
|---|---:|
| `pkg/ldapclient` | 25.4% |
| `pkg/dcrouter` | 59.2% baseline; 68.0% Phase 6 |
| `pkg/domain` | 50.9% baseline; 51.3% Phase 7 |
| `pkg/dns` | 48.9% baseline; 49.6% Phase 7 |
| `pkg/server` | 41.8% baseline; 59.6% Phase 7 |
| `cmd/adbind` | 41.5% |
| `cmd/strace-decode` | 41.2% |
| `pkg/persist` | 69.4% baseline; 70.2% Phase 7 |
| `pkg/ldapcache` | 77.4% baseline; 77.3% Phase 7 |
| `pkg/automount` | 82.6% |

Coverage is a prioritization signal, not correctness proof. Owner-local
profiles do not attribute uninstrumented callers or child processes: the
committed DNS singleton subprocess race test is not absent merely because
bootstrap functions show zero coverage. Linux figures do not establish
Windows-only branch coverage. Compare per-function profiles only with their
matching source revision; do not map an old profile onto changed source.

## As-built structure and decisions

```text
cmd/adbind           platform startup, configuration, signals and host policy
  pkg/domain         per-domain lifecycle, query routing and refresh ownership
    pkg/dcrouter     discovered topology and independent per-service DC health
    pkg/dns          DNS protocol, resolver tiers and answer caches
    pkg/krb5         Kerberos proxy, credential leases and ticket metadata
    pkg/ldapclient   authenticated LDAP transport and directory operations
    pkg/ldapcache    scoped objects, indexes, freshness and refresh state
    pkg/persist      bbolt-backed durable state and diagnostics
pkg/handlers         winbind request dispatch and response construction
pkg/protocol         wire layouts and framing
pkg/server           socket lifecycle, connection limits and shutdown
pkg/automount        snapshot -> compile -> render -> publish -> reconcile
pkg/proxylisteners   independently owned DNS/Kerberos/LDAP endpoints
pkg/ldapproxy        inbound LDAP policy, authorization and query execution
cmd/adbench          storage workloads and offline daemon-evidence analysis
```

Preserve these decisions rather than adding another broad service layer:

- **Identity:** explicit provisioned POSIX IDs, shared strict parsing and
  scoped forward/reverse checks; indexes are hints, not uniqueness authority.
  Cached scans propagate request context through LDAP-cache and persistence
  iteration, including expired/foreign records and final result checkpoints.
  Cancellation discards partial answers, not uniqueness or revision checks.
  See the retained [Phase 2 policy](#phase-2--correct-identity-mapping-f1).
- **Persistence:** authoritative scans reject corruption and discard partial
  answers. Valid memory/live results survive optional durability failures;
  fixed-cardinality warnings/counters expose degradation. Failed refreshes do
  not advance authoritative checkpoints.
- **Lifecycle:** use generation-fenced replacement and client leases; do not
  replay authentication against another DC. Per-service health is distinct
  from discovery and from live readiness. Router callbacks are snapshotted
  under lock and invoked outside it with owned payloads; unsubscribe does not
  cancel already captured events. Self-managed socket setup is transactional:
  restore temporary directory ownership before successful publication; failed
  setup stops admission and returns joined rollback errors. Pre-bound
  listeners bypass filesystem/privileged setup.
- **LDAP ownership:** context-scoped reads borrow the existing connection;
  separate password and trusted metadata sessions own their cleanup. Trusted
  reads live in [one cohesive owner](pkg/ldapclient/trusted_session.go), not a
  generic connector layer. Paging owns its request/control state and preserves
  non-paging controls. Metadata requires a single entry/value; token expansion
  verifies the requested SID, returned DN/SID and every membership before
  selecting output. Closed sessions are operational errors, not empty lookup
  success. Error wrapping retains cancellation and LDAP result codes.
- **DNS:** publish the fully constructed singleton under synchronization;
  construction and provider callbacks stay outside the publication lock.
  Initialization is first-config-wins; optional capability probes must tolerate
  the resolver not yet being initialized. Unix resolver-file input is capped
  at 1 MiB with the historical scanner line bound; any input/close failure
  discards all parsed servers and reports only its finite failure stage.
- **Automount:** explicitly selected AD subtree; deterministic owned unit
  publication; unsupported semantics fail closed. Incomplete snapshots retain
  working units. Shutdown does not remove units or stop mounts. Never
  introduce implicit privilege elevation.
- **Platforms:** Linux winbind remains enabled by default and LDAP proxy
  independently opt-in. Windows foreground/SCM and Linux runtime share engine
  ownership, protected credential generations and truthful readiness. Joining
  AD and host integration are explicit administrative actions.
- **Compatibility:** retain [wire contracts](PROTOCOL_COMMANDS.md), golden
  outputs, parser bounds, privacy limits and fail-closed identity behavior.
  Trace accommodations are not authority for inventing AD semantics.

## Completed work ledger

The original findings F1-F5 and F7 are closed for their implemented scope,
not a claim that their packages have no other defects. The new findings below
are distinct contracts and do not erase previous qualification evidence.

| Work | Commit | Durable outcome |
|---|---|---|
| Documentation consolidation | `4a3013c` | Removed overlapping specifications; established canonical guides |
| Phase 1 / F2-F3 | `cef222f` | Measured automount race budget and repaired Linux/Windows release-document collection |
| Phase 2 / F1 | `4c74e30` | Explicit POSIX mapping; ambiguity and malformed data fail rather than fabricate IDs |
| Phase 3 | `bd304bc` | Observable persistence degradation and truthful authoritative scan/checkpoint failures |
| Phase 4 / F4-F5 | `ae17a47` | Critical failure tests, cohesive owner-local extraction and named unchanged policies |
| Phase 5 offline tooling only | `b9f44b8` | Strict bounded daemon-evidence analyzer; no live qualification claim |
| F7 D-Bus defect | `787a178` | godbus v5.2.4 padding-read correction and pure-reader error/compatibility regressions |
| Phase 4 follow-up | `0dc199e` | DNS singleton publication race, malformed SRV panic, discovery cancellation and authentication lease regressions |
| Phase 6 / Q1 | `d1dfff5` | Synchronized router callbacks/debug, owned notification snapshots and safe global debug propagation |
| Phase 7 / Q2-Q4 | `ef928c5` | Request-aware cached work, bounded truthful socket rollback and explicit Unix resolver-input failures |
| Phase 8 / Q5-Q6 | `7573fd9` | Deterministic completion and paired-port startup controls; pinned read-only format/tidy/SA gates with native CI coverage |
| Phase 9 / Q7 | This change; DONE | Direct critical-owner contract matrix, strict malformed-result/error handling and cohesive trusted-session lifetime; complete unchanged gate passes |

Both historical race seeds remain `1789043125467111301` and
`1789043125432650147`, each count2; random shuffle remains count3. Automount
has a measured 300s package budget and other packages 120s. Do not hide new
failures by dropping seeds, repetitions, fault tests or assertions.

### Phase 2 — Correct identity mapping (F1)

**DONE.** Administrator-provisioned `uidNumber`/`gidNumber` only, range
**1-4294967294**; no synthetic RID fallback. Reject zero, all-ones sentinel,
overflow, signs, whitespace, suffixes and multiple values, including
differently cased repeated attributes. Decimal leading zeros normalize.

UID uniqueness is among users and GID uniqueness among groups; users may
share a primary GID and the namespaces may use the same number. Full Unix
records require an unambiguous account name; SID conversion requires a valid
canonical/binary SID. Scalar SID-to-UID does not require a primary GID.

[Parsing/errors](pkg/ldapattr/identity.go) and
[scoped mapping checks](pkg/sidmapper/mapper.go) are shared by production and
legacy facades. Cached, timed, DN and reverse Domain paths validate fresh
domain-scoped records and revision consistency. Enumeration excludes missing
POSIX mappings but rejects malformed/duplicate mappings without a partial
payload; preserve collision checks involving partially provisioned users and
computers. Supplementary groups exclude distribution/non-POSIX groups.

Name-only inventory and verified-bind authentication remain independent of
Unix eligibility. Preserve metadata precedence and wire layouts, including
native ERROR and compatibility raw-25 newline/NUL no-ID behavior. Entry
converters and Domain DN-to-ID APIs return errors; downstream Go callers must
handle them rather than treat nil/zero as success.

### F6 / P1: Offline checks do not close release qualification

**OPEN; live Phase 5 BLOCKED / UNQUALIFIED.** AD interoperability, two-DC
failover, cross-trust behavior, native target-OS certification, automount
deployment/reboot behavior and daemon load/soak remain separate gates.
Do not bypass certificate verification or infer certification from
cross-builds, native CI unit tests or component benchmarks.

`adbench analyze` accepts bounded private JSONL plus explicit versioned
budgets; it subtracts cumulative counters/histograms, reports sampled peaks,
endpoint growth, CPU and conservative readiness recovery. Every output keeps
`release_qualified:false` and `full_daemon_soak:false`.

Live work requires explicitly designated disposable targets, authorization,
credentials/provenance handled safely, calibrated workloads/SLOs, rollback
and a 24-hour full-daemon soak. Keep evidence and remaining gates in
[R8_QUALIFICATION.md](R8_QUALIFICATION.md) and the deployment guides.
Offline roadmap work below does not require or grant that authorization.

## Current findings

P1 means correctness/lifecycle work to do first; P2 means important quality,
delivery or capacity work. These are engineering priorities, not vulnerability
scores. Findings distinguish reproduced behavior from source-level risks.

### Q1 / P1: Router callback publication is not consistently synchronized

**RESOLVED in Phase 6.** Parent regressions reproduce unsynchronized DNS
callback/debug reads and global debug propagation over a live registry map.
Deterministic tests also expose DNS callback replacement during topology
publication, shared mutable notification payloads and restored routers missing
the current debug policy. Reentrant topology/health/removal controls pass on
both parent and candidate.

**Implemented:** [role callbacks](pkg/dcrouter/router.go) snapshot handlers,
debug state and DC data under the owning lock; each asynchronous listener
receives its own deep copy. New-DC and removed-DC snapshots do not expose
router-owned address slices. Unlocked logging paths use synchronized reads.
[Global debug propagation](pkg/dcrouter/service.go) copies the registry while
locked and serializes updates after releasing it, avoiding registry/router
lock inversion. New and restored routers inherit policy before publication.
Callbacks remain outside router locks; already captured subscriptions remain
eligible after unsubscribe. No new event scheduling architecture is added.

### Q2 / P1: Cached identity cancellation — closed in Phase 7

**Parent reproduction:** `d.WithContext(cancelled).GetUserByUID(1001)` returns the seeded
valid cached user and nil error. [Cached identity scans](pkg/domain/identity.go)
and `Domain.iterateCachedObjects` did not consult the request context.
`ldapcache.IterateObjectRecordsFromStore` traverses persisted object records;
paging bounds transaction batches, not total request work.

**Implemented:** [contextual iteration](pkg/persist/store.go) checks between
pages, cursor entries, decoding and callbacks; callbacks stay outside bbolt
read transactions. LDAP-cache and Domain inventory/mapping scans propagate
the request, including explicit `GetUserContext`/`GetGroupContext` overrides.
Group refresh admission is cancellable while another request owns the warm
gate. Timed/reverse/SID/DN/membership and POSIX enumeration paths discard
partial payloads and preserve cancellation/deadline causes. The legacy
best-effort DN-to-name API returns no name on cancellation and emits a debug
diagnostic; its no-error signature is unchanged. Request cancellation alone
does not degrade persistence health; joined genuine corruption still does.
Uniqueness checks, shared primary-GID semantics and revision fences remain.

### Q3 / P1: Self-managed socket cancellation/rollback — closed in Phase 7

**Source-confirmed risk, not a live-host reproduction.**
[Parent listener setup](pkg/server/socket_listener.go) held `setupMu` across
unbounded `exec.Command("sudo", "-n", "chown", ...)` calls; `Stop` needs the
same lock. `-n` prevents password prompting, not arbitrary process stalls.
Ownership-restoration failure could log yet return successful startup;
several wrappers used `%v`. A deterministic cleanup regression reproduced
discarding a directory-removal error after listener close failed.
The scope is the self-managed/legacy path, not pre-bound listener startup.

**Implemented:** per-server [command/filesystem operations](pkg/server/socket_operations.go)
keep tests independent of privilege and host paths. Setup commands and
existing-socket probes observe Work cancellation and the request deadline.
`sudo -n` command output is capped at 8 KiB and pipe draining at a one-second
`WaitDelay`. Restoration/rollback use independent shutdown-bounded contexts,
not the cancelled setup context. Required restoration failure rejects startup;
failed setup is terminal for that Server. Cleanup closes/removes owned
resources, joins independent causes and retains failed ownership state so
`Stop` can retry setup rollback. Pre-existing directories are never removed.
Permission fallback uses the existing explicit sudo path: `rm -f` for the
socket and nonrecursive `rmdir` for an owned empty directory. No sudoers or
host-policy edits occur; refusal remains an error. Pre-bound startup is unchanged.

### Q4 / P2: Unix resolver-input diagnostics — closed in Phase 7

**Parent source path.** Unix `loadOSDNSServers` delegated to
the resolv.conf loader, which silently returned nil on open failure without
checking `scanner.Err()`. Unreadable and overlong/truncated input looked like
empty configuration; partial server lists could escape. Windows adapter discovery already reports
its native errors.

**Implemented:** [bounded reader/parser](pkg/dns/resolvconf.go) preserves
open/read/scan/size/close causes, rejects partial results and reports one
stage-only warning per failed load, without raw errors or file contents.
Valid empty input is not an error; nameserver order, comments and exact
deduplication remain unchanged. Usable OS servers win; a configured valid
fallback is used only when neither usable OS nor topology domain servers
exist. Loader injection tests failures and fallback selection without touching
the host resolver. Singleton publication, first-config-wins and Windows native
discovery remain unchanged.

### Q5 / P2: Timing and port fixtures — closed by Phase 8

- [Shutdown test](pkg/netutil/work_test.go): the 1ms second `Wait` assertion can
  race the completion goroutine after the worker is released. The first
  Phase 4 follow-up gate failed here; 50 isolated repetitions and the full
  rerun passed without a production change.
- [Daemon port helper](cmd/adbind/linux_runtime_test.go) binds TCP port zero,
  closes it and returns its number. The
  [process fixture](cmd/adbind/linux_process_test.go) later needs TCP and UDP.
  F7's first qualification run observed UDP `EADDRINUSE`.

**Implemented:** the shutdown test awaits actual completion before the second
`Wait`, retaining the intentional 1ms refusal assertion. An additional parent
regression exposes already-completed Work choosing a new expired timer;
`Wait` now returns completed work before allocating/selecting a timer.
No timeout is inflated.

The actual-daemon DNS/Kerberos matrix holds
[paired owned reservations](internal/nettest/listeners.go) through configuration
and releases them immediately before child startup. Tests require observed
binding; `EADDRINUSE` is an explicit handoff-collision failure, not a retry or
success. Other startup errors remain failures. The four real-daemon cases and
16-owner reservation pressure tests run in parallel. This is a narrow,
verified-startup strategy, not atomic descriptor transfer or ownership of a
released candidate. TCP-only helper candidates are explicitly documented as
such. Unrelated host processes can still win the handoff gap; that is reported,
not hidden by sleeps, timeout inflation or blanket test retries.
Parallel re-evaluation also exposed post-exit rebinding probes mistaking a
new global port owner for a daemon leak, including on disabled endpoints.
Cleanup now checks the exact reaped child's successful exit, which releases
its descriptors, rather than claiming continued ownership of global ports.

### Q6 / P2: Reproducible quality gates — closed by Phase 8

At reassessment formatting/vet passed, but `go mod tidy -diff` changed the direct/indirect
classification of `github.com/jcmturner/gofork` and `github.com/spf13/pflag`.
[Makefile](Makefile) and [check CI](.github/workflows/check.yml) did not enforce
gofmt/tidy cleanliness or configure golangci-lint/staticcheck.
Absence of a runner is not evidence that advanced lint is clean.

**Implemented:** correct only the two dependency classifications; no version
or checksum changes. `make quality` checks all maintained Go formatting,
whole-module tidy diff and pinned Staticcheck SA diagnostics read-only.
Missing/wrong-version tools fail; `make lint-tools` explicitly installs
`honnef.co/go/tools/cmd/staticcheck@v0.8.2` (2026.2.2), verified with Go 1.26.9
and its upstream Go 1.26 minimum. CI separates network preparation from the
offline gate and adds equivalent native Windows checks without removing
existing platform tests.

**Triage, 2026-10-14:** reviewed 34 Linux and 30 overlapping Windows diagnostics.
Removed ineffective assignments, strengthened unused test assertions and
replaced deprecated calls with verified equivalent APIs. Kerberos's renamed
option delegates to the identical setter; persistence error aliases retain
sentinel identity; ZIP timestamps retain archive/reproducibility tests.
Metrics still normalize labels rather than accepting caller-controlled method
cardinality. Three local directives preserve two intentional nil-context
refusal tests and legacy temporary-Accept compatibility; they are not a blanket
or temporary baseline. All selected SA diagnostics now pass; optional
style/simplification/unused checks are deliberately not enabled.
[Permanent controls](internal/qualitygate/quality_test.go) exercise clean
success, format drift/syntax errors, tidy drift, missing/stale tooling,
failed version-command status and analyzer failures,
including platform-excluded Go files and read-only behavior.

### Q7 / P2: Critical owner contracts — closed for the selected scope

At reassessment, the low-covered LDAP client had zero owner coverage for
several search, paging and trusted-domain public methods. Extracted
`domaininfo` and `domainsid` helpers showed 0% owner coverage despite their
LDAP facade callers. This did not mean no caller exercised them. Large owners such as
[LDAP client](pkg/ldapclient/ad_client.go) and
[packet decoder](cmd/strace-decode/packet_decode.go) still mix substantial
orchestration or protocol responsibilities.

**Implemented:** the [Phase 9 matrix](#phase-9--cover-critical-owners-before-further-extraction-q7)
maps production call sites to failure and valid controls. Public read wrappers
are exercised over actual protected loopback connections; direct helper
instrumentation no longer hides their coverage behind callers. Parent controls
reproduced error-cause loss and paging request mutation/cancellation failures.
Re-evaluation also found closed asynchronous searches yielding empty success,
password-bind cancellation becoming a transport error, and second-stage site
queries losing LDAP codes. These are corrected at their owning boundaries.

Trusted metadata orchestration is extracted with query/cleanup controls;
its one-shot owner closes exactly its own connection. SID expansion
rejects nil/ambiguous results, changed identities and malformed or foreign
memberships rather than emitting partial authorization data. Valid binary/text
SIDs, signed/unsigned group flags, deduplication and existing exclusion rules
have controls. No unused trust connector placeholder is implemented or deleted.
All selected owners pass 100 shuffled race repetitions and the complete
clean-export gate passes; the matrix explicitly retains live/platform
boundaries rather than claiming exhaustive LDAP or decoder coverage.

### Q8 / P2: Lookup cost and retired routing state lack capacity qualification

**Source-confirmed cost, not an established SLO failure:** a mapped cache hit
can perform up to three full object scans for attribute, numeric-ID and SID
consistency. Domain filtering occurs after the shared persisted-object scan.
There are no Domain lookup benchmarks; existing store benchmarks do not
measure this workload. These scans intentionally protect correctness.

**Reproduced retention:** [health invalidation](pkg/dcrouter/health.go) resets
but retains states after route removal; a synthetic 2,048-host attempt and
invalidation sequence leaves 2,048 health records and zero active entries.
This is a retention observation, not proof of production memory exhaustion.
Historical `ServiceHealth` and current-route `RouteHealth` have different
semantics; do not casually merge them.

**Remedy:** measure lookup/cardinality, mixed-domain, concurrency, cancellation,
refresh and topology-churn costs. Then implement only evidence-backed,
revision-fenced lookup acceleration and explicit retired-state ownership.
Pruning must reject stale completions, handle aliases/shared addresses and
preserve current-route readiness. Add bounded counters/benchmarks rather than
per-account labels or an arbitrary guessed cache size.

### Q9 / P2: Release CI omits generated Linux archives from delivery and provenance

[Makefile](Makefile) builds Linux amd64/arm64 ZIPs and lists them in
`SHA256SUMS`. [Release workflow](.github/workflows/release.yml) uploads raw
Linux amd64 binaries and Windows ZIPs, but neither uploads nor directly
attests the Linux ZIPs. Attesting the checksum file is not the same as
attesting each archive. This is a configuration mismatch; no hosted release
run was inspected.

**Remedy:** define the exact required per-platform deliverables once, wire
archive upload and provenance, and fail on any missing required artifact.
`if-no-files-found: error` does not prove every file in a multi-path set
exists. Test all expected archives, checksums, SBOMs and document manifests,
retaining reproducibility and credential exclusion.
This update fixes stale current-toolchain wording in the qualification guide;
historical benchmark toolchain provenance remains unchanged.

## New remediation roadmap

Phases 6-9 are **DONE**; Phases 10-11 remain **PENDING**. Numbering continues the
completed work rather than renaming it. Dependencies are technical
prerequisites, not permission to bundle unrelated owners into one large patch.

### Phase 6 — Close router synchronization gaps (Q1)

**DONE. Prerequisite:** none.

1. Add the failing concurrent DNS callback registration/publication test;
   inventory mutable callback/debug reads and the existing locked snapshots.
2. Apply one consistent synchronization contract; preserve out-of-lock,
   reentrant callback invocation and event ownership.
3. Add sibling callback/debug setter races and registration/unsubscribe
   controls. Do not introduce goroutine-per-event architecture changes here.

**Exit:** regressions fail on the parent and pass on the candidate; owner
suite/vet plus 100 focused shuffled race repetitions pass. Rerun the complete
unchanged maintained gate before declaring the phase complete.

**Verified:** nine permanent tests cover concurrent callback/debug setters,
registry creation, registration snapshots, per-listener pointer/address
isolation, reentrant add/removal/topology/health delivery, double unsubscribe,
duplicate-role suppression and restored debug inheritance. Parent runs fail
the race and ownership/policy assertions while compatibility controls pass.
The candidate passes 100 shuffled race repetitions, owner suite/vet, Windows
amd64 cross-builds and the complete unchanged clean-export gate in **902s**.

**Completion re-evaluation:** mutable callback/debug accesses are constructor
owned or synchronized; registered-router locks are not acquired while holding
the registry lock during debug propagation. Payload copying happens before
asynchronous delivery; removal/topology/health observers retain inline
out-of-lock semantics. No further Phase 6 findings remain in this review.
The first full attempt's Q5 fixture failure also reproduces on the unchanged
parent; its test and all gate seeds/counts/budgets remain unchanged. Q2-Q9 and
live qualification are not closed by this phase.

### Phase 7 — Make cancellation and cleanup truthful (Q2-Q4)

**DONE.** Parent: `d1dfff5`.

**Prerequisite:** none; implement these owner-local tasks separately.

1. **Domain:** reproduce cancelled cached UID success, then cover cached,
   timed, SID/DN, reverse and enumeration paths; propagate context without
   weakening authoritative uniqueness/revision checks.
2. **Server:** specify self-managed listener setup/rollback ownership; inject
   command seams; bound cancellation and restoration; preserve all causes.
3. **DNS:** extract only the OS-file reader/parser seam; surface read/scanner
   failure while preserving valid bootstrap and empty/fallback behavior.

**Exit:** deterministic pre/mid-work cancellation, deadline, command-stall,
restore-failure and scanner-failure tests pass. Assert `errors.Is`, no partial
success, bounded stop and no leaked owned resources. Run affected suites,
race/vet, relevant cross-builds and the complete maintained gate.
No host resolver changes or privileged commands are allowed for validation.

**Owner validation:** complete short suites and vet pass for domain,
LDAP-cache, persistence, server and DNS. Focused failures/controls pass 100
shuffled race repetitions; the final command/restore deadline fixture also
passes 100 repetitions with setup and restoration budgets isolated. Windows
amd64 portable owner tests and all commands cross-compile, as do the Linux
arm64 Unix server tests and commands. The complete unchanged clean-export
gate passes in **888s**, including both historical race seeds count2 and
random count3; automount's final pass takes **231.221s**. No gate scope,
seed, count, assertion or timeout was weakened.

**Re-evaluation:** deterministic tests cover pre-cancelled/deadline requests,
mid-scan and last-checkpoint cancellation, expired cursor entries, callbacks
outside transactions, explicit context overrides and occupied warm admission.
Fake-only socket tests cover partial directory creation, root/non-root
failures, stalled setup/restore, Stop cancellation, rollback retry, independent
causes and nonrecursive cleanup. A private local Unix socket checks probe-read
cancellation. Resolver tests exercise exact file/line bounds, read plus close
failures, no partial list, valid empty input and fallback selection.
All code, tests and build inputs match the passing clean export; updated
operator/canonical documentation passes packaging and link checks. No further
Phase 7 findings remain in this review.

**Limits:** context checks do not forcibly interrupt an OS filesystem call or
bbolt lock acquisition. External commands may fail after partial side effects;
uncertain ownership is retained and restoration failure is reported, not
claimed repaired. Each rollback/Stop attempt has its own shutdown budget;
`Stop` caches its cleanup result rather than retrying indefinitely. These are
offline contracts, not privileged host repair or live qualification. Phase 7
alone does not close Q5-Q9 or Phase 5's blocked/unqualified status.

### Phase 8 — Make quality gates reproducible (Q5-Q6)

**DONE, 2026-10-14.** Parent: `ef928c5`.

**Prerequisite:** none; stabilization may run before/alongside Phases 6-7.

1. Synchronize the shutdown fixture and replace unsafe port selection with
   owned/injected resources or a narrowly specified child-process handoff.
2. Apply the measured tidy metadata fix; enforce formatter and tidy-diff
   checks over the maintained scope without silently changing that scope.
3. Pin a verified Go-compatible lint tool and document installation versus
   offline execution. Triage initial findings by owner; commit real fixes in
   bounded tasks and make any temporary baseline explicit, scoped and dated.

**Exit:** affected fixture tests pass 100 shuffled race repetitions, including
parallel resource pressure; formatter/module drift intentionally fails its
check. Missing lint tooling fails visibly; CI runs the chosen checks.
No blanket lint suppression, flaky-test retry wrapper or weakened race budget.
Run the unchanged complete gate once after the combined gate changes.

**Validation:** affected owner suites, maintained vet, real Linux SA and
Windows-build-selection SA checks pass. Eight permanent quality controls pass
under shuffled race runs; a separate real-analyzer defect probe fails as
required. Final 100 fixture race repetitions pass, including four concurrent
actual-daemon cases and 16-way paired-reservation pressure; the daemon owner
takes **164.994s**. Windows portable regression tests and all commands
cross-compile. Complete clean-export `GOPROXY=off make check` passes in
**894s**, including the new quality checks and all existing resources, builds,
short tests, vet, both fixed race seeds count2 and random races count3.
Automount random count3 takes **232.505s**, within its unchanged 300s budget.
The original resource/build/test/vet/race/shuffle recipes are byte-for-byte
unchanged. Native Windows execution remains a CI boundary, not a local claim.

Re-evaluation caught two candidate issues before the full gate: matching
version output had concealed a nonzero version-command exit, and global
post-exit rebind probes confused other owners with child descriptor leaks.
Both have explicit permanent controls/ownership assertions and were corrected,
not hidden by rerunning a failed test unchanged.

**Re-evaluation boundaries:** no module version/checksum changes, blanket lint
exclusions, automatic gate installation, native Windows test removal or
changes to historical seeds/counts/budgets. Only the SA bug-finding family is
enabled; reviewed intentional compatibility directives remain line-local.
Child-process startup is verified and collision-classified, not represented
as atomic socket transfer. No further Phase 8 findings remain after these
controls and the complete gate. Phase 8 alone does not close Q7-Q9 or live
Phase 5 qualification.

### Phase 9 — Cover critical owners before further extraction (Q7)

**DONE.** Parent: `7573fd9`.

**Prerequisite:** Phases 6-7 for changed contracts; Phase 8 for baseline gates.

1. Inventory public LDAP search/paging/trust operations and direct helper
   call sites; list each reachable success, malformed-result, cancellation,
   transport/protection and cleanup branch with its current test.
2. Fill high-impact gaps one owner at a time using existing transport/fake
   seams; instrument helpers directly where caller tests hide attribution.
3. Extract only proven coherent responsibilities, for example trusted-session
   orchestration or a decoder family; retain package/API/wire compatibility.

**Exit:** every selected contract has an explicit failure and valid control;
new branches are covered or have a documented platform/live boundary.
Compare matching-source coverage, preserve goldens and run relevant races,
vet and native/cross-build checks. File size or percentage alone is not exit
evidence. Do not implement unused trust placeholders without a separate need.

**Selected contract/call-site matrix:** direct `Domain` metadata/scanner,
enumeration and winbind operations use the LDAP facade; the facade delegates
to the helper owners below. `Domain.authenticateLDAPOnce` remains the
no-password-replay/borrower-retirement owner.

| Contract and live caller | Permanent failure and valid evidence | Boundary |
|---|---|---|
| 26 facade reads: raw/paged searches, user/group lookup/listing, metadata, SID/name/numeric mapping and membership; `Domain` query/enumeration/winbind callers | [Read matrix](pkg/ldapclient/read_contracts_test.go): valid payloads, pre-cancel with no wire search, LDAP busy, reuse after scoped failure and closed-session refusal | Anonymous-root override is only a protected read fixture, not positive machine authority |
| Paged enumeration and `SearchWithPaging` | [Query controls](pkg/ldapquery/paging_test.go): immutable caller request, retained critical controls, owned cookies, concurrent reuse, nil/malformed results/controls, cancellation and second-page failure; [wire controls](pkg/ldapclient/paging_contracts_test.go) reject partial pages and retain shared-session usability | Missing optional response paging control still terminates normally; no new cursor protocol |
| `AuthenticateUserContext`; Domain/PAM authentication | [Public authentication](pkg/ldapclient/auth_contracts_test.go): exact password and unique DN without POSIX attributes, credential versus busy/trust failures, missing/ambiguous DN, cancellation at lookup/dial/bind, retained dialer, no replay/shared close | Existing [Domain lease controls](pkg/domain/auth_failure_test.go) retain retirement/health behavior |
| RootDSE, NetBIOS, GUID, forest; Domain metadata/scanner and site queries | [Metadata owner](pkg/domaininfo/info_test.go): request base/scope/attributes/filter escaping, binary GUID shape, override, transport causes, nil/empty/duplicate entries, missing/multi-valued fields and parsed DN conversion | Decoded directory data; not exhaustive third-party BER-decoder certification |
| Domain/computer SID; Domain metadata and winbind | [SID owner](pkg/domainsid/domainsid_test.go): binary SID result, exact scope/filter, missing configuration/hostname, transport cause and malformed/ambiguous results | Preserve binary directory-SID semantics |
| Trust listing; Domain/winbind trust enumeration | [Trust owner](pkg/trustdomain/domain_test.go): valid/empty lists, flags/type/state, ignored nameless records and legacy malformed-number defaults; transport/nil-entry failure returns no partial list | Unused connector methods remain explicit refusals, not a second trust implementation |
| Token/alias/name lookup; Domain winbind expansion | [SID contracts](pkg/sidlookup/contracts_test.go) plus existing membership tests: errors retain causes; unique identities, matching token DN/SID, complete binary/text membership and deduplication; malformed/foreign aliases refuse; both group-flag representations work | Invalid directory identities now fail closed intentionally; no POSIX-policy relaxation |
| Trusted GUID/sites; Domain metadata scanner | [Owned session controls](pkg/ldapclient/trusted_session_test.go): successful/failed/cancelled reads close only the owned session; second-stage LDAP errors, routed DC, inherited dialer, cancellation/deadline and preconditions | Actual cross-realm GSSAPI establishment and DNS/role-add integration remain consenting-lab boundaries; query ownership is exercised directly, not through fake GSSAPI success |
| Site/configuration partition used by trusted reads | [Site owner](pkg/sitequery/sitequery_test.go): exact request shape, valid/empty results, missing/ambiguous context, nil entries and first/second-stage error causes | CLDAP/subnet detection algorithms are unchanged |
| Closed or invalid asynchronous searches | [Utility controls](pkg/ldaputil/context_test.go): real closed `ldap.Conn` refuses normal/bounded searches; nil request never reaches transport | Final connection-state selection is conservative; shared reads never claim a reusable closed session |
| Public socket cleanup and decoder output | Existing [socket rollback controls](pkg/server/socket_setup_test.go) and decoder suite/goldens retained; affected callers pass | Phase 7 owns socket cleanup; no unrelated decoder extraction |

**Re-evaluation:** direct metadata, domain-SID and trust owners reach **100%**
statement coverage; selected paging and site/subnet-list methods also reach
**100%**. This does not imply every LDAP client, site-detection, decoder or
Kerberos branch is covered. Old/new coverage uses identical denominators,
not stale profiles mapped onto extracted source. No dependency, wire/golden,
format/lint configuration or maintained race-budget change is required.
All eight selected owners pass 100 shuffled race repetitions; the complete
clean-export gate passes in **882s**, retaining all seeds, counts and budgets.
Re-evaluation additionally reproduced uppercase attribute names silently
dropping memberships and ambiguous DN fallback selecting a query target.
Membership, trust and site projections now honor LDAP's case-insensitive
attribute names; fallback DN selection requires one value before any follow-up
search. Valid controls cover both naming cases and retain ordinary exclusions.
Directory-contract fixtures use scoped synthetic host-CA inputs: a 100-repeat
run exposed excessive repeated host-store parsing, not a blocked LDAP operation.
Real TLS verification and the untrusted-CA negative control remain; trust-store
discovery retains its own owner tests. The original seed passes count3 in
**22.456s**, and all eight owners pass 100 shuffled races (LDAP client
**676.211s**) without changing timeouts, counts or production trust policy.

### Phase 10 — Establish and enforce capacity ownership (Q8)

**Prerequisite:** Phase 7 cancellation; Phase 9 tests for any refactored owner.

1. Benchmark Domain name/UID/GID/SID, negative and ambiguous lookups at 1K,
   10K and 100K objects, including multiple domains, cold/warm states and
   concurrent refresh. Record latency distribution, throughput, allocation,
   CPU, disk and cancellation cost with hardware/toolchain provenance.
2. Add endpoint-churn tests and retained-state measurements. Define retirement
   and alias ownership; prune or bound obsolete health state without accepting
   old generation results or changing active readiness.
3. If lookup cost warrants it, implement revision-fenced validated candidate
   acceleration. Retain authoritative duplicate/reverse checks and compare
   before/after under identical fixtures; otherwise record why no optimization
   is justified.

**Exit:** repeatable owner benchmarks, explicit capacity assumptions and
retention invariants; no stale/ambiguous answer under concurrent mutation.
Choose performance thresholds from measurements and documented workload
requirements, not invented production SLOs. Component success still does not
qualify a daemon soak or deployment.

### Phase 11 — Align delivery and maintained evidence (Q9)

**Prerequisite:** none for artifact correction; use Phase 8 checks where useful.

1. Reconcile Linux amd64/arm64 and Windows ZIP output, upload and provenance
   subjects with the documented release contract.
2. Add negative checks for each individually missing artifact, checksum/SBOM
   linkage, canonical release documents and reproducible archive bytes.
3. Add bounded documentation/link and toolchain-consistency checks where
   existing tests support them. Keep historical measurements clearly labeled;
   archive detailed run narratives in Git, not new planning documents.

**Exit:** exact required output shapes are tested locally; hosted workflow
evidence is recorded only when actually run. No partial artifact set is
reported as a complete release. Keep F6/Phase 5 explicitly unqualified until
its separate authorized live gates pass.

## Execution contract for an LLM

```text
Task: one phase task, finding Qx, one owner and observable contract.
Inspect: current implementation, call sites, tests and prior helpers.
Reproduce: smallest failing test or measured baseline before changing behavior.
Preserve: wire/API compatibility, secure failures, generations, privacy,
          privilege boundaries and unrelated worktree changes.
Implement: smallest complete fix; no speculative abstraction or bulk rewrite.
Validate: focused regression, owner suite, relevant race/vet/build/lint gates.
Re-evaluate: inspect sibling surfaces and the exact phase exit criteria.
Report: commands/results, changed behavior, remaining gaps and blocked gates.
Finish: update this canonical status only with evidence; commit when requested.
```

Never deploy, join a domain, change host DNS/Kerberos/SSH/service policy, mutate
AD or access a production service merely to validate a refactoring. Missing
authorization or unavailable native/live evidence is a blocker to that gate,
not permission to substitute success-shaped offline results.

## Maintained documentation map

- [README.md](README.md): overview, configuration and build/release entry points.
- [DEPLOYMENT_GUIDE.md](DEPLOYMENT_GUIDE.md): operator procedures and boundaries.
- [LOGGING.md](LOGGING.md), [LOGGING_QUICK_REFERENCE.md](LOGGING_QUICK_REFERENCE.md):
  logging behavior, privacy and limits.
- [PROTOCOL_COMMANDS.md](PROTOCOL_COMMANDS.md),
  [DSGETDCNAME_PROTOCOL.md](DSGETDCNAME_PROTOCOL.md): wire references.
- [DNSDIAG.md](DNSDIAG.md): diagnostic usage.
- [R6_DOCKER_QUALIFICATION.md](R6_DOCKER_QUALIFICATION.md),
  [R8_QUALIFICATION.md](R8_QUALIFICATION.md): current qualification records.

Keep implementation rationale and open remediation here; keep operational
instructions and protocol detail in their maintained guides.
