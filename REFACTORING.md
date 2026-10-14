# Consolidated Code Review and Refactoring Plan

Reassessed 2026-10-14 at `0dc199e`; Phase 6 subsequently implemented and
verified against that parent. This is the canonical implementation summary,
quality assessment and remediation roadmap. Detailed execution narratives
remain in Git history. Phase 6 is **DONE**; Phases 7-11 remain **PENDING**.

## Executive summary

adbind has credible package ownership, extensive offline failure tests and
substantially better identity, persistence and lifecycle contracts than the
original review baseline. A wholesale redesign is not justified. However,
completion of the previous phases did not establish that every owner is
race-free, cancellable, scalable or release-qualified.

**Phase 6 closes the router synchronization finding:** callback/debug reads
are synchronized, global debug propagation snapshots the registry, and
callbacks receive independent owned DC snapshots. Permanent regressions
reproduce the parent defects and pass on the candidate. The next priority is
the pre-cancelled cached identity request that returns success, followed by
self-managed socket startup's unbounded subprocess and incomplete rollback
paths. Aggregate coverage and a green gate are not completeness proofs.

| Dimension | Current assessment | Next improvement |
|---|---|---|
| Correctness | POSIX mapping, revision fences, malformed-SRV handling, D-Bus decoding and Q1 router synchronization are improved; cache cancellation remains open | Phase 7 / Q2 |
| Maintainability | Major responsibilities already have owners; residual large LDAP, decoder, router and platform files are not by themselves defects | Test behavior first; extract only cohesive responsibilities |
| Error handling | Authoritative persistence failures are explicit; socket rollback and Unix DNS-bootstrap diagnostics remain inconsistent | Q3-Q4 bounded cleanup and preserved causes |
| Tests | Reassessment coverage was 60.33%; Phase 6 router owner coverage rises from 59.2% to 68.0%; important owner gaps and two observed fixture flakes remain | Q5 and Q7 deterministic, failure-oriented tests |
| Scalability | Store iteration is paged, but mapped cache hits perform repeated full scans; retired health history is retained | Q8 workload measurements and bounded ownership |
| Debuggability | Fixed-cardinality persistence diagnostics and service-health generations are useful; some bootstrap failures disappear | Observable error/fallback contracts, without sensitive or unbounded labels |
| Go practices | Formatting and vet pass; tidy metadata drifts; no configured staticcheck/golangci-lint gate | Q6 a pinned, Go-compatible, staged quality gate |
| Documentation/release | Canonical guides exist; this update removes repeated history and corrects toolchain wording; Linux ZIP delivery is incomplete in CI configuration | Q9 exact artifact/attestation contract |

**Next:** Phase 7 cancellation, cleanup and diagnostics; then Phase 8
deterministic gates, Phase 9 targeted coverage, Phase 10 measured capacity and
Phase 11 delivery consistency. Phase 5 live qualification remains separately
**BLOCKED / UNQUALIFIED**.

## Review scope and evidence

The reassessment inventories the entire maintained tree and examines selected
production paths, call sites, tests, coverage, CI, packaging and documentation.
It is not an inspection of every function, a security audit, or live
certification. No credentials, AD targets, privileged repair or host-service
changes were used. Temporary reassessment probes were removed after execution;
their source and logs remain local artifacts. Phase 6 adds permanent router
regressions and compatibility controls.

- Reassessment inventory (`0dc199e`): 706 tracked Go files overall; 702 in
  `pkg/`, `cmd/`, `internal/`, including
  344 test files and 358 production files; approximately 140K maintained Go
  lines including tests. The maintained Linux selection contains 61 packages.
- Four root scratch programs are intentionally outside the maintained scope.
  Do not substitute `go test ./...` without first resolving that distinction.
- Selected toolchain: Go 1.26.9; module minimum: Go 1.26.0.

| Evidence | Result and limitation |
|---|---|
| Reassessment `go test -short -coverprofile=... ./pkg/... ./cmd/... ./internal/...` with pinned toolchain and `GOPROXY=off` | Pass at `0dc199e`; owner-local statement coverage **22,048 / 36,547 = 60.33%**; not a post-Phase-6 aggregate |
| Fresh maintained `go vet` | Pass; not a staticcheck/golangci-lint result |
| Maintained `gofmt -l` inventory | Zero offenders |
| Fresh `go mod tidy -diff` | Nonempty: `gofork` and `pflag` need direct rather than indirect classification; no version/checksum change in that delta |
| Lint tooling inventory | No existing lint configuration/target or available golangci-lint/staticcheck executable; advanced lint was **not run** |
| Parent callback/debug regressions, `-race` | **Fail** on `0dc199e`: DNS callback access, router debug reads and global registry iteration race |
| Phase 6 focused regressions and controls | **Pass**, nine tests repeated 100 times with race detection and random shuffle in **18.396s**; owner suite/vet pass, coverage **68.0%** |
| Phase 6 Windows amd64 | Router test binary and all maintained commands cross-compile; no native execution |
| Targeted cancelled cached UID lookup | **Fails** cancellation assertion: a valid user and nil error are returned after cancellation |
| Synthetic health retirement probe | 2,048 attempted/inactivated hosts leave 2,048 health states with zero active router entries; capacity impact not measured |
| Phase 6 complete clean-export `GOPROXY=off make check` | **Pass, 902s**: builds, resources, short tests, vet, both fixed race seeds twice and random races three times; automount random count3 **245.326s**, unchanged budgets |
| First Phase 6 gate attempt | Failed at unchanged Q5 `TestWorkReportsShutdownTimeout`; the same 1ms second-wait failure reproduced in 200 repetitions on the unchanged parent; separate logs retained, no test weakening |
| Existing hosted CI configuration | Linux gate/advisory checks and native Windows 2022/2025 build/test/race jobs exist; their execution results were not inspected here |
| Live AD, native platform certification, daemon load/24h soak | Not performed; offline analyzer output remains explicitly unqualified |

Representative reassessment owner coverage, with the scoped Phase 6 update:

| Owner | Statements covered |
|---|---:|
| `pkg/ldapclient` | 25.4% |
| `pkg/dcrouter` | 59.2% baseline; 68.0% Phase 6 |
| `pkg/domain` | 50.9% |
| `pkg/dns` | 48.9% |
| `pkg/server` | 41.8% |
| `cmd/adbind` | 41.5% |
| `cmd/strace-decode` | 41.2% |
| `pkg/persist` | 69.4% |
| `pkg/ldapcache` | 77.4% |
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
  See the retained [Phase 2 policy](#phase-2--correct-identity-mapping-f1).
- **Persistence:** authoritative scans reject corruption and discard partial
  answers. Valid memory/live results survive optional durability failures;
  fixed-cardinality warnings/counters expose degradation. Failed refreshes do
  not advance authoritative checkpoints.
- **Lifecycle:** use generation-fenced replacement and client leases; do not
  replay authentication against another DC. Per-service health is distinct
  from discovery and from live readiness. Router callbacks are snapshotted
  under lock and invoked outside it with owned payloads; unsubscribe does not
  cancel already captured events. Existing deadlines and bounded owners are
  valuable, but Q2-Q3 show that this contract is not universal.
- **DNS:** publish the fully constructed singleton under synchronization;
  construction and provider callbacks stay outside the publication lock.
  Initialization is first-config-wins; optional capability probes must tolerate
  the resolver not yet being initialized.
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
| Phase 6 / Q1 | This change | Synchronized router callbacks/debug, owned notification snapshots and safe global debug propagation |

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

### Q2 / P1: Cached identity work ignores request cancellation

**Reproduced:** `d.WithContext(cancelled).GetUserByUID(1001)` returns the seeded
valid cached user and nil error. [Cached identity scans](pkg/domain/identity.go)
and `Domain.iterateCachedObjects` do not consult the request context.
`ldapcache.IterateObjectRecordsFromStore` traverses persisted object records;
paging bounds transaction batches, not total request work.

**Remedy:** propagate cancellation through the relevant cached/timed/reverse
and enumeration surfaces, checking before work and between bounded units.
Preserve exact `context.Canceled`/`DeadlineExceeded` causes, no partial payload,
duplicate detection and revision fencing. Test pre-cancelled and mid-scan
requests with deterministic synchronization; never trade identity validation
for fast cancellation or optimize the scans without measurement.

### Q3 / P1: Self-managed Unix socket setup can outlive shutdown and hide rollback failure

**Source-confirmed risk, not a live-host reproduction.**
[Listener setup](pkg/server/socket_listener.go) holds `setupMu` across
unbounded `exec.Command("sudo", "-n", "chown", ...)` calls; `Stop` needs the
same lock. `-n` prevents password prompting, not arbitrary process stalls.
Ownership-restoration failure logs but can still return successful startup;
several wrappers use `%v` and cleanup can discard subsequent errors.
The scope is the self-managed/legacy path, not pre-bound listener startup.

**Remedy:** inject a narrow command/filesystem seam, bound command execution
and rollback independently, preserve `%w` causes and join independent cleanup
errors. Do not report successful setup after a required restoration fails.
Specify failure ownership before changing it; preserve explicit privilege
boundaries. Validate with nonprivileged fakes, never real sudo or host repair.

### Q4 / P2: Unix OS-DNS bootstrap loses configuration-read failures

**Active source path.** Unix `loadOSDNSServers` delegates to
[the resolv.conf loader](pkg/dns/resolver_bootstrap.go), which silently returns
nil on open failure and does not check `scanner.Err()`. An unreadable file or
overlong/truncated scan is indistinguishable from empty configuration, and
partial server lists can escape. Windows adapter discovery already reports
its native errors.

**Remedy:** use a reader/parser seam with explicit errors and bounded,
non-sensitive bootstrap diagnostics. Preserve deliberate fallback semantics,
but distinguish unavailable/invalid input from a valid empty server set.
Test open/read/scanner failures, valid comments/deduplication and fallback
selection without modifying the host resolver file. Do not reopen the fixed
singleton publication design or add another global resolver.

### Q5 / P2: Test fixtures have observed timing and port-ownership flakes

- [Shutdown test](pkg/netutil/work_test.go): the 1ms second `Wait` assertion can
  race the completion goroutine after the worker is released. The first
  Phase 4 follow-up gate failed here; 50 isolated repetitions and the full
  rerun passed without a production change.
- [Daemon port helper](cmd/adbind/linux_runtime_test.go) binds TCP port zero,
  closes it and returns its number. The
  [process fixture](cmd/adbind/linux_process_test.go) later needs TCP and UDP.
  F7's first qualification run observed UDP `EADDRINUSE`.

**Remedy:** explicitly synchronize completion while retaining the intentional
bounded shutdown-refusal assertion. Reuse
[paired owned listeners](internal/nettest/listeners.go) where listener
injection is supported; child-process fixtures need a truthful handoff or
narrowly classified reservation/startup strategy. Closing a reservation and
hoping is not ownership. No blanket retries, sleeps or timeout inflation.

### Q6 / P2: Quality gates do not enforce formatting, module or advanced lint drift

Fresh formatting/vet pass, but `go mod tidy -diff` changes the direct/indirect
classification of `github.com/jcmturner/gofork` and `github.com/spf13/pflag`.
[Makefile](Makefile) and [check CI](.github/workflows/check.yml) do not enforce
gofmt/tidy cleanliness or configure golangci-lint/staticcheck.
Absence of a runner is not evidence that advanced lint is clean.

**Remedy:** correct only the measured module metadata, add deterministic
format/tidy checks, and select a pinned linter release verified to support
Go 1.26. Start with high-signal checks and explicit owner triage, not an
unreviewed bulk autofix or blanket exclusions. Keep network installation
explicitly separate from the offline gate; report missing prerequisites
rather than silently skipping lint. Preserve native Windows coverage.

### Q7 / P2: Critical owner contracts still lack direct failure-path evidence

The low-covered LDAP client includes zero owner coverage for several search,
paging and trusted-domain public methods. Extracted `domaininfo` and
`domainsid` helpers show 0% in this run; they are used by the LDAP facade.
This does not mean no caller exercises them. Large owners such as
[LDAP client](pkg/ldapclient/ad_client.go) and
[packet decoder](cmd/strace-decode/packet_decode.go) still mix substantial
orchestration or protocol responsibilities.

**Remedy:** map live call sites and reachable failure branches before adding
tests or deleting apparent legacy helpers. Prioritize authenticated search,
paging cancellation, trusted-session close/retirement, malformed directory
results and public socket cleanup. Use fake transports/servers and output
contracts. Extract cohesive code only after tests establish its behavior.
Require a branch/contract matrix, not a repository-wide percentage target.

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

Phase 6 is **DONE**; Phases 7-11 remain **PENDING**. Numbering continues the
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

### Phase 8 — Make quality gates reproducible (Q5-Q6)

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

### Phase 9 — Cover critical owners before further extraction (Q7)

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
