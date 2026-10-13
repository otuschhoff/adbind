# Consolidated Code Review and Refactoring Plan

Original review: 2026-10-13 at `b9b644a`. Phase 1 verified 2026-10-13 against
the `4a3013c` consolidation plus the changes described below. This is the
single design summary, current quality review, and active remediation plan.
It supersedes the former phase reports, overlapping specifications, and draft
roadmaps; update this document when a phase changes status.

## Executive summary

adbind has grown into a multi-platform identity and directory service. Its
current package structure separates most major owners, and it has strong
offline tests for protocol behavior, lifecycle boundaries, cache freshness,
automount ownership, and configuration. The remaining work is not another
large package-extraction exercise. The identity-mapping gap has been
implemented with an explicit provisioned-ID policy; the remaining work is to
surface persistence failures and complete focused coverage and live capacity
qualification.

**Phase 1 is complete:** the full `GOPROXY=off make check` passes from an
isolated clean candidate export. Automount retains every fault/boundary test,
both fixed seeds twice, and random shuffle three times, with a measured
300-second package budget. Other packages keep 120 seconds. The consolidation's
missing-release-document regression is also repaired. Offline success does not
establish live AD interoperability, target-OS qualification, or production
capacity.

**Phase 2 is complete:** the final clean-export offline gate passed in 13m38s.
Maintainers selected explicit POSIX attributes and the range 1–4294967294,
not a replacement RID allocation algorithm. Missing and ambiguous mappings
now fail instead of inventing IDs. **Next:** Phase 3 makes cache/index
failures observable, followed by focused coverage and authorized
platform/capacity qualification. The separate pre-existing D-Bus decoder
panic discovered during qualification remains tracked as F7, not an unresolved
identity-mapping change. Split large files only where a bounded behavior change
and existing tests justify it.

## Review scope and evidence

The original review selectively inspected production paths, existing tests,
build/test configuration, and the documentation being consolidated; it did not
examine every function or establish a comprehensive audit. Its code inventory
was 657 Go files (319 test files), about 136K Go lines, and 64 packages.
Phase 1 validates all 61 packages selected by the maintained
`./pkg/... ./cmd/... ./internal/...` gate; root scratch and live-test packages
are outside that gate.

| Check | Result |
|---|---|
| Phase 1 clean candidate `GOPROXY=off make check` | **Pass**, 13m32s: resources, command builds, short tests, vet, both fixed seeds twice and random race/shuffle three times |
| Phase 2 final clean candidate `GOPROXY=off make check` | **Pass**, 13m38s, same complete matrix; first attempt hit the independently reproduced, unchanged D-Bus dependency panic tracked as F7 |
| Phase 2 identity regressions | Nine affected packages pass repeated fixed/random race runs; numeric fuzzing passes 162,589 executions in 5s |
| Phase 2 Windows amd64 | All nine affected test packages and maintained commands cross-compile; no native execution |
| Consolidated Linux/Windows document collection and archive regressions | Pass; 16 targeted tests, plus full gate |
| Additional two-CPU automount random race run | Pass; three repetitions in 208.1s, 333 top-level completions |
| Windows amd64 release-package tests | Cross-compile pass; native Windows execution not performed |
| Original short-test aggregate statement coverage | 56.6%; historical baseline, not remeasured in Phase 1 |
| Live AD, full-daemon soak, hosted CI, independent vulnerability scan | Not run in this review |

Coverage is a prioritization signal, not a completeness claim. In the same
short-test coverage run, representative results were: `ldapclient` 20.4%,
`dcrouter` 35.5%, `domain` 41.8%, `server` 40.0%, `cmd/adbind` 40.2%,
`persist` 53.7%, and `automount` 82.6%. Several small/platform-specific
packages had no direct tests. Cross-package execution is not attributed to a
package unless its code is instrumented with that package's tests.

Phase 2's scoped repeated race/coverage run measured `ldapattr` 90.4%,
`sidmapper` 84.2%, `ldapquery` 85.4%, `domain` 46.0% and `handlers` 65.3%.
Every function in the new shared identity contract has 100% statement
coverage in its owner tests. This is not a new repository-wide coverage figure
or proof of live compatibility.

This is a source-quality and offline validation review, not a penetration
test, dependency audit, or live compatibility certification.

## As-built structure and decisions

```text
cmd/adbind           configuration, platform startup, signals and host policy
  pkg/domain         per-domain lifecycle, query routing and refresh ownership
    pkg/dcrouter     discovered topology and per-service DC health
    pkg/dns          DNS protocol, resolver and bounded answer caches
    pkg/krb5         Kerberos proxy, credential leases and ticket metadata
    pkg/ldapclient   authenticated LDAP transport and directory operations
    pkg/ldapcache    scoped objects, indexes, freshness and refresh state
    pkg/persist      bbolt-backed durable state
pkg/handlers         winbind request dispatch and response construction
pkg/protocol/server  wire framing, socket lifecycle, limits and shutdown
pkg/automount        snapshot -> compile -> render -> publish -> reconcile
pkg/proxylisteners   independent Linux/Windows DNS, Kerberos and LDAP owners
pkg/ldapproxy        inbound LDAP policy, authorization and query execution
```

Keep ownership at these existing boundaries. Prefer narrow interfaces and
generation-fenced replacement over additional service layers or broad shared
models. Important implemented contracts:

- **Directory/DNS/Kerberos:** requests have bounded work and deadlines;
  service health is independent per DC/service; failed refreshes do not advance
  durable checkpoints; DNS response authority and TTLs are preserved; caches
  and leased Kerberos clients are bounded.
- **POSIX identity:** `ldapattr` owns parsing and typed mapping errors;
  `sidmapper` owns scoped forward/reverse directory checks. Production and
  legacy LDAP clients share that contract. Domain cache indexes are hints,
  not uniqueness authority; fresh scoped records are checked before returning
  IDs. Unix enumeration is distinct from name-only AD inventory, and bind-DN
  discovery does not require POSIX eligibility.
- **Linux automount (AM00-AM06):** one explicitly selected AD subtree feeds a
  deterministic systemd-unit generation. Unsupported map semantics fail
  closed. Root authority is explicit; no helper silently elevates privileges.
  Publication is owned and recoverable; uncertain/incomplete snapshots retain
  working units; daemon shutdown does not remove them or stop mounts. AM07
  live deployment/reboot/platform qualification remains open.
- **Linux proxy and join:** winbind stays enabled by default; the LDAP proxy is
  independently opt-in. Foreground and systemd use the shared engine, protected
  credential generations, bounded shutdown and truthful readiness. Joining AD
  and changing host integration remain explicit administrative actions.
  Offline L01-L10 implementation is not live L03-L12 qualification.
- **Windows (W00-W16):** foreground and SCM execution share the proxy engine;
  endpoints recover independently; service/resource ownership is transactional
  and uses an explicitly provisioned least-privilege identity. W17 target-OS
  release certification is still a separate gate.
- **Wire compatibility:** protocol framing and command behavior are covered by
  the maintained [protocol reference](PROTOCOL_COMMANDS.md). Keep golden and
  fuzz tests as the compatibility contract; do not infer AD semantics from
  trace-specific accommodations.

## Findings

Priorities describe remediation order, not a formal vulnerability score.

### F1 / P1: SID-to-UID/GID fallback returns a constant — RESOLVED

At the original baseline, RID fallback helpers returned `10000` regardless
of SID, while unchecked `fmt.Sscanf` paths could turn malformed attributes
into zero-valued success. The initial Phase 2 regression run reproduced 15
failures covering fabricated IDs, prefix parsing, ambiguity and lost errors.

**Implemented in Phase 2:** removed the fallback functions and duplicated
unchecked implementations; require explicit, single-valued POSIX attributes
with typed missing/invalid/ambiguous/not-found failures. Both numeric and SID
lookups reject duplicate or noninvertible mappings. Cache normalization
preserves repeated identity attributes rather than concealing ambiguity.
See [Phase 2](#phase-2--correct-identity-mapping-f1) for policy, verification
and limitations.

### F2 / P1: Automount race repetition exceeds the package timeout — RESOLVED

At the original baseline, `make check` failed in the fixed-seed race stage
after the normal tests, build, and vet passed. The Makefile ran
`-count=2 -timeout=120s`; one full `pkg/automount` race pass took 74.5 seconds,
so repeating the package suite exceeded its deadline. The timeout happened while
[`TestRendererExactPairLimitAndEmptyGeneration`](pkg/automount/render_bounds_linux_test.go)
was active. That test alone passes under `-race` in 4.0 seconds; the stack is
not evidence that `compilationSeal` or the renderer hangs.

**Resolved in Phase 1:** JSON timing identifies the persistence recovery matrix,
not the renderer, as the largest contributor. The race recipes now give only
automount 300 seconds; every seed, repetition, boundary and cancellation
assertion is preserved. Full clean-export and two-CPU checks pass. The Linux
CI job has 30 minutes overall; hosted CI execution remains unverified.

### F3 / P2: Persistence failures are silently discarded

[`pkg/dns/persistent_cache.go`](pkg/dns/persistent_cache.go) drops errors from
cache writes, deletes, and hydration. The memory cache can continue serving
requests while persistent state silently becomes stale or unavailable.
[`pkg/domain/index.go`](pkg/domain/index.go) similarly ignores some index and
object iteration errors; these can make cached enumeration incomplete without
an operational signal.

**Remediation:** preserve cache-as-best-effort behavior for foreground
lookups, but expose bounded structured warnings/counters for persistence
failures. Where a failed index/object scan affects the result, propagate a
typed error or explicitly mark the result incomplete. Add closed-store,
corrupt-record, failed-write and failed-iteration tests.

### F4 / P2: Test coverage is concentrated away from several core owners

Aggregate short-test coverage is 56.6%, while LDAP client, DC routing, domain
orchestration, socket server, and daemon entry points are notably lower. A
passing test suite alone does not validate timeout, cache, failover, reload,
and partial-start behavior across these owners.

**Remediation:** prioritize deterministic failure-path tests for the low
coverage paths that affect identity correctness and availability. Measure
package-local coverage for changed owners; do not introduce a blanket
percentage threshold or count consumer execution as owner coverage.

### F5 / P2: Some files remain costly to review and modify

The extracted package layout is useful, but several files still combine broad
responsibilities. At the original review: `cmd/strace-decode/main.go` (5,128 lines),
`pkg/dns/resolver.go` (1,622), `pkg/domain/index.go` (1,409),
`pkg/domain/winbind.go` (1,381), and `pkg/server/socket_server.go` (1,343).
Size alone is not a defect; it increases review and regression risk when
parsing, policy, state mutation, and serialization are mixed.

**Remediation:** split only after mapping the file's responsibilities and
pinning behavior with current golden/table tests. Keep each change within one
owner, preserve package APIs, and avoid introducing layers solely to reduce
line counts. Inventory remaining literal policy values and either name and
document them or expose only those that operators genuinely need to tune.

### F6 / P1: Offline checks do not close release qualification

Live AD interoperability, Windows target-OS certification, automount
deployment/reboot behavior, and full-daemon load/soak evidence remain distinct
gates. Component tests, cross-builds, or clean packaging do not establish
those behaviors. In particular, never bypass certificate verification to
complete cross-realm testing.

**Remediation:** retain qualification as explicit, authorized lab work with
sanitized evidence, target/toolchain and policy details, rollback steps, and
measured load/resource limits. Track open gates in the current
[R8 qualification record](R8_QUALIFICATION.md) and deployment docs; do not
mark live/platform qualification complete based on offline tests alone.

### F7 / P1: Existing D-Bus decoder can panic on connection closure — OPEN

Phase 2's first full gate reached random automount testing, then panicked
inside the unchanged `github.com/godbus/dbus/v5` v5.0.4 dependency:
`DecodeMessage` calls header-padding alignment outside its decoder recovery
boundary. A closed reader at that point panics instead of returning an error.
The observed random seed was `1791925262648223780`; this was not a timeout
or an identity-mapping failure.

The committed Phase 1 baseline passed that seed three times in 218.4s and
passed 20 focused wire repetitions. A deterministic synthetic padding reader
then reproduced the same closed-connection panic against its unchanged
dependency, without executing identity code or contacting a bus. A separate
200-repetition stress attempt exceeded its aggregate 120s deadline and is
not evidence of a hang or another defect.

**Remediation:** separately qualify an approved dependency update or narrow
upstream padding-read fix, preserving error propagation. Retain a deterministic
closed-padding regression and the complete race matrix; do not hide the panic
with broad recovery, sleeps, skips or weaker gate budgets. This pre-existing
dependency issue is outside Phase 2's identity-mapping scope.

## Phased remediation plan

Each numbered item is sized for one focused implementation task. Before
editing, inspect the current implementation and neighboring tests; add a
regression first; run that test and package gates; update this document only
with observed evidence.

### Phase 1 — Restore the race gate (F2) — DONE

1. **Measurement / DONE.** Go 1.26.9, Linux/amd64, 16-vCPU QEMU VM with
   125 GiB RAM; fixed seed `1789043125467111301`, `-json -race -short`
   with counts one and two. Whole-package times were 71.843s and 145.588s;
   111 and 222 top-level tests passed. Slowest per-pass tests:
   persistence-boundary recovery 27.8-28.3s, compiler pair/intermediate limits
   8.7-9.1s, paged protected-wire reads 5.5-5.8s, native publisher fault
   boundaries 5.2-5.3s, and exact-limit rendering 3.0s. Repeating this safety
   matrix is intentional; there is no measured justification for removing it.
2. **Budget repair / DONE.** The Makefile's shared race recipe dynamically
   partitions all 61 maintained packages into 60 at 120s plus automount at
   300s. Discovery errors fail the recipe. Both historical seeds remain
   `-count=2`; random shuffle remains `-count=3`. Three measured passes take
   about 217s, leaving approximately 83s headroom (38% above measured duration).
   Ordinary tests and Windows-native CI budgets stay unchanged. The Linux
   job's 30-minute limit covers three race invocations plus the ordinary gates,
   setup and scanning; it does not alter daemon runtime limits.
3. **Full gate / DONE.** An isolated `git archive` export plus the candidate
   diff passed module verification and `GOPROXY=off make check` in 13m32s.
   Automount fixed-seed times were 147.045s and 146.278s; random three-pass
   time was 216.948s. All other packages passed their unchanged 120s budgets.
4. **Completion re-evaluation / DONE.** Verified that package partitioning
   neither drops nor duplicates packages, dry-run commands preserve all
   seeds/counts, and no automount source/tests changed. A second random
   three-pass run constrained by `taskset` to two CPUs and `GOMAXPROCS=2`
   passed in 208.058s (333 top-level completions; seed
   `1791920172352717977`). This is a local low-CPU surrogate, not hosted-runner
   certification. No unresolved Phase 1 offline findings remain.

**Prerequisite repaired:** consolidation deleted documents still required by
both release packagers. Their allowlists, generated instructions, Windows
manifest, tests and configuration comment now use `REFACTORING.md` and the
deployment guide. Actual-checkout collection is tested for both platforms;
obsolete specs are rejected as extra archive inputs. Credential exclusion,
bounded reads, manifest hashes, reproducibility and optional license behavior
remain tested. This repairs the full-gate blocker, not the later design-review
or identity-mapping work.

Reproduce the measurements with the pinned runner, directing JSON to a local
artifact path:

```sh
env -u GOROOT GOTOOLCHAIN=go1.26.9 GOPROXY=off go test -json -race -short \
  -shuffle=1789043125467111301 -count=1 -timeout=300s ./pkg/automount
# Repeat with -count=2; the random gate uses -shuffle=on -count=3.
GOPROXY=off make check
```

JSON/logs remain session artifacts, not release payloads.
Native Windows, hosted CI and live AD/systemd qualification are not claimed.

### Phase 2 — Correct identity mapping (F1)

**DONE.** Verified against `cef222f` plus the scoped Phase 2 changes.

**Objective/policy:** administrator-provisioned `uidNumber` / `gidNumber`
only, range **1–4294967294**. Reject root 0, the all-ones sentinel, overflow,
signs, whitespace, suffixes and multiple values, including differently-cased
repeated attributes. Decimal leading zeros normalize to the same numeric ID.
UID uniqueness is among users; GID uniqueness among groups. Users may share a
primary GID and the UID/GID namespaces may use the same number. Full Unix
records also need an unambiguous account name; SID conversions require a valid
binary/canonical SID. Scalar SID-to-UID does not require a primary GID.

**Structure/decisions:** [shared parsing/errors](pkg/ldapattr/identity.go),
[scoped mapping checks](pkg/sidmapper/mapper.go), query executor and SID
lookup are reused by production and legacy LDAP facades. DN equality and
returned account names/numeric/SID values are verified, not just result counts.
Cached, timed, DN and reverse Domain paths use fresh domain-scoped records and reject
duplicate mappings instead of trusting last-writer-wins index hints.
Cache revision changes reject multi-scan mapped answers.

Unix enumeration uses a separate linear validation pass, excludes missing
POSIX mappings, and rejects malformed/duplicate data without a partial payload.
UID collision checks include partially provisioned users and computers before
excluding them from passwd output. Explicit POSIX groups remain enumerable;
supplementary membership still excludes distribution and non-POSIX groups.
Group type signed/unsigned representations now agree across live/cache paths.
Name-only AD inventory and verified-bind credential authentication remain
independent of Unix eligibility. Production metadata defaults and wire layouts
are retained; legacy facades now adopt the shared production attribute/default
precedence rather than their divergent conversion logic. Native failures return
ERROR, while compatibility raw 25 retains its historical newline/NUL no-ID shape.

**API changes:** entry converters now return `(info, error)`; Domain
`GetUIDByDN` / `GetGIDByDN` return `(uint32, error)`; constant RID fallback
methods are removed. Repository callers have been migrated. Downstream Go
callers must handle the new errors rather than treat zero/nil as success.

**Verification:** targeted parsing, cache, facade, query, membership and
v31/v32/v33 handler tests pass, including IDs above 65535 and 4294967294,
binary SID round trips, distinct same-RID SIDs, malformed/missing/ambiguous
attributes, duplicate IDs across pages, noninvertible SID mappings and
preserved underlying directory errors. The final staged-source clean export
passes `GOPROXY=off make check` in **818.402s**, covering resources, command
builds, all 61 maintained packages, vet, both fixed race seeds twice and random
race/shuffle three times. No tests, repetitions or Phase 1 budgets were removed.
Automount's final random three-pass suite took **219.801s**. Nine affected
Windows test packages and all maintained commands cross-compile; native Windows,
live AD and hosted CI are not claimed. First-run D-Bus failure and baseline
diagnostic evidence are retained separately; see F7 rather than treating a
successful rerun as resolution of that pre-existing dependency issue.

**Limits/cost:** cached uniqueness covers observed fresh records only, not
unseen/ACL-hidden identities or forest-wide allocation. Cached single lookups
scan scoped records, while enumeration stays linear; live name/SID answers
can require up to three LDAP searches for bidirectional checks. These reads
are not an AD transaction and do not certify production capacity. Enforce
provisioning uniqueness and qualify platform/schema/filesystem limits,
especially for large IDs. See [migration guidance](DEPLOYMENT_GUIDE.md#posix-identity-provisioning-and-migration).

### Phase 3 — Make persistence health observable (F3)

1. Identify which DNS cache and LDAP index operations are best-effort and which
   determine completeness. Document that boundary before changing signatures.
2. Add bounded diagnostics for best-effort failures and explicit errors or
   incomplete-result state where data loss affects identity answers.
3. Test write, delete, hydration, iteration, corrupt data, and closed-store
   failures. Keep successful in-memory operation available where safe.
4. **Gate:** no persistence/index failure is silently indistinguishable from a
   successful complete result; diagnostics contain no credentials or
   unbounded labels.

### Phase 4 — Close critical coverage and maintainability gaps (F4-F5)

1. Add focused tests for the uncovered branches in `ldapclient`, `dcrouter`,
   `domain`, `server`, and `cmd/adbind`, prioritizing retries, cancellation,
   partial startup, reload, and stale-generation behavior.
2. Select one oversized file at a time. Extract cohesive responsibilities
   behind existing package boundaries, preserving golden outputs and command
   behavior.
3. Review hard-coded timeouts, capacities, limits, and protocol values. Keep
   protocol constants fixed; name/document policy values and expose only
   operationally justified settings.
4. **Gate:** changed package coverage and race tests improve for the behavior
   changed; no unrelated API churn or behavior drift.

### Phase 5 — Complete authorized release qualification (F6)

1. Use designated, disposable AD/systemd/Windows targets only; obtain explicit
   authorization before privileged, mutating, or credential-rotation tests.
2. Record cross-realm and target-OS interoperability; finish AM07/W17 and
   applicable Linux join/proxy gates without weakening TLS validation.
3. Run a representative full-daemon workload/soak and report CPU, RSS, Go heap,
   bbolt mapping, descriptors, goroutines, queue/cache bounds, latency
   percentiles, and recovery time.
4. **Gate:** agreed deployment and capacity targets pass with reproducible
   evidence and rollback; otherwise retain the gate as blocked/unqualified.

## Execution contract for an LLM

```text
Task: Phase N, finding Fx.
Goal: one observable behavior and one owner.
First: inspect current code/tests and add the smallest failing regression.
Preserve: protocol compatibility, secure failure behavior, generations,
          unrelated worktree changes, and explicit privilege boundaries.
Implement: smallest complete change; no bulk rewrite or guessed policy.
Validate: focused test, package suite, relevant race/vet/build gate.
Report: changed behavior, exact commands/results, remaining uncertainty.
Stop: gate passes, or state the reproduced blocker and next bounded check.
```

Never deploy, change host configuration, join a domain, mutate AD, rotate live
credentials, or access a real production service merely to validate a
refactoring.

## Maintained documentation map

- [README.md](README.md): project overview, configuration surfaces, feature
  status, and release/build entry points.
- [DEPLOYMENT_GUIDE.md](DEPLOYMENT_GUIDE.md): operator procedures and
  qualification boundaries.
- [LOGGING.md](LOGGING.md) and [LOGGING_QUICK_REFERENCE.md](LOGGING_QUICK_REFERENCE.md):
  logging behavior and limits.
- [PROTOCOL_COMMANDS.md](PROTOCOL_COMMANDS.md) and
  [DSGETDCNAME_PROTOCOL.md](DSGETDCNAME_PROTOCOL.md): maintained wire/protocol
  references.
- [DNSDIAG.md](DNSDIAG.md), [R6_DOCKER_QUALIFICATION.md](R6_DOCKER_QUALIFICATION.md),
  and [R8_QUALIFICATION.md](R8_QUALIFICATION.md): current diagnostic or
  qualification material.

Historical completion reports, duplicate feature specs, and superseded
refactoring drafts have been removed. Keep implementation rationale and open
work here; keep operator instructions and protocol references in their
dedicated maintained guides.
