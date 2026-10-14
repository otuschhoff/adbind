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
implemented with an explicit provisioned-ID policy, and persistence failures
are now observable. The remaining work is focused coverage and maintainability
improvements and authorized live capacity qualification.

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
now fail instead of inventing IDs.

**Phase 3 is complete:** the clean-export offline gate passed in 13m41s.
Cache/index failures have bounded warnings and process-lifetime counters;
authoritative scans reject corruption and discard partial results, while
valid memory/live results survive optional durability failure.
**Phase 4 is complete:** the unchanged clean-export offline gate passed in
14m05s after focused failure-path tests and owner-local responsibility
extraction. **Next:** authorized
platform/capacity qualification. The separate pre-existing D-Bus decoder
panic discovered during qualification is resolved under F7, not an unresolved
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
| Phase 3 clean candidate `GOPROXY=off make check` | **Pass**, 13m41s, complete unchanged resource/build/test/vet and repeated race/shuffle matrix; random automount count3 passes in 221.8s |
| Phase 3 targeted qualification | Eight packages pass additional fixed count2 and random count3 race runs; all eight test packages and maintained commands cross-compile for Windows amd64 |
| Phase 3 owner statement coverage | Like-for-like single-pass baseline to candidate: persist 53.7→69.4%, DNS 47.1→48.9%, LDAP cache 74.3→77.4%, LDAP client 20.3→22.5%, Domain 46.0→48.2%, stats 58.8→62.0% |
| Phase 4 clean candidate `GOPROXY=off make check` | **Pass**, 14m05s, all 61 maintained packages, unchanged resource/build/test/vet and repeated race/shuffle matrix; random automount count3 passes in 224.4s |
| Phase 4 targeted qualification | Seven owners pass additional fixed count2/random count3 races; Windows amd64 test owners and maintained commands cross-compile; four offline decoder modes preserve byte-identical output |
| Phase 4 owner statement coverage | LDAP client 22.5→25.4%, DC router 35.5→57.3%, Domain 48.2→51.0%, server 40.0→41.8%, daemon 40.2→41.5%; extraction-only DNS and decoder unchanged |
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

### F3 / P2: Persistence failures are silently discarded — RESOLVED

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

**Resolved in Phase 3:** shared fixed-cardinality warnings/counters distinguish
durability from complete-result operations. DNS memory and valid live LDAP
answers survive optional write failures; failed/corrupt authoritative scans
return errors without partial payloads. Wire mutation failures cannot reload
old disk answers within that cache instance. Tombstone resolution and refresh
checkpoints remain strict. Metrics and operator entry counts expose failures
without raw errors, keys, credentials, or healthy-zero fallbacks. See Phase 3
for the boundary, implementation decisions, and qualification evidence.

### F4 / P2: Test coverage is concentrated away from several core owners

**Status:** Phase 4 complete for the selected critical behavior; uncovered
branches outside that bounded scope remain a prioritization signal.

Aggregate short-test coverage is 56.6%, while LDAP client, DC routing, domain
orchestration, socket server, and daemon entry points are notably lower. A
passing test suite alone does not validate timeout, cache, failover, reload,
and partial-start behavior across these owners.

**Remediation:** prioritize deterministic failure-path tests for the low
coverage paths that affect identity correctness and availability. Measure
package-local coverage for changed owners; do not introduce a blanket
percentage threshold or count consumer execution as owner coverage.

### F5 / P2: Some files remain costly to review and modify

**Status:** Phase 4 complete. All five named files have cohesive owner-local
extractions, with APIs and compatibility outputs preserved.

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

### F7 / P1: Existing D-Bus decoder can panic on connection closure — RESOLVED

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

**Implemented correction:** upgrade only `github.com/godbus/dbus/v5` from
v5.0.4 to the current stable v5.2.4. It includes upstream
[godbus/dbus#437](https://github.com/godbus/dbus/pull/437), commit
`0ea052abeb820894f944095b3c2dc125cef0df85`, first released in v5.2.3.
The decoder now reads the exact header padding explicitly and returns the
underlying read error instead of invoking panic-based alignment outside its
recovery boundary. No application recovery, fork, sleeps, skipped cases or
weakened gate budgets are introduced. The dependency's Go 1.20 minimum does
not raise this project's minimum; the selected `golang.org/x/sys` is unchanged.

`pkg/automount/dbus_decoder_test.go` supplies pure-reader regressions, requiring
no bus or host configuration. The closed-padding test first reproduced the
v5.0.4 panic. The fixed version preserves the exact closed/EOF/unexpected-EOF,
wrapped and arbitrary reader errors after every partial-padding prefix, in both
byte orders. Valid controls cover all eight padding alignments, back-to-back
message boundaries and every truncation of each fixture. Tests contain no
panic recovery.

Focused validation passes 100 shuffled decoder race repetitions, 20 shuffled
private-bus inspection/lifecycle wire repetitions and three complete automount
race repetitions of the original failing seed (**228.711s**). Windows amd64
automount tests and maintained commands cross-compile; native execution was not
performed. The existing advisory gate reports zero reachable and imported
package vulnerabilities; its pre-existing unused-module advisory remains.
The first complete gate attempt stopped on an unchanged daemon test's UDP
`EADDRINUSE` listener collision, not a decoder failure; its log is retained
separately from the final qualification run.

The final isolated clean-export `GOPROXY=off make check` passed in **822s**:
resource verification, maintained command builds, short tests, vet, both fixed
race seeds twice and random races three times, with all original package
budgets retained. Random automount count3 passed in **222.864s**. Final
dependency manifests and decoder regression source match that passing export.
Updated analyzer-example and release-document tests also pass. Existing
unrelated direct/indirect module-classification diagnostics are unchanged.
This resolves F7 only; Phase 5 live/platform qualification remains blocked.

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

### Phase 3 — Make persistence health observable (F3) — COMPLETE

1. Identify which DNS cache and LDAP index operations are best-effort and which
   determine completeness. Document that boundary before changing signatures.
2. Add bounded diagnostics for best-effort failures and explicit errors or
   incomplete-result state where data loss affects identity answers.
3. Test write, delete, hydration, iteration, corrupt data, and closed-store
   failures. Keep successful in-memory operation available where safe.
4. **Gate:** no persistence/index failure is silently indistinguishable from a
   successful complete result; diagnostics contain no credentials or
   unbounded labels.

**Failure boundary (documented before API changes):**

- DNS SRV/host writes, removals, clears, hydration, and wire-cache disk
  reads/writes are best-effort durability. Valid memory/live answers remain
  usable; failures require bounded warnings and process-lifetime counters.
  Invalid persisted records are not answers. Failed wire invalidation must
  not allow the removed disk answer to be resurrected.
- LDAP object/index hints and Domain memory hints are accelerators, not proof
  of identity or enumeration completeness. Hint misses may fall back, but
  configured-store failures must be observable. Nil optional storage is
  distinct from a configured but failed/closed store.
- Authoritative object scans, cached identity validation, and Domain list
  scans must propagate errors and discard partial result payloads. JSON
  corruption must fail iteration rather than silently exclude a record.
  Expired records remain ordinary misses; malformed record identity/key
  relationships are corruption, not expiration.
- A completed live LDAP search is independent of optional cache admission:
  a cache-write failure must not discard its valid live result. In contrast,
  background refresh object writes, tombstone resolution/deletion, and
  durable checkpoints must succeed before refresh completion is recorded.
  List-refresh timestamp reads may conservatively request another refresh;
  failed timestamp writes must never establish durable freshness.
- Diagnostics use a fixed set of component/operation/error categories, never
  record keys, account/DN/domain/DC/host names, database paths, payloads,
  credentials, or raw errors. Counters count every failure; warnings are
  rate-limited. Entry-count failures are explicitly unknown, not healthy zero.

**Implementation and re-evaluation:** `pkg/persist` owns fixed enum-backed
failure counters and one warning per area/operation per minute. The existing
JSON observer exports nonzero historical counters, independently of readiness;
the existing logger carries bounded structured events without a new sink or
dependency. JSON corruption preserves typed causes without including keys.
Store iteration still batches 128 rows and releases read transactions before
callbacks; complete-result callers now discard callback output on error.
Missing buckets fail explicitly instead of acting like empty successful stores.

Domain list scanners return errors and bind scans to the owner's store lifetime,
so closing/detaching the global store cannot turn an old owner's failed scan
into complete empty success. Group inventory carries its verified GID from the
record scan, rather than depending on an optional singular index hint. Unreachable
disk-list fallback branches were removed from the changed scanners. Completed
live lists are no longer filtered through a fallible cache revalidation round-trip.
Identity eligibility, protocol layouts, TTL/capacity scope, and authentication
policy remain unchanged.

Re-evaluation additionally addressed failed wire writes/deletes resurrecting old
disk answers after memory eviction/recovery, corrupt GUID hints being treated as
successful tombstone misses, malformed record/key/freshness/attribute-expiry
relationships being silently skipped, future refresh timestamps suppressing
refresh, and misleading schema-v1/zero cache counts. Background refresh still
requires durable writes/deletions/checkpoints; timestamp write failures now
propagate to completion callers.

**Qualification (2026-10-13, Go 1.26.9):** failing regressions first reproduced
silent corruption, partial successful user/group inventories, discarded valid
live LDAP results, and missing DNS diagnostics. Final offline clean-export
`make check` passed in **820.952s**, retaining both historical fixed seeds twice
and random shuffle three times (automount count3 **221.760s**). Eight affected/
consumer packages additionally passed fixed count2 and random count3 race runs,
and Windows amd64 test/command cross-compilation. All six changed owner packages
improved like-for-like single-pass statement coverage (table above); this is not
a claim of exhaustive branch coverage. Tests cover closed/missing-bucket stores,
write/delete/clear/hydration/read/iteration failure, malformed/expired data,
callback errors, nil optional storage, memory preservation, disk recovery,
strict checkpoint behavior, diagnostic privacy/cardinality/concurrency/rate
thresholds, and the actual metrics response. Scoped Go sources were compared
byte-for-byte with the passing export. No phase-specific finding remains open.

**Limits:** counters record failed operations/validation/callbacks historically,
not current backend health. Expiry/eviction and legacy-version misses still limit
cache inventory; these changes do not establish forest-wide completeness.
Failed disk invalidation is not restart durability. Live AD, native Windows/
systemd, capacity/soak, and F7 remediation were not performed. F7 did not recur
in this qualification and remains an independently reproduced open dependency
defect. See [operator recovery guidance](DEPLOYMENT_GUIDE.md#persistence-diagnostics-and-recovery).

### Phase 4 — Close critical coverage and maintainability gaps (F4-F5)

**Complete:** clean-export offline qualification passed in **845.146s
(14m05s)**. No phase-specific finding remains after iterative re-evaluation.
The scope is deterministic failure paths and cohesive separation, not blanket
coverage targets, new service abstractions, or a protocol rewrite.

#### Objectives and implementation decisions

- **LDAP client:** setup errors retain their causes and do not retry; cancelled
  setup and trusted-domain waits terminate, and rejected security policies do
  not reach the dialer. Tests use synthetic failures, not AD credentials.
- **DC router:** tests cover failed/empty/unavailable-resolver discovery,
  cancellation without establishing a cooldown, cancelled-probe admission,
  stale-generation rejection, reentrant health observers and unsubscribe.
  Loopback-only TCP fixtures verify reachable LDAP/Kerberos role publication.
  An optional DNS capability probe now explicitly defers with a debug
  diagnostic before resolver initialization instead of panicking asynchronously.
  Existing retry, hysteresis, service isolation and topology tests remain.
  Re-evaluation additionally filters nil SRV entries even for a singleton,
  validates/normalizes LDAP discovery inputs consistently with KDC discovery,
  and checks cancellation before lookup and after resolver return. Existing
  direct-domain/legacy fallback policy and valid SRV preferences are preserved.
- **Domain:** complete cache scans are required before promoting NetBIOS,
  domain/computer SID, or fallback name/SID results. Corruption discards partial
  payloads and retains typed errors; already verified in-memory metadata and
  directly validated cache hits remain usable. Authentication now borrows its
  client until its single attempt completes, including topology retirement;
  password attempts are still never hedged or replayed.
- **Socket server:** permanent accept failures terminate with the original
  cause instead of looping/logging indefinitely. Temporary failures use
  cancellable exponential delays, reset after successful accept. Tests pin
  failure propagation, shutdown interruption and the exact optional-sideband
  byte boundary; no privileged socket-directory repair is exercised.
- **Daemon:** table fixtures reject partial startup at factory, source,
  restart-input, recording, observer and profiler boundaries. Rollback releases
  the instance lock, persistent owner and bound endpoints. Rejected startup
  does not displace or close another runtime's persistent store.

#### Responsibility map

| Owner | Retained orchestration | Extracted responsibilities |
|---|---|---|
| Domain index | `index.go`: state, getters, authoritative scans and refresh metadata | `index_hints.go`: bounded memory admission, setters, projected-record hints and optional persistence |
| Domain winbind API | `winbind.go`: authentication and identity/membership lookup | `enumeration.go`: inventories, eligibility and refresh; `metadata.go`: domain metadata and machine-account checks |
| Unix socket server | `socket_server.go`: public configuration, request dispatch and framing | `socket_listener.go`: lifecycle and socket ownership; `socket_sideband.go`: legacy optional framing; `socket_recording.go`: private recording; `socket_diagnostics.go`: redacted summaries |
| DNS resolver | `resolver.go`: cache-aware public lookup orchestration | `resolver_bootstrap.go`: global initialization/topology seeding; `resolver_endpoint.go`: normalization and IP capability filtering; `resolver_queries.go`: tier workers; `resolver_legacy.go`: compatibility wrappers |
| Trace decoder | `main.go`: command setup, packet selection and assembly | `trace_parse.go`: syscall parsing; `protocol_compat.go`: compatibility interpretation; `comparison.go`: comparison/live-test orchestration; `attributes.go`: decoded attribute projection; `packet_decode.go` and `packet_payload.go`: display and payload interpretation |

All extractions stay in their existing packages and preserve exported APIs and
build tags. Twelve unreachable index disk-fallback tails were removed: each
getter already returned through its authoritative path when storage existed,
and only the memory path could reach the nil-store fallback. This does not
remove a reachable persistence path. Existing SID/UID/GID semantics, LDAP
protection, wire offsets, command numbers and display formatting are unchanged.

#### Literal-policy inventory

Values below are named, unchanged policy defaults unless explicitly noted.
Existing operational configuration remains the tuning surface; no speculative
new knobs were added.

| Boundary | Policy and rationale |
|---|---|
| LDAP setup | 1,000-entry default page size; 2s I/O/bind budget; 10s topology server-side query limit |
| Domain repair/read | 5s recovery budget, at most two repair/address attempts, 2s attempt/probe budget, 100ms read hedge; existing hedge-disable setting retained |
| Domain inventory | 20s server-side query limit; existing cache TTL determines completed-refresh freshness |
| Discovery/tracking | 1min default refresh, 4,096 default watched DNs; existing overrides retained |
| Router health | 15min staleness; two recovery successes; exponent capped at eight; 250ms initial/30s maximum backoff with +/-20% jitter |
| Router discovery | 5s query budget, 2s role checks, 30s success/1s failure cooldown |
| DNS | Existing mutable lookup/fallback defaults remain 2s/20ms; explicit-server tier queries retain a 5s budget, 2s attempts/dials and at most four workers; no tier policy change |
| Index hints | 16,000 hints/16MiB working-set estimate; 1MiB admission record ceiling, 256-byte overhead estimate; metadata persistence 32 records/32KiB |
| Socket | 6MiB connection reservation, 1MiB extra response ceiling; optional sideband 5ms/4,096 bytes; stale-socket probe 1s dial/2s I/O |
| Socket accept retry | New failure policy: 5ms initial delay, doubling to a 1s cap; cancellation interrupts the wait and permanent failures surface |
| Linux runtime | 10s authority check, 100ms observation budget, 1,024-byte reload diagnostic cap; profiler header/read/write/idle budgets 2s/5s/60s/5s and 8KiB headers |
| Trace classification | 95% text threshold, 1,000-byte response-length slack, 4,096-byte frame allowance; 5s live comparison DNS budget |

Protocol sizes, flags, version ranges, command IDs, payload offsets, Unix
ownership/modes and bounded display-preview lengths remain fixed compatibility
values, not deployment tuning settings.

#### Re-evaluation and evidence

- Regressions first reproduced permanent-accept retry, five partial metadata
  successes, authentication without a retirement lease and a pre-initialization
  optional DNS probe panic; all now pass.
- Editor test runner: **33 passed**, no failures before the final additional
  discovery fixtures. Seven changed owners pass
  additional fixed-seed count2 and random-shuffle count3 race suites; vet passes.
- Token-level declaration checks preserve every existing function in the four
  extraction owners. All 158 decoder function bodies were initially identical;
  subsequent decoder changes only substitute named, unchanged policy literals.
- Offline decoder `show`, `show --dump-packet`, filtered `show`, and same-file
  `compare` outputs are byte-identical before/after extraction.
- Like-for-like owner-local single-pass coverage: LDAP client **22.5->25.4%**,
  DC router **35.5->57.3%**, Domain **48.2->51.0%**, server **40.0->41.8%**,
  daemon **40.2->41.5%**. Extraction-only DNS **48.9%** and decoder **41.2%**
  are unchanged. These are owner tests, not consumer-attributed execution.
- Final clean-export `GOPROXY=off make check`: **pass**, 845.146s. Resources,
  maintained command builds, short tests, vet, both fixed race seeds twice and
  random shuffle three times remain unchanged; random automount count3 passes
  in 224.385s. No unrelated dependency change or weakened gate was needed.
- Windows amd64: the seven owner test targets and maintained commands
  cross-compile; the Unix-only server target reports no Windows tests, and
  Linux-only daemon rollback fixtures are excluded on Windows. This is not
  native Windows execution.
- Final editor diagnostics and patch whitespace checks pass. Scoped Go sources
  are checked byte-for-byte against the passing candidate export.

#### Phase 4 re-evaluation (2026-10-14)

The requested fresh review retained the existing five owner-local extractions;
no new architectural layer or file-size threshold was needed. It reproduced
two additional failure-boundary defects before correcting them:

- DNS singleton publication raced with asynchronous capability checks and
  discovery invalidation/refresh. Publish only the fully constructed resolver
  under a read/write lock, and snapshot it through the same lock for every
  reader. Construction and topology-provider callbacks run outside that lock.
  A fresh-process regression exercises the actual first initialization,
  concurrent readers, provider reentrancy, and first-configuration-wins behavior
  without resetting a process-wide `sync.Once`.
- A single nil SRV entry bypassed deduplication/filtering and panicked in
  discovery. Filter all nonempty result sets; malformed nil-only answers fail
  explicitly. Tests cover singleton/multiple nil entries, mixed valid records,
  duplicates, ordering and distinct port/priority/weight preferences. Additional
  resolver-unavailable, blank-domain and pre/post-lookup cancellation tests
  prevent a fabricated successful endpoint or adoption of a cancelled result.
  Compatibility controls retain the existing best-effort public fallback and
  empty-successful LDAP answer behavior.

Authentication regressions additionally verify that credential/transport errors,
retirement, request cancellation and Domain shutdown release the borrowed
client and never replay a password against a second DC. Existing outcomes,
service health and protocol semantics are unchanged. The three DNS worker
budgets above are now named constants rather than repeated literals.

All seven owners pass additional fixed count2 and random count3 race runs;
the new failure-path tests also pass ten shuffled race repetitions. Windows
amd64 test targets and maintained commands cross-compile (the Unix-only server
has no Windows tests); this is not native execution.

Final unchanged clean-export `GOPROXY=off make check` passed in **843s**:
resources, maintained builds/tests/vet, both fixed race seeds count2 and random
count3; automount random count3 passed in **220.004s**. The first attempt hit
the unchanged `netutil.TestWorkReportsShutdownTimeout` one-millisecond second
drain assertion; 50 isolated repetitions and the complete rerun passed without
altering that test or any budget. Both run logs are retained.

Like-for-like owner-local short-test coverage improves DC routing **57.3% to
59.2%**. LDAP client **25.4%**, server **41.8%**, DNS **48.9%**, daemon **41.5%**
and decoder **41.2%** remain unchanged; Domain varies **50.9–51.0%** with
unchanged production source. The fresh-process DNS test supplies separate
race evidence, not an attributed package-coverage gain. Final source/tests
match the passing clean export; editor diagnostics and diff checks are clean.
No further selected Phase 4 finding remains after this re-evaluation.

This closes the selected F4/F5 behavior and ownership gaps, not every uncovered
branch or every large file. Native platform execution, privileged repair, live
AD interoperability and workload/capacity qualification remain Phase 5 gates.
The independent F7 dependency defect remained open at Phase 4 completion;
its subsequent correction and qualification are recorded under F7 above.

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

**Status: BLOCKED / UNQUALIFIED.** The user explicitly authorized offline
preparation only, selecting a daemon-evidence analyzer with explicit limits
and an always-unqualified release status. Historical R6 read-only access is
not authorization for new Phase 5 operations.

The offline preparation adds `adbench analyze` without changing the existing
storage-component runner or production metrics. It streams bounded, private,
versioned observation artifacts; validates required measurements, histogram
shape, instance/time/counter continuity and explicit platform/service limits;
and reports interval latencies, sampled peaks, positive-only endpoint growth,
CPU usage and conservative readiness-recovery bounds. Malformed inputs fail
without a report; threshold failures produce an explicitly failed report.
All reports retain `release_qualified: false` and `full_daemon_soak: false`.
Input and limits digests are reproducibility identifiers, not authenticity.
See [R8 analyzer contract](R8_QUALIFICATION.md#offline-daemon-evidence-analysis)
for formats, privacy, resource bounds and unmeasured gates.

This closes only the selected offline-tooling deliverable, **not F6 or Phase 5**.
No collector, workload generator, network target access, privileged operation,
service installation or host configuration change is included. Designated
disposable targets, operation authorization, calibrated workloads/SLOs, native
interoperability, actual soak/fault evidence and provenance/rollback remain
prerequisites to executing and closing the live phase.

Offline-tooling validation: the unchanged complete `make check` passed from
an isolated clean export in **826 seconds**, including both fixed race seeds
twice and the random seed three times (automount random count3: **216.283s**).
Ten additional shuffled analyzer race passes and focused vet passed. Thirty
seconds of parser fuzzing completed **197,892 executions** without a failure.
Windows amd64 command and test binaries cross-compiled; native execution was
not performed. Analyzer help, the unchanged storage-component invocation,
documented JSON examples, exact threshold/framing bounds, malformed input,
counter/histogram arithmetic, recovery gaps, accounting, output failures and
aggregate-output privacy were checked. Editor diagnostics and diff checks
were clean. This is offline verification, not live qualification evidence.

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
