# Consolidated Code Review and Refactoring Plan

Reviewed 2026-10-13 at `b9b644a`. This is the single design summary, current
quality review, and active remediation plan. It supersedes the former phase
reports, overlapping specifications, and draft roadmaps; update this document
when a phase changes status.

## Executive summary

adbind has grown into a multi-platform identity and directory service. Its
current package structure separates most major owners, and it has strong
offline tests for protocol behavior, lifecycle boundaries, cache freshness,
automount ownership, and configuration. The remaining work is not another
large package-extraction exercise. It is to close a concrete identity-mapping
correctness gap, align automount race-test repetition with its package timeout,
surface persistence failures, and complete focused
coverage and live capacity qualification.

The ordinary short test suite and `go vet` pass. The full `make check` currently
does **not** pass: its first fixed-seed race run exceeds the 120-second
`pkg/automount` package timeout. One complete fixed-seed package pass takes
74.5 seconds under `-race`; the Makefile requests two passes within the same
120-second test process. The exact-limit renderer test active at timeout passes
in isolation in 4.0 seconds, so it is not evidence of a renderer deadlock.
Treat this as an open test-budget/gate issue, not a successful check. Offline
success does not establish live AD interoperability, target-OS qualification,
or production capacity.

**Recommended order:** restore the deterministic race gate; define and fix
SID-to-UID/GID behavior; make cache/index failures observable; expand tests
around the weakest critical packages; then complete authorized platform and
capacity qualification. Split large files only where a bounded behavior change
and existing tests justify it.

## Review scope and evidence

The review covered the tracked Go packages, their existing tests, build/test
configuration, and the design/specification documents being consolidated. The
tracked codebase contains 657 Go files (319 test files), about 136K Go lines,
and 64 packages.

| Check | Result |
|---|---|
| `make test` | Pass |
| `make vet` | Pass |
| `make check` resource validation, command build, short tests, vet | Pass |
| `make check` race/shuffle phase | **Fail:** automount package exceeds its 120-second test timeout |
| Short-test aggregate statement coverage | 56.6%; highly uneven by package |
| Live AD, full-daemon soak, hosted CI, independent vulnerability scan | Not run in this review |

Coverage is a prioritization signal, not a completeness claim. In the same
short-test coverage run, representative results were: `ldapclient` 20.4%,
`dcrouter` 35.5%, `domain` 41.8%, `server` 40.0%, `cmd/adbind` 40.2%,
`persist` 53.7%, and `automount` 82.6%. Several small/platform-specific
packages had no direct tests. Cross-package execution is not attributed to a
package unless its code is instrumented with that package's tests.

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

### F1 / P1: SID-to-UID/GID fallback returns a constant

[`RIDToUID` and `RIDToGID`](pkg/ldapattr/mapper.go) return `10000` regardless
of the input SID. The comments describe deriving an ID from the RID, but the
implementation does not. [`sidmapper.Mapper`](pkg/sidmapper/mapper.go) calls
these fallbacks when POSIX attributes are absent, and
[`EntryToUserInfo` / `EntryToGroupInfo`](pkg/ldapattr/mapper.go) also expose the
fallback. Distinct accounts can therefore collapse to one Unix ID on paths
using these helpers. Related LDAP mapping paths ignore `fmt.Sscanf` errors,
which can turn malformed or overflowing `uidNumber` / `gidNumber` values into
zero-valued success.

**Remediation:** establish one explicit policy: require `uidNumber` /
`gidNumber`, or implement a documented configurable SID/RID mapping with
collision and range guarantees. Parse numeric attributes strictly as bounded
unsigned integers and return typed errors for missing, malformed, or ambiguous
mappings. Do not replace `10000` with another guessed constant.

### F2 / P1: Automount race repetition exceeds the package timeout

`make check` fails in the fixed-seed race stage after the normal tests, build,
and vet pass. The Makefile runs `-count=2 -timeout=120s`; one full
`pkg/automount` race pass takes 74.5 seconds, so repeating the package suite
exceeds its deadline. The timeout happened while
[`TestRendererExactPairLimitAndEmptyGeneration`](pkg/automount/render_bounds_linux_test.go)
was active. That test alone passes under `-race` in 4.0 seconds; the stack is
not evidence that `compilationSeal` or the renderer hangs. The repeated
package-level race gate is nevertheless not currently a reliable green gate.

**Remediation:** collect per-test durations with `go test -json` under the race
detector. Reduce unnecessary repeated work where it preserves equivalent
coverage, or give the automount package an explicit timeout that matches the
supported CI resource budget. Keep the exact-limit and cancellation assertions.
Do not simply remove the boundary test or globally increase timeouts without
measured justification.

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
responsibilities: `cmd/strace-decode/main.go` (5,128 lines),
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
mark code phases complete based on offline tests alone.

## Phased remediation plan

Each numbered item is sized for one focused implementation task. Before
editing, inspect the current implementation and neighboring tests; add a
regression first; run that test and package gates; update this document only
with observed evidence.

### Phase 1 — Restore the race gate (F2)

1. **Measure the suite.** Capture per-test `-json` durations for one and two
   race-detector runs at the current seed, on the intended CI resource class.
2. **Fix the budget mismatch.** Remove redundant repeated work only if
   coverage remains equivalent; otherwise set an explicit automount package
   timeout based on measurements and keep other package budgets unchanged.
3. **Gate:** one `-count=2` automount race run and the complete fixed-seed and
   random race/shuffle checks complete under documented CI budgets; then
   `make check` passes from a clean working tree.

### Phase 2 — Correct identity mapping (F1)

1. Add table tests for distinct SIDs, missing POSIX attributes, malformed and
   overflowing numeric attributes, duplicate mappings, and reverse lookups.
2. Choose/document the supported mapping policy with maintainers; implement
   strict parsing and typed failures in the owning mapper, then migrate callers
   without changing wire statuses unintentionally.
3. Remove or clearly deprecate duplicate fallback implementations only after
   all callers use the same contract.
4. **Gate:** no two distinct identities silently receive the same fallback;
   malformed data never returns UID/GID zero as success; handler/protocol
   behavior remains covered.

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
