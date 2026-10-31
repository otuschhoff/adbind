# Consolidated Code Review and Refactoring Plan

**Reassessed:** 2026-10-18, source `3a820ab`.
**Purpose:** current engineering assessment, implementation rationale and the
single prioritized refactoring backlog. Detailed completed-phase narratives
remain in Git history, not duplicated here.

The reassessment was documentation-only; Phases 12-18A now harden diagnostic
replay, retained CLDAP, legacy logging, prioritized command output and selected
owner boundaries with measured offline race-gate headroom and consolidate
shared cache policy and proven listener shutdown. Phase 18A repairs managed
DNS/Kerberos ingress policy and, after explicitly authorized R7 fixture-lifetime
corrections, passes the unchanged whole-project gate. Earlier failures and
the limits of their attribution remain recorded below. Phase 19 now measures
the default/enlarged refresh/read envelope without weakening correctness
fences or inventing a production SLO (follow-up: 2026-10-27).
Findings below remain open unless explicitly marked otherwise. Completed F/Q/LQ phases retain
their original scope; their completion never meant that the entire project
was defect-free or production-qualified.

## Executive summary

**Overall: retain the architecture; harden its uneven edges before expanding
it further.** The project has strong semantic ownership, explicit privilege
boundaries, bounded query transports, transactional host changes, generation
fences and unusually substantial offline failure/client tests. A wholesale
rewrite or generic service framework would discard valuable tested behavior.

Inherent maintainability is nevertheless uneven. Modern query adapters and
owned platform engines coexist with legacy facades, global defaults and
diagnostic tools with weaker contracts. Several responsibilities are still
duplicated across transport and compatibility paths. Current correctness lint
passes, but malformed-input and output-failure probes expose real defects.
The largest risk is assuming that a completed feature ledger or a green
selected gate certifies all these paths equally.

| Criterion | Assessment | Required next action |
|---|---|---|
| Correctness | Strong identity/protocol invariants; managed DNS/Kerberos ingress policy now has direct denial/allow controls | R10 complete; preserve R4/R7 failure controls |
| Error handling | Replay, retained CLDAP and legacy log output preserve failures; broader unchecked-error debt remains | R4: risk-ranked contract-based triage |
| Maintainability | DNS/Kerberos share proven shutdown ownership; compatibility branching and other transport repetition remain | R5: retain parity-first, one-mechanic extraction for further batches |
| Test coverage | Fresh Linux owner-local statement coverage is **66.63%**, with large differences between owners | R7: cover reachable failure contracts, not arbitrary percentages |
| Magic numbers/policy | Shared LDAP/DNS defaults have existing owners, checked conversion and cross-owner boundary/equality controls | R6 complete; preserve distinctions between configuration, low-level APIs and wire/test budgets |
| Scalability | Measured default/enlarged minute deltas fit existing budgets; 100K full refresh and attempt-based availability remain limited | R8 envelope established; preserve explicit limits, optimize only for an accepted deployment need |
| Debuggability | Structured sinks and legacy destination health expose failures/recovery with safe diagnostics | R4/R7: extend observability to remaining owner edges |
| General practices | Pinned Go/lint, vet, race controls, strict release inventories; broader lint debt remains material | R4: classify and retire actual debt without blanket suppression |
| Documentation | This revision removes historical execution sprawl and separates current findings from qualification records | Keep one backlog and evidence-linked status |
| Release readiness | Local artifacts/container evidence are strong; hosted enforcement and booted/live qualification remain separate | R9/F6: authorized external gates, no inferred certification |

**Next roadmap phase:** Phase 20 requires explicit authorization and designated
external targets; it is not an automatic local coding task. Phase 19's measured
envelope does not promise that 100K full refresh fits five seconds.
Phases 12-18A's selected contracts are complete within offline/private scope;
neither Phase 15 nor 16 closes the broader R4/R7 backlog. Phase 16's unchanged
full gate passed with daemon random count3 **32.897s / 120s**, after fixing
measured fixture cost rather than changing the gate. A separate shared-host
endpoint-handoff failure remains recorded below; this is not universal race
or deployment certification. Continue risk-ranked R4/R7 batches independently;
do not bulk-enable analyzers, begin a broad extraction or infer live AD
qualification from this work.

## Review scope and evidence

### Scope and limits

The review-source inventory covers all maintained `pkg/`, `cmd/` and `internal/` trees:
**1,020 tracked Go files**, **548 test files**, **472 other Go files**;
**198,527 lines** including tests, **97,585** excluding `_test.go`.
The Linux build selection contains **83 packages**. Four root scratch programs
and Git-ignored local/live artifacts are outside maintained gates.

All maintained Linux packages were tested and measured; Linux and Windows
source/test selections were linted. Source review sampled the contracts below
across the whole project; it was **not a line-by-line audit of all 198K lines**.
Imports/file sizes guided inspection, not defect severity. Windows native API
branches were inspected but not executed on this Linux review host.

| Reviewed area | Evidence and assessment boundary |
|---|---|
| Startup, join, host journals, Windows service/install ownership | Source/test review of platform lifecycle and timeout/rollback contracts; no host mutation or native Windows execution |
| Domain identity, cache/persistence, generations | Ownership/invalidation/defaults review and current owner tests; prior capacity results retained as historical |
| Core/extension query adapters and protocol registries | Representative framing/lifecycle/semantic paths and frozen-registry tests; original-client containers not rerun in this review |
| LDAP, DNS, Kerberos, router, compatibility handlers | Protected-session ownership, cancellation/error paths, legacy entrypoints and duplicated transport mechanics sampled |
| Logging, diagnostics, release/CI | Direct source review, isolated failure probes, fresh selected lint and current unit/contract tests |
| Remaining helper owners | Included in inventory, test/coverage and lint; no claim of exhaustive function-level manual review |

This is an engineering quality review, not an exploitability audit. No AD,
production service, privileged deployment, domain join or credential operation
was performed. Findings use synthetic in-process/private-file probes only.

### Current verification

Selected toolchain: **Go 1.26.9**, module minimum **1.26.0**.

| Evidence at `3a820ab` | Result |
|---|---|
| `make quality query-support vet`, offline | Pass: formatting, tidy diff, pinned Staticcheck SA, selected golangci-lint, catalog freshness and vet |
| golangci-lint **v2.15.0**, Windows amd64 selection, tests enabled | Zero selected issues; analysis, not native Windows execution |
| `go test -short -count=1 -timeout=120s -coverprofile=... ./pkg/... ./cmd/... ./internal/...` | Pass; **30,844 / 46,294 statements = 66.63%** |
| Full default golangci inventory, no config, no diagnostic truncation | **1,182 diagnostics**; informational inventory, not a passing default gate |
| Isolated overlay probes | Confirmed CLDAP truncation panic/partial success depending on slice capacity, invalid replay frame acceptance, stalled read without owned cancellation, invalid-config system-socket fallback, and false-healthy legacy log output |
| Prior LQ08.3 full strengthened `make check`, same production revision | Pass; both fixed seeds count2 and random races count3; not rerun during this documentation review |
| Prior LQ08.3 actual release/client verification | Six executables/three archives, exact publication shell and repeated eight-profile container cohorts passed locally; no new hosted/native/live claim |

The diagnostic probes assert the **presence of baseline defects**; their PASS
does not mean those defects are repaired. They used a Go overlay outside the
checkout and no actual system socket connection. Permanent regression tests
must invert those expectations when the corresponding phase is implemented.

Current owner-local coverage, rounded by the Go tool:

| Owner | Coverage | Interpretation |
|---|---:|---|
| `identityquery` / `config` | 88.1% / 90.7% | Strong shared semantics/policy controls |
| `nslcdquery` / `userdbquery` / `sssdquery` / `winbindquery` | 90.8% / 88.9% / 87.9% / 82.2% | Offline package tests; opt-in original clients are separate |
| `ldapproxy` / `automount` / `logging` | 84.9% / 82.6% / 81.3% | High aggregate coverage does not cover every legacy path |
| `ldapcache` / `persist` / `dcrouter` | 77.7% / 77.6% / 69.2% | Storage/routing failure invariants remain more important than the percentage |
| `domain` / `krb5` / `dns` | 58.4% / 59.8% / 49.7% | Mixed production, legacy and environment-dependent paths |
| `ldapclient` / `directoryquery` | 37.1% / 18.5% | Prioritize reachable facade/read contracts; measure caller attribution separately |
| `cmd/adbind` / `cmd/adctl` / `cmd/strace-decode` | 46.1% / 66.0% / 41.2% | Child processes and real platform operations are not owner-local coverage |
| `internal/releasepkg` | 56.5% | Actual-artifact opt-in tests omitted by this ordinary run |

`cmd/dnsdiag`, `cmd/krbdiag`, `cmd/eventlog-resource` and several fixture owners
show zero owner-local coverage. That is not proof that their implementations
are never exercised: subprocesses and uninstrumented callers are not attributed.
Linux `windows*` package percentages exclude Windows-only code. The old
60.33% baseline had different source/denominators and is not a matched-source
improvement measurement.

**Phase 13 verification (on `092d693` plus these changes):** five changed
owners pass shuffled races count3 and Linux 386 execution; Windows amd64 and
Linux arm64 owner test cross-builds pass. Both Linux whole-project quality/vet
and Windows selected golangci-lint pass, with zero selected lint issues.
Two 60-second fuzz runs passed: **1,701,413** EX and **354,560** LDAP datagram
executions. The unchanged `make check` passed quality/resources/catalog,
build, ordinary tests/vet and both fixed race seeds count2, but its random
count3 pass hit `cmd/adbind`'s **120s** aggregate deadline at seed
`1792969837041346663`. An isolated archive of unchanged `092d693` failed the
same seed/count/selection/deadline too. The remaining automount count3 stage
passed separately in **254.887s / 300s**. This is **not a green full gate**;
no retry, assertion reduction or budget change hides the failure. See R7.
Final reassessment reproduced and fixed mapped-unspecified/broadcast addresses
escaping pre-dial validation; mapped unicast/private/link-local controls pass.
After that production change, a fresh full gate again passed all earlier
stages but reached the same daemon deadline at **120.074s**, random seed
`1792971589954692941`. Both failed attempts remain evidence, not waived passes.

**Phase 14 verification (on `62fc0a2` plus these changes):** the private
closed-console repro initially failed because output returned nil; permanent
tests invert that expectation. Full logging-owner shuffled races count3 pass,
as do all new legacy/structured parity controls. Owner coverage is **84.9%**;
`writeLegacy`, `Health`, snapshot/counters and the shared short-write guard
execute directly (100% in this owner profile, not project-wide coverage).
The unchanged full gate passed quality/resources/catalog/build/test/vet and
both fixed race seeds count2. Logging passed its random count3 in **72.360s**,
but `cmd/adbind` again reached **120.087s / 120s** at random seed
`1792998539237951288`; the full gate remains **failed**, not waived. The
remaining automount stage passed separately in **240.734s / 300s** with that
same seed/count3. Whole-selected Windows golangci-lint reports zero issues;
Linux 386 owner execution and Windows amd64/Linux arm64 owner test
cross-builds pass. Initial misplaced test declarations failed formatting and
were corrected; an unavailable optional timing wrapper was removed before
that validation stage actually ran. These failures remain in session evidence.
New failure controls use private outputs and an injected journal; no real
service, native Windows or live AD qualification is claimed.

**Phase 15 verification (on `b3bcffa` plus these changes):** refreshed the
same pinned no-config default inventory on every maintained package:
**1,189 -> 1,168** occurrences, **21 removed / zero added**. Count duplicate
calls separately, not set identities. All selected administrative report
findings are gone; the default gate still exits 1 for remaining debt.
Output/preview controls pass shuffled races count3; their report writer,
preview renderer and offline loader execute directly at 100% in the focused
profile, not an aggregate owner/project coverage claim. The **unchanged full
`make check` passed**: quality/resources/catalog/build/tests/vet, both original
fixed seeds count2 and random count3, with 120s/300s budgets intact.
Random daemon duration was **115.781s / 120s**, automount **240.759s / 300s**.
The earlier aggregate deadline failures are retained under R7; this pass is
not evidence of a root-cause fix. Windows whole-selected golangci reports zero
issues; Linux 386 changed controls and Windows amd64/Linux arm64 owner test
cross-builds pass. No live directory mutations or privileged host writes.
Initial inventory executable-path, private-preview setup and test-flag errors
were corrected before the intended controls ran; failed evidence is retained.

Reproduce from a private evidence directory with the selected toolchain:

```sh
unset GOROOT TMPDIR
export GOTOOLCHAIN=go1.26.9 GOPROXY=off
make quality query-support vet
go test -short -count=1 -timeout=120s -coverprofile=/private/review-cover.out \
  ./pkg/... ./cmd/... ./internal/...
go tool cover -func=/private/review-cover.out
```

For default-linter inventory use the installed pinned binary with `--no-config`,
`--max-issues-per-linter=0 --max-same-issues=0` and JSON output. Classify findings;
do not replace the checked-in policy or call a diagnostic-bearing run clean.

## As-built structure and decisions

| Boundary | Objective and implementation decision to preserve |
|---|---|
| [Daemon](cmd/adbind/), [control CLI](cmd/adctl/) | Platform composition, effective plans, owned startup/shutdown and explicit operator mutations; commands should orchestrate, not duplicate domain policy |
| [Domain](pkg/domain/), [shared queries](pkg/identityquery/), [directory queries](pkg/directoryquery/) | One typed identity authority with complete membership, domain selection, cancellation and generation/source fences |
| [Cache](pkg/ldapcache/), [persistence](pkg/persist/) | Durable scoped objects and derived candidates; authoritative rereads/revision checks, observable optional durability degradation |
| [LDAP client](pkg/ldapclient/), [transport](pkg/ldaptransport/), [proxy](pkg/ldapproxy/) | Protected transport and explicit session/borrower ownership; failed/closed searches are not empty directory results |
| [Router](pkg/dcrouter/), [DNS](pkg/dns/), [Kerberos](pkg/krb5/) | Discovery is not service health; independent role routing, bounded forwarding and leased credentials; no password replay across DCs |
| [Protocol](pkg/protocol/), [query listeners](pkg/listeners/), [server](pkg/server/), [work budgets](pkg/netutil/) | Frozen caller ABI/wire contracts, kernel peer identity, owned sockets and bounded admission; protocol-specific wire behavior stays in adapters |
| [Compatibility handlers](pkg/handlers/) | Preserve explicit captured/replay behavior separately from current typed query semantics; trace accommodations are not authority for new AD behavior |
| [Automount](pkg/automount/), [host ownership](pkg/hostconfig/) | Snapshot/compile/render/publication and bounded transactional restore; preserve external edits and uncertain ownership |
| [Windows service](pkg/windowsservice/), [installation](pkg/windowsinstall/), [join](pkg/windowsjoin/) | Explicit phase/deadline/resource ownership; do not release duplicate-instance protection while work may remain active |
| [Logging](pkg/logging/), [stats](pkg/stats/) | Bounded sinks/queues and fixed-cardinality telemetry; errors without credential or identity dumps |
| [Release](internal/releasepkg/) | Exact allowlists, executable-bound inventories, canonical archives and source-bound support metadata; no recursive checkout packaging |

No new universal query framework, repository-wide dependency injection layer,
or "one interface for every backend" is justified by this review. Keep
generation ownership and shutdown order explicit. Extract only mechanics with
proven parity; semantic differences belong in their owners.

**Proposed library track:** [Go SDK/application separation](GO_LIBRARY_DESIGN.md)
owns the L0-L8 design and consumer acceptance criteria. L0's contract freeze
is complete: selected platform/API/ownership baselines, downstream negative
and source-equivalent canonical LDAP controls. L1 implements the independent
SDK boundary, private joinable shared work with one legacy implementation
owner, instance diagnostics and dual-module gates. L2 implements instance-owned
DNS/SRV/health and optional Netlogon with shared legacy mechanics, bounded
state and independent consumer controls. L0-L2 are complete within their
documented offline/source-bootstrap scope; the unchanged whole-project gate
passes, with no new default-lint findings.
L3 implements shared credential/cache/GSSAPI and KDC mechanics, safe keytab
loading, an opaque owner and optional locator routing; final qualification is
complete in the documented offline/source-bootstrap scope. The unchanged
full gate passes, SDK default lint is zero and root default debt is 1,124
with no introduced findings. L4 implements shared protected transport/read
mechanics, fixed-endpoint session ownership, optional borrowed Kerberos binders
and complete unique/mail reads without POSIX mapping. The independent LDAP
consumer and unchanged full gate pass; SDK default lint is zero and root debt
is 1,092 (32 removed, zero introduced versus L3). See the
[L4 qualification and limits](GO_LIBRARY_DESIGN.md#l4-extract-protected-ldap-and-directory-reads),
including the retained startup-generation failure receipt. L5 completes the
optional combined facade, explicit owned/borrowed composition and real recipient
example with independent source-isolated consumers and private DNS/KDC/protected
LDAP acceptance. The unchanged full gate passes; default lint remains SDK zero,
root 1,092, with zero introduced findings versus L4. See
[L5 contracts and qualification](GO_LIBRARY_DESIGN.md#l5-add-the-optional-ad-facade-and-real-consumer-examples),
including the retained automount large-page timeout and unchanged passing
rechecks. L6 implements one generation-owned SDK-backed credential cache through
root compatibility bridges, shared by bootstrap/domain/proxy variants and
Windows verification, with explicit borrowing and cancel/join retirement.
Standalone legacy fallbacks and application discovery, durable identities,
host/join policy and listener ownership remain intact. Targeted ownership,
real exchange-count, cancellation and platform/API controls pass; default lint
is root 1,091 / SDK zero, zero introduced and one removed versus L5.
L6 qualification is complete in the offline/source-bootstrap scope. The
startup ranged-read refusal was reproduced on unchanged L5 and isolated to
directory revision changes during asynchronous metadata writes, not credential
owner churn. Initial-scan completion logs now synchronize the executable
fixture's stable-membership assertions; a deterministic second-range mutation
control preserves fail-closed/no-partial/no-replay behavior. Combined race
count30 and the unchanged complete root/SDK gate pass. Gates, result assertions
and production readiness are unchanged. See
[L6 implementation, remediation and receipts](GO_LIBRARY_DESIGN.md#l6-complete-application-adoption-and-compatibility).
L7 implements replacement-free private candidate archives, independent
fresh-cache SDK/application consumers, native private-network recipient
acceptance, module-integrity/internal-visibility negative controls and SDK-tag
CI. Checkout-only development replacement is explicitly approved; release
candidates require an actual pre-v1 SDK version without replacements. The user
approved MIT licensing for root and SDK, with dependency licenses independent.
Historical trace case collisions are isolated by the test-fixture module
boundary rather than deletion. SDK/module release contracts are documented.
The unchanged complete root/SDK gate and archive race count2 pass; final
default lint remains root1091/SDK0 with zero introduced occurrences versus L6.
L7 is complete in its replacement-free offline candidate scope. See
[L7 candidate contracts and limits](GO_LIBRARY_DESIGN.md#l7-prove-independent-consumption-and-publishability).
L8 feature-module isolation remains an optional separate decision; no public
SDK tag/publication or live AD/native Windows claim is implied.
The separately approved [AD-aware DNS track](GO_LIBRARY_DESIGN.md#ad-aware-dns-track)
has completed D0/D1: the explicit-server cache-free DNS core passes the unchanged
full gate and isolated source-bootstrap consumer controls. Its facade contract uses all-name queries through
qualified recursive AD DNS servers, on-demand topology refresh and typed
queries plus host/SRV lookups, without answer caching or implicit external
fallback. D2-D5 cover topology, facade, compatible adoption and independent
qualification. D2's private topology owner is implemented and qualified;
the public facade is implemented and qualified in D3's offline private-fixture,
source-bootstrap scope, with its own acceptance controls rather than implied by
the core or L7/L8. D4's compatible adoption is qualified in offline compatibility scope:
shared bounded dispatch/answer selection replaces duplicate mechanics and
unreachable root query engines without switching cached response policy.
D5 adds replacement-free DNS archive consumers and controlled native
cold/warm, race/failover, topology and shutdown measurements. Strict receipts
and additive consumer quality/race gates preserve the existing maintained
selections. Production SLOs, native Windows and live AD qualification remain
separate; see [D5 acceptance](GO_LIBRARY_DESIGN.md#d5-independent-dns-qualification).
The library plan owns this track, not a second backlog here.
The approved [AD application composition extension](GO_LIBRARY_DESIGN.md#10-unified-ad-application-composition)
adds one cache-free AD DNS/discovery/credential owner, raw protected LDAP Search,
typed Users/Groups metadata and primary-SMTP/single-mail selection. Independent
Linux consumers exercise non-root operation and externally replaced private
DC/keytab generations; existing application and legacy SDK DNS policies remain
unchanged. This extends SDK composition, not optional L8 module isolation.
The subsequently approved namespace migration uses flat `adclient`, `addns`,
`dns`, `ldap`, `directory`, `kerberos` and `discovery` imports, with optional
adapters beneath their feature and no old-path aliases. Module roots and
runtime contracts remain unchanged; the library plan owns the migration map
and normalized frozen-API/retired-import qualification.
This is a separate migration, not a released library guarantee or authorization for
Phase 20's external qualification.

### Phase 2 — Correct identity mapping (F1)

**Completed contract, retained stable operator anchor.** Only provisioned
`uidNumber`/`gidNumber`, range **1..4294967294**; no RID-derived fallback.
Reject malformed, duplicate and ambiguous values. UID uniqueness is among
users; GID uniqueness among groups. Users can share a primary GID; UID/GID
namespaces can overlap. Scalar SID-to-UID does not require a primary GID.

Candidates/indexes accelerate reads but never replace authoritative uniqueness,
reverse mapping, expiry or source/revision checks. Enumeration may exclude
missing POSIX mappings but must not publish partial malformed/ambiguous results.
Name-only inventory and authentication remain independent of Unix eligibility.
See [strict parsing](pkg/ldapattr/identity.go) and
[mapping validation](pkg/sidmapper/mapper.go).

### Phase 9 — Cover critical owners before further extraction (Q7)

**Completed selected contract, not whole-owner coverage closure.** Preserve
[LDAP facade controls](pkg/ldapclient/read_contracts_test.go), strict
metadata/SID/membership reads, paging-control ownership and
[one owned trusted session](pkg/ldapclient/trusted_session.go).
Canceled work, protected-transport failure and closed sessions must retain
their causes and cannot become successful empty results. New R7 covers
remaining paths rather than reopening already-tested contracts.

### Phase 10 — Establish and enforce capacity ownership (Q8)

**Completed measured optimization; remaining envelope is R8 below.**
Generation/revision-fenced candidates replaced repeated warm identity scans;
retired router health/aliases are reclaimed. At the historical 100K fixture,
warm-name lookup fell from roughly **6.05 s to 0.093 ms**, but cold rebuild
still took **1.247 s** and retained candidate accounting was about **47 MB**.
Default capacity is **10K**, not that explicitly enlarged 100K fixture.

Historical continuous-write tests validated **zero** reads at 10K/100K on both
implementations; 100K refresh achieved about **7-8 writes/s**. Correct refusal
of unstable reads is not an availability SLO. These are prior owner benchmarks,
not freshly rerun production or whole-RPC latency measurements.
See [candidate tests](pkg/domain/identity_candidates_test.go) and
[Domain capacity harnesses](pkg/domain/); retain exact
stale/ambiguous-result refusal during any future optimization.

### Q6 / P2: Reproducible quality gates — closed by Phase 8

**Completed gate; broader triage remains R4.**
[Makefile](Makefile), [.golangci.yml](.golangci.yml) and
[native CI](.github/workflows/check.yml) select all maintained source/tests.
Staticcheck **2026.2.2 / v0.8.2** enables `SA*`; golangci-lint **v2.15.0**
adds ten explicit correctness analyzers, including vet, bodyclose, copyloopvar,
durationcheck, nilerr/nilnesserr and explained/specific nolint enforcement.
No file exclusions, new-code-only baseline or diagnostic truncation.

Missing tools, wrong versions, failed version commands and analyzer failure
reject visibly. Network installation is explicit via `make lint-tools`;
ordinary quality validation is readonly/offline. Preserve both fixed race
seeds `1789043125467111301` / `1789043125432650147`, each count2, and random
count3; package deadlines remain **120 s**, automount **300 s**.

## Current findings

IDs **R1-R9** identify this reassessment, not old closed Q findings. P1/P2/P3
are engineering priorities, not vulnerability severity scores.
**Confirmed** means source-backed behavior or a reproduced failure;
**risk** means actionable coupling/qualification debt, not a claimed runtime bug.

### R1 / P1: Diagnostic replay lacks a safe, bounded execution contract

**Closed by Phase 12; offline/private-peer scope.** Baseline probes reproduced
implicit system-socket fallback, invalid short response acceptance, stalled
I/O without owned cancellation, lost short writes and credential output.

**Objective/structure:** [replay.go](cmd/strace-decode/replay.go) owns explicit
target policy and bounded transport; [privacy.go](cmd/strace-decode/privacy.go)
owns shared rendering decisions; [comparison.go](cmd/strace-decode/comparison.go)
retains compatibility comparison. The CLI propagates context and termination
signals. Invalid/missing/ambiguous target options fail before dialing. Config
snapshots are bounded/offline and must explicitly supply `socket_path`; neither
domain discovery nor configuration defaults select a target.

**Decisions:** complete selected reference pairs are checked before contact.
Dial and combined request write/read each have a finite budget (default 5s,
maximum 1m), inherited cancellation and no reconnect/request retry. Response
lengths are checked before allocation: 8 through 4,008 + 1 MiB bytes; requests
must parse and fit the existing 1 MiB parser limit. Successful short writes
complete fixed and sideband segments; transport failures retain error causes.
Ignored mismatches are not counted as matches. Existing DC-name DNS variation
checking inherits cancellation and a separate `min(timeout, 5s)` budget.

All invocation arguments and complete credential-bearing/unknown/ambiguous
payloads are masked, including hex and mismatch paths. Native interfaces 31-33
are checked alongside legacy names: a query alias cannot hide an auth command.
Each comparison packet retains its own invocation's privacy policy. Sensitive
replay requires `--allow-sensitive-replay`, never enables sensitive output,
and preserves private wire bytes separately from display/compatibility views.
Existing allowed comparison variations are retained; their potentially
payload-derived notes are redacted independently of the matching decision.
See [usage/migration](README.md#strace-decoder-helper); raw traces still need
protection, and ordinary identity fields are not generally anonymized.

**Exit evidence:** existing decoder controls and expanded synthetic framing,
boundary, truncation, short/zero/failed-write, cancellation, invalid-config
no-dial and privacy tests pass, including a private Unix-socket CLI peer and
five shuffled owner race repetitions. Full unchanged `make check` passes for
83 maintained packages: both fixed seeds count2, random count3, 120s package /
300s automount deadlines. Selected Linux/Windows golangci-lint reports zero
issues; Linux 386 test and ARM64 executable cross-builds pass. The initial gate
stopped on a synthetic marker colliding with ordinary "invocation" output;
a collision-resistant marker replaced it without weakening assertions.
No host winbind, AD, native Windows or external interoperability certification.

### R2 / P2: Retained CLDAP now has a strict supported protocol contract

**Closed by Phase 13; offline/private-peer scope.** The old four-byte
truncation panicked with tight capacity and returned partial success with
spare receive capacity. Its request/header interpretation was also incorrect.
Those defects were reproduced before replacement, not merely inferred.

**Reachability correction:** the original review's no-external-call-site claim
was wrong. `domain.enable_cldap` -> domain metadata scanner ->
`ADClient.GetClientSiteWithFallback` -> exported CLDAP helper is reachable.
The user explicitly chose to **retain and correctly implement** it; default
activation remains false and existing exported APIs remain available.

**Structure/decisions:** [transport](pkg/ldapclient/cldap.go) owns one
cancellable five-second resolution/dial/UDP budget, normalized unicast source-IP binding,
correlation and datagram limits. [Wire decoding](ad/discovery/netlogon/wire.go)
owns the real rootDSE LDAP ping, entry/completion state machine and selected
MS-ADTS EX profile, reusing [bounded BER](ad/internal/ldaptransport/bounded.go)
before dependency decoding and the existing close-on-cancel helper. Eight
compressed UTF-8 names, GUID/flags, version/tokens and exact field boundaries
are validated; optional extensions/older profiles fail rather than being
guessed. Parent cancellation is terminal; CLDAP-only failure can use LDAP
then subnet fallback, with causes preserved. Scanner work inherits its
caller/lifecycle context. Bogus legacy metadata remains deprecated/zero.
The [README contract](README.md#optional-cldap-site-discovery) owns exact
limits, migration guidance and official wire references.

**Exit evidence:** independently laid-out EX and LDAP fixtures, independent
DNS-name decoding, all-prefix truncations with tight/spare capacity, malformed
BER/compression and valid long-form/high-offset/Unicode controls pass.
Private UDP peers exercise combined/split replies and oversized/malformed
datagrams; failure, short-write, cancellation, deadline and fallback controls
plus two fuzz targets pass. No partial response becomes public success.
Whole-project gate results/limitations are recorded above; live AD/Samba
interoperability and native Windows execution are not certified.

### R3 / P2: Legacy logging now reports output failures and recovery

**Closed by Phase 14; private-output scope.** The closed-console baseline
reproduced a nil error after loss; journal errors also previously disappeared
after unchecked stderr output, and health was fabricated as always healthy.

**Structure/decisions:** [Logger](pkg/logging/logger.go) retains destination
selection, synchronous legacy text/timestamps, typed JSON, debug filtering and
shared redaction. [Legacy output](pkg/logging/legacy.go) observes each enabled
console/journal destination, preserving all primary/fallback causes with
`errors.Join`; the shared complete-write guard also serves structured console
output. `Health` returns detached actual-destination counters and safe error
codes, not a fictional `legacy` sink. A separate health lock avoids blocking
inspection on an output syscall. Successful writes recover current state but
do not erase historical loss.

Both primary destinations are attempted before a safe stderr diagnostic.
Diagnostics are bounded in size and limited to failure transitions, never raw
errors/event payloads or recursive logging; suppressed diagnostics and failed
stderr attempts are observable. This is **not a new async logger**, retry
mechanism or latency guarantee: legacy syscalls may still block, standard
descriptors remain process-owned, and no queue/loss-summary policy is imported
from structured sinks. Exact operator/API semantics belong in
[the logging guide](LOGGING.md#legacy-consolejournal-output).

**Exit evidence:** closed/short/zero/failed console, journal-only/dual/console
selection, independent failures, failed/short stderr, repeated-outage bounds,
primary/fallback recovery, safe diagnostics/redaction, void/writer/typed
entrypoints, private real standard descriptors, concurrent writes and
nonblocking detached health controls pass. Structured failure/recovery,
queue/privacy and shutdown suites retain their contracts. Full maintained
gate limitations are recorded above and remain R7, not a reopened R3 defect.

### R4 / P2: The broader lint backlog needs contract-based ownership

**Priority batch complete; broader debt remains open, not 1,158 proven bugs.**

| Default analyzer | `_test.go` diagnostics | Other Go diagnostics | Current total |
|---|---:|---:|---:|
| errcheck | 783 | 167 | 950 |
| staticcheck | 33 | 119 | 152 |
| unused | 4 | 52 | 56 |
| **Total** | **820** | **338** | **1,158** |

"Other" includes fixture helpers, not exclusively runtime production.
At Phase 15's parent `b3bcffa`, errcheck was **787 test + 194 other = 981**,
giving **1,189** total. Phase 15 removed 19 SPN report and two host-preview
findings, with zero new diagnostics; selected findings are now zero. The
review's 1,182 and earlier 1,193 counts are historical, not current totals.
Phase 18A checks two denied-client closes, four socket-fault fixture closes
and four synthetic-KDC I/O/cleanup results: **1,168 -> 1,158**,
**ten removed / zero added**, counted without truncation and with
duplicate-preserving comparison.
Staticcheck's 152 include optional families outside selected `SA*`; unused
declarations require caller/export/build-tag checks before removal.

**Completed administrative-output batch:** the
[SPN commands](cmd/adctl/spn.go) preserve success text/order and local
list behavior, but fail on primary/short/zero output while retaining the
underlying error. A narrow injected collaborator seam follows existing join
command prior art; no production backend or credential policy was replaced.
Reports distinguish an already-completed mutation from publication failure;
there is no rollback claim or automatic replay. Missing verified results fail.
The [host preview](cmd/adbind/config_plan_unix.go) uses the existing offline
parser before activation, sharing its bounded loader with `--check-config`.
This also fixes the discovered ordering issue where preview could initialize
logging/profiling and require runtime credentials before printing its
"no listeners" plan. Conflicting certificate-management modes fail explicitly.
Streaming uses the standard library's short-write detection, not a second
custom output framework. Exact usage/behavior changes belong in
[README](README.md#runtime-reload-and-host-ownership-r6).

**Batch exit:** actual nil-error-after-lost-output failures were reproduced.
All byte offsets of each valid SPN/preview report are checked for short and
failed writes, exact prefix and no further publication/replayed operation.
Add/delete status combinations, empty/populated lists, nil/provider/credential
failure, cancellation, invalid policy, missing inputs, repeated offline
preview and no activation/credential/host-write controls pass. No assertions,
selected analyzers, exclusions or baseline-only lint filters were weakened.

**Remaining dispositions, not a blanket-safe inventory:**

| Family / owner | Disposition and next bounded task |
|---|---|
| Command/service shutdown, file publication and cleanup (`cmd/adbind`, `pkg/join`, `internal/releasepkg`) | Open: establish primary-vs-cleanup error ownership; test close/sync/rename/serve failure before changing propagation |
| Network deadlines and wire I/O (`pkg/server`, `pkg/protocol`, DNS/Kerberos) | Open: distinguish already-validated in-memory operations from fallible transport setup/output; add exact fault controls, preserve framing and cancellation |
| Domain index hints | Reviewed `persistHint`: actual storage failures already call `persist.ReportFailure`; hints are expendable, not authority. Retain observable best-effort behavior, no duplicate health subsystem or suppression added |
| Fixed parser header reads | Reviewed first six uint32 `ParseRequest` reads: bounded byte reader has at least 1,824 bytes. Those header reads are not new transport failures; do not generalize that disposition to all parser diagnostics |
| 787 test errcheck occurrences | Open: prioritize fallible file/socket/process setup, deadlines and publication; immediate test failure must precede downstream assertions. Best-effort failure cleanup is a separate disposition |
| 152 default Staticcheck / 56 unused | Open: risk-rank semantic findings separately from style/quick-fixes and public/tagged compatibility. No wholesale deletion or selected-default-set expansion |

**Remediation:** start with fallible output, filesystem publication, shutdown,
deadlines and test setup. Distinguish infallible in-memory writes, best-effort
cleanup after a primary failure and genuine lost errors. Name the owner and
API contract for every disposition. Turn risky unchecked test setup into
immediate test failure before trusting downstream assertions. Remove genuinely
unreachable code only after checking exported APIs, build tags and real callers.
`makezero` remains unselected: its earlier binary-header findings were
intentional initialized headers followed by appended payloads.

**Exit:** bounded batches show exact before/after diagnostics, regression tests
for real failures and explained local exceptions. No blanket `errcheck`
suppression, broad file/preset exclusion, or default-clean claim.

### R5 / P2: Repeated transport and compatibility paths amplify change cost

**Phase 18 selected shutdown batch complete; broader risk remains open.**
[DNS](pkg/dns/resolver_service.go) and
[Kerberos](pkg/krb5/proxy_service.go) previously duplicated the same close
ownership. They now share [netutil.ListenerDrain](pkg/netutil/listener_drain.go);
endpoint validation/bind/rollback and terminal signaling remain adapter-owned.
Native winbind, SSSD NSS and extension
responders repeat deadline/request-observation/write lifecycle mechanics.
They already share `netutil.Work` and semantic query services: reuse those,
not a second admission or identity framework.

[Compatibility handlers](pkg/handlers/handler.go) and
[SID handling](pkg/handlers/sid.go) retain both typed semantic and legacy
fallback branches. Large LDAP/decoder/platform files are inspection signals,
not standalone findings; source-derived ABI tables must not be reformatted
into a different semantic model merely to reduce line count.

**Remediation:** inventory which branches are production, public compatibility
or fixture-only. Add cross-adapter failure parity tests first. Extract at most
one proven common lifecycle mechanic per change, keeping protocol framing,
EOF, enumeration, varlink streaming and unsupported-operation policy explicit.
Document intended differences instead of forcing them into hooks.

**Exit:** each selected shared mechanic has two real adopters, identical
admission/drain/error/metrics behavior and all original wire/client controls.
No required file-size target or "zero duplicated loops" metric.

**Phase 18 implementation/decisions, based on `78be564` (2026-10-26):**

- **Selected caller inventory:** supervised `StartResolverEndpoint` and
  `StartProxyEndpoint` are real [proxy-listener](pkg/proxylisteners/service.go)
  binders. Legacy dual-transport constructors and exported handler/forwarder
  APIs remain in [domain infrastructure](pkg/domain/bootstrap.go), not merely
  fixtures. They retain all-or-nothing startup and independent once-owned
  host-integration flags. Synthetic blocked callbacks are test-only.
  Other native/SSSD/compatibility branches were not extracted or reclassified.
- **One mechanic, two adopters:** stop `Work`, close owned UDP/TCP sockets
  once, join serving loops, join admitted work, then release local recursion
  exclusions only on success. Concurrent/repeated close preserves causes;
  a timed-out worker can finish and be rejoined, but a permanent socket-close
  error remains visible. The timeout still belongs to `Work.Wait`, not an
  invented total wall-clock budget. No bind, forwarding, terminal-signal,
  admission, identity or metrics framework was added.
- **Intentional differences retained:** DNS uses 16-bit frames and
  connection-held TCP credit; Kerberos uses 32-bit frames and request-held
  credit. Their 266,236-byte/12MiB reservations and handler-error continuation
  policies remain distinct. Enumeration, EOF, varlink streaming and unsupported
  operations in other adapters are untouched. See [runtime ownership](README.md#runtime-limits-r2).
- **Parity before extraction:** the same [real-socket matrix](internal/nettest/listener_drain.go)
  passed at the parent with `-race -count=3`: managed TCP/UDP and legacy
  dual-transport, cooperative/late workers, four concurrent closers, unchanged
  admission/accounting, cancellation, terminal signals, timeout/rejoin and
  exclusion retention/release. After extraction it passed `-count=10`;
  [owner controls](pkg/netutil/listener_drain_test.go) also cover close causes,
  wrapped already-closed errors, once ownership and combined timeout/close
  failures. Separate DNS and Kerberos attribution each executes **11/13**
  shutdown-helper statements (**84.6%**); owner tests cover the complementary
  TCP close-failure branch. This is not whole-project or full-branch coverage.
- **Validation:** the first unchanged `make check` passed, including maintained
  Staticcheck/golangci-lint, release/resource contracts, builds, tests, vet and
  original repeated race/shuffle controls. Daemon fixed-seed count2 stages:
  **13.724s / 14.066s**; random count3: **22.125s**. Automount:
  **161.059s / 158.482s / 237.230s**, within unchanged 120s/300s budgets.
  Windows maintained selected lint and native Linux/386 controls passed;
  Windows/amd64 and Linux/arm64 test cross-builds covered both adapters,
  netutil, proxy listeners and daemon. Cross-builds are not native execution.
- **Final reassessment:** default lint initially found one new QF1001 in a
  test-helper predicate. Its equivalent simplification passed fresh count10
  races and whole-project `make quality`; the uncapped duplicate-preserving
  inventory is again **1,168**, **zero added/removed** (960 errcheck,
  152 staticcheck, 56 unused). A fixture-format command typo and an ARM wrapper
  that selected Go1.24.4 were setup errors, not behavioral failures; the latter
  was replaced with the explicit pinned Go1.26.9 binary. Evidence:
  `p18-pre-extraction-parity.log`, `p18-final-owner-controls.log`,
  `p18-full-make-check.log`, `p18-platform.log`, `p18-arm64-verified.log`,
  `p18-final-quality.log` and `p18-final-maintained-delta.json`.

No outstanding finding remains in this selected extraction. Broader R5
duplication, R4 debt, R7 shared-host handoff uncertainty and native/live
qualification remain open; the shared helper does not certify those paths.
The same caller review also exposed R10 below. It predates the extraction and
requires an explicit admission-policy fix, not a hidden shutdown behavior change.

### R10 / P1: Managed DNS/Kerberos client CIDRs are not enforced

**Phase 18A complete (2026-10-27), based on `5327aa8`.** In the parent,
[DNS](pkg/dns/resolver_service.go) and [Kerberos](pkg/krb5/proxy_service.go)
checked `endpoint.Allows` only inside socket-error branches. All four real
TCP/UDP callbacks executed for denied loopback clients allowed only
`192.0.2.0/24`; the pre-fix test matrix also exposed a nil-address panic.
This predates `ListenerDrain`; it proves ingress-policy bypass, not an
authentication bypass.

**Implementation decisions:** each managed adapter now checks a successful
peer/source before `Work.Add`/`Acquire`, framing, per-request copying and
dispatch. TCP denial closes the peer and reports unexpected close errors;
UDP denial silently drops the packet. Refusal neither terminates the endpoint
nor consumes admission credit/rejection counters. Socket failures retain their
original terminal causes. The [shared predicate](pkg/listeners/supervisor.go)
also rejects a nil address. Existing loopback/CIDR/mapped-IPv4 semantics,
legacy endpoint-less constructors, protocol framing, handler-error behavior
and shutdown ownership are unchanged. The shared UDP read buffer and socket
address allocations still exist; this is not a zero-allocation claim.

**Direct exit evidence:**

- The [shared real-socket matrix](internal/nettest/client_policy.go) passes
  for both adapters with `-race -count=10`: IPv4/IPv6 default and explicit
  allow/deny, idle TCP refusal before framing, denial with full admission,
  unchanged accounting, clean drain and denied-then-allowed peers on the
  same endpoint. No IPv6/alternate-loopback case was skipped.
- [Configured binder controls](pkg/proxylisteners/client_policy_test.go)
  pass `-race -count=3` using valid DNS/Kerberos requests: all four denied
  forwarder counts stay zero, allowed responses succeed, and endpoints remain
  bound. Disabled LDAP is explicitly excluded from contacted endpoints.
- Predicate boundaries include nil/typed-nil/malformed addresses, exact CIDR
  edges, mixed families and mapped IPv4. Closed-socket and real read/accept
  deadline controls preserve terminal causes without dispatching work.
  Matching-source statement coverage: `Endpoint.Allows` **100%**,
  each adapter's `serveUDP` **85.2%** and `serveTCP` **75.0%**.
- Whole-project `make quality`, Windows selected lint, native Linux/386
  controls and Windows/amd64 plus Linux/arm64 test cross-builds pass.
  Uncapped default lint is **1,158**, **zero added / ten removed**; cross-builds
  are not native Windows/ARM execution.

Evidence: `p18a-pre-fix-policy.log`, `p18a-final-focused-policy.log`,
`p18a-corrected-owner-integration.log`, `p18a-final-policy.cover`,
`p18a-r7-quality.log`, `p18a-r7-final-delta.json`,
`p18a-r7-platform-final.log` and `p18a-cross-verified.log`.
The original operator gap warning is replaced with enforced semantics.
Initial unchanged full-gate attempts exposed separate child-fixture failures.
After the user authorized resolving those R7 blockers before commit, the
first unchanged `make check` on corrected source passed. The ingress exit
and full maintained gate are satisfied; attribution/qualification limits
and all failed attempts remain recorded under R7.

### R6 / P2: Cache policy defaults have multiple sources of truth (complete)

**Phase 17 completed, based on `893a0bc` (2026-10-26).**
The review found agreeing positional LDAP defaults repeated in
`CurrentPolicy`, `NormalizePolicy` and configuration: 10K entries, 64 MiB,
1 MiB and 300 seconds. [The existing cache owner](pkg/ldapcache/store.go)
now supplies a fresh named-field `DefaultPolicy` and shared minima;
[configuration](pkg/config/cache_limits.go) owns default filling, its stricter
ceilings and checked `LDAPPolicy` conversion. Every production bootstrap,
proxy-generation/listener and Windows report conversion uses that helper.
Validation precedes integer-seconds multiplication, avoiding overflow.
No new package or dependency cycle was needed.

DNS defaults/bounds now have one [wire-cache owner](pkg/dns/wire.go), reused
by configuration; domain watch fallback uses the configuration default.
All values, zero semantics, explicit overrides and configuration error
categories are unchanged. Low-level LDAP normalization deliberately retains
no upper ceiling; configuration retains its 1M-entry/1GiB/86,400-second
ceilings. Domain's legacy nonpositive watch fallback remains distinct from
configuration's rejection of negatives. See [operator ranges](README.md#cache-freshness-and-migration-r4).

| Limit category | Owner / decision |
|---|---|
| Upstream wire constants | Frozen native layouts and [SSSD framing](pkg/protocol/sssd_nss.go) remain protocol-owned; never derive them from retention settings |
| Correctness/security caps | LDAP record/pool minima and record-fit relationship remain cache-owned; configuration ceilings remain configuration policy, not new low-level API restrictions; password-cache and admission budgets remain independent |
| Operator defaults | LDAP `DefaultPolicy`, DNS named defaults and configuration watched-DN default are shared only by their real consumers; [README](README.md#cache-freshness-and-migration-r4) records exact values/ranges |
| Validation-only budgets | [Makefile](Makefile) seeds/counts and 120s/300s test deadlines remain unchanged; no global timeout/constants registry |

**Exit verification:** pre-edit literal baseline controls passed, then direct
[configuration](pkg/config/cache_limits_test.go),
[LDAP](pkg/ldapcache/policy_test.go), [DNS](pkg/dns/cache_policy_test.go)
and [watched-DN](pkg/domain/cache_policy_test.go) controls passed with
`-race -count=3`. They freeze zero/default equality, partial overrides,
copy independence, exact minima/maxima, huge low-level policies, integer/YAML
overflow refusal, failed-publication immutability and real watch-cap behavior.
Existing exact query-record byte accounting also passes in the full suite.
Initial test-source syntax/vet mistakes were corrected before the full gate;
they were not cache behavior failures.

The first unchanged `make check` passed: maintained Staticcheck/golangci-lint,
resource/release contracts, builds, tests, vet and all repeated race stages.
Daemon fixed-seed count2 stages took **13.725s / 13.712s**, random count3
**18.910s**; automount took **158.027s / 158.115s / 237.672s**, within the
original 120s/300s budgets. Windows maintained selected lint passed;
Linux/386 controls executed natively; Windows/amd64 and Linux/arm64 test
cross-builds covered config, LDAP/DNS caches, domain, Windows service and
daemon. Cross-builds are not native platform qualification.

Uncapped default lint remains **1,168** occurrences: **960 errcheck,
152 staticcheck, 56 unused**, duplicate-preserving **zero added/removed**.
An initial 150-result capped inventory was not a debt reduction; the uncapped
inventory supersedes it. An initial platform wrapper used the wrong Go
version; only the corrected pinned-toolchain run is validation evidence.
Session evidence: `p17-policy-baseline.log`, `p17-final-boundary-race.log`,
`p17-full-make-check.log`, `p17-platform-inventory.log`,
`p17-maintained-unlimited.json` and `p17-maintained-delta.json`.
R4 debt and R7 shared-host handoff uncertainty remain open; no capacity,
wire behavior, or native/live qualification claim changes.

### R7 / P2: Remaining test gaps are concentrated at legacy and command edges

**Selected Phase 16 boundary batch complete; broader finding remains open.**
At the review source, `liveTest`, `parseNetlogonResponse` and `writeLegacy`
each had **0%** despite green package tests. Phases 12-14 now directly test
replay and CLDAP; the changed CLDAP request/EX parser branches reach 100%
in their owner profile, and legacy logging now has direct output-failure and
recovery controls. These are not a new whole-project coverage claim. Lower facade/command
coverage and missing native execution remain separate from mature query
adapter controls. A large test-file count alone does not cover these contracts.

**Remediation:** build a reachable entrypoint -> collaborator -> failure
matrix for decoder/live replay, logging and LDAP/diagnostic commands.
Use `-coverpkg` selectively to establish caller attribution before declaring
helper code untested; do not inflate the aggregate by instrumenting everything.
Prefer fake transport/output/OS seams over live credentials or shell success.

**Exit:** selected malformed/canceled/failed-output branches and valid controls
execute directly; matching-source coverage shows the changed statements.
Keep platform/child-process exclusions explicit. No arbitrary 80/90% project
threshold and no assertion weakening to improve a number.

**Separate gate finding — aggregate race headroom:** Phase 13's initial
unchanged `make check` and a pristine archive of parent `092d693` both timed
out `cmd/adbind` at **120.077s / 120.078s**, with the same random seed
`1792969837041346663`, count3 and maintained-package selection. Active tests
were private shipped-process/cache/auth fixtures, not a demonstrated CLDAP
deadlock. The previous Phase 12 gate had only **0.488s** of daemon headroom.
In Phase 16, measure per-test/process setup and cleanup, then reduce
demonstrated fixture/lifecycle cost without dropping cases, counts, races or
fixed seeds, or increasing the 120s/300s budgets. Until that is resolved,
retain the failed gate as open evidence rather than rerunning into a pass.
Phase 14 reproduced the same aggregate limit at **120.087s**, random seed
`1792998539237951288`; logging's random stage passed in **72.360s**. No gate
budget/count/seed or assertion was weakened to close the logging phase.
Phase 15's first full attempt passed unchanged, with daemon random count3
**115.781s**; no fixture/lifecycle optimization was made. Earlier failures
remain an open variance/headroom finding, not silently resolved by one pass.

**Phase 16 implementation/evidence, based on `d5c13ee` (2026-10-26):**

| Reachable entrypoint | Collaborator / direct failure controls |
|---|---|
| Decoder `live-test` | Existing private replay transport and protocol parser: malformed/reference frames, cancellation, stalled/short/failed I/O, explicit targets and valid/privacy controls |
| Legacy logging APIs | Existing destination writers: closed/short writes, primary/fallback failures, recovery, exact presentation and independent health |
| ADClient read/auth facades | Existing read/auth/paging matrices; added nil/malformed-filter tests prove no peer operation, no caller mutation, preserved classification and surviving shared-session reads |
| Linux `--check-config` | Offline loader and command writer: malformed/ignored inputs, non-secret valid JSON, pre-cancellation before input, output failures at beginning/intermediate/final-byte offsets, exact prefix and no retry |
| Actual daemon fixture lifecycle | Explicit command-package/build-identity checks, independent state/executable copies and peer CAs, bounded host trust, setup failure, cleanup/status preservation, live/rehearsal/activation trust inheritance |

The policy command's `(0, nil)` output success and canceled-input access were
reproduced before repair; JSON schema/escaping/newline and offline behavior are
unchanged. Selective decoder/protocol, LDAP facade/query/context, logging and
policy/host-plan profiles attribute `liveTest`, `writeLegacy`, `writeLogLine`,
ADClient `WithContext`, `Search` and `SearchWithPaging` at **100%**;
caller-attributed `ParseRequest` is **90.6%**, `checkLinuxProxyConfig` **69.6%**.
These are selected statement profiles, not project coverage or proof of every
architecture branch. Test-only harness lifecycle branches have direct
assertions; Go does not instrument them.

Matched daemon race profiles (seed `1792969837041346663`, count1, short mode,
120s) improved **42.978s -> 8.565s** package time and **40.70s -> 5.17s**
sampled parent CPU. Host CA discovery alone consumed **11.77s** cumulative
baseline parent CPU, plus unprofiled child cost. Offline tests now use a small
owned public host-CA snapshot; production trust refresh/fingerprints,
independent peer CAs and credential/state isolation are unchanged. Live and
activation inheritance decisions are described in the README's offline gate.

Faster startup exposed cache peers inventing successful metadata entries whose
persistence correctly fenced cold reads. The cache-only peer now explicitly
refuses unsupported metadata, preserving bootstrap, writable-DC and user-auth
probes. New deterministic in-flight directory/pool-invalidation controls require
unavailable/no partial result, no stale fill, joined work and fresh recovery.
Ten repetitions of shipped cache cases and fence controls pass. No original
client/round/cap assertion, production fence, retry or readiness was weakened;
production refresh/read availability remains R8.

Historical seed count3 regressions passed **21.755s / 22.022s**. The first
unchanged full `make check` passed: daemon fixed seeds **13.474s / 13.803s**,
random count3 **32.897s**; automount **169.286s / 168.690s / 262.292s** within
the original 120s/300s budgets. Go does not print passing random seeds.
Whole maintained Linux/Windows selected lint passes; default debt stays
**1,168**, with duplicate-preserving comparison showing **zero additions/
removals**. Selected Linux386 execution and Windows amd64/Linux ARM64 test
cross-builds pass; cross-builds are not native execution.

**Retained limitations:** an intermediate seed run failed at **23.469s** with
isolated LDAP/observer addresses already in use, not an aggregate deadline.
Reservation/release cannot guarantee exclusive child handoff on a shared host;
later passes do not diagnose that event. Qualify owned socket transfer or an
isolated environment separately before claiming reliability under arbitrary
competitors. Wrong-cwd manual diagnostic binaries were invalid setup evidence,
not production/gate failures; explicit package/build-identity validation fixes
the demonstrated wrong-package build. Earlier failures remain recorded. Other
diagnostic commands, unselected facade and native/live paths remain R7/R9;
there is no whole-project coverage threshold or blanket closure.

**Phase 18A gate follow-up (2026-10-27):** two initial unchanged `make check` attempts
failed; neither is a passing full-project gate. The first fixed-seed daemon
stage failed `TestLinuxProtectedLDAPExecutable/tls-winbind-true` waiting for
machine-policy replacement. A pristine `5327aa8` first-stage comparison passed
(**20.332s**), as did ten matching-source repetitions of that subtest
(**5.444s** total). Those passes do not establish the timeout's cause.
The fixture disables DNS/Kerberos; no changed ingress branch executes there.

After those diagnostics, the second full attempt passed quality, resources,
query-support, build, normal tests, vet and the first race seed
(daemon **13.773s**, automount **160.922s**), then failed the second daemon
seed (**16.509s**): `TestLinuxShippedCredentialCache/authority-upgrade-restart`
logged an observer bind `address already in use`. Running only unreached tail
stages exposed a separate `fork/exec .../adbind: text file busy` in that same
fixture during random count3 (**18.070s**, seed `1793088376454476707`);
its cause is unresolved, not proven external interference or a CIDR regression.
Both failures occur before the credential assertions. The second fixed-seed
automount stage and random automount count3 passed separately in
**159.450s / 240.948s**. Counts, seeds, races, assertions and 120s/300s budgets
were unchanged; failed stages were not retried into success. Evidence:
`p18a-full-make-check.log`, `p18a-pristine-parent-verified.log`,
`p18a-protected-reload-diagnostic.log`, `p18a-post-diagnostic-make-check.log`,
`p18a-remaining-race-matrix.log` and `p18a-final-automount-random.log`.

**Authorized R7 correction and reassessment:** the selected blockers now have
direct ownership controls, without adding production listener flags or retries:

- [Executable publication](cmd/adbind/linux_directory_fixture_test.go)
  holds `syscall.ForkLock.RLock` through opening/writing/closing each private
  binary. [Direct controls](cmd/adbind/linux_daemon_publication_test.go)
  prove a child's inherited writable descriptor causes real `ETXTBSY` even
  after the parent closes it; closing that owner restores execution, while
  a read-only owner does not prevent it. Blocked writes exclude forks and
  failed writes release the lock. Immutable cached bytes, independent
  executable copies and actual shipped-package identity remain unchanged.
- LDAP/observer reservations now use one fork-read lock for the entire pair,
  released only after both sockets close, including failed setup and cleanup.
  This prevents unrelated Go child creation from transiently inheriting
  sockets past reservation release. One paired lock avoids recursive read
  acquisition with a waiting fork. [Controls](cmd/adbind/linux_child_reservation_test.go)
  require exclusion, idempotent release and successful rebinding.
- [The synthetic KDC](internal/ldaptest/machine.go) now owns the same port for
  UDP and TCP. Previously its TCP-only setup implicitly exercised failed UDP
  followed by TCP on each operation; the production auto-transport permits
  two seconds per failed UDP attempt. Tests no longer depend on immediate
  loopback ICMP refusal. Direct UDP/TCP encrypted-reply/nonce controls first
  failed for missing UDP, then pass count10. Production fallback remains
  unchanged and has its separate explicit response-too-big control.

The original descriptor owners and reload timeout's exact cause were not
observed; these controls demonstrate and eliminate concrete fixture-lifetime
gaps, not retrospective proof of external interference. All protected
machine-policy, credential-cache and publication/reservation controls passed
matching-source race count10; direct KDC controls pass count10 separately.
One intermediate KDC test syntax error was setup failure, not a passing
combined run. The first full unchanged `make check` after these corrections
passed: daemon fixed seeds **15.836s / 15.697s**, random count3 **23.107s**;
automount **159.324s / 161.361s / 241.059s**. No counts, deadlines, seeds,
assertions or cases were weakened. Final setup-error reassessment also records
the first socket before creating the second, so failed second acquisition
cannot hide the first owner from deferred cleanup. The unchanged full gate
passed again on that final source: daemon **15.880s / 16.128s / 23.159s**,
automount **162.247s / 160.069s / 238.399s**.
Final maintained selected Linux/Windows
lint, native Linux/386 count3 controls and Windows/amd64 plus Linux/arm64
test cross-builds pass; default lint is **1,158**, **zero added / ten removed**.
Evidence: `p18a-r7-boundaries-red.log`, `p18a-r7-boundaries-green.log`,
`p18a-r7-quality.log`, `p18a-r7-fixed-make-check.log` and
`p18a-r7-final-release-check.log`, plus `p18a-r7-platform-final.log` and
`p18a-r7-final-doc-contracts.log`.
Selected gate blockers are resolved; broader R7/native/live gaps and absolute
handoff guarantees against arbitrary external binders remain unqualified.

### R8 / P2: Bounded capacity is not a refresh/read availability guarantee

**Phase 19 complete (2026-10-27), based on `601a1ef` plus the phase
worktree; enlarged full-refresh limitation retained.** The accepted scope is
offline characterization under existing five-second operation budgets, not a
new production SLO or availability floor. The Phase 10 continuous-write
fixture remains historical evidence, not the realistic workload proxy.

[The reusable procedure](README.md#offline-identity-refresh-availability) runs
three trials each at exact 10K/default (300-second TTL, 64 MiB) and
100K/enlarged (512 MiB), balanced across two domain scopes. Four paced hotset readers,
two minute-spaced 1% delta waves, unpaused two-second small-delta waves,
full refresh, cold/restart and quiet recovery use actual persistence,
checkpoint, index and identity paths. Returned identity fields carry a
freshness oracle; names, numeric IDs, SIDs, scope, absent and ambiguous cases
are checked. Only `ErrIdentityChanged`, never generic invalid mapping, counts
as revision-fenced. A deterministic failing control exposed the final generic
revision-mismatch branch; it now uses the existing specific fence helper while
preserving `ErrInvalidMapping` compatibility. Malformed identities remain errors.

Final Linux/amd64, Go 1.26.9, CPU4/non-race results below aggregate three trials.
P/N/A/F means positive / negative / expected-ambiguous / revision-fenced
attempts. Semantic fraction includes P+N+A and quiet recovery; it is not uptime.

| Objects / workload | P / N / A / F | Semantic fraction range | Refreshes / duration range |
|---|---|---|---|
| 10K / minute delta | 9794 / 2448 / 2448 / 20 | 99.7757-99.9796% | 12 committed / 219-242 ms |
| 100K / minute delta | 9392 / 2339 / 2346 / 116 | 99.0054-99.3220% | 12 committed / 2055-2162 ms |
| 10K / continuous delta | 359 / 81 / 85 / 50 | 86.6667-96.0591% | 30 committed / 210-238 ms |
| 100K / continuous delta | 349 / 79 / 80 / 44 | 86.8852-94.3925% | 6 committed / 2052-2143 ms |
| 10K / full | 243 / 42 / 51 / 307 | 50.7109-54.3779% | 6 committed / 1006-1147 ms |
| 100K / full | 11 / 3 / 3 / 1896 | 0.5941-1.0152% | 6 deadline refusals / 5049-5193 ms |

Warm outcomes are 100% semantic with validated p95 below 0.7 ms. Minute-delta
validated p95 is below 0.49 ms, but maxima reach 156 ms / 1.388 s at 10K/100K.
Cold/restart maxima are 138 ms / 1.169 s; post-workload quiescent lookup maxima
are under 0.57 ms, after the quiet interval and accounting scans, not total
time-to-recovery. No read deadline, over-budget read, stale identity, ambiguous success
or record loss occurred. Full-refresh timeouts are failures, not successful
progress; non-preemptible store transactions can overrun cancellation slightly.

Matched three one-shot component samples separate the costs: two-entry
persistence takes 7-17 ms / 73-130 ms at 10K/100K; 500-entry persistence takes
51-54 ms / 113-121 ms. Legacy rebuilding takes 194-201 ms / 1.810-1.815 s and
candidate rebuilding 119-125 ms / 1.135-1.155 s. Four minute-delta commits cause
eight candidate rebuilds per trial, exposing shared-store invalidation across
both owners. Thus full-scope maintenance and candidate rebuilding dominate
small-delta persistence here; these isolated times are not additive wall time.
No speculative ownership/index/scheduling change is justified to characterize
the accepted default workload, and no correctness fence or admission cap changes.

Per-workload cumulative process allocations remain material: minute deltas
allocate about 467 MB / 3.88 GB and full refresh 782-787 MB / 5.38-6.21 GB.
These exclude accounting scans, not all reader/writer overhead. Maximum
retained object/index bytes are 8,689,104 / 2,689,810 at 10K and
78,666,496 / 8,757,500 at 100K. Candidate maxima are 4,707,493 / 47,074,993
**per domain**, each below its policy quarter; database maxima are
33,660,928 / 253,153,280 bytes. Accounting and heap snapshots are not an RSS cap.

Evidence: `p19-availability-final.json` and `.log`,
`p19-maintenance-components.log`, `p19-accounting-red.log` and
`p19-contract-final-race.log`. The earlier `p19-availability-first.*` is retained:
stress following a timed-out 100K full refresh correctly became full recovery,
not small-delta throughput. Final ordering isolates actual delta stress;
missing/expired checkpoint controls still verify full-source recovery.
Receipt counts, latency shapes and unchanged object/index/candidate caps were
machine-checked. Both `production_slo` and `release_qualified` remain false.
Higher write duty, 100K full-refresh progress, real transports/AD, longer
soaks, arbitrary key distributions and other hardware remain explicitly
outside this measured envelope.

Closure validation: focused race controls pass count10, and the unchanged
whole maintained `make check` passes all 83 packages, both fixed seeds count2
and random count3. Daemon timings are 15.905 / 16.277 / 22.170 s; domain
23.924 / 24.980 / 35.815 s; automount 161.911 / 162.457 / 242.393 s, with
original 120/300-second deadlines. Selected Linux/Windows lint is clean;
uncapped default lint stays **1,158**, **zero added / zero removed**.
Native Linux/386 count3 controls and Windows/amd64 plus Linux/arm64 test
cross-builds pass; cross-builds are not native execution. Evidence:
`p19-final-make-check.log`, `p19-platform-final.log` and
`p19-default-inventory-comparison.txt`. Broader R4/R7 and R9/F6 gaps stay open.

### R9 / P1: External qualification is not closed by local integration

**Confirmed boundary; authorization-dependent, not a coding defect.**
[Query CI](.github/workflows/query-qualification.yml) names an environment and
dedicated runner; required reviewers/protected deployment refs are external
settings. Exact local shell success does not prove approval enforcement,
hosted artifact upload or OIDC issuance. Eight container profiles do not boot
the packaged service units or exercise complete host NSS/cache aggregation.
Do not use a privileged fixture runner for untrusted PR code.

### F6 / P1: Offline checks do not close release qualification

**OPEN; historical Phase 5 remains BLOCKED / UNQUALIFIED.**
R9 groups the outstanding hosted, booted-host, native-platform and live AD
gates. A historical limited read-only R6 container run is not a current
two-DC/trust/failure/soak qualification.

Live work requires designated disposable targets, explicit authorization,
approved credentials, calibrated workloads, rollback and a 24-hour full-daemon
soak. [The offline analyzer](R8_QUALIFICATION.md#offline-daemon-evidence-analysis)
deliberately reports `release_qualified:false` and `full_daemon_soak:false`.
Separate reviewer-environment provisioning, native Windows execution,
booted service ordering/restart and live directory tests into independent
receipts. NSCD remains deferred pending a full host aggregation contract.

### Suspicions explicitly rejected during this review

Avoid implementing plausible but incorrect "fixes":

- Nil LDAP backend metrics are supported by a nil-safe receiver, not a
  `ProxyHealth` panic.
- Linux `Run(ctx)` join uses context-aware option resolution; its legacy
  background wrapper does not prove dropped production cancellation.
- Windows resources intentionally remain owned while an engine may survive a
  timeout; unconditional release would allow overlapping live owners.
- Host journal lookup is linear over a maximum of eight records, not an
  unbounded scalability problem.
- Positional native command numbering is checked against every frozen C
  source command for interfaces 31-33, not unprotected magic numbering.
- Persistence maintenance failures already have bounded warnings, counters
  and observer exposure; a second per-store health system is not justified
  merely because reporting is global.

## LLM-executable remediation roadmap

One task means one observable contract, its tests and documentation. Keep the
new phase IDs distinct from completed Phases 1-11 and LQ00-LQ08.

| Phase | Findings / prerequisites | Bounded task and exit |
|---|---|---|
| **12: Safe diagnostic replay (complete)** | R1; none | Explicit target/config policy, bounded cancellable I/O and masked rendering. R1 controls, private Unix peer, decoder compatibility tests and full maintained gate pass; no host/AD endpoint contacted |
| **13: Retain correct CLDAP (complete)** | R2; none | Explicitly retained EX profile, real LDAP ping, bounded context/transport/parser and preserved APIs. Independent fixtures, truncation/fuzz/private-peer/fallback controls pass; full-gate deadline failure also reproduces on parent (R7), not waived |
| **14: Truthful legacy logging (complete)** | R3; none | Preserved synchronous destinations/presentation, inspectable output causes, per-destination health/recovery and safe bounded diagnostics; private failure/parity/race/platform controls pass. Pre-existing full-gate aggregate deadline remains R7 |
| **15: Retire prioritized lint debt (priority batch complete)** | R4; none; coordinate overlapping owners with 12-14 | Fresh inventory/classification; complete administrative report/preview output batch, 21 diagnostics removed and no additions, failure/valid/race controls and unchanged full gate pass. Remaining R4 batches stay open; no default-clean claim |
| **16: Cover residual owner boundaries (selected batch complete)** | R7; 12-14 for their changed contracts | Direct replay/logging/LDAP/policy matrix, corrected short-output/cancellation boundaries, selective caller attribution, measured fixture-cost reduction and unchanged full gate pass; shared-host handoff and broader/native/live gaps remain explicit |
| **17: Consolidate shared policy (complete)** | R6; none | Existing LDAP/DNS owners, checked config-to-runtime conversion, watch-default parity and minimum/maximum/overflow controls; unchanged values/full gate, no dependency cycle |
| **18: Reduce proven lifecycle duplication (selected batch complete)** | R5; 16 for parity controls | DNS/Kerberos listener shutdown shared after parent parity controls; original framing/credits/errors retained, focused races and unchanged whole-project gate pass; broader R5 remains open |
| **18A: Enforce managed client policy (complete)** | R10; authorized R7 fixture-lifetime correction | Both real adapters reject peers before admission; denied callbacks/upstreams stay unused and allowed/wire/drain controls pass. Direct executable/socket/KDC controls and unchanged full gate pass; earlier failures and broader R7 limits stay explicit |
| **19: Establish refresh availability envelope (complete)** | R8; none | Three default/enlarged two-domain trials, explicit positive/negative/ambiguous/fenced/deadline and memory accounting, cold/restart plus isolated maintenance costs; specific fence attribution and unchanged full gate pass, 100K full refresh remains outside five seconds, correctness fences/caps unchanged |
| **20: External qualification** | R9/F6; explicit authorization/provisioning | Separate hosted CI, booted-host, native Windows and live AD/soak tasks; receipt includes exact source/artifacts/platform, failures and rollback. No blanket completion from one passing gate |

Phases 12-14 are small priority fixes, not permission to expand the project.
Phase 20 need not wait for unrelated cleanup, but cannot begin without its own
authorization and environment. Any new failure found during a phase becomes
a scoped finding here; do not label the whole project "no findings left."

### Execution contract

1. Inspect current source, callers, tests and prior helpers at the actual HEAD.
2. Reproduce the selected contract before editing; negative controls must fail
   for the expected reason, not setup failures.
3. Make the smallest complete change. Preserve identity/wire behavior,
   privilege/privacy boundaries, owned cleanup and unrelated work.
4. Validate targeted owner tests, applicable races/builds/lint and exact output
   shapes. Escalate to the full gate for lifecycle/shared behavior changes.
5. Re-evaluate sibling surfaces and the phase exit criteria. Keep failed
   attempts visible; do not retry unchanged failures into a passing narrative.
6. Update the finding/status with source, commands, results and limitations.
   Commit only when requested.

## Completed work ledger and document ownership

| Work | Durable result |
|---|---|
| Phases 1-4; F1-F5/F7 | Explicit POSIX identity, persistence/error truthfulness, bounded owner extraction and failure controls; commits `cef222f`, `4c74e30`, `bd304bc`, `ae17a47`, `787a178`, `0dc199e` |
| Phase 5 preparation | Offline evidence analyzer only (`b9f44b8`); live qualification remains open |
| Phases 6-8 | Router synchronization, cancellation/rollback and reproducible gates (`d1dfff5`, `ef928c5`, `7573fd9`) |
| Phases 9-11 | Selected critical contracts, measured candidates/health retirement and exact release delivery (`8d55cce`, `772b625`, `bd3ba92`) |
| LQ00-LQ07 selected scope | Frozen original profiles, shared queries, native/SSSD core and optional extensions, nslcd/userdb; NSCD explicitly deferred |
| LQ08.1-LQ08.3 | Offline capacity, container deployment and locally verified CI/release integration (`10b609e`, `53a9837`, `3a820ab`); external qualification remains R9 |
| Phase 12 / R1 | Explicit, bounded and privacy-safe diagnostic replay; synthetic/private-peer and full maintained gate pass; no external interoperability claim |
| Phase 13 / R2 | Retained optional CLDAP with real LDAP/EX wire contract, bounded transport/context and direct offline qualification; pre-existing aggregate race deadline remains R7, live AD remains R9 |
| Phase 14 / R3 | Truthful synchronous legacy destination health/errors/recovery, safe transition-bounded stderr diagnostics and structured parity; existing aggregate race deadline remains R7 |
| Phase 15 / R4 priority batch | Truthful SPN result and offline host-preview publication, 21 diagnostic occurrences retired; exact remaining inventory/dispositions above, full unchanged gate passed without closing prior R7 variance |
| Phase 16 / R7 selected boundaries | Checked policy output/cancellation, malformed LDAP/shared-session and in-flight invalidation controls, explicit shipped artifact identity and bounded offline host trust; matched profiling and unchanged full gate pass, with residual shared-host handoff uncertainty retained |
| Phase 17 / R6 | Shared LDAP/DNS defaults and minima, checked configuration conversion at all runtime/report sites, explicit limit-category ownership and boundary/equality controls; unchanged full gate, portable checks and no new default lint debt |
| Phase 18 / R5 selected shutdown | Existing network owner shares one DNS/Kerberos close/drain/rejoin mechanic; parent/final real-socket parity, error/admission/exclusion controls, full unchanged compatibility gate and no new lint debt; other lifecycle/compatibility duplication remains open |
| Phase 18A / R10 and selected R7 blockers | Managed DNS/Kerberos TCP/UDP CIDRs enforced before admission, nil-peer rejection and real denial/allow/recovery controls; fork-excluded fixture publication/reservation and dual-transport synthetic KDC; unchanged full gate passes, ten lint occurrences retired, earlier failures/qualification limits retained |
| Phase 19 / R8 measured envelope | Reusable two-domain default/enlarged qualification, exact outcome/freshness/budget/memory accounting and matched maintenance components; specific revision-fence cause retained without accepting malformed mappings; 100K full-refresh timeout and non-SLO/non-release boundaries explicit |

The query implementation, profile matrix and detailed limits belong in
[LINUX_QUERY_PROTOCOL_DESIGN.md](LINUX_QUERY_PROTOCOL_DESIGN.md) and generated
[LINUX_QUERY_SUPPORT.json](LINUX_QUERY_SUPPORT.json). This document no longer
duplicates each query phase's execution narrative.

| Document | Authority |
|---|---|
| This file | Current project-wide quality findings, architecture decisions and next refactoring phases |
| [README.md](README.md) | Product/configuration/build entry points |
| [Go library design](GO_LIBRARY_DESIGN.md) | SDK/module boundaries; L0-L6 complete; L7 replacement-free candidates under final qualification; optional L8; unpublished APIs |
| [SDK module guide](ad/README.md) | Importer-facing ownership/errors/dependencies, version/compatibility and approved release procedure; not a competing planning backlog |
| [DEPLOYMENT_GUIDE.md](DEPLOYMENT_GUIDE.md) | Operational procedures, approval prerequisites and rollback |
| [LOGGING.md](LOGGING.md), [quick reference](LOGGING_QUICK_REFERENCE.md) | Logging policy, sink behavior, privacy and operational diagnostics |
| [Query design](LINUX_QUERY_PROTOCOL_DESIGN.md), [commands](PROTOCOL_COMMANDS.md), [DC discovery wire reference](DSGETDCNAME_PROTOCOL.md) | Specialized protocol contracts, not competing project-wide backlogs |
| [DNSDIAG.md](DNSDIAG.md) | Diagnostic command usage |
| [R6 record](R6_DOCKER_QUALIFICATION.md) | Historical source-bound live/container evidence, not a reproducible current CI gate |
| [R8 record](R8_QUALIFICATION.md) | Historical measurement method and current offline analyzer format; external gates summarized by R9/F6 here |

**Consolidation rule:** new cross-project findings go here. Keep implementation
objectives/decisions in the owning guide; link instead of copying phase reports.
Preserve source/date and qualification limits for historical results. Stable
operator anchors above remain intentionally small; do not regrow completed
execution narratives or add another planning document.
