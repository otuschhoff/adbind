# Consolidated Code Review and Refactoring Plan

**Reassessed:** 2026-11-16, source `23f522d35ad5d1f5c1d2fa8b30620e13b2cf7b4c`.
**Latest full lint rerun:** 2026-11-17, `d3f5f9d` plus configuration/NilAway repairs;
plugin loading and scope are fixed. The expanded blocking gate still fails
on diagnostics and its independent old-policy contract, as detailed below.
**Latest owner batches:** configuration filesystem and Kerberos diagnostic
causes, followed by temporary-file ownership and logging-configuration context
and constructor/fixture ownership follow-ups, Unix configuration and Linux
join-identity fixtures, and diagnostic LDAP close-error/local-variable handling
on `37ada1e` plus the R4 changes below; these selected reports do not replace
the full inventory.
**Scope:** application, nested AD SDK, public consumers and delivery tooling.
**Status:** assessment plus automated analyzer reporting; delivery closure R20,
platform retirement R17/R18 and legacy drain R15 implemented and qualified
below. Other product findings remain unimplemented.

This is the single prioritized engineering backlog. Completed work retains
its original scope; a green selected gate does not certify every legacy path.
The [previous plan at the reviewed source](https://github.com/otuschhoff/adbind/blob/23f522d35ad5d1f5c1d2fa8b30620e13b2cf7b4c/REFACTORING.md)
preserves detailed phase narratives, failed attempts and historical receipts.
Use that record rather than duplicating execution transcripts here.

## Executive summary

**Retain the architecture; repair specific ownership and contract gaps.**
Semantic query services, generation fences, protected transport owners,
transactional host changes and explicit privilege/live gates remain valuable.
No evidence justifies a wholesale rewrite or generalized lifecycle framework.

Normal tests, configured correctness lint and vet passed at the previously
qualified sources. The expanded blocking configuration is not green:
NilAway now runs on owned packages, but promoted diagnostics remain and the
old ten-analyzer policy contract still fails. NilAway-specific normal/race
controls and vet pass. Separate diagnostic inventories and the earlier
23-analyzer report receipts are not a successful full-gate receipt.
Source review identifies cancellation/drain gaps, a software
credential budget inconsistency, endpoint-validation ordering, wrapped LDAP
error handling and diagnostic false success. The replacement-free archive
gate's application failure at the review baseline is now fixed by R20 below.
These are distinct from optional analyzer suggestions and external rollout
qualification.

| Area | Assessment / next action |
|---|---|
| Correctness and lifecycle | Platform retirement R17/R18 and legacy drain R15 complete; fix remaining R11-R14/R16/R19 using owner-local controls and preserve identity, wire and mutation guarantees |
| Delivery reproducibility | R20 complete: exact downstream versions staged; full fresh-cache offline archive gate and rejection controls pass |
| Error handling / lint | R4 remains open: baseline default inventory **1,123**; last separate 23-analyzer reports produce **22,477 Linux** and **18,837 Windows** diagnostic occurrences, not demonstrated bug counts |
| Updated lint configuration | NilAway scope/pin/tool wiring repaired; blocking root/SDK lint reaches diagnostics on both platforms. Post-fix diagnostic inventories: **11,778 Linux / 10,419 Windows** occurrences; expanded policy/test reconciliation remains open |
| Maintainability | R5: extract only proven common mechanics after parity tests; preserve compatibility-specific behavior |
| Coverage | Review-baseline Linux owner-local statements: root **68.73%**, SDK **74.92%**; R7 tracks meaningful failure coverage, not an arbitrary target |
| Capacity | R8 retains the measured default/enlarged envelope; 100K full refresh is not qualified within five seconds |
| SDK / consumer status | Immutable `ad/v0.9.0` and offline opsctl membership qualification are complete for their documented scope; new review findings do not retroactively alter that tag |
| Native CI | The go-winio close race is fixed; hosted Linux, Windows 2022 and Windows 2025 passed at this source |
| Deployment qualification | R9/F6 remain open for designated protected, booted-host, actual-identity/live and soak receipts |

P1/P2/P3 below are **engineering priorities, not vulnerability severities**.
“Confirmed” means a causal source trace or a stated isolated reproduction;
source-only findings are not presented as live/runtime qualifications.
This is not an exploitability audit. No live AD writes, host installation,
service activation, join or opsctl changes were performed for this review.

## Review scope and evidence

### Coverage of the review

| Baseline tracked selection | Go files | Test files | Lines, including tests |
|---|---:|---:|---:|
| Root maintained `pkg/`, `cmd/`, `internal/` | 1,063 | 590 | 201,179 |
| Nested `ad/` SDK | 305 | 157 | 50,867 |
| `integration/library-consumers/` | 14 | 6 | 2,741 |
| All tracked Go, including remaining scratch/fixture sources | 1,386 | 753 | 255,097 |

Linux selects **84 root packages and 49 SDK packages**. The four root
scratch programs and fixture module are not maintained root test selections.
A root `go test ./...` is not a substitute for testing the nested SDK and
consumer modules separately.
The reporting follow-up adds the validator command and its regression controls:
three Go files, including two test files, and one root package. The inventory
and full coverage figures above/below remain baseline measurements, not
silently recomputed whole-project coverage claims.

Whole-project coverage means complete maintained inventory, configured lint,
normal tests and representative critical source traces, **not a line-by-line
manual audit of 255K lines**. Reviewed traces include:

- Startup, configuration, platform installation/join, generation reload,
  Windows service/control pipes, credential gates and logging retirement.
- Domain identity/cache/persistence, discovery, LDAP/DNS/Kerberos owners,
  query listeners/responders and compatibility adapters.
- SDK credentials, endpoint pinning, protected read/mutation ownership,
  cancellation, no-replay outcomes and public consumer isolation.
- Commands/diagnostics, release filesystem publication, CI and module-archive
  qualification. Remaining helpers are included in test/lint inventories;
  that does not imply exhaustive function-level source review.

### Baseline review verification

Selected **Go 1.26.11**; module language minimum remains **1.26.0**.
Pinned golangci-lint **v2.15.0** and Staticcheck **2026.2.2 / v0.8.2**.

| Check at the review source | Result / boundary |
|---|---|
| `make quality query-support vet sdk-vet` | Pass: formatting, tidy diff, both-module configured lint/Staticcheck, generated catalog freshness and vet |
| Configured root + SDK lint with Windows amd64 selection | Pass, zero issues; analysis/cross-selection, not fresh native execution |
| Root `go test -short -count=1 -timeout=120s -coverprofile=... ./pkg/... ./cmd/... ./internal/...` and SDK equivalent `./...` | Both pass; current full normal short selection, not a full race matrix |
| Root coverage | **29,714 / 43,236 = 68.7251%** |
| SDK coverage | **7,560 / 10,091 = 74.9182%** |
| Focused command/release/quality race tests | Pass: decoder, adbench, adctl, releasepkg, qualitygate; fixed seed `1789043125467111301`, count3 |
| `make sdk-dns-consumer-check sdk-combined-consumer-check` | Pass: public-consumer quality/tidy/vet and random count3 races |
| `make security` | Pass: no reachable vulnerabilities reported in either module; non-reachable package/module advisories remain in tool output |
| Diagnostic failure-presence overlays | Pass: pre-canceled DNS command still accesses configuration; missing-config Kerberos errors do not retain `os.ErrNotExist`. These demonstrate baseline defects, not fixes |
| Owner failure-presence overlays | Pass: mapped-unspecified endpoint acceptance, synthetic-time credential/lease five-second cutoff, blocked retirement after reload deadline, joined LDAP error misclassification, lost Domain child-drain error and ignored compatibility search timeout |
| `make sdk-archive-check`, first attempt | Fails before consumer checks: local archive prerequisite `golang.org/x/tools@v0.50.0` absent with `GOPROXY=off` |
| `make sdk-archive-prerequisites` then `make sdk-archive-check` | Preparation passes; six SDK consumer leaves, SDK source tests/builds and negative controls pass, but **application** tidy fails on missing private-proxy `golang.org/x/sync@v0.10.0` archive (R20) |
| Prior full hosted run [43629846522](https://github.com/otuschhoff/adbind/actions/runs/43629846522) | Pass at `23f522d`: Linux, Windows 2022/2025, including repeated named-pipe regressions; prior execution receipt, not a new local full-gate run |

Coverage is owner-local Linux statement attribution; subprocesses and native
Windows branches are not thereby covered. Root **66.63%** from October is
historical, not a matched baseline: SDK extraction and denominators changed.
No fresh full `make check`, complete race matrix, live directory matrix or
24-hour daemon soak was executed during this review.

Failure-presence probes were injected through Go overlays stored outside the
checkout, without tracked source/test changes. Root package probes selected
`./pkg/reconfigure ./pkg/join` (30 s package budget) and
`./pkg/domain ./pkg/ldap` (15 s); SDK probes selected
`./adclient ./internal/credential` (45 s), all count1 and exact review-test
selectors. Private pipes, blocked callbacks and `testing/synctest` replaced
external dependencies. Their pass means **the baseline defect was observed**,
not that remediation acceptance passed. Initial offline toolchain-wrapper
checksum failures were setup failures; invoking the installed Go 1.26.11
binary allowed the root/SDK probes to execute without downloads.

### Analyzer integrations and debt inventory

[The configured policy](.golangci.yml) enables exactly ten analyzers:
`bidichk`, `bodyclose`, `copyloopvar`, `durationcheck`, `govet`, `ineffassign`,
`nilerr`, `nilnesserr`, `nolintlint`, `staticcheck`; Staticcheck selects `SA*`.
This blocking configuration is preserved. The subsequent requested expansion
uses the separate reporting configuration and official module plugin below;
the original review's “no module-plugin configuration” observation is no longer
the current toolchain state.

Baseline default inventories used `--no-config --max-issues-per-linter=0
--max-same-issues=0 --uniq-by-line=false`, with tests and JSON output.
Diagnostic exit status is not a clean gate.

| Analyzer | Root tests | Root other | Root total | SDK tests | SDK other | SDK total |
|---|---:|---:|---:|---:|---:|---:|
| errcheck | 758 | 156 | 914 | 11 | 0 | 11 |
| staticcheck | 35 | 97 | 132 | 13 | 4 | 17 |
| unused | 4 | 44 | 48 | 0 | 1 | 1 |
| **Total** | **797** | **297** | **1,094** | **24** | **5** | **29** |

Supplemental inventories, kept separate: root **368** (`contextcheck` 258,
`errorlint` 72, `gocritic` 38); SDK **61** (33, 14, 14 respectively).
These overlap other evidence and are not additive unique defects.
Detached shared-producer/cleanup contexts and recursive error classifiers
need contract-specific review; an analyzer warning alone is not proof.
The old root 1,158 / SDK zero default-debt statements are superseded.

### Automatic requested-analyzer reports

**Integrated 2026-11-16; inventory rerun 2026-11-17 on `d3f5f9d` plus the
staged lint configuration changes.** This report profile is unchanged.
All **23** requested
analyzers are enabled in [.golangci-report.yml](.golangci-report.yml).
Twenty-two are built into pinned golangci-lint v2.15.0, including the exact
`exhaustruct_v5` name; NilAway uses its official `cmd/gclplugin` module adapter.
The installed report binary still embeds the previously pinned
`go.uber.org/nilaway@v0.0.0-20261112030514-ccd005690d1e`, confirmed with
`go version -m`. Its complete version/plugin fingerprint is checked, not just
the base golangci version. The initial rerun found a moving `latest` request;
the NilAway repair below restores this qualified immutable pin in
[.custom-gcl.yml](.custom-gcl.yml), matching the installed binary.
Application/SDK manifests are unchanged.

**Operator-selected policy: automatic full reports, non-blocking findings;
existing correctness gates remain blocking.** The updated blocking allowlist
is a separate, currently failing policy change. `make lint-tools` prepares the
standard tools and custom `golangci-lint-report` binary online. Both blocking
and report targets now require the same verified plugin-enabled binary.
`make lint-report` runs root and SDK offline; `LINT_REPORT_GOOS=windows`
selects Windows/amd64 analysis, not native execution.
`make check` includes both reports, and `make sdk-check` includes the SDK report.
The independent push/PR [CI report matrix](.github/workflows/check.yml)
runs Linux/Windows selections even when a separate gate fails and uploads
complete JSON/text reports plus the enabled-analyzer manifest.
Local output defaults to ignored `lint-reports/`; `LINT_REPORT_DIR` overrides it.

Reports include tests/generated sources, have no preset/path exclusions or
new-code baseline, and preserve duplicate-by-line occurrences without truncation.
Pinned analyzer defaults are retained rather than raising thresholds to hide
debt. `exhaustive` checks enum switches; `gochecksumtype` checks annotated
sealed interfaces. `exhaustruct_v5` does not allow empty-literal exemptions.
NilAway scopes owned-package analysis to `github.com/otuschhoff/adbind`,
includes tests and disables message grouping; experimental struct-initialization
and anonymous-function modes remain off. This is not a claim about unanalyzed
experimental modes or dependency implementation correctness.

| Analyzer | Root Linux | SDK Linux | Root Windows | SDK Windows |
|---|---:|---:|---:|---:|
| exhaustive | 29 | 21 | 27 | 21 |
| gochecksumtype | 0 | 0 | 0 | 0 |
| exhaustruct_v5 | 3,945 | 1,197 | 3,362 | 1,237 |
| nilaway | 492 | 81 | 387 | 100 |
| cyclop | 1,412 | 431 | 1,123 | 439 |
| errcheck | 912 | 11 | 686 | 14 |
| funlen | 541 | 138 | 416 | 144 |
| funcorder | 192 | 82 | 173 | 83 |
| exptostd | 0 | 0 | 0 | 0 |
| goconst | 3,575 | 511 | 2,609 | 513 |
| gocognit | 432 | 133 | 306 | 136 |
| gosec | 1,368 | 59 | 857 | 130 |
| lll | 3,106 | 769 | 2,366 | 786 |
| mnd | 1,511 | 170 | 1,440 | 194 |
| modernize | 361 | 53 | 328 | 58 |
| nilnil | 48 | 15 | 43 | 15 |
| perfsprint | 560 | 155 | 525 | 155 |
| prealloc | 46 | 12 | 40 | 12 |
| unparam | 52 | 5 | 47 | 6 |
| unused | 48 | 1 | 54 | 2 |
| usestdlibvars | 0 | 0 | 0 | 0 |
| sloglint | 0 | 0 | 0 | 0 |
| interfacebloat | 3 | 0 | 3 | 0 |
| **Total** | **18,633** | **3,844** | **14,792** | **4,045** |
| Of total: test files | 12,103 | 2,485 | 8,573 | 2,539 |
| Of total: other Go | 6,530 | 1,359 | 6,219 | 1,506 |

These are platform/configuration occurrences, **not additive unique defects**:
Linux/Windows overlap, analyzers overlap, and “other” includes fixture helpers.
Do not add this table to the separate default/supplemental inventories.
Zero means enabled with no findings, not skipped. Each JSON report independently
records every requested analyzer as enabled and has no tool warnings/errors.
R20's root totals were 18,566 Linux / 14,728 Windows; platform retirement
added 37 test-file occurrences on each platform (18,603 / 14,765).
R15 adds a net 31 Linux / 28 Windows test-file occurrences and removes one
non-test occurrence on each platform: net totals increase by 30 / 27.
SDK inventories are unchanged. Changed-owner NilAway paths were triaged:
existing tests discard domain-construction errors, and the paired-socket
fixture's interface-dispatched fatal path is not recognized as non-returning.
These diagnostics remain visible; they do not demonstrate another R15 drain
defect. This is overlapping report-only debt, not a count of new runtime bugs.

The [report validator](cmd/lint-report/main.go) is necessary: a real private
undefined-identifier control showed that `--issues-exit-code=0` alone also
accepts `typecheck` issues. Validation now rejects those, missing/disabled
analyzers, incomplete/malformed JSON, tool warnings/errors, NilAway internal
errors/recovered panics and failed/short
summary output; nonzero tool exits remain fatal. Previous output files are
removed before a run so a missing result cannot reuse stale success.
Tool-lock contention on the first Windows attempt is retained as a failed
attempt; serial-runner mode was enabled and the complete Windows run then
passed validation, without enabling concurrent analyzers or suppressing errors.

**Historical integration follow-up:** the documented custom-builder target
passed; all four full reports passed completeness validation; the then-current
`make quality vet sdk-vet` passed unchanged. Targeted validator/automation
normal and race tests passed, and validator tests cross-compiled for Windows.
These are not current green receipts for the newly staged configuration.
Configuration and fake-tool
controls cover exact pins/automatic wiring, missing/wrong tools, failed version
checks, plugin/config/loading/analyzer failures, findings versus typechecking
and incomplete results. A private valid-source fixture produced one diagnostic
each from enum exhaustiveness, sealed-interface exhaustiveness, full struct
initialization and interprocedural NilAway; a real invalid-source report is
rejected by the validator. Initial manual probe attempts also exposed an
incorrect toolchain PATH and config-relative output placement; corrected
toolchain selection/absolute paths were used, not counted as analyzer defects.
No new full race matrix, native Windows execution or live qualification is
claimed from this tooling follow-up.

### Updated blocking configuration rerun (2026-11-17)

**Historical pre-fix receipt.** The subsequent NilAway repair and current
results are recorded in the next subsection; the failures and inventory here
describe the earlier configuration, not the repaired source.

**Source:** `d3f5f9d` with the user's staged [.golangci.yml](.golangci.yml) and
[.custom-gcl.yml](.custom-gcl.yml); those edits were left intact. No application
or SDK Go source was changed, no analyzer auto-fix was applied, and no new
`latest` plugin was installed. The updated blocking configuration passes schema
validation with both installed binaries; schema validity alone does not
establish executable wiring or correct scope.

| Actual rerun | Result / boundary |
|---|---|
| `GOPROXY=off make -k golangci sdk-golangci` | Both modules fail before analysis: `plugin "nilaway" not found`; each linter process exits 3, make exits 2 |
| Same targets with `GOOS=windows GOARCH=amd64 CGO_ENABLED=0` | Same pre-analysis failure in both modules; not native Windows execution |
| Updated config run directly with the installed plugin-enabled `golangci-lint-report` | Root/SDK Linux/Windows diagnostic inventories complete; issue exit status and issue limits are overridden only for inventory collection, not a blocking pass |
| `go test ./internal/qualitygate -count=1 -timeout=90s` | Fails `TestMaintainedGolangciConfiguration` and `TestRequestedAnalyzerConfiguration`; existing gate/pin contracts were not weakened to accept the edits |
| `GOPROXY=off make lint-report`, then `LINT_REPORT_GOOS=windows` | All four unchanged 23-analyzer reports pass completeness validation with the installed old-pinned binary; totals in the preceding table are unchanged |

The updated blocking profile enables **37 linters and two formatters**;
reports also list the internal `typecheck` analyzer. These are separate
diagnostic-only runs, not replacements for the preceding 23-analyzer inventory.
They use the checked-in updated settings/exclusions with
`--issues-exit-code=0 --max-issues-per-linter=0 --max-same-issues=0
--uniq-by-line=false`, covering root `./pkg/... ./cmd/... ./internal/...`
and SDK `./...`, on Linux and Windows/amd64. All four emitted complete JSON
envelopes with no typecheck issues or tool warnings/errors; the command's zero
status is deliberately not treated as a lint pass.

| Diagnostic source | Root Linux | SDK Linux | Root Windows | SDK Windows |
|---|---:|---:|---:|---:|
| errcheck | 912 | 11 | 686 | 14 |
| errorlint | 72 | 14 | 63 | 14 |
| exhaustive | 29 | 21 | 27 | 21 |
| forbidigo | 225 | 0 | 225 | 0 |
| forcetypeassert | 155 | 19 | 97 | 19 |
| gci | 26 | 9 | 29 | 10 |
| gochecknoglobals | 125 | 32 | 137 | 48 |
| gochecknoinits | 1 | 0 | 1 | 0 |
| gocognit | 445 | 97 | 416 | 104 |
| gocritic | 38 | 14 | 38 | 14 |
| gofumpt | 417 | 121 | 323 | 122 |
| gomoddirectives | 1 | 0 | 1 | 0 |
| gosec | 1,368 | 59 | 857 | 130 |
| govet | 1,218 | 204 | 873 | 225 |
| interfacebloat | 11 | 4 | 11 | 4 |
| ireturn | 55 | 20 | 54 | 20 |
| nakedret | 2 | 2 | 2 | 2 |
| nestif | 232 | 72 | 184 | 72 |
| nonamedreturns | 128 | 105 | 115 | 110 |
| revive | 1,658 | 650 | 1,606 | 667 |
| staticcheck | 132 | 17 | 129 | 26 |
| unconvert | 3 | 2 | 3 | 2 |
| unparam | 52 | 5 | 47 | 6 |
| unused | 48 | 1 | 54 | 2 |
| wrapcheck | 1,730 | 303 | 1,666 | 335 |
| **Total** | **9,083** | **1,782** | **7,644** | **1,967** |
| Of total: test files | 3,333 | 372 | 2,131 | 397 |
| Of total: other Go | 5,750 | 1,410 | 5,513 | 1,570 |

Other enabled checks report zero: bodyclose, copyloopvar, depguard,
durationcheck, exhaustruct_v5, gochecksumtype, gomodguard_v2, ineffassign,
nilaway, nilerr, nilnesserr, nolintlint, rowserrcheck and sqlclosecheck.
**NilAway's pre-fix zero is not a clean analysis of this repository:** that
configuration used `include-pkgs: github.com/your-org/your-repo`.
`exhaustruct_v5` now uses annotated-only `explicit-mode`, not the complete
struct-initialization policy in the separate report profile. Test exclusions,
generated/default exclusions, thresholds and enabled checks also differ.
Do not compare the lower totals as a debt reduction or add the two inventories.
The raw rerun files are ignored
`lint-reports/updated-{root,sdk}-{linux,windows}.{json,txt}`.

For the tagged [recovery owner](pkg/domain/recovery.go), the updated Linux
profile reports six occurrences: cognitive complexity **38** in
`recoverLDAPContext` and **20** in `reconcileLDAPSnapshot` against threshold
15; one nested-block complexity **9**; and three `wrapcheck` returns from
`DialContext`, `SplitHostPort` and `ctx.Err`. These are scoped follow-up
candidates, not evidence that R15's drain/retirement behavior regressed.

**Reconciliation identified by that rerun:**

1. Make root/SDK blocking targets use a plugin-capable binary and verify its
   exact version/fingerprint. Merely declaring NilAway in YAML does not load it
   into the stock binary. **Resolved by the repair below.**
2. Resolve the intended NilAway version to an immutable pin, rebuild/verify
   that binary and reconcile the manifest, expected fingerprint and automation
   tests. Leaving `latest` fails the existing reproducibility guard.
   **Resolved by restoring and verifying the qualified immutable pin.**
3. Replace the repository placeholders. **NilAway is now correctly scoped to
   `github.com/otuschhoff/adbind`.** The user's subsequently selected GCI prefix,
   `github.com/otuschhoff`, is preserved; it intentionally also treats other
   account-owned modules as local. The narrower repository prefix would group
   application/SDK imports without those other modules.
   The `domain_isolation` selector currently names `internal/domain`, whereas
   the application owner is under `pkg/domain`; confirm the intended boundary
   before changing that architecture rule.
4. Explicitly reconcile the promoted blocking policy with its tests and
   baseline: the old ten-analyzer allowlist included `bidichk`, explicit test
   coverage, `SA*`, no preset exclusions and untruncated issue reporting.
   The new selection/settings are intentionally different in several respects;
   the current contract test cannot pass as written. Do not silently relax the
   test or claim missing explicit settings mean tests were actually skipped
   (the diagnostic inventories above do include tests).
5. Triage/fix or explicitly baseline the promoted diagnostics under an agreed
   policy, then rerun the real blocking invocation and contract tests. No
   full `make check`, new race matrix or native Windows run was performed for
   this configuration-only rerun; prior R15 receipts remain source-bound.

### NilAway configuration repair and verification (2026-11-17)

The blocking profile now uses the official module adapter for the real
`github.com/otuschhoff/adbind` package prefix, explicitly including tests,
with ungrouped, non-pretty-printed diagnostics. The custom manifest again
pins `v0.0.0-20261112030514-ccd005690d1e`; installed module metadata and the
complete custom version fingerprint match. No new plugin revision was
downloaded or substituted.

A shared Make prerequisite verifies that plugin binary for blocking root/SDK
lint and report generation. Both public consumer targets also invoke it.
Native Windows CI builds the same pinned adapter online, then checks the
custom fingerprint before offline root/SDK lint; the stock binary remains
the builder only. The broader enabled-linter policy, exclusions and the user's
account-wide GCI prefix were not narrowed to make the gate pass.

Verification:

- Real `make -k golangci sdk-golangci` runs on Linux and with Windows/amd64
  selection now execute analysis. Each linter exits **1 for diagnostics**,
  rather than the previous plugin-loading exit **3**; each make exits **2**.
- Four complete post-fix blocking-profile inventories use the same explicit
  issue-exit/status and truncation overrides as the earlier inventories.
  Each lists **40 enabled entries** (37 linters, two formatters and internal
  typecheck), with no typecheck findings or tool warnings/errors.
- The NilAway scope/pin/automatic-wiring guard, root/SDK/consumer tool-failure
  controls and report-failure controls pass normally and under `-race`.
  Missing/wrong tools, failed version checks and analyzer exits remain fatal;
  clean controls work without a stock analyzer executable.
- `go vet ./internal/qualitygate` passes. The full qualitygate suite now has
  only the pre-existing `TestMaintainedGolangciConfiguration` failure: its old
  exact ten-analyzer policy does not match the user's expanded profile.
  That independent policy guard was not weakened.

| Post-fix inventory | Root Linux | SDK Linux | Root Windows | SDK Windows |
|---|---:|---:|---:|---:|
| All diagnostic occurrences | 9,844 | 1,934 | 8,282 | 2,137 |
| Of total: test files | 3,761 | 458 | 2,416 | 487 |
| Of total: other Go | 6,083 | 1,476 | 5,866 | 1,650 |
| NilAway occurrences | 492 | 81 | 387 | 100 |
| Of NilAway: test files | 267 | 39 | 148 | 43 |
| Of NilAway: other Go | 225 | 42 | 239 | 57 |

These are diagnostic occurrences, not confirmed panics. The change from the
earlier totals includes both repaired NilAway scope and the user's intervening
GCI prefix change; it is not a NilAway-only delta. Complete ignored outputs:
`lint-reports/nilaway-fixed-{root,sdk}-{linux,windows}.{json,txt}`.
The separate 23-analyzer report profile was not changed or reinventoried by
this repair; its preceding receipts retain their original source scope.

**Still outstanding:** agree and encode the expanded blocking policy, triage
its promoted diagnostics and pass the actual gate. No production Go changes,
analyzer auto-fixes, full `make check`, new product race matrix, native Windows
execution, live AD writes or SDK publication were performed for this
tooling-only repair.

## As-built structure and decisions

| Owner | Keep / boundary |
|---|---|
| `cmd/` composition and platform engines | Explicit host policy, rollback, private state and lifecycle ownership; no implicit privilege escalation |
| Domain, persistence, SID/identity mapping | Authority, uniqueness and source/revision checks remain above transport adapters |
| Query services and wire adapters | Shared semantics, bounded admission and frozen protocol/ABI contracts; preserve negotiation/enumeration differences |
| Root LDAP/DNS/Kerberos integration | Application policy/composition; do not make the SDK import application internals |
| Nested public SDK | Caller-owned configuration/credentials, explicit borrowing and pinned mutation admission; preserve public-module isolation |
| Release tooling | Exact artifact inventories, write/sync/close/rename ownership and replacement-free qualification; no success-shaped fallback |

SDK design, publication and consumer readiness belong in
[GO_LIBRARY_DESIGN](GO_LIBRARY_DESIGN.md) and [the SDK README](ad/README.md).
The mutation prerequisite is published as immutable **`ad/v0.9.0`** from
`d5e9d1520778fe610dba664516a0b79f951df3b9`.
Offline opsctl Phase 6a membership migration/qualification is complete in its
own repository. Do not reopen it as “SDK unpublished,” infer live rollout
approval, or migrate DNS/user creation as part of this backlog.

Mutations remain explicitly enabled, facade-pinned and broker-admitted,
bounded and nonpooled. Preserve copied exact binary values/critical controls,
finite deadlines, revocation drain, physical protected-wire transmission
tracking and typed endpoint/socket causes. Outcomes remain not-sent,
confirmed applied, confirmed rejected or possibly applied; preserve known
replies, join pending writes and **never automatically replay unknown outcomes**.
No hidden credentials, referrals, post-dispatch failover, dual/shadow writes
or local replacement/private-API consumer bridge is authorized.

### Phase 2 — Correct identity mapping (F1)

**Complete; stable operator anchor.** Only provisioned `uidNumber`/`gidNumber`
in **1..4294967294**; no RID fallback. Reject malformed, duplicate and ambiguous
values. UID uniqueness is among users, GID uniqueness among groups; namespaces
may overlap and users may share a primary GID. Scalar SID-to-UID does not
require a primary GID. Candidate indexes never replace authority, expiry,
uniqueness or revision checks. Inventory/authentication remain independent
of Unix eligibility. See [identity parsing](pkg/ldapattr/identity.go) and
[mapping validation](pkg/sidmapper/mapper.go).

### Phase 9 — Cover critical owners before further extraction (Q7)

**Selected contract complete, not whole-owner coverage closure.** Preserve
[LDAP facade controls](pkg/ldapclient/read_contracts_test.go), strict
metadata/SID/membership reads, paging-control ownership and
[one owned trusted session](pkg/ldapclient/trusted_session.go).
Canceled/protection/closed-session failures retain their causes and must not
become successful empty results. Remaining coverage debt is R7.

### Phase 10 — Establish and enforce capacity ownership (Q8)

**Measured optimization complete; availability limits remain R8.**
Generation-fenced candidates replaced repeated warm identity scans; retired
router health/aliases are reclaimed. Historical 100K warm-name lookup changed
from about **6.05 s to 0.093 ms**, cold rebuild was **1.247 s**, retained
candidate accounting about **47 MB/domain**. These are historical owner
measurements, not a fresh matched production benchmark.
Continuous-write fixtures validated zero reads at 10K/100K; correct refusal
of unstable reads is not an availability SLO.

## Prioritized current backlog

R1-R10 keep their historical identities. R11-R20 are this review's bounded
findings; do not relabel old completed contracts as newly broken. New source
references use line numbers at the reviewed source, not moving branch claims.

### R17 / P2: Proxy-generation retirement can block reload indefinitely

**Complete: protected platform lifecycle; legacy behavior preserved.**
The review baseline synchronously retired zero-reference proxy generations
because `NewProxy` leaves `linux=false`. Its overlay published generation 2
but reload stayed blocked 100 ms beyond its deadline and returned nil only
after the old closer was released. Persistent regressions reproduced both
reload-gate blocking and last-borrower release blocking on `af8177e`.

The [reconciler](pkg/reconfigure/reconciler.go) now uses its existing tracked
asynchronous disposer for all proxy managers, including `NewLinux`, rather
than only Linux managers. The compatibility `New` manager deliberately retains
its synchronous retirement semantics. Publication/cancellation fences,
borrower references and exactly-once disposal are unchanged.

[Deterministic proxy controls](pkg/reconfigure/proxy_test.go) cover both
zero-reference retirement and last-borrower release. New generations serve while
old destructors remain blocked; two blocked owners reject further preparation
with `ErrCapacity`. Releasing one owner restores capacity. Shutdown returns at
its exact synthetic deadline without forgetting the other owner; a later join
returns both typed cleanup causes, and each generation retires/closes once.
The existing connection-drain control now waits for completed retirement,
not the earlier callback counter increment. Qualification is recorded at R18.

### R15 / P2: Legacy Domain.Close loses child drain errors and retry ownership

**Implemented 2026-11-17 on `7b5ae09` plus this change; legacy composition,
not a new protected-generation shutdown architecture.**
The baseline [Domain](pkg/domain/domain.go) ignored DNS/Kerberos close errors
and cleared their handles although [ListenerDrain](pkg/netutil/listener_drain.go)
deliberately permits a timeout followed by a later rejoin. Persistent private
DNS/Kerberos probes reproduced false success, lost owners and early owned
credential shutdown on legacy, managed UDP and managed TCP paths.

**Ownership correction:**

- Close attempts serialize in the shared `domainState`, including `WithContext`
  views. Admission/cancellation/unsubscription remain one-shot; drain attempts
  remain retryable. Both infrastructure children are attempted outside the
  domain/startup locks. Errors identify the child, preserve typed causes with
  `%w`/`errors.Join`, and retain only failed owners.
- Infrastructure publication uses its existing per-service startup lock.
  Close joins publication already in progress; stopped/canceled ensure waiters
  cannot bind a replacement. Legacy `Start` context behavior is unchanged;
  application bootstrap preserves primary and cleanup error causes rather
  than discarding cleanup errors.
- LDAP removal/replacement registers retirement under the same lock as the
  current-pool change. Candidate removal, topology reconciliation and the last
  borrower retain that registration through physical `ADClient.Close` return.
  Transport close runs outside the domain mutex.
- After fencing/retiring the pool, one configured shutdown budget waits for
  outstanding LDAP borrowers/retirements. Release/completion wakes that wait;
  partial progress does not reset its deadline. Timeout retains
  `context.DeadlineExceeded` and ownership for the next close attempt.
- Owned machine credentials shut down only after infrastructure and LDAP
  dependents drain. Injected credentials remain borrowed. Successful child
  drains are not repeated; a prior timeout does not poison a later clean join.
  The credential owner itself remains available for a repeated shutdown call
  if its existing cache drain returns an error.

**Persistent controls:** [domain close tests](pkg/domain/domain_close_test.go)
cover held private DNS/Kerberos callbacks past 20 ms, both errors and retained
handles, selective retry, callbacks acquiring domain/startup locks, recursion
exclusions through failed/clean drains, shared-view concurrent close, typed
joined and persistent causes, owned/injected credential ordering, canceled
ensure waiters, late publication, held LDAP leases and physically blocked
candidate/topology/last-borrower retirement. Synthetic time proves no early
return at budget-minus-one-nanosecond, exact deadline identity and no budget
reset after partial release.

**Re-evaluation corrections:** the first full targeted race run exposed that
an immediate pending-lease error broke existing cooperative authentication
cancellation. The bounded, notified LDAP drain replaced that shortcut; the
unchanged authentication cancellation regression now passes. An initial
synthetic-time concurrency fixture also exposed that `sync.Mutex` contention
is not durably blocked for `synctest.Wait`; those ordering controls now use
channel handshakes, while exact timer controls retain synthetic time.
Blocking Staticcheck rejected empty test critical sections; callbacks now
inspect actual domain admission state while holding the lock.
Re-evaluation also removed unnecessary startup-context propagation: shared
startup-lock wrappers preserve legacy partial-start behavior, while ensure
waiters retain their original under-lock cancellation check. The in-progress
full gate was stopped for this source correction and restarted afterward;
it is not counted as a completed receipt.

**2026-11-17 qualification, `7b5ae09` plus this change (pre-commit):**
ten random-order race repetitions of the final controls pass, as do
fixed-seed count2 owner/dependent races. The full unchanged offline
`GOPROXY=off make check` passes formatting/tidy, both-module blocking
Staticcheck/golangci, builds, normal tests, vet, fixed seeds
`1789043125467111301` / `1789043125432650147` count2, random count3 races,
public DNS/combined consumers and validated Linux reports. Domain races take
43.450 / 38.884 / 62.205 s against the unchanged 120 s budget; automount
158.202 / 159.541 / 238.020 s against its unchanged 300 s budget.
Windows-selected blocking checks pass in both modules, owner vet and the
domain test-binary/shipped `adbind`/`adctl` cross-builds pass, and all four
complete 23-analyzer reports validate with the inventory above.
The final replacement-free archive gate passes in **140.63 s**, original
300 s package deadline, including all six SDK leaves, source/application
consumption, Linux/Windows builds and existing negative controls.
Canonical planning-link/stable-anchor tests and whitespace checks pass.

**Boundary:** callers retain the domain until `Close` succeeds, release leases,
finish `Start` before close, and do not close from work that close must join.
There is no forced callback termination, automatic cleanup retry or new
whole-domain deadline around background/socket/listener joins. Existing
credential-cache shutdown budgets are unchanged. No native Windows run,
live directory writes, host activation, SDK publication or opsctl change is
claimed by this batch.

### R12 / P2: Software credential acquisition has hidden five-second ceilings

**Confirmed source trace and synthetic-time owner reproductions; longer SDK
read profiles are not end-to-end.**
[Credential cache](ad/internal/credential/cache.go):72,271 hardcodes five
seconds for the shared acquisition producer and lease use. The facade/binder
path reaches these owners even though `Credentials.begin` honors scoped
operation budgets. A longer read profile therefore does not necessarily cover
software AS/TGS acquisition as documented.
With a live 30-second scoped parent, both actual cache production and lease-use
transport contexts expired after five synthetic seconds; the producer's
copied scoped budget was zero. Complete real AS/TGS exchange propagation
remains source-traced, not live-tested.

This is not a claim that cached credentials, broker-backed long LDAP reads
or intentional two-second individual network attempts are broken.
**Fix/exit:** propagate the private producer/lease budget without allowing a
short caller to cancel longer coalesced work. Test a cancellation-aware
software provider delayed beyond five seconds under a longer profile,
short/long waiter isolation, owner close/revocation and complete join.
Changing only the outer LDAP deadline is insufficient.

### R14 / P2: Site discovery escapes domain cancellation

**Confirmed source trace.**
[Scanner](pkg/domain/domain_info_scanner.go):245-246 calls context-free
site refresh despite its lifecycle-linked context.
[Site discovery](pkg/dcrouter/site_state.go):83,125-138 starts background SRV
and host-lookup budgets; each host gets its budget after one of eight slots.
[LDAP site optimization](pkg/ldapclient/ad_client.go):610 also uses
context-free host lookup. Domain close cancels then joins the scanner, so
shutdown can wait for work that did not inherit cancellation. Eight active
slots do not bound total spawned goroutines or the complete operation.

**Fix/exit:** add internal context-bearing APIs with one total budget across
SRV, queue admission, target lookup and publication; preserve exported
compatibility wrappers. Stall more than eight targets and cancel: queued work
must not start, canceled results must not publish, and scanner close must join.

### R18 / P2: Timed-out Windows shutdown releases diagnostics before its owners

**Complete: diagnostic lifetime; duplicate-instance policy unchanged.**
The [generation engine](pkg/windowsservice/generation.go) previously restored
the default binding and closed logging after the first caller's manager/watcher
deadline, even while those owners could still log. Persistent synthetic-time
controls reproduced early restoration, early logger closure and lost late
watcher diagnostics on `af8177e`.

Each caller now bounds only its own wait. The single process-owned finalizer
uses `context.WithoutCancel` to join listeners, manager disposal and the
watcher, then restores the binding and drains logging exactly once. Nil input
is rejected without changing ownership. Pre-cancellation still initiates
shutdown, returns cancellation promptly and permits a later independent join.
Only actual cleanup errors are retained; an earlier waiter's deadline does not
become the final disposal result.

[Generation controls](pkg/windowsservice/generation_test.go) release the
manager and watcher in either order, retain diagnostics between releases,
test concurrent/repeated close, and preserve typed generation/binding errors.
Late owner and watcher records must reach the private file before logging
finishes. A second control runs the actual `watch`/`Manager.Run` callback
through the service lifecycle with a blocked reload source: caller timeout
does not release duplicate-instance protection, and both runtime timeout and
late reload diagnostics reach the owned destination after cancellation.
The generic service runner's conservative failed-drain ownership policy is
unchanged; this does not add in-process restart or release a failed instance.

**2026-11-17 qualification, `af8177e` plus this change (pre-commit):**
focused owner/logging/listener race suites pass fixed shuffle count3;
the new deterministic controls pass random shuffle race count10. Changed
reconfigure/windowsservice test binaries and shipped `adbind`/`adctl` commands
cross-build for Windows/amd64; Windows-selected vet also passes for both changed
owners. The full unchanged offline `make check` passes root/SDK quality,
builds, normal tests, vet, both fixed-seed count2 race matrices and random count3
races, public DNS/combined consumers and validated Linux reports.
Windows-selected blocking Staticcheck/golangci checks pass in both modules, and
all four complete 23-analyzer reports validate (root 18,603 Linux / 14,765
Windows at that receipt; SDK 3,844 / 4,045).
The full replacement-free `make sdk-archive-check` also passes (**148.66 s**),
including all six SDK leaves, source tests, application consumption, Linux/
Windows builds, native private-peer scenarios and existing rejection controls.
Final planning-link/stable-anchor tests and whitespace checks pass.
These are local Linux/private-fixture and Windows
cross-build results, not native SCM, live directory, booted-host or soak
receipts. R15 child-drain ownership was separate open work at that receipt
and is now completed above; R9/F6 external qualification remains open.

### R19 / P2: Wrapped LDAP errors break already-absent SPN deletion

**Confirmed source trace and isolated bare-versus-joined reproduction;
reachable production wrapper.**
[SPN deletion](pkg/join/spn.go):465 directly asserts `*ldap.Error`.
Its actual [operation directory](pkg/join/operation.go):116-117 returns
`errors.Join(d.ctx.Err(), err)`, wrapping even when the context error is nil.
Thus no-such-attribute is not recognized: an SPN absent in AD but retained
locally fails instead of returning `RemovedFromAD:false` and completing
verified local keytab cleanup. Recovery evidence is retained, not silently
deleted.
The same no-such-attribute cause succeeded bare and failed when wrapped with
`errors.Join(nil, cause)`; no directory mutation was performed.

**Fix/exit:** inspect the chain with `errors.As`, preserving cancellation
precedence and protected readback. Bare and joined no-such-attribute replies
must both produce `(false,nil)` at the helper boundary; cancellation and
unrelated LDAP failures remain errors. Exercise the real wrapper, not just
a bare-error fake.

### R13 / P2: SDK endpoint normalization accepts mapped unspecified addresses

**Confirmed source trace and public-constructor reproduction; target-validation
contract, not authentication bypass.**
[Endpoint validation](ad/adclient/endpoint.go):147-150 checks
`IsUnspecified` before `Unmap`. Consequently `::ffff:0.0.0.0` is accepted,
normalized to `0.0.0.0` and can reach the dialer. Explicit New/Pin and borrowed
resolver answers share this path. TLS identity/SPN validation still applies.
[The direct DNS client](ad/dns/client.go) already normalizes first.
The probe observed `PinnedEndpoint` returning `0.0.0.0`, ordinary unspecified
input rejected and zero broker acquisitions. Actual network dialing was not
exercised; the downstream dial path is source-traced.

**Fix/exit:** normalize before validating; consider zoned unspecified input.
Require explicit and resolved invalid targets to fail without dialing.
Preserve valid mapped-address and scoped link-local behavior; do not introduce
discovery fallback or silently substitute another endpoint.

### R16 / P2: Compatibility LDAP search ignores its timeout argument

**Confirmed source trace and private-pipe reproduction; exported compatibility
API, not modern transport.**
[Legacy searcher](pkg/ldap/searcher.go):37-49 ignores its supplied duration
and calls synchronous `Conn.Search`; the nominal 30-second wrapper is likewise
ineffective if the connection provider has no timeout. `%v` also erases causes.
No maintained production constructor caller was found; do not describe this
as an unbounded modern protected-session read.
The peer consumed the request but the call remained blocked after 200 ms with
a 10 ms requested timeout; closing the private pipe released it.

**Fix/exit:** reuse an existing owned context-aware read mechanism while
preserving public signatures and unrelated shared sessions. A private stalled
LDAP peer with a 10 ms requested timeout must terminate boundedly, retain the
timeout cause and leave an independent session usable.

### R11 / P2: Diagnostic commands can ignore cancellation and report false success

**Confirmed source trace plus no-network cancellation/error-chain probes.**
[DNS live diagnostic](cmd/dnsdiag/live.go):80 receives but does not use its
context; stages sleep without cancel/join, `maxWait` omits `dcDelayMS`, validators
and queries print errors without returning them, then :284 reports successful
completion and nil. Query work starts fresh background budgets.
The missing-OS-server path also substitutes public Google DNS; any change
needs an explicit diagnostic target-policy decision, not an SDK routing change.

[Kerberos diagnostic](cmd/krbdiag/main.go):38-49 does not propagate command
context through discovery/LDAP/KDC work; :416,433 use context-free SRV lookup.
Missing-config probes confirm lost `os.ErrNotExist` identity; the
[config loader](pkg/config/config.go):133 already stringifies its read cause,
so do not attribute the entire chain loss solely to CLI wrappers.

**Fix/exit:** command/signal context through all stages, cancellation before
input, cancelable timers and joined workers, returned stage/query failures,
truthful final status and preserved typed causes. Use private resolvers/peers
and failed-output controls; prove no lookup after pre-cancel, no post-return
worker activity, and nonzero command status for actual diagnostic failure.
No live directory run is required or authorized.

### R20 / P2: Archive qualification omits a downstream-selected dependency version

**Complete: delivery tooling only.** Reproduced on `b168d9d` after explicit
preparation: the ordinary application consumer needed
`golang.org/x/sync@v0.10.0` through bbolt's tests, while the root selected
**v0.23.0**. Selected-root downloads plus a special LDAP test version were not
the downstream closure. Passing six SDK leaves did not make that failure a pass.
The baseline receipt above remains historical.

[Prerequisite discovery](internal/librarycontract/archive_proxy_test.go)
now evaluates temporary root/SDK manifests and all six SDK plus the application
consumer's tidy/test graphs. Exact graph endpoints include alternative versions;
consumer-specific selection loads older versions' transitive requirements.
There is no hardcoded supplemental dependency version. The
[consumer source templates](internal/librarycontract/archive_test.go) are shared
between discovery and actual archive qualification.

Missing test imports also require version-list lookup: an initial offline
re-evaluation exposed `github.com/kr/text` discovery failing with `GOPROXY=off`
despite prepared archives. A bootstrap file proxy derived from the root/SDK
graphs now bounds those queries rather than trusting unrelated cached versions.
Only explicit online preparation has configured upstream fallback. Offline
discovery and every qualification consumer remain file-only, with sumdb and
private/direct-proxy bypass disabled. Source replacements are confined to
prerequisite discovery; candidate manifests and qualification consumers retain
no replacements. Complete upstream `.mod`/`.info`/`.zip` sets are required;
optional files are no longer copied opportunistically from checksum/cache
inventory. Duplicate archive bytes must agree.

SDK source and application checks now receive independent empty module caches,
as the six SDK leaves already did. The
[closure regressions](internal/librarycontract/archive_closure_test.go) prove
root/new versus consumer/old selection, older transitive requirements absent
from the root graph alone, complete staging of both versions, bounded
missing-import discovery despite a newer unrelated warm archive, malformed
graph rejection, and missing-archive failure from an independently empty cache
despite two other warm caches.

**2026-11-17 qualification on `b168d9d` plus this change (pre-commit evidence):**
explicit preparation passes; full `make sdk-archive-check` passes all six SDK
leaves, native private-peer scenarios, SDK source tests, Linux/Windows builds,
ordinary application consumer/source checks and all three existing rejection
controls. A second run starts explicit online preparation with an entirely empty
upstream module cache (**10.77 s**) and passes the complete offline archive
matrix using only that prepared inventory (**87.08 s**), ruling out accidental
global-cache prerequisites. Focused closure races pass count2, and two full
archive iterations under `-race -count=2 -timeout=300s` pass (**208.38 s**).
The changed contract test binary cross-compiles for Windows/amd64; Windows code
is not natively executed here. The aggregate retains its original 300-second
limit and existing selectors. Unchanged offline `make check` passes all quality,
build, normal, vet, fixed/random repeated race and public-consumer gates,
including complete root/SDK Linux analyzer reports. The separately refreshed
Windows-selected reports also validate; R20 totals were **22,410 Linux** and
**18,773 Windows** occurrences. The inventory above reflects later phases.
An initial full-gate attempt stopped on shared golangci-lint lock contention,
not a code finding; it was rerun after contention cleared without weakening
gates or terminating another process. Final planning-link tests pass.
This does not change SDK APIs,
immutable `ad/v0.9.0`, opsctl, daemon behavior or live-directory authorization.

### R4 / P2: The broader lint backlog needs contract-based ownership

**Selected administrative-output, configuration-cause and Kerberos returned-cause
batches complete; broader debt remains open.**
Use the separately labeled baseline and requested-analyzer tables above; do
not carry historical totals forward or interpret successful reporting as clean.
The inspected SDK default Staticcheck diagnostics are quick-fix suggestions,
not newly demonstrated runtime defects.

| Remaining family | Bounded disposition / task |
|---|---|
| Exhaustiveness | Triage enum/closed-interface evolution at the owning contract; preserve deliberate partial protocol/state switches. Do not add a catch-all merely to conceal missing cases |
| Struct initialization | Strict v5 findings include valid optional/default-bearing literals. Make initialization intent explicit owner-by-owner; no project-wide zero-filling or weakened exclusions |
| NilAway / nilnil | Root Linux NilAway: 265 test / 224 other; SDK: 39 / 42. Inspect actual guards, interface typed-nil and API absence/error contracts; intentional nil-input tests are not demonstrated production panics |
| gosec | Root Linux: 1,087 test / 281 other; SDK: 34 / 25. Prioritize reachable trust/input/file/crypto contracts with source/caller evidence. Scanner labels alone are not verified vulnerabilities or permission to change trust behavior |
| Complexity / length / order / interfaces | Use cyclop, gocognit, funlen, lll, funcorder and interfacebloat as R5/R7 inspection signals; establish parity before splitting a semantic owner or frozen protocol declaration |
| Constants / modernization / allocation / logging | Keep wire values, test thresholds and defaults distinct; preserve Go minimum, evaluation/error semantics and public API before acting on mnd/goconst/modernize/exptostd/perfsprint/prealloc/unparam/unused/usestdlibvars/sloglint |
| Command output | [Decoder renderer](cmd/strace-decode/main.go):172,297 and [packet rendering](cmd/strace-decode/packet_decode.go):1324,1329 ignore output failures; inspect returned status and add closed/short-writer controls. This does not reopen R1's completed replay safety contract |
| Shutdown/publication errors | Prioritize real owner failure contracts; R15/R18/R19 now have distinct findings. Do not mechanically return every cleanup error |
| Network deadlines/writes | Separate fallible setup/wire I/O from bounded in-memory parsing; preserve framing, cancellation and ownership |
| Typed causes | Configuration filesystem and diagnosed Kerberos returned-cause batches below complete. Continue with legacy per-candidate error aggregation and other origin owners; inspect recursive/multi-error classification before replacing it |
| Test setup | Fail immediately on fallible file/socket/process/deadline setup; distinguish cleanup after an already-reported primary failure |
| Staticcheck/unused | Check callers, exports and build tags before removal; stylistic quick-fixes are separate from semantic bugs |

Already-reviewed exceptions remain bounded: domain index hints report storage
failure through the existing persistence owner; fixed parser header reads have
their minimum input checked. Release archive output already joins write/sync/
close errors before rename in [writeOutput](internal/releasepkg/package.go);
an unchecked read-only descriptor close is not evidence of false publication.

**Exit:** one contract/owner per batch, exact duplicate-preserving before/after
diagnostic counts, fault controls and valid parity. No blanket exclusions,
new-code-only baseline, bulk analyzer enablement or unsupported default-clean
claim. The approved expansion is automatic reporting, not blanket remediation
or a weakening of the blocking policy. `makezero`'s initialized wire-header findings are not a mandate to
change packet construction.

#### Configuration filesystem causes (2026-11-17)

**Source:** `17ba0af` plus this bounded batch. Filesystem failures were
flattened twice on the Kerberos diagnostic load path: by
[LoadConfigPlan](pkg/config/config.go), then by both
[diagnostic entry points](cmd/krbdiag/main.go). Runtime keytab validation
also discarded its `os.Stat` cause. The original error text still named the
path, but `errors.Is(err, os.ErrNotExist)` and typed `*os.PathError`
inspection could not classify it.

The loader, keytab validator and two diagnostic load wrappers now preserve
the original cause with `%w`, without changing displayed error text.
The YAML document-boundary check uses `errors.Is` for EOF. Configuration
discovery, runtime/plan distinctions, file-size limits and YAML redaction
are unchanged; YAML decoder details are deliberately not exposed merely
to make more errors unwrap.

New controls reproduce cause loss before the fix and now verify missing
file/keytab identity, typed operation/path provenance and unchanged error
text. Both diagnostic entry points also reject malformed/type-invalid YAML,
multiple documents and oversized files without reporting success or leaking
the synthetic sensitive input. Planning still accepts an unprovisioned
keytab, while runtime validation rejects it. No DNS, KDC or AD peer is
needed for these controls.

Complete selected-package reports use the current 37-linter/two-formatter
profile, duplicate-preserving untruncated issue output, root package selectors
`./pkg/config ./cmd/krbdiag`, Linux and Windows/amd64, and disabled diagnostic
exit status for inventory collection only. Baselines include the new
reproduction controls; the targeted production counts are:

| errorlint source | Linux before | Linux after | Windows before | Windows after |
|---|---:|---:|---:|---:|
| Configuration owner | 3 | 0 | 3 | 0 |
| Kerberos diagnostic command | 18 | 16 | 18 | 16 |
| **Selected total** | **21** | **16** | **21** | **16** |

These are five resolved analyzer occurrences on each platform, not ten
independent defects. One reproduction-test nil-flow diagnostic was corrected
with an explicit nil guard, and the new test file uses the configured
formatter; neither is claimed as pre-existing production debt reduction.
No new diagnostics remain in the added controls.
Raw ignored receipts: `lint-reports/r4-config-{before,after}-{linux,windows}.{json,txt}`.
The reports have no typecheck findings or tool warnings/errors.

**Qualification:** complete configuration/diagnostic normal tests pass.
Five shuffled race iterations pass for configuration, the diagnostic command,
reconfiguration, Windows installation planning and proxy listeners; vet passes
for all five packages. Final owner-only race iterations also pass after the
test nil guards were tightened. Configuration-consuming `krbdiag`, `adbind`
and `dnsdiag` commands and the new diagnostic tests cross-build for
Windows/amd64; Windows code is not natively executed. An analyzer invocation
initially encountered another runner's lock and was rerun with serialized
admission, without changing checks or terminating that runner.

**Remaining at this receipt:** the other 16 diagnostic `errorlint` occurrences
are addressed by the follow-up below. Output errors, other analyzer families
and expanded-policy contract reconciliation remain open.
This is not a full `make check`, new SDK qualification, whole-project
lint pass or R19 diagnostic-lifecycle closure. No SDK API/tag, daemon runtime
policy, host configuration, live-directory state or lint baseline was changed.

#### Kerberos diagnostic returned causes (2026-11-17)

**Source:** preceding configuration batch plus this follow-up. All remaining
`errorlint` occurrences in [krbdiag](cmd/krbdiag/main.go) now preserve returned
DNS, temporary-file, keytab, Kerberos configuration, login and ticket-request
errors with `%w`. Nonempty-error text is unchanged. The command preserves
whatever typed cause the underlying dependency supplies; this does not add
unwrapping support inside third-party Kerberos implementations.

KDC discovery now separates a failed lookup from a successful response with
no SRV records. Failed lookups retain their original `*net.DNSError`, resolver
name/server metadata and nested deadline cause. Empty replies fail explicitly
with `no KDC SRV records for <query>`, instead of a misleading `<nil>` cause;
no `%w(nil)` formatting or endpoint success fallback is introduced.
A narrow lookup-function seam keeps controls offline while production still
uses the standard resolver. Logical lookup count, first-record selection,
trailing-dot handling and default/explicit ports are preserved.

New controls cover direct/wrapped resolver timeouts, an error returned alongside
records, nil/empty answers and valid record selection, each with exactly one
logical resolver call and the exact SRV query. Temporary-file controls verify
byte-for-byte configuration output, successful cleanup, and a missing-directory
`*os.PathError` without retained ownership. Fixture readback is confined with
`os.OpenRoot`; it does not silence path-analysis warnings or depend on arbitrary
filesystem input.

The same complete, duplicate-preserving selected-package inventories as the
preceding batch now report:

| errorlint source | Linux before | Linux after | Windows before | Windows after |
|---|---:|---:|---:|---:|
| Configuration owner | 0 | 0 | 0 | 0 |
| Kerberos diagnostic command | 16 | 0 | 16 | 0 |
| **Selected total** | **16** | **0** | **16** | **0** |

Across both batches the selected production count is **21 to 0** on each
platform, not a whole-project clean claim or 42 independent defects.
All configured checks remain enabled, and the added command controls have
no findings. Other analyzer families still produce **327 Linux / 242 Windows**
occurrences in these two owners; module-file diagnostics are outside those
owner counts. Receipts:
`lint-reports/r4-kerberos-after-{linux,windows}.{json,txt}`; the preceding
`r4-config-after` files are this follow-up's before inventory.

**Qualification:** owner normal tests, ten shuffled diagnostic race iterations,
owner vet, Windows/amd64 command builds and the diagnostic test cross-build
pass. Configuration redaction/validation controls from the preceding batch
remain in the suite. No live DNS/KDC/AD peer, native Windows execution,
automatic replay, full product gate or SDK publication was used.

**Remaining:** unchecked cleanup/output, the legacy all-candidates-failed
summaries that discard per-attempt causes, other lint families and the separate
R19 diagnostic-lifecycle work. Closing these 16 analyzer occurrences does not
claim those unreported contracts are fixed or the expanded lint gate is green.

#### Kerberos temporary-file ownership

**Source:** `83a073b` plus this follow-up. Both diagnostic paths now use one
private configuration writer in [krbdiag](cmd/krbdiag/main.go). It performs
one write and one checked close before handing the path to the Kerberos loader.
A nil-error short write becomes `io.ErrShortWrite`; a full-length write with an
error still fails. Failed preparation attempts removal only after closing and
joins write, close and removal causes without losing filesystem provenance.
There is no write replay, double close or automatic cleanup retry.

The returned cleanup function reports removal failures with the owned path;
direct or wrapped `os.ErrNotExist` is harmless. Both callers join deferred
cleanup failures with their primary returned error, so cleanup no longer
silently discards a removal failure. An otherwise
successful operation can now return a cleanup error. Removal failure can leave
the private temporary file behind for operator cleanup; this is not a
durability, rollback or guaranteed-erasure claim. Existing configuration bytes,
private `os.CreateTemp` permissions and command selection are preserved.

Offline controls exercise eleven preparation/cleanup cases: full, short and
zero-byte writes; explicit write failure including a full byte count; close
failure; combined write/close/removal failures; cleanup-only failure; and direct
or wrapped already-removed results. They assert exact bytes, cause identity,
path provenance, closed-before-handoff ownership and write/close/remove ordering
and counts. A separate control proves that retrying cleanup is explicit and
does not repeat preparation. Existing real-file content, idempotent cleanup and
creation-failure controls still pass.

Complete selected-package reports retain all **40 enabled entries** (37 linters,
two formatters and typecheck), without policy changes or new suppressions:

| Selected owner occurrences | Linux before | Linux after | Windows before | Windows after |
|---|---:|---:|---:|---:|
| errcheck | 15 | 12 | 13 | 10 |
| wrapcheck | 23 | 20 | 22 | 19 |
| gosec | 11 | 10 | 4 | 3 |
| govet | 32 | 31 | 25 | 24 |
| **All analyzer families** | **327** | **319** | **242** | **234** |

Other family counts are unchanged. The new diagnostic controls have no findings;
`errorlint` remains zero, with no typecheck or named-return findings. These are
duplicate-preserving occurrence counts, not independent defect totals or a new
whole-project baseline. Receipts:
`lint-reports/r4-temp-after-{linux,windows}.{json,txt}`, compared with the
preceding `r4-kerberos-after` inventories.

**Qualification:** complete configuration/diagnostic normal tests, ten shuffled
diagnostic race iterations, owner vet, Windows/amd64 builds of the diagnostic,
application and DNS diagnostic commands, and diagnostic test cross-compilation
pass. No live DNS/KDC/AD activity or native Windows execution was performed.

**Remaining:** the LDAP connection's unchecked close, diagnostic output failures,
discarded per-candidate causes, other lint families and R19 lifecycle work.
The expanded blocking gate and its old-policy contract remain unresolved.

#### Logging-configuration error boundaries

**Source:** `83a073b` plus the preceding temporary-file batch and this follow-up.
The six external error boundaries in [logging configuration](pkg/config/logging.go)
now wrap logger construction, syslog destination validation, trust construction,
TLS configuration, certificate reads and private-key reads with their operation
context. The public logger constructor also identifies syslog preparation
failures, so shared trust code's LDAP-oriented messages no longer obscure which
configured sink failed. Underlying causes remain reachable with `errors.Is`
and `errors.AsType`; no logger, sink or transport fallback is introduced.

This intentionally adds context to returned error text, without changing
configuration policy, queue/file limits, initialization order or successful
logger behavior. Certificate parser/identity rejections retain their existing
sanitized messages and do not expose crypto-parser causes or credential input.
Private input clearing is unchanged.

Nine offline cases cover constructor rejection, invalid syslog destinations,
missing CA bundles, missing certificates/private keys, each identity input one
byte over its 1 MiB limit, exact-limit inputs reaching the sanitized parser,
and malformed identity data. Controls check the public constructor's operation
prefixes, filesystem sentinel/type/path/operation provenance, no credential
content leakage, no fabricated filesystem causes, no retained logger and no
local log-file creation on rejection. No injection seam, global hook or policy
exception was added.

| Selected owner occurrences | Linux before | Linux after | Windows before | Windows after |
|---|---:|---:|---:|---:|
| wrapcheck | 20 | 14 | 19 | 13 |
| **All analyzer families** | **319** | **313** | **234** | **228** |

Other family occurrence counts are unchanged; all six `wrapcheck` occurrences
in the production logging-configuration file are gone. The new controls have
no configured findings, and `errorlint` and typecheck remain zero. These reports
still include pre-existing findings in the edited files: constructor complexity
is **25 to 26** because checking the factory return adds one branch; formatting
and older test cleanup/shadow findings remain. This is not whole-owner closure.
All **40 enabled entries** remain active, without suppressions or policy changes.
Receipts: `lint-reports/r4-logging-context-after-{linux,windows}.{json,txt}`,
compared with `r4-temp-after`.

**Qualification:** complete configuration, diagnostic and logging tests;
three shuffled full configuration/logging race iterations; ten additional
shuffled race iterations of the new controls; owner/logging vet; configuration
consumer tests for reconfiguration, Windows installation and proxy listeners;
Windows/amd64 command builds and configuration-test cross-compilation pass.
The new controls perform no DNS, collector, KDC or AD exchanges. Existing
loopback logging fixtures remain in the full suites; native Windows execution,
full product qualification and SDK publication are not claimed.

**Remaining:** logging constructor complexity, older test cleanup/style debt,
other configuration boundaries, diagnostic lifecycle/output work and the
expanded gate's old-policy contract. Six contextual wrappers do not resolve
those contracts or make the broader blocking gate green.

#### Logging constructor policy separation

**Source:** `04ac34f` plus this behavior-preserving follow-up. The public
[logging constructor](pkg/config/logging.go) keeps its signature and ownership
contract. Private helpers now validate configured sinks/limits, copy and prepare
dispatcher policy, and share the native-mirror compatibility predicate between
validation and file preparation. The constructor still owns sink mapping,
syslog preparation and the checked logger factory call.

The configured cognitive-complexity maximum is **15**. The constructor's prior
**26** warning is gone, and neither it nor the extracted helpers exceeds the
maximum; the complete configured profile reports no production findings in
this file. Formatting the changed constructor also resolves its existing
`gofumpt` occurrence. No threshold, exclusion or suppression was changed.

Before extraction, 29 new public-constructor characterization cases passed
against the committed implementation. They also pass afterward:

- Sixteen limit cases exercise both inclusive endpoints and the immediately
  adjacent invalid values for file size, retention, queue events and queue bytes.
- Ten rejection cases preserve local-sink/limit/sink-override/queue-override
  precedence, including rejection before invalid syslog preparation. File,
  mirror, syslog and Event Log overrides remain bounded; a native mirror still
  requires its configured file sink.
- Three successful native-mirror cases cover nil/default/exact dispatcher
  options, caller-owned policy/sink-option immutability, unchanged ordinary
  paths and exactly one timestamp suffix when requested.

Invalid cases retain no logger and create no local file. Existing generation,
event identity, queue wiring, redaction, typed-error and syslog transport
controls remain in the full suite. Configured dispatcher bounds and mandatory
local-sink policy are still imposed on a value copy, not the caller's policy.

| Selected owner occurrences | Linux before | Linux after | Windows before | Windows after |
|---|---:|---:|---:|---:|
| gocognit | 15 | 14 | 15 | 14 |
| gofumpt | 28 | 27 | 15 | 14 |
| **All analyzer families** | **313** | **311** | **228** | **226** |

Other family counts are unchanged. All **40 enabled entries** remain active;
typecheck and `errorlint` remain zero, and the added controls have no findings.
Receipts: `lint-reports/r4-logger-prepare-after-{linux,windows}.{json,txt}`,
compared with `r4-logging-context-after`. These selected counts do not replace
the whole-project inventory or close the broader gate.

**Qualification:** complete configuration, logging, Kerberos diagnostic,
application-command and Windows-service package normal tests; three shuffled
full configuration/logging race iterations; owner and direct-consumer vet;
Windows/amd64 application/diagnostic builds and configuration-test
cross-compilation pass. New controls use private temporary files, do not change
global logging, and perform no DNS/collector/KDC/AD exchanges. Native Windows
execution and full product qualification are not claimed.

**Remaining:** older logging-test cleanup, shadow and formatting findings;
other configuration boundaries; diagnostic lifecycle/output work; and the
expanded gate's old-policy contract. This closes the constructor-complexity
follow-up, not those separate contracts.

#### Logging owner test cleanup

**Source:** `37ada1e` plus this follow-up. The bounded owner control in
[logging tests](pkg/config/logging_test.go) now registers checked cleanup
immediately after logger construction, so an earlier assertion failure cannot
skip draining the owned dispatcher. The explicit checked close still precedes
file readback and the four-event flush/identity/queue assertions. The subsequent
cleanup uses the logger's existing idempotent close contract.

Invalid-configuration cases close every unexpected returned owner, check close
errors and require both a nil owner and a non-nil rejection error. Emit/close/
decode error names no longer shadow the file/configuration error, and JSON
failure reporting now uses the actual decode error instead of the earlier
file-read error. Configured formatting is applied to the test file. Production
behavior, public APIs and lint policy are unchanged.

| Selected owner occurrences | Linux before | Linux after | Windows before | Windows after |
|---|---:|---:|---:|---:|
| errcheck | 12 | 11 | 10 | 9 |
| gosec | 10 | 9 | 3 | 2 |
| govet | 31 | 29 | 24 | 22 |
| gofumpt | 27 | 26 | 14 | 13 |
| **All analyzer families** | **311** | **306** | **226** | **221** |

These are five diagnostic occurrences per selection, not five independent
production defects: `errcheck` and `gosec` both reported the same unchecked
test close. Other family counts are unchanged. Both
[production logging configuration](pkg/config/logging.go) and its primary
[test file](pkg/config/logging_test.go) now have zero configured findings.
All **40 enabled entries** remain unchanged; typecheck and `errorlint` remain
zero. Receipts: `lint-reports/r4-logging-test-after-{linux,windows}.{json,txt}`,
compared with `r4-logger-prepare-after`.

**Qualification:** complete configuration/logging and application-command/
Windows-service consumer normal tests, ten shuffled race iterations of
configured-owner controls, configuration vet and Windows/amd64 configuration
test cross-compilation pass. The original flush, redaction, event identity,
sink bounds and constructor characterization assertions remain active.
Native Windows execution and a clean whole-product gate are not claimed.

**Remaining:** cleanup findings in separate syslog/certificate fixtures,
other configuration boundaries, diagnostic lifecycle/output work and the
expanded gate's old-policy contract. This closes only the primary logging
owner test's cleanup/shadow/formatting debt.

#### Private certificate fixture ownership

**Source:** `37ada1e` plus the preceding logging-owner control and
this follow-up. The [certificate identity fixture](pkg/config/syslog_certificate_test.go)
now closes its private file before evaluating the write result and joins write
and close errors, instead of discarding a close failure on the write-error
path. Error names and configured formatting remove its shadow/style findings.
All five existing invalid-identity cases remain active.

The [Unix private-file helper](pkg/config/syslog_private_unix_test.go) now opens
the fixture's parent with `os.OpenRoot` and creates only its basename through
that root, rather than suppressing `gosec` or relying on lexical path cleaning.
It retains exclusive creation and private directory/file modes. The root is
closed before returning the independent file owner; open/root-close failures
are joined, with any created file handle closed before returning an error.
This is test-fixture ownership, not a new production file API or an assertion
about arbitrary untrusted parent paths.

Three new Unix cases pass against both the preceding helper and the rooted
implementation. The successful-ownership case verifies that the returned
handle remains writable and privately readable, and that duplicate creation
preserves the existing bytes and `os.ErrExist`. The parent-file and symlink
subtests each require filesystem provenance, no returned owner and unchanged
target bytes. Windows keeps its existing ACL-aware creation helper.

| Selected owner occurrences | Linux before | Linux after | Windows before | Windows after |
|---|---:|---:|---:|---:|
| errcheck | 11 | 10 | 9 | 8 |
| gofumpt | 26 | 24 | 13 | 12 |
| gosec | 9 | 7 | 2 | 1 |
| govet | 29 | 28 | 22 | 21 |
| **All analyzer families** | **306** | **300** | **221** | **217** |

Other family counts are unchanged. The two fixture files have zero configured
findings where built, and the previously cleaned primary logging production/
test files remain clean. All **40 enabled entries** remain unchanged; typecheck
and `errorlint` remain zero. These are diagnostic occurrences, not independent
defect counts; Unix-only analysis accounts for the different platform deltas.
Receipts: `lint-reports/r4-cert-fixture-after-{linux,windows}.{json,txt}`,
compared with `r4-logging-test-after`.

**Qualification:** complete configuration/logging normal tests, three shuffled
full configuration race iterations, ten additional shuffled race iterations
of private-file, invalid-identity, bounded-input and mTLS controls, configuration
vet and Windows/amd64 configuration-test cross-compilation pass. Fixtures use
private temporary paths and the existing loopback mTLS peer, not live AD/KDC
or production collectors. No production source, lint policy or dependency was
changed; native Windows execution is not claimed.

**Remaining:** the network syslog fixture's listener/connection/sink cleanup,
deadline/error reporting and goroutine lifecycle; other configuration
boundaries; diagnostic output/lifecycle work; and the broader red gate.
The networking fixture is intentionally not mixed into this file-ownership
batch.

#### Network syslog fixture lifecycle

**Source:** `37ada1e` plus the preceding owner/certificate fixture batches and
this follow-up. The [network syslog fixtures](pkg/config/syslog_test.go) now
share a single-connection collector owner with finite wait and I/O deadlines.
Waiting on cancellation closes the listener and any accepted connection, joins
the worker, and only then returns the joined context/operation/cleanup failures.
Cleanup also joins the worker on earlier test failure and reports unobserved errors.
Memoized close/wait operations prevent duplicate physical closes or replay.

The recovery fixture still requires a loss summary before the normal event
and checks the surviving local diagnostics. The mTLS fixture still verifies
host/additional CA trust and the client certificate. Listener reservation,
logger, connection, listener and sink closes are now checked; private-key
fixture writes join close errors; deadline setup and address parsing no longer
discard errors. JSON/numeric/read failures retain their actual causes rather
than becoming generic unexpected-EOF results. No production logger/transport
implementation or policy is changed.

Six lifecycle cases cover cancellation during accept/read, an already-expired
parent deadline, receive failure, deadline-setup failure and successful receipt.
They check joined callbacks, exact accept/physical-close counts, original typed
network-error identity, context causes and repeated waiting without replay.
The successful result remains successful after later cancellation and waiting.
Ten frame cases cover inclusive minimum/maximum payloads, exact binary bytes,
empty/incomplete input, malformed numeric lengths, zero/oversized lengths,
truncated bodies and bounded prefix buffering. Parser/EOF causes remain typed.

| Selected owner occurrences | Linux before | Linux after | Windows before | Windows after |
|---|---:|---:|---:|---:|
| errcheck | 10 | 3 | 8 | 1 |
| gofumpt | 24 | 23 | 12 | 11 |
| gosec | 7 | 6 | 1 | 0 |
| govet | 28 | 19 | 21 | 12 |
| **All analyzer families** | **300** | **282** | **217** | **199** |

Other family counts are unchanged. The network fixture now has zero configured
findings, as do the previously cleaned primary logging and certificate/Unix
helper files where built. All **40 enabled entries** remain unchanged;
`errorlint` and typecheck remain zero. These are selected diagnostic occurrences,
not independent defects or whole-project security/quality certification.
Receipts: `lint-reports/r4-syslog-network-after-{linux,windows}.{json,txt}`,
compared with `r4-cert-fixture-after`.

**Qualification:** complete configuration/logging normal tests, twenty shuffled
race iterations of lifecycle/framing/recovery/mTLS controls, three shuffled
full configuration race iterations, configuration vet and Windows/amd64 test
cross-compilation pass. Fixtures use private loopback peers and temporary
files; there are no live AD/KDC or production collector exchanges. Native
Windows execution and a clean full product gate are not claimed.

**Remaining:** other configuration/test owners, the legacy diagnostic's LDAP
close/output/per-candidate cause handling, separate R19 lifecycle work and the
expanded gate's old-policy contract. This closes the scoped logging/syslog
fixture findings without changing the broader backlog's status.

#### Unix configuration fixture ownership and result assertions

**Source:** `37ada1e` plus the preceding owner/fixture batches and this follow-up.
The [Unix configuration tests](pkg/config/config_test.go) now create the empty
validation keytab inside `t.TempDir()` with `0o600` permissions, using a checked
`os.WriteFile` instead of retaining a manually closed/unlinked global temporary
file. The test framework owns directory removal and reports cleanup failures.
Synthetic configuration files containing bind credentials also use `0o600`.
The existing successful Kerberos validation and missing-keytab cause controls
remain intact; these fixtures are not real credentials or parsed keytabs.

TLS migration checks now explicitly reject a nil successful load before
validation/trust access. Snapshot controls assert a non-nil snapshot and the
expected Kerberos policy before mutation, including each restart-policy clone.
The snapshot variable no longer shadows the built-in `copy`. Existing isolation,
reload rejection, TLS migration and exact validation-error assertions remain.
These are strengthened test-result assertions, not a production nil fallback.

| Selected owner occurrences | Linux before | Linux after | Windows before | Windows after |
|---|---:|---:|---:|---:|
| errcheck | 3 | 1 | 1 | 1 |
| gci | 5 | 4 | 5 | 5 |
| gofumpt | 23 | 22 | 11 | 11 |
| gosec | 6 | 3 | 0 | 0 |
| nilaway | 70 | 65 | 20 | 20 |
| revive | 107 | 106 | 103 | 103 |
| **All analyzer families** | **282** | **269** | **199** | **199** |

Other family counts and all **40 enabled entries** are unchanged; `errorlint`
and typecheck remain zero. The configuration fixture is now clean, as are the
five previously cleaned logging/syslog files where built. One removed NilAway
occurrence was reported in the production trust accessor but originated from
the test's unchecked load result; no production file changed. No diagnostics
were added anywhere in the selected reports. Windows counts are unchanged
because this file is excluded there. These are diagnostic occurrences, not
independent defects or a whole-product clean-gate claim.
Receipts: `lint-reports/r4-config-fixture-after-{linux,windows}.{json,txt}`,
compared with `r4-syslog-network-after`.

**Qualification:** full configuration/logging normal tests, twenty shuffled
focused configuration race iterations, three shuffled full configuration race
iterations, configuration vet, Windows/amd64 test cross-compilation, planning
links/anchors and whitespace checks pass. No dependencies, production source
or lint policy changed. No live AD/KDC operations or native Windows execution
are claimed.

**Remaining:** Linux join-identity fixture permissions/result assertions, the
legacy diagnostic's LDAP close/output/per-candidate cause handling, other
configuration findings, separate R19 lifecycle work and the broader red gate.

#### Linux join-identity fixture ownership and result assertions

**Source:** `37ada1e` plus the preceding owner/fixture batches and this follow-up.
The [Linux join-identity fixtures](pkg/config/join_identity_linux_test.go) now
create pending markers and identity metadata privately with `0o600` permissions.
`t.TempDir()` already provides a private directory, so the redundant directory
chmod is removed. Identity marshaling and file writing are checked separately:
a write failure now reports the actual write error instead of a stale nil
marshal error. Production ownership/permission rules are unchanged; the
lower-level [identity tests](pkg/keytabutil/join_identity_test.go) retain their
existing root-owned `0644` metadata contract.

Named plan/runtime pending-marker controls now require a nil configuration and
a pending-ownership error, not merely any failure. Offline planning must still
succeed without reading the marker. Explicit-path rejection controls likewise
require no configuration on failure. Load and snapshot results are checked
before dereference; the same-account KVNO control additionally proves snapshot
mutation does not alter the original metadata. Existing different-account
restart, root-controlled handoff, principal-conflict and matching-principal
assertions remain, with explicit non-nil success checks.

| Selected owner occurrences | Linux before | Linux after | Windows before | Windows after |
|---|---:|---:|---:|---:|
| gofumpt | 22 | 21 | 11 | 11 |
| gosec | 3 | 0 | 0 | 0 |
| nilaway | 65 | 62 | 20 | 20 |
| **All analyzer families** | **269** | **262** | **199** | **199** |

Other family counts and all **40 enabled entries** are unchanged; `errorlint`
and typecheck remain zero. The join-identity fixture and six previously cleaned
configuration/logging/syslog files have zero configured findings where built.
No diagnostics were added in either selected report. An initially introduced
write-error shadow warning was corrected and the final code requalified.
Windows counts are unchanged because the fixture is Linux-only. These are
selected diagnostic occurrences, not a clean whole-product gate or a
whole-product security certification.
Receipts: `lint-reports/r4-join-fixture-after-{linux,windows}.{json,txt}`,
compared with `r4-config-fixture-after`.

**Qualification:** complete configuration/keytabutil normal tests, twenty
shuffled focused join/identity race iterations, three shuffled full
configuration/keytabutil race iterations, vet for both packages,
Windows/amd64 configuration test cross-compilation, planning links/anchors and
whitespace checks pass. Execution used UID 1000: pending-marker refusal,
runtime-owned metadata rejection, offline planning and reload/snapshot controls
ran; root-success handoff/conflict/decoding branches were compiled but not
executed. Native Windows execution, live AD/KDC operations and new root-owned
publication qualification are not claimed. No production source, dependency,
lint policy or SDK publication changed.

**Remaining:** the legacy diagnostic's LDAP close/output/per-candidate cause
handling, other configuration findings, separate R19 lifecycle work and the
expanded gate's old-policy contract.

#### Diagnostic LDAP close-error ownership

**Source:** `37ada1e` plus the preceding owner/fixture batches and this follow-up.
The [legacy diagnostic](cmd/krbdiag/main.go) now checks the protected LDAP
connection's deferred close through a private finalizer. A close failure gains
connection/diagnostic context and is joined with the already-known operation
result; a successful close preserves that result. The earlier temporary
Kerberos configuration cleanup still runs afterward and joins its own cause.
A successful bind followed by a failed close now returns a command error
instead of silent success, without claiming the bind itself failed.

Six [offline controls](cmd/krbdiag/main_test.go) cover success, operation
failure, close failure, both failures, a wrapped close failure, and combined
operation/close/temporary-cleanup failures. They require exactly one close
invocation, operation-before-close-before-temporary-cleanup ordering, original
typed socket/filesystem provenance, nested EOF/permission causes and contextual
close text. There is no cleanup retry, new bind attempt or discovery replay.
The finalizer operates only on the already-owned connection; it does not
change dialing, TLS/GSSAPI authentication, deadlines or credential sources.

| Selected owner occurrences | Linux before | Linux after | Windows before | Windows after |
|---|---:|---:|---:|---:|
| errcheck | 1 | 0 | 1 | 0 |
| gci | 4 | 3 | 5 | 4 |
| **All analyzer families** | **262** | **260** | **199** | **197** |

Other family counts and all **40 enabled entries** are unchanged; `errorlint`
and typecheck remain zero. Configured formatting also resolves the command's
import-group finding. The finalizer adds no complexity/other findings; the
complete diagnostic test file and the seven previously cleaned configuration
files remain lint-clean where built. There are no added owner diagnostic
identities (ignoring line-number shifts in existing shadow messages).
Module-file diagnostics remain excluded from owner counts: this rerun reports
the same pre-existing local-replacement policy message twice instead of once.
These are selected occurrences, not a green expanded/full-product lint gate.
Receipts: `lint-reports/r4-diagnostic-close-after-{linux,windows}.{json,txt}`,
compared with `r4-join-fixture-after`.

**Qualification:** complete diagnostic/configuration/logging normal tests,
twenty shuffled complete diagnostic race iterations, diagnostic vet,
Linux and Windows/amd64 command builds, Windows/amd64 diagnostic test
cross-compilation, planning links/anchors and whitespace checks pass. The
new controls use injected closers/errors and require no live AD/KDC service;
they do not qualify a real authenticated LDAP session or a new connection
drain/deadline contract. Native Windows execution is not claimed. No SDK,
dependency, lint policy or unrelated daemon code changed.

**Remaining:** diagnostic output failures, per-candidate cause aggregation,
LDAP preparation context and existing command complexity/shadow findings;
other configuration debt, separate R19 lifecycle work and the broader red gate.

#### Diagnostic local error/result clarity and principal parsing

**Source:** `37ada1e` plus the preceding owner/fixture batches and this follow-up.
The [diagnostic command](cmd/krbdiag/main.go) now uses purpose-specific
validation/login/ticket/bind error variables rather than shadowing earlier
operation errors. TGT, cross-realm TGT and service-ticket expiries have distinct
names; the service expiry still supplies both final ticket-expiry messages.
Calls, ordering, error wrapping, log text, ticket selection, temporary-file
cleanup and LDAP close ownership are unchanged.

The principal splitter uses `strings.Cut` instead of index/slicing logic, while
retaining its first-`@` split and empty/missing-realm fallback. The separate SPN
realm stripper deliberately retains last-`@` semantics. Twelve principal and
eight SPN [characterization cases](cmd/krbdiag/main_test.go) passed before and
after the production edit. They cover empty components, explicit/fallback
realms, multiple delimiters, service instances, case/whitespace preservation
and exact binary string bytes. These helpers remain splitters, not validators;
the controls do not authorize malformed principals for authentication.

| Selected owner occurrences | Linux before | Linux after | Windows before | Windows after |
|---|---:|---:|---:|---:|
| gocritic | 1 | 0 | 1 | 0 |
| govet | 19 | 13 | 12 | 6 |
| **All analyzer families** | **260** | **253** | **197** | **190** |

Other family counts and all **40 enabled entries** are unchanged; `errcheck`,
`errorlint` and typecheck remain zero. The diagnostic production file now has
zero configured shadow findings, and the complete diagnostic test file remains
clean, as do the seven previously cleaned configuration files where built.
No owner diagnostic identities were added. These are selected diagnostic
occurrences, not independent defect counts or a green whole-product gate.
Receipts: `lint-reports/r4-diagnostic-locals-after-{linux,windows}.{json,txt}`,
compared with `r4-diagnostic-close-after`.

**Qualification:** complete diagnostic/configuration/logging normal tests,
twenty shuffled complete diagnostic race iterations, diagnostic vet,
Linux and Windows/amd64 command builds, Windows/amd64 diagnostic test
cross-compilation, planning links/anchors and whitespace checks pass. No
dependencies, lint policy, SDK or unrelated daemon source changed. No live
AD/KDC authentication, native Windows execution or broader lifecycle
qualification is claimed.

**Remaining:** diagnostic output failures, per-candidate cause aggregation,
LDAP preparation context and existing command complexity; other configuration
debt, separate R19 lifecycle work and the expanded gate's old-policy contract.

### R5 / P2: Repeated transport and compatibility paths amplify change cost

**Selected DNS/Kerberos shutdown extraction complete; broader structural risk.**
[ListenerDrain](pkg/netutil/listener_drain.go) owns their proven shared
close/drain/rejoin mechanic; adapters retain framing, admission and endpoints.
Further candidates are:

- SDK LDAP option assembly in [facade construction](ad/adclient/client.go):515-535
  and [racing reads](ad/adclient/race.go):487-497. Share only proven common
  trust/protection/binder/profile mechanics; retain pinned mutation/read-race
  distinctions, receipts and hooks.
- Request monitor/deadline/write/timing mechanics in
  [native responders](pkg/winbindquery/responder.go):92-159 and
  [SSSD responders](pkg/sssdquery/responder.go):123-183. Reuse existing work/query
  owners, preserving negotiation and enumeration semantics.
- Typed/legacy branches in [compatibility handlers](pkg/handlers/handler.go);
  remove only after caller and parity evidence, not because files are large.

**Exit:** demonstrate the same mechanism, establish failure parity, extract
one mechanic, then verify both adapters and wire/ABI fixtures. Do not build
a second identity/admission framework or abstract dissimilar platform engines.

### R7 / P2: Remaining test gaps are concentrated at legacy and command edges

**Selected Phase 16 contracts complete; broader coverage/headroom remains.**
Current Linux owner-local samples: directoryquery **18.5%**, legacy LDAP
**32.2%**, ldapclient **50.9%**, Kerberos proxy **55.1%**, domain **58.6%**,
DNS proxy **65.8%**, logging **84.9%**. SDK adclient **90.8%**, LDAP **86.8%**,
DNS **77.4%**, Kerberos **76.2%**. DNS/Kerberos diagnostic commands both report
**0%** in the normal profile. These direct attribution numbers guide probes,
not “tested/untested owner” labels.

Build an entrypoint -> collaborator -> failure matrix for R11-R20.
Use selective `-coverpkg` for subprocess/caller attribution when needed;
retain direct malformed/canceled/short-write/cleanup assertions and valid
controls. Do not inflate aggregate percentages or mandate arbitrary 80/90%.

Historical aggregate daemon race failures at **120.077/120.078/120.087 s**
remain in the prior plan, including parent reproduction and initial narrow
headroom. Later matched fixture profiling found CA/setup cost; fixture-lifetime
correction allowed unchanged full gates to pass. That does not erase the
separate residual shared-host socket-handoff uncertainty or establish universal
timing reliability. Preserve both fixed seeds
`1789043125467111301` / `1789043125432650147` count2, random count3 and existing
120 s package / 300 s automount deadlines; do not retry unchanged failures
into a passing narrative.

### R8 / P2: Bounded capacity is not a refresh/read availability guarantee

**Phase 19 measured envelope complete; availability limitation remains.**
Historical three-trial, two-domain fixtures used default **10K / 64 MiB** and
explicitly enlarged **100K / 512 MiB** capacity with the existing **5 s**
operation budget:

| Work | Default | Enlarged 100K |
|---|---|---|
| Minute delta | About 219-242 ms | About 2,055-2,162 ms |
| Full refresh | Measured within the recorded default envelope | Six deadline refusals around 5,049-5,193 ms; not successful progress |
| Cumulative minute allocations | About 467 MB | About 3.88 GB |
| Cumulative full-refresh allocations | About 782 MB | About 5.38-6.21 GB |

Retained candidate accounting is roughly **47 MB/domain at 100K**, not an RSS
guarantee. [Refresh](pkg/domain/refresh.go):171 also caps traversal at
**100 x 500-entry pages**: raising a timeout alone does not establish a
complete 100K refresh contract.

**Exit for further optimization:** an accepted deployment/workload need,
fresh matched full-RPC cold/warm/restart and maintenance measurements,
explicit page-cap/completeness behavior, memory/GC and read-availability
criteria. Preserve stale/ambiguous/fenced-result refusal. Existing
[qualification evidence](R8_QUALIFICATION.md) is not a production SLO or
`release_qualified:true` claim.

### R9 / P1: External qualification is not closed by local integration

**Authorization-dependent gate, not a coding defect.**
[Query qualification CI](.github/workflows/query-qualification.yml) names a
protected environment/dedicated runner; reviewers and protected refs are
external settings. YAML alone does not prove approval enforcement, artifact
upload or OIDC issuance. Do not run untrusted PRs on privileged fixture hosts.
Container profiles do not boot packaged service units or certify full host
NSS/cache aggregation. Release exact-artifact checks do not fabricate hosted
attestation support where unavailable.

### F6 / P1: Offline checks do not close release qualification

**Open; historical Phase 5 remains blocked/unqualified.**
Native offline Windows 2022/2025 CI and the specific go-winio shutdown fix
are now completed receipts, **not remaining generic “no native execution”
blockers**. Separately gated actual-identity install, W19 SSPI and W20
dedicated-account/live workflows still need their own approved targets,
credentials/consent, elevation or interactive session where required.
Keep SSPI fail-closed pending its qualification criteria.

Remaining independent receipts: protected-hosted enforcement; booted service
ordering/restart/host aggregation; designated live two-DC/trust/failure cases;
full-daemon calibrated **24-hour soak**, rollback and recovery. No live writes
are authorized by this review. A historical read-only R6 container run is not
current live qualification. The [offline analyzer](R8_QUALIFICATION.md#offline-daemon-evidence-analysis)
still reports `release_qualified:false`, `full_daemon_soak:false`.
NSCD remains deferred pending a complete host aggregation contract.

## Completed work ledger

| Work / finding | Durable scope; not a claim about unrelated paths |
|---|---|
| F1-F5/F7, Phases 1-4 | Explicit POSIX identity, persistence/error truthfulness, bounded extraction and failure controls |
| Phase 5 preparation | Offline evidence analyzer only; external release qualification remains F6 |
| Phases 6-8 / Q6 | Router synchronization, cancellation/rollback and pinned reproducible gates; broader lint debt remains R4 |
| Phases 9-11 | Selected critical read contracts, measured candidates/health retirement and exact release delivery |
| LQ00-LQ08.3 | Frozen native/SSSD/query profiles and optional extensions, offline capacity/container/delivery integration; not booted/live certification |
| R1 / Phase 12 | Explicit-target, bounded, cancellable, privacy-safe diagnostic replay with private-peer controls; renderer output is separately R4 |
| R2 / Phase 13 | Retained optional CLDAP: actual LDAP ping/EX contract, truncation/fuzz/transport/fallback controls; no live interoperability claim |
| R3 / Phase 14 | Truthful synchronous legacy log destination health/errors/recovery and bounded safe failure diagnostics |
| R4 / Phase 15 selected batch | SPN result and offline host-preview output propagation; no automatic replay or rollback claim after completed mutation |
| R4 / typed-cause follow-ups | Configuration filesystem and Kerberos returned-error causes; selected errorlint count 21 to 0 on Linux/Windows selections, with redaction, offline resolver and temporary-file controls |
| R4 / temporary-file ownership | Shared Kerberos configuration writer, checked single close, joined cleanup failures and offline fault controls; selected total 327 to 319 Linux / 242 to 234 Windows, not whole-project closure |
| R4 / logging error boundaries | Six contextual external boundaries preserve typed causes and sanitized identity failures; nine offline controls, selected totals 319 to 313 Linux / 234 to 228 Windows |
| R4 / logging constructor separation | Private preparation helpers meet the configured complexity maximum; 29 characterization cases preserve bounds, validation order and caller ownership; selected totals 313 to 311 Linux / 228 to 226 Windows |
| R4 / logging owner test cleanup | Checked failure-safe cleanup, unchanged flush assertions and accurate decode-error reporting; both primary logging files lint-clean, selected totals 311 to 306 Linux / 226 to 221 Windows |
| R4 / private certificate fixtures | Joined write/close failures and root-confined exclusive Unix creation, three ownership cases; selected totals 306 to 300 Linux / 221 to 217 Windows |
| R4 / network syslog fixtures | Joined bounded collector ownership, checked cleanup and sixteen lifecycle/framing controls preserve recovery/mTLS; selected totals 300 to 282 Linux / 217 to 199 Windows |
| R4 / Unix configuration fixtures | Test-directory-owned private keytab/config files and explicit load/snapshot assertions; selected totals 282 to 269 Linux / 199 unchanged Windows; fixture lint-clean |
| R4 / Linux join-identity fixtures | Private metadata fixtures, actual write failures and explicit pending/load/snapshot assertions; selected totals 269 to 262 Linux / 199 unchanged Windows; non-root execution limits recorded |
| R4 / diagnostic LDAP close | Contextual close failures join known operation and later temporary cleanup causes; six offline controls, selected totals 262 to 260 Linux / 199 to 197 Windows; selected errcheck zero |
| R4 / diagnostic locals and parsing | Six shadow findings and redundant splitting logic removed; twenty before/after parsing controls, selected totals 260 to 253 Linux / 197 to 190 Windows |
| R7 / Phase 16 selected batch | Output/cancellation, malformed LDAP/shared-session and invalidation controls; fixture attribution/cost corrections, residual handoff uncertainty retained |
| R6 / Phase 17 | Shared LDAP/DNS defaults, checked conversion, boundary/equality controls; preserve intentional wire/configuration/test budget distinctions |
| R5 / Phase 18 selected batch | Shared DNS/Kerberos listener close/drain/rejoin with real-socket parity |
| R10 / Phase 18A | Managed DNS/Kerberos TCP/UDP client CIDRs enforced before admission, denial/allow/recovery controls |
| R8 / Phase 19 measurement | Explicit default/enlarged two-domain envelope and accounting; 100K full-refresh refusals remain a limitation |
| SDK mutation prerequisite | Published immutable `ad/v0.9.0`; public protected mutation/outcome contract and consumer qualification, no live AD writes |
| SDK-side opsctl membership prerequisite | Documentation finalized in `b031841`; offline membership integration is consumer-owned, not an unfinished local migration |
| Windows named-pipe shutdown | `23f522d`: go-winio v0.6.3 / x/sync v0.23.0; close/drain/reacquisition/failed-factory regressions; full hosted Linux + native 2022/2025 pass |
| Requested analyzer automation | All 23 enabled, official NilAway module plugin pinned/built, both-module Linux/Windows reports and completeness/typecheck guards; findings remain report-only and R4 remains open |
| Legacy drain R15 | Retained DNS/Kerberos failures/retry handles, tracked physical LDAP retirement and bounded lease drain, typed causes, shared-view serialization and credential-release ordering; no forced/background cleanup or global deadline |

### Suspicions explicitly rejected during this review

- Nil LDAP backend metrics are nil-safe, not a demonstrated health panic.
- Linux join option resolution already propagates its actual lifecycle context.
- Instance protection must remain owned while engines survive timeout; early
  release is not a remedy for R18's separate logging lifetime defect.
- Host journal lookup is bounded to eight records in its intended contract;
  arbitrary cumulative path growth was not demonstrated for shipped rendering.
- Protocol command numbers are checked against frozen native sources.
- Persistence hints already report failure through the existing owner.
- Release output checks write/sync/close before rename; do not infer failed
  publication handling merely from aggregate errcheck output.
- Contextcheck hits on deliberately detached shared/cleanup owners and
  errorlint hits on recursive classifiers require semantic triage, not blanket
  replacement.

## Execution roadmap

One batch means one observable contract, tests and documentation.
This review authorizes no implementation sweep or new live qualification.
Phase 20 remains the independent external qualification phase.

| Batch | Findings / prerequisite | Exit |
|---|---|---|
| Delivery closure — complete | R20; prepared upstream archives | Exact downstream dependency versions staged; full fresh-cache offline archive gate and negative controls pass |
| Platform retirement — complete | R17/R18; protected generation ownership | Blocked destructors do not hold reload/release; final drain retains diagnostics and retirement accounting until completion |
| Legacy drain — complete | R15; child and LDAP ownership traced | First close failure retains errors/handles; later close joins; credential ordering/concurrent-close behavior explicit |
| Lint configuration reconciliation — partial | R4; expanded blocking policy versus old gate contract | NilAway project scope, immutable pin and root/SDK/consumer/native-CI wiring repaired; agree blocking policy, triage its inventory and pass actual gate/remaining contract test |
| SDK budgets and endpoints | R12 and R13 are independently testable | Long software acquisition works under longer profile without short-waiter interference; invalid normalized targets never dial |
| Discovery/search | R14 and compatibility-only R16 | One total cancellation budget, no queued starts/publication after cancel, owned search timeout without damaging unrelated sessions |
| SPN error classification | R19; existing mutation/readback policy | Actual wrapper-path already-absent control plus cancellation/unrelated errors, no live mutation/replay |
| Diagnostic truthfulness | R11 and bounded R4 output work | Signal/context, input ordering, joined stages, typed causes, failed-output and truthful exit controls |
| Evidence-driven cleanup | R4/R5/R7; parity before extraction | Exact diagnostic deltas and reachable failure coverage; no unrelated modernization or weakened gates |
| Capacity follow-up | R8; accepted workload/SLO need | Matched end-to-end envelope including page completeness; no invented availability guarantee |
| Phase 20 | R9/F6; explicit authorization/provisioning | Separate exact-source/artifact/platform receipts for each approved hosted/booted/live/soak gate |

### Execution contract

1. Reinspect the chosen owner, callers, prior helpers and tests at actual HEAD.
   Reproduce the contract before editing; setup errors are not defect proofs.
2. Make the smallest complete fix; preserve identity/wire/ABI behavior,
   credentials/privilege boundaries, mutation outcomes and cleanup ownership.
3. Test exact boundaries and failed/short I/O, cancellation, delayed disposal,
   malformed input and valid controls; assert counts/no replay where relevant.
4. Run targeted normal/race tests and applicable builds/lint, then escalate
   lifecycle/shared changes to the unchanged full maintained gate.
5. Record source, commands, failures and limitations; re-evaluate sibling
   surfaces. No silent defaults, retry-to-green narrative or blanket closure.
6. Update this backlog and the directly owned usage document. Commit/publish
   only when requested; immutable SDK tags are never moved.

## Document ownership

| Document | Authority |
|---|---|
| [REFACTORING](REFACTORING.md) | Current consolidated findings, priorities, completion boundaries and execution contracts |
| [README](README.md), [deployment guide](DEPLOYMENT_GUIDE.md) | Product/configuration/build entrypoints and operations/rollback |
| [SDK design](GO_LIBRARY_DESIGN.md), [SDK README](ad/README.md) | Public API/ownership/outcomes, publication and SDK-side consumer status |
| [Query design](LINUX_QUERY_PROTOCOL_DESIGN.md), [support catalog](LINUX_QUERY_SUPPORT.json), [protocol commands](PROTOCOL_COMMANDS.md) | Protocol contracts and generated support, not a second refactoring backlog |
| [Logging](LOGGING.md), [quick reference](LOGGING_QUICK_REFERENCE.md), [DNS diagnostics](DNSDIAG.md) | Owned operational behavior; change alongside fixes, not speculative promises |
| [R8 evidence](R8_QUALIFICATION.md), [R6 container evidence](R6_DOCKER_QUALIFICATION.md) | Historical source-bound measurements and qualification limits |
