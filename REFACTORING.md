# adbind Refactoring Review and Implementation Plan

- **Baseline commit**: `89b52ad4d5119dc229db549b037f2ec9ba224df5`
- **Review date**: `2026-12-09`
- **Toolchain**: Go `1.26.11` (`go 1.26.0` minimum)
- **AD SDK**: `github.com/otuschhoff/adbind/ad` (`ad/v0.18.1` tagged; ready for pre-v1 minor bump `ad/v0.19.0` for `gokrb5/v9`; root [go.mod](go.mod) pins `v0.18.1` with `replace => ./ad`)
- **Kerberos backend**: `github.com/otuschhoff/gokrb5/v9` `v9.0.1` (zero `v8` references remaining)
- **Blocking quality gate (`make quality`)**: **0 issues** (`gofmt`, `go mod tidy -diff`, `staticcheck SA*`, `.golangci.yml` including `nilaway`, `gosec`, `govet`, `gocognit`, `nestif`, `wrapcheck`, `exhaustive`, `unparam`, `unused`)

This document is the single active refactoring backlog for the `adbind` daemon, auxiliary CLIs (`cmd/*`), and the nested `adbind/ad` SDK. It captures the post-P0–P10 codebase review across code quality, maintainability, error handling, magic numbers/strings, formatting/syntax cleanliness, heap memory allocations, and security. Findings are grounded in fresh `.golangci-report.yml` analyzer output, `go list` dependency audits, security/error-handling scans, and offline `-benchmem` measurements on `89b52ad4`, and are organized into self-contained implementation phases (`P11`–`P16`) sized for incremental LLM execution (one reviewable PR per phase).

---

## 1. Completed Milestones & Current State

### Completed Phases (`P0`–`P10`, `2026-12-09`)
All eleven phases from the `2026-12-09` plan (`609ed906` → `89b52ad4`) have been completed and verified with `make quality` (`0 issues`) and `-race -shuffle=on`:

- **P0 (`91d5faaf`)**: Eliminated all 11 production `prealloc`, all 508 production `perfsprint`, and 120/125 production `modernize` findings across `ad/` and root.
- **P1 (`9057ff2b`)**: Eliminated `ad/` production `goconst` (`7 → 0`) and `mnd` (`175 → 9`); expanded `ad/schema/account.go` with canonical account attributes (`AttrObjectClass`, `AttrMember`, `AttrMemberOf`, `AttrUIDNumber`, `AttrGIDNumber`).
- **P2 (`82368ba2`)**: Reduced daemon protocol/query `goconst` (`577 → 153`) and `mnd` (`1,571 → 1,172`) across `pkg/protocol`, `pkg/handlers`, `pkg/winbindquery`, `pkg/sssd*`, `pkg/ldapproxy`, `pkg/automount`, `pkg/domain`, and `cmd/strace-decode`.
- **P3 (`ae652bc5`)**: Migrated `cmd/dnsdiag` SRV probing to `ad/dns` + `ad/observe` + `DNSSummaryContext`.
- **P4 (`67978308`)**: Migrated `cmd/krbdiag` off `pkg/krb5` and `pkg/ldaptransport` onto `ad/ldap`, `ad/kerberos/gssapi`, and `ad/observe`, and added `krbdiag ccache`.
- **P5 (`2b19ebc8`)**: Added `ldapcache.CanonicalSDKDNKey(*adldap.DN)` and migrated leaf daemon packages (`pkg/certmapping`, `pkg/subidranges`, `pkg/ldapattr`, `pkg/ldapquery`, `pkg/domainsid`, `pkg/domaininfo`, `pkg/sshkeys`) to `ad/ldap` syntax and `ad/schema`.
- **P6 (`532f66a9`)**: Migrated `pkg/windowsjoin` (RootDSE via `ad/directory.DecodeRootDSE`, `ad/ldap.ParseDN`/`EscapeFilter`, `ad/schema.AttrObjectClass`), `pkg/automount/compiler.go`, and `pkg/domain/{query_scope,query_metadata,proxy_bind}.go` to `ad/ldap` and `ad/directory`.
- **P7 (`cde56994`)**: Retired 2,544 LOC of redundant concrete client wrappers in `pkg/ldap`, `pkg/ldapclient`, and `pkg/krb5`; wired `(*logging.Logger).Slog()` and `observe.Hooks` (`sdkObserveHooks` / `sdkADOptions`) into `cmd/adbind`; pinned root [go.mod](go.mod) to `ad/v0.18.1`.
- **P8 (`ca16a1aa`)**: Reduced heap allocations in cold identity rebuild and persistent store lookups:
  - `BenchmarkStoreLookup/warm`: **−57.6% `B/op`** (`1,208 → 512`), **−55.9% `allocs/op`** (`34 → 15`), **−54.8% `sec/op`**.
  - `BenchmarkIdentityRebuildStages/scan_decode`: **−41.8% `B/op`** (`12.06 MiB → 7.02 MiB`), **−40.5% `allocs/op`** (`320.9k → 190.8k`).
  - `BenchmarkIdentityRebuildStages/domain_from_dn`: **−96.1% `B/op`**, **−95.7% `allocs/op`**, **−90.3% `sec/op`**.
  - `BenchmarkIdentityRebuildStages/index_records`: **−85.3% `allocs/op`** (`35.2k → 5.2k`), **−20.4% `sec/op`**.
- **P9 (`e85fcd43`)**: Resolved all 34 production `nilnil` findings (`34 → 0`) and reduced production `funlen` by **74.5%** (`55 → 14`).
- **P10 (`89b52ad4`)**: Upgraded `github.com/otuschhoff/gokrb5/v8` (`v8.6.1`) → `github.com/otuschhoff/gokrb5/v9` (`v9.0.1`) across `ad/`, root, and all `integration/library-consumers/*` modules, eliminating all `v8` transitive dependencies (`gofork`, `goidentity/v6`, `rpc/v2`, `aescts/v2`, `hashicorp/go-uuid`, `smimesign`).

### Current `adbind/ad` adoption in root (`pkg/`, `cmd/`, `internal/`)
Measured with `go list` on non-test packages at `89b52ad4`:

| SDK package | Root packages importing it | Remaining duplication / gap |
|---|---:|---|
| `ad/schema` | 20 | Adopted across domain/handlers/leaf readers; minor residual string literals in `pkg/domain`, `pkg/join`, `pkg/windowsjoin`. |
| `ad/ldap` | 14 | Up from 4; **36 root non-test packages** still import `github.com/go-ldap/ldap/v3` directly (mostly wire search/bind/entry structs via `pkg/ldapclient` and `pkg/ldapproxy`). |
| `ad/discovery` (+ `netlogon`) | 4 | `pkg/dcrouter` and `pkg/domain/discovery` still maintain parallel discovery/routing wrappers. |
| `ad/observe` | 3 | Wired into `cmd/adbind`, `cmd/dnsdiag`, and `cmd/krbdiag`; not yet plumbed through `pkg/domain` / `pkg/join`. |
| `ad/kerberos` (+ `gssapi`, `keytab`) | 5 | `pkg/krb5` still duplicates machine-account credential caching and KDC transport for daemon paths. |
| `ad/directory` | 2 | Used by `pkg/sspimachine` and `pkg/windowsjoin`; `pkg/domain` RootDSE/account decoding still uses custom readers. |
| `ad/dns` | 2 | Used by `cmd/dnsdiag` and `pkg/dns`; `ad/addns` (`0` root importers) not yet used for daemon AD DNS topology probing. |
| `ad/adclient` | 1 | Wired via `cmd/adbind/observe.go`; not yet backing `pkg/domain`, `pkg/join`, or `pkg/windowsservice` AD reads. |
| `ad/readrace` | 1 | Used by `pkg/netutil/hedge.go`. |

### Ownership boundary (what migrates to `adbind/ad` vs. what stays in root)
- **Migrate to `adbind/ad`:**
  - Daemon AD read/credential/discovery paths (`pkg/domain`, `pkg/join`, `pkg/windowsservice`) where endpoint, generation, cancellation, and error contracts match `ad/adclient` / `ad/kerberos` / `ad/discovery`, allowing further retirement of `pkg/ldapclient`, `pkg/krb5`, and `pkg/dcrouter`.
- **Keep in root (application/daemon policy — do NOT push into `adbind/ad`):**
  - Service supervision, systemd/SCM lifecycle, reload/generation orchestration (`cmd/adbind`, `pkg/windowsservice`, `internal/shutdown`).
  - Wire-level query protocols & peer authorization (`pkg/protocol`, `pkg/handlers`, `pkg/winbindquery`, `pkg/sssd*`, `pkg/nslcdquery`, `pkg/userdbquery`, `pkg/queryaccess`).
  - Wire-level proxy servers (`pkg/ldapproxy`, `pkg/proxylisteners`, `pkg/dns` forwarding/caching proxy) and test harnesses (`internal/ldaptest`).
  - Persistent CBOR cache, POSIX eligibility (`uidNumber`/`gidNumber` in `1..4294967294`, no RID fallback), automount publication, host join/registry/keytab provisioning (`pkg/persist`, `pkg/ldapcache`, `pkg/join`, `pkg/windowsjoin`, `pkg/automount` publication).

---

## 2. `golangci-lint` Expanded Analyzer Baseline (`2026-12-09`, post-P10)

Generated via `make lint-report` (`.golangci-report.yml`, Linux amd64) on `89b52ad4`. All blocking linters (`exhaustive`, `gochecksumtype`, `nilaway`, `errcheck`, `exptostd`, `gosec`, `unparam`, `unused`, `usestdlibvars`, `sloglint`, `interfacebloat`, `gocognit` on prod) are **0**.

| Linter | Focus | Root prod (prev) | Root test | SDK prod (prev) | SDK test | Top production hotspots |
|---|---|---:|---:|---:|---:|---|
| `prealloc` | Missing slice prealloc | **0** (8) | 42 | **0** (3) | 7 | Clean in production |
| `perfsprint` | Alloc-heavy `fmt.Sprintf` | **0** (374) | 118 | **0** (134) | 16 | Clean in production |
| `nilnil` | `(nil, nil)` ambiguity | **0** (27) | 36 | **0** (7) | 11 | Clean in production |
| `gocognit` | Cognitive complexity | **0** (0) | 319 | **0** (0) | 93 | Clean in production (enforced by `.golangci.yml`) |
| `modernize` | Go 1.26 stdlib idioms | **5** (104) | 171 | **0** (21) | 14 | `pkg/listeners/supervisor.go` (4), `pkg/domain/identity_candidates.go` (1) |
| `funlen` | Long functions | **13** (43) | 374 | **1** (12) | 94 | `cmd/adbind` (4), `pkg/domain` (3), `cmd/{krbdiag,strace-decode}` (2), `internal/*` (3), `pkg/join` (1), `ad/examples/admail` (1) |
| `goconst` | Magic strings | **153** (577) | 3,350 | **0** (7) | 549 | `pkg/automount`, `pkg/config`, `pkg/domain`, `pkg/join`, `pkg/logging`, `pkg/handlers`, `cmd/strace-decode` |
| `mnd` | Magic numbers | **1,172** (1,571) | 0 | **9** (175) | 0 | `cmd/strace-decode` (224 w/ goconst), `pkg/ldapproxy` (182), `pkg/automount` (68), `pkg/config` (57), `pkg/domain` (55), `pkg/join` (43), `pkg/logging` (41), `internal/eventresource` (35); SDK: `ad/internal/{testldap,testkdc}` (9) |
| `cyclop` | Cyclomatic complexity | **518** (533) | 988 | **108** (116) | 315 | `pkg/automount` (66), `pkg/config` (39), `pkg/domain` (39), `pkg/ldapproxy` (37), `cmd/strace-decode` (26), `pkg/windowsjoin` (20); SDK: `ad/kerberos` (17), `ad/internal/ldaptransport` (16), `ad/adclient` (12) |
| `funcorder` | Method/func ordering | **349** (347) | 9 | **130** (129) | 1 | Spread across `pkg/*` and `ad/*` (low priority; fix opportunistically) |
| `lll` | Line length | **1,500** (1,410) | 2,288 | **354** (342) | 510 | Spread across `pkg/*` and `ad/*` (low priority; do not churn solely for wrapping) |
| `exhaustruct_v5` | Struct literal completeness | **978** (960) | 4,468 | **325** (322) | 1,019 | Opt-in via `//exhaustruct:enforce` in `.golangci.yml`; keep selective |

---

## 3. Heap Memory Allocation Baseline (`2026-12-09`, post-P8/P10)

Measured on Linux amd64, Go `1.26.11`, QEMU Virtual CPU 2.5+, `-cpu=1 -count=3 -benchtime=150ms -benchmem` on `89b52ad4`:

| Benchmark | ns/op | B/op (prev) | allocs/op (prev) | Remaining driver |
|---|---:|---:|---:|---|
| `pkg/domain` `BenchmarkIdentityRebuildStages/scan_decode` | ~38.4 ms | **7,363,552** (12.65M) | **190,839** (320.9k) | CBOR `AttributeExpiry` (`map[string]time.Time`) + `Attributes` (`map[string][]string`) map allocations per record |
| `pkg/domain` `BenchmarkIdentityRebuildStages/index_records` | ~13.2 ms | **5,691,432** (5.72M) | **5,170** (35.2k) | `identitySnapshot.keys` map bucket growth + `EqualFoldKey` on lowercase usernames |
| `pkg/domain` `BenchmarkIdentityRebuildStages/domain_from_dn` | ~0.79 ms | **80,032** (2.04M) | **5,002** (115.0k) | Single string allocation per DN for the returned domain label |
| `pkg/persist` `BenchmarkStoreLookup/warm` | ~1.53 µs | **512** (1,208) | **15** (34) | Caller-owned CBOR unmarshal into `map[string]any` |
| `pkg/persist` `BenchmarkStoreLookup/cold_decode` | ~3.72 µs | **1,240** (1,238) | **36** (36) | bbolt `Begin(false)` + B-tree cursor search + CBOR unmarshal |
| `pkg/persist` `BenchmarkStoreLookup/missing` | ~1.46 µs | **656** (656) | **19** (19) | bbolt `Begin(false)` + B-tree search on uncached misses |
| `pkg/protocol` `BenchmarkLargeGroupSerialization/10000` | ~28.0 µs | **155,648** (155,648) | **1** (1) | Single response buffer allocation for 10k-member group |

Reproduce baseline:
```sh
GOWORK=off go test ./pkg/persist ./pkg/protocol ./pkg/domain -run '^$' \
  -bench '^(BenchmarkStoreLookup|BenchmarkLargeGroupSerialization|BenchmarkIdentityRebuildStages)$' \
  -benchmem -count=5 -cpu=1 -benchtime=250ms
```

---

## 4. Prioritized Findings (`2026-12-09` Post-P10 Review)

### A. Security Posture
1. **S1 (P1) — Unbounded subprocess execution in `pkg/domain/trust_scanner.go:268`:** `getLocalMachineSID` invokes `exec.Command("net", "getlocalsid").Output()` without a `context.Context` timeout or absolute path check, unlike the other subprocess callers (`pkg/hostconfig/includes.go`, `pkg/automount/publication_preflight_linux.go`, `pkg/server/socket_operations.go`). Wrap with `exec.CommandContext` + bounded timeout and validate PATH/executable resolution.
2. **S2 (P2) — Verified security strengths (maintain invariants):**
   - `gosec`: **0 blocking issues** across root and `ad/`; 32 documented `//nolint:gosec` annotations in prod code.
   - Weak crypto (`crypto/md5`, `crypto/sha1`, `crypto/rc4`, `crypto/des`): **0 imports** in production code.
   - `InsecureSkipVerify`: **3 occurrences**, all of which are **rejection guards** (`if trust.InsecureSkipVerify { return err }`) in `ad/internal/ldaptransport/dial.go`, `pkg/logging/syslog.go`, and `pkg/ldapclient/ad_client.go`.
   - `unsafe`: 17 production files, all scoped to OS syscall / Windows SSPI / Linux socket peer-cred FFI boundaries.
   - `gokrb5/v9`: zero third-party non-`golang.org/x/*` Kerberos runtime dependencies; in-place key zeroing (`Clear()`) and redacted keytab formatting active.
3. **S3 (P1) — SDK pre-v1 minor release (`ad/v0.19.0`) pending:** `ad/kerberos/gssapi.NewInitiator` exposes `gokrb5/v9` types; tag `ad/v0.19.0` and bump root [go.mod](go.mod) from `v0.18.1` to `v0.19.0` so published consumers align with `v9`.

### B. Error Handling & `//nolint` Hygiene
4. **E1 (P2) — 500 production `//nolint:` directives (`134` root, `366` SDK):** dominated by `wrapcheck` (376) and `gosec` (32), plus `gochecknoglobals` (20), `ireturn` (19), `nonamedreturns` (19), `staticcheck` (14), `nilnil` (6), `errorlint` (5). While most `wrapcheck` annotations intentionally preserve sentinel or transport errors, auditing high-density files in `ad/internal/*` and `pkg/` can replace redundant suppressions with explicit domain wrapping or narrow helper boundaries.
5. **E2 (P2) — 37 ignored `.Close()` calls (`_ = x.Close()`) across 21 production files:** most are read-only `tx.Rollback()` or best-effort error-path cleanups, but any write-path or file/socket handle close that can drop flush errors should be audited and joined via `errors.Join`.
6. **E3 (P3) — 4 `panic(` sites in production code:** 2 in `pkg/persist/codec.go` (package-init CBOR mode invariants), 1 in `internal/ldaptest/server.go` (test harness), and 1 in `ad/adclient/client.go:677` (internal dial-wrapper invariant). All are acceptable fail-fast invariants; none are reachable from untrusted wire input.

### C. Code Quality & Maintainability
7. **Q1 (P2) — 14 remaining production `funlen` functions (13 root, 1 SDK):** down from 55; remaining sites are `cmd/adbind/{main_nonwindows,run_nonwindows}.go` (4), `pkg/domain/{bootstrap,domain}.go` (3), `cmd/krbdiag/main.go`, `cmd/strace-decode/main.go`, `internal/eventresource/resource.go`, `internal/ldaptest/server.go`, `internal/releasepkg/query_support.go`, `pkg/join/join.go` (`resolveOptionsContext`), and `ad/examples/admail/main.go`.
8. **Q2 (P2) — 626 production `cyclop` findings (`518` root, `108` SDK):** top offenders exceed complexity 20: `pkg/krb5/provisioning.go:DeriveProvisioningKeytab` (30), `pkg/config/query_databases.go:QueryDirectoryReadsEnabled` (24), `pkg/windowsjoin/plan.go:BuildPlan` (23), `pkg/hostconfig/ownership.go:applyChange` (23), `pkg/config/proxy.go:effectiveProxyLogging` (23), `cmd/adbind/main_nonwindows.go:runLegacy` (23), `pkg/windowsjoin/{remote.go:parseObject,lifecycle.go:Resume}` (22), `pkg/ldapproxy/auth.go:newAuthenticator` (22), `pkg/directoryquery/reader.go:VerifySchema` (22).
9. **Q3 (P3) — Remaining Linux/Windows runtime orchestration duplication:** `shutdown.Drain` is shared, but prepare/validate/publish/retire generation transitions remain duplicated between `cmd/adbind/*_nonwindows.go` and `pkg/windowsservice/{runtime,generation}.go`.

### D. Magic Numbers & Magic Strings
10. **M1 (P2) — 1,172 remaining root `mnd` + 153 remaining root `goconst` findings:** SDK is essentially clean (`0` `goconst`, `9` `mnd` all in `ad/internal/test{ldap,kdc}`). Root concentration is in `cmd/strace-decode` (224), `pkg/ldapproxy` (182), `pkg/automount` (68), `pkg/config` (57), `pkg/domain` (55), `pkg/join` (43), `pkg/logging` (41), `internal/eventresource` (35), `pkg/handlers` (34), and `internal/releasepkg` (30).

### E. Format & Syntax Cleanliness
11. **F1 (P1) — 5 remaining production `modernize` findings in root (0 in SDK):** `pkg/listeners/supervisor.go` (4: `omitzero`, `WaitGroup.Go`, `min`, `errors.AsType`) and `pkg/domain/identity_candidates.go:245` (`slices.Contains`).
12. **F2 (P3) — `gofmt` is 100% clean; `funcorder` (479 prod) and `lll` (1,854 prod)** remain non-blocking style hygiene items to clean up opportunistically when touching files (never as standalone churn PRs).

### F. Heap Memory Allocations
13. **H1 (P2) — Remaining `scan_decode` CBOR map churn (`7.36 MiB / 190.8k allocs`):** `ldapcache.IdentityRecord` still decodes `AttributeExpiry` (`map[string]time.Time`) and `Attributes` (`map[string][]string`) as full Go maps because CBOR string keys are encoded as byte strings (`cbor.StringToByteString`). A custom `cbor.Unmarshaler` on `IdentityRecord` (decoding field 5 and field 6 directly from CBOR byte-string map headers into fixed struct fields without allocating maps or discarding irrelevant attributes) can cut `scan_decode` allocations by another ≥50%.
14. **H2 (P2) — `pkg/persist` `StoreLookup/missing` (`656 B / 19 allocs`) and `cold_decode` (`1,240 B / 36 allocs`):** uncached misses still open a bbolt read transaction and traverse the B-tree on every lookup. A bounded, revision-fenced negative-entry set in `storeReadCache` (invalidated identically on every mutation/close) would drop repeated missing-key lookups to near-zero allocations.

### G. Remaining SDK Adoption & Daemon Wrapper Consolidation
15. **A1 (P2) — Legacy daemon client wrappers (`pkg/krb5`, `pkg/ldapclient`, `pkg/dcrouter`) still back `pkg/domain`, `pkg/join`, and `pkg/windowsservice`:** 36 root packages still import `github.com/go-ldap/ldap/v3` directly. Incrementally migrating `pkg/domain` and `pkg/join` AD reads/credentials to `ad/adclient`, `ad/kerberos`, and `ad/discovery` will retire the remaining duplicate client stack and enable full component-tagged `observe.Hooks` across the daemon.

---

## 5. LLM Execution Runbook

Every phase below is sized to be executed independently by an LLM or engineer in **one reviewable PR**:

1. **Before editing:**
   - Confirm clean git tree (`git status`), exact `HEAD` SHA, and Go `1.26.11`.
   - Read target files and check all callers across root, `ad/`, and `integration/library-consumers/` before changing any signature or constant.
   - Do not mix structural moves, behavior changes, magic-value cleanup, and allocation tuning in the same PR.
2. **During editing:**
   - Preserve all privacy/redaction invariants (no passwords, ticket material, raw LDAP filters/payloads, or unredacted user PII in logs/events/errors).
   - Preserve POSIX identity rules (`uidNumber`/`gidNumber` in `1..4294967294`, no RID fallback, fail-closed on ambiguity/cancellation).
   - Never create a generic `constants` or `utils` package; colocate constants with their semantic owner.
   - Never weaken existing test assertions or add blanket `//nolint` directives.
3. **Verification gate (required before committing any phase):**
   - Run targeted `-race -shuffle=on` tests for every touched package (use `umask 0022` when running `ad/kerberos` FILE ccache tests).
   - Run `make quality` (`gofmt`, `tidy`, `staticcheck`, `golangci-lint` in both root and `ad/` — must report `0 issues`).
   - For performance phases, run the listed `-benchmem -count=5 -cpu=1` commands before and after on the same machine and report `benchstat` deltas.
   - For `ad/` public API changes, run `go test -race ./internal/librarycontract/...` and update frozen surface hashes only when the export change is intentional.

---

## 6. Next Implementation Phases (LLM-Executable)

All prior phases (`P0`–`P10`) are complete (see Section 1). The remaining backlog is organized into six self-contained phases (`P11`–`P16`):

| Phase | Track | Depends On | Est. PR Size | Primary Outcome |
|---|---|---|---|---|
| **P11** | Security & Hygiene | None | Small | Bound `exec.CommandContext` in `pkg/domain/trust_scanner.go`, clear final 5 prod `modernize` sites, audit write-path ignored `.Close()` calls, bump root `go.mod` when `ad/v0.19.0` is tagged |
| **P12** | Complexity / Quality | None | Medium | Eliminate remaining 14 prod `funlen` sites (`14 → 0`) and decompose top `cyclop` (>20) functions across `pkg/krb5`, `pkg/config`, `pkg/windowsjoin`, `pkg/hostconfig`, `pkg/ldapproxy`, `pkg/directoryquery`, `cmd/adbind` |
| **P13** | Magic Values | None | Medium | Reduce remaining root prod `mnd` (`1,172`) and `goconst` (`153`) by ≥50% in `cmd/strace-decode`, `pkg/ldapproxy`, `pkg/automount`, `pkg/config`, `pkg/domain`, `pkg/join`, `pkg/logging`, `internal/eventresource` |
| **P14** | Heap Allocations | None | Medium | Custom CBOR unmarshaler for `ldapcache.IdentityRecord` (eliminating per-record `AttributeExpiry`/`Attributes` maps in `scan_decode`) + bounded revision-fenced negative cache in `pkg/persist` (`StoreLookup/missing`) |
| **P15** | SDK Adoption | P11 | Large (split P15a–P15c) | Migrate `pkg/domain`, `pkg/join`, and `pkg/windowsservice` AD reads/credentials off legacy `pkg/ldapclient` / `pkg/krb5` / `pkg/dcrouter` onto `ad/adclient`, `ad/kerberos`, `ad/discovery`, and `ad/observe` |
| **P16** | Error & `nolint` Hygiene | P12 | Small–Medium | Audit and prune redundant `//nolint:wrapcheck` / `//nolint:gosec` directives (`500` prod total) and clean up `funcorder` in `ad/` |

---

### Phase P11 — Security Hardening, Final `modernize`, & `.Close()` Audit
- **Goal:** Close the sole actionable security finding (`S1`), bring production `modernize` to `0` across both modules (`F1`), audit ignored `.Close()` calls on write/flush paths (`E2`), and prepare for the `ad/v0.19.0` SDK release (`S3`).
- **Scope / Target Files:**
  - `pkg/domain/trust_scanner.go`: replace `exec.Command("net", "getlocalsid").Output()` with `exec.CommandContext` + bounded timeout and safe executable lookup.
  - `pkg/listeners/supervisor.go` (4 `modernize` findings: `omitzero`, `WaitGroup.Go`, `min`, `errors.AsType`) and `pkg/domain/identity_candidates.go:245` (`slices.Contains`).
  - Audit the 37 `_ = x.Close()` sites across 21 production files; join close errors on write/file handles via `errors.Join` while keeping read-only `tx.Rollback()` / best-effort error-path closes explicit.
- **Invariants:** Preserve exact `LIST_TRUSTDOM` fallback semantics when `net` is unavailable; zero behavioral regressions in listener supervision or identity candidate indexing.
- **Verification:**
  ```sh
  umask 0022 && go test -race -shuffle=on -short -count=1 ./pkg/domain/... ./pkg/listeners/...
  make quality && make lint-report
  ```
- **Exit Criteria:** Root + SDK prod `modernize` = `0`; `pkg/domain/trust_scanner.go` uses bounded `exec.CommandContext`; all write-path `.Close()` errors are joined; `make quality` = `0 issues`.

---

### Phase P12 — Eliminate Remaining `funlen` (`14 → 0`) & Decompose Top `cyclop` (>20) Functions
- **Goal:** Drive production `funlen` to `0` across root and `ad/`, and split the highest cyclomatic-complexity (`cyclop > 20`) production functions into small, cohesive helpers.
- **Scope / Target Files:**
  - Remaining 14 `funlen` sites: `cmd/adbind/{main_nonwindows,run_nonwindows}.go` (4), `pkg/domain/{bootstrap,domain}.go` (3), `cmd/krbdiag/main.go`, `cmd/strace-decode/main.go`, `internal/eventresource/resource.go`, `internal/ldaptest/server.go`, `internal/releasepkg/query_support.go`, `pkg/join/join.go`, `ad/examples/admail/main.go`.
  - Top `cyclop > 20` sites: `pkg/krb5/provisioning.go:DeriveProvisioningKeytab` (30), `pkg/config/query_databases.go:QueryDirectoryReadsEnabled` (24), `pkg/windowsjoin/plan.go:BuildPlan` (23), `pkg/hostconfig/ownership.go:applyChange` (23), `pkg/config/proxy.go:{effectiveProxyLogging,effectiveListenerWithDefault}` (23/21), `pkg/windowsjoin/{remote.go:parseObject,lifecycle.go:Resume}` (22), `pkg/ldapproxy/auth.go:newAuthenticator` (22), `pkg/directoryquery/reader.go:VerifySchema` (22).
- **Invariants:** Preserve all CLI flags, exit codes, config validation error messages, and exported signatures.
- **Verification:**
  ```sh
  umask 0022 && (cd ad && go test -race -shuffle=on -count=1 ./...)
  go test -race -shuffle=on -short -count=1 ./cmd/... ./pkg/domain/... ./pkg/join/... ./pkg/krb5/... ./pkg/config/... ./pkg/windowsjoin/... ./pkg/hostconfig/... ./pkg/ldapproxy/... ./pkg/directoryquery/... ./internal/...
  GOOS=windows GOARCH=amd64 go test -c -o /dev/null ./pkg/windowsjoin ./pkg/windowsservice
  make quality && make lint-report
  ```
- **Exit Criteria:** Production `funlen` = `0` in both root and `ad/`; zero production functions with `cyclop > 20`; `make quality` = `0 issues`.

---

### Phase P13 — Remaining Daemon Magic Numbers & Strings Cleanup (`mnd` & `goconst`)
- **Goal:** Cut the remaining root production `mnd` (`1,172`) and `goconst` (`153`) findings by ≥50% by introducing semantic, package-owned constants for wire tags, buffer limits, timeouts, file modes, and repeated protocol/config strings.
- **Scope / Target Files:** `cmd/strace-decode/` (224), `pkg/ldapproxy/` (182), `pkg/automount/` (68), `pkg/config/` (57), `pkg/domain/` (55), `pkg/join/` (43), `pkg/logging/` (41), `internal/eventresource/` (35), `pkg/handlers/` (34), `internal/releasepkg/` (30).
- **Invariants:** Byte-for-byte identical wire framing, BER encoding, config parsing, and eventlog resource output. Never create a global `constants` package; colocate constants with their owning package.
- **Verification:**
  ```sh
  go test -race -shuffle=on -short -count=1 ./cmd/strace-decode/... ./pkg/ldapproxy/... ./pkg/automount/... ./pkg/config/... ./pkg/domain/... ./pkg/join/... ./pkg/logging/... ./pkg/handlers/... ./internal/eventresource/... ./internal/releasepkg/...
  make quality && make lint-report
  ```
- **Exit Criteria:** Root prod `mnd` ≤ 580 and root prod `goconst` ≤ 75; `make quality` = `0 issues`.

---

### Phase P14 — Second-Pass Heap Allocation Reduction (`scan_decode` & `StoreLookup/missing`)
- **Goal:** Eliminate the remaining per-record CBOR map allocations in `pkg/ldapcache.IdentityRecord` and add a bounded, revision-fenced negative-lookup cache in `pkg/persist`:
  1. `pkg/ldapcache/domain_scan.go`: implement a direct CBOR byte-string map decoder for `IdentityRecord` fields 5 (`AttributeExpiry`) and 6 (`Attributes`) so cold rebuilds decode only the 5 identity attributes (`objectclass`, `samaccountname`, `uidnumber`, `gidnumber`, `objectsid`) and their expiry bounds without allocating `map[string]time.Time` or `map[string][]string`.
  2. `pkg/persist/read_cache.go` & `store.go`: add a bounded, revision-fenced negative-entry set to `storeReadCache` (cleared on every `updateLocked` and `Close`) so repeated misses avoid bbolt read transactions.
- **Scope / Target Files:** `pkg/ldapcache/domain_scan.go`, `pkg/ldapcache/domain_scan_test.go`, `pkg/domain/identity_candidates.go`, `pkg/persist/read_cache.go`, `pkg/persist/read_cache_test.go`, `pkg/persist/store.go`.
- **Invariants:** Preserve strict CBOR well-formedness, duplicate-key rejection, corruption detection (`ErrCorrupt`), expiry enforcement, revision fencing, and immutable returned snapshots. Never borrow bbolt memory outside transactions.
- **Verification:**
  ```sh
  GOWORK=off go test ./pkg/persist ./pkg/domain -run '^$' \
    -bench '^(BenchmarkStoreLookup|BenchmarkIdentityCandidateRetention|BenchmarkIdentityRebuildStages)$' \
    -benchmem -count=5 -cpu=1 -benchtime=250ms
  go test -race -shuffle=on -short -count=1 ./pkg/persist/... ./pkg/ldapcache/... ./pkg/domain/...
  make quality
  ```
- **Exit Criteria:** `benchstat`-verified ≥40% reduction in `scan_decode` `B/op` & `allocs/op` and ≥50% reduction in `StoreLookup/missing` `B/op` & `allocs/op`; all race tests and `make quality` pass.

---

### Phase P15 — Deep SDK Adoption (`pkg/domain`, `pkg/join`, `pkg/windowsservice` → `ad/adclient`, `ad/kerberos`, `ad/discovery`)
- **Goal:** Incrementally migrate the remaining daemon AD read/credential/discovery paths off legacy `pkg/ldapclient`, `pkg/krb5`, and `pkg/dcrouter` onto `ad/adclient`, `ad/kerberos`, `ad/discovery`, and `ad/observe`, split into reviewable sub-PRs:
  - **P15a:** `pkg/join` machine-account verification & SPN directory operations → `ad/kerberos` + `ad/ldap` + `ad/observe`.
  - **P15b:** `pkg/windowsservice` generation AD reads & Kerberos owner → `ad/adclient` + `ad/observe` (preserving native Windows SSPI/TLS trust verification).
  - **P15c:** `pkg/domain` controller discovery/read paths → `ad/adclient` / `ad/discovery`, shrinking `pkg/ldapclient`, `pkg/krb5`, and `pkg/dcrouter` and reducing direct `go-ldap/ldap/v3` imports across root.
- **Scope / Target Files:** `pkg/join/`, `pkg/windowsservice/`, `pkg/domain/`, `pkg/ldapclient/`, `pkg/krb5/`, `pkg/dcrouter/`, `cmd/adbind/`.
- **Invariants:** Retain daemon-owned POSIX eligibility, CBOR cache, generation fencing, join rollback, and wire proxy servers (`pkg/ldapproxy`, `pkg/dns`).
- **Verification:**
  ```sh
  GOOS=windows GOARCH=amd64 go test -c -o /dev/null ./pkg/sspimachine ./pkg/windowsjoin ./pkg/windowsservice ./cmd/adbind
  umask 0022 && make check-core
  ```
- **Exit Criteria:** Each sub-PR removes duplicated wrapper code, plumbs `observe.Hooks` for component-tagged diagnostics, compiles for Linux + Windows, and passes `make check-core`.

---

### Phase P16 — Error-Handling & `//nolint` Directive Audit
- **Goal:** Review the 500 production `//nolint:` directives (`376` `wrapcheck`, `32` `gosec`, `20` `gochecknoglobals`, `19` `ireturn`, `19` `nonamedreturns`, `14` `staticcheck`) to eliminate redundant suppressions and standardize error wrapping across `ad/internal/*` and `pkg/`, plus clean up `funcorder` in `ad/` (`130` findings).
- **Scope / Target Files:** `ad/internal/**`, `ad/kerberos/**`, `ad/adclient/**`, `pkg/**`.
- **Invariants:** Preserve all exported sentinel errors (`errors.Is`/`errors.As`), `internal/librarycontract` expectations, and redacted error messages (zero secrets/PII in wrapped errors).
- **Verification:**
  ```sh
  umask 0022 && make check-core && make lint-report
  ```
- **Exit Criteria:** Production `//nolint:` directives reduced by ≥25% without weakening `.golangci.yml`; `ad/` prod `funcorder` reduced by ≥50%; `make check-core` passes with `0 issues`.

---

## 7. Document Ownership and Historical Evidence

This document owns active refactoring findings and LLM-executable implementation phases. Operational guides ([DEPLOYMENT_GUIDE.md](DEPLOYMENT_GUIDE.md)), public API docs ([ad/README.md](ad/README.md)), support catalogs ([LINUX_QUERY_SUPPORT.json](LINUX_QUERY_SUPPORT.json)), and changelogs ([CHANGELOG.md](CHANGELOG.md)) stay with their respective owners. Historical RP0–RP10 receipts remain preserved in git history (`git show 5f14d0e4:REFACTORING.md`).

## As-Built Structure and Decisions

Stable operator-link summary of completed historical refactoring decisions (full receipts in `git show 5f14d0e4:REFACTORING.md`):

### Phase 2 — Correct Identity Mapping (F1)

POSIX identity lookups require unambiguous SID/UID/GID mapping and reject duplicate or incomplete directory projections before caching or returning entries.

### F6 — P1: Offline Checks Do Not Close Release Qualification

Offline unit, race, and lint gates verify code invariants but do not substitute for live AD / Windows Server qualification suites ([R6_DOCKER_QUALIFICATION.md](R6_DOCKER_QUALIFICATION.md), [R8_QUALIFICATION.md](R8_QUALIFICATION.md)).

### Phase 9 — Cover Critical Owners Before Further Extraction (Q7)

Critical runtime owners (routing, persistence, credentials, and generation lifecycle) maintain dedicated race- and shuffle-tested contract coverage prior to extraction into `ad/`.

### Phase 10 — Establish and Enforce Capacity Ownership (Q8)

Bounded cache, queue, listener, and admission limits are owned per runtime instance and verified under load and reload transitions.

