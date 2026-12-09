# adbind Refactoring Review and Implementation Plan

- **Baseline commit**: `609ed906dcedbd4bb2ec4ebbfafc9f1bcb8ddaa6`
- **Review date**: `2026-12-09`
- **Toolchain**: Go `1.26.11` (`go 1.26.0` minimum)
- **AD SDK**: `github.com/otuschhoff/adbind/ad` (`ad/v0.18.1`; root [go.mod](go.mod) still pins `v0.11.0` with `replace => ./ad`)
- **Kerberos backend**: `github.com/otuschhoff/gokrb5/v8` `v8.6.1`
- **Blocking quality gate (`make quality`)**: **0 issues** (`gofmt`, `go mod tidy -diff`, `staticcheck SA*`, `.golangci.yml` including `nilaway`, `gosec`, `govet`, `gocognit`, `nestif`, `wrapcheck`, `exhaustive`)

This document is the single active refactoring backlog for the `adbind` daemon, auxiliary CLIs (`cmd/*`), and the nested `adbind/ad` SDK. It replaces the `2026-11-30` review (`git show 5f14d0e4:REFACTORING.md` retains the historical RP0–RP10 receipts). Findings are grounded in fresh `.golangci-report.yml` analyzer output, `go list` dependency audits, and offline `-benchmem` measurements on `609ed906`, and are organized into self-contained implementation phases sized for incremental LLM execution (one reviewable PR per phase).

---

## 1. Completed Milestones & Current State

### Completed since the `2026-11-30` review
- **AD SDK (`ad/v0.10.0` → `ad/v0.18.1`)**:
  - Removed all `ad/compat/*` shims (`testkdc`, `testldap`, `berwire`, `ldapread`, `sspi`, `ldaptransport`, `keytab`, `flight`, `kdc`, `router`, `dns`, `credential`).
  - Added canonical RootDSE and account attribute constants (`ad/schema`), typed `RootDSE` and `MachineAccount` projections (`ad/directory`), Linux FILE ccache interop (`SaveTGT*`, `CCacheWriteBack`, `ResolveFileCCacheDetailed` backed by `gokrb5 v8.6.1`), SDK-owned LDAP query/DN/filter/result-code APIs (`ad/ldap/query.go`, `ad/ldap/syntax.go`, `ad/adclient/query.go`), and structured `log/slog` observability (`observe.Hooks` component tagging, redacted `Reason`, `SecurityContextEvent`, `DNSSummaryContext`).
- **Daemon**:
  - Shared `internal/shutdown.Drain` across Linux and Windows generation engines (`RP1`).
  - Adopted `ad/schema` RootDSE constants (`RP2`), `ad/directory.DecodeRootDSE` in SSPI (`RP4`), `ad/kerberos/keytab`, `ad/kerberos/gssapi`, `ad/ldap.SocketDialer`, `ad/dns.Exchange`, and `ad/discovery.ResolveHosts`.
  - Migrated bbolt persistence from JSON to CBOR (`adbind-cbor-v1.db`), reducing `BenchmarkStoreLookup/warm` from `1,456 B/op (43 allocs)` to `1,208 B/op (34 allocs)` and `cold_decode` from `1,489 B/op (46 allocs)` to `1,238 B/op (36 allocs)`.
  - Landed `RP5` (duplicate DN domain check removed from rebuild: −22.3% allocs) and `RP6` (Winbind large/small reply framing and point-read DN deduplication).

### Current `adbind/ad` adoption in root (`pkg/`, `cmd/`, `internal/`)
Measured with `go list` on non-test packages at `609ed906`:

| SDK package | Root packages importing it | Remaining duplication / gap |
|---|---:|---|
| `ad/schema` | 21 | RootDSE adopted; daemon still repeats `objectClass`, `uidNumber`, `gidNumber`, `sAMAccountName`, `objectSid`, `objectGUID`, `userAccountControl`. |
| `ad/ldap` | 4 | **~35 root packages (~100 non-test files)** still import `github.com/go-ldap/ldap/v3` directly. |
| `ad/discovery` | 3 | `pkg/dcrouter` (1,535 LOC) and `pkg/domain/discovery` maintain parallel discovery/routing wrappers. |
| `ad/kerberos` (+ `keytab`, `gssapi`) | 1 each | `pkg/krb5` (3,633 LOC) and `cmd/krbdiag` (1,503 LOC) duplicate Kerberos/GSSAPI/keytab/KDC client logic. |
| `ad/dns` | 1 | `pkg/dns` (2,426 LOC) and `cmd/dnsdiag` (496 LOC) do not use `ad/addns` for AD-aware DNS qualification/diagnostics. |
| `ad/directory` | 1 | `pkg/windowsjoin/remote.go`, `pkg/sspimachine/directory.go`, `pkg/domain/*` maintain custom LDAP decoding. |
| `ad/readrace` | 1 | `pkg/ldapclient` (2,719 LOC) still maintains a separate client/searcher stack. |
| `ad/adclient` | **0** | Not yet used by `cmd/adbind`, `cmd/krbdiag`, `pkg/domain`, or `pkg/join`. |
| `ad/addns` | **0** | Not yet used by `cmd/dnsdiag` or daemon AD DNS topology probing. |
| `ad/observe` | **0** | Daemon and diagnostic CLIs do not wire `observe.Hooks` (`Logger`, `Trace`, `Exchange`, `DNSSummaryContext`). |

### Ownership boundary (what migrates to `adbind/ad` vs. what stays in root)
- **Migrate to `adbind/ad`:**
  - `cmd/dnsdiag`: AD DNS qualification/probing and queries → `ad/addns`, `ad/dns`, `ad/observe`.
  - `cmd/krbdiag`: Kerberos/KDC/keytab/ccache/protected-LDAP diagnostics → `ad/kerberos`, `ad/ldap`, `ad/adclient`, `ad/observe` (eliminating direct `go-ldap` and raw `gokrb5/v8/*` imports).
  - Daemon LDAP syntax/query helpers and leaf readers (`pkg/ldapattr`, `pkg/ldaputil`, `pkg/ldapquery`, `pkg/sitequery`, `pkg/sshkeys`, `pkg/certmapping`, `pkg/sudorules`, `pkg/subidranges`, `pkg/automount` query layer) → `ad/ldap` (`ParseDN`, `EscapeFilter`, `ValidateFilter`, `ResultCode`, `QueryRequest`) + `ad/schema`.
  - Daemon AD read/credential/discovery paths (`pkg/domain`, `pkg/ldapclient`, `pkg/krb5`, `pkg/dcrouter`) where endpoint, generation, cancellation, and error contracts match `ad/adclient` / `ad/kerberos` / `ad/discovery`.
- **Keep in root (application/daemon policy — do NOT push into `adbind/ad`):**
  - Service supervision, systemd/SCM lifecycle, reload/generation orchestration (`cmd/adbind`, `pkg/windowsservice`, `internal/shutdown`).
  - Wire-level query protocols & peer authorization (`pkg/protocol`, `pkg/handlers`, `pkg/winbindquery`, `pkg/sssd*`, `pkg/nslcdquery`, `pkg/userdbquery`, `pkg/queryaccess`).
  - Wire-level proxy servers (`pkg/ldapproxy`, `pkg/proxylisteners`, `pkg/dns` forwarding/caching proxy). `pkg/ldapproxy` and `internal/ldaptest` legitimately require wire-level LDAP/BER handling.
  - Persistent CBOR cache, POSIX eligibility (`uidNumber`/`gidNumber` in `1..4294967294`, no RID fallback), automount publication, host join/registry/keytab provisioning (`pkg/persist`, `pkg/ldapcache`, `pkg/join`, `pkg/windowsjoin`, `pkg/automount` publication).

---

## 2. `golangci-lint` Expanded Analyzer Baseline (`2026-12-09`)

Generated via `make lint-report` (`.golangci-report.yml`, Linux amd64) on `609ed906`. Blocking linters (`exhaustive`, `gochecksumtype`, `nilaway`, `errcheck`, `exptostd`, `gosec`, `unparam`, `unused`, `usestdlibvars`, `sloglint`, `interfacebloat`) are all **0**.

| Linter | Focus | Root prod | Root test | SDK prod | SDK test | Top production hotspots |
|---|---|---:|---:|---:|---:|---|
| `mnd` | Magic numbers | **1,571** | 0 | **175** | 0 | `cmd/strace-decode` (263), `pkg/ldapproxy` (259), `pkg/protocol` (150), `pkg/handlers` (133), `pkg/automount` (81), `pkg/domain` (54); SDK: `ad/internal` (120), `ad/kerberos` (22) |
| `goconst` | Magic strings | **577** | 3,385 | **7** | 549 | `pkg/sssdquery` (91), `pkg/protocol` (80), `pkg/winbindquery` (80), `pkg/domain` (52), `pkg/automount` (46), `pkg/sssdifp` (46) |
| `perfsprint` | Alloc-heavy `fmt.Sprintf` | **374** | 119 | **134** | 16 | `pkg/config` (86), `pkg/krb5` (55), `pkg/handlers` (43), `pkg/domain` (38), `pkg/ldapclient` (31), `pkg/join` (13); SDK: `ad/internal` (53), `ad/kerberos` (39), `ad/adclient` (21) |
| `prealloc` | Missing slice prealloc | **8** | 42 | **3** | 7 | Root: `pkg/handlers/query.go` (2), `pkg/dcrouter/dns_service.go`, `pkg/domain/proxy_read.go`, `pkg/krb5/client_cache.go`, `pkg/ldapcache/queries.go`, `pkg/ldapproxy/server.go`, `pkg/proxygeneration/generation.go`; SDK: `ad/addns/internal/topology/refresh.go`, `ad/internal/credential/cache.go`, `ad/kerberos/gssapi/seal.go` |
| `cyclop` | Cyclomatic complexity | **533** | 990 | **116** | 315 | `pkg/automount` (66), `pkg/config` (39), `pkg/domain` (38), `pkg/ldapproxy` (37), `cmd/strace-decode` (27), `pkg/join` (19); SDK: `ad/internal` (46), `ad/kerberos` (22) |
| `funlen` | Long functions | **43** | 376 | **12** | 94 | `pkg/domain` (5), `cmd/adbind` (4), `pkg/handlers` (4), `pkg/join` (4), `pkg/krb5` (3), `pkg/ldapproxy` (3); SDK: `ad/addns` (3), `ad/internal` (3), `ad/adclient` (2), `ad/kerberos` (2) |
| `nilnil` | `(nil, nil)` ambiguity | **27** | 36 | **7** | 11 | `pkg/domain` (6), `cmd/krbdiag` (4), `pkg/automount` (2), `pkg/ldapquery` (2), `pkg/windowsjoin` (2); SDK: `ad/internal` (4), `ad/adclient` (1), `ad/addns` (1), `ad/kerberos` (1) |
| `modernize` | Go 1.26 stdlib idioms | **104** | 171 | **21** | 14 | `cmd/strace-decode` (9), `pkg/automount` (9), `pkg/domain` (9), `pkg/ldapproxy` (9), `pkg/dcrouter` (7); SDK: `ad/internal` (10), `ad/observe` (6) |
| `funcorder` | Method/func ordering | **347** | 9 | **129** | 1 | Spread across `pkg/*` and `ad/*` (low priority; fix opportunistically) |
| `lll` | Line length | **1,410** | 2,292 | **342** | 510 | Spread across `pkg/*` and `ad/*` (low priority; do not churn solely for wrapping) |
| `exhaustruct_v5` | Struct literal completeness | **960** | 4,563 | **322** | 1,019 | Opt-in via `//exhaustruct:enforce` in `.golangci.yml`; keep selective |

---

## 3. Heap Memory Allocation Baseline (`2026-12-09`)

Measured on Linux amd64, Go `1.26.11`, QEMU Virtual CPU 2.5+, `-cpu=1 -count=3 -benchtime=150ms -benchmem`:

| Benchmark | ns/op | B/op | allocs/op | Primary driver |
|---|---:|---:|---:|---|
| `pkg/domain` `BenchmarkIdentityRebuildStages/scan_decode` | ~52.1 ms | **12,646,373** | **320,915** | CBOR decode + full `ldap.Entry` / map materialization on cold rebuild |
| `pkg/domain` `BenchmarkIdentityRebuildStages/index_records` | ~16.5 ms | **5,722,233** | **35,158** | Candidate index construction & map growth |
| `pkg/domain` `BenchmarkIdentityRebuildStages/domain_from_dn` | ~7.8 ms | **2,040,816** | **115,046** | Repeated LDAP DN parsing per record |
| `pkg/persist` `BenchmarkStoreLookup/warm` | ~3.25 µs | **1,208** | **34** | Key formatting + CBOR/wrapper decode |
| `pkg/persist` `BenchmarkStoreLookup/cold_decode` | ~3.70 µs | **1,238** | **36** | Bolt read + CBOR decode |
| `pkg/persist` `BenchmarkStoreLookup/missing` | ~1.47 µs | **656** | **19** | Key formatting + miss path allocations |
| `pkg/protocol` `BenchmarkLargeGroupSerialization/10000` | ~29.6 µs | **155,648** | **1** | Single response buffer allocation for 10k-member group |

Additional wire-level context (unchanged from prior measurements):
- `pkg/ldap` `BenchmarkLegacyClientEnumerationWire` (1,000 rows): ~17.5 MiB / ~330k allocs per call, ~87–90% inside `asn1-ber` primitive reads (upstreamable to `asn1-ber`, do not fork).
- `pkg/dns` `MemoryCache_Get` / `MemoryHostCache_Get`: `0 B/op`, `0 allocs/op` (do not touch).

Reproduce baseline:
```sh
GOWORK=off go test ./pkg/persist ./pkg/protocol ./pkg/domain -run '^$' \
  -bench '^(BenchmarkStoreLookup|BenchmarkLargeGroupSerialization|BenchmarkIdentityRebuildStages)$' \
  -benchmem -count=5 -cpu=1 -benchtime=250ms
```

---

## 4. Prioritized Findings

### A. Code Deduplication & `adbind/ad` Adoption
1. **A1 (P1) — `cmd/krbdiag` (1,503 LOC) duplicates `ad/kerberos`, `ad/ldap`, and `ad/adclient`:** directly imports `go-ldap/ldap/v3`, `pkg/krb5`, `pkg/ldaptransport`, and 6 `gokrb5/v8/*` packages. Migrating it to `ad/kerberos` + `ad/ldap` + `ad/adclient` + `ad/observe` validates the SDK in a real CLI and eliminates custom KDC/GSSAPI/LDAP plumbing.
2. **A2 (P1) — `cmd/dnsdiag` (496 LOC) duplicates `ad/addns` / `ad/dns` diagnostics:** uses `pkg/dns` instead of `ad/addns` + `observe.Hooks` + `DNSSummaryContext`.
3. **A3 (P1) — ~10,000+ LOC of parallel daemon client wrappers (`pkg/krb5` 3,633 LOC, `pkg/ldapclient` 2,719 LOC, `pkg/ldap` 779 LOC, `pkg/ldapquery` 743 LOC, `pkg/ldaputil` 262 LOC, `pkg/ldaptransport` 201 LOC, `pkg/dcrouter` 1,535 LOC):** duplicate credential caching, GSSAPI/TLS binding, bounded paging, DN/filter syntax, and DC health routing already implemented and race-hardened in `adbind/ad`.
4. **A4 (P1) — Root [go.mod](go.mod) still pins `ad v0.11.0` with `replace => ./ad`:** align the root pin with `ad/v0.18.1` (or newer) once daemon callers adopt the new SDK APIs (`ad/ldap/query.go`, `ad/ldap/syntax.go`, `ad/observe`).
5. **A5 (P2) — Repeated AD schema attribute literals:** `goconst` flags `objectClass` (15×), `gidNumber` (10×), `uidNumber` (6×), `user`/`group`, plus account attribute strings duplicated across `pkg/domain`, `pkg/ldapattr`, `pkg/windowsjoin`, and `pkg/sspimachine` despite `ad/schema` existing.
6. **A6 (P2) — Remaining Linux/Windows startup & reload boilerplate:** `shutdown.Drain` is shared (`RP1`), but prepare/validate/publish/retire transition ordering is still duplicated between `cmd/adbind/*_nonwindows.go` and `pkg/windowsservice/{runtime,generation}.go`.
7. **A7 (P1) — `gokrb5` major version upgrade (`v8.6.1` → `v9.0.0`):** `github.com/otuschhoff/gokrb5/v9` (`v9.0.0`) is published, while `ad/`, root (`pkg/krb5`, `cmd/krbdiag`, `pkg/join`, `internal/kdcforward`, `pkg/keytabutil`, etc.), and `integration/library-consumers/` still import `gokrb5/v8` (~55 non-test files across both modules). Upgrading cleanly avoids carrying both `v8` and `v9` in the dependency graph.

### B. Magic Numbers & Magic Strings
7. **B1 (P1) — 1,571 production `mnd` findings in root + 175 in SDK:** concentrated in wire/framing/protocol code (`pkg/ldapproxy` 259, `pkg/protocol` 150, `pkg/handlers` 133, `cmd/strace-decode` 263, `pkg/automount` 81, `pkg/domain` 54; `ad/internal` 120, `ad/kerberos` 22). Wire opcodes, BER tags, timeouts, buffer limits, permission masks, and retry counts should be named constants owned by their defining protocol/subsystem package (never a dump-all `constants` package).
8. **B2 (P1) — 577 production `goconst` findings in root:** concentrated in query protocol command/status strings (`pkg/sssdquery` 91, `pkg/protocol` 80, `pkg/winbindquery` 80, `pkg/domain` 52, `pkg/automount` 46, `pkg/sssdifp` 46), e.g., `GETPWNAM`, `GETGRNAM`, `GETPWUID`, `write`, `inactive`, `not-found`, `loaded`, `objectClass`, `uidNumber`, `gidNumber`.

### C. Heap Memory Allocations & Performance
9. **C1 (P1) — Cold identity rebuild (`pkg/domain`) allocates ~20.4 MiB / ~471k allocs across stages:** `scan_decode` (12.65 MiB / 320.9k allocs) + `index_records` (5.72 MiB / 35.2k allocs) + `domain_from_dn` (2.04 MiB / 115.0k allocs). Narrow typed CBOR projection structs for index-only fields and single-pass DN normalization can cut this substantially without changing snapshot immutability or uniqueness semantics.
10. **C2 (P1) — 508 production `perfsprint` + 11 production `prealloc` findings (`374 + 134` `perfsprint`, `8 + 3` `prealloc`):** zero-risk allocation wins (`strconv.Itoa` / `errors.New` / string concat instead of `fmt.Sprintf`, plus explicit `make([]T, 0, len(...))` on the 11 flagged hot loops including `pkg/handlers/query.go`, `pkg/domain/proxy_read.go`, `pkg/ldapcache/queries.go`, `pkg/ldapproxy/server.go`, `ad/kerberos/gssapi/seal.go`).
11. **C3 (P2) — `pkg/persist` lookup allocations (`1,208 B/op`, `34 allocs/op` warm):** key construction (`perfsprint` / `[]byte` scratch) and narrow typed CBOR decoding can trim per-lookup churn without returning borrowed bbolt slices.

### D. Code Quality & Maintainability
12. **D1 (P2) — 34 production `nilnil` findings (27 root, 7 SDK):** functions returning `(nil, nil)` instead of a sentinel/explicit boolean (`pkg/domain` 6, `cmd/krbdiag` 4, `ad/internal` 4). Clarify contracts or return explicit `(T, bool, error)` / sentinel errors.
13. **D2 (P2) — 55 production `funlen` + 649 production `cyclop` findings (43+12 `funlen`, 533+116 `cyclop`):** highest concentration in `pkg/automount`, `pkg/config`, `pkg/domain`, `pkg/ldapproxy`, `pkg/join`, `cmd/adbind`, and `ad/internal`. Decompose long control-flow functions into small, single-responsibility helpers.
14. **D3 (P2) — 125 production `modernize` findings (104 root, 21 SDK):** adopt Go 1.26 idioms (`errors.AsType`, `slices.*`, `maps.*`, `min`/`max`, `strings.CutPrefix`/`SplitSeq`, `for range N`).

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

## 6. Implementation Phases (LLM-Executable)

| Phase | Track | Depends On | Est. PR Size | Primary Outcome |
|---|---|---|---|---|
| **P0** | Hygiene / Alloc | None | Small | Eliminate all 11 prod `prealloc` + top `perfsprint` + `modernize` in SDK (`ad/`) and hot root packages |
| **P1** | Magic Values | None | Medium | Eliminate prod `goconst` & `mnd` in `ad/` SDK + centralize remaining AD schema constants in `ad/schema` |
| **P2** | Magic Values | P1 | Medium | Eliminate prod `goconst` & `mnd` in daemon protocol/query packages (`pkg/protocol`, `pkg/handlers`, `pkg/sssd*`, `pkg/winbindquery`, `pkg/ldapproxy`) |
| **P3** | SDK Adoption (CLI) | None | Medium | Migrate `cmd/dnsdiag` to `ad/addns` + `ad/dns` + `ad/observe` (`DNSSummaryContext`) |
| **P4** | SDK Adoption (CLI) | None | Medium | Migrate `cmd/krbdiag` to `ad/kerberos` + `ad/ldap` + `ad/adclient` + `ad/observe`; drop direct `go-ldap`/`gokrb5` |
| **P5** | SDK Adoption (Daemon) | P1 | Medium | Migrate daemon leaf LDAP utilities & readers (`pkg/ldapattr`, `pkg/ldaputil`, `pkg/ldapquery`, `pkg/sitequery`, `pkg/sshkeys`, `pkg/certmapping`, `pkg/sudorules`, `pkg/subidranges`) to `ad/ldap` + `ad/schema` |
| **P6** | SDK Adoption (Daemon) | P5 | Large (split P6a–P6c) | Migrate `pkg/windowsjoin`, `pkg/automount`, and `pkg/domain` AD reads/credentials to `ad/adclient` + `ad/directory` + `ad/kerberos` |
| **P7** | SDK Adoption (Daemon) | P6 | Medium | Retire redundant `pkg/ldapclient` / `pkg/krb5` / `pkg/ldap` / `pkg/dcrouter` wrappers; wire `observe.Hooks` into `cmd/adbind`; bump root `go.mod` SDK pin |
| **P8** | Heap Allocations | None | Medium | Optimize `pkg/domain` cold identity rebuild (`scan_decode`, `domain_from_dn`, `index_records`) and `pkg/persist` lookup allocs |
| **P9** | Quality / Complexity | P2 | Medium | Resolve prod `nilnil` (34 sites) and split top `funlen`/`cyclop` hotspots (`pkg/automount`, `pkg/config`, `pkg/domain`, `pkg/ldapproxy`, `pkg/join`, `cmd/adbind`) |
| **P10** | Dependency Upgrade | None (smaller after P4/P7) | Medium | Upgrade `github.com/otuschhoff/gokrb5/v8` → `v9` (`v9.0.0`) across `ad/`, root, and `integration/library-consumers/` with zero residual `v8` imports |

---

### Phase P0 — Quick Allocation & Modernization Pass (`prealloc`, `perfsprint`, `modernize`)
- **Goal:** Zero-risk allocation reductions and Go 1.26 modernization across production files in `ad/` and hot daemon paths.
- **Scope / Target Files:**
  - All 11 production `prealloc` sites: `ad/addns/internal/topology/refresh.go`, `ad/internal/credential/cache.go`, `ad/kerberos/gssapi/seal.go`, `pkg/handlers/query.go`, `pkg/dcrouter/dns_service.go`, `pkg/domain/proxy_read.go`, `pkg/krb5/client_cache.go`, `pkg/ldapcache/queries.go`, `pkg/ldapproxy/server.go`, `pkg/proxygeneration/generation.go`.
  - Production `perfsprint` in `ad/` (134) and hot root packages (`pkg/handlers` 43, `pkg/domain` 38, `pkg/config` 86, `pkg/krb5` 55, `pkg/ldapclient` 31).
  - Production `modernize` in `ad/` (21) and root (104), e.g., `errors.AsType`, `slices.Contains`, `min`/`max`.
- **Invariants:** Zero behavioral or API changes; preserve exact error text and wrapping (`%w`).
- **Verification:**
  ```sh
  umask 0022 && (cd ad && go test -race -shuffle=on -count=1 ./...) && make quality && make lint-report
  ```
- **Exit Criteria:** `prealloc` prod = 0 in both root and SDK; `perfsprint` and `modernize` prod reduced by ≥80%; `make quality` = 0 issues.

---

### Phase P1 — SDK Magic Numbers/Strings & AD Schema Consolidation
- **Goal:** Eliminate `mnd` (175) and `goconst` (7) in `ad/` production code, and centralize any remaining canonical AD attribute names (e.g., `objectClass`, `uidNumber`, `gidNumber`, `member`, `memberOf`) in `ad/schema` where appropriate for the SDK.
- **Scope / Target Files:** `ad/schema/`, `ad/internal/{kdc,ldaptransport,ldapread,credential,dnswire,berwire}/`, `ad/kerberos/`, `ad/ldap/`, `ad/addns/`, `ad/discovery/`.
- **Invariants:** Keep `ad/schema` free of daemon-only POSIX policy; colocate wire/protocol constants inside the package that owns the wire format; never change frozen struct fields or error sentinels.
- **Verification:**
  ```sh
  umask 0022 && (cd ad && go test -race -shuffle=on -count=1 ./...) && go test -race -shuffle=on ./internal/librarycontract/... && make quality
  ```
- **Exit Criteria:** `ad/` prod `goconst` = 0 and `ad/` prod `mnd` reduced by ≥80%; `make quality` = 0 issues.

---

### Phase P2 — Daemon Protocol & Query Magic Values Cleanup
- **Goal:** Eliminate repeated command/status string literals (`goconst`) and magic wire/buffer/timeout numbers (`mnd`) in daemon protocol and query packages.
- **Scope / Target Files:** `pkg/protocol/`, `pkg/handlers/`, `pkg/sssdquery/`, `pkg/sssdifp/`, `pkg/winbindquery/`, `pkg/ldapproxy/`, `pkg/automount/`, `pkg/domain/`, `cmd/strace-decode/`.
- **Invariants:** Wire bytes, Winbind/SSSD/nslcd/userdb/InfoPipe framing, and LDAP proxy responses must remain byte-for-byte identical. Colocate constants in each owning package (e.g., Winbind opcodes in `pkg/protocol`, SSSD packet/status constants in `pkg/sssdquery`, BER/LDAP proxy constants in `pkg/ldapproxy`).
- **Verification:**
  ```sh
  go test -race -shuffle=on -short -count=1 ./pkg/protocol/... ./pkg/handlers/... ./pkg/sssd* ./pkg/winbindquery/... ./pkg/ldapproxy/... ./pkg/automount/... ./pkg/domain/... ./cmd/strace-decode/...
  make quality
  ```
- **Exit Criteria:** Root prod `goconst` reduced by ≥75% and root prod `mnd` reduced by ≥70%; zero wire-compatibility regressions.

---

### Phase P3 — Migrate `cmd/dnsdiag` to `ad/addns` + `ad/dns` + `ad/observe`
- **Goal:** Replace `cmd/dnsdiag`'s reliance on legacy `pkg/dns` probing with `ad/addns` / `ad/dns` and wire `observe.Hooks` (`Logger`, `Exchange`, `Trace`) and `DNSSummaryContext` for structured diagnostic output.
- **Scope / Target Files:** `cmd/dnsdiag/*`.
- **Invariants:** Preserve CLI flags, exit codes, human/JSON output schema, signal cancellation (`internal/diagsignal`), and offline test coverage.
- **Verification:**
  ```sh
  go test -race -shuffle=on -count=1 ./cmd/dnsdiag/... && make quality
  ```
- **Exit Criteria:** `cmd/dnsdiag` uses `ad/addns`/`ad/dns`/`ad/observe` for AD DNS queries/diagnostics; all existing CLI tests pass.

---

### Phase P4 — Migrate `cmd/krbdiag` to `ad/kerberos` + `ad/ldap` + `ad/adclient` + `ad/observe`
- **Goal:** Eliminate `cmd/krbdiag`'s direct imports of `go-ldap/ldap/v3`, `pkg/krb5`, `pkg/ldaptransport`, and raw `gokrb5/v8/*` by routing ticket acquisition, ccache resolution (`ResolveFileCCacheDetailed`), keytab/principal selection, and protected LDAP probes through `ad/kerberos`, `ad/ldap`, `ad/adclient`, and `ad/observe`.
- **Scope / Target Files:** `cmd/krbdiag/*`.
- **Invariants:** Preserve CLI flags, exit codes, JSON/text report fields, redaction (no secrets/tickets in output), and no-discovery local mode. Surface `observe.Event.Reason` / `CCacheResolution.Reason` for actionable diagnostics.
- **Verification:**
  ```sh
  umask 0022 && go test -race -shuffle=on -count=1 ./cmd/krbdiag/... && make quality
  ```
- **Exit Criteria:** `cmd/krbdiag` has zero direct imports of `github.com/go-ldap/ldap/v3` or `pkg/krb5`; all tests and linters pass.

---

### Phase P5 — Migrate Daemon Leaf LDAP Utilities & Readers to `ad/ldap` + `ad/schema`
- **Goal:** Replace direct `go-ldap/ldap/v3` syntax/filter/DN/result-code and query helpers in leaf daemon packages with `ad/ldap` (`ParseDN`, `EscapeFilter`, `ValidateFilter`, `ResultCode`, `QueryRequest`) and `ad/schema`.
- **Scope / Target Files:** `pkg/ldapattr/`, `pkg/ldaputil/`, `pkg/ldapquery/`, `pkg/sitequery/`, `pkg/sshkeys/`, `pkg/certmapping/`, `pkg/sudorules/`, `pkg/subidranges/`, `pkg/domainsid/`, `pkg/domaininfo/`, `pkg/trustdomain/`.
- **Invariants:** Preserve exact attribute projection order, binary SID/GUID handling, DN comparison semantics, and error classification.
- **Verification:**
  ```sh
  go test -race -shuffle=on -short -count=1 ./pkg/ldapattr/... ./pkg/ldaputil/... ./pkg/ldapquery/... ./pkg/sitequery/... ./pkg/sshkeys/... ./pkg/certmapping/... ./pkg/sudorules/... ./pkg/subidranges/... ./pkg/domainsid/... ./pkg/domaininfo/... ./pkg/trustdomain/...
  make quality
  ```
- **Exit Criteria:** Leaf packages no longer import `github.com/go-ldap/ldap/v3` directly where `ad/ldap` covers the operation.

---

### Phase P6 — Migrate Core Daemon AD Readers (`windowsjoin`, `automount`, `domain`) to `ad/adclient` + `ad/directory` + `ad/kerberos`
- **Goal:** Adopt `ad/adclient`, `ad/directory`, and `ad/kerberos` in daemon AD read paths, one subsystem per sub-PR:
  - **P6a:** `pkg/windowsjoin/remote.go` → `ad/directory` RootDSE & `ad/schema` account constants (preserving join-specific revision/KVNO/GUID formatting and rollback ownership).
  - **P6b:** `pkg/automount/{reader,live,query}.go` → `ad/ldap` / `ad/adclient` SDK-owned queries.
  - **P6c:** `pkg/domain/*` LDAP/Kerberos read & refresh paths → `ad/adclient` / `ad/kerberos` / `ad/discovery`.
- **Invariants:** Keep host ownership, join rollback, registry/keytab writes, POSIX eligibility, and generation fencing in the daemon. Do not regress native Windows SSPI/TLS trust verification or read-race deadlines.
- **Verification:**
  ```sh
  umask 0022 && go test -race -shuffle=on -short -count=1 ./pkg/windowsjoin/... ./pkg/automount/... ./pkg/domain/...
  GOOS=windows GOARCH=amd64 go test -c -o /dev/null ./pkg/windowsjoin ./pkg/sspimachine
  make quality
  ```
- **Exit Criteria:** Each sub-PR removes duplicated client/decoder code, passes Linux + Windows cross-compile checks, and passes `make quality`.

---

### Phase P7 — Retire Redundant Root Client Wrappers & Wire `observe.Hooks` into `cmd/adbind`
- **Goal:** Remove or slim down `pkg/ldapclient`, `pkg/krb5`, `pkg/ldap`, and `pkg/dcrouter` once P4–P6 callers migrate; wire a single `slog.Logger` through `adclient.ADOptions.Hooks` in `cmd/adbind` so daemon logs get `component`-tagged SDK diagnostics (`dns`, `discovery`, `kerberos`, `gssapi`, `ldap`, `adclient`) without custom adapters. Update root [go.mod](go.mod) SDK version pin to the latest published `ad/v0.x.y`.
- **Scope / Target Files:** `cmd/adbind/`, `pkg/ldapclient/`, `pkg/krb5/`, `pkg/ldap/`, `pkg/dcrouter/`, `go.mod`.
- **Invariants:** Retain `pkg/ldapproxy`, `pkg/dns` proxy cache/forwarding, and `internal/ldaptest`. Do not break `cmd/adctl` or `cmd/adbench`.
- **Verification:**
  ```sh
  umask 0022 && make check-core
  ```
- **Exit Criteria:** `make check-core` passes; net production LOC in root drops significantly; `cmd/adbind` emits component-tagged SDK logs without duplicate exchange records.

---

### Phase P8 — Heap Allocation Reduction in Cold Identity Rebuild & Persistent Store
- **Goal:** Reduce allocation churn in the top measured heap hotspots without weakening snapshot immutability, uniqueness, or budget enforcement:
  1. `pkg/domain` `BenchmarkIdentityRebuildStages/scan_decode` (`12.65 MiB / 320.9k allocs`): decode a narrow typed CBOR projection for index-building fields instead of materializing full generic maps/entries.
  2. `pkg/domain` `BenchmarkIdentityRebuildStages/domain_from_dn` (`2.04 MiB / 115.0k allocs`): parse/normalize each DN once per record during snapshot build and reuse it across indexing steps.
  3. `pkg/domain` `BenchmarkIdentityRebuildStages/index_records` (`5.72 MiB / 35.2k allocs`): pre-size candidate slices/maps from bounded page/record counts.
  4. `pkg/persist` `BenchmarkStoreLookup` (`1,208 B / 34 allocs` warm): eliminate temporary key `fmt.Sprintf`/string conversions and avoid redundant wrapper allocations while never returning borrowed bbolt slices.
- **Scope / Target Files:** `pkg/domain/identity_candidates.go`, `pkg/domain/identity.go`, `pkg/persist/*`, `pkg/ldapattr/*`.
- **Invariants:** Keep revision fencing, uniqueness/ambiguity rejection, complete-page checks, escaped/malformed DN handling, and immutable returned snapshots. Never leak borrowed Bolt memory outside transactions.
- **Verification:**
  ```sh
  GOWORK=off go test ./pkg/persist ./pkg/domain -run '^$' \
    -bench '^(BenchmarkStoreLookup|BenchmarkIdentityCandidateRetention|BenchmarkIdentityRebuildStages)$' \
    -benchmem -count=5 -cpu=1 -benchtime=250ms
  go test -race -shuffle=on -short -count=1 ./pkg/persist/... ./pkg/domain/... ./pkg/ldapattr/...
  make quality
  ```
- **Exit Criteria:** Measurable `benchstat`-verified reduction (target ≥30% `B/op` and `allocs/op` on `BenchmarkIdentityRebuildStages` and ≥20% on `BenchmarkStoreLookup/warm`), with all race tests passing.

---

### Phase P9 — Resolve `nilnil` Ambiguities & Decompose High-Complexity Functions
- **Goal:** Eliminate all 34 production `nilnil` findings and split the highest `funlen`/`cyclop` production functions into small, testable helpers.
- **Scope / Target Files:**
  - `nilnil`: `pkg/domain/{bootstrap,enumeration,native_group_membership}.go`, `pkg/automount/publication*.go`, `pkg/dcrouter/dns_probe.go`, `pkg/handlers/query.go`, `pkg/join/join.go`, `pkg/windowsjoin/`, `ad/internal/{kdc,ldapread,ldaptransport}/`, `ad/adclient/authentication.go`, `ad/addns/internal/topology/owner.go`, `ad/kerberos/kerberos.go`.
  - `funlen`/`cyclop`: top offenders in `pkg/automount`, `pkg/config`, `pkg/domain`, `pkg/ldapproxy`, `pkg/join`, `cmd/adbind`, `ad/addns`, `ad/kerberos`.
- **Invariants:** Preserve exported signatures and error sentinels; keep each extracted helper cohesive and covered by existing unit tests.
- **Verification:**
  ```sh
  umask 0022 && (cd ad && go test -race -shuffle=on -count=1 ./...) && go test -race -shuffle=on -short -count=1 ./pkg/... ./cmd/... ./internal/...
  make quality && make lint-report
  ```
- **Exit Criteria:** Production `nilnil` = 0 (or explicitly documented with `//nolint:nilnil` rationale where interface-mandated); production `funlen` reduced by ≥70%.

---
# Phase P10 — Upgrade `gokrb5` from `v8` to `v9` (`v9.0.0`)
- **Goal:** Migrate all `github.com/otuschhoff/gokrb5/v8` imports and `go.mod` dependencies to `github.com/otuschhoff/gokrb5/v9` (`v9.0.0` or latest `v9.x`) across the SDK, root module, and integration consumer modules, removing `v8` completely from the dependency graph.
- **Scope / Target Files:**
  - Manifests: `ad/go.mod`, `ad/go.sum`, `go.mod`, `go.sum`, `integration/library-consumers/combined/go.mod`, `integration/library-consumers/kerberos/go.mod`.
  - SDK: `ad/kerberos/**`, `ad/internal/{credential,kdc,keytabfile,testkdc}/**`.
  - Root: `pkg/krb5/**`, `cmd/krbdiag/**`, `pkg/join/**`, `pkg/keytabutil/**`, `pkg/ldapclient/**`, `pkg/windowsinstall/**`, `pkg/windowsjoin/**`, `pkg/windowsservice/**`, `pkg/sspimachine/**`, `pkg/reconfigure/**`, `pkg/dcrouter/**`, `pkg/testutil/**`, `internal/{kdcforward,kdctest,ldaptest,librarycontract}/**`. (Running after P4/P7 shrinks the root surface significantly.)
- **Invariants:**
  - Audit `gokrb5/v9` breaking API changes (client, config, credentials/ccache, crypto, gssapi, keytab, messages, spnego, types) before editing; preserve all Kerberos/GSSAPI wire behavior, key erasure (`clear(...)`), FILE ccache locking/write-back, and redacted `observe.Reason` error mapping.
  - Check whether any exported signature in `ad/kerberos/gssapi` or `ad/kerberos/keytab` exposes `gokrb5` types; if so, note the breaking SDK change for a pre-v1 minor bump (`ad/v0.x.0`) and update `internal/librarycontract` expectations.
  - Zero remaining `github.com/otuschhoff/gokrb5/v8` imports or `go.mod` entries (no split `v8` + `v9` dependency graph).
- **Verification:**
  ```sh
  rg 'otuschhoff/gokrb5/v8' --glob '!CHANGELOG.md' --glob '!REFACTORING.md'
  umask 0022 && (cd ad && go test -race -shuffle=on -count=1 ./...)
  go test -race -shuffle=on -short -count=1 ./pkg/krb5/... ./cmd/krbdiag/... ./pkg/join/... ./internal/kdcforward/... ./internal/librarycontract/...
  GOOS=windows GOARCH=amd64 go test -c -o /dev/null ./pkg/sspimachine ./pkg/windowsjoin ./pkg/windowsservice
  make quality
  ```
- **Exit Criteria:** `rg 'otuschhoff/gokrb5/v8'` returns zero matches in code and `go.mod`/`go.sum`; all SDK, root, and consumer tests pass with `-race -shuffle=on`; Windows cross-compile and `make quality` pass with `0 issues`.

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

