# Adbind Resilience Assessment and Refactoring Roadmap

Assessment date: **2026-09-10**. Baseline commit: **923ed50** (2026-07-01), plus the local Kerberos migration described below. Platform: Linux/amd64, Go 1.26.3.

Implementation update: **2026-10-06**. **R1-R4 DONE** with clean-export offline validation. **R5 implementation complete; live promotion PARTIAL.** Historical findings and metrics below describe the assessment baseline unless explicitly updated; see the phase evidence and completion ledger for current status. Read-only R0.3 evidence exists; full lab qualification remains pending.

**This is the single active refactoring document.** Earlier assessments, plans, and phase-completion reports are historical evidence, not additional work queues. Their useful proposals and remaining work are reconciled in section 8. Update this document as phases pass their gates; do not create more completion reports.

## 1. Executive Assessment

The daemon has useful building blocks: domain orchestration, DC role discovery, site-aware selection, DNS singleflight and persistent caches, LDAP indexes, Kerberos ticket reuse, protocol fixtures, and timing counters. It is not yet demonstrably resilient to prolonged outages, changing DCs, or sustained concurrent load. Package extraction has progressed further than lifecycle correctness, bounded resource use, and failure testing.

**Recommended order:** protect credentials and establish reliable tests; bound requests and shutdown; unify DC health and recovery; correct cache freshness; stabilize Kerberos lifecycle and configuration replacement; then simplify handlers and prove capacity. Splitting files alone will not achieve the overarching goal.

| Area | Assessment | Principal evidence |
| --- | --- | --- |
| Code quality | Mixed; useful components, fragile boundaries | Untyped error strings, duplicate GSSAPI adapters, unfinished LDAP facade |
| Maintainability | Significant debt | 2,969-line handler dispatcher; global services and several lookup backends |
| Error handling | High risk | DNS failures become negative answers; LDAP errors lose type information; refresh errors ignored |
| Tests | R1 offline gate established; release qualification remains | 34.2% statement coverage; build/test/vet/fixed and random race/shuffle gates pass |
| Project structure | Partly modular | Small domain packages coexist with overlapping LDAP abstractions and ignored source |
| CPU/RAM/scalability | Capacity unproven; identifiable scaling risks | All-DC fanout, unbounded caches/connections, serialized persistent reads |
| Automatic reconfiguration | Partial | Discovery/scanners exist; health cannot regress; host-file changes lack transactional ownership |
| Security/operations | R1 credential transport and recording hardened | Verified TLS required for password binds; private bounded metadata recordings; fault/soak release qualification remains |

This is a targeted source review and offline assessment, not a penetration test or a complete audit of every function. Findings marked source-confirmed follow directly from the inspected path; live AD interoperability, exploitability under a particular deployment, and production capacity remain unverified. No daemon was started, no domain join was performed, and no system DNS/Kerberos/SSH configuration was deliberately changed during this work.

## 2. Findings, Ordered by Priority

P0 means fix before production use of the affected path; P1 means required for the resilience milestone; P2 means planned maintainability or efficiency work. These are remediation priorities, not CVSS scores.

### F01 / P0: Password binds can use unencrypted LDAP

**Remediated by R1.1, 2026-10-06.** Password authentication refuses `use_tls: false`, verifies the DC certificate/hostname with TLS 1.2+, and has no plaintext fallback. The legacy query facade fails closed instead of binding to localhost. The directory StartTLS path now supplies the hostname too. Migration instructions are in [README.md](README.md#security-migration-r1). The following describes the original finding.

**Source-confirmed.** [AuthenticateUser](pkg/ldapclient/ad_client.go#L517) opens a separate connection and calls simple `Bind(DN, password)`. [openAuthBindConn](pkg/ldapclient/ad_client.go#L547) uses port 389 and only enables StartTLS when `useTLS` is true. The [example configuration](config.yaml.example#L16) sets `use_tls: false`. GSSAPI on the directory lookup connection does not protect this separate password-bind connection.

Require verified TLS for simple binds, fail closed on TLS failure, and preserve the existing empty-password rejection. Alternatively use a deliberately designed Kerberos password-authentication path. Do not automatically retry rejected passwords against all DCs: that can multiply lockout counters. Verify certificate trust, hostname validation, expired certificates, and trusted-domain behavior. **Owner: R1.1.**

### F02 / P0: Diagnostic recording can persist credentials

**Remediated by R1.1, 2026-10-06.** Socket summaries/recordings and LDAP captures omit every payload, including unknown commands, fragments, passwords, and SASL tokens. Raw library/debug dumps are disabled. Recordings use private owned directories, `0600` files, 1 MiB/file and 32-file/active-handle limits, closed-file retention, and connection-owned cleanup; no stdout fallback. Historical files are not sanitized retroactively. The following describes the original finding.

**Source-confirmed, conditional on recording being enabled.** [The recorder](pkg/server/socket_server.go#L799) creates files with mode `0644`; [RecordRequest](pkg/server/socket_server.go#L865) writes the complete request as hex. PAM request payloads contain passwords. Effective readability also depends on directory permissions and umask, but hex encoding is not redaction. LDAP packet capture is a second sensitive path requiring the same review.

Redact credential-bearing fields before any encoding; default to metadata-only auth traces; use `0600` files and private directories, bounded rotation, and explicit diagnostic retention. Existing capture files should be handled as sensitive evidence, not copied into new fixtures. **Owner: R1.1.**

### F03 / P1: DNS outages poison the negative cache and delay DC changes

**Remediated by R4, 2026-10-06.** Wire-aware resolution preserves TTLs, CNAMEs, response codes and conservative authority; SOA-backed negatives are bounded, transient/canceled replies are uncached, and packet caches have entry/byte limits. The following describes the earlier assessment and staged R2/R3 remediation.

**R3 partial remediation:** DNS outcomes now preserve typed causes and feed shared per-service health; transient failures and mixed transient/absence aggregates are not negative-cached. Coalesced recovery refreshes only discovery records and known DC IPs. Wire authority, canonical names, positive/negative TTLs and cache capacity remain R4.

**R2 partial remediation:** shared flights now cancel waiters independently, cancel/join when the final waiter leaves, and do not negative-cache canceled work. Remaining authority, TTL, transient-failure and fallback policy work is R3/R4. The following describes the assessment baseline.

**Source-confirmed.** [LookupSRV](pkg/dns/resolver.go#L239) and [LookupHost](pkg/dns/resolver.go#L349) cache failures, including cancellation/timeouts, as negative entries. The next lookup translates the entry to `IsNotFound`, so a transient outage can become NXDOMAIN at the local resolver. Successful answers are cached for a fixed hour rather than their wire TTL. The fallback tier is skipped when `fallback <= 0`, and otherwise starts only after the preferred attempt finishes plus the configured delay. Singleflight `Do` ties shared work to the initiating caller's context and does not independently cancel waiters.

Distinguish NXDOMAIN, NODATA, SERVFAIL, timeout, and cancellation; negative-cache only authoritative absence with appropriate TTL. Preserve DNS TTLs and CNAME semantics. Make fallback timing and caller cancellation explicit and test a canceled leader with surviving followers. **Owners: R3.2, R4.1.**

### F04 / P1: LDAP checkpoints can skip failed changes; cache records do not expire

**Remediated by R4, 2026-10-06.** Invocation/naming-context-scoped paging, durable completion-only checkpoints, guarded publication, tombstones/resync, projection-aware expiry and transactional scoped indexes replace the old refresh/cache path. The following describes the assessment baseline.

**Source-confirmed.** [pollOnce](pkg/domain/usn.go#L29) discards both delta-refresh errors and advances `lastUSN` anyway. Delta searches are unpaged and fetch `*`/`+`. A size-limit or transport error can therefore skip changes for objects not subsequently refreshed. Only the DC FQDN is used for the polling checkpoint; no invocation-ID/reset handling is visible in this path.

[SaveEntry](pkg/ldapcache/store.go#L118) merges returned attributes into an existing record without removing absent attributes and writes it with non-expiring `SetJSON`. [Cache-first getters](pkg/domain/query.go#L13) do not check `UpdatedAt` before returning records. Deletions, removed memberships, and stale identities need an explicit policy, not indefinite trust in old data. Concurrent read/merge/write updates can also overwrite another DC's metadata because the merge is not one transaction.

Commit checkpoints only after complete, durable, paged refreshes; track domain/naming-context, DC identity, invocation ID, and USN together. Handle reset, rename, deletion/tombstones, partial projections, attribute removal, and cross-domain index isolation. Do not compare USNs from different DCs as a global sequence. Keep authentication and authorization stricter than optional stale identity display. **Owners: R4.2, R4.3.**

### F05 / P1: LDAP failover amplifies work and recovery is not coordinated

**Remediated by R3, 2026-10-06:** preferred-first reads admit no more than two total attempts, with one optional delayed hedge; typed semantic failures do not retry, and password authentication remains single-attempt. Recovery/discovery and bind publication are coalesced and generation-guarded. The following describes the assessment baseline and earlier R2 remediation.

**R2 partial remediation:** Domain queries have total budgets, at most four concurrent attempts, joined losers and connection-generation-safe retirement. Preferred-first selection, hedging, typed health feedback and coordinated rediscovery remain R3. The following describes the assessment baseline.

**Source-confirmed.** [withLDAPFailoverTimed](pkg/domain/domain.go#L684) launches every connected DC concurrently for each operation. A winner does not cancel losers; a separate goroutine drains them. An early failure calls synchronous retirement/rediscovery before another result is consumed. [retireLDAPClient](pkg/domain/domain.go#L617) identifies the client by FQDN rather than the failed connection generation: a late failure can retire a replacement for the same DC. It immediately rediscovers/reconnects without a cooldown or per-domain singleflight at this boundary.

For Q cache misses and D DCs, this path can start approximately Q x D LDAP operations, plus recovery work. Use one preferred healthy candidate, bounded delayed hedging for idempotent reads, per-request total budgets, and connection-generation-aware retirement. Share per-service health feedback; do not interpret invalid credentials or authoritative absence as a dead DC. **Owner: R3.1.**

### F06 / P1: Connection and worker ownership is incomplete

**Remediated by R2, 2026-10-06.** Listener work now has locked admission/stop accounting, accepted-socket ownership, tracked UDP workers, reserved buffer credit, I/O/request budgets and bounded drain. Context-scoped Domain/handler views share state without copying locks. LDAP cancellation detaches individual searches; owned dial/TLS/bind and isolated Kerberos transports honor the total operation budget. The following describes the assessment baseline. Live interoperability remains R0.3; cache/whole-process capacity remains R4/R8.

**Source-confirmed.** [DNS Close](pkg/dns/resolver_service.go#L80) and [Kerberos proxy Close](pkg/krb5/proxy_service.go#L81) close listeners then wait, but accepted TCP sockets have no corresponding close registry or read deadline. An idle client can keep shutdown waiting. UDP handlers are launched without admission control and are not included in those wait groups. The [Unix server](pkg/server/socket_server.go#L529) accepts unbounded connections; [request handling](pkg/server/socket_server.go#L659) has a useful 1 MiB frame cap but lacks a complete read/write/request deadline and a concurrency budget. LDAP constructors use plain `DialURL` and inspected query paths have no client-side total operation deadline.

Add daemon-owned cancellation, connection tracking, bounded UDP/TCP/request admission, maximum in-flight bytes, deadlines, drain timeouts, and worker joins. Do not rely on server-side LDAP `TimeLimit` to bound an unresponsive network. Preserve standard NSS socket access while applying peer checks to privileged operations. **Owner: R2.**

### F07 / P1: Readiness describes startup history, not current health

**Remediated by R3, 2026-10-06:** startup milestones are separate from reversible runtime health. Canceled/stopped waiters are removed, hook dispatch is bounded, and stale lifecycle, topology and health revisions are rejected. Metadata/role presence does not establish healthy service. The following describes the assessment baseline.

**Source-confirmed.** [State transitions](pkg/domain/state.go#L235) set readiness booleans true and only expose a stopped terminal state; retiring all LDAP clients does not clear LDAP readiness. [WaitFor](pkg/domain/state.go#L142) leaves canceled waiters registered until a matching transition. [DC scanning](pkg/domain/dc_scanner.go#L23) defaults to an hour and retains old candidates on an empty result, without a bounded stale period in this cache. Presence of a role or a bound listener is not proof of usable DNS/Kerberos/LDAP service.

Separate startup milestones from current per-service health (`unknown`, `healthy`, `degraded`, `unavailable`, `stopped`). Publish reason, generation, timestamp, and next probe; remove canceled waiters and bound event delivery. Preserve last-known-good candidates through transient discovery failure but age them and revalidate before use. **Owner: R3.3.**

### F08 / P1: Host configuration changes are not transactional

**R6 implementation resolved; platform qualification pending.** [Generation reconciliation](pkg/reconfigure/reconciler.go) prepares/probes and atomically selects leased multi-protocol resources; [host ownership](pkg/hostconfig/ownership.go) supplies durable exact restoration, failure rollback and conflict-preserving recovery. Legacy unowned writers are disabled, SSH is explicit and both proxy transports must bind. The source-confirmed paragraph below is historical evidence, not the current implementation. See R6 and its external qualification limits.

**Source-confirmed.** [Resolver configuration](pkg/dns/resolver_resolvconf.go#L27) and [Kerberos proxy configuration](pkg/krb5/proxy_krb5conf.go#L29) write system files directly. Kerberos "restore" generates a new topology-based configuration rather than restoring the original administrator-owned content. Partial listener startup is considered success by both proxy services. [Signal handling](cmd/adbind/main.go#L293) handles interrupt/termination, not a validated runtime config reload.

Use explicit host-file ownership and opt-in policy, validated temporary files, atomic publication where supported, backup/recovery metadata, and rollback. Account for symlinked or bind-mounted resolver files and NetworkManager/systemd-resolved ownership; blindly replacing a symlink is not safe. A usable service must be verified before advertising localhost. Change internal config/topology by generation, establish new resources before retiring old ones, and reject invalid reloads without damaging the active generation. **Owner: R6.**

### F09 / P1: Kerberos lifecycle remains fragile after the module migration

**Source-confirmed.** [memoryClientCache](pkg/krb5/client_cache.go#L29) invokes the factory under one global mutex, has no TTL/capacity, and [Clear](pkg/krb5/client_cache.go#L66) drops references without `Destroy`. [Ticket metadata extraction](pkg/krb5/ticket_cache.go#L198) reflects into private client fields using `unsafe`; upgrades can silently break diagnostics. Persisted expiry metadata is keyed by SPN or realm, not credential identity. [GSSAPI adapters](pkg/krb5/gssapi_client.go) and [the LDAP adapter](pkg/ldapclient/gssapi_ticket_client.go) duplicate security-sensitive token handling.

Use per-credential singleflight, explicit borrowing/retirement of clients, destruction after active users drain, bounded retention, and keytab/config generation in keys. Replace private-field access with a supported fork API or a reviewed adapter (the fork exposes `Client.CCache()`; first verify its semantics and never log exported secrets). Expiry metadata is not a usable credential. Consolidate adapters only after mutual-authentication, integrity, and cross-realm tests. **Owner: R5.**

### F10 / P2: Persistence serializes the cache read path

**R4 persistence remediation DONE, 2026-10-06.** Live hits use read-only transactions, prefix iteration copies bounded pages, writes batch transactionally, and owned expiry cleanup bounds examined records. Logical DNS/LDAP capacity is enforced; whole-process/Kerberos/telemetry qualification remains R5/R8. The following describes the baseline mechanism.

**Source-confirmed mechanism; impact needs load measurement.** [GetJSON](pkg/persist/store.go#L191) uses bbolt `Update` even for a live cache hit. bbolt permits one writer, so reads contend with writes. [Prefix iteration](pkg/persist/store.go#L260) copies every matching payload into memory in an update transaction before decoding. Per-entry LDAP saving adds separate read/write transactions; wildcard attributes and perpetual watched-DN sets increase amplification.

Use read-only `View` for hits, separate bounded expiry cleanup, transactional batch updates, paged iteration, and index-assisted lookups. Define byte/entry/age limits for DNS, LDAP, Kerberos, watched objects, and telemetry. Existing bbolt permissions (`0600`) and callbacks outside the transaction are worth preserving. **Owners: R4.3, R8.1.**

### F11 / P1: Current test gates are not trustworthy enough for broad refactors

**R1.2 gate established, 2026-10-06.** Fixed the test counter race, global persistence contamination, `sync.Once` copies, fragmented fixture assumptions, and environmental DNS dependencies. Clean-export validation additionally found and fixed a real lazy-logger publication race and scheduler-dependent sideband tests. Future fault/fuzz coverage still belongs to R2-R8. The following is the original baseline evidence.

**Executed evidence.** Offline package tests fail in ten `TestParseAllStraceWrites` subcases; vet reports four copies of `sync.Once`; race detection finds a shared test counter race in [failover_test.go](pkg/domain/failover_test.go#L65); randomized handler tests expose an order-dependent domain-name result in [handler_test.go](pkg/handlers/handler_test.go#L536). The observed data race is in the test callback, not proof of a production-domain race. See exact commands and seeds in section 3.

Stabilize fixtures and global cleanup before changing protocol or lifecycle behavior. Preserve real failure assertions; do not make the gate green by skipping tests or treating environmental setup failure as successful integration. Add deterministic transport failures and fuzzing, not just more response-shape assertions. **Owner: R1.2.**

### F12 / P2: Overlapping abstractions and compatibility logic slow safe changes

**R7 implementation/offline contract remediation DONE, 2026-10-07.** Production generations use Domain reads plus explicit authentication; legacy types reuse `ldapattr`, unused facade implementations are removed, and the single dispatcher consumes protocol-owned version metadata. Native frame/status boundary fixes and the supported/unsupported matrix are covered by golden/table/socket/fuzz tests. See [PROTOCOL_COMMANDS.md](PROTOCOL_COMMANDS.md) for ABI, replay and native-client evidence and the limits of live parity qualification. The following describes the original assessment.

**Source-confirmed.** [The LDAP facade](pkg/ldap/client.go#L118) still has forest/site/computer stubs; the production [ADClient](pkg/ldapclient/ad_client.go) uses other query packages. Domain-first reads and separate authentication backends coexist in [handlers](pkg/handlers/handler.go). [Protocol dispatch](pkg/handlers/handler_requests.go) mixes version remapping, compatibility payload handling, lookups, authentication, and serialization. Trace-specific payload/order accommodations must not be mistaken for general AD semantics.

Converge production reads behind the existing Domain owner; retain a separate explicit auth contract until it is correctly implemented. Split files by responsibility inside current packages before creating more subpackages. Centralize version mapping and typed errors; share response builders only where golden tests prove byte-for-byte equivalence. Use existing `ldapattr` and domain types rather than introducing a second broad AD model. **Owner: R7.**

### F13 / P2: Delivery and observability need a reproducible contract

**R1.2 delivery portion DONE, 2026-10-06.** [Makefile](Makefile) and [CI](.github/workflows/check.yml) run the same pinned offline gate. Command source is visible, including `cmd/adctl`, and fixture tests generate non-sensitive inputs rather than requiring ignored captures. Broader deployment, vulnerability scanning, release provenance, metrics, and operational hardening remain R8. The following describes the original snapshot.

**Observed.** No tracked CI workflow, Makefile, or deployment service unit was found in the reviewed snapshot (systemd socket support and deployment documentation do exist). Broad ignore patterns hide diagnostic source, fixtures, and generated evidence. The diagnostic command exception is fixed in this change; the user's unrelated `adctl` rule is preserved. The README previously advertised Go 1.21 despite a newer module requirement.

Define one documented build/test entry point, pinned tooling, dependency/vulnerability checks, release provenance, systemd hardening, and log/metric retention. Expose per-service health, active generations, cache freshness, request timeouts, retry reasons, rejected admission, live connections, and refresh failures. Keep labels bounded: usernames, arbitrary DNS names, and request IDs must not become metric labels. pprof is opt-in and localhost by default; enforce that exposure policy in deployment. **Owners: R1.2, R8.**

## 3. Measured Baseline and Reproduction

### Source and tests

Counts include ignored Go source under `pkg` and `cmd`, exclude vendored Samba and root diagnostic programs, and count physical lines including comments/blanks. They are not cyclomatic-complexity or branch-coverage measurements.

| Metric | Measured value |
| --- | ---: |
| Go files / test files | 138 / 41 |
| Non-test Go lines / test Go lines | 37,303 / 15,087 |
| Total Go lines in this scope | 52,390 |
| Top-level test functions / benchmarks / fuzz targets | 497 / 12 / 0 |
| Packages selected by `./pkg/... ./cmd/...` | 35 |
| Passing tested packages / failing packages / packages at 0% | 18 / 1 / 16 |
| Combined statement coverage | 33.3% |
| Largest source file | [strace decoder](cmd/strace-decode/main.go): 5,128 lines |
| Largest daemon-oriented files | [handler requests](pkg/handlers/handler_requests.go): 2,969; [DNS resolver](pkg/dns/resolver.go): 1,415; [socket server](pkg/server/socket_server.go): 1,363 |

Coverage by package: handlers **61.6%**, config **64.6%**, DNS **41.9%**, domain **37.6%**, dcrouter **18.8%**, Kerberos **16.9%**, LDAP facade **11.3%**, LDAP client **0.6%**, LDAP cache **31.4%**, join **30.9%**, server **27.9%**, protocol **43.6%** (failing suite), adctl **14.8%**, strace decoder **41.6%**. Persistence and the daemon entry point report **0%**. Default per-package instrumentation does not measure their incidental execution through other packages; add `-coverpkg` for cross-package coverage. A failed test run is not an accepted coverage gate.

Local `GOROOT` pointed at a compiler reporting Go 1.27.1 while `go` reported Go 1.26.3. The following command-local override selected a consistent toolchain; it did not modify the system installation:

```sh
env -u GOROOT GOTOOLCHAIN=go1.26.3 go test ./pkg/krb5 ./pkg/ldapclient ./pkg/join ./pkg/testutil ./cmd/krbdiag
env -u GOROOT GOTOOLCHAIN=go1.26.3 go build ./cmd/...
env -u GOROOT GOTOOLCHAIN=go1.26.3 go test -short -count=1 -timeout=120s -coverprofile=/tmp/adbind-review-coverage.out ./pkg/... ./cmd/...
env -u GOROOT GOTOOLCHAIN=go1.26.3 go tool cover -func=/tmp/adbind-review-coverage.out
env -u GOROOT GOTOOLCHAIN=go1.26.3 go vet ./pkg/... ./cmd/...
env -u GOROOT GOTOOLCHAIN=go1.26.3 go test -race -short -shuffle=on -count=1 -timeout=120s ./pkg/domain ./pkg/dcrouter ./pkg/dns ./pkg/krb5 ./pkg/ldapclient ./pkg/ldapcache ./pkg/server ./pkg/handlers ./pkg/join
```

Results: migration tests and all command builds **pass**. Broad coverage run **fails** only in the protocol package. Vet **fails** at [DNS tests](pkg/dns/dns_test.go#L287), at lines 287, 291, 312, and 316. Race/shuffle run **fails** in domain (test-counter race) and handlers (state/order assertion); the other eight selected packages pass. Reproduce order with `-shuffle=1789043125467111301` for domain and `-shuffle=1789043125432650147` for handlers. Root `go test -short -run '^$' .` also compiles successfully with no tests; a full `go test ./...` was not substituted for the explicitly scoped coverage run.

Protocol failing subcases: `wbinfo--authenticate`, `wbinfo--krb5auth`, `wbinfo--pam-logon`, `wbinfo--sid-aliases`, `wbinfo--sid-to-fullname`, `wbinfo-G`, `wbinfo-R`, `wbinfo-S`, `wbinfo-U`, and `wbinfo-Y`. Failures are frame/extra-length mismatches and insufficient headers. These reproduce the previously recorded fixture baseline; they are not attributed to the Kerberos migration.

Run logs and coverage are temporary local artifacts: `/tmp/adbind-review-tests.log`, `/tmp/adbind-review-race.log`, `/tmp/adbind-review-coverage.out`. Do not commit sensitive raw traces to reproduce the metrics. The `integration` build tag was not enabled; live AD, privileged integration, independent vulnerability scanning, and end-to-end soak/fault tests were not run. `govulncheck` was not installed in the environment. No claim of vulnerability-free dependencies is made.

### CPU and memory evidence

Existing profiles describe old binaries, not this change. CPU/heap share build ID `74f9bb9254b81965906e2e04a26bc005298d3b1d`; block/mutex share a different ID, `885bcebadeae4b3b209b860c8a97aa3bda0bd59a`.

| Artifact | Observation | Interpretation |
| --- | --- | --- |
| [CPU profile](cpu.pprof) | 2026-02-18 20:48:45 CET; 160 ms samples over 30 s, 0.53% | Very sparse sample; cannot establish loaded capacity |
| [Heap profile](heap.pprof) | 2026-02-18 20:50:57 CET; 88.17 MB sampled in-use, 83.20 MB / 94.37% in Badger arenas | Current code uses bbolt; this is not today's heap or RSS baseline |
| [Block profile](block.pprof) | 1,346.81 s aggregate delay; 87.52% `selectgo` | Aggregate goroutine waiting, not CPU time or individual request latency |
| [Mutex profile](mutex.pprof) | 43.29 ms aggregate delay | Different build/workload; insufficient for a current bottleneck conclusion |

Profiles were inspected with `go tool pprof -top -nodecount=7`. Existing microbenchmarks were exercised with `-run '^$' -bench . -benchmem -benchtime=100ms`; the debug-toggle benchmark is dominated by log output, so it is not a useful daemon baseline. Establish controlled repeated measurements in R8 rather than treating those runs as production sizing.

A separate three-run sample on the local QEMU virtual CPU (`linux/amd64`, benchmark suffix `-8`, 100 ms per run) produced:

| Existing microbenchmark | Observed range | Allocation result |
| --- | ---: | --- |
| DNS SRV memory-cache get | 125.4-126.2 ns/op | 0 B/op, 0 allocs/op |
| DNS host memory-cache get | 124.1-131.7 ns/op | 0 B/op, 0 allocs/op |
| Kerberos client-cache GetOrCreate | 42.82-67.80 ns/op | 0 B/op, 0 allocs/op |

The Kerberos benchmark's factory returns nil, so it repeatedly measures the nil-factory path, **not a real client hit, login, renewal, or network request**. These serial microbenchmarks exclude daemon routing, persistence, contention, and transport. Raw results are in `/tmp/adbind-review-bench.log`. Reproduce with:

```sh
env -u GOROOT GOTOOLCHAIN=go1.26.3 go test -run '^$' -bench '^(BenchmarkMemoryCache_Get|BenchmarkMemoryHostCache_Get|BenchmarkClientCache_GetOrCreate)$' -benchmem -benchtime=100ms -count=3 ./pkg/dns ./pkg/krb5
```

Current idle/load RSS, p95/p99 request latency, peak throughput, allocation rate, file-descriptor ceiling, and recovery time are **not measured**. The source-level scaling model is nevertheless clear: all-DC reads grow with requests x DCs; unlimited key cardinality grows cache memory; whole-prefix copies grow with stored data; serialized bbolt reads limit concurrency. First measure those paths before tuning GC or replacing the database.

## 4. Target Behavior and Ownership

Keep the existing architecture and converge ownership incrementally:

```text
cmd/adbind: configuration, process signals, host integration policy
  Domain: per-domain lifecycle, read routing, refresh coordination
    dcrouter: discovered topology + per-service health snapshots
    dns: wire resolution, DNS semantics, bounded answer cache
    krb5: credential lifecycle, tickets, KDC selection, local proxy
    ldapclient: bounded authenticated transport and queries
    ldapcache/persist: coherent records, indexes, expiry, checkpoints
  handlers/protocol/server: wire compatibility, admission, deadlines
```

Do not import higher-level owners into low-level packages in ways that create cycles. Inject narrow topology/query interfaces where needed. Keep host-global DNS/Kerberos listeners owned once, even when several domains are active. Preserve explicit bootstrap DNS outside discovery to avoid a resolver/discovery dependency loop.

### Required invariants

1. A request has one total deadline and a finite attempt budget. Retries are limited to safe operations and classified transient failures.
2. DC health is per endpoint and service. DNS success does not prove LDAP bind or KDC usability. A bad LDAP service must not globally ban a healthy DNS service.
3. A topology/config/keytab generation change cannot let a late failure close a replacement connection or publish obsolete cache data.
4. Cache hits include freshness and authority. Stale identity data may be served only under explicit bounded policy; stale credentials never imply authentication success, and stale membership must not silently grant new access.
5. DNS negatives distinguish authoritative absence from transient unavailability. Positive TTLs and protocol response status remain intact.
6. A USN checkpoint belongs to one DC invocation and naming context and advances only after durable successful processing. Resets and deletions cause reconciliation, not silent omission.
7. Refresh and rediscovery are singleflight, jittered, cancelable, and separately budgeted from foreground authentication.
8. Old resources remain usable until replacements validate; shutdown stops admission, cancels work, closes active sockets, joins workers, and restores only owned configuration.
9. Logs and metrics cannot contain passwords, raw tickets/session keys, or unbounded user-controlled labels. Unknown/unavailable is not reported as healthy.

## 5. LLM-Sized Implementation Phases

**Execution rule:** one numbered work unit per change, normally one owner and its neighboring tests. Read the cited implementation and tests; state the failure being fixed; add a deterministic regression; make the smallest change; run that test immediately, then its package gates. Do not implement an entire phase in one generation or create a new abstraction solely to satisfy a diagram.

Status vocabulary: `DONE` requires evidence, `PARTIAL` lists the remaining gate, `TODO` means not implemented. Estimates below are relative sizes, not promised elapsed time. Small = one local behavior; medium = one cross-file contract; split any unit that expands beyond that.

### R0: Kerberos fork migration / PARTIAL (code done, live validation pending)

**R0.1 / DONE / medium.** [go.mod](go.mod) now directly requires `github.com/otuschhoff/gokrb5/v8 v8.5.3`, with `go 1.26.0` and `toolchain go1.26.3`. All first-party imports, including ignored diagnostic source, were migrated; checksums were tidied and `go mod verify` passes. The existing LDAP fork remains pinned. Its module metadata still mentions upstream gokrb5, but `go list -deps ./cmd/...` selects 36 otuschhoff Kerberos packages and zero upstream gokrb5 packages. The old module path replacement was tested and rejected because the fork imports its own canonical path internally.

**R0.2 / DONE / small.** Adapted the keytab `uint32` KVNO API and derived principal component count; tested KVNO 263 round-trip and SPN clone keys, principal, and idempotency in [join tests](pkg/join/join_test.go) and [SPN tests](pkg/join/spn_test.go). [krbdiag](cmd/krbdiag/main.go) reuses the existing ticket-backed GSSAPI adapter. Build and focused migration tests pass.

**R0.3 / PARTIAL / medium, lab only.** Read-only tests on the designated `eu.example.com` domain pass machine TGT/burst coalescing, verified-TLS LDAP mutual SASL, TGS reuse, cache TTL retirement/reacquisition, native worker teardown and an isolated MIT keytab AS baseline. Referrals and mutual SASL to `us.example.com` passed before TLS qualification; both sampled foreign TLS candidates subsequently failed certificate verification because their certificates expired on 2022-05-25. Do not bypass verification. Actual AD ticket-lifetime expiry, SPN add/remove, live password/keytab rotation and wrong-password/Samba parity remain unqualified; the user selected read-only authorization. Record AD policy, enctypes, OS/toolchain, and sanitized evidence. Roll back as one reviewed dependency/import/API change set if interoperability fails; do not mix upstream and fork types or undo unrelated user changes.

### R1: Secure authentication and establish a reliable gate / DONE (2026-10-06)

**R1.1 / DONE / small changes, security first / F01-F02.** Separately harden `openAuthBindConn` and the socket recorder in their current files. Add local TLS endpoint tests for success, untrusted/expired/hostname-mismatched certs, and refusal of plaintext simple bind. Add auth-recording tests asserting secret bytes and their hex form never occur and permissions are private. Audit LDAP capture similarly. Preserve wire statuses and require an explicit secure migration note for deployments currently using plaintext.

**R1.2 / DONE / medium / F11-F13.** Fix the failover test counter, restore global state with `t.Cleanup`, remove copying of `sync.Once` by injecting the probe, and repair fragmented/sideband protocol fixtures without weakening assertions. Add an offline test entry point and CI build/test/vet/race/shuffle checks. Verify ignored source/fixture policy from a clean checkout, including `adctl`. Reuse [testutil](pkg/testutil/mocks.go) and existing test files.

Gate: all 35 scoped packages compile and pass; vet clean; fixed seeds plus repeated shuffle/race runs clean; security tests pass. Rollback: retain secure failure behavior, revert only an incompatible test-harness or protocol parsing change. No blanket test skipping.

**Implementation and verification evidence:**

- `openAuthBindConn` rejects plaintext before dialing, uses OS trust and the DC hostname, and bounds dial and TLS/bind I/O. Loopback tests cover a trusted DC, a child-domain hostname, untrusted/expired/mismatched certificates, refused StartTLS, empty passwords, and LDAP invalid credentials. Handler tests retain wrong-password versus transport-failure wire statuses and assert one authentication attempt. Domain authentication continues to select one client, not use read-query fanout.
- Socket and LDAP diagnostic tests assert absence of secret bytes, hex, and decimal debug fragments; file/directory permissions; descriptor cleanup; size/retention caps; admission with all files active; and active-handle caps after external unlink. Unsafe output directories fail closed, and LDAP capture failures never redirect payloads to stdout.
- Protocol tests now reassemble fragmented syscall writes and assert exact commands/extra data across IDs 0-100, rejecting truncated/invalid frames. Decoder fixtures preserve SID, passwd, group-count, and command-46/47 sideband assertions using generated data. No private trace files were imported and no tests were skipped to achieve the gate.
- `GOPROXY=off make check` passed from a `git archive` export of the candidate index, without ignored configuration, binaries, or captures. All **35 packages compile**, **20 packages with tests pass**, and **15 packages have no test files**. `go vet` is clean. Both historical seeds (`1789043125467111301`, `1789043125432650147`) passed twice under `-race`; random shuffle passed three times under `-race`. `go mod verify` passed. Hosted CI uses the same commands but has not been run remotely in this session.
- A second clean-export test pass under `strace -f -e trace=connect`, with module downloads disabled, observed **zero non-loopback IPv4/IPv6 connection attempts**. Combined statement coverage measured **34.2%**, versus the historical 33.3%; this remains a coverage limitation, not a release-qualification claim.
- Reassessment found and resolved missing directory-TLS hostname verification, ad hoc response byte logging, external DNS in a persistence test, the logger cold-start race, sideband fixture scheduling, and externally unlinked active recordings. Focused regressions were rerun after each repair before the final complete gate. No unresolved R1 completion findings remain.

Remaining boundaries: live machine GSSAPI/password-policy/cross-realm parity is R0.3; full request cancellation, admission, and sideband deadline policy are R2; sustained-load/soak qualification is R8. No live daemon, domain join, privileged port, credential rotation, or host configuration change was used for this phase.

### R2: Bound work and make shutdown deterministic / DONE (2026-10-06)

Dependencies: R1 regression gate. **R2.1 / DONE / medium / F06.** Add connection ownership, deadlines, limits, and drain tests to DNS, Kerberos proxy, and Unix server one at a time. Test idle/partial frames, clients not reading responses, overload, listener close, and repeated Close; UDP workers must be tracked. Keep protocol framing caps and support both UDP/TCP.

**R2.2 / DONE / medium / F06.** Thread context/deadline budgets from the Domain query boundary to LDAP and Kerberos operations. First verify the pinned libraries' cancellation semantics; when cancellation requires closing a connection, it must be operation-owned, not a shared connection carrying unrelated requests. Add injectable dial/query interfaces and hung-endpoint tests. Bound dialing and bind separately inside the total budget.

Gate: zero leaked accepted connections after Close; all test workers finish within a configured shutdown budget; overload remains under configured worker/byte limits. Use a test budget, not sleeps as synchronization. Rollback: restore routing independently of admission/deadline safety controls.

**Implementation and verification evidence:**

- [Work accounting](pkg/netutil/work.go) serializes admission against stop, tracks connections/workers/reserved bytes, closes accepted transports, cancels work and reports drain-budget violations. DNS, Kerberos and Unix integrate it independently. YAML limits are wired through both normal/systemd Unix startup and Domain proxy startup; original constructor APIs retain bounded defaults.
- Loopback and pipe tests cover idle/partial TCP, UDP cancellation, successful DNS TCP framing, clients not reading responses, frame caps, admission limits, listener close, concurrent/repeated shutdown and zero remaining resource counters. Test channels, socket deadlines and explicit time budgets synchronize these regressions; no new sleep-based synchronization or external fixtures were introduced.
- Pinned LDAP `SearchAsync` cancellation uses `finishMessage` without closing the shared connection; a real multiplexed-connection test cancels a hung search and completes another on the same connection. Shared writes have a 2-second transport limit. Injected dialers and native LDAP tests prove dial/bind cancellation drains owned sockets. Paging and nested scopes retain one total budget, including a regression found during reassessment.
- Pinned gokrb5 direct networking has fixed per-attempt timeouts and no caller context. Its supported `KKDCPClient` hook supplies an operation-owned in-process adapter forwarding native KDC UDP/TCP with caller cancellation. The fork's actual `Login` is tested against a hung loopback KDC. Every private configured realm uses the adapter; private clients and cancellation callbacks are explicitly destroyed/joined on cleanup. Shared cached clients are not closed or reconfigured by cancellation. Directory/trusted-session setup uses this path; live successful GSSAPI/cross-realm parity remains R0.3.
- DNS shared flights have independent waiter cancellation and a bounded lifetime; the last waiter cancels and joins the flight. Upstream DNS/KDC and Domain LDAP work uses at most four concurrent attempts per query, joins losers, and does not accumulate queued response buffers. Canceled DNS flights do not create negative cache entries. Late LDAP errors cannot retire a replacement connection. Preferred-first routing, health/backoff, full DNS authority/TTL semantics and shared Kerberos cache lifecycle remain R3-R5.
- `make check` and the clean candidate-index export's `GOPROXY=off make check` pass: command builds, package tests, vet, both historical race/shuffle seeds twice and random race/shuffle three times. All 35 scoped packages compile; 22 now contain tests. Connection-audited clean-export tests use only loopback endpoints. No live daemon, domain join, privileged port or host configuration mutation was used. Hosted CI and the R0.3 lab suite were not run.

Reassessment resolved unbounded handler waits, response-credit release before writes, startup injection races, unjoined upstream races, unsafe shared cancellation, private-client destruction, stale-generation retirement, authentication dispatcher blocking, nested paging budget loss and cross-realm transport escapes. No remaining offline R2 gate findings. Noncooperative third-party handlers produce a drain error and must be repaired by their owner; arbitrary Go goroutines cannot be forcibly terminated.

### R3: Shared DC health and controlled recovery / DONE (2026-10-06)

Dependencies: R2. **R3.1 / DONE / medium / F05.** At [domain failover](pkg/domain/domain.go), introduce candidate generation checks and coalesced retirement first; then preferred-first selection with at most one optional delayed hedge for idempotent reads. Add typed `errors.Is`/`errors.As` classification for transport, timeout, unavailable/busy, authorization, invalid credentials, and not-found. Preserve causes with `%w` or structured aggregates. Do not parallelize password authentication.

**R3.2 / DONE / medium / F03.** Feed DNS/KRB/LDAP successes and classified failures to one per-service health model in `dcrouter`: bounded exponential backoff with jitter, half-open probes, recovery hysteresis, and one in-flight discovery per domain. Preserve bootstrap fallback and SRV priority/weight within the site/health policy. Test connection reset, timeout, SERVFAIL, fast error vs slower success, and recovery without process restart.

**R3.3 / DONE / medium / F07.** Make runtime health reversible in [state.go](pkg/domain/state.go), remove canceled waiters, bound hook dispatch, and test old-generation events after stop/reload. Add/remove/change-IP DC snapshots must reconcile the LDAP pool and age old candidates; metadata presence must not set service healthy.

Gate: one failing DC does not cause an all-DC retry storm; replacement clients survive late failures; all services report degradation/recovery correctly; one rediscovery per domain under concurrent faults. Rollback: keep health telemetry and generation guards while disabling optional hedging; never fall back to unlimited retries.

**Implementation and reassessment evidence:**

- [Typed failures](pkg/dcrouter/errors.go) classify wrapped LDAP, DNS, native transport and Kerberos errors and preserve causes through structured aggregates. Semantic failures do not retire a DC or retry a supplied password. [Failover tests](pkg/domain/failover_test.go) prove preferred-only success, a two-attempt cap, delayed slower success, joined cancellation, typed aggregate causes, single-attempt authentication and YAML-to-Domain hedge rollback.
- [Shared health](pkg/dcrouter/health.go) owns independent service leases, 250-ms exponential backoff with 20% jitter capped at 30 seconds, one half-open probe and two-success hysteresis. Endpoint generations, attempt ordering and service revisions fence old outcomes. Health precedes site/SRV priority; relative weights are retained within policy groups. Fake-clock tests cover reset, backoff, recovery, service isolation, aged-candidate probes and stale outcomes.
- DNS uses the topology provider's optional health interface; native loopback tests prove SERVFAIL feedback, preserved causes, no transient negative caching and recovery without restart. KDC exchanges report native UDP/TCP outcomes and typed protocol responses; UDP/TCP fallback shares one lease and valid pre-authentication replies permit immediate protocol continuation. LDAP search/bind/auth outcomes use the same router model. Wire DNS semantics/capacity and shared singleton Kerberos cache lifecycle remain R4/R5.
- [Discovery](pkg/dcrouter/dns_service.go) coalesces concurrent domain refreshes with independent waiter cancellation, bounded contextual resolution/probes and success/failure cooldowns. Tests prove one discovery for concurrent callers and that a canceled waiter cannot poison another. Recovery invalidates only discovery SRV records and known DC addresses before querying, preserving bootstrap fallback and last-known-good topology on transient failures.
- [Pool recovery](pkg/domain/recovery.go) coalesces bind setup, pins reconnects to snapshot IPs without changing TLS/SPN hostnames, reconciles removed/changed endpoints and rejects late bind publication after topology changes/stop. A single lifecycle-owned probe/refill worker and per-host setup accounting drain on stop; each run has a five-second budget and at most two candidates. Degraded pools retain recovery even with a healthy survivor; retained unhealthy connections receive bounded root-DSE probes and transport failures retire matching generations. Rejected machine credentials/authorization do not trigger automatic bind retries. Health evidence older than 15 minutes admits only one revalidation probe independently of metadata refresh.
- [Runtime state](pkg/domain/state.go) preserves startup milestones separately, publishes reversible status/reason/generation/revision/time/next-probe snapshots, removes canceled waiters, wakes stopped waiters and caps user hook dispatch at four slots with no unbounded queue. Lifecycle and service revision tests reject old events after stop or newer observations. Role metadata and a bound DNS listener do not establish healthy upstream service.
- Worktree `make check` and the final candidate-index export's `GOPROXY=off make check` passed command builds, all 35 scoped packages (22 with tests), vet, both historical race/shuffle seeds twice and random race/shuffle three times. The final clean gate includes every reassessment repair; module verification and staged whitespace checks pass. Clean-export connection-audited tests recorded 40 IPv4/IPv6 attempts, all loopback. No live daemon, AD join, privileged listener or host configuration mutation was run. Hosted CI and R0.3 lab qualification were not run. Existing resolver-config scanner diagnostics remain outside this phase.

Reassessment repaired shared fixture health, UDP-to-TCP backoff interference, nested semantic/transport classification, canceled-result poisoning, stale bind/topology publication, out-of-order health snapshots, hidden cached-IP rediscovery, restored membership aging, health expiry independent of metadata, healthy-survivor recovery, transport retirement during recovery probes and readiness inferred from metadata/rejected binds. No remaining offline R3 gate findings. Hooks must be cooperative; excess dispatch is intentionally dropped. R0.3 remains the live successful AD/GSSAPI/cross-realm gate, and R4-R8 retain their independent scope.

### R4: Correct, bounded, persistent caches / DONE (offline)

Dependencies: R3 for health feedback; independent persistence tests can start after R1. **R4.1 / DONE / medium / F03.** [Wire resolution](pkg/dns/wire.go) preserves TTLs, canonical chains, authority, negative SOA proofs and typed transient/cancellation outcomes. UDP truncation retries TCP even with a cut-off record; mismatched/truncated TCP replies fail closed. Cache publication is invalidation-generation-fenced, restart packets are validated against active policy, and shared flights publish immutable bytes. Clock/server tests cover A/AAAA/SRV/PTR, NXDOMAIN/NODATA, SERVFAIL, deadline/cancellation, TTL zero/aging, changed IPs, CNAME loops, truncation, corruption/restart and capacity.

**R4.2 / DONE / medium / F04.** [Refresh](pkg/domain/refresh.go) uses 500-entry paging/100-page and five-second budgets, explicit projections, per-DC invocation/naming-context checkpoints and guarded durable publication. It revalidates DC identity before final commit, rejects obsolete/canceled pages and missing/repeated cookies, handles tombstones/GUID rename, and reconciles full resyncs after age/reset/regression. Removed unpaged/cross-DC-max-USN helpers; watched refresh uses the same owner. Tests process 1,101 changes and prove page-two failure, cancellation, replacement, invocation reset and durable-write failure cannot advance checkpoints; independent DC USNs never substitute for each other.

**R4.3 / DONE / medium / F04/F10.** [LDAP persistence](pkg/ldapcache/store.go) versions authoritative objects/indexes to v2, atomically merges scoped records/indexes with per-attribute expiry and bounded per-DC metadata, and rejects oversized/expired/legacy data. Requested absent fields are removed; unrelated projections cannot renew stale membership. [Persistence](pkg/persist/store.go) has read-only hits, paged callbacks, atomic batches, prefix entry/byte eviction and owned bounded expiry cleanup. Domain scans are scoped, index-only membership is non-authoritative, hints/watched DNs are bounded, and YAML exposes validated cache limits. Tests cover concurrent DC updates, rename/deletion, partial expiry, domain isolation, caps, restart, corrupt JSON, transaction-abort/closed-store write failure and explicit legacy rejection. Actual filesystem ENOSPC and live AD policy are not claimed.

Gate: failed refresh never advances its checkpoint; expired/removed identities cannot remain authoritative indefinitely; concurrent updates preserve per-DC metadata; N unrelated misses cannot grow caches beyond configured limits. Rollback: schema-versioned cache discard/rebuild with known offline consequences, not an unreviewed downgrade of freshness rules.

Worktree and final candidate-index clean-export `GOPROXY=off make check` passed command builds, scoped tests, vet, both historical race/shuffle seeds twice and random race/shuffle three times. Module verification, staged whitespace checks and touched Go diagnostics pass. A 100-run DNS singleflight race stress also passes; the clean-export connection audit recorded 60 IPv4/IPv6 attempts, all loopback. Reassessment repaired zero-delay fallback, projection loss, domain-crossing fixtures/scans, partial-attribute renewal, sparse expiry scans, invalidation races, stale refresh publication, mid-scan invocation reset, redundant hint writes, truncation parsing, two-clock TTL rejection, mutation during concurrent packet packing, delta-renewed full-snapshot age and corrupt freshness/ownership fields.

One earlier clean-export attempt hit the unchanged R2 `TestWorkReportsShutdownTimeout` fixture's 1 ms drain threshold under load. Its isolated 100-run race stress and the final complete clean gate passed; no unrelated lifecycle implementation/assertions were changed. This scheduling sensitivity remains a test-infrastructure risk, not evidence of an R4 cache regression. No remaining R4 offline gate findings. Cached enumeration remains explicitly best-effort rather than complete-inventory proof. No live daemon, join, privileged listener or host configuration operation was run; hosted CI, R0.3 and R5-R8 retain their separate scope. See [README migration policy](README.md#cache-freshness-and-migration-r4).

### R5: Kerberos lifecycle and adapter consolidation / IMPLEMENTED, promotion PARTIAL

Dependencies: R0, R2, R3. **R5.1 / implementation DONE / medium / F09.** [Managed clients](pkg/krb5/client_cache.go) coalesce creation per credential/policy key without holding a global mutex through network work. Default capacity is 16 live/pending slots including retired borrowers, with idle LRU eviction and a 15-minute/TGT-expiry retention bound. Explicit leases serialize native operations and defer destruction until all users drain; shutdown joins cache workers and reports bounded drain failure. [Service](pkg/krb5/service.go) fingerprints keytab/config/crypto/routing policy, detects observed keytab changes, fences old readers/acquisitions/publication by generation, and bounds history/SPN retention. Native AS/TGS client fanout/promotion was removed; context-aware transport retains bounded KDC forwarding and routes overrides only within the home realm. Keytab login clients are destroyed after creating supported non-renewing CCache clients. Tests cover concurrent creation, independent cancellation, all-waiter cancellation/recovery, failure/panic, expiry/capacity, keytab/config rotation, active-operation retirement, network-loss recovery, erased snapshots and stopped workers. Real burst/teardown evidence exists from the designated read-only AD run.

**R5.2 / implementation DONE / medium / F09.** [Metadata](pkg/krb5/ticket_cache.go) uses supported `Client.CCache()` snapshots, whitelists only SPN/realm/expiry/enctype/KVNO, sanitizes errors and erases exported copies. Schema/isolation tests prove no keys, tickets or auth-data enter JSON and copy erasure preserves live credentials. Bounded credential-scoped display schema v2 never authorizes a nil/live-expired client; v1 display data is ignored. [One GSSAPI adapter](pkg/krb5/gssapi_client.go) replaces the duplicate LDAP implementation only after cryptographic mutual-authentication/integrity/rejection tests passed. It verifies authenticator timestamps, target/realm, strong keys, sequences, context state, rotated unsealed tokens and the RFC4752 no-security-layer selection; failures/deletion erase context keys and release transferred leases. Post-bind SASL protection layers are unsupported rather than silently selected; use verified TLS for that protection. Caller/probe and daemon shutdown ownership were repaired without changing unrelated R2 lifecycle assertions.

Gate: no private-field reflection for Kerberos state; bounded client count; deterministic teardown; no duplicate login for one key under a burst; R0.3 interoperability passes. Rollback: a versioned adapter behind the current API, never a mixture of the two module type families.

Offline implementation gates and the worktree `GOPROXY=off make check` pass: command builds, scoped tests, vet, both historical race/shuffle seeds twice and random race/shuffle three times. Focused lifecycle/rotation race stress passes 20 repetitions; metadata and cryptographic rejection tests pass. One initial full gate hit the unchanged R2 1 ms shutdown fixture; 100 isolated race repetitions and the final full gate passed, with no assertion/implementation change. Existing benchmark modernization hints remain unrelated.

Read-only live evidence, 2026-10-06: Linux/amd64, Go 1.26.3; AD domain/forest/DC functionality 7; AES256 ticket enctype 18; DC-specific observed KVNOs 2/16/61/72; lockout threshold 10, password properties 9, minimum password age 1 day, maximum age 365 days. The keytab was read only and Git-excluded. Machine TGT/8-caller reuse, TGS reuse, verified-TLS home-realm SASL/RootDSE/policy reads, TTL retirement/reacquisition, native renewal/cache-worker teardown and private MIT AS baseline passed. Foreign referral and mutual SASL previously passed, but final verified foreign TLS did not: two sampled `us.example.com` candidates had certificates expired on 2022-05-25. The opt-in live test preserves that failure, never substitutes an unverified connection, and tries at most two foreign candidates. No daemon, join, host trust/configuration change, SPN mutation or password/keytab rotation was run. Full promotion remains blocked by the external certificate issue and the separately unapproved/unobserved R0.3 checks; implementation completion is not a full R0.3 claim. See [ownership/migration contract](README.md#kerberos-lifecycle-r5).

### R6: Seamless generation-based reconfiguration / implementation DONE

Dependencies: R2-R5. **R6.1 / implemented / medium / F08.** One contextual reconcile loop prepares LDAP/GSSAPI resources and probes RootDSE before publishing an NSS/DNS/KRB generation. Request borrows pin retired resources; two borrowed retired generations and one preparation bound retention. Frozen Domain router/IP/SRV/site policy, private DNS tiers and explicit-IP KDC routes prevent desired topology from altering retained generations. Semantic config/keytab/CA/topology/local-interface polling and SIGHUP drive reload, with final fingerprint fencing, cancellation, capacity, failure latching and bounded transient retry. Naming context/domain/discovery, socket/protocol, limits, DNS and host policy are explicitly restart-only. Cold bootstrap discovers through internal DNS before the first snapshot and pins LDAP IPs without system-proxy recursion.

**R6.2 / implemented / medium / F08.** Opt-in host policy uses private locked durable journals, exact administrator baselines and bounded atomic per-file writes. Failed publication/validation restores the previous managed plan, crash/restart restores originals, no-op plans skip writes/reloads, and external edits preserve files and recovery metadata. Exclusive KRB/SSH includes require existing administrator declarations; conditional SSH activation is refused. SSH validates/reloads with a budget and attempts restored-state reload on failure. Both UDP/TCP binds are mandatory and incomplete proxies cannot authorize host rendering. Pure dry-run has no listeners/ownership/writes. Legacy unowned resolver/KRB/SSH entry points fail closed. Symlink/platform-managed/rename-incompatible resolver files are not silently replaced; platform management remains administrator-owned, not an invented universal API.

Gate: failed reload leaves the previous working generation intact; changed DC/IP is adopted without restarting the daemon; shutdown/restart preserves administrator-owned configuration; no bootstrap loop. Rollback: select last validated generation and owned backup atomically; expose failure reasons rather than retrying destructive writes.

Deterministic evidence: failed/stale/blocked/canceled reload and preparation, credential failure/retry/capacity, old-request completion, changed-IP probe-before-retire, shutdown/stale bind fencing, copied router policy, strict bounded input and content-sensitive source identities. Loopback DNS/KDC packet forwarding demonstrates copied routes and complete-bind cleanup. Temp-directory fixtures cover partial write/validation rollback, permissions/locking, pending crash journal, restart exact restoration, exclusive includes, symlink/corrupt journal refusal, external editor conflicts and no-op writes. Repeated focused race/shuffle passes include 20 repetitions for ownership and activation; full build/test/vet/fixed+random race gates qualify the staged tree before commit.

Implementation completion is not deployment qualification: no actual daemon deployment, live AD reload during traffic, privileged host activation/service reload, deployment-filesystem crash or platform resolver API test was performed. Atomic generation publication does not make multiple host-file renames atomic to external readers. Required disposable-host/live checks remain explicit external release gates; R0.3/R5 certificate/mutation/parity/lifetime blockers are unchanged. Operator contract: [R6 migration](README.md#runtime-reload-and-host-ownership-r6).

### R7: Simplify ownership and protocol maintenance / Implementation And Offline Contract DONE

**Completed 2026-10-07.** Daemon generations construct Domain-owned read handlers with explicit context-scoped auth; DN misses cannot bypass that owner. User/group/SID/DC/auth files remain in the existing package with one metadata-driven dispatcher. The unused LDAP facade topology/site/computer stubs are removed after caller checks; shared attribute types replace duplicate user/group structs. A narrow standalone legacy facade adapter rejects capabilities it does not provide.

Public Samba v31/v32/v33 headers establish the measured x86-64 ABI and enum shifts. Native trailing lengths/flags, bounded socket sidebands, exact PAM/name/SID union fields, native domain-group SID filtering and actual response result serialization are corrected. All unsupported native commands reject both empty and SID-shaped payloads without wire success. Historical replay tails and exact group ordering guards remain characterized; the fresh scenario does not justify removing unrelated replay exceptions.

Worktree and exact staged-tree clean-export `GOPROXY=off make check`, module verification, whitespace and touched-Go diagnostics qualify this delivery. Four real bounded fuzz runs pass. Fresh isolated Fedora native v33 NSS name/UID/GID requests pass through actual handlers with synthetic data and no AD/host-service changes. [PROTOCOL_COMMANDS.md](PROTOCOL_COMMANDS.md) records the complete implemented-command matrix and sanitized evidence. Native v31/v32 binary-client certification and full live Samba-reference/AD parity are not claimed; existing R0.3/R5/R6/platform limitations remain independent release gates.

Dependencies: R1 and stabilized runtime contracts. **R7.1 / medium / F12.** Make Domain the production read owner, retain an explicit auth backend, and migrate one lookup family at a time. Complete or remove unused LDAP facade stubs only after checking callers. Reuse `ldapattr`/domain types; add parsing wrappers only for demonstrated boundary bugs. No new universal LDAP bridge or duplicate object model.

**R7.2 / medium / F12.** Centralize version/opcode mapping and compatibility metadata with table tests. Split request handling into existing-package user/group/SID/DC/auth files, keeping protocol code independent of handler imports. Add small encoders/response helpers only for proven identical layouts; keep distinct not-found/status/version shapes where Samba requires them. Constants must be verified against Samba structures and fixtures, not copied from old draft offsets.

**R7.3 / medium.** Build an explicit supported/unsupported command matrix, including enumeration, allocation, machine-account verification, PAM failures, trusted domains, and SID aliases. Characterize trace-specific constants/order overrides, validate with fresh sanitized captures, and retire only those proven unnecessary. Add fuzz tests for frame lengths, sidebands, malformed SID/GUID, and serialization round trips. Existing proto31/33 tests are a base, not absent coverage.

Gate: supported-command wire parity across documented versions; intentional unsupported operations never report placeholder success; no handler behavior loss. Rollback: one command family at a time using preserved golden outputs. File length is a review signal, not a rule that justifies gratuitous abstraction.

### R8: Capacity, observability, and release qualification / PARTIAL

**Offline delivery 2026-10-07; full phase not complete.** Bounded identity-free DC/request telemetry, admission and Linux process accounting, loopback-only owned diagnostics/pprof, generation-health readiness, component benchmarks/resource runner, patched Go 1.26.8/NTLM dependency, immutable CI actions, candidate SBOM/provenance preparation and hardened units are implemented. See [R8_QUALIFICATION.md](R8_QUALIFICATION.md) for measurements, regression coverage, limitations and exact pending gates. Component/storage data is not actual AD/domain/paging capacity. A short run is not the full-daemon 24-hour soak. AD mutation/replication/trust qualification, activated signed canary rollback and hosted provenance remain blocked/unqualified, not silently promoted to DONE.

Dependencies: all resilience work above; baseline instrumentation can land earlier. **R8.1 / medium / F10/F13.** Add reproducible benchmarks for warm/cold/missing lookups, concurrent persistence reads/writes, large groups, paged refresh, and DC churn. Report CPU time, RSS and Go heap separately (bbolt mmap is not just Go heap), allocations/op, GC, descriptors, goroutines, cache sizes, queue depth, p50/p95/p99, and recovery duration. Record commit/toolchain, CPU/RAM, dataset cardinality, request mix, concurrency, and cache state. Use repeated runs and compare with benchstat; never use log-heavy debug benchmarks as capacity claims.

**R8.2 / medium.** Add bounded structured health/latency/error metrics using existing [stats](pkg/stats/dc_stats.go) and [logging](pkg/logging/logger.go) surfaces, plus readiness/liveness semantics, dependency/security scanning, and hardened deployment configuration. Verify actual available filenames/APIs before editing. No high-cardinality labels or externally exposed pprof by default.

**R8.3 / lab qualification.** Exercise the failure matrix below against a disposable two-DC AD lab and a trusted realm. Capture sanitized evidence and compare to a Samba reference. Do not run privileged integration against the workstation's active resolver/domain configuration.

Gate: all offline gates pass from a clean checkout; agreed load and failure SLOs pass; no unbounded heap/FD/goroutine slope in soak tests; deployment rollback rehearsed. Rollback: canary the previous signed build/config generation with explicit cache-schema handling. Do not promise capacity numbers before measurement.

## 6. Failure Matrix and Proposed Acceptance Targets

Targets are initial engineering proposals, **not measured guarantees**; calibrate on a declared reference host/dataset in R8. Keep functional safety gates mandatory even if performance targets change.

| Scenario | Required behavior | Deterministic/lab evidence |
| --- | --- | --- |
| DC removed or same name gets new IP | New generation selected, old leases drained | Fake topology event; lab DNS change during traffic |
| One DC resets/hangs/returns busy | Bounded alternate attempt, per-service cooldown | Scripted TCP/LDAP endpoints; p99 and attempt count |
| All DCs down; DNS still reachable | Degraded state; bounded identity-stale policy; auth fails safely | Partition test; no retry storm |
| DNS timeout/SERVFAIL/canceled request | No cached NXDOMAIN; later valid lookup succeeds | Fake DNS clock/server tests |
| Bad password, locked/disabled account | Correct status; no all-DC replay or cached success | Isolated test accounts and lockout counters |
| Expired TGT/keytab rotation/cross-realm referral | Controlled reacquisition; old users drain | Lab TGT/TGS/GSSAPI checks; no secrets in traces |
| Refresh fails on later page or disk write | Checkpoint unchanged; retry completes | Fake LDAP/store errors; restart verification |
| Deletion, membership removal, USN reset | Reconcile identity and indexes; no stale grant | Multi-DC change and restore fixtures |
| Idle clients, partial packets, overload | Deadline/limit enforced; bounded resources | Loopback tests, fuzzing, concurrent admission |
| Invalid reload, partial bind, crash during file update | Keep working generation or explicit recovery | Temp-directory file fault tests; disposable host test |

Proposed starting budgets: foreground lookups <=5 s total, shutdown <=10 s, one primary plus at most one hedge for safe reads, one rediscovery per domain, and new healthy DC adoption <=30 s after an authoritative topology event. Warm-cache p99 target <=10 ms at a specified reference concurrency; set absolute RSS/CPU limits only after sizing the cache dataset. After warmup, run a 24-hour steady-load/churn soak: cache size remains under configured caps and heap/FD/goroutine use shows no continuing leak trend. These budgets must be configurable and tested, not hardcoded assumptions about every AD site.

## 7. LLM Handoff Contract

Use this template for every work unit:

```text
Task: Rn.m, findings Fx/Fy. Status: TODO/PARTIAL.
Goal: one observable behavior from this document.
Scope: named owner files and existing neighboring tests only.
Preserve: wire compatibility, secure failure behavior, unrelated user changes.
First check: smallest failing deterministic regression.
Implementation: one owner/contract; no unrelated cleanup or new service.
Validation: regression + package tests; race/shuffle for shared state;
            compile all callers for interface changes.
Deliverable: change summary, commands/results, unresolved risks,
             update this document's status with evidence.
Stop condition: gate passes; or state the exact blocker and next check.
```

Before each unit, inspect current code rather than treating historical snippets as compilable specifications. Keep a baseline failure ledger; a known failure is not permission to hide new failures. Never deploy, change host files, join a domain, rotate live credentials, or reset tests against real accounts merely to validate a refactor without an explicitly designated lab.

## 8. Consolidation of Earlier Reports

Historical bodies are retained to preserve provenance, including the two pre-existing untracked drafts. Their headers point here. No old "complete" label means the resilience milestone is complete, and old duration/coverage forecasts are not measurements of the current repository.

| Historical source | Reconciled disposition |
| --- | --- |
| [Architecture assessment](ARCHITECTURE_ASSESSMENT.md), [summary](REFACTORING_SUMMARY.md), [roadmap](REFACTORING_ROADMAP.md), [index](REFACTORING_INDEX.md), [completion report](REFACTORING_COMPLETE.md) | Retain modular ownership, DI, and incremental migration goals. Package extractions exist; replace old LOC/test counts and 50%/70% productivity promises with section 3. `REFACTORING_COMPLETE` described documentation delivery, not proven daemon resilience. R1-R8 own remaining work. |
| [DNS extraction guide](PHASE_1_DNS_EXTRACTION.md), [checklist](PHASE_1_CHECKLIST.md), [DNS completion](PHASE_1_COMPLETE.md) | Extraction delivered. Proposed 95% coverage was not achieved; current DNS result is 41.9%. TTL semantics, cancellation, limits, and error tests move to R2/R4. |
| [Kerberos extraction](PHASE_2_COMPLETE.md), [integration](PHASE_2_INTEGRATION_COMPLETE.md) | Components/injection exist; current coverage is 16.9%, not a carried-forward 34.1%. Fork migration R0; client lifecycle and public state access R5. |
| [LDAP integration](PHASE_3_INTEGRATION_COMPLETE.md) | Partial abstraction delivered; its own next steps list stubs still present. Production transport/query tests and ownership converge in R2/R7, not a second extraction. |
| [Handler refactor](PHASE_4_REFACTORING_COMPLETE.md) | Lookup bridges delivered; 40/40 passing tests was a pass ratio, not 100% statement coverage. Domain-first reads and explicit auth remain distinct. R7 owns the rest. |
| [Test infrastructure](PHASE_5_TESTING_INFRASTRUCTURE_COMPLETE.md), [handler tests](PHASE_6_HANDLER_TESTS_COMPLETE.md), [all phases complete](PHASE_6_AND_PROJECT_COMPLETE.md) | Reuse mocks/builders/protocol tests. Completion of those additions did not establish fault tolerance or full coverage. R1 stabilizes gates; R8 qualifies runtime behavior. |
| [Analysis draft](REFACTORING_ANALYSIS.md), [plan draft](REFACTORING_PLAN.md) | Retain dispatch consolidation, typed errors, small response encoders, verified offsets, contextual logs, and backend clarity. Supersede the proposed 7-10 day/62-hour schedule. Reject universal not-found responses, guessed constants, package cycles, and a bulk 50-handler rewrite. Existing compatibility tests contradict claims that none exist. R3/R7 implement the useful parts incrementally. |
| [Domain TODO](pkg/domain/REFACTORING_TODO.md) | Domain/state/index/scanner work is partly delivered. Replace its monotonic runtime-health proposal with reversible health; reuse existing AD types. Carry auth, LDAP pool, metadata freshness, enumeration/machine-check and wbinfo parity work into R1/R3/R4/R7. |
| [DNS/DC-router TODO](pkg/dns/TODO_DCROUTER_INTEGRATION.md), [DNS optimization strategy](DNS_OPTIMIZATION_STRATEGY.md) | One topology owner and bootstrap fallback remain goals. Existing tier/router integration tests already cover some proposals. Reconcile their conflicting "flatten everything" vs site-first policies: select healthy site-preferred candidates, preserve DNS authority and SRV priority/weight, bounded fallback; do not assume any trusted-domain DNS server answers every zone. R3/R4. |
| [Logging implementation summary](IMPLEMENTATION_SUMMARY.md) | Logging extraction exists; keep operational documentation as reference. Structured context, secret redaction, bounded retention, and runtime metrics remain R1/R8 work. |

### Deferred product expansion, not prerequisite refactoring

The domain TODO also proposes ten new services: GSS-Proxy replacement, SSSD socket compatibility, queued mail relay, sudo policy management, NTP/time integration, host alignment checks, TLS certificate auto-enrollment, systemd mount management, an SSH fallback server, and an authenticated HTTP reverse proxy. Preserve these as a **deferred product backlog**, outside R0-R8. Each needs a separate protocol/security assessment and explicit scope approval after the core daemon is qualified.

Do not carry unverified protocol examples from those drafts into implementation: for example, GSS-Proxy wire compatibility is not established by a JSON-RPC facade, and AD CS/PDC-discovery details require authoritative specifications. Prefer integrating existing chrony, SSH, certificate, and policy tooling to growing new privileged services inside the identity daemon.

## 9. Current Completion Ledger

- **DONE:** source review, measured offline baseline, historical report reconciliation, canonical fork imports/API adaptation, module tidy, keytab regressions, command builds, diagnostic source visibility, build requirement documentation; **R1.1 secure authentication/recording, R1.2 reproducible offline gates, R2.1 bounded listener lifecycle and R2.2 contextual LDAP/Kerberos budgets**, verified 2026-10-06.
- **PARTIAL:** R0 migration; designated read-only home-realm qualification passes, while final verified cross-realm TLS is blocked by expired foreign certificates and mutation/parity/lifetime tests remain pending.
- **DONE:** R3.1 controlled LDAP reads/recovery, R3.2 shared per-service health/coalesced discovery and R3.3 reversible readiness/topology reconciliation, clean-export verified 2026-10-06.
- **DONE:** R4.1 wire DNS semantics/capacity, R4.2 durable invocation-aware paging and R4.3 bounded coherent freshness/persistence, clean-export verified 2026-10-06.
- **IMPLEMENTED:** R5.1 bounded generation-fenced leased Kerberos clients and R5.2 supported metadata/single validated GSSAPI adapter. Offline qualification passes; the full R0.3/R5 live promotion gate remains partial for the explicit reasons above.
- **IMPLEMENTED:** R6.1 validated leased multi-protocol generations and R6.2 explicit durable host ownership/recovery. Offline gates qualify implementation; designated-host/live reload and platform activation remain external qualification gates.
- **TODO:** R7-R8 and the remaining separate R0.3 lab gate. Offline implementation completion does not establish all live interoperability or production capacity.
- **Active phase:** R8 PARTIAL. Finish the declared capacity/lab/soak/deployment/provenance gates in R8_QUALIFICATION.md before marking it complete. R7's external parity limits and R0.3/R5/R6 certificate/platform limits remain independent; do not implicitly authorize AD mutations or host changes.
