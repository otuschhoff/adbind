# adbind refactoring review and plan

Reviewed source: `42488e7f248002e57246e5e504f31abef2d2b18f` (2026-11-30).
This is the single active refactoring backlog for the daemon and AD SDK.
It records recommendations, not implementation or rollout approval.

**Start with two independent changes:** characterize Linux and Windows
generation transitions before extracting a small application-owned lifecycle
helper; and centralize real AD schema vocabulary in the SDK without making
daemon policy part of that API. The largest measured allocation target is the
cold identity rebuild; optimize it separately from package moves.

## As-built structure and decisions

| Area | Current state and owner |
|---|---|
| Daemon | Linux owns systemd activation, signals and Unix query services. Windows owns SCM, foreground service, named-pipe authorization and native resource lifetimes. Both already use instance-owned logging and other shared application components. |
| AD SDK | Separate module: discovery/routing, Kerberos, protected LDAP, typed directory reads, AD-aware DNS, facade and bounded opt-in mutation. The daemon checkout requires `ad v0.10.0` and uses `replace => ./ad` to test checkout source; this is not distribution evidence. |
| Identity and query stack | Provisioned POSIX identity, generation-fenced candidates, persistent cache and wire adapters are application policy. Query protocols share semantics, not necessarily framing, authentication or enumeration. |
| Delivery | Offline archive/dependency closure (R20), SPN error classification (R19), generation retirement (R17/R18), and legacy drain (R15) were completed within their documented scope. Lint batches through 64 left zero scoped root Linux/Windows amd64 reports excluding local module replacement reports; the final batches include accepted, narrowly scoped exceptions, not removal of native ABI calls. This is not a new whole-repository or release qualification. |

### Phase 2 — Correct identity mapping (F1)

Complete in scope. Use only provisioned `uidNumber`/`gidNumber` in
1..4294967294, with no RID fallback. Reject malformed, duplicate and ambiguous
values. UID uniqueness is among users, GID uniqueness among groups; namespaces
may overlap and users may share a primary GID. Scalar SID-to-UID does not
require a primary GID. Preserve authority, uniqueness, revision and expiry
checks; inventory and authentication are independent of Unix eligibility.

### Phase 9 — Cover critical owners before further extraction (Q7)

Selected contract complete, not whole-owner coverage closure. Preserve strict
metadata, SID and membership reads, paging-control ownership, and one owned
trusted session. Cancellation, protection and closed-session errors must not
become successful empty results. Add characterization where a proposed
extraction is not covered; prioritize legacy and command edges (R7).

### Phase 10 — Establish and enforce capacity ownership (Q8)

Generation-fenced candidate indexes avoid repeated warm identity scans;
retired route health is reclaimed. Candidate accounting is not process heap.
Under continuous writes, refusing an unstable snapshot is correct but does
not meet an availability target.

### R8 / P2: Bounded capacity is not a refresh/read availability guarantee

Measure refresh/rebuild separately from warm reads with matched cardinality,
page sizes, mutation rates, admitted concurrency and completeness checks.
Report validated reads, refusals, recovery and GC separately; don't make stale
or partial reads look successful to meet a latency target.

### R4 / P2: The broader lint backlog needs contract-based ownership

Preserve the exact configured-lint inventory and narrow exception rationale.
Keep historical expanded analyzer/NilAway policy results separate from the
configured root reports; rerun the actual intended gate on the exact source
before claiming broader closure.

## Prioritized findings and remediations

| Priority / finding | Evidence | Suggested remediation and exit check |
|---|---|---|
| P1: Linux/Windows composition duplicates lifecycle policy (R5) | `cmd/adbind/run_nonwindows.go` handles source checks, reload and shutdown; `runtime_nonwindows.go` owns startup rollback and listener/engine lifetime. Windows `cmd/adbind/main_windows.go` constructs command/service plans, while `pkg/windowsservice/runtime.go` and `generation.go` own the factory and transitions. | First write a shared characterization matrix, then extract **one** common transition or rollback primitive into root `internal/` (not the AD SDK). Start with prepare/validate/publish/retire ordering and error ownership, not a universal engine. Verify failed startup, failed reload leaving the active generation intact, stop during start, late completion, repeated close, readiness and old-generation drain. |
| P1: AD read contracts are duplicated across application paths | `pkg/windowsjoin/remote.go`, `pkg/sspimachine/directory.go` and `ad/directory/read.go` have overlapping RootDSE/computer read attributes; ordinary and raced facade reads in `ad/adclient/client.go` and `race.go` both consume `defaultNamingContext`. | Start with typed RootDSE decoding and a machine-account read projection with GUID/SID and single-valued fields. Compare missing/duplicate/invalid cases and protect connection identity. Adapt the daemon to the published SDK incrementally. Keep host ownership, join transactions, rollback, registry/keytab writes and privilege decisions in the daemon. |
| P1: Cold identity rebuild dominates measured allocation | `pkg/domain/identity_candidates_test.go` shows allocation scaling; sampled profiles implicate DN parsing, JSON and page/index construction. | Profile one stage at a time; normalize a validated DN once per record per rebuild, then test a narrow typed scan/projection that avoids materializing full LDAP entries when not needed. Keep revision fencing, uniqueness/ambiguity and complete-page checks. See allocation plan below. |
| P2: Some daemon callers still repeat AD schema strings | RP2 centralized the RootDSE names in `ad/schema`; RP9 adds the canonical `sAMAccountName`, `objectSid`, `objectGUID`, and `userAccountControl` names in the same package. Daemon account-name literals remain unchanged. | Prefer typed selectors and projections. Adopt the account constants in daemon callers only after a separately authorized SDK release. Preserve LDAP escaping, observable projection order, and exact binary fields. Do not globalize projections or allowlists just because their lists overlap. |
| P2: Limits need semantic owners, not a common constants package | `pkg/config/identity_queries.go` and `query_infopipe.go` set query limits/reservations; `pkg/windowsservice/protocol.go` owns `MaxControlBytes`; `cmd/adbind/runtime_nonwindows.go` has profiler bounds. | Keep wire IDs/OIDs with the protocol that defines them; use an existing dependency constant when it has identical meaning. Keep application defaults with config, query budget formulas with their admission owner, and ABI values with the build-tagged binding. Never unify equal numbers for different budgets. For confirmed duplicates, add a boundary test and remove the second default source. |
| P2: Other SDK follow-ups need separate reproductions | Historical R12 (software credential budgets) and R13 (mapped-unspecified endpoint rejection) are tracked in the reviewed plan; R14 (site discovery cancellation) and compatibility-only R16 were recorded complete. | Reproduce R12/R13 on the chosen exact SDK version before changing it: independent waiter budgets; invalid normalized endpoints produce zero dials. Do not combine with package extraction. |
| P2: Diagnostics and edge coverage (R11/R7) | R11 already closed several exact paths: diagnostic preflight, KDC/LDAP SRV cancellation, protected LDAP dial/bind, Kerberos signals and ticket transport, final report checking on both Kerberos commands and the DNS diagnostic lifecycle. Coverage receipts are path-specific. | Do not redo closed paths or infer full command coverage. Reproduce remaining failures on current source, then add offline tests for cancellation, failed output and cleanup for the individual entrypoint. |

### Shared daemon code vs platform adapters

Share only policy whose two clients agree: transitions, startup cleanup order
where identical, and reporting state without applying OS-specific meanings.
Keep Linux activation descriptors, readiness notification, signals and peer
credentials separate from SCM checkpoints, pipe caller authorization,
thread-affine Windows calls and native handle close. Keep Winbind, SSSD,
nslcd, userdb and InfoPipe wire contracts with their protocol owners.
Do not extend Windows service-control framing to Linux without a real consumer.
Use constructors and consumer-side interfaces before adding a new package;
avoid hidden globals, an all-purpose supervisor and generic `constants`.

## AD SDK boundaries and consumer status

Published mutation prerequisite: `ad/v0.9.0` at
`d5e9d1520778fe610dba664516a0b79f951df3b9`. The prior review records offline
opsctl Phase 6a membership migration and qualification in that consumer's
repository. This review did not rerun it or verify live rollout. DNS and user
creation migrations are not implied. See the
[public SDK guide at the reviewed revision](https://github.com/otuschhoff/adbind/blob/42488e7f248002e57246e5e504f31abef2d2b18f/ad/README.md).

**Good candidates:** canonical AD schema vocabulary, validated selectors and
AD-native result decoding, optionally narrow reusable machine reads; migrate
overlapping discovery/routing or protected-read wrappers only after proving
their endpoint, generation, error and cancellation contracts match.
Prefer expanding `directory` or its leaf packages over enlarging the facade.
**Keep in the application:** service supervision, listener/peer authorization,
POSIX eligibility, namespace policy, durable/persistent cache, DNS proxy answer
caching, and platform enrollment/credential-store provisioning. A shared
daemon implementation is not an AD client library.

### AD-aware DNS track

D0–D5 are complete within their explicit-server, topology, facade, compatibility
and replacement-free offline qualification scopes. The SDK qualifies/routes to
AD DNS servers, refreshes on demand and provides typed queries and host/SRV
lookups without answer caching. Daemon DNS forwarding/cache behavior and its
configuration remain application-owned. Keep topology ownership, query bounds
and incomplete/negative answer semantics separate from proxy policy.

### Mutation guardrails

Keep explicit enablement, pinned facade endpoint and broker, nonpooled bounded
add/modify/delete, owned exact binary inputs and critical controls, and finite
deadline/revocation drain. Track physical transmission below TLS/GSS, join
pending writes before classification, and preserve known replies and typed
endpoint/socket causes. Outcomes remain not-sent, confirmed applied, confirmed
rejected and possibly applied; zero plaintext written is not proof of no send.
No hidden credentials, referrals, automatic replay, post-dispatch failover,
dual/shadow writes or use of private APIs or local replaces for consumer delivery.

## Linux query contracts and qualification

The [support catalog](LINUX_QUERY_SUPPORT.json) records supported profiles;
the [deployment guide](DEPLOYMENT_GUIDE.md) owns configuration, prerequisites
and rollback. The
[protocol command reference](https://github.com/otuschhoff/adbind/blob/42488e7f248002e57246e5e504f31abef2d2b18f/PROTOCOL_COMMANDS.md)
and pinned historical query design hold detailed wire/source contracts. This review does not
expand support. Preserve peer authorization before dispatch, bind vs activation
ownership, fail-closed lookup and per-endpoint and aggregate reservations.
Legacy Winbind remains the compatibility exception for parent creation
(`0755` subject to umask; default socket mode `0666`).

| Track | Retain / qualify independently |
|---|---|
| LQ02/03 | Lifecycle, activated descriptor provenance, native client ABI and complete response behavior. Offline fixtures do not certify every distribution, ABI or installed client. |
| LQ06.2–.9 | Services/hosts/networks, automount, SSH keys, sudo, InfoPipe, subids, certificate mappings, WINS/NetBIOS: use the per-profile schema, peer policy and source constraints. No fallback that invents identities, certificate associations, or provider data. |
| LQ07 | NSCD deferred pending complete host NSS aggregation; nslcd is query-only; public userdb has its own socket and record projection. |
| LQ08 | Offline capacity and container rehearsal evidence is workload/profile-specific, not native deployment or a production SLO. |

## Heap allocation baseline

The offline `BenchmarkDirectoryListGroups` uses prebuilt LDAP entries with
binary SIDs and measures query construction and mapping, not LDAP I/O or wire
decoding. On Linux amd64 with Go 1.26.11 (`-cpu=1`, eight runs), avoiding
temporary attribute slices, reusing the validated SID for duplicate checks,
and formatting binary SIDs in a bounded stack buffer reduced the 1,000-row
case from 17,024 to 2,024 allocs/op and from 534.1 to 198.1 KiB/op. These are
allocation churn measurements, not retained heap or production latency.
Reproduce with:

```sh
go test ./pkg/ldap -run '^$' -bench '^BenchmarkDirectoryListGroups$' \
  -benchmem -cpu=1 -count=8 -benchtime=150ms
```

The follow-up `BenchmarkLegacyClientEnumerationWire` exercises the unpaged
legacy client over an in-memory pipe with pre-encoded LDAP replies. At 1,000
rows, groups allocated 17.50 MiB and about 329,586 objects per call, and users
allocated 17.42 MiB and about 331,721 objects. BER decoding accounted for
roughly 90% and 87% of sampled allocation bytes, respectively. A separate
24-call group run sampled up to 5 MiB live at GC, not a continuous peak
measurement. The benchmark includes fixture framing and pipe traffic; it
does not cover TLS, paging, or a live directory.

The contiguous group layout trial reduced mapper allocations from 2,024 to
1,025 per 1,000 groups, but only cut wire allocations by 0.30%, with no
statistically significant wire speedup. Holding one result from each batch
retained about 119 KiB per result after GC, versus about 114 B with separate
objects. The production layout remains unchanged. Instead, group enumeration
validates the first row before allocating batch-sized bookkeeping. Rejecting
the first of 1,000 predecoded rows now takes 1.44 KiB rather than 81.35 KiB,
and 6.20 microseconds rather than 41.20. Allocations were unchanged on
successful binary-SID batches; mapping the successful 1,000-row case took
about 0.8% longer.

Keep the existing SID string in full results. A separate projection that
doesn't consume SID text could avoid formatting it, but must still validate
SIDs and detect duplicate identities across binary and canonical text forms.
A getter on the full result would change the field contract and only defer
the allocation for callers that eventually request the string.

```sh
go test ./pkg/ldap -run '^$' -bench '^BenchmarkLegacyClientEnumerationWire$' \
  -benchmem -cpu=1 -count=8 -benchtime=300ms
```

The released `asn1-ber` v1.5.8 did not measurably change wire allocations
or time compared with the pinned pseudo-version. An isolated prototype on
v1.5.8 replaced the growable read buffer only for primitive values of
1–128 bytes. It read into an exact-sized buffer, kept short-read and
I/O-error handling, and left the incremental path for longer values alone.
With the same 1,000-row fixture, eight runs at `-cpu=1 -benchtime=250ms`
on Linux amd64 (Go 1.26.11, QEMU Virtual CPU 2.5+) measured:

| Wire fixture | Allocated bytes | Allocations | Time |
|---|---:|---:|---:|
| Groups | 17.50 → 11.01 MiB/op (−37.07%) | −3.95% | 36.16 → 29.80 ms/op |
| Users | 17.42 → 10.92 MiB/op (−37.34%) | −3.93% | 37.18 → 29.94 ms/op |

The prototype passed the BER library and focused LDAP race suites, but
is not part of the build. Take the optimization upstream rather than
forking the decoder. Before adopting a released change, qualify the
small-value boundary, fragmented reads, end-of-stream and I/O errors, and
unchanged large-value handling across the daemon and SDK consumers.

Linux amd64, Go 1.26.11, QEMU Virtual CPU 2.5+, `-cpu=1`, five runs,
`-benchtime=250ms -benchmem`, no integration flags. Ranges below are observed
runs; no before/after improvement is claimed. `allocs/op` counts heap
allocations and `B/op` is cumulative allocated bytes per measured operation,
not peak or live heap, RSS, or native Windows memory.

| Benchmark / operation | B/op | allocs/op |
|---|---:|---:|
| `IdentityCandidateRetention/1000`, invalidate and rebuild + lookup | 2,392,920–2,392,924 | 51,912 |
| `IdentityCandidateRetention/10000`, same | 22,466,890–22,466,896 | 516,649–516,650 |
| `IdentityCandidateRetention/100000`, same | 213,972,112–213,972,192 | 5,163,416 |
| `LargeGroupSerialization/100`, serialize prebuilt response | 6,144 | 1 |
| `LargeGroupSerialization/10000`, serialize prebuilt response | 155,648 | 1 |
| `StoreLookup/warm` / `missing` / `cold_decode` | 1,456 / 656 / 1,489–1,490 | 43 / 19 / 46 |
| `MemoryCache_Get` / `MemoryHostCache_Get`, isolated hits | 0 / 0 | 0 / 0 |
| SDK `HealthChurn`, router creation and **2,048** endpoint/attempt lifecycles per op | 573,068–573,069 | 7,945 |

Candidate index accounting was 472,626 / 4,709,376 / 47,076,876 bytes for
502 / 5,002 / 50,002 indexed records, respectively. This is the index's budget
estimate, not measured retained heap. Health churn finished with zero retained
health entries; that says nothing about total churn or steady-state bytes.

The sampled 10K rebuild profile (`-benchtime=12x`) attributed about 33% of
allocation objects cumulatively to LDAP DN parsing. JSON object decoding was
about 32% cumulative; indexing and `cacheScan.readPage` also contributed
about 18% and 9% of allocated space respectively (flat). The profile includes
fixture setup and reflects sampled attribution, not exact per-operation splits.

1. **Identity rebuild first:** benchmark scan/decode, normalization and index
   construction separately. Try reusing one normalized DN within the snapshot
   build and capacity hints bounded by actual page/candidate limits. Then test
   typed narrow projections instead of repeated JSON/map/entry materialization.
   Gate on byte/count budgets, immutable snapshots, escaped/malformed DNs,
   uniqueness, large groups and rebuild during concurrent revision changes.
2. **Persistent lookup next if frequent:** profile warm, miss and cold separately.
   Try narrower typed decoding and transaction-scoped scratch only where
   ownership is explicit; never return borrowed Bolt data or expose mutable
   shared cache values. Separate decode savings from storage I/O.
3. **Large Winbind replies:** one allocation is still 155,648 B for the
   10K fixture. Prototype an explicit caller-buffer or bounded write path
   rather than pooling large slices by default. Keep byte-for-byte layout,
   preflight response admission, short-write handling and lifetime ownership.
   Measure full encode-and-write separately from serialization.
4. **SDK churn:** add a fixture with precomputed host strings and a long-lived
   router before attributing churn to production routing; the existing fixture
   includes formatting and direct fixture entries. Preserve generation/alias
   retirement. Don't optimize zero-allocation DNS cache hits; measure full
   request encode/copy/upstream paths before tuning the proxy.
5. **Coverage gap:** add matched Linux and native Windows generation
   startup/reload/drain, broker/LDAP warm/cold/paged/raced reads and mixed
   request benchmarks. Capture `alloc_objects`, `alloc_space` and post-GC
   `inuse_space` including overlapping generations; separately record RSS and
   Windows native resources. Compare repeat runs under identical Go/toolchain
   and workloads with `benchstat`. Never drop credential/buffer ownership
   copies or tune GC in place of correcting measured retention.

Reproduce the offline sample:

```sh
GOWORK=off go test ./pkg/protocol ./pkg/dns ./pkg/persist ./pkg/domain \
  -run '^$' \
  -bench '^(BenchmarkLargeGroupSerialization|BenchmarkMemoryCache_Get|BenchmarkMemoryHostCache_Get|BenchmarkStoreLookup|BenchmarkIdentityCandidateRetention|BenchmarkIdentityRebuildStages)$' \
  -benchmem -count=5 -cpu=1 -benchtime=250ms
GOWORK=off go test ./internal/dcroute -run '^$' \
  -bench '^BenchmarkHealthChurn$' -benchmem -count=5 -cpu=1 -benchtime=250ms
```

## Execution order and release gates

### Agent runbook

Execute only the phase ID the maintainer selects. This plan is not authorization
to edit runtime code, publish, deploy, contact production systems or run live AD
tests. Use one reviewable PR per listed unit, and split units further when
needed. Do not mix characterization, structural moves, behavior fixes, or
allocation tuning in the same PR.

1. **Before editing:** confirm a clean committed baseline, exact SHA, Go
   version and target OS/architecture. Use gopls references/call hierarchy in
   both modules and relevant build contexts to list callers, exported symbols
   and expected files. Check string-based consumers (config, tags, templates,
   wire and CLI fixtures) separately. Run the focused baseline checks. If
   tooling or a required fixture is missing, record it; don't silently narrow
   the gate. Present the inventory and get maintainer approval before code
   edits; seek explicit approval for cross-package moves, API changes,
   deletions and changes to uncharacterized paths.
2. **During the phase:** work from the last accepted checkpoint. Use separate
   branches/worktrees only for file- and caller-disjoint work; serialize shared
   callers and workspace-wide rewrites. Preserve observable behavior unless
   the approved unit explicitly changes it. If gates go red, stop and isolate
   or revert only the phase's changes; never overwrite someone else's work,
   weaken assertions, or fix an unrelated baseline failure in this PR.
3. **At handoff:** report phase ID and status (`passed`, `blocked`, or
   `deferred`), baseline/candidate SHA, files and contracts changed, exact
   commands and results, missing evidence, rollback unit and next eligible ID.
   Include before/after numbers for performance units. Wait for maintainer
   review before advancing. A blocked or deferred prerequisite does not
   unlock its dependents.

| Phase | Requires | Review unit / scope |
|---|---|---|
| RP0 | None | Tests and measurements only; establish a baseline for the selected track. |
| RP1 | RP0 lifecycle | Structural; extract one shared daemon lifecycle primitive (R5/R7). |
| RP2 | RP0 schema | Structural; choose one owner for a small AD attribute family. |
| RP3 | RP2 and RP0 directory | SDK-only public read contract; one projection per PR. |
| RP4 | RP3 | Adopt one public SDK read in one daemon caller per PR. |
| RP5 | RP0 identity measurements | Performance; reduce cold identity rebuild allocations (R8). |
| RP6 | RP0 baseline for that workload | Optional, independent performance pilots in persistence, Winbind or route churn. |
| RP7 | RP0 reproduction per finding | One confirmed diagnostics, SDK, coverage, lint or availability issue per PR (R4/R7/R8/R11/R12/R13). |
| RP8 | Accepted phases included in the candidate | Qualify exact artifacts; report offline and external/native status separately (R9/F6). |
| RP9 | RP2 schema ownership; RP0 schema inventory | SDK-only prerequisite: centralize four account attribute names and preserve existing reads. |
| RP10 | RP9 and RP0 directory characterization | Offline-qualified SDK typed machine-account read; no daemon adoption or publication. |

Start with `RP0 lifecycle` and `RP0 schema`. `RP0 identity` can run
independently, but don't collect timing data concurrently with other heavy
jobs. The numbers are identifiers, not a requirement to finish unrelated
tracks before advancing.

### RP0: Characterize the selected track

- **Proxy listeners:** both daemon entry paths use `internal/proxywiring`
  to bind generation-aware DNS, Kerberos, and LDAP callbacks, then start
  the shared `pkg/proxylisteners` service. Profile-specific listener defaults
  are resolved in `pkg/config/proxy.go`. Service and host-integration lifecycle
  remain platform-owned.
- **Lifecycle:** start at `cmd/adbind/run_nonwindows.go`, `runtime_nonwindows.go` and
  `pkg/windowsservice/{runtime,generation}.go`. Record a transition matrix:
  publication/readiness, startup failure, supported reload failure, stop during
  start, late completion, repeated close and retirement. Use deterministic
  barriers and assert event order and cleanup counts. Mark rows without a
  platform equivalent as such; don't add platform behavior to make tests match.
- **Schema/directory:** inventory literal spelling, wire role, caller policy,
  and existing SDK or dependency ownership. For `ad/directory/read.go`,
  `pkg/windowsjoin/remote.go` and `pkg/sspimachine/directory.go`, record
  requested fields, cardinality, ownership, typed errors and operation
  counts with offline fixtures before proposing a shared decoder.
- **Performance:** capture the matching benchmark commands above and repeat on
  the exact baseline. For RP5, isolate scan/decode, normalization and indexing
  enough to tell where savings came from.
- **Backlog:** capture one exact failing fixture or a documented coverage gap.
  No production changes in RP0.
- **Pass:** the selected scope has green characterization of existing
  contracts, a reproducible measurement or a confirmed finding, as applicable.
  Keep an intentionally failing reproducer out of a green baseline commit;
  attach its exact command and observed failure to the handoff.

#### RP0 baseline receipt

Source `d150f5c01c69ff14dc43fd3fa8248677590ffffa`, plus the RP0 test-only
changes; Go 1.26.11, Linux amd64, `GOWORK=off GOPROXY=off`. No production
files, API, manifests, wire contracts or qualification gates changed.

| Transition | Linux evidence (`cmd/adbind`, `pkg/reconfigure`) | Windows evidence (`pkg/windowsservice`, portable fixtures) |
|---|---|---|
| Publication and readiness | `TestLinuxRuntimeOutageReloadAndSessionRetirement`: published generation, listener operation and health recovery are distinct. | `TestReadinessDoesNotTrustReportedReadinessOrRawErrors`: running phase, listener bind and health do not imply the same readiness. |
| Startup failure | `TestLinuxPartialStartupRollsBackOwnedResources`: owned startup resources roll back; a separate persistence test preserves foreign ownership. | `TestLifecycleCancellationFailureAndBoundedDrain`: startup failure and bounded cleanup. |
| Rejected or late reload | `TestFailedReloadPreservesGenerationAndBorrowersDrain`: failed replacement leaves the active generation intact. | `TestGenerationEngineLateReloadRetainsDiagnosticsAndInstanceGuard`: late replacement must not release diagnostics or the instance guard prematurely. |
| Stop during startup / late completion | No SCM-style asynchronous engine-factory handoff. Characterize in-flight configuration work and bounded owner drain rather than requiring identical startup phase names. | `TestRuntimeCanceledStartupClosesLateEngineBeforePlatformRelease`: deterministic halt before factory return, then blocked drain; no `running` publication, exactly one engine close before platform release. |
| Repeated close / retirement | `TestLinuxRuntimeShutdownRetainsOwnershipUntilDisposal`: blocked cleanup retains the lock; once joined, repeat close does not dispose the candidate again and the lock is reacquirable. | `TestGenerationEngineRetainsDiagnosticsUntilFinalDrain` and the late initialization/drain fixture cover retained ownership; do not assume Windows close publication follows the Linux sequence. |

`gopls references` confirmed `run_nonwindows.go` as the Linux engine composition
caller, `runtime.go` as the Windows service engine startup owner and both
ordinary and raced SDK facade reads as RootDSE callers. The matrix supports
reviewing a narrow retirement helper, not combining the readiness policies.

| Directory owner | Observed requests and result contract |
|---|---|
| `ad/directory.RootDSE` | One unpaged base search, size 2, server time limit 0, `(objectClass=*)`, no controls; asks for `defaultNamingContext`, `configurationNamingContext`, `rootDomainNamingContext`, `dnsHostName`, `supportedControl`. Requires one empty-DN entry; the primitive does not require each field. `SingleValue` is separate. Returns owned bytes; search errors (including cancellation) beat partial data. No dial or credentials in the primitive. |
| `pkg/windowsjoin.confirmRoot` | One unpaged base search, size 2, server time limit 5, same filter; requests `defaultNamingContext`, `dnsHostName`. Requires both singular and equal to the selected base and host (case-insensitive), with empty entry DN. Uses the caller's connection; `directorySearch` collapses ambiguous/referral/search failures into its proof error, unlike the SDK. |
| `pkg/sspimachine.verifyDirectory` | On a successful protected bind, root base search followed by one machine subtree search on the same connection; each size 1, server time limit 2, outer 5s budget. Root asks for the same two fields as join. Machine asks for `objectClass`, `objectGUID`, `objectSid`, `sAMAccountName`, `userAccountControl` with critical valueless AD domain-scope control (`1.2.840.113556.1.4.1339`). Wrong root prevents the second search; invalid proof is a transport protection error. |
| `pkg/windowsjoin.parseObject` | Binary GUID/SID and single SAM/UAC also participate in join authority, but join additionally requests revision, KVNO, encryption types and description. Existing binary and ambiguity tests are the oracle. Do not copy join-only checks into SDK transport or treat the SSPI projection as interchangeable. |

The shared literals are AD protocol vocabulary; `directory`, the join
adapter and the SSPI proof currently own different projections. Keep filter
escaping, per-operation bounds, pinned verification, error identity and the
test literals independent of future shared definitions.

The serial five-run allocation suite above was repeated with `-p=1`.
End-to-end at 10K was 22,466,890–22,466,901 B/op and 516,649–516,650
allocs/op; at 100K it was 213,972,176–213,972,192 B/op and 5,163,416
allocs/op. The new stage benchmark uses 5,002 local records from the same
10K mixed-domain fixture. Each operation covers the entire local set:

| `BenchmarkIdentityRebuildStages` | B/op | allocs/op |
|---|---:|---:|
| `scan_decode` (paged cache scan, decode and cache-owner validation) | 14,686,832–14,686,837 | 365,927 |
| `domain_from_dn` (extra domain check on already-decoded records) | 2,040,816–2,040,817 | 115,046 |
| `index_records` (fresh index, including key normalization) | 5,722,232–5,722,235 | 35,158 |

The stages are localization probes, not additive shares or live-heap
measurements. The extra domain check was a measurable RP5 candidate only if
the change preserved malformed-DN and cross-domain refusal. The sampled
persist, Winbind, DNS-hit and route counts stayed within the rounded prior
baseline. See the RP6 receipt for the subsequent Winbind result.

| Deferred finding | RP0 disposition |
|---|---|
| R4 | Configured scoped gate and expanded analyzer policy are different. No new expansion was attempted; establish an expanded exact-source inventory before proposing a policy change. |
| R7/R11 | The offline certificate CLI fixture passed a relative state path and failed with `instance directory must be a clean absolute path`; see the RP7 receipt for the fix. `go test -short -run '^TestLinuxSSSDOnlyMixedAndPendingEndpoints$' ./cmd/adbind`: both enumeration variants reported zero leases/bytes at the assertion. Keep this separate; do not weaken accounting checks. |
| R8 | The bounded fixture checks fencing; `TestIdentityAvailabilityEnvelope` is opt-in. Repeat the controlled continuous-write/refresh campaign before setting availability or recovery targets. This phase did not run the large availability envelope. |
| R12 | `TestSoftwareProfileBudgetThroughASAndTGS` and `TestReadProfileLongBudgetReallyExceedsLegacyFiveSeconds` cover selected long operations on current source. A matched independent short/long acquisition waiter case is still a follow-up; do not reassert a universal hard ceiling. |
| R13 | Current `validateAddresses` unmaps before checking unspecified/multicast. `TestPinnedInvalidAddressesRejectedBeforeDial` covers both explicit input and resolver results with dial/admission counts. Do not reopen this pinned-path defect without a different reproduced path. |

Focused lifecycle and directory race checks passed eight repetitions.
The full SDK short suite, scoped vet and configured new-diff lint,
Windows amd64 test compilation and release-package tests passed. The broader
root package run is not green: besides the pre-existing
CLI/SSSD results above, seven `pkg/reconfigure` cases initially failed
trusted-parent checks with group-writable fixture directories on both
candidate and baseline; the full package passed after setting `umask 077`.
Native Windows/SCM/SSPI, live AD and external release gates were not run.
Rollback is a single revert of this test/evidence commit. Next eligible
units are RP1, RP2 and RP5 after maintainer review and a green focused
baseline for the exact path selected; no later phase is approved here.

### RP1: Extract one daemon lifecycle primitive

Select one common operation from the matrix (for example, retirement
bookkeeping). Start with `cmd/adbind` and `pkg/windowsservice`; reuse an
existing root owner if it fits, otherwise use a small root `internal/` helper.
Move only the proven common state transition. Leave OS I/O, readiness
publication, context/deadline policy and resource close order at the adapters.
Do not add an SDK dependency or a generic supervisor.

**Pass:** both adapters use the helper, one duplicated responsibility is
removed, and the same matrix and race checks pass with identical state and
cleanup outcomes. If the ordering or ownership doesn't match, stop and
document why rather than introducing a policy flag to hide the difference.

#### RP1 implementation receipt

The Linux engine and Windows managed-generation engine now use the root
internal `shutdown.Drain` for one-time cancellation, asynchronous cleanup
and completion publication. Each caller still waits with its own deadline.
The helper distinguishes a completed cleanup error from an interrupted wait
so the adapters retain their existing error messages and timeout effects.
Linux still passes the first caller's context where it previously did;
Windows still drains without that caller's cancellation. Resource order,
readiness, diagnostics and the Windows service wrapper stay adapter-owned.

The focused RP0 lifecycle matrix and the new shared-drain test exercise
pre-canceled startup of cleanup, independent wait deadlines, retained
ownership, late completion and repeat joins. The unrelated Linux certificate
CLI and SSSD fixture failures recorded in RP0 remain separate. Windows
portable fixtures run on Linux; the Windows build is compile-only.
Revert this commit to restore separate shutdown bookkeeping.

### RP2–RP4: Centralize vocabulary, then adopt SDK reads

- **RP2:** begin with the RootDSE attribute family. Prefer an existing owner
  in `ad/directory`; use a dependency-light schema leaf only if independent
  callers need raw names. Replace only references with proven equal meaning.
  **Pass:** no changed wire spelling, request projection, allowlist, limit or
  test oracle. Record which duplicates were removed and which intentionally
  remain. New exports require explicit API approval.
- **RP3:** implement and document one small SDK projection at a time:
  RootDSE first; machine-account metadata is a separate follow-up. Keep
  callers on the old path during SDK qualification. **Pass:** fixture checks
  cover missing/duplicate values, GUID/SID binary ownership where applicable,
  typed errors and cancellation, and no new reads, dials or credential
  acquisition. Record the exported API delta and test an independent consumer.
- **RP4:** migrate one read-only daemon adapter at a time. Preserve its query
  projection, endpoint identity, credentials and error meaning. If consumers
  need a release, stop for authorization and qualify the immutable public
  version from a fresh module cache (`GOWORK=off`, no `replace`, no private
  imports); a source-tree build or candidate archive is not publication proof.
  **Pass:** old/new fixtures agree, operation counts are unchanged, and the
  adapter's old decoder is removed only after parity and deletion approval.
  Roll back by reverting the adapter and dependency change, not by retagging.
  Do not migrate mutations, DNS forwarding, enrollment or opsctl in this track.

#### RP2 implementation receipt

[The SDK schema package](ad/schema/rootdse.go) owns five exact LDAP wire names:
`defaultNamingContext`, `configurationNamingContext`, `rootDomainNamingContext`,
`dnsHostName`, and `supportedControl`. The approved additive API is five
untyped string constants. The package imports nothing: Windows join and SSPI,
like the other raw LDAP callers, need the names without depending on the SDK
directory reader or adopting its request policy.

The SDK RootDSE projection and both AD facade paths now share these names with
daemon consumers in enrollment and reconfiguration, domain metadata, refresh,
proxy writable-DC probing, site queries, and SSPI verification. This removes
the private refresh spelling alias and all repeated exact literals in those
read paths. The two refresh fixtures that used the alias now supply the same
literal independently. Existing wire-test expectations remain unchanged.

Intentional exceptions: the local LDAP proxy's synthesized advertisement
(`supportedControl` and its lowercase lookup key) stays with the server; it
describes local capabilities, not a read from an upstream DC. `dNSHostName`
on directory objects and the normalized `dnshostname` record key are not
RootDSE vocabulary. Other attribute families stay local. No request
projection, ordering, limit, filter, allowlist, dial, or validation changed;
the proxy writable-DC probe's existing two-second server limit is now named
locally to satisfy diff lint, not shared with another read policy.

The focused pre-change suite passed. Post-change verification included the
full SDK short suite, two race runs of the SDK directory and AD facade
suites and affected daemon packages, affected root short suites (including
release-package tests), SDK and scoped root vet, and Linux and Windows amd64
builds. Configured Linux and Windows new-diff lint found no remaining scoped
issues. Windows test binaries compiled but were not executed. The root
short run excluded the two known failing groups recorded in RP0. A source
comparison after expanding the constants confirmed the same arguments and
literal values as the baseline.

Revert the RP2 commit to restore local spellings. No release, live AD
check, native Windows qualification, or RP3/RP4 read adoption was performed.

#### RP3 RootDSE implementation receipt

Baseline: `db1e33c3dcae6f2c7372e7b5ac8de7fbff004670`, Go 1.26.11,
Linux amd64. The approved additive SDK surface is
[`RootDSEMetadata`, `DecodeRootDSE`, and `ReadRootDSE`](ad/directory/rootdse.go).
The decoder requires a default naming context, allows the other projected
attributes to be absent, and rejects malformed, ambiguous, or incomplete
projected values without returning partial results. The reader sends one
search through the supplied owner, preserves search causes, and refuses a
success after observing cancellation. Neither helper establishes server
identity or domain authority. The raw helper shares only request construction;
ordinary and raced SDK callers, Windows join, and SSPI remain on their old paths.

The public fixtures check exact request shape and call counts, rejection and
cancellation, and ownership after mutating source bytes and a returned slice.
On the existing protected TLS fixture, adding the typed read adds exactly one
LDAP search and no new connection. RootDSE has no GUID/SID fields; binary
identity projection is a separate machine-account follow-up.

Offline checks: `go -C ad test -short ./...`, `go -C ad test -short -race ./...`,
eight shuffled focused RootDSE race runs, SDK vet, Linux/Windows amd64 SDK
builds, Windows directory test compilation, and configured diff lint passed.
The [archive gate](ad/README.md#offline-candidate-archives-and-release-checklist)
(`make sdk-archive-check`) passed, including the public fixtures run in a
separate module with an ordinary SDK requirement, no replacement, and an
empty cache populated from the private candidate proxy.
The root `librarycontract` short run reproduced
`TestDNSCompatibleExportedSurface` on both build contexts at the clean
baseline (missing expected site refresh declaration); it passed with that one
test excluded. The Windows join, SSPI, and release-package short suites passed.

Rollback: revert this commit. No daemon adopter, live AD test, native Windows
execution, or public SDK release was part of this unit. RP4 still requires
adapter-specific parity and separate authorization if publication is needed.

#### RP4 SSPI RootDSE adoption receipt

The operator authorized publishing the qualified RP3 commit and migrating
only the [SSPI adapter](pkg/sspimachine/directory.go). The annotated
`ad/v0.10.0` tag (`47157da603df103f8e4818df675ef3bee8d37b98`) was pushed
and verified at `5bf17f6254cc553810904c8cd938b969253b8b70`. Fresh module
retrieval required authenticated Git access to the private repository; the
anonymous Go proxy returned 404. The retrieved module and manifest sums were
`h1:dAqXOjfBZyS/lsoxBKiDpwUvifsXIF05FGeBWS2/LAY=` and
`h1:tVS2wapcIFFFBB52TuqEDywK+uF1hga1WgAUTWbsmpI=`, respectively.

The adapter passes the two exact-name attributes and the original entry DN
from its existing search to `directory.DecodeRootDSE`. It does not call
`ReadRootDSE`, whose projection and limits differ. The adapter still owns
the socket, search and cancellation policy, the 2048-byte naming-context
limit, endpoint/domain comparison, and subsequent machine-account proof.
Optioned siblings and unsolicited attributes do not enter the proof.
Missing or malformed identity evidence remains a `ProtectionError` for
the pinned DC; decoder failures now carry the SDK's typed cause when
available. Search failures retain their existing handling.

Identical protected fixtures passed eight shuffled race runs on both old
and new paths. They check one dial, the exact RootDSE projection and limits,
and the unchanged critical domain-scope control on the subsequent machine
search. They cover equivalent DN and host spelling, the 2048/2049-byte
boundary, wrong or ambiguous identity, and socket retirement without a
machine search on RootDSE rejection. The successful cases exercise both
TLS and GSS sealing with a synthetic provider.

The root manifest pins `v0.10.0` and retains the existing checkout-only
replacement for offline monorepo CI. In a separate checkout with that
replacement removed, `GOWORK=off`, and the freshly downloaded module,
`go mod verify` and module resolution confirmed `v0.10.0` with no replacement.
Independent public API fixtures, adapter race tests, Linux and Windows amd64
daemon builds, and Windows adapter test compilation passed. The verified sums
are recorded here because checkout `go mod tidy` does not retain sums for the
locally replaced module. Scoped vet, Linux/Windows diff lint, release-package
tests, and the library contract tests excluding the existing DNS surface
failure passed. The broader short suite remained red: failures in
`cmd/krbdiag`, `pkg/automount`, `pkg/config`, `pkg/hostconfig`, `pkg/ldapcert`,
`pkg/ldapclient`, and `pkg/logging` reproduced on the pre-adoption baseline.

Rollback: revert the adapter/dependency commit; do not move the tag. No
branch was pushed, and no deployment, native Windows execution, live AD
testing, or change to enrollment, DNS, mutation, or opsctl was performed.

### RP5–RP6: Deliver measured allocation reductions

- **RP5:** start in `pkg/domain` with one profile-supported change, such as
  reusing a validated normalized DN within one rebuild. A narrower persistent
  scan/projection is a later PR, not part of the pilot. Preserve corrupt/partial
  page handling, generation fencing, cancellation, ambiguity and immutable
  snapshots. Do not change the durable format in this phase.
- **RP6:** pick just one workload, and only if its profile warrants it:
  persistent lookup (`pkg/persist`: warm/miss/cold separately), Winbind replies
  (`pkg/protocol`: identical frames, bounded admission and short-write tests),
  or SDK route churn (`ad/internal/route`: isolate fixture formatting and
  preserve stale-generation retirement). Do not pool large buffers or relax
  ownership to make a microbenchmark pass. Leave zero-allocation DNS cache
  hits alone; measure full requests before proposing a separate DNS change.
- **Pass for each:** agree on the target metric and allowed regressions
  before implementation. Compare matched repeated runs with `benchstat`:
  reduce B/op or allocs/op as specified (bytes for Winbind; both reported for
  all), without material latency, retained-heap or untargeted allocation
  regressions. Use matched post-GC profiles when retention could change.
  Keep correctness and boundary tests green. If the improvement is not
  repeatable, do not land the optimization as a win.

#### RP5 identity rebuild receipt

Baseline: `5cd9eecfd1f8da6dad3a130215f01bce920ddabe`. The 10K memory profile
attributed 15.19% of sampled allocation objects to the duplicate daemon-side
DN domain check. The cache scan now reuses the domain derived while checking
the persisted key instead of parsing each normal DN a second time. Prefix
selection is not authorization: exact domain membership still gates callbacks,
and corruption under the prefix still aborts the scan. The uncommon raw DN
that differs from its trimmed key input retains the raw-DN check. No key
format, page size, JSON projection, cache accounting, or generation fence
changed.

The approved gate was at least 10% fewer allocations at each size, lower
B/op, at most 5% regression in median time or retained bytes, and unchanged
index accounting. Matched serial runs (Go 1.26.11, Linux amd64, QEMU Virtual
CPU version 2.5+, `-cpu 1`, eight samples per side) passed:

| Mixed-domain fixture | allocs/op | Allocated bytes/op | Median rebuild time | Post-GC snapshot heap |
|---|---:|---:|---:|---:|
| 10K rows | 516.6K → 401.6K (-22.27%) | 21.43 → 19.48 MiB (-9.08%) | 125.0 → 114.8 ms (-8.14%) | 3.026 MiB, unchanged at reported precision |
| 100K rows | 5.163M → 4.013M (-22.27%) | 204.1 → 184.6 MiB (-9.53%) | 1.359 → 1.220 s (-10.28%) | 27.39 MiB, unchanged at reported precision |

`benchstat` reported `p=0.000` for the rebuild changes and no significant
retained-heap or stage-benchmark changes. `indexed-records` stayed at 5,002
and 50,002, and `index-bytes` at 4,709,376 and 47,076,876. Reproduce in
separate checkouts with the same benchmark source, then compare the outputs:

```sh
go test -run '^$' -bench '^BenchmarkIdentityCandidateRetention/(10000|100000)$|^BenchmarkIdentityRebuildStages$' \
  -benchmem -count 8 -benchtime 300ms -cpu 1 ./pkg/domain
go test -run '^$' -bench '^BenchmarkIdentitySnapshotLiveHeap$' \
  -count 8 -benchtime 1x -cpu 1 ./pkg/domain
```

Fixtures cover escaped/case-folded DNs, prefix-only neighbors, trim-sensitive
legacy records, and a corrupt later row refusing to publish a partial index
until repaired. Domain, LDAP cache, and persistence short and three shuffled
race runs passed. Vet, Linux/Windows diff lint, daemon builds for both
platforms, Windows test compilation, and portable Windows service tests
passed. The Linux daemon short run excluded the two known RP0 fixture
failures. Windows binaries were not executed; no live AD testing was done.
Rollback is a single revert, without a cache-format migration.

#### RP6 Winbind socket reply receipt

Baseline: `4309fd7dab08059a60610c4fab2e2bdb06989aa1`. The 10K serialization
fixture allocated 155,648 B/op, attributable to the contiguous reply copy.
Ordinary socket replies with at least 32 KiB of extra data now write the
8-byte header, 4,000-byte fixed data and extra data synchronously under one
deadline. Any write failure stops the frame and the connection. The socket
still rejects extra data above 1 MiB before writing; its admission reservation
is unchanged. Debugging and active recording still use one contiguous copy,
as do smaller replies. `Serialize` still returns an owned copy, and both
paths use the same bounded header encoder. The segmented path adds no pool
or connection-owned buffer; only the 8-byte header replaces the full-frame
allocation.

The approved gate was at least 90% lower B/op for the 10K encode-and-write
fixture, no increase in allocation count or retained buffering, at most
5% median slowdown, and wire/size/short-write parity. An initial vectored
prototype added two allocations per reply and was discarded. A first
unpinned sequential run had a noisy 5.98% increase for the 100-member
fixture (`p=0.065`); a longer, CPU-pinned, counterbalanced run passed:

| Members | Allocated bytes/op | allocs/op | Median Unix socket round trip |
|---|---:|---:|---:|
| 0 | 10,516 → 10,516 | 9 → 9 | 29.71 → 29.89 µs |
| 100 | 12,564 → 12,564 | 9 → 9 | 30.74 → 30.72 µs |
| 2,185 (first fixture above threshold) | 47,380 → 6,432 (-86.42%) | 9 → 9 | 46.11 → 42.60 µs (-7.61%) |
| 10,000 | 162,068 → 6,432 (-96.03%) | 9 → 9 | 88.12 → 59.47 µs (-32.51%) |

`benchstat` reported no significant small-reply latency changes and
`p=0.000` for both large fixtures. Measurements use Go 1.26.11 on Linux
amd64, QEMU Virtual CPU 2.5+. The benchmark includes request framing,
dispatch and a real Unix stream consumer, with responses built outside
the timer. It does not measure directory lookup or group construction.
Copy `pkg/server/socket_server_bench_test.go` to the baseline checkout,
compile `go test -c -o "$scratch/<variant>.test" ./pkg/server` on both sides,
then run ten serial samples per binary, alternating which runs first in
each pair. Use the same available CPU for both:

```sh
taskset -c 3 "$scratch/<variant>.test" -test.run '^$' \
  -test.bench '^BenchmarkWinbindSocketReply$' -test.benchmem \
  -test.cpu 1 -test.benchtime 500ms
# Collect each variant's samples in its own file, then:
benchstat "$scratch/baseline.txt" "$scratch/candidate.txt"
```

Fixtures cover exact threshold and limit, limit + 1, binary data, overridden
wire length, ordered replies, deadline failure, partial progress, failed
later segments, redacted recording and admission release. Focused protocol,
server and handler normal/race tests, vet, Linux/Windows diff lint, and
Linux/Windows daemon builds passed. Windows test compilation was compile-only
(`pkg/server` has no Windows test files). Linux daemon short tests passed
with the two previously failing fixture groups excluded. This is not a
full root-suite or native Windows qualification.

Rollback is a single revert; no wire format, configuration, or data
migration is needed.

#### Winbind request-copy follow-up

The legacy socket recorder writes request length and an omitted-payload
marker. Pass the length, including any accepted optional sideband, rather
than cloning the request frame. The decoder still owns its parsed payload;
frame limits, read deadlines and reply serialization are unchanged.

Ten paired `BenchmarkWinbindSocketReply` samples per binary on Linux amd64
(QEMU Virtual CPU 2.5+, Go 1.26.11, one pinned CPU) saved 2,048 B and one heap
allocation per round trip in each of the 0-, 100-, 2,185- and 10,000-member
fixtures. Allocation count fell from 9 to 8, and median round-trip time fell
1.8-2.3% in this local benchmark. This measures allocation churn, not retained
heap or end-to-end directory latency.

DNS memory-cache hits already measured zero allocations. The synthetic LDAP
group listing measured 13 allocations for one row and 2,021 for 1,000 rows.
Keep the independently owned group records and SID strings rather than
pooling them or letting a retained row pin an entire result batch.

#### Winbind framing and small-reply follow-up

The legacy socket decoder now borrows fixed request bytes from its existing
buffered reader and copies decoded fields before probing for sideband.
Native extra data is read into its final bounded frame, without an
intermediate tail buffer. The public parser still returns owned data.

On the ordinary Unix stream socket, small replies use a vectored write with
three descriptors reused per connection. The descriptors are cleared after
every write and do not retain reply payloads. Recording, debug output and
other connection types keep the existing write paths. The public serializer
still returns an owned frame.

Eight paired samples per variant of `BenchmarkWinbindSocketReply`, on one
pinned Linux amd64 CPU with Go 1.26.11, showed:

| Members | Before B/op | After B/op (approx.) | Allocs/op |
|---|---:|---:|---:|
| 0 | 8,468 | 2,320 | 8 to 5 |
| 100 | 10,516 | 2,320 | 8 to 5 |
| 2,185 and 10,000 | 4,384 | 2,328 | 8 to 6 |

Relative to the framing-only variant, reused vectors cut small-reply median
latency by 5.3-5.6%; the 2,185-member control was 1.3% slower and the
10,000-member control had no significant change. Against the starting
baseline, the combined change reduced median small-reply time by 9.5-10.0%
and the 2,185-member fixture by 2.9%; the 10,000-member fixture had no
significant change. Separate writes for small replies were discarded
because they increased median latency by 5.8-16.1%.
These persistent-connection fixtures measure churn, not retained heap or
live directory latency.

#### Winbind cached lookup follow-up

`go test ./pkg/server -run '^$' -bench '^BenchmarkWinbindCachedLookup$' -benchmem`
exercises the production domain handler with a seeded offline LDAP cache over
a Unix socket. It compares a persistent client with a client that dials and
closes once per request. It does not start the domain lifecycle, contact AD,
or measure retained heap or production concurrency.

The persistent-client heap profile put request decoding at about 8% of
allocated bytes and deadline setup below 1% of allocated objects. LDAP DN
parsing accounted for about 43% of allocated objects (cumulative). A point
read now uses the already computed storage key when the stored and requested
DN are identical after trimming. Other spellings still go through normal
key validation; metadata validation and scan behavior are unchanged.

Eight counterbalanced samples on a pinned Linux amd64 QEMU CPU with Go
1.26.11 showed the following reductions versus the same fixture before the
change (benchstat, all `p < 0.001`):

| Lookup | Median time, persistent / one-shot | B/op, persistent / one-shot | Allocs/op, persistent / one-shot |
|---|---:|---:|---:|
| `GETPWNAM` | 5.3% / 4.6% | 6.2% / 5.6% | 14.3% / 14.0% |
| `GETGRGID` | 5.8% / 5.3% | 7.1% / 6.6% | 14.0% / 13.9% |
| `LOOKUPSID` | 4.5% / 2.2% | 4.0% / 3.6% | 10.9% / 10.6% |

Opening and closing a connection added about 5.5 KiB and 21–22 allocations
per lookup in this fixture, including client and server overhead. The
measurements did not justify changing deadline handling, decoder ownership,
or socket buffer lifetimes.

A second pass profiled the same fixture after the point-read optimization.
Reverse identity checks now parse identical DN strings once, while still
rejecting invalid DNs and checking both SIDs. Differently spelled DNs still
use parsed equality. Eight counterbalanced pairs on the same setup measured
5.2–9.7% fewer allocations and 1.4–3.6% fewer allocated bytes across all six
cases. Median latency fell 3.8% for persistent `GETPWNAM` and 3.6%/2.8% for
persistent/one-shot `GETGRGID` (`p < 0.05`); no significant latency change
was detected in the other cases.

### RP7: Close one reproduced backlog item

Open only the selected ID. For R11/R7, show the exact uncovered command or
legacy edge and assert the stage error, drain and output/exit behavior. For
R12, measure short and long waiters independently; for R13, require rejection
of invalid normalized endpoints before any dial. For R4, identify the exact
analyzer configuration and preserve scoped acknowledgments. For R8, report
validated reads, refusals and recovery under controlled refresh/write pressure;
do not turn inconsistent reads into successful results.

**Pass:** capture failing-before/passing-after evidence for a confirmed bug
(or a new coverage/measurement receipt for non-bugs). If stale, record the
source and result instead of changing already-correct code. Split unrelated
policy decisions or broad analyzer expansions into separate reviews.

#### RP7 receipt: R7/R11 Linux certificate CLI fixture

On baseline `cf37b4a11357b9219c647a4c3e8b28bdd8682f88`, the shipped
binary exited 1 during the fixture's intended successful renewal because
the fixture passed `state` as a relative path. The fixture now passes a
clean absolute path under its private temporary directory for renewal and
export. Production path validation did not change.

The same executable fixture asserts that relative state is rejected with
exit 1, the path-validation diagnostic on stderr, no stdout, and no
instance directory created. Incompatible check/export flags also fail
with exit 1 and no stdout. Without a keytab, renewal and export return the
same single public certificate on stdout and its SHA-256 fingerprint on
stderr. After both subprocesses exit, the fixture can acquire and close
the instance lock. The subprocesses are bounded by a test deadline.

```sh
go test -short -count 1 -run '^TestLinuxProtectedLDAPExecutable$/^certificate-cli$' ./cmd/adbind
go test -race -shuffle=on -count 5 -run '^TestLinuxProtectedLDAPExecutable$/^certificate-cli$' ./cmd/adbind
```

The exact subtest failed before and passed after the fixture change; all
five race-runner repetitions passed (the child is the normally built
daemon). The full protected LDAP executable group, vet, and Linux diff
lint passed. The unfiltered daemon short suite still reproduced the
separate SSSD enumeration fixture failure; excluding only that group
passed. This closes the selected fixture, not the broader backlog or
release qualification. Rollback is a test-only revert.

### RP8: Qualify the selected candidate

Run focused tests first, then the matching repository gates. For an accepted
root candidate use `make build test vet race`; for SDK changes use
`make sdk-build sdk-test sdk-vet sdk-race`, plus the configured lint and
affected consumer gates. For candidate SDK archive evidence use
`make sdk-archive-check` with the documented prerequisites. For release
documents use `go test ./internal/releasepkg`; for query catalog changes use
`make query-support`. Run affected Windows native tests on a Windows runner.
For a compile-only check on Linux, run `GOOS=windows GOARCH=amd64 CGO_ENABLED=0
go test -c -o "$scratch/windowsservice.test.exe" ./pkg/windowsservice`, where
`scratch` is a temporary directory, and repeat for each affected test package
using a distinct output name. Also cross-build the affected binaries. Record
cross-builds and test compilation as **compile-only**, never as native passes.

**Pass:** exact-source checks and affected consumer/archive checks have
receipts; native and external gates are accounted for separately. If a
required gate is unavailable, mark qualification incomplete. No tag, release
or deployment is authorized by finishing these phases.

#### RP8 qualification receipt (2026-11-30)

**Disposition: qualification incomplete.** Candidate
`7e92e0e2671b47d92ad9b21b96c1486960ef5c67` includes RP0-RP7 plus
behavior-preserving fixes for analyzer findings in the Windows generation
drain, LDAP cache scan, SSPI adapter and SDK RootDSE code. The comparison
baseline is `d150f5c01c69ff14dc43fd3fa8248677590ffffa`. Checks used Go 1.26.11
on Linux amd64, `GOWORK=off`, `GOPROXY=off`, and a private build cache for
final qualification. Use `umask 022` for the broad suite: `077` masks the
intentionally broad permissions in several negative fixtures.

| Gate | Result |
|---|---|
| Focused Linux tests | Lifecycle, identity rebuild/cache, Winbind, Windows service's portable tests, Windows join, SSPI adapter and certificate executable fixtures passed during qualification. Affected root packages passed two shuffled race repetitions after the root analyzer fixes. |
| Root `make build`, `make vet` | Passed on the candidate. |
| Root `make test`, `make race` | Both failed in `pkg/config`, `cmd/adbind`, `cmd/krbdiag` and `internal/librarycontract`. The race target stopped after the first failing seed. |
| `make sdk-build sdk-test sdk-vet` and isolated `make sdk-race` | Passed on the candidate, including both race seeds. An earlier concurrent run hit a paging deadline assertion and a TLS mutation fixture timeout; the full isolated retry passed without code changes. |
| `make sdk-archive-check` | Passed on the candidate after prerequisite preparation. The replacement-free RootDSE, SDK and application archives, consumer matrix and rejection controls passed. This is a private file-proxy check, not publication. |
| Configured lint and consumer targets | Root `make golangci` still reports the existing checkout-only SDK replacement. Both `sdk-dns-consumer-check` and `sdk-combined-consumer-check` stop at the inherited complexity diagnostic in `ad/internal/credential/cache.go`; their replacement-free archive counterparts passed. |
| `make query-support`, `go test -count=1 ./internal/releasepkg` | Passed. |

Baseline checks reproduced the configuration error-order/read-cause,
Kerberos diagnostic, and DNS exported-surface failures. The separate SSSD
enumeration accounting failure was reproduced before RP7 and remains
open. No assertions, analyzer thresholds, or exclusions were changed to
make these gates pass.

Local executable hashes below are from clean-source
`GOOS=<os> GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -buildvcs=true`
builds of `./cmd/adbind` and `./cmd/adctl`. `go version -m` reported the
candidate revision and `vcs.modified=false` for all four.

| Target | Executable | SHA-256 |
|---|---|---|
| Linux amd64 | adbind | `f9ebfe40e5cbc5b72775a48b5a927fcc6fa4226a50063d3d8f724ecbfa224dd4` |
| Linux amd64 | adctl | `c89208894b527c61706d344f010d297278318089f1c436fab095e5f0f24159d9` |
| Windows amd64 | adbind | `0a92996c2abd6b040b740e82f3773cae53b2b2f50a42f5bdc4b90d42e7d989f8` |
| Windows amd64 | adctl | `b8d47a62b291aa2e75e4846d2b246072f45eea7ef03e387b405e269247ac3da7` |

Windows `go test -c` passed for the daemon, shared drain, Windows service,
Windows join, SSPI adapter, protocol, identity domain, LDAP cache and SDK
directory/client packages. The socket server has no Windows test files.
These are compile-only results. To close qualification, resolve the open
root test and configured lint/consumer gate failures in their owning
scopes, rerun the gates against the new exact candidate, and run affected
tests on native Windows. R9/Phase 20 evidence remains separate. No tag,
publication, deployment or live AD write was performed.

#### RP8 offline follow-up

**Disposition: offline gates passed; native and external qualification remain
open.** The clean candidate was `cb600a072ea73671f092a30d3e673940a9124585`.
Its fixes supersede the offline failures in the earlier receipt. Checks ran
serially on Linux amd64 with Go 1.26.11, `GOWORK=off`, `GOPROXY=off`,
`umask 022`, and an owned build cache.

- The SSSD fixture used a private accounting counter while runtime status
  read the engine counter. The fixture now uses the runtime owner, preserving
  active lease/byte and shutdown drain assertions; it passed 20 shuffled
  race repetitions.
- Config and Kerberos diagnostic fixtures now expect the existing error
  context while retaining validation order, cause, provenance, redaction
  and pre-dial assertions. The DNS guard checks the site-refresh method on
  the router owner and freezes the inventory including the previously landed
  router, loop-guard and logger ownership changes; SDK exports are unchanged.
- The credential cache extracts only the abandoned-creation wait. Context
  errors, lock ownership, generation checks, waiter budgets, and retries
  are unchanged. Blocking lint permits only the named SDK local-replacement
  diagnostic in the root and two checkout fixture manifests. Neither a
  blanket replacement allowance nor a complexity threshold change was needed.

| Gate | Exact-candidate result |
|---|---|
| Root `make build test vet race` | Passed, including both maintained race seeds. |
| `make sdk-build sdk-test sdk-vet sdk-race` | Passed, including both maintained race seeds. |
| `make golangci`, `make sdk-dns-consumer-check`, `make sdk-combined-consumer-check` | Passed, including SDK quality and both consumers' shuffled race suites. |
| `make sdk-archive-prerequisites sdk-archive-check` | Passed, including replacement-free archive consumers and rejection controls. Private file-proxy evidence only. |
| `make query-support`, `go test -count=1 ./internal/releasepkg` | Passed. |
| Windows amd64 | Daemon and CLI cross-built; daemon, Kerberos diagnostic, and SDK credential tests compiled. No Windows binaries or tests were run. |

Clean `-trimpath -buildvcs=true` amd64 builds (`CGO_ENABLED=0`) reported
the candidate revision and `vcs.modified=false` for each executable:

| Target | Executable | SHA-256 |
|---|---|---|
| Linux | adbind | `c76a6387401c45b072e7ce5156d1d03e9457fccb96b3796cf874e453218e1175` |
| Linux | adctl | `bbd7aeac5ffce2b61d8a22b4a5036e15b146596c749b7fdebe53f558c685cffb` |
| Windows | adbind | `a72fcc1a9ff5a0b8ae66780c381216f70267e6e7e305a13d774d664a8991612f` |
| Windows | adctl | `7a0024d8f0d8808248f3bff9b9520249e27c1aeb57696cb419ad97f003506373` |

Rollback requires no schema, deployment, or published SDK changes. Reverting
the follow-up source commits (`cb600a07`, then `c1b2affc`) returns to the
previous offline gate failures; do not carry the passing receipt over to
that tree. Native Windows and R9/Phase 20 evidence still require separate
qualification. No tag, publication, deployment, or live AD write occurred.

#### RP8 native Windows follow-up

**Disposition: RP8 offline and hosted native Windows gates passed.**
[Offline Go Checks run 46480513450](https://github.com/otuschhoff/adbind/actions/runs/46480513450)
qualified source `a10891fe261f0e5b76e0165f37f9ac10b37082a9` with Go 1.26.11.
The earlier artifact hashes above apply only to their listed source revision.

The [initial run](https://github.com/otuschhoff/adbind/actions/runs/46472610551)
reached the shared test gate on both Windows runners and failed. Remediation
preserved typed filesystem causes without changing file admission, corrected
OS-specific diagnostic fixtures, closed fixture stores before directory
cleanup, and checked Win32 console return values rather than last-error
values. Protected LDAP fixtures accept Winsock teardown after writing the
verified response. The final iteration verified both process-ownership
rejection paths and measured native handle counts directly.

| Gate | Exact-candidate result |
|---|---|
| Windows Server 2022 and 2025 amd64 | Both passed native certificate and named-pipe regressions, blocking lint, local release-package verification, root and SDK normal tests and vet, both fixed race seeds, and three randomized shuffle repetitions under race detection. |
| Linux hosted check | Passed `make check`, including root and SDK quality and consumer gates, plus the reachable vulnerability gate. The Linux and Windows compile-context report-only analyzer jobs also completed. |
| Local replacement-free `make sdk-archive-check` | Passed on the same source, including the RootDSE reader, archive consumer matrix, and rejection controls. |

Rollback: revert `a10891fe`, then `11dd66bb`; this restores the native
qualification blockers and invalidates the passing receipt for that tree.
Qualification branches only were pushed. No release, SDK publication,
deployment, or live AD write occurred. Elevated service-account/SSPI and
other R9/Phase 20 external gates remain open.

### RP9: Canonical account attribute names

The [SDK schema package](./ad/schema/account.go) owns four account attribute
names: `AttrSAMAccountName` (`sAMAccountName`), `AttrObjectGUID`
(`objectGUID`), `AttrObjectSID` (`objectSid`), and `AttrUserAccountControl`
(`userAccountControl`). The SAM branches of the SDK selectors, the user
and group projections, and their shared decoder use the SAM constant.
The other three constants are vocabulary only; they add no reader.

The exit checks are exact wire spelling, unchanged escaped SAM and SPN filters,
and unchanged ordered user and group projections. Keep expected wire strings
independent of the constants in tests. No account projection, LDAP behavior,
RootDSE behavior, dependency version, or daemon consumer changes in this phase.

**Disposition: implemented and qualified offline with Go 1.26.11.**

| Gate | Result |
|---|---|
| Schema, directory, facade, and admail example | Passed three shuffled race repetitions, including literal wire-name, selector, and projection expectations. The same packages' tests cross-compiled for Windows amd64; they were not run on Windows. |
| Full SDK | Passed `make sdk-quality sdk-build sdk-test sdk-vet sdk-race sdk-shuffle`, including both fixed race seeds and three randomized repetitions. |
| Consumer contracts | Passed `go test -short ./internal/librarycontract` and `make sdk-archive-check`, including tests from the archived SDK source and replacement-free Linux/Windows consumer builds. The private file proxy did not publish a module. |

Rollback: revert the RP9 commit before any SDK release or downstream adoption.
This restores the SDK-local SAM literals and removes the four public constants.
There is no data or configuration migration. Publication requires separate
authorization; daemon adoption must use a published SDK, not a local replacement.
Typed machine-account reads, enrollment and mutations are outside RP9.

### RP10: Typed machine-account read

**Status: implemented and qualified offline with Go 1.26.11.** The
[SDK directory package](./ad/directory) provides the read-only projection.
The search owner remains explicit; there is no new facade method, connection
or credential acquisition, or change to existing read behavior.

The [SSPI adapter](./pkg/sspimachine/directory.go) searches for a computer by
SAM after checking RootDSE on the same protected socket. It uses a critical
domain-scope control, checks enabled trust flags, and compares previously
recorded IDs. The [Windows join adapter](./pkg/windowsjoin/remote.go) also
uses DNS-name lookup, revision and key version checks, and may accept a
disabled workstation account at specific transaction stages. SSPI renders
GUIDs as raw-order hex; join renders Windows GUID text with mixed byte
order. Share neither the searches nor these proof policies by default.

Execute in this order, starting at an exact green RP9 baseline:

1. **Characterize the inputs.** Run the focused SDK directory and Windows
   adapter fixtures. Record the ordered projections, controls, result
   handling and exact ID bytes with independent fixture literals. Use
   a non-symmetric GUID and a SID with nontrivial little-endian subauthorities.
2. **Add the typed projection.** Public surface: `directory.MachineAccount`,
   `DecodeMachineAccount(entry)`, and `ReadMachineAccount(ctx, searcher, base, sam)`.
   Return a concrete value with DN, SAM, raw GUID `[16]byte`, raw domain SID
   `[28]byte`, and `uint32` UAC. Require a valid non-root DN, `computer` in
   `objectClass`, and one nonempty value for each other projected attribute.
   Match attribute names case-insensitively; reject repeated blocks and
   optioned/ranged variants of projected attributes. Require a nonzero GUID
   and a binary revision-1, authority-5 SID with five subauthorities
   beginning with 21. Parse UAC as bounded unsigned decimal without deriving
   an authorization decision. Preserve caller ownership and return no
   partial value on failure. Keep display format and account eligibility
   outside the SDK.
3. **Add the lookup.** Accept an explicit parsed base and full bounded
   SAM including its terminal `$`; never append the suffix or infer the
   base. Use the existing `Searcher` contract for one logical subtree
   search with alias dereferencing disabled, a two-entry uniqueness bound,
   an escaped `objectClass=computer`/SAM filter, and the five attributes
   in SSPI projection order. Use the critical valueless AD domain-scope
   control. Require a strict descendant DN and a SAM that equals the
   requested name under case folding.
   Preserve search errors even if rows accompany them; distinguish empty,
   ambiguous, missing-attribute, incomplete-attribute and malformed results
   using existing directory errors. Do not treat size limits or referrals
   as successful uniqueness. Prove one wire search using the existing
   unpaged profile; a `Searcher` call alone does not establish wire count,
   referral handling, or socket identity. Document that the caller owns
   transport protection, deadlines, paging profile and endpoint selection,
   and that a decoded account is not proof of machine identity.
4. **Qualify before considering adoption.** Test exact requests, preflight
   refusal with zero calls, cardinality, error precedence, cancellation,
   mixed-case and malformed attributes, DN confinement, and binary ownership.
   Cover controls and incomplete results on a protected loopback reader;
   verify a public consumer from an offline replacement-free archive.
   Run `make sdk-check sdk-archive-check` and record Windows cross-build
   evidence separately from native execution. Re-evaluate the exact diff:
   no daemon, enrollment, mutation, dependency or RootDSE changes.

| Qualification gate | Result |
|---|---|
| Focused Linux tests | SDK directory, SSPI and Windows join fixture baselines passed. The directory suite passed eight shuffled race repetitions, including synthetic TLS verification of the exact control, filter, projection and one wire search per outcome. Partial rows were refused for a size limit, a referral, and critical-control denial. |
| Full SDK | `make sdk-check` passed build, normal tests, vet, blocking lint with zero issues, and fixed and random race runs. The separate analyzer report is advisory, not a zero-findings gate. |
| Consumer contracts | `make sdk-archive-check` passed the machine-account public API tests from a fresh replacement-free module cache and the existing archive matrix. The root library contracts and unchanged adapter fixture suites also passed. |
| Windows amd64 | SDK directory, facade, SSPI and Windows join tests cross-compiled. No native Windows or live AD qualification was performed. |

Rollback before release: revert the additive SDK commit; no persisted data
or configuration changes. After offline qualification, publication remains
a separate decision. Any later SSPI adoption must preserve the existing
socket, wire request, generation and proof checks; migrating Windows join
requires a separate contract and phase.

**SSPI offline parity baseline (pre-adoption).** The existing TLS and GSS
seal pipe fixtures pin the same-socket directory proof, including exact
search bounds and projection, the critical valueless domain-scope control,
and one physical dial. The machine reply now exercises a mixed-case SAM
and an optioned GUID sibling, with literal expectations for raw-order GUID
hex and the canonical SID. Direct proof fixtures distinguish workstation
and server trust from disabled and normal-user flags and verify that
changing the recorded SID retires authority with a pinned-host protection
error, in addition to the existing GUID replacement check.

An optioned-only required attribute cannot supply SSPI proof. A valid exact
attribute with an optioned sibling can, but the SDK decoder rejects the
unprojected row as incomplete. A later decoder-only adoption must validate
the whole SSPI row before passing an exact-name projection to the SDK, and
retain the SSPI trust, SAM, base and recorded-ID checks. A successful decode
is not authorization, and `ReadMachineAccount` is not a replacement for
the existing SSPI request.

The SSPI and Windows join normal suites, eight shuffled SSPI race runs,
vet, configured SSPI lint (zero issues), the SDK directory suite, and SSPI
Windows amd64 compile-only tests passed. These are checkout fixtures, not
published-module retrieval, native Windows SSPI execution, or live AD
qualification. No production code or dependency pin changed.

### Compatibility bridge retirement

The adbind contract tests now use the daemon's synthetic LDAP peer and
test-local wire encoders. The daemon's Kerberos fixtures use
[`internal/kdctest`](internal/kdctest); `ad/compat/testkdc` has no remaining
known callers and has been removed. SDK tests still use SDK-owned fixtures.
`ad/compat/testldap` has been removed from the candidate source. The
opsctl working tree had already moved to its own fixture; its intended
release branch still needs qualification against the candidate SDK.
Unknown private downstream consumers were not audited.

The unused `ad/compat/berwire` shim has been removed. The SDK's private
BER validator and the daemon's supported framing paths are unchanged.
These removals do not change any published SDK tag.

The daemon no longer imports `ad/compat/ldapread`. Reads on already-bound
go-ldap sessions stay with the daemon: `pkg/ldaputil` collects and drains
borrowed responses, and `pkg/ldapquery` manages complete inventory paging.
The SDK client owns its own fixed-endpoint session and returns projected
entries, so it cannot substitute for these calls without changing connection
ownership or response representation. Both implementations use the public
SDK malformed-response and referral sentinel identities. SDK read profiles
and controlled mutations remain SDK-owned.

The SSPI daemon gate encodes its own TLS endpoint channel binding and
retains service-token checks, thread locking, same-socket directory proof,
and record sequencing. The Windows-only `ad/kerberos.OpenSSPIExchange`
owns native handles and provides the handshake steps, negotiated protection,
and bounded CFX records. The daemon still owns Windows domain identity
decoding. `ad/compat/sspi` is no longer needed. Offline Windows compilation
does not qualify execution under the native service token.

`pkg/ldaptransport` uses `ad/ldap.SocketDialer` for the shared protected
dial, bind, and frame handling. The daemon still owns routing, loop checks,
and the returned socket and LDAP session. Proxy and provisioning frames
retain distinct bounds. Mutation tracking remains SDK-private, and
`ad/compat/ldaptransport` has been removed.

`DecodeMachineAccount` was not adopted. Besides the optioned-attribute
difference above, the SDK rejects control characters in SAM and DN text
before decoding; the daemon's identity checks do not impose the same
contract. The same-socket directory proof is unchanged.

The daemon's keytab principal matching, parsing, and selection use
[`ad/kerberos/keytab`](ad/kerberos/keytab) from the existing SDK pin. The
daemon wrappers retain their types and error context. The daemon owns
metadata extraction from already loaded keytabs, raw-key ownership, and
private-file access. `ad/compat/keytab` has been removed without adding
a public raw-key API.

The daemon LDAP transport adapter sources its trust, policy, dialer, and
protection error types and sentinels from [`ad/ldap`](ad/ldap). These
are the same underlying types and error values. With the daemon pin at
`ad/v0.11.0` (`0d4bec25`), file-backed startup and supplied-PEM reload
also use the public SDK constructors. The adapter retains the daemon's warning
callbacks and error context. On the candidate SDK, standalone policy
validation uses `ad/ldap.ValidateTrustPolicy` without loading trust or
dialing. The daemon has not adopted the high-level SDK session owner.

The daemon's shared-work coalescer now lives in `pkg/netutil`; domain
refresh and the LDAP proxy cache no longer use `ad/compat/flight`.
The SDK retains its own coalescer for profile-aware shared work.

The daemon's bounded KDC forwarding now lives in `internal/kdcforward`.
The SDK still owns its credential exchange; the daemon still owns its
listener and credential transports, route feedback, and generation drain.
Neither path depends on `ad/compat/kdc`.

The daemon router owns snapshot restore, generation forks, role callbacks,
and route health in `internal/dcroute`. SDK discovery retains its own
candidate and attempt state. Both use `ad/discovery.ResolveHosts` for bounded
host resolution; `ad/compat/router` is no longer needed.

The daemon DNS owner keeps tier order, endpoint feedback, persisted wire-cache
format, and invalidation local. It uses `ad/dns.Exchange` for packet validation,
same-endpoint TCP fallback and alias walking, and `ad/dns.AnswerTTL` for wire
TTL evidence. Unlike `Client.Query`, `Exchange` returns negative replies with
their authority records without owning endpoint selection or cache policy.
`ad/compat/dns` is no longer needed.

The daemon owns generation-bound client leases, ticket snapshots, runtime
KDC routing, and credential drain. It shares the ticket-backed initiator
with the SDK through `ad/kerberos/gssapi`, without exporting daemon
credentials. `ad/compat/credential` has been removed.

The candidate source has no `ad/compat` packages or imports. The import
contract checks tracked and nonignored untracked Go files, including
platform-specific files. Published tags are unchanged. Before upgrading
opsctl's SDK pin, verify its intended release branch against a
replacement-free candidate archive; the adbind checks do not qualify opsctl.

### F6 / P1: Offline checks do not close release qualification

External qualification (R9/Phase 20) remains independent. Track exact source,
artifact provenance and native platform for hosted/release installs,
booted-systemd/client integration, elevated Windows lifecycle/SSPI, and
separately approved live AD and workload soak. Preserve typed failures and
offline evidence without presenting either as production/broker qualification.

## Document ownership and historical evidence

This plan owns current findings and next steps. Operational guides, public API
docs, support catalogs, protocol specs and qualification receipts stay with
their respective owners. The old design filenames are compatibility pages,
not parallel roadmaps. Detailed phase histories, prior finding evidence and
exact benchmark/qualification receipts are frozen at the reviewed source:
[prior project review](https://github.com/otuschhoff/adbind/blob/42488e7f248002e57246e5e504f31abef2d2b18f/REFACTORING.md),
[prior SDK design](https://github.com/otuschhoff/adbind/blob/42488e7f248002e57246e5e504f31abef2d2b18f/GO_LIBRARY_DESIGN.md),
and [prior query design](https://github.com/otuschhoff/adbind/blob/42488e7f248002e57246e5e504f31abef2d2b18f/LINUX_QUERY_PROTOCOL_DESIGN.md).
The snapshots require repository access; from a checkout with that revision,
use `git show 42488e7f:<filename>` instead. Existing
[capacity evidence](https://github.com/otuschhoff/adbind/blob/42488e7f248002e57246e5e504f31abef2d2b18f/R8_QUALIFICATION.md) and
[container evidence](https://github.com/otuschhoff/adbind/blob/42488e7f248002e57246e5e504f31abef2d2b18f/R6_DOCKER_QUALIFICATION.md)
retain their original scope.
