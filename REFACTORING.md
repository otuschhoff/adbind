# Consolidated Code Review and Refactoring Plan

Reassessed 2026-10-14 at `0dc199e`; Phases 6-11 subsequently implemented.
This is the canonical implementation summary,
quality assessment and remediation roadmap. Detailed execution narratives
remain in Git history. Phases 6-11 are **DONE**.

## Executive summary

adbind has credible package ownership, extensive offline failure tests and
substantially better identity, persistence and lifecycle contracts than the
original review baseline. A wholesale redesign is not justified. However,
completion of the previous phases did not establish that every owner is
race-free, cancellable, scalable or release-qualified.

**Phases 6-7 address synchronization, cancellation and failure truthfulness.**
Router callbacks/debug state are synchronized and notification snapshots are
owned. Cached identity work observes request cancellation without bypassing
mapping validation. Self-managed Unix listener setup uses bounded commands and
reports restoration/cleanup failures; Unix DNS bootstrap rejects partial reads
and reports bounded diagnostics. Owner regressions and the complete unchanged
offline gate pass. Phase 8 adds deterministic shutdown completion, paired
daemon-port startup verification and pinned formatter/module/SA lint gates.
Phase 9 adds a public read-contract matrix, direct helper tests and one-shot
trusted-session ownership, correcting error loss and malformed/closed-session
false results. Phase 10 adds measured candidate acceleration and explicit routing
health retirement. Phase 11 aligns complete release output, direct provenance
and per-platform uploads under one validated artifact contract, with bounded
documentation/toolchain controls. The complete unchanged offline gate passes.
Aggregate coverage and a green gate are not completeness proofs.

| Dimension | Current assessment | Next improvement |
|---|---|---|
| Correctness | Identity/revision checks, router synchronization, cancellation and strict metadata/SID membership now have direct controls | Retain identity validation and measure Q8 workloads |
| Maintainability | Major responsibilities already have owners; residual large LDAP, decoder, router and platform files are not by themselves defects | Test behavior first; extract only cohesive responsibilities |
| Error handling | Persistence/socket/resolver causes are retained; LDAP metadata, membership and owned authentication preserve cancellation and distinguish closed connections from empty results | Retain explicit failure/ownership contracts |
| Tests | Reassessment coverage was 60.33%; Phase 9 compares old/new tests on identical source and directly covers selected LDAP/helper failure contracts, not every AD behavior | Preserve direct controls and explicit live/platform boundaries |
| Scalability | Phase 10 replaces repeated warm identity scans with bounded validated candidates and retires unowned routing health; cold rebuild and continuous-write costs remain explicit | Preserve measured capacity assumptions; no daemon/production SLO claim |
| Debuggability | Fixed-cardinality persistence diagnostics, service-health generations and stage-only Unix resolver warnings expose failures without dumping resolver contents | Preserve bounded, non-sensitive diagnostics |
| Go practices | Read-only formatting/tidy, pinned Staticcheck SA and golangci-lint correctness checks cover maintained Linux/Windows source and tests | Preserve scoped triage; default-linter backlog remains explicit |
| Documentation/release | Canonical guides, bounded link/toolchain controls and exact validated release/upload/provenance sets agree; Linux ZIP delivery is wired | Preserve the contract; hosted signed delivery and live qualification remain unverified |

**Next:** preserve the completed offline remediation gates; schedule the
separately authorized live/platform qualification when its prerequisites exist.
Phase 5 live qualification remains separately
**BLOCKED / UNQUALIFIED**.

### Separate forward design

[Linux query protocol compatibility](LINUX_QUERY_PROTOCOL_DESIGN.md) specifies
proposed winbind interface/ABI profiles, SSSD NSS/idmap and optional Linux local
query transports, their mappings to existing Domain/cache owners, and phases
LQ00-LQ08. **LQ00 is DONE for eight frozen initial query-profile tuples**:
seven distro releases plus Debian i386-client/amd64-server evidence, with
source C probes, 224 reference-client calls and 112 isolated client controls.
See its [evidence and limitations](LINUX_QUERY_PROTOCOL_DESIGN.md#71-frozen-lq00-evidence).
**LQ01 is DONE:** existing production winbind identity reads now use a typed,
context-aware shared query owner with explicit domain selection, global numeric
uniqueness, complete mandatory membership outcomes and hardened metadata/SID
reads. Authentication remains separate; replay factories preserve captured
behavior. See [implementation decisions and limits](LINUX_QUERY_PROTOCOL_DESIGN.md#72-implemented-lq01-boundary).
**LQ02 is DONE:** explicit endpoint plans, safe owned multi-socket lifecycle,
kernel peer contexts, named activation, aggregate/per-endpoint budgets,
rollback/drain, non-mutating effective plans and restart-only configuration.
New endpoints default disabled and enabling an unimplemented codec fails closed;
the existing socket is translated without new compatibility claims. See
[lifecycle decisions and limits](LINUX_QUERY_PROTOCOL_DESIGN.md#73-implemented-lq02-lifecycle-boundary).
**LQ03 is DONE (offline/synthetic):** LQ03.1-LQ03.4 add immutable native profiles, bounded
framing, zeroed responses, generation-pinned atomic semantic reads and native
passwd/group/initgroups and ordered SID/name/typed-ID/batch queries. Official
stock-client framing, exact POSIX/SID values, absence and buffer-retry checks
pass for all eight frozen tuples, including real 32-bit NSS and libwbclient C
callers. Protected LDAP supplies truthful domain/controller facts; unproven
discovery flags and every unsupported credential/private/mutating command fail
explicitly. Exact profiles are opt-in on Linux amd64, with native-only/mixed
startup, read-only generation ownership, admission/drain and truthful observer
capabilities; enumeration remains disabled. The native design records upstream
translated-SID CLI/count defects and the independent library oracle. This does
not qualify live AD, host integration or other native server platforms.
See [native profile progress](LINUX_QUERY_PROTOCOL_DESIGN.md#74-lq03-native-profile-implementation).
**LQ04 is DONE (offline/synthetic):** the separate bounded SSSD codec implements
NSS passwd/group/initgroups and typed SID/name/ID queries for all eight frozen
tuples. Original attributes are a source-fenced, exact-domain-validated DN/SID
allowlist, not raw cached LDAP data. Only zero-flag extended reads are enabled;
cache-control operations are refused before borrowing for every peer.
SSSD-only and mixed endpoints share protected identity ownership, admission,
readiness and drain. All eight stock NSS/idmap matrices and the eight-profile
native regression matrix pass; upstream errno normalization and grouplist
quirks are documented rather than concealed. Full maintained `make check`
passes without weakening race counts or timeouts; adapter offline statement
coverage is 87.8%. Repeated daemon relinks were removed with independently
owned executable copies, resolving a measured race-gate timeout.
See [SSSD contracts and qualification limits](LINUX_QUERY_PROTOCOL_DESIGN.md#75-lq04-sssd-nssidmap-implementation).
**LQ05 is DONE (offline/synthetic):** new native/SSSD endpoints support separately
opt-in, complete bounded per-session passwd/group enumeration. Protected paged
LDAP censuses, exact identity/inverse checks and detached generation/source/
expiry fences prevent sparse cached inventories, partial results or stale
pages from becoming successful snapshots. Each lease is limited to 4,096
records/512 KiB/30 seconds; reset, failure, disconnect, expiry, retirement and
shutdown release owned data. Effective planning, capabilities, usage gauges and
4 MiB enumeration admission are wired together. Native ordered typed batches,
Windows-primary/nested tokens, nested/primary-only group members and selected
AD-domain-local arbitrary SID-set aliases share the semantic owner; legacy
membership/replay behavior remains unchanged.

Repeated re-evaluation fixed census self-invalidation, authoritative fields
being replaced by cached DTOs, client error-as-EOF normalization, checkpoint
retention of obsolete candidate indexes/request state, insufficient planning
budgets and false cancellation failure reports. All eight native and eight SSSD
stock-client matrices pass, including 32-bit clients, three concurrent processes
per tuple, two 262-record walks/family and 1,048 tiny-buffer retries/process.
Explicit negative oracles prevent disabled/provider/too-large failures becoming
EOF. Real protected LDAP/cache controls, targeted repeated races, unchanged
full `make check`, 30-second native/SSSD fuzzing and Windows/arm64 cross-builds
pass. See [LQ05 decisions and exact evidence](LINUX_QUERY_PROTOCOL_DESIGN.md#76-lq05-enumeration-and-coherence-implementation).
**LQ06 has begun with its approved caller-authorization prerequisite:** explicit
per-family SSH/sudo/InfoPipe UID allowlists deny access by default, including
root. Strict configuration, immutable policies, restart-only changes, effective
planning and a kernel-peer Unix listener gate with separate denial counters are
implemented. These allowlists do not themselves enable providers/responders.
See [policy boundary](LINUX_QUERY_PROTOCOL_DESIGN.md#77-lq06-caller-authorization-prerequisite).
**LQ06.1 netgroups is DONE (offline/synthetic):** separately opt-in RFC2307-on-AD
schema/base, protected schema proof and complete stable censuses feed shared
qualified-name routing and bounded validated nesting. Stock NSS consumes one
whole snapshot locally; empty groups, absence and source failures remain
distinct. No wire paging or identity-cache-derived triples are invented.
All eight stock NSS clients, including i386, pass independent exact-set,
NULL/literal, tiny-buffer, concurrent/reset and failure controls. Re-evaluation
fixed schema-as-empty mistakes, combined snapshot budget under-accounting,
parent/child-domain authority leakage and an oracle's insertion-order assumption.
See [netgroup decisions and evidence](LINUX_QUERY_PROTOCOL_DESIGN.md#78-lq061-netgroup-implementation).
**LQ06.2 services/hosts/networks is DONE (offline/synthetic):** three independent
opt-ins use explicit RFC2307-on-AD schema/base policies, protected complete
censuses and typed shared routing, not DNS or identity-cache substitutes.
Netgroups share the extracted bounded census owner. Actual SSSD lookups and
SET/GET/END cursors preserve aliases, protocol/port and address-family semantics;
separate controller/identity/topology/committed-USN checkpoints fence detached
30-second leases without retaining client borrows or following POSIX cache writes.
Configuration, restart-only policies, capabilities, runtime status and additive
resource admission agree.

Re-evaluation repaired provider setup depending on netgroup execution, premature
qualifier rejection, missing metadata guards and AD auxiliary-host selection;
explicit populated `ipHostNumber`, not instance class membership, publishes hosts.
Stock-client oracles cover IPv6-only host lookup and advancing NO_DATA during
IPv4-only host enumeration rather than inventing server-side suppression.
All eight SSSD and eight native regression tuples, sealed machine-LDAP and
daemon socket tests, repeated targeted races and the final unchanged full
`make check` pass. Network-number fuzzing passes 881,670 executions in 30 seconds;
Windows amd64 and Linux arm64 cross-builds pass compilation checks.
See [database decisions and evidence](LINUX_QUERY_PROTOCOL_DESIGN.md#79-lq062-services-hosts-and-networks).
**LQ06.3 automount queries is DONE (offline/synthetic):** a separate opt-in
`sssd-autofs` endpoint supports actual map/key
requests and client-indexed iteration. Independent schema/base/master-map
policy reuses complete protected snapshots without enabling synchronization,
mounts, systemd/unit publication or credential-file access. Case-sensitive,
detached raw map projections preserve client-owned wildcard/include semantics.
Bounded named leases use protected source/generation checkpoints and share
cleanup/usage accounting; lost nonzero continuations require reset instead of
combining old client indexes with a new directory view.

Re-evaluation corrected NSS-style errno flattening using independent stock
autofs error controls, missing peer-policy registration, source-versus-projection
budgeting, silently dropped request metrics, cancellation precedence and
typed-nil source-borrow error conversion. Actual daemon sockets, TLS/GSS-sealed
LDAP, source/DTO corruption and ownership/capacity controls, repeated races,
eight stock autofs clients (including ELF32 Debian), all eight SSSD and eight
native regression tuples, and the final unchanged full `make check` pass.
An additional 32 root/unprivileged stock runs prove lost-continuation rejection,
no new source read and fresh SET recovery. Raw-text fuzzing passes 274,409 executions in 30 seconds;
Windows amd64/Linux arm64 cross-builds pass compilation checks.
See [automount query decisions and evidence](LINUX_QUERY_PROTOCOL_DESIGN.md#710-lq063-read-only-sssd-automount-queries).
**LQ06.4 SSH public-key queries is DONE (offline/synthetic):** separate
`sssd-ssh` version-0 user/host commands use independent explicitly provisioned
LPK-on-AD providers. Mandatory kernel-peer SSH UID allowlisting denies all
unlisted UIDs, including root, before parsing/source work. Protected complete
censuses, exact naming-context/schema/metadata checks, detached crypto-validated
public blobs and source/generation fences precede answers or absence.
User/computer inheritance is separated; host aliases must already be published.
Private/malformed/options-bearing/partial keys fail, never lose restrictions.
Queries do not modify POSIX/DNS caches, credentials or host files, derive keys
from certificates, or decide login/account eligibility.

Actual daemon sockets and TLS/GSS-sealed multi-page machine reads, negative
source/DTO/crypto/domain/type/provider controls, exact resource limits and
genuine stock authorizedkeys/host tools qualify all eight tuples, including
ELF32 Debian. Real legacy proxies can mask wire errors as successful empty
output; this is documented, not promoted to a host-authorization guarantee.
Source receipts pin seven upstream commits plus stock executables/libraries;
obsolete modern proxy stubs are excluded from query evidence. Existing NSS,
native and autofs tuples remain regression-tested.
The stock matrix performs 296 queries, including maximum-key projections and
simultaneous user/host processes, and passes with nested race instrumentation.
Wire/public-key fuzzing passes 830,941 executions in two 30-second runs.
Cross-owner coverage is 94.7% public model/source, 86.7% SSH and 86.9% shared
queries. Re-evaluation tightened pre-schema machine protection, exact combined
projection bounds, Unicode fold consistency and pre-source alias validation.
The final unchanged full `make check` passes, including both fixed-seed
count-two race passes and random count-three races; Windows amd64/Linux arm64
cross-builds pass compilation checks, not additional runtime qualification.
See [SSH decisions and evidence](LINUX_QUERY_PROTOCOL_DESIGN.md#711-lq064-sssd-ssh-public-key-queries).
**LQ06.5 read-only sudo queries is DONE (offline/synthetic):** a separate
version-1 SSSD sudo endpoint uses an explicit protected sudo LDAP-on-AD source,
mandatory kernel-peer UID authorization and canonical invoking name/UID checks.
Complete bounded inventories and identity/source/generation fences protect
records and absence; errors use the actual sudo body-errno contract, never
partial/stale success. Original ordered selectors and restrictions are retained;
group/netgroup/wildcard candidates are conservatively delegated to sudo, not
turned into an adbind authorization engine. Defaults, time bounds, descending
order and exact resource limits are explicit.

All eight genuine stock libraries, including ELF32 Debian, pass 576 socket
queries with nested race instrumentation, exact 128-KiB success, one-byte
overflow refusal, independent errno controls and barrier-proven concurrency.
Actual daemon kernel-peer and TLS/GSS-sealed multi-page source controls pass;
NSS/native/autofs/SSH matrices remain green. Re-evaluation repaired demonstrated
final-fence retirement of successful and absent identity results and completed
qualified-owner candidate variants. Wire/model fuzzing passes 989,036 executions.
Cross-owner coverage is 97.3% model/source, 81.1% adapter and 86.9% shared
identity queries. The final unchanged full `make check` passes, including both
fixed-seed count-two and random count-three race gates. Windows amd64/Linux
arm64 cross-builds pass compilation checks, not added runtime qualification.
No live AD or stock sudo authorization-engine/host qualification is claimed;
preserved raw selectors differ from upstream's UID rewrite and require correct
real NSS/consumer naming configuration.
See [sudo decisions and evidence](LINUX_QUERY_PROTOCOL_DESIGN.md#712-lq065-read-only-sssd-sudo-rule-queries).
**LQ06.6 selected read-only InfoPipe is DONE (offline/synthetic):** the opt-in
system-D-Bus owner exposes only core user/group lookup, public identity and
membership properties, and configured-domain discovery. Bus-derived caller UIDs
use the independent default-deny InfoPipe policy; there is no raw attribute,
list/filter, cache/backend/control or mutation passthrough. The existing typed
query generation supplies protected identity/cache semantics and complete source
and lifetime fences, without a separate authentication owner.

Pre-dispatch admission shares worker/byte quotas with Unix queries. Bounded
framing, exact complete-projection checks and bounded membership resolution
refuse overflow rather than truncating. Owned name acquisition never replaces
SSSD; name loss, readiness, drain and nonsecret status/finite metrics are wired.
All eight original-client/profile matrices pass normally and with nested races,
including genuine ELF32 simpleifp, independent sender denial and concurrency.
Real daemon tests prove InfoPipe-only readiness and mixed NSS-budget exclusion;
negative controls cover private methods/fields, source failure, missing owners,
deadlines and final-fence retirement/revision of records and absence.

Re-evaluation repaired provider-error disclosure, incomplete reply preflight,
skipped borrow callbacks, domain-alias object routing, shutdown deadline scope,
reply-write admission escape and mutable test-fixture races. An isolated stalled
bus relay proves that complete reply writes retain admission and shutdown
interrupts blocked writers; five shuffled focused race repetitions pass.
Framing/path fuzzing passes 1,139,105 executions;
focused coverage is 82.6% adapter and 86.4% shared identity queries. Existing
NSS/native/autofs/SSH/sudo client matrices and the unchanged full `make check`
pass; Windows amd64/Linux arm64 builds are compile-only evidence. No live AD,
installed system-bus policy or additional server ABI qualification is claimed.
The original simpleifp uint64 UID convenience-helper defect remains an explicit
negative control against the verified uint32 API, not a supported helper claim.
See [InfoPipe decisions and evidence](LINUX_QUERY_PROTOCOL_DESIGN.md#713-lq066-selected-read-only-sssd-infopipe).
**LQ06.7 subordinate UID/GID ranges are DONE (offline/synthetic):** default-off
NSS `GET_SUBID_RANGES` reads operator-provisioned `ipa-subid-ad` records using
verified FreeIPA OIDs and certified single-valued AD LargeInteger/DN storage.
The user-approved policy allows one complete pair with independent UID/GID
starts/counts. Canonical reverse-validated users match their actual owner DN;
complete protected inventories reject duplicates, same-namespace overlaps,
foreign-domain/partial/corrupt records and uint32/ILP32 overflow. Combined bounds,
all-configured-source collision checks and final source/identity/lifetime
fences apply even to absence, without stale allocation fallback. Shared
admission adds 6 MiB to the NSS connection reservation; status/capabilities
reflect only enabled providers. Seven genuine native plugin/libsubid pairs,
including ELF32, are qualified; Ubuntu 22.04's missing native pair is an
explicit enablement error, not a foreign-client backport claim. Protected
TLS/GSS-sealed paging and actual runtime admission/disabled isolation are
covered. No allocation, schema installation, host subuid/subgid writes or
live AD/global allocation certification is claimed. Operators own provisioning,
ACL completeness and owner lifecycle/reconciliation outside served sources.
Normal and nested-race genuine-client matrices, repeated focused/shared-reader
races, 715748 fuzz executions, existing eight-profile query-family regressions
and the unchanged full `make check` pass. Windows amd64/Linux arm64 builds are
compile-only evidence.
See [subID decisions and evidence](LINUX_QUERY_PROTOCOL_DESIGN.md#714-lq067-provisioned-subordinate-id-ranges).
**LQ06.8 certificate-to-name/list is DONE (offline/synthetic):** default-off
public NSS commands use the user-approved exact DER association with explicitly
scoped AD `userCertificate`, certified as multivalued OctetString
(`2.5.5.10`, oMSyntax 4), not a guessed Replica-Link representation.
Fixed-profile binary transfer reuses protected complete machine censuses;
canonical/reverse-validated users must match actual owner DNs. Single-name
selection follows the first matching configured domain and rejects ambiguity
within that domain, not global uniqueness; lists retain all associations.
Both commands require complete current sources/fences across configured domains,
without SSSD's provider/cache outage fallback. Strict DER/base64/owner/count/
byte bounds, invalid unselected records, late context/revision/generation
changes and absence/failure separation are covered. Six MiB of census working
set is additive with other enabled NSS families; configuration remains
restart-only and status/capabilities reflect opt-in.
All eight inherited idmap clients plus a separately identified genuine ELF32
client pass normal/nested-race matrices, 108 captured exchanges per qualifier
per mode, all four APIs and original public-errno normalization. No private
key, certificate authentication/trust decision, rule-mapping engine, association
cache or host/schema/certificate mutation is introduced. Protected TLS/GSS
paging, combined runtime admission, repeated shared-owner races, 1363512 fuzz
executions, existing client-family regressions and unchanged full `make check`
pass. Final coverage is 95.9% certificate model/source, 87.2% identity owner,
87.9% NSS; cross-builds remain compile-only evidence. Re-evaluation reused the
existing NSS runtime fixture to preserve fixed deadline headroom instead of
weakening timeout/selectors/counts. Live AD/ACL completeness, host integration,
upstream cache fallback and authentication remain unqualified.
See [certificate decisions and evidence](LINUX_QUERY_PROTOCOL_DESIGN.md#715-lq068-exact-certificate-to-user-associations).
**LQ06.9 WINS/name-service queries are DONE (offline/synthetic):** the
user-approved default-off provider uses one explicit literal IPv4 WINS server
and CIDR-authorized direct node-status targets at UDP/137. Typed `pkg/wins`
owns bounded packet validation and cancellable connected UDP; native projection
retains exact 255-byte-plus-NUL text, ordering/case/empty-reverse semantics,
without extra payload or truncation. No DNS, broadcast fallback, retry,
failover, cache or authenticated identity/trust claim is introduced. WINS
does not borrow AD readiness, enable LDAP or activate legacy/NSS/mutating paths.
Existing shared native connection admission covers network work; immutable,
restart-only authority and truthful policy/status/capabilities are tested.
All eight frozen client tuples pass normal/nested-race qualification, all
four original APIs and original allocator ownership; genuine ELF32 library/API
coverage is distinguished from the ELF64 stock CLI. Real UDP and actual daemon
tests cover wrong-peer refusal, deadline clipping, no fallback, unavailable AD
and shared-budget exclusion. Re-evaluation repaired strict CIDR sequence
validation and configuration-snapshot authority aliasing. Repeated shuffled
races and 989732 packet/native fuzz executions pass; native WINS projection/error
functions have 100% statement coverage (full owners: 87.7% WINS, 82.2% native).
The unchanged full `make check`, six existing eight-profile query-family
matrices, seven genuine subID pairs and nine certificate qualifiers pass.
Final WINS normal/nested-race matrices pass again after production changes.
Windows amd64/Linux arm64 builds are compile-only evidence; no host/network
service configuration was changed.
See [WINS decisions and evidence](LINUX_QUERY_PROTOCOL_DESIGN.md#716-lq069-explicit-wins-and-netbios-queries).
**LQ06's selected Level B subset is complete offline/synthetically, not a claim
of every upstream extension or live WINS/AD/host qualification.**
**LQ07.1 NSCD is explicitly deferred:** authoritative NSCD misses suppress
local-file NSS fallback, so directory-only coverage is not complete host
authority. The user chose complete host NSS aggregation as a prerequisite,
not a directory-only endpoint or per-process database disablement on misses.
No NSCD code/configuration ships; exploratory evidence is retained outside the
maintained tree. Frozen Leap/Fedora libc builds disable NSCD; silent fallback
must not be advertised as socket compatibility.
See [deferral and reopening criteria](LINUX_QUERY_PROTOCOL_DESIGN.md#717-lq071-nscd-deferred-pending-complete-host-nss-aggregation).
**LQ07.2 nslcd is implemented independently (offline/synthetic):** a separate
default-off public query endpoint reuses shared generation-owned POSIX/nested
membership, netgroups and directory databases. Its network-order v2 grammar
is not winbind/SSSD framing or PADL direct LDAP. Complete bounded all-record
streams are separately opt-in and preflighted before publication; failures
close without END, preserving unavailable versus absence/EOF and local-file
fallback. No shadow/PAM/control body, host provider registration, legacy
authentication handler or mount writer is enabled.
Five original vendor/public-libc tuples pass fresh normal and verified
nested-race matrices, including genuine ELF32 and twenty alternate-primary
regressions. Re-evaluation repaired server-side primary subtraction,
unrequested full-member resolution and negative reads bypassing the final
generation-borrow fence, plus late missing enumeration checkpoints becoming
ordinary EOF. Final framing/semantic fuzzing passes 1282645
executions; new owner coverage is 90.8%. Shared cross-family admission and
real Unix cancellation/half-close/deadline paths are tested. Only five native
nslcd tuples are qualified; Rocky/Leap/Fedora modules remain unqualified.
The complete unchanged `make check` and existing original-client regression
matrices pass. With explicit approval, full-gate findings in two existing
fixtures were repaired: remote canceled-Bind accounting is fenced before
capturing its baseline, and child endpoints stay reserved while synthetic
peers allocate ports. Both repairs pass twenty shuffled race repetitions;
no production LDAP/cache behavior or gate threshold was changed.
See [implementation, limits and evidence](LINUX_QUERY_PROTOCOL_DESIGN.md#718-lq072-query-only-nslcd).
**LQ07.3 public userdb is complete for its selected offline/synthetic subset:**
a distinct default-off Varlink endpoint exposes existing POSIX user/group
records and authoritative group-derived membership, not host NSS, password/
authentication or mutation authority. It owns an `io.adbind.*` provider/socket
basename and implements bounded mandatory core introspection without borrowing
directory authority. Literal canonical names and intersecting name/ID selectors
preserve existing identity decisions; no invented aliases or primary-GID edges.
Complete, independently opt-in enumeration and filtered membership streams are
preflighted before publication. Intermediate census bytes, JSON expansion,
final response envelopes and connection working sets are bounded; negative
answers retain the final generation-borrow fence.
Repeated reassessment repaired unpaired UTF-16 selector replacement, native
decoder path/GECOS substitution, omitted empty GECOS, exact-profile numeric
null handling and required core interface discovery. Six original vendor
tuples, including genuine ELF32, pass normal and verified nested-race matrices;
Debian 252 has no native `varlinkctl`, and Ubuntu 22.04/Rocky 9 disable userdb.
Ten shuffled owner/runtime races, framing/semantic fuzzing and the existing
original-client regression matrices pass. The new owner has 88.9% statement
coverage. With explicit approval, existing subprocess fixtures retain child
reservations through peer setup, isolate bind handoffs from the shared
default-loopback namespace and wait for actual LDAP listener readiness.
Four independently owned suites run in parallel; twenty shuffled fixture
cohorts pass, with a full three-repetition daemon race cohort measured at
97.950 seconds in the final full gate against the unchanged 120-second limit.
Unreproduced real-clock
and protected automount-page failures retain better failure-only diagnostics;
no assertions, repetition counts, timing/data thresholds or production LDAP/
cache behavior were weakened.
The complete unchanged `make check` passes after final reassessment repairs.
See [decisions, exact profiles and qualification](LINUX_QUERY_PROTOCOL_DESIGN.md#719-lq073-public-systemd-userdb).
**LQ08.1 offline capacity/reliability is implemented:** 46 reproducible
synthetic scenarios distinguish actual four-family Unix transports, protected
LDAP cache warm/miss/reload paths, four-client mixed throughput and five
extension components. Exact projection checks, global connection/worker/byte
overload, source outage/recovery, cancellation, near-capacity non-reading output,
refresh/shutdown and resource drainage are asserted, not inferred from timings.
Reassessment repaired a measured 50ms Unix disconnect-monitor stop delay using
one owned eventfd per admitted connection, preserving half-close behavior.
No arbitrary latency SLA or gate relaxation was added. See
[method, measurements and limitations](LINUX_QUERY_PROTOCOL_DESIGN.md#720-lq081-offline-capacity-and-reliability).
**LQ08.2's user-selected container subset is implemented:** eight immutable
vendor images exercise real public libc NSS order/fallback/failure, positive
SSSD mmap controls, explicit bypass, original-provider recovery and actual
candidate child-process restart. Five original nslcd and six original userdb
tuples additionally qualify LDAP NSS routing and default provider discovery.
Receipts require the exact executed checks, hashes, caller ABI and actual nested
race mode. Reassessment distinguishes listener existence from ready service and
tests fail-closed ordering where native clients collapse unavailable to absence.
See [structure and boundaries](LINUX_QUERY_PROTOCOL_DESIGN.md#721-lq082-container-deployment-rehearsals).
**Level C remains incomplete:** NSCD is deferred; LQ08.2 booted service-manager
ordering/restart and full host migration remain open by explicit scope decision.
**LQ08.3's CI/release integration is implemented:** sanitized supported tuples
and limits are verified against frozen references and shipped with the query
design in every platform archive. A manual approval-environment/dedicated-runner
workflow has strict fixture requirements and exact-command local reproduction:
46 capacity scenarios, one normal and three independently instrumented race
matrices, each requiring eight profiles and 91 check groups. External approval
configuration and hosted execution are not claimed from local results.
Untested vendor/ABI tuples remain excluded.
This does not reopen completed Phases 1-11 or qualify live AD, host integration,
cache mutation or other server platforms; host SAM/BUILTIN alias authority is
explicitly unavailable, not a fabricated empty result.

## Review scope and evidence

The reassessment inventories the entire maintained tree and examines selected
production paths, call sites, tests, coverage, CI, packaging and documentation.
It is not an inspection of every function, a security audit, or live
certification. No credentials, AD targets, privileged repair or host-service
changes were used. Temporary reassessment probes were removed after execution;
their source and logs remain local artifacts. Phase 6 adds permanent router
regressions and compatibility controls. Phase 7 adds cancellation, rollback
and resolver-input failure controls without host repair or privileged tests.
Phase 8 adds quality-gate negative controls and reviews the complete selected
Staticcheck diagnostic inventory; it is not an all-checks lint certification.
Phase 9 uses actual loopback TLS/LDAP fixtures and injected searchers, not a
successful fake Kerberos bind. Its matching-source coverage baseline runs the
145 parent Test/Fuzz entrypoints against the same production statements as the
expanded suite. The LQ08.3 tracked inventory contains 1,020 Go files under the
maintained roots (548 test files / 472 other Go files), plus four excluded
root scratch programs; the earlier package/coverage measurements below retain
their original source boundaries.

- Reassessment inventory (`0dc199e`): 706 tracked Go files overall; 702 in
  `pkg/`, `cmd/`, `internal/`, including
  344 test files and 358 production files; approximately 140K maintained Go
  lines including tests. That maintained Linux selection contained 61 packages;
  Phase 8 adds the Linux-only `internal/qualitygate` test owner, giving 62.
- Four root scratch programs are intentionally outside the maintained scope.
  Do not substitute `go test ./...` without first resolving that distinction.
- Selected toolchain: Go 1.26.9; module minimum: Go 1.26.0.

| Evidence | Result and limitation |
|---|---|
| Reassessment `go test -short -coverprofile=... ./pkg/... ./cmd/... ./internal/...` with pinned toolchain and `GOPROXY=off` | Pass at `0dc199e`; owner-local statement coverage **22,048 / 36,547 = 60.33%**; not a post-Phase-6 aggregate |
| Fresh maintained `go vet` | Pass; not a staticcheck/golangci-lint result |
| Maintained `gofmt -l` inventory | Zero offenders |
| Reassessment `go mod tidy -diff` | Previously nonempty; Phase 8 corrects only `gofork`/`pflag` direct classification, with no version/checksum change |
| Phase 8 quality gates | Read-only format/tidy and Staticcheck **2026.2.2 / v0.8.2**, complete `SA*` family, pass for Linux and Windows build selections; no claim about optional style/unused checks |
| LQ08.3 correctness lint | Pinned golangci-lint **v2.15.0**, built with Go 1.26.9; ten selected analyzers pass on maintained Linux and Windows source/test selections; default-linter backlog explicitly deferred below |
| Phase 8 negative controls | Eight cases: clean input passes; cross-platform format drift/syntax errors, direct/indirect drift, missing/wrong-version tool, failed version-command status and analyzer failure reject without rewriting inputs; real SA4006/SA4017 defect probe rejects offline |
| Phase 8 fixture controls | Final 100 shuffled race repetitions pass: four concurrent actual-daemon enablement cases plus 16-way paired-reservation pressure; daemon owner **164.994s** |
| Phase 8 cross-builds | Windows amd64 netutil/release tests and all commands compile; Windows SA analysis covers selected shared/native tests, not native execution |
| Phase 8 complete clean-export `GOPROXY=off make check` | **Pass, 894s**; new quality checks plus unchanged build/test/vet, both fixed seeds count2 and random races count3; automount random count3 **232.505s**, unchanged budgets |
| Phase 9 matched-source owner coverage | Old versus expanded tests on identical final production statements: LDAP client **24.6% -> 36.7%**, query **83.5% -> 89.0%**, SID lookup **53.6% -> 86.0%**, LDAP utilities **32.5% -> 57.1%**; metadata/SID/trust helpers **0% -> 100%**, site query **0% -> 75.0%** |
| Phase 9 compatibility/portability | Affected caller suites and maintained vet pass; decoder owner remains **1,184 / 2,872 = 41.2%** with unchanged source/goldens; Windows amd64 owner test binaries and all commands cross-compile, Windows SA selection passes; no native execution claim |
| Phase 9 repeated races | All eight selected owners pass **100** shuffled race repetitions; LDAP client **676.211s**, command **677s**; scoped synthetic host-CA fixtures preserve real TLS and wrong-CA refusal |
| Phase 9 complete clean-export `GOPROXY=off make check` | **Pass, 882s**; quality/resources/build/test/vet, both fixed seeds count2 and random races count3; automount random count3 **223.655s**, daemon **111.683s**; unchanged scope and budgets |
| Phase 10 measurements | Repeated parent/candidate 1K/10K/100K mixed-domain workloads, cold/warm name/UID/GID/SID/negative/ambiguous paths, sustained refresh, cancellation, CPU/heap profiles and root-filesystem I/O counters; see Phase 10 for limits |
| Phase 10 owner race controls | **100** shuffled repetitions pass across Domain, router, persistence and LDAP-cache controls; Domain **172.106s**, command **180s** |
| Phase 10 compatibility/portability | Changed-owner suites, Linux quality and Windows SA checks pass; Windows amd64 owner tests/all commands cross-build; no native execution claim or dependency/wire/golden/gate change |
| Phase 10 complete clean-export `GOPROXY=off make check` | **Pass, 899s**; quality/resources/build/test/vet, both fixed seeds count2 and random races count3; automount random count3 **230.809s**, daemon **110.475s**; unchanged scope and budgets |
| Phase 11 release contract | Actual Linux amd64/arm64 and Windows amd64 candidates validate; all seven individually missing outputs refuse publication, all archive payloads/documents have negative controls, binary inventories and raw/archived amd64 hashes are linked; no hosted/native-platform execution claim |
| Phase 11 repeated controls/portability | Final release owners pass **100** shuffled race repetitions; releasepkg **220.956s**. Windows owner tests cross-build, complete Windows SA and Linux owner vet pass |
| Phase 11 complete clean-export `GOPROXY=off make check` | **Pass, 890s**; quality/resources/build/test/vet, both fixed seeds count2 and random races count3; automount random count3 **232.481s**, daemon **109.271s**; unchanged scope and budgets |
| Parent callback/debug regressions, `-race` | **Fail** on `0dc199e`: DNS callback access, router debug reads and global registry iteration race |
| Phase 6 focused regressions and controls | **Pass**, nine tests repeated 100 times with race detection and random shuffle in **18.396s**; owner suite/vet pass, coverage **68.0%** |
| Phase 6 Windows amd64 | Router test binary and all maintained commands cross-compile; no native execution |
| Phase 7 parent controls at `d1dfff5` | Cached/timed/reverse/enumeration calls return payloads after cancellation; socket cleanup discards an independent removal failure |
| Phase 7 focused regressions and controls | **Pass**, 100 shuffled race repetitions across domain, persistence, server and DNS; owner suites/vet pass; separate 100-repeat command/restore deadline control passes |
| Phase 7 Windows amd64 | Domain, LDAP-cache, persistence and DNS test binaries plus all maintained commands cross-compile; no native execution |
| Phase 7 Linux arm64 | Unix server test binary and all maintained commands cross-compile; no native execution |
| Phase 7 complete clean-export `GOPROXY=off make check` | **Pass, 888s**; unchanged resources/build/test/vet, both fixed seeds count2 and random races count3; automount random count3 **231.221s** |
| Historical health retirement probe | At reassessment, 2,048 attempted/inactivated hosts retained 2,048 states with no routes; Phase 10 repeats the fixture and retains **zero** states |
| Phase 6 complete clean-export `GOPROXY=off make check` | **Pass, 902s**: builds, resources, short tests, vet, both fixed race seeds twice and random races three times; automount random count3 **245.326s**, unchanged budgets |
| First Phase 6 gate attempt | Failed at unchanged Q5 `TestWorkReportsShutdownTimeout`; the same 1ms second-wait failure reproduced in 200 repetitions on the unchanged parent; separate logs retained, no test weakening |
| Existing hosted CI configuration | Linux gate/advisory checks and native Windows 2022/2025 build/test/race jobs exist; their execution results were not inspected here |
| Live AD, native platform certification, daemon load/24h soak | Not performed; offline analyzer output remains explicitly unqualified |

Representative reassessment owner coverage, with scoped Phase 6-7 updates:

| Owner | Statements covered |
|---|---:|
| `pkg/ldapclient` | 25.4% |
| `pkg/dcrouter` | 59.2% baseline; 68.0% Phase 6 |
| `pkg/domain` | 50.9% baseline; 51.3% Phase 7 |
| `pkg/dns` | 48.9% baseline; 49.6% Phase 7 |
| `pkg/server` | 41.8% baseline; 59.6% Phase 7 |
| `cmd/adbind` | 41.5% |
| `cmd/strace-decode` | 41.2% |
| `pkg/persist` | 69.4% baseline; 70.2% Phase 7 |
| `pkg/ldapcache` | 77.4% baseline; 77.3% Phase 7 |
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
  Domain-prefix scans avoid decoding unrelated domains. A complete candidate
  multimap accelerates name/UID/GID/SID matching only within unchanged store
  and query generations and before the earliest record/attribute expiry.
  Hits reread authoritative objects and retain all duplicate/reverse checks.
  Cached work propagates request context through scans, builder waits, point
  reads and final result checkpoints; negative results are fenced too.
  Cancellation discards partial answers, not uniqueness or revision checks.
  See the retained [Phase 2 policy](#phase-2--correct-identity-mapping-f1).
- **Persistence:** authoritative scans reject corruption and discard partial
  answers. Valid memory/live results survive optional durability failures;
  fixed-cardinality warnings/counters expose degradation. Failed refreshes do
  not advance authoritative checkpoints. Store epochs are odd throughout
  writes/close and advance after commit or rollback; equal even epochs bracket
  derived reads. No-op expiry maintenance does not advance epochs; pruning does.
- **Lifecycle:** use generation-fenced replacement and client leases; do not
  replay authentication against another DC. Per-service health is distinct
  from discovery and from live readiness. Router callbacks are snapshotted
  under lock and invoked outside it with owned payloads; unsubscribe does not
  cancel already captured events. Self-managed socket setup is transactional:
  restore temporary directory ownership before successful publication; failed
  setup stops admission and returns joined rollback errors. Pre-bound
  listeners bypass filesystem/privileged setup. Health retirement deletes
  obsolete generations and orphan aliases, retaining shared-address evidence
  while a current route owns its role. Active hostname history survives
  pre-role discovery; readiness still requires the advertised role. Unrouted
  bootstrap history is swept lazily, not merged into current-route readiness.
- **LDAP ownership:** context-scoped reads borrow the existing connection;
  separate password and trusted metadata sessions own their cleanup. Trusted
  reads live in [one cohesive owner](pkg/ldapclient/trusted_session.go), not a
  generic connector layer. Paging owns its request/control state and preserves
  non-paging controls. Metadata requires a single entry/value; token expansion
  verifies the requested SID, returned DN/SID and every membership before
  selecting output. Closed sessions are operational errors, not empty lookup
  success. Error wrapping retains cancellation and LDAP result codes.
- **DNS:** publish the fully constructed singleton under synchronization;
  construction and provider callbacks stay outside the publication lock.
  Initialization is first-config-wins; optional capability probes must tolerate
  the resolver not yet being initialized. Unix resolver-file input is capped
  at 1 MiB with the historical scanner line bound; any input/close failure
  discards all parsed servers and reports only its finite failure stage.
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
| Phase 6 / Q1 | `d1dfff5` | Synchronized router callbacks/debug, owned notification snapshots and safe global debug propagation |
| Phase 7 / Q2-Q4 | `ef928c5` | Request-aware cached work, bounded truthful socket rollback and explicit Unix resolver-input failures |
| Phase 8 / Q5-Q6 | `7573fd9` | Deterministic completion and paired-port startup controls; pinned read-only format/tidy/SA gates with native CI coverage |
| Phase 9 / Q7 | `8d55cce` | Direct critical-owner contract matrix, strict malformed-result/error handling and cohesive trusted-session lifetime; complete unchanged gate passes |
| Phase 10 / Q8 | `772b625`; DONE | Measured revision-fenced candidate acceleration, bounded metadata and explicit retired/alias/bootstrap health ownership; complete unchanged gate passes |
| Phase 11 / Q9 | This change; DONE | Exact complete artifact, checksum, inventory, canonical-document and provenance/upload contracts; bounded link/toolchain controls; unchanged complete gate passes, hosted/live delivery unqualified |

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

### Q2 / P1: Cached identity cancellation — closed in Phase 7

**Parent reproduction:** `d.WithContext(cancelled).GetUserByUID(1001)` returns the seeded
valid cached user and nil error. [Cached identity scans](pkg/domain/identity.go)
and `Domain.iterateCachedObjects` did not consult the request context.
`ldapcache.IterateObjectRecordsFromStore` traverses persisted object records;
paging bounds transaction batches, not total request work.

**Implemented:** [contextual iteration](pkg/persist/store.go) checks between
pages, cursor entries, decoding and callbacks; callbacks stay outside bbolt
read transactions. LDAP-cache and Domain inventory/mapping scans propagate
the request, including explicit `GetUserContext`/`GetGroupContext` overrides.
Group refresh admission is cancellable while another request owns the warm
gate. Timed/reverse/SID/DN/membership and POSIX enumeration paths discard
partial payloads and preserve cancellation/deadline causes. The legacy
best-effort DN-to-name API returns no name on cancellation and emits a debug
diagnostic; its no-error signature is unchanged. Request cancellation alone
does not degrade persistence health; joined genuine corruption still does.
Uniqueness checks, shared primary-GID semantics and revision fences remain.

### Q3 / P1: Self-managed socket cancellation/rollback — closed in Phase 7

**Source-confirmed risk, not a live-host reproduction.**
[Parent listener setup](pkg/server/socket_listener.go) held `setupMu` across
unbounded `exec.Command("sudo", "-n", "chown", ...)` calls; `Stop` needs the
same lock. `-n` prevents password prompting, not arbitrary process stalls.
Ownership-restoration failure could log yet return successful startup;
several wrappers used `%v`. A deterministic cleanup regression reproduced
discarding a directory-removal error after listener close failed.
The scope is the self-managed/legacy path, not pre-bound listener startup.

**Implemented:** per-server [command/filesystem operations](pkg/server/socket_operations.go)
keep tests independent of privilege and host paths. Setup commands and
existing-socket probes observe Work cancellation and the request deadline.
`sudo -n` command output is capped at 8 KiB and pipe draining at a one-second
`WaitDelay`. Restoration/rollback use independent shutdown-bounded contexts,
not the cancelled setup context. Required restoration failure rejects startup;
failed setup is terminal for that Server. Cleanup closes/removes owned
resources, joins independent causes and retains failed ownership state so
`Stop` can retry setup rollback. Pre-existing directories are never removed.
Permission fallback uses the existing explicit sudo path: `rm -f` for the
socket and nonrecursive `rmdir` for an owned empty directory. No sudoers or
host-policy edits occur; refusal remains an error. Pre-bound startup is unchanged.

### Q4 / P2: Unix resolver-input diagnostics — closed in Phase 7

**Parent source path.** Unix `loadOSDNSServers` delegated to
the resolv.conf loader, which silently returned nil on open failure without
checking `scanner.Err()`. Unreadable and overlong/truncated input looked like
empty configuration; partial server lists could escape. Windows adapter discovery already reports
its native errors.

**Implemented:** [bounded reader/parser](pkg/dns/resolvconf.go) preserves
open/read/scan/size/close causes, rejects partial results and reports one
stage-only warning per failed load, without raw errors or file contents.
Valid empty input is not an error; nameserver order, comments and exact
deduplication remain unchanged. Usable OS servers win; a configured valid
fallback is used only when neither usable OS nor topology domain servers
exist. Loader injection tests failures and fallback selection without touching
the host resolver. Singleton publication, first-config-wins and Windows native
discovery remain unchanged.

### Q5 / P2: Timing and port fixtures — closed by Phase 8

- [Shutdown test](pkg/netutil/work_test.go): the 1ms second `Wait` assertion can
  race the completion goroutine after the worker is released. The first
  Phase 4 follow-up gate failed here; 50 isolated repetitions and the full
  rerun passed without a production change.
- [Daemon port helper](cmd/adbind/linux_runtime_test.go) binds TCP port zero,
  closes it and returns its number. The
  [process fixture](cmd/adbind/linux_process_test.go) later needs TCP and UDP.
  F7's first qualification run observed UDP `EADDRINUSE`.

**Implemented:** the shutdown test awaits actual completion before the second
`Wait`, retaining the intentional 1ms refusal assertion. An additional parent
regression exposes already-completed Work choosing a new expired timer;
`Wait` now returns completed work before allocating/selecting a timer.
No timeout is inflated.

The actual-daemon DNS/Kerberos matrix holds
[paired owned reservations](internal/nettest/listeners.go) through configuration
and releases them immediately before child startup. Tests require observed
binding; `EADDRINUSE` is an explicit handoff-collision failure, not a retry or
success. Other startup errors remain failures. The four real-daemon cases and
16-owner reservation pressure tests run in parallel. This is a narrow,
verified-startup strategy, not atomic descriptor transfer or ownership of a
released candidate. TCP-only helper candidates are explicitly documented as
such. Unrelated host processes can still win the handoff gap; that is reported,
not hidden by sleeps, timeout inflation or blanket test retries.
Parallel re-evaluation also exposed post-exit rebinding probes mistaking a
new global port owner for a daemon leak, including on disabled endpoints.
Cleanup now checks the exact reaped child's successful exit, which releases
its descriptors, rather than claiming continued ownership of global ports.

### Q6 / P2: Reproducible quality gates — closed by Phase 8

At reassessment formatting/vet passed, but `go mod tidy -diff` changed the direct/indirect
classification of `github.com/jcmturner/gofork` and `github.com/spf13/pflag`.
[Makefile](Makefile) and [check CI](.github/workflows/check.yml) did not enforce
gofmt/tidy cleanliness or configure golangci-lint/staticcheck.
Absence of a runner is not evidence that advanced lint is clean.

**Implemented:** correct only the two dependency classifications; no version
or checksum changes. `make quality` checks all maintained Go formatting,
whole-module tidy diff and pinned Staticcheck SA diagnostics read-only.
Missing/wrong-version tools fail; `make lint-tools` explicitly installs
`honnef.co/go/tools/cmd/staticcheck@v0.8.2` (2026.2.2), verified with Go 1.26.9
and its upstream Go 1.26 minimum. CI separates network preparation from the
offline gate and adds equivalent native Windows checks without removing
existing platform tests.

**LQ08.3 extension, 2026-10-18:** the user selected a project-wide maintained
correctness gate, not wholesale remediation of the default-linter backlog.
Pinned `golangci-lint v2.15.0` runs on `./pkg/... ./cmd/... ./internal/...`,
including tests, alongside standalone Staticcheck. The shared configuration
enables `bidichk`, `bodyclose`, `copyloopvar`, `durationcheck`, `govet`,
`ineffassign`, `nilerr`, `nilnesserr`, `nolintlint` and Staticcheck `SA*`.
Both Linux and Windows selections are analyzed; Windows CI also runs natively.
No file exclusions, diagnostic baseline, new-code-only filter or truncation
are used. Missing tooling, failed/wrong version and analyzer failures reject
without rewriting source; configuration tests preserve coverage and policy.

The initial broader default Linux inventory contained **1,193 diagnostics**:
**972 errcheck, 165 staticcheck, 56 unused**. This is a recorded starting
backlog, not a post-fix remaining count or a clean default-linter result.
Future work should separately classify ignored errors by API contract, fix
actual lost failures with regression tests, then remove genuinely unused code
and address optional simplification diagnostics in bounded batches.
`makezero` is deliberately not selected: its 15 findings were intentional
populated binary headers followed by payload appends, not zero-length mistakes.
The selected gate removes 14 obsolete pre-Go-1.22 loop copies and makes one
retry-test seconds conversion explicit without changing its expected delays.
Explained line-local annotations retain intentional nil-context refusals,
legacy temporary-Accept handling and two documented best-effort DNS wrappers;
context-aware DNS retains the underlying cause. No runtime behavior was
changed to manufacture lint cleanliness.

**Triage, 2026-10-14:** reviewed 34 Linux and 30 overlapping Windows diagnostics.
Removed ineffective assignments, strengthened unused test assertions and
replaced deprecated calls with verified equivalent APIs. Kerberos's renamed
option delegates to the identical setter; persistence error aliases retain
sentinel identity; ZIP timestamps retain archive/reproducibility tests.
Metrics still normalize labels rather than accepting caller-controlled method
cardinality. Three local directives preserve two intentional nil-context
refusal tests and legacy temporary-Accept compatibility; they are not a blanket
or temporary baseline. All selected SA diagnostics now pass; optional
style/simplification/unused checks are deliberately not enabled.
[Permanent controls](internal/qualitygate/quality_test.go) exercise clean
success, format drift/syntax errors, tidy drift, missing/stale tooling,
failed version-command status and analyzer failures,
including platform-excluded Go files and read-only behavior.

### Q7 / P2: Critical owner contracts — closed for the selected scope

At reassessment, the low-covered LDAP client had zero owner coverage for
several search, paging and trusted-domain public methods. Extracted
`domaininfo` and `domainsid` helpers showed 0% owner coverage despite their
LDAP facade callers. This did not mean no caller exercised them. Large owners such as
[LDAP client](pkg/ldapclient/ad_client.go) and
[packet decoder](cmd/strace-decode/packet_decode.go) still mix substantial
orchestration or protocol responsibilities.

**Implemented:** the [Phase 9 matrix](#phase-9--cover-critical-owners-before-further-extraction-q7)
maps production call sites to failure and valid controls. Public read wrappers
are exercised over actual protected loopback connections; direct helper
instrumentation no longer hides their coverage behind callers. Parent controls
reproduced error-cause loss and paging request mutation/cancellation failures.
Re-evaluation also found closed asynchronous searches yielding empty success,
password-bind cancellation becoming a transport error, and second-stage site
queries losing LDAP codes. These are corrected at their owning boundaries.

Trusted metadata orchestration is extracted with query/cleanup controls;
its one-shot owner closes exactly its own connection. SID expansion
rejects nil/ambiguous results, changed identities and malformed or foreign
memberships rather than emitting partial authorization data. Valid binary/text
SIDs, signed/unsigned group flags, deduplication and existing exclusion rules
have controls. No unused trust connector placeholder is implemented or deleted.
All selected owners pass 100 shuffled race repetitions and the complete
clean-export gate passes; the matrix explicitly retains live/platform
boundaries rather than claiming exhaustive LDAP or decoder coverage.

### Q8 / P2: Lookup cost and retired routing state — closed for the measured scope

**Measured baseline, not an established SLO failure:** mapped cache hits
performed three full object scans for attribute, numeric-ID and SID
consistency. At 100K mixed-domain objects, a warm name mapping took about
6.05s and allocated 989 MB. These scans intentionally protected correctness.

**Reproduced retention:** original [health invalidation](pkg/dcrouter/health.go)
reset but retained states after route removal; a synthetic 2,048-host sequence
retained 2,048 records with zero active entries. Phase 10 retains zero.
This was not proof of production memory exhaustion.
Historical `ServiceHealth` and current-route `RouteHealth` have different
semantics; do not casually merge them.

**Implemented:** [Phase 10](#phase-10--establish-and-enforce-capacity-ownership-q8)
adds repeatable workload/provenance measurements, bounded complete candidate
sets with authoritative point/reverse checks, and explicit endpoint retirement.
Late outcomes cannot resurrect removed generations; shared address/role owners
and active readiness retain controls. Fixed-cardinality diagnostics replace
unbounded history, not identity validation. Continuous-write refusals and
remaining cold/refresh costs are documented rather than labeled successful
throughput or hidden behind invented production SLOs.
The final owner controls and complete clean-export gate pass; this closes
the capacity-measurement/ownership contract, not live load qualification.

### Q9 / P2: Complete delivery and direct provenance (Phase 11)

The previous workflow omitted both generated Linux ZIPs from upload/direct
attestation; attesting checksums was not direct archive provenance.
[Delivery ownership](internal/releasepkg/delivery.go) now defines the seven
required outputs and per-platform subsets once. [Release workflow](.github/workflows/release.yml)
validates the complete set before selecting exact upload/attestation paths.
The legacy amd64 files remain available and its ZIP is added; arm64 receives
its own group. Each subset carries the complete external checksum manifest.
Pinned tools now precede the unchanged offline gate rather than being installed
after a clean runner already needed Staticcheck.

Finalization/reverification require canonical documents, exact checksum and
manifest shapes, reproducible archives, correct command/target/linked versions
and unambiguous binary-bound inventories. Raw amd64 commands match their
archive, so its binary inventories also describe those exact bytes. The module
inventory remains explicitly a source/module view, with a source version only
when VCS metadata is available. Publication excludes
staging directories/unlisted files. The actual publication shell passes locally
and refuses every individually missing output before emitting any publication
paths; path-selection command failures also fail the step. Repeated owner
controls and the complete unchanged gate pass. No hosted release/OIDC execution
or promotion is claimed.

## New remediation roadmap

Phases 6-11 are **DONE**. Numbering continues the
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

**DONE.** Parent: `d1dfff5`.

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

**Owner validation:** complete short suites and vet pass for domain,
LDAP-cache, persistence, server and DNS. Focused failures/controls pass 100
shuffled race repetitions; the final command/restore deadline fixture also
passes 100 repetitions with setup and restoration budgets isolated. Windows
amd64 portable owner tests and all commands cross-compile, as do the Linux
arm64 Unix server tests and commands. The complete unchanged clean-export
gate passes in **888s**, including both historical race seeds count2 and
random count3; automount's final pass takes **231.221s**. No gate scope,
seed, count, assertion or timeout was weakened.

**Re-evaluation:** deterministic tests cover pre-cancelled/deadline requests,
mid-scan and last-checkpoint cancellation, expired cursor entries, callbacks
outside transactions, explicit context overrides and occupied warm admission.
Fake-only socket tests cover partial directory creation, root/non-root
failures, stalled setup/restore, Stop cancellation, rollback retry, independent
causes and nonrecursive cleanup. A private local Unix socket checks probe-read
cancellation. Resolver tests exercise exact file/line bounds, read plus close
failures, no partial list, valid empty input and fallback selection.
All code, tests and build inputs match the passing clean export; updated
operator/canonical documentation passes packaging and link checks. No further
Phase 7 findings remain in this review.

**Limits:** context checks do not forcibly interrupt an OS filesystem call or
bbolt lock acquisition. External commands may fail after partial side effects;
uncertain ownership is retained and restoration failure is reported, not
claimed repaired. Each rollback/Stop attempt has its own shutdown budget;
`Stop` caches its cleanup result rather than retrying indefinitely. These are
offline contracts, not privileged host repair or live qualification. Phase 7
alone does not close Q5-Q9 or Phase 5's blocked/unqualified status.

### Phase 8 — Make quality gates reproducible (Q5-Q6)

**DONE, 2026-10-14.** Parent: `ef928c5`.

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

**Validation:** affected owner suites, maintained vet, real Linux SA and
Windows-build-selection SA checks pass. Eight permanent quality controls pass
under shuffled race runs; a separate real-analyzer defect probe fails as
required. Final 100 fixture race repetitions pass, including four concurrent
actual-daemon cases and 16-way paired-reservation pressure; the daemon owner
takes **164.994s**. Windows portable regression tests and all commands
cross-compile. Complete clean-export `GOPROXY=off make check` passes in
**894s**, including the new quality checks and all existing resources, builds,
short tests, vet, both fixed race seeds count2 and random races count3.
Automount random count3 takes **232.505s**, within its unchanged 300s budget.
The original resource/build/test/vet/race/shuffle recipes are byte-for-byte
unchanged. Native Windows execution remains a CI boundary, not a local claim.

Re-evaluation caught two candidate issues before the full gate: matching
version output had concealed a nonzero version-command exit, and global
post-exit rebind probes confused other owners with child descriptor leaks.
Both have explicit permanent controls/ownership assertions and were corrected,
not hidden by rerunning a failed test unchanged.

**Re-evaluation boundaries:** no module version/checksum changes, blanket lint
exclusions, automatic gate installation, native Windows test removal or
changes to historical seeds/counts/budgets. Only the SA bug-finding family is
enabled; reviewed intentional compatibility directives remain line-local.
Child-process startup is verified and collision-classified, not represented
as atomic socket transfer. No further Phase 8 findings remain after these
controls and the complete gate. Phase 8 alone does not close Q7-Q9 or live
Phase 5 qualification.

### Phase 9 — Cover critical owners before further extraction (Q7)

**DONE.** Parent: `7573fd9`.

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

**Selected contract/call-site matrix:** direct `Domain` metadata/scanner,
enumeration and winbind operations use the LDAP facade; the facade delegates
to the helper owners below. `Domain.authenticateLDAPOnce` remains the
no-password-replay/borrower-retirement owner.

| Contract and live caller | Permanent failure and valid evidence | Boundary |
|---|---|---|
| 26 facade reads: raw/paged searches, user/group lookup/listing, metadata, SID/name/numeric mapping and membership; `Domain` query/enumeration/winbind callers | [Read matrix](pkg/ldapclient/read_contracts_test.go): valid payloads, pre-cancel with no wire search, LDAP busy, reuse after scoped failure and closed-session refusal | Anonymous-root override is only a protected read fixture, not positive machine authority |
| Paged enumeration and `SearchWithPaging` | [Query controls](pkg/ldapquery/paging_test.go): immutable caller request, retained critical controls, owned cookies, concurrent reuse, nil/malformed results/controls, cancellation and second-page failure; [wire controls](pkg/ldapclient/paging_contracts_test.go) reject partial pages and retain shared-session usability | Missing optional response paging control still terminates normally; no new cursor protocol |
| `AuthenticateUserContext`; Domain/PAM authentication | [Public authentication](pkg/ldapclient/auth_contracts_test.go): exact password and unique DN without POSIX attributes, credential versus busy/trust failures, missing/ambiguous DN, cancellation at lookup/dial/bind, retained dialer, no replay/shared close | Existing [Domain lease controls](pkg/domain/auth_failure_test.go) retain retirement/health behavior |
| RootDSE, NetBIOS, GUID, forest; Domain metadata/scanner and site queries | [Metadata owner](pkg/domaininfo/info_test.go): request base/scope/attributes/filter escaping, binary GUID shape, override, transport causes, nil/empty/duplicate entries, missing/multi-valued fields and parsed DN conversion | Decoded directory data; not exhaustive third-party BER-decoder certification |
| Domain/computer SID; Domain metadata and winbind | [SID owner](pkg/domainsid/domainsid_test.go): binary SID result, exact scope/filter, missing configuration/hostname, transport cause and malformed/ambiguous results | Preserve binary directory-SID semantics |
| Trust listing; Domain/winbind trust enumeration | [Trust owner](pkg/trustdomain/domain_test.go): valid/empty lists, flags/type/state, ignored nameless records and legacy malformed-number defaults; transport/nil-entry failure returns no partial list | Unused connector methods remain explicit refusals, not a second trust implementation |
| Token/alias/name lookup; Domain winbind expansion | [SID contracts](pkg/sidlookup/contracts_test.go) plus existing membership tests: errors retain causes; unique identities, matching token DN/SID, complete binary/text membership and deduplication; malformed/foreign aliases refuse; both group-flag representations work | Invalid directory identities now fail closed intentionally; no POSIX-policy relaxation |
| Trusted GUID/sites; Domain metadata scanner | [Owned session controls](pkg/ldapclient/trusted_session_test.go): successful/failed/cancelled reads close only the owned session; second-stage LDAP errors, routed DC, inherited dialer, cancellation/deadline and preconditions | Actual cross-realm GSSAPI establishment and DNS/role-add integration remain consenting-lab boundaries; query ownership is exercised directly, not through fake GSSAPI success |
| Site/configuration partition used by trusted reads | [Site owner](pkg/sitequery/sitequery_test.go): exact request shape, valid/empty results, missing/ambiguous context, nil entries and first/second-stage error causes | CLDAP/subnet detection algorithms are unchanged |
| Closed or invalid asynchronous searches | [Utility controls](pkg/ldaputil/context_test.go): real closed `ldap.Conn` refuses normal/bounded searches; nil request never reaches transport | Final connection-state selection is conservative; shared reads never claim a reusable closed session |
| Public socket cleanup and decoder output | Existing [socket rollback controls](pkg/server/socket_setup_test.go) and decoder suite/goldens retained; affected callers pass | Phase 7 owns socket cleanup; no unrelated decoder extraction |

**Re-evaluation:** direct metadata, domain-SID and trust owners reach **100%**
statement coverage; selected paging and site/subnet-list methods also reach
**100%**. This does not imply every LDAP client, site-detection, decoder or
Kerberos branch is covered. Old/new coverage uses identical denominators,
not stale profiles mapped onto extracted source. No dependency, wire/golden,
format/lint configuration or maintained race-budget change is required.
All eight selected owners pass 100 shuffled race repetitions; the complete
clean-export gate passes in **882s**, retaining all seeds, counts and budgets.
Re-evaluation additionally reproduced uppercase attribute names silently
dropping memberships and ambiguous DN fallback selecting a query target.
Membership, trust and site projections now honor LDAP's case-insensitive
attribute names; fallback DN selection requires one value before any follow-up
search. Valid controls cover both naming cases and retain ordinary exclusions.
Directory-contract fixtures use scoped synthetic host-CA inputs: a 100-repeat
run exposed excessive repeated host-store parsing, not a blocked LDAP operation.
Real TLS verification and the untrusted-CA negative control remain; trust-store
discovery retains its own owner tests. The original seed passes count3 in
**22.456s**, and all eight owners pass 100 shuffled races (LDAP client
**676.211s**) without changing timeouts, counts or production trust policy.

### Phase 10 — Establish and enforce capacity ownership (Q8)

**DONE.** Parent: `8d55cce`.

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

**Implementation decisions:**

- [Candidate ownership](pkg/domain/identity_candidates.go) is private to the
  shared Domain state, not copied into request views. One cancellable builder
  publishes complete domain-scoped name/ID/SID-to-DN sets, preserving all
  duplicates and Unicode `EqualFold` equivalence. Candidates never replace
  authoritative object loads or numeric/SID reverse validation.
- Store identity, equal even mutation epochs, query revision and the earliest
  record/attribute expiry fence both positive and negative answers. Failed
  scans, writes, cancellation and closed storage never publish a partial set.
  All store write transactions conservatively invalidate candidates, including
  unrelated namespaces/hints; no write-isolation or availability guarantee
  under continuous mutation is claimed. No-op expiry maintenance is excluded.
- Per-Domain candidate metadata is limited to the existing LDAP policy's
  entry ceiling and one quarter of its byte budget, matching the existing
  secondary-index fraction: **16 MiB** at defaults. Payload plus conservative
  per-link map/slice/string overhead is accounted, not an exact RSS cap.
  Over-budget sets are discarded; full authoritative scans remain available,
  with `IdentityCapacity()` counters. Temporary decoder pages, concurrent
  readers and runtime/GC overhead are additional workload costs.
- [Router retirement](pkg/dcrouter/health.go) immediately removes obsolete
  hostname generations and unowned address/role evidence. Shared IPs survive
  while another current owner retains the role. A removed/re-added endpoint
  receives a new generation; old completions cannot recreate its health.
  Active hostname history remains owned even before role discovery.
- Bootstrap/unrouted history is eligible after the existing **15-minute**
  stale interval; health operations sweep at that interval. On an active
  router, unrouted observations persist for at most two intervals; idle routers prune on
  the next due health operation, with no background timer or invented host
  count. Capacity therefore depends on current endpoints plus the unrouted
  attempt rate over that window. `HealthCapacity()` exposes records,
  unrouted observations and retirement/expiry counters. Historical service
  health is not current-route readiness.

**Repeatable measurements:** [capacity harness](pkg/domain/capacity_test.go),
[retained candidate checks](pkg/domain/identity_candidates_test.go) and
[2,048-endpoint churn](pkg/dcrouter/capacity_test.go). Go **1.26.9**, Linux
amd64 **6.12.111+deb13**, QEMU virtual CPU, **16** visible CPUs/GOMAXPROCS.
The synthetic cache uses two domains, users/groups and explicit name
collisions; each domain owns half the stated objects, plus two collision
records. Benchmark-only policy is 1h / 512 MiB / N+4 records, restored after
each fixture; **100K is not the default 10K global entry ceiling**.
Timings isolate the Domain cached-mapping stage, including authoritative and
reverse checks; they are not whole-RPC or live-fallback latency. Public
name/UID/GID/SID controls verify stable lookups share one candidate build.

| Workload | Parent -> Phase 10, mean of two runs |
|---|---|
| 1K warm / cold name | **62.19 ms -> 0.140 ms** / **66.41 ms -> 17.15 ms** |
| 10K warm / cold name | **731.17 ms -> 0.146 ms** / **724.00 ms -> 147.07 ms** |
| 100K warm / cold name | **6.047 s -> 0.093 ms** / **5.890 s -> 1.247 s** |
| 100K warm UID/GID/SID | **5.49-5.72 s -> 0.088-0.093 ms**, preserving reverse checks |
| 100K warm negative / ambiguous | **1.796 s -> 2.02 us** / **1.767 s -> 0.084 ms** |
| 100K warm / cold name allocation | **989.42 MB -> 16,160 B** / **989.40 MB -> 211.97 MB** per lookup |
| Candidate accounted retention at 1K / 10K / 100K | **472,626 / 4,709,376 / 47,076,876 B**, indexing **502 / 5,002 / 50,002** records; all budget assertions pass |
| Cancellation, three sustained runs | **394-419 ns, 80 B / 2 allocs -> 157-163 ns, 16 B / 1 alloc** |
| 2,048-host churn, three runs | **29.3-31.4 ms / 2,048 retained -> 2.9-4.4 ms / zero retained** |

Latency cases use count2 / benchtime3x, reporting throughput, allocation and
nearest-rank p50/p95 from three samples per run. At 100K the candidate warm-name
p95 is **0.116-0.129 ms**; these small shared-VM samples are not production-tail
or statistical-significance claims. Cold means invalidated candidate state,
not a cold OS page cache. CPU/heap profiles cover the same measured lookup
loops and fixture shapes: whole-run user+system CPU **1,005.25s -> 163.06s**,
peak RSS **362,532 -> 351,124 KiB**, including fixture/setup/refresh costs.

The logical 100K DB is **151,678,976 B**. Main fixtures use `/tmp` tmpfs;
an additional root-filesystem 100K warm-name count2/3x comparison records
**374,624 -> 374,592** output blocks and **zero** input blocks, with cached
reads and fixture writes. Root-filesystem name lookup remains **6.50-6.59s ->
0.095-0.098 ms**. OS counters are not physical-device IOPS/cold-storage SLOs;
no shared caches were dropped or host storage reconfigured.

Reproduce with the pinned toolchain and `GOPROXY=off`:
For the baseline, copy only the Domain/router capacity harness files into a
clean `8d55cce` checkout; do not copy the production changes. Candidate
retention controls run only against the current owner.

```sh
unset GOROOT
export GOTOOLCHAIN=go1.26.9 GOPROXY=off
go test ./pkg/domain -run '^$' -bench '^BenchmarkIdentityCapacity$' -benchtime=3x -count=2 -timeout=30m
go test ./pkg/domain -run '^$' -bench '^BenchmarkIdentityRefresh$' -benchtime=1s -count=2 -timeout=10m
go test ./pkg/domain -run '^$' -bench '^BenchmarkIdentityCancellation$' -benchtime=1s -count=3
go test ./pkg/domain -run '^$' -bench '^BenchmarkIdentityCandidateRetention$' -benchtime=1x
go test ./pkg/dcrouter -run '^$' -bench '^BenchmarkHealthChurn$' -benchtime=3x -count=3 -benchmem
```

**Refresh limit, not success-shaped throughput:** sustained parallel runs
ensure actual concurrent writes at every size. At 1K the candidate validates
**1,009-1,630** reads among roughly 1.4 million attempts; most are fenced.
At 10K/100K both implementations validate **zero** reads under this
continuous-write fixture. Writer throughput itself falls to about **7-8
refreshes/s** at 100K because existing refresh budget enforcement still scans
storage. A completed cold build requires a stable generation; more configured
capacity does not establish an available production workload. Budgets enforce
bounded metadata, and tests enforce one build per stable generation, exact
expiry and no stale/ambiguous answers, not invented SLOs.

**Re-evaluation:** [identity controls](pkg/domain/identity_candidates_test.go)
cover warm name/ID/SID duplicates, raw and in-flight writes, negative results,
closed storage, coalescing, cancelled builders/waiters, earliest expiry,
entry/byte limits, Unicode equivalence, foreign-domain corruption isolation
and concurrent duplicate insertion/removal. Existing last-checkpoint controls
now calibrate cold and warm paths separately. [Store controls](pkg/persist/revision_test.go)
cover every mutation/rollback/close and distinguish no-op maintenance from
actual pruning. [Retirement controls](pkg/dcrouter/retirement_test.go) cover
public SRV removal, shared/role-specific aliases, address replacement,
re-addition, stale outcomes and bootstrap expiry without inventing readiness.
Final controls pass 100 shuffled race repetitions; complete clean-export
qualification passes in **899s**. No dependency, LDAP facade, wire/golden or
maintained budget changes. Native Windows, production storage/load SLOs and
the separately authorized Phase 5 live qualification remain explicit boundaries.

### Phase 11 — Align delivery and maintained evidence (Q9)

**Prerequisite:** none for artifact correction; use Phase 8 checks where useful.

**Status:** **DONE** for local output and configured delivery contracts;
hosted provenance/promotion and F6 remain unqualified.

1. Reconcile Linux amd64/arm64 and Windows ZIP output, upload and provenance
   subjects with the documented release contract.
2. Add negative checks for each individually missing artifact, checksum/SBOM
   linkage, canonical release documents and reproducible archive bytes.
3. Add bounded documentation/link and toolchain-consistency checks where
   existing tests support them. Keep historical measurements clearly labeled;
   archive detailed run narratives in Git, not new planning documents.

The [packaging owner](internal/releasepkg/delivery.go) supplies exact whole-release
and per-platform path lists to the CLI/workflow. Finalization validates before
atomically writing checksums; read-only reverification checks all seven files.
Archives retain existing allowlists and deterministic metadata, are rebuilt for
byte equality, and require canonical source documents and command/version/target-
bound inventories. Windows now rejects swapped command identities; duplicate
inventory binding properties are refused. Both raw Linux commands are built
explicitly for static amd64 and match their archived, inventory-bound bytes.

Owner controls cover each missing/nonregular/empty/oversized required output,
each missing archive payload, stale canonical public files, corrupt/duplicate
manifests/checksums, wrong versions/targets, unrelated/ambiguous inventories,
noncanonical ZIP metadata and retained error causes. Real release fixtures and
the actual publication shell additionally check exact action output shapes,
all seven missing-file failures and a valid-but-different raw executable.
No-op ZIP rewrites remain byte-identical; invalid manifest fields/duplicate
entries are refused even when the manifest's checksum is recomputed.
Bounded canonical-plan links/stable anchors and maintained toolchain pins have
negative controls; historical measurements/toolchain provenance are unchanged.

**Exit met locally:** exact output shapes, reproducibility and the unchanged
complete gate pass. A platform download is explicitly a subset, never a complete
release. No hosted run, OIDC attestation, native Windows/arm64 execution or
promotion is inferred. F6/Phase 5 stays **BLOCKED / UNQUALIFIED** until its
separate authorized live gates pass.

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
