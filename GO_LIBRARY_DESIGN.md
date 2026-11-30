# Importable AD SDK and application separation

**Status:** L0-L7 complete within their offline qualification scope, including
replacement-free candidate archive consumption and release-readiness contracts.
Current SDK release: **v0.9.0**, immutable tag `ad/v0.9.0`; application releases
are independently versioned in the [changelog](CHANGELOG.md).
Repository access remains private; retained qualification receipts below are
historical/synthetic evidence, not live AD or production-broker/native SSPI
mutation verification.
**DNS track:** D0/D1 complete in explicit-server, source-bootstrap scope;
D2's private topology owner and D3's public facade are implemented and qualified
in offline private-fixture, source-bootstrap scope. D4's compatible adoption is
complete and qualified in offline compatibility scope. D5 is complete and
qualified in replacement-free offline candidate/native private-fixture scope,
including the full maintained gate and controlled measurements below. The
approved DNS client serves all names through qualified AD DNS servers, refreshes
on demand, and provides typed queries plus host/SRV lookups without answer caching.
**Historical L0-L7 source assessment:** `8cb881ebb71555e8111aac325906393ed235ccef`,
2026-10-28. The current opsctl capability assessment is recorded below.
**L0 baseline:** `b6361f3b0d93fe6fa9b19e20b35fb09c22512ce4`, 2026-10-28.
**Objective:** let another Go application reuse AD discovery, Kerberos and
protected LDAP queries without constructing the adbind daemon or importing
its host integration, protocol servers, POSIX identity engine or disk cache.

This document owns the proposed library migration. [REFACTORING.md](REFACTORING.md)
continues to own the project-wide backlog and external qualification gates.
Nothing here authorizes live AD tests, joining a host, publishing modules or
changing existing service behavior.

## 1. Recommendation and scope

**Principal selector addendum (v0.8.1):** dependency-light
`directory.UserByPrincipal` returns the existing opaque selector with validated,
escaped UPN/SAM or UPN/SPN alternatives. Original filter values and realm
constraints are preserved without adding an objectCategory restriction.
Ordinary and raced search-policy views retain complete per-lane lookup and
ownership semantics. Authentication provenance remains caller-owned; no
credential-owner dependency, arbitrary filters or consumer changes are added.
See the [selector contract and migration](ad/README.md#validated-user-principal-selectors-v081).

**LDAP read racing addendum (v0.8.0):** `Client.WithRacing` owns bounded,
separately closed single-use or pooled lanes while borrowing the parent's
discovery, credentials/broker, trust, profile and hooks. Complete reads compete
immediately; busy pooled lanes are skipped and cold setup may compete.
First complete usable/semantic response wins, without page/replica merging.
Losers are canceled and joined; in-flight canceled LDAP transports are retired,
so only healthy completed sessions can be reused. Topology and authentication
generation retirement preserve ownership/health policy. Explicit pinned
sequences and password-voting authentication do not opt into this policy.
The dependency-light public `readrace` scheduler is shared with adbind's
existing hedged authorized reads; password-bind voting remains protocol-owned.
See the [public racing contract](ad/README.md#opt-in-immediate-ldap-read-racing-v080)
for resource envelopes, lifecycle, observations and migration. Available in the
paired `v0.8.0` / `ad/v0.8.0` release; earlier tags and consumer applications
are unchanged.

**Broker authentication addendum (Phase 1, v0.6.0):** borrowed
`adclient.New` composition now accepts either SDK credentials or a public
`Authenticator`, never both. The chosen broker seam returns a per-operation
identity/generation/revocation lease and opaque `ldap.SecurityContext`; it does
not import an application's registry or require ccache files/raw clients.
Every facade operation, including warm reads and Refresh, acquires a grant.
Strictly increasing generations replace sessions/default-base metadata;
generation cancellation and post-hook/release result guards reject stale
returns. Close is terminal and drains only SDK-owned sessions/work; shared
brokers/locators remain borrowed. Idle revoked sessions lose eligibility
immediately and are physically closed at next admission/Close, without a
background worker. Existing SDK-owned constructors remain unchanged. See the
[public broker contract](ad/README.md#application-owned-broker-authentication-phase-1)
for trust, lifetime, error, privacy and migration semantics. Read profiles and
external synthetic capability integration are implemented below; actual opsctl
adoption remains application-owned.

**Pinned controller addendum (Phase 2, v0.6.0):** `Options.Endpoint` or
`Client.Pin` creates an explicit, independently closed LDAP lane sharing borrowed
authentication/trust/hooks, not discovery routing. Logical TLS/SPN hostname and
port stay separate from bounded numeric hints. An explicit borrowed resolver
may resolve the hostname lazily after admission; successful socket election
fixes one address for the sequence. LDAP failures are terminal, including idle
connection loss: no resend, discovery failover or silent reconnect. Authorized
generation recovery stays on the elected address and changes the instance-scoped
connection receipt. Copied per-read provenance identifies configured/discovered
target, numeric dial, observed peer and connection ID; callers retain protected
invocation-ID/USN metadata rather than inferring physical identity from hostname.
Pinned reads do not publish locator inventory/health; pinned Refresh is explicitly
unsupported. Existing KDC routing and ordinary discovery reads stay unchanged.
See the [pinned contract](ad/README.md#explicit-endpoints-and-pinned-dc-sequences-phase-2)
for admission, lifetime, privacy, metadata and remaining physical-identity limits.

**Bounded read addendum (Phase 3, v0.6.0):** immutable `ReadProfile` values
flow through composed/borrowed constructors, separate `WithReadProfile` session
lanes, pins, search views and typed projections. Finite validated limits cover
aggregate entries/estimated retained bytes, per-entry attributes, per-response
values and predecode message bytes/nodes. Explicit automatic/unpaged policy
preserves unpaged base reads and rejects conflicting caller paging controls;
binary/options and nonpaging request controls remain exact. Unsupported response
controls retain typed causes despite dependency error flattening.
One facade deadline includes queue, discovery, authorization, credential/ticket
stages and all pages. Default shared producers honor scoped budgets without
carrying broker grants; explicitly configured owner/attempt budgets remain
independent. SDK LDAP contexts replace competing response/handshake timers,
preserving earlier caller errors and bounded cancellation/drain.
No successful partial inventory, range aggregation, mutation API or consumer
application adoption is added. See the [profile contract](ad/README.md#configurable-bounded-read-profiles-phase-3)
for exact scopes, maxima, ownership, timing and compatibility.

**Capability integration addendum (Phase 4, v0.6.0):** the existing external
combined-consumer module now qualifies public broker admission, shared locator/
authentication/trust/hooks, independent ordinary/bulk sessions and pinned
1200-entry binary collection together. Two synthetic controllers provide
protected RootDSE/NTDS invocation/USN metadata. Tests combine target denial,
caller cancellation, idle generation recovery, terminal active revocation,
explicit restart, complete-read capacity errors, parent/sibling Close isolation
and paired truthful wire observations. Final pinned errors retain authorization
and cleanup causes, without weakening terminal sequence policy.
This uses real TLS and toy opaque/sealed contexts, not live AD/native SSPI or
production broker cryptography. No performance or replacement-free publication
claim is made. All four capability phases are complete only within this
synthetic read-adoption scope; opsctl/ztmail integration is not changed.
See [public integration](ad/README.md#public-capability-integration-phase-4)
for API/ownership/migration, exact limits/errors, commands and unverified behavior.

**Current implementation addendum (after v0.5.0):** `adclient.NewAD` now owns a
bounded memory-only discovery cache through `discovery/addns.NewCached`.
The original no-answer-cache statements below describe direct public DNS and
the earlier D1-D5 qualification, not this new composed discovery path. The
adapter reuses the existing wire store/flight lifecycle; a private `dnswire`
interface keeps cache implementations out of the public DNS core's compiled
closure. TTL dependency receipts permit sequential role/site locator reuse
without changing route health or publishing fake topology. Required alias,
SRV, address and SOA-negative lifetimes bound reuse; successful whole-lookup
validation precedes new question publication. Explicit composed refresh
invalidates once before rebuilding both roles, and DNS generation changes
invalidate dependent state. No stale fallback or disk/global cache is added.
Defaults/limits, ownership, observations and the measured synthetic 23-to-9
exchange comparison are maintained in the
[SDK discovery reuse contract](ad/README.md#bounded-discovery-reuse-and-migration-from-v050).

**Read-only service-ticket metadata addendum (v0.7.0):**
software ticket/context snapshots are captured from the exact selected
ticket/key within the serialized credential operation and retained independently
of secret/context disposal. An optional provider leaves the mandatory public
security-context interface unchanged. Typed field availability/provenance
separates ticket encryption, ticket session key, effective validity and SSPI
context attributes; no cache/TGT/credential-expiry inference or extra wire work.
Normalized KDC start-field presence and native ticket attributes have explicit
limitations. SSPI `Ticket.Expires` no longer mislabels context expiry.
See [metadata API and migration](ad/README.md#read-only-service-ticket-metadata).

### opsctl AD migration readiness (2026-11-13)

**Decision: the required SDK read capabilities and Phase 6a mutation API
prerequisite are implemented, published and qualified for offline opsctl
integration. No known Phase 6a SDK implementation or publication blocker
remains in adbind; no additional SDK release is required for this scope.
The entire migration and live-write rollout are not complete.** The earlier
"mutations not implemented" proposal is superseded by SDK v0.9.0.

This assessment compares the public SDK and its protected-wire tests with
opsctl's [migration requirements](https://github.com/otuschhoff/opsctl/blob/06911efc/doc/DESIGN_ADCLIENT_MIGRATION.md)
and [Phase 5 evidence](https://github.com/otuschhoff/opsctl/blob/06911efc/doc/ADCLIENT_PHASE5.md).
Those documents retain historical v0.5.1 gaps; their phase records establish
the later read cutover. At the initial inspection, committed opsctl baseline
`06911efc` used SDK v0.8.9 and its working tree contained an unfinished v0.9.0
membership draft. The subsequent execution below supersedes that draft's
unqualified status, not the historical baseline. This assessment records that
work; it does not authorize AD writes.

**Subsequent authorized downstream execution (2026-11-13):** opsctl's Phase 6a
membership draft has now been completed and qualified in offline worktree scope.
The focused repeated-race/action/ownership gate, all shipped v0.9.0 normal/race
tests with its selected graph, vet, fresh retrieval and Linux/Windows builds
pass on Go 1.26.11. Membership and schema/precondition reads migrate together
behind an explicit legacy-default setting. Persisted plans fence credential
generation and service/authority epochs; read-only reconciliation can freshly
authorize the original controller checkpoints without replay. The implementation
is not yet a committed consumer release or a live/native rollout approval.
The downstream Phase 6a receipt records broader GUI/MCP and intermittent
read-deadline failures reproduced on untouched opsctl `2074227f`; no full-suite
green claim or waiver is made.

The downstream action ledger now preserves result, provenance and error
together; later errors cannot relabel confirmed application as rejection.
Unknown executions are not replayed or sent through a legacy fallback.
Reconciliation reads the original controller/checkpoints and preserves the
apply receipts. A read-verified ambiguous dispatch remains
`partial` / `maintenance_required_after_reconciliation`: maintenance is not
automatically rerun. These behaviors are implemented and tested offline;
operational maintenance handling and rollout remain consumer responsibilities.

#### SDK requirement checklist

| Requirement | Status in published SDK v0.9.0 | Contract / evidence |
|---|---|---|
| Application-owned credentials and per-operation authorization | Met | Public `Authenticator` / `AuthenticationLease`, opaque protected contexts, generation revocation, exactly-once lease release and bounded drain; warm sessions still reauthorize. Optional `kerberos.NewBorrowedSecurityContext` accepts explicit in-memory material without secret files or hidden source selection. |
| Explicit controller affinity and provenance | Met | `Options.Endpoint`, `Client.Pin` and copied `EndpointProvenance` retain logical identity, numeric dial, peer and connection ID. Pinned failures cannot silently reconnect or change DC. Invocation-ID/USN validation remains application-owned. |
| Configurable complete bulk reads and independent workload lanes | Met | Validated `ReadProfile`, `WithReadProfile`, explicit paging/unpaged policy, aggregate entry/retained-byte limits, attribute/value/frame limits and one finite operation deadline. No successful partial inventory; separate lanes borrow shared owners. |
| Exact read compatibility | Met within documented policy | Raw binary attributes, options, filters/scopes and nonpaging request controls are preserved. `IgnoreSearchReferences` and `KeepPermissionRejectedSession` are explicit compatibility policies, not referral following or general error fallback. Range completion, ACL interpretation and snapshot publication remain opsctl-owned. |
| Bounded discovery/session reuse and opt-in safe read racing | Met | Shared topology/session ownership, revocation and lifecycle tests, public `WithRacing` and a bounded read scheduler. Read racing does not enable write replay or apply to pinned sequences. Application retry/SLO policy remains separate. |
| Explicitly enabled public add/modify/delete | Met | `Client.Mutate` and typed `MutationRequest` / `MutationResult` in `adclient` and `ldap`. The AD facade requires both a pinned endpoint and broker; disabled is the default. No raw pooled handle or private API bridge. |
| Owned binary values, critical controls and finite write bounds | Met | `MutationRequest.Snapshot` validates/copies before admission/I/O. Ordered changes, exact bytes and absent-versus-empty controls survive encoding. Independent attribute/change/control counts, aggregate values, conservative request bytes, response frames and total deadlines are bounded. Criticality is never downgraded. AD-specific control selection is caller policy. |
| Truthful write outcomes, typed causes and cancellation/revocation | Met | `not_sent`, `applied`, `rejected`, `possibly_applied`; physical tracking below TLS/GSS, joined pending writes and correlated LDAPResult evidence. Known replies survive later errors. Typed protocol/transport/protection/authentication causes and socket provenance are retained. |
| No ambiguous replay, referrals or hidden alternate writes | Met | No automatic replay, referral following, post-dispatch failover, dual/shadow writes or synthesized credentials. A failed dispatched facade mutation leaves its pinned lane terminal. Tests assert exact request/admission/dial counts and no subsequent replay. |
| Published prerequisite consumable through public imports | Met within release and downstream offline qualification | Immutable `ad/v0.9.0`, fresh module retrieval and public consumer qualification; no local SDK replacement/internal import is needed. Subsequent opsctl offline qualification passed with its selected LDAP-fork/Kerberos graph. |

The mutation contract is implemented in the [facade](ad/adclient/mutation.go),
[LDAP owner](ad/ldap/mutation.go) and private
[physical/reply tracker](ad/internal/ldaptransport/mutation.go). The
[LDAP wire matrix](ad/ldap/mutation_test.go),
[TLS/GSS tracking matrix](ad/internal/ldaptransport/mutation_test.go) and
[broker facade matrix](ad/adclient/mutation_test.go) cover all operations,
binary/control ownership, exact thresholds, invalid input, denial, cancellation,
generation changes, pre/partial/post-send failures, post-application loss,
malformed/wrong-ID/duplicate replies, referrals and no replay. A
[public external consumer](integration/library-consumers/combined/mutation_api_test.go)
checks method signatures and snapshot ownership without SDK internals.

#### Qualification and publication boundary

- Immutable [ad/v0.9.0](https://github.com/otuschhoff/adbind/releases/tag/ad/v0.9.0)
  resolves to `d5e9d1520778fe610dba664516a0b79f951df3b9`. Release qualification
  includes focused/full SDK normal/race tests, vet/lint, replacement-free
  consumers/archives, fresh module retrieval and cross-builds; see the
  [release record](ad/README.md#opt-in-pinned-mutations-sdk-090--phase-6a-prerequisite).
- Subsequent source `ce9c8dc0674004b8cd44a570a264fcb7b41f0f0c` passed
  [Linux and native Windows 2022/2025 CI](https://github.com/otuschhoff/adbind/actions/runs/43251780674).
  Active toolchains are Go 1.26.11; reachable vulnerability gates pass.
  The public production SDK code is unchanged from v0.9.0. Test-fixture,
  documentation and toolchain corrections on main are not retroactively
  included in the immutable tag. That CI result is separate from the subsequent
  downstream normal/race run of all shipped SDK packages under opsctl's graph.
- Build published v0.9.0 with `GOTOOLCHAIN=go1.26.11` or newer for
  GO-2026-6859. The tag retains Go 1.26.10 as its toolchain hint; the language
  minimum remains 1.26.0. The downstream work updated opsctl's application and
  qualification toolchain hints to 1.26.11 and used that patched Go for its
  offline tests/builds.
- Synthetic protected-wire tests and native SDK trust/lifecycle checks do not
  certify live AD mutations, production-deployment broker interoperability or
  native SSPI mutation cancellation. The offline downstream tests exercise
  opsctl's central broker with synthetic protected peers, not a domain-joined
  deployment. They do not supersede opsctl's explicitly deferred native Windows
  qualification.

#### Remaining consumer and rollout work, not SDK blockers

1. **Phase 6a membership release and remaining qualification (opsctl).** The
   authorized offline implementation and exact selected-graph gate now pass
   as recorded above. Broader baseline-suite failures, live/native evidence
   and operational maintenance/rollout disposition remain open. The LDAP
   replacement is
   `github.com/otuschhoff/ldap/v3 v3.0.0-20261111190322-c43b4b2bc628`, and
   opsctl selects a newer gokrb5 than the SDK manifest. Keep the independently
   qualified fork; do not confuse it with a prohibited local SDK replacement.
   Offline tests now prove stale-plan/generation/owner-epoch fencing, binary
   parity, one intended write, exact authorization/dial counts, bounded drain,
   endpoint-specific verification and replication-pending/error distinctions
   through the shared CLI/GUI/MCP action path. Keep that evidence distinct from a committed
   application release and the remaining live/native gates.
   Read-reconciled ambiguous dispatches still require deliberate maintenance
   handling. SDK receipts are not durable action IDs or proof of physical DC
   identity; any new write needs separate authorization after reconciliation.
2. **Phase 6b DNS and Phase 6c netgroup/automount/user creation (opsctl).**
   Migrate each family separately with its existing codecs, schema rules,
   idempotency, plans and verification. `addns`/`dns` remain query APIs, not
   DNS-record write helpers. Generic LDAP mutations can carry binary values
   but do not implement AD DNS codecs, password/account policy, ranged
   membership completion or multi-object transactions. Forward/PTR and
   user-plus-group changes are not atomic.
3. **Authorized interoperability and rollout evidence.** The mutation-phase
   gate requires separately approved disposable-lab writes, production-broker
   protection/control parity and platform-specific evidence where required.
   No live writes are authorized by this SDK task or this assessment. Keep
   the approved read cutover and its native-Windows deferral distinct from
   mutation certification. Performance optimization remains the recorded
   opsctl follow-up, not a new SDK SLO promise.
4. **Phase 7 (optional) and Phase 8 cleanup.** Kerberos-mechanics consolidation
   for HTTP Negotiate, CIFS, WinRM, renewal/persistence and native identities is
   independent of Phase 6 and is not proven by the LDAP broker seam. Retain
   those providers until separately qualified. Retire duplicate paths and
   rollout switches only after the appropriate phase gates and representative
   release cycle; no dependency/fork removal follows automatically.

**Conditional SDK extensions, not current Phase 6a prerequisites:** there is
no mutation result-control payload API, ModifyDN/extended-operation API,
transaction/exactly-once protocol, automatic reconciliation or application
schema policy. Requested response-control shapes are bounded/validated, but
their payloads are not exported. If a later family requires result payloads or
another operation, qualify an explicit public extension before migrating it;
do not export a raw connection or silently discard required evidence.

**Rollback:** disable SDK mutation enablement and drain active owners.
Route only newly authorized actions to a previously qualified writer after
reconciling in-flight/unknown outcomes; never dual-write. Pinning read-only
v0.8.9 is a software rollback, not reversal of directory changes. Preserve
read snapshots/checkpoints and independently authorize any compensating write.

### Module separation baseline

Start with **two independently buildable modules in this repository**:

1. Keep the existing root module as the adbind application and compatibility
   layer. Keep its command paths and release artifacts stable.
2. Introduce `ad/`, module `github.com/otuschhoff/adbind/ad`, containing small,
   explicitly owned SDK packages. Applications import a leaf package or an
   optional convenience client, never a daemon constructor.

The immediate target is **package-level dependency isolation plus separation
of application dependencies from the SDK module**. Do not start by creating a
module for every existing package. Offer stricter feature-module isolation as
an explicit later decision, described in section 9.

The first supported consumer is a sendmail-style application's recipient
resolver: discover DCs/KDCs, authenticate using a provisioned keytab, borrowed
FILE ccache or Windows process-logon Kerberos SSPI,
perform a bounded LDAP lookup and obtain a canonical mail address (primary
uppercase `SMTP:` proxy address, then single `mail` fallback). SMTP
delivery, queueing, submission policy and sendmail CLI compatibility belong
to that application, not this SDK.

Here, **credential/key checkout means a scoped credential or ticket lease**.
It does not mean reading a user's long-term key from AD, exporting machine
secrets, joining a machine, changing a password or rotating a keytab. If a
separate credential broker is intended, it needs its own authorized provider
contract; it must not be inferred from this use case.

### What "only its dependencies" means in Go

- Go builds the transitive **package import graph**, not every package in the
  repository. However, all platform-selected files of an imported package
  participate in its imports, even if a caller uses just one function.
  Linker dead-code elimination is not a package dependency boundary.
- A runtime flag, a smaller interface wrapping a large implementation or
  moving files into subdirectories without changing packages does not fix that.
- A shared `go.mod` still participates in module version selection and checksum
  resolution. Downloading its source archive also includes the module's other
  packages. A discovery-only import need not compile LDAP/Kerberos, but a
  single SDK module can still declare their module requirements.
- A separate SDK module removes application-only requirements from the SDK's
  own manifest. Separate feature modules are necessary if discovery consumers
  must also avoid LDAP/Kerberos **module requirements**, not just their code.

Success must state which of these boundaries has been verified. Do not claim
that a package split makes the module graph or source archive feature-minimal.

## 2. Current state and obstacles

Existing `pkg/...` packages are already public Go import paths. The problem
is their dependency and lifecycle contracts, not the lack of a `lib` folder.

Production `go list -deps -json` at the source above, without tests, found these
same-repository transitive package counts, excluding the imported package:

| Existing package | Linux/amd64 | Windows/amd64 |
|---|---:|---:|
| `pkg/dcrouter` | 7 | 8 |
| `pkg/krb5` | 10 | 11 |
| `pkg/ldapclient` | 23 | 24 |
| `pkg/domain` | 39 | 40 |
| `pkg/domaininfo` | 1 | 1 |

These are baseline observations, not future package-count targets. Import
reachability alone does not establish that an import starts a service.

| Source boundary | Concrete coupling to separate |
|---|---|
| [DNS client](pkg/dns/resolver.go), [DNS service](pkg/dns/resolver_service.go) | Resolution shares a package with UDP/TCP listeners and host-resolver integration; `NewResolver` obtains `persist.Global()` |
| [Router service](pkg/dcrouter/service.go), [persistence](pkg/dcrouter/persist.go) | Domain registry, primary domain and persistence use process-global owners |
| [Kerberos owner](pkg/krb5/owner.go), [service](pkg/krb5/service.go) | The application owner scopes the topology provider, reusable service, and legacy proxy state. Generation and operation services retain their separate lifetimes. The package also includes KDC proxy/listener and provisioning code. |
| [LDAP client](pkg/ldapclient/ad_client.go) | Construction reaches global DC routing. For ticket warmup, a client borrows a machine service or an explicitly supplied Kerberos owner's reusable service; a standalone non-isolated client owns its own. |
| [Query executor](pkg/ldapquery/executor.go) | Generic paging shares a package with POSIX-oriented converters and lookup behavior |
| [CLDAP wire code](ad/discovery/netlogon/wire.go) | At L0, parsing lived in the large LDAP facade; L2 moves it and bounded BER validation into the optional SDK leaf |
| [Utilities](pkg/netutil/), [logging](pkg/logging/), [stats](pkg/stats/) | Broad utility boundaries and global instrumentation retain dependencies; Windows selections also reach `windowsplatform` |

Useful prior art must survive extraction: role-specific route health and
retirement, bounded DNS fallback, cancellation-aware work sharing, EX CLDAP
validation, protected sessions, keytab selection, leased Kerberos clients,
generation fencing, complete paging and safe error propagation. Extract these
mechanics; do not replace them with a few `net.LookupSRV` and `ldap.Dial` calls.

### Downstream module blocker: the LDAP fork

[go.mod](go.mod) at L0 replaced `github.com/go-ldap/ldap/v3 v3.4.6` with
`github.com/otuschhoff/ldap/v3 v3.0.0-20260212000640-570560be831a`.
Go does **not** apply a dependency module's `replace` directives in an
importer's main module; see [Go module replacement rules](https://go.dev/ref/mod#go-mod-file-replace).
An external build can therefore select different LDAP code from this checkout.
L0 now reproduces a real compile failure with the declared canonical v3.4.6:
`InitSecContextWithOptions` is missing. This is not a cache/setup failure.

Before SDK release, use the consumer-correct dependency selected in L0 below.
The originally considered alternatives were:

1. Prefer a canonical upstream release containing the required fixes.
2. Otherwise publish/use a consistently named fork module, with its declared
   module path, internal imports, versions and SDK imports aligned.

Do not silently remove fork fixes or require every downstream application to
copy this repository's replacement. Local workspaces and main-module
replacements may bootstrap development, but cannot prove distributability.
Preserve TLS/GSSAPI, cancellation, paging and closed-session controls when
changing the dependency. Exposing vendor types also makes that vendor path
part of the public compatibility contract. In particular, today's
`ADClient.LDAPConn()` exposes `*ldap.Conn`: changing that dependency's module
path changes Go type identity. A wrapper cannot transparently alias two
different vendor paths. L0 must resolve this with canonical compatibility or
an explicitly approved API/version transition, not unsafe casts or an
undocumented break.

## 3. Target layout and dependency rules

The following is the **target** layout, not a claim that every path exists.
L1-L5 implement the module, observation/shared-work primitives, discovery,
Netlogon, Kerberos/keytab owners, protected LDAP/directory reads and narrow
application bridges, plus the optional combined facade and recipient example.
Later application/release work remains proposed:

```text
adbind/
  go.mod                         application + legacy compatibility module
  cmd/adbind/                    existing command paths
  cmd/adctl/
  internal/                      application composition, config, platform wiring
  pkg/                           existing daemon features / compatibility paths
  deploy/
  ad/
    go.mod                       module github.com/otuschhoff/adbind/ad
    go.sum
    observe/                     optional instance-scoped diagnostics
    compat/flight/               application-only shared-work compatibility bridge
    compat/dns/                  legacy DNS/cache/tier adapter boundary
    compat/router/               legacy router/state adapter boundary
    compat/berwire/              legacy bounded BER adapter boundary
    compat/credential/           legacy credential/cache/GSSAPI adapters
    compat/keytab/               legacy safe keytab/principal adapter
    compat/kdc/                  legacy KDC transport adapter
    discovery/                   DNS/SRV, DC roles, route health, site hints
    discovery/netlogon/          bounded unauthenticated CLDAP discovery
    kerberos/                    in-memory credentials, KDC transport, leases
    kerberos/keytab/             principal selection, safe read-only loading
    kerberos/discovery/          optional locator-to-KDC-provider adapter
    ldap/                        protected connection and bounded search
    ldap/gssapi/                 optional Kerberos-to-LDAP authentication adapter
    directory/                   AD metadata and schema-neutral unique reads
    adclient/                    combined AD DNS + credentials + LDAP application client
    internal/
      flight/                    existing cancellable shared-work mechanics
      conn/                      operation-owned transport/cancellation helpers
      dnsclient/                 shared wire cache, lookup and server-tier mechanics
      route/                     shared role health, ordering and callback ownership
      fileguard/                 minimal read-only file checks, OS-specific files
      keytabfile/                bounded loader and metadata-only selection
      credential/                shared leases, snapshots, tickets and GSSAPI
      kdc/                       bounded outbound KDC framing/failover
      berwire/                   bounded BER checks shared with Netlogon
    examples/admail/              small SDK-only recipient-resolution example
  integration/library-consumers/ separate-module acceptance fixtures
```

`pkg/` is not automatically moved wholesale into `internal/`. Inventory
existing public consumers first; retain compatibility for supported paths.
Do not introduce a root `ad` umbrella package that imports all SDK features.

### Allowed direction

| Package | Allowed SDK dependencies | Must not require |
|---|---|---|
| `discovery` | Minimal `internal` helpers, DNS wire dependencies | Kerberos, authenticated LDAP, disk persistence, listeners, host writes |
| `discovery/netlogon` | Discovery types, bounded BER/wire helpers | Full LDAP client, credential acquisition |
| `kerberos` / `kerberos/keytab` | Minimal helpers, required Kerberos/crypto dependencies | LDAP, discovery implementation, proxy server, provisioning |
| `kerberos/discovery` | `kerberos`, `discovery` | LDAP or daemon state |
| `ldapclient` | Minimal helpers, chosen LDAP implementation and trust support | Kerberos implementation, discovery, POSIX mapping, domain engine |
| `ldap/gssapi` | `ldap`, `kerberos` | Discovery or host integration |
| `directory` | `ldapclient`, LDAP syntax/AD metadata helpers | POSIX eligibility, SID-to-UID mapping, daemon object cache |
| `client` | The explicit feature packages/adapters above | Root application packages |

Every SDK package must be free of imports from root `pkg/`, `cmd/` and
application `internal/`. The root application may import the SDK; never the
reverse. The SDK manifest must not require the root application module.

Do not copy the existing `netutil` package into the SDK intact. Move only
needed primitives, keep one implementation owner, and leave listener draining,
child-process limits, host mutation and daemon endpoint registration outside.
Apply the same rule to `windowsplatform`: isolate the certificate/private-file
primitives genuinely needed for credentials/trust without importing service
installation or managed host state. Platform-native libraries may remain
legitimate dependencies of those specific primitives.

L2 extracts Netlogon's small wire vocabulary and BER validator with named,
specification-linked constants and the existing wire/fuzz tests. Neither
Netlogon nor its validator imports the full LDAP library. The parser and
transport remain the existing implementation, not a protocol reinterpretation.

## 4. Ownership, configuration and behavior contracts

### Instances, not process setup

- Each locator, credential owner and client has instance-scoped state.
  Constructing or closing one must not change another application's domain,
  DNS configuration, trust, cache, health or logging.
- Constructors validate options without starting listeners, changing files,
  running commands or making network requests. Network work begins with an
  explicit operation. Workers start lazily or through an explicit lifecycle
  API, and have a joinable owner.
- Pass DNS configuration/dialers, topology, credentials and optional state
  stores explicitly. An OS resolver may be read as an explicit/default input;
  discovery must never rewrite host resolver settings.
- Use in-memory bounded state by default. Durable state is an optional adapter
  owned by the application; no `persist.Global()`, default database path,
  YAML loader, environment mutation, signal handling or `os.Exit`.
- Prefer concrete public owners and small consumer-defined interfaces at real
  seams. Do not create a service locator or an interface for every struct.
  Shared helpers stay private; only independently useful capabilities are public.

### Credentials and lifetime

- Accept an explicitly provisioned keytab/principal/realm; support a dedicated
  service identity without requiring a machine join or root-owned daemon state.
  Preserve exact principal/enctype selection and safe, bounded file reads.
  Machine-join identity/pending-join checks remain enforced by the application's
  adapter; their absence from a generic SDK is not permission to bypass them
  in the daemon.
- Credential checkout returns an opaque lease, not an exported mutable
  `*gokrb5.Client`, keytab object, raw key or ticket-cache dump. Serialized use,
  expiry, rotation, reference counts and credential generation remain owned.
- GSSAPI contexts retain needed references until deleted; a confidential LDAP
  session must not release its authentication state just because Bind ended.
  `Release` is idempotent and cannot destroy state still used by another lease.
- Cache identity includes the relevant credential generation/source and
  security scope, not just a principal string. Keytab replacement invalidates
  old generations without interrupting unrelated owners.
- Borrowed credentials/locators remain caller-owned. A convenience constructor
  may create owned dependencies; document ownership per constructor.
- `Close(ctx) error` stops admission, cancels owned work and joins it within
  the caller's cleanup budget. Repeated close and outstanding leases have
  explicit semantics; report drain failure, never abandon invisible workers.
  Do not retain a request context as a long-lived client's lifetime context.
- Preserve best-effort secret clearing where available; do not promise complete
  zeroization of Go heap copies. The application's machine-identity SSPI
  transport remains unavailable unless its separate qualification gate is
  satisfied; the SDK's current-logon SSPI source is a distinct, explicit scope.

### Routing, protection and query semantics

- Discovery produces candidates and role/site preferences, not authenticated
  identity or service-health proof. Preserve SRV priority/weight, IPv4/IPv6,
  fallback timing, endpoint ports, health attribution, retirement and fences.
- Preserve concrete DC FQDNs for certificate verification and service SPNs.
  Do not substitute an IP or bare domain to make a protection failure disappear.
  Realm/domain mappings and cross-realm routing must remain explicit.
- DNS/Netlogon/site hints must not require a successful LDAP session first.
  Authenticated LDAP site refinement is an upper-layer adapter after bootstrap,
  not a circular dependency in the locator.
- Verified TLS remains the default. Keep existing native trust/revocation
  behavior and additional-CA semantics. Explicit `gss_seal` retains its existing
  confidentiality contract; do not add plaintext, NTLM or verification fallback.
  `tls_gss_seal` remains rejected, not a new combined mode.
- Preserve caller cancellation and existing bounded defaults, including the
  five-second operation budget. Sub-operations share the remaining total
  budget; retries/failover cannot restart the clock for each DC.
- Replay only safe, bounded reads under the existing failure classification.
  Do not replay password rejection, follow arbitrary referrals or accumulate
  partial results from different servers as a completed response.
- A canceled read must not close a connection borrowed by unrelated work.
  Define pool/connection concurrency explicitly and keep raw connection
  ownership behind the client.
- Zero results, ambiguous results, malformed data, incomplete paging,
  unavailable service, cancellation and credential/protection failures remain
  distinguishable, with wrapped causes available through `errors.Is/As`.
  Transport failure must never become "user not found".

### Diagnostics and compatibility

Accept an optional instance `*slog.Logger` and small optional observation hooks;
return authoritative errors regardless of diagnostics configuration. No global
logger reconfiguration, stderr output or HTTP metrics listener. The application
adapts existing logging/stats to these seams. Preserve fixed-cardinality
telemetry and redaction: no keys, bind payloads, complete entries or recipient
addresses in default diagnostics.

Keep the current Go minimum/toolchain policy initially. Do not combine this
migration with a runtime-version change, identity-policy change, dependency
upgrade unrelated to release correctness, or generic query framework rewrite.

## 5. Proposed public API shape

Discovery, Kerberos, protected LDAP/directory and combined facade surfaces below
are implemented by L2-L5. None is a published stable API. Finalize
release contracts against external consumers before declaring stability.

| Capability | Intended surface |
|---|---|
| Discovery only | `discovery.New(Options)`, `Locator.Locate(ctx, Request)`, owned endpoint snapshots and `Close(ctx)` |
| Kerberos only | `kerberos.New(Options)` with an injected KDC provider; `Acquire(ctx)` returns a lease supporting scoped service-ticket/GSSAPI use; no raw client accessor |
| Protected LDAP only | `adldap.New(Options)` from `ad/ldap`, with explicit endpoint/trust/binder; context-aware bounded searches and `Close(ctx)` |
| Kerberos LDAP bind | `ldap/gssapi` implements the small binder seam using a credential owner; no global default service |
| AD reads | `directory` supplies root-DSE/metadata and typed selectors with unique-result semantics, independent of Unix identity conversion |
| Convenient AD client | `adclient.New(Options)` composes borrowed dependencies; `adclient.NewKeytab(KeytabOptions)` owns its locator/credentials/connections; both offer `FindUnique(ctx, selector, attributes)` and `Close(ctx)` |

Do not reproduce every LDAP type in a new abstraction. Use a small owned entry
snapshot for common attribute reads. If advanced operations need raw vendor
types, put that escape hatch in a clearly named optional package and document
its dependency/version commitment; do not expose mutable pooled connections.

`discovery` accepts an optional probe seam; it does not import its
`discovery/netlogon` adapter. The adapter may depend on the parent package's
request/result types, and the convenience client wires it when selected.
This keeps the package graph acyclic and leaves DNS-only discovery independent
of Netlogon wire decoding.

The core Kerberos package consumes a small KDC-provider contract defined at
that seam; it does not import the locator implementation. The optional discovery
adapter translates endpoint snapshots. Likewise, the LDAP binder seam exposes
only the handshake operations needed by the adapter, not connection ownership.

The distinction between AD directory data and POSIX identity is mandatory:
reading `mail` must not require `uidNumber`, `gidNumber`, a SID mapper, home
directory defaults, membership enumeration or `domain.Domain`.

## 6. Sendmail-style consumer acceptance case

The convenience path should require only imports of
`github.com/otuschhoff/adbind/ad/adclient` and
`github.com/otuschhoff/adbind/ad/directory`, plus the application's standard
library imports. Discovery-only and Kerberos-only consumers use their leaf
packages and do not import the convenience client.

API sketch using the implemented constructors; the runnable
[admail example](ad/examples/admail/main.go) includes all error checks,
mailbox validation and independent bounded cleanup:

```go
trust, err := adclient.NewTrust(adclient.TrustPolicy{
    CAFile: "/etc/mailer/ad-ca.pem",
})
// Check err; explicit trust loading performs I/O.
ad, err := adclient.NewKeytab(adclient.KeytabOptions{
    Discovery: adclient.DiscoveryOptions{
        Domain: "example.test",
        DNSServers: []string{"192.0.2.53:53"},
    },
    Realm:     "EXAMPLE.TEST",
    Principal: "mailer@EXAMPLE.TEST",
    Keytab:    "/run/credentials/mailer.keytab",
    Trust:     trust,
})
// Check err; arrange ad.Close with a separate bounded cleanup context.
selector, err := directory.UserBySAM("alice")
// Check err.
entry, err := ad.FindUnique(ctx, selector, []string{"mail"})
// Check err; validate exactly one mail value before using it as a recipient.
```

The implemented example has explicit total deadlines and tests. It is not a
mail transport or a privileged credential provisioner.

Required behavior:

1. Use a configured domain scope and protected authenticated connection.
   `UserBySAM` escapes the value and constrains user/person objects; never
   interpolate user input directly into filters or infer a trusted DN from it.
2. Request only the attributes needed. For unique reads, two matches suffice
   to reject ambiguity; accept zero/one only after confirmed completion.
   Truncation, size-limit and interrupted searches are not unique success.
3. Missing user, duplicate user, missing `mail`, multiple `mail` values and AD
   outage are distinct results. Do not guess email from UPN/account name.
   Searching `proxyAddresses`, other domains or the global catalog is a
   separately selected policy, not a silent fallback.
4. Validate a single bare mailbox, reject CR/LF and display-name/header
   injection, and apply the mail application's address policy. Directory
   membership does not authorize relaying.
5. Authentication, TLS/KDC/DNS errors and timeouts become application-visible
   temporary/permanent failures according to its policy, not an empty address.
   The application owns sendmail exit codes and retry/queue decisions.
6. Reuse an owner in a long-lived process; close it in a one-shot invocation.
   No NSS/PAM/winbind protocols, mount operations, DNS/Kerberos listeners, root
   privileges, bbolt database or adbind configuration file are required.

## 7. Migration and compatibility strategy

- Extract one capability at a time, retaining one source of truth. The daemon
  adopts the extracted implementation rather than maintaining a second copy.
- Preserve current exported paths through aliases where truly compatible and
  adapters where signatures/ownership differ. Inventory external users before
  deprecation; do not assume all exported structs can become type aliases.
- Compatibility globals may remain in root application packages, delegating
  to its owned SDK instances. Never place compatibility singleton state in
  the new SDK or introduce an SDK-to-legacy import.
- Daemon configuration, existing effective defaults, persisted formats,
  reload generations, wire behavior, permissions and shutdown order remain
  unchanged. Application composition owns durable adapters and host behavior.
- Startup constructs owners before listeners. Shutdown stops admission and
  drains queries before closing connections, credential owners, discovery and
  application storage. Borrowed dependencies are not double-closed.
- This migration does not remove Phase 19's measured availability limits.
  Moving a cache into a library does not make full refresh at 100K fit five
  seconds. Any optimization requires its own measured contract.

## 8. LLM-executable implementation phases

**L0-L7 are complete in the offline scope; L8 is optional.**
The separately approved [AD-aware DNS track](#ad-aware-dns-track) starts with
design-only D0; D1's explicit-server core is implemented and qualified. It does not implicitly
authorize L8 module splitting or change any completed L0-L7 contract.
Each ends in a reviewable commit containing
tests, directly related documentation and a bounded evidence summary. Do not
implement all phases in one unreviewable file move.

### L0. Freeze contracts and resolve distribution decisions

**Complete, scoped to the approved inventory/decision phase.** No SDK package,
production dependency, application lifecycle or released API changes in L0.

#### Frozen scope and compatibility inventory

The selected public boundaries are `pkg/dns`, `pkg/dcrouter`,
`pkg/domain/discovery`, `pkg/keytabutil`, `pkg/krb5`, `pkg/ldaptransport`,
`pkg/ldaputil`, `pkg/ldapclient`, `pkg/ldapquery`, `pkg/domaininfo` and
`pkg/domain`. [The test-owned inventory](internal/librarycontract/inventory_test.go)
captures platform-selected production declarations (functions/method signatures,
exported fields, aliases, interfaces, constants and variables), direct and
transitive imports, test imports/variants, source filenames, globals, `init`,
goroutine launch sites and exact direct maintained callers.

The source-bound `library-l0-contracts.json` receipt covers Linux/amd64 and
Windows/amd64 with CGO off, records Go version/dirty state and rejects a source
hash different from HEAD. Both select 102 production files and 674 grouped
exported declarations across these eleven boundaries; test selections contain
133/127 files and 352/357 graph nodes respectively. A grouped declaration is
not a symbol count. Platform-native transitive APIs and all external users are
not claimed exhaustively enumerated. Existing public paths are treated as
potentially consumed; absence of a known external caller is not removal permission.

| Existing compatibility surface | Migration disposition |
|---|---|
| DNS `Resolver`, caches, tier manager, `Config`, `ResolverOptions`, lookup helpers and global setters | Keep legacy signatures/default semantics in root wrappers; SDK owns private instance state |
| Router `Router`, `DC`, role values, callbacks/subscriptions, health and snapshot APIs | Retain role/retirement/error contracts; do not make callback registration an SDK singleton |
| Discovery `EnsureDomainDiscovered(string) error` | Keep its compatibility wrapper; new context-owned locator does not inherit the wrapper's empty-domain no-op |
| Keytab metadata/selection and join identity/pending checks | Extract read/selection mechanics; retain joined-machine validation in application adapters |
| Kerberos `Config`, service/cache interfaces, `ClientLease`, GSSAPI methods | Keep legacy raw-client fields/methods and `Close()` signatures outside SDK; expose opaque SDK ownership instead of incompatible aliases |
| LDAP `Config`, constructors, `WithContext`, `Search`, paging, `LDAPConn`, exported aliases and converters | Preserve legacy vendor-type identity and request/result behavior; do not alias different ownership models |
| Query/metadata helpers and domain facade | Retain existing callers; generic reads move separately from POSIX/trust/membership and daemon refresh |

The exact caller map is computed from `go list` imports, not substring matches
or source grep. Linux direct importer counts for DNS/router/Kerberos/LDAP client/
transport/query/keytab/domain are **11/12/9/6/13/3/7/7**. Callers include daemon,
control/diagnostic commands, domain, join/reconfigure, proxy composition,
Windows service/install and test infrastructure. The receipt also records the
Windows selection. Moving the source requires adapting those actual owners,
not just changing the daemon's imports.

#### Current ownership and effects, not inferred import behavior

| Owner / trigger | Current effect and required extraction boundary |
|---|---|
| DNS `servers.go:init` | Reads OS DNS configuration at import time; does not start a listener. SDK must defer that read to explicit construction/input |
| DNS resolver construction/global initialization | Reads resolver configuration, topology provider and global persistence; global publication is first-initialization-owned |
| Router discovery/site/health APIs | Global domain/site registries, role-check sharing, DNS/TCP probes, callback workers and optional persistence; callbacks may outlive registration changes |
| Kerberos owner/provider/cache constructors | Each application owner selects its topology provider and lazily creates its reusable service. The default provider reads the standard DC router. A memory cache starts its pruning worker and creation flights; `ClientCache.Close(ctx)` owns joining. |
| Kerberos operation service | Five-second operation-owned context, explicit keytab reads, KDC traffic and serialized leases; not a new long-lived SDK constructor |
| LDAP construction and reads | Construction dials/authenticates, loads host/additional trust, may prepare default credentials and establishes router state. `Isolated` is not a general no-globals/no-cache guarantee |
| LDAP `persistentSearcher` | Copies the request, adds `objectClass`/`objectGUID`, and may write optional global cache after completed reads; the schema-neutral SDK path must not inherit mandatory cache projection |
| LDAP ticket warmup APIs | Launch asynchronous joined/trusted-domain work against global routing/credentials; current `ADClient.Close()` closes the connection, not a joined SDK worker tree |
| Explicit DNS/KDC services, provisioning and host integration | Listener binding, managed files and platform installation remain application-only; deprecated unowned resolver writes already reject rather than silently mutate |
| Logging/stats/platform helpers | Retain application adapters; importing a closure is not evidence that every reachable operation executes |

The static receipt records 54/59 top-level variable names and 53 `go` launch
sites in the selected Linux/Windows production sources. These include error
sentinels and test hooks; they are not counts of live singletons or workers.
The one selected `init` is the DNS configuration read above. L1-L4 must trace
transitive helper effects as they move; this is not a whole-module side-effect
certification.

#### Defaults and error baseline to preserve

| Existing behavior | Frozen distinction / control |
|---|---|
| DNS legacy lookup timeout 2 s and fallback 20 ms; wire-cache cap 4096 entries / 16 MiB | Low-level `ResolverOptions` values are forwarded, including zero delay; do not conflate comments, application defaults and wire policy |
| Discovery operation 5 s; role probe 2 s; success/failure cooldown 30 s / 1 s | Cancellation is not unavailable/no-record success and must not install a retry cooldown |
| LDAP constructor/search 5 s, connection I/O 2 s, default page size 1000 | Preserve shortened caller budget, request copies, paging control ownership and incomplete/closed-session errors |
| TLS verification/default protection and explicit sealing | Preserve exact DC/SPN/realm, trust/revocation and no downgrade; native SSPI remains unavailable |
| Kerberos cache 16 clients, TTL 15 min, pruning every second; operation/lease use 5 s | Distinguish capacity, expiry and cancellation; release cannot destroy another active operation |
| `ADClient.Close()` / `Service.Close()` versus cache/service context shutdown | Legacy void close cannot silently become an error-returning alias; SDK has its own explicit drain contract |
| Generic mail search | Does not require UID/GID/SID; zero and duplicate results are returned raw, missing `mail` is not a fabricated address; unique/mail policy remains future upper-layer work |
| POSIX mapping and errors | Keep strict invalid/ambiguous mapping separate from not-found and revision fences; no new mail API may route through POSIX eligibility |

[The new mail baseline](pkg/ldapclient/library_contract_test.go) checks successful,
absent, duplicate, missing-mail and size-limit-error outcomes over a real private
protected LDAP fixture. It checks escaping of metacharacters, scope, caller
request preservation and the **current three-attribute wire projection**.
Its setup uses the existing explicit anonymous fixture override, not proof of
production machine authentication. Existing GSSAPI/TLS/lease/search fixtures
provide those separate controls. The future SDK's mail-only projection is an
intentional new boundary; root legacy cache projection remains unchanged.

#### LDAP release decision: canonical path, exact existing source

**Selected:** `github.com/go-ldap/ldap/v3
v3.4.13-0.20260212000640-570560be831a`, without an LDAP replacement. This is the
canonical version of the already selected source commit, not a speculative
upgrade to a newer release. Both the fork and canonical archives contain
**43 identical Go files plus identical `go.mod`**, verified by per-file SHA-256
in [the reproducible archive control](internal/librarycontract/provenance_test.go).
The commit is also present in public upstream. There are **zero fork-only Go
changes** to port for this pin.

| Required interface/mechanic | Distribution conclusion |
|---|---|
| `SearchAsync`, connection close state and paging | Existing cancellation/completion controls retained |
| `GSSAPIClient.InitSecContextWithOptions` and `Conn.GSSAPIBindRequestWithAPOptions` | Required AP-options APIs absent from declared v3.4.6; present in the selected canonical commit |
| Protected record framing and GSSAPI context ownership | Owned in adbind transport/Kerberos code; do not attribute them to undocumented vendor fork patches |
| Exported `*ldap.Conn`, request/result types | Canonical import path remains unchanged, so no vendor-path type-identity transition is required |

A fresh temporary main module with **only an adbind source replacement**, no
LDAP replacement and `GOWORK=off`, selects canonical v3.4.6 and fails to compile
at the actual missing API. Explicitly requiring the selected canonical version
builds the same consumer successfully. Both are offline after explicit cache
preparation; initial missing-module failures were not counted as API evidence.
[The consumer fixture](internal/librarycontract/testdata/consumer/main.go)
type-checks discovery, credentials, LDAP construction and raw connection
compatibility without opening a network connection.

An alternate manifest dropping the fork replacement and selecting this exact
canonical version also passes the same discovery/bind/lease/query owner
controls as the existing manifest, count3 under race. Root `go.mod`/`go.sum`
stay unchanged in L0. L4 adopts that exact canonical dependency in both modules
and removes the root LDAP-fork replacement; only the unpublished local SDK
source bootstrap remains. A later upgrade needs its own parity checks.
Do not publish the SDK with the old v3.4.6 requirement and an ineffective
dependency `replace`, or switch exported types to the fork's repository path.

#### Frozen dependency deny lists and consumer matrix

For **all** SDK packages, forbid transitive imports of
`github.com/otuschhoff/adbind/{pkg,cmd,internal}/...` (three actual path prefixes,
not a Go wildcard). Deny SDK manifest requirements on the root application,
Cobra/pflag, YAML, bbolt, D-Bus, systemd and service/install modules. Platform
certificate/file primitives and their necessary native bindings are allowed;
this is not a ban on all Windows packages or `x/sys`.

| SDK production closure | Additional forbidden packages/modules |
|---|---|
| `ad/discovery` | Kerberos implementations (both gokrb5 module paths), LDAP implementations (canonical and fork), `ad/ldap`, `ad/directory`, `ad/adclient`, its Netlogon adapter |
| `ad/discovery/netlogon` | Full LDAP and Kerberos modules; use bounded wire helpers, not LDAP facade imports |
| `ad/kerberos` and keytab leaf | LDAP, directory/client, discovery implementation and discovery adapter |
| `ad/ldap` | Kerberos, discovery implementations, directory/client and its GSSAPI adapter |
| `ad/directory` | POSIX/domain engine, Kerberos/discovery implementations and convenience client |
| Optional adapters / `ad/adclient` | Application packages; only explicitly composed SDK dependencies are allowed, and parent leaves must not import their adapters |

L1 adds graph enforcement as packages exist; a missing SDK is not a passing
dependency gate. Distinguish production, same-package tests and external test
variants; adapters' synthetic fixtures may have broader test-only dependencies,
but may not mask a production violation. The initial SDK manifest may include
LDAP/Kerberos requirements even for discovery consumers. Stronger module-level
isolation remains optional L8, not a new requirement silently added to L1.

| Separate consumer | Acceptance proof / rejection control |
|---|---|
| Discovery only | Build without LDAP/Kerberos/application imports; inject private DNS/SRV/Netlogon responses and role failures |
| Kerberos only | Build without LDAP/discovery implementation; inject KDC provider and private synthetic KDC; expiry/rotation/release controls |
| Fixed-endpoint LDAP | Build without discovery/Kerberos unless selected adapter; protected private transport, cancellation and complete search controls |
| Combined recipient lookup | No POSIX mapping/database/listener; scoped unique lookup and distinct absent/ambiguous/missing-mail/outage behavior |
| Two simultaneous owners | Close/rotate/cancel one without changing the other's routing, credentials, trust or connection |
| Candidate archives | `GOWORK=off`, SDK obtained from private file proxy, no SDK/fork replacement or sibling checkout; wrong dependency pin must fail |

The original L0 external-consumer test is a **source-replacement compile probe**.
L2-L4 add runnable, source-isolated discovery, Kerberos and LDAP consumers;
none proves archive/release qualification. L5 adds the combined example and
L7 supplies independent archive consumption. Keep isolated
module roots/outputs, offline prepared dependencies and explicit status codes;
do not install modules automatically during the normal offline gate.

#### Reproduction and phase handoff

With the pinned Go toolchain and prepared dependencies:

```sh
ADBIND_LIBRARY_BASELINE_SOURCE="$(git rev-parse HEAD)" \
ADBIND_LIBRARY_BASELINE_OUTPUT=/absolute/private/new-contracts.json \
  go test ./internal/librarycontract -run '^TestCaptureLibraryBaseline$' -v -count=1 -timeout=5m
ADBIND_LIBRARY_LDAP_EQUIVALENCE=1 \
  go test ./internal/librarycontract -run '^TestLDAPSourceEquivalence$' -v -count=1
ADBIND_LIBRARY_CONSUMER_LDAP_VERSION=v3.4.6 \
ADBIND_LIBRARY_CONSUMER_EXPECT=missing-ap-options \
  go test ./internal/librarycontract -run '^TestExternalConsumerLDAPSelection$' -v -count=1
ADBIND_LIBRARY_CONSUMER_LDAP_VERSION=v3.4.13-0.20260212000640-570560be831a \
ADBIND_LIBRARY_CONSUMER_EXPECT=build \
  go test ./internal/librarycontract -run '^TestExternalConsumerLDAPSelection$' -v -count=1
```

The opt-in controls do not download modules or run live AD. Prepare missing
public archives explicitly before using them. Normal parser/source and mail
controls run in the maintained gate. Receipts are private evidence, not a
multi-megabyte checked-in API dump or an automatic API-change prohibition.
Review the old receipt before extracting a boundary and retain a new source
receipt after each intentional change.

Primary evidence: `library-l0-contracts.json`, the original/canonical
`library-l0-*-contracts.log` and additional-control logs, the final downstream
consumer logs and `library-l0-mail-final-race.log`. Earlier setup, provenance
and overstrict new-fixture failures are retained; they are not product defects.
The standalone first caller report was incorrect and is superseded by the
tested exact-import caller map in the contracts receipt.

#### Final verification and scope reassessment

The final unchanged `make check` passed with Go 1.26.9 over all 84 maintained
Linux packages: formatting/tidy, pinned Staticcheck and GolangCI-Lint,
resources/query-support, command builds, short tests, vet, both fixed-seed
race passes at count2 and random-shuffle race at count3. Package deadlines
remain 120 s, with automount at 300 s. The uncapped default-lint inventory
remains exactly the Phase 19 backlog: 1158 findings (950 errcheck, 152
staticcheck, 56 unused), zero added/removed duplicate-preserving diagnostic
tuples and no load errors. That existing backlog is not a clean default-lint
claim.

Windows/amd64 maintained-package configured lint passed. Selected new
contracts and keytab/search controls also passed natively on Linux/386 at
count3; Windows/amd64 contract and LDAP tests and Linux/arm64 contract tests
cross-compiled only. These are not native Windows/ARM test results. The
final source-equivalence and negative/positive consumer probes passed;
the mail baseline passed count10 under race after the final test cleanup.
Evidence is retained in `library-l0-make-check-final.log`,
`library-l0-default-final-comparison.txt`, `tolibrary-l0-platform.log`,
`tolibrary-l0-source-equivalence.log`, the `library-l0-consumer-*-verified.log`
pair and `library-l0-mail-final-verified.log`.

Reassessment covered every L0 exit below and corrected the initial caller
calculation, overstrict mail projection assertion and one new test-only lint
finding. No remaining L0-scope findings were identified. This does not certify
unextracted SDK ownership, satisfy later consumer/archive gates, or erase
pre-existing application limitations.

**L0 exit:** supported consumer scope, legacy compatibility, ownership/effects,
errors/defaults, package-versus-module deny rules, exact canonical dependency
and separate consumer acceptance design are frozen above. New API signatures
remain proposals until their extraction prototypes are verified. No SDK,
root dependency switch, module publication, live AD or Phase 20 execution is
claimed by this freeze.

### L1. Establish the SDK boundary and minimal primitives

**Prerequisite:** L0.

**Complete, scoped to boundary and shared-work ownership.** The independent
[SDK manifest](ad/go.mod) uses the existing Go 1.26.0 minimum / 1.26.9
toolchain and currently has **no external requirements or replacements**.
There is no `ad/go.sum` until external dependencies are needed. No discovery,
Kerberos or LDAP feature API is implemented by this phase.

#### One implementation owner, narrow compatibility

[Private shared work](ad/internal/flight/flight.go) owns the existing
`netutil.Flights` mechanics. The root's public `Flights` name is an alias
through [the compatibility bridge](ad/compat/flight/flight.go). The bridge is
necessary because Go's `internal` rule prevents the parent application module
from importing `ad/internal/flight` directly. It exposes no feature facade
and imports no root package. This deliberate additional target-layout package
avoids either duplicating the mechanics or making a general utility package
part of the supported SDK feature surface.

The root manifest requires the unpublished SDK at `v0.0.0` and explicitly
replaces it with `./ad`. This is a main-application-only development bootstrap,
not independent archive/release consumption. No `go.work` is required. The
current L0 LDAP consumer probe now supplies both application and SDK source
replacements, while still forbidding inherited/copied LDAP replacements.
The L0 canonical dependency decision and the root's existing LDAP replacement
remain unchanged; the SDK does not yet need LDAP.

| Primitive contract | Implemented behavior |
|---|---|
| Zero-value owner / construction | No worker, network, OS configuration read, file write or global publication |
| Shared operations | Same-key work shares only within one owner; a named five-second total budget is preserved; request contexts are not retained as owner contexts |
| Caller cancellation | One caller cannot cancel another waiter; the last waiter cancels and joins its worker, preserving legacy behavior |
| Owner `Close(ctx)` | Stops admission permanently, cancels and joins all workers; timed-out cleanup returns its context error and may be retried |
| Retired flights | Owner tracks workers even after their last waiter leaves the pending-key map; same-key replacement cannot hide an older draining worker |
| Repeated/concurrent close | Safe; already-drained close succeeds even with an expired cleanup context; closing one owner cannot affect another |
| Cooperative shutdown | Go cannot terminate an uncooperative function; Close reports its drain failure rather than pretending success |

[Instance diagnostics](ad/observe/observe.go) accepts an optional logger and
synchronous hook. Neither is installed globally or closed by the SDK; hooks
must be concurrency-safe, prompt and not reenter their owner's Close.
Completion events report a constant operation name, bounded outcome and
duration, never shared keys, error messages, queries, addresses or credentials.
Returned errors remain authoritative even without diagnostics. Future feature
constructors consume this seam rather than introducing global logging.

#### Maintained gates and enforced boundaries

The root gate retains its explicit `./pkg/... ./cmd/... ./internal/...`
selection, original race seeds/counts and automount deadline. `make check`
also runs `sdk-check`; `make quality` includes `sdk-quality`. The SDK targets
explicitly enter `ad/` with `GOWORK=off`, use the same pinned linter versions
and root configuration, and cover format/tidy/build/tests/vet plus both
fixed-seed count2 and random count3 races. SDK formatting checks every Go
source, including platform-excluded files. Root scratch programs stay excluded.
`make security` also enumerates the SDK. Linux CI and both native Windows
jobs explicitly prepare, build and check both modules; SDK changes do not
silently disappear behind the root module's `./...` boundary.

[Boundary controls](internal/librarycontract/sdk_test.go) independently load
SDK production and test graphs for Linux/Windows amd64 with CGO off, without
a workspace. They reject application dependencies even through transitive
or test-only imports, forbidden manifest requirements/replacements, the wrong
canonical LDAP pin when needed, and feature/adapter back-edges from leaves.
Tests may use broader feature fixtures, but cannot pull in the application.
Rejection controls cover these distinctions, including versioned YAML and
service modules. The absence of SDK packages cannot satisfy the gate.
The root-owned graph checks run in the full maintained gate; standalone SDK
tests exercise primitives without requiring the parent application checkout.

**Exit:** independent SDK build, no application imports, preserved root
behavior and two-owner cancellation/close controls are implemented. No whole
utility/logging/platform package was moved. Tests additionally cover error
identity, operation-budget enforcement, last-waiter drain, same-key replacement,
expired/repeated/concurrent cleanup, independent diagnostics and redaction.

#### Verification and reassessment

The final complete two-module `make check` passed with Go 1.26.9: all original
84 root packages plus three SDK packages, both fixed-seed count2 races and
random count3 races, unchanged 120 s / automount 300 s deadlines. The SDK
flight/observation implementation has 100% measured statement coverage in
count10 race controls; that is coverage of these primitives, not future AD
features. SDK tidy/build/vet/count3 races also passed from an isolated copy
containing only `ad/`, outside the application checkout, with `GOWORK=off`;
`go list -m all` selected only the SDK itself.

Uncapped default lint remains exactly the root baseline of 1158 findings
(950 errcheck, 152 staticcheck, 56 unused), zero added/removed
duplicate-preserving diagnostic tuples and no load errors. SDK default lint
has zero findings. Configured lint passed for both Linux and Windows
selections. Linux/386 SDK and compatibility/boundary tests passed natively
at count3. Windows/amd64 and Linux/arm64 SDK builds and test cross-compilation
passed; native Windows/ARM execution is not claimed. Both external LDAP
selection probes still pass with the explicit two-source bootstrap.

An earlier full gate failed once in random-shuffle
`TestLinuxProtectedLDAPExecutable/tls-winbind-false`: a ranged read correctly
returned the cache-generation fence instead of the test's expected success.
The recorded seed `1793215780008461846` subsequently passed count3 and count10
on both an untouched parent archive and this implementation. Attribution
remains unproven; neither a fixed regression nor a proven pre-existing defect
is claimed. No fence, test assertion, seed, count or timeout was weakened.
The failed receipt is retained alongside the passing full recheck.

Reassessment added controls for draining same-key replacement workers,
nested feature/helper back-edges, versioned YAML requirements and SDK
tool-missing/version/failure propagation. Newly introduced default-lint
findings were corrected. A fresh source-bound `library-l1-contracts.json`
inventory found no selected legacy production API changes on either platform.
Evidence includes `library-l1-independent-sdk.log`,
`library-l1-sdk-coverage-final.out`, `library-l1-default-final-comparison.txt`,
`library-l1-final-*.log`, `library-l1-make-check-final.log` (the failed run),
`library-l1-*-generation-*.log` (parent/current controls) and
`library-l1-make-check-recheck.log` (complete pass). All L1 exit criteria are
met; no reproducible L1-specific defect remains. The unattributed intermittent
test failure and all later feature/release qualification gates remain explicit
limitations, not erased by a passing rerun.

### L2. Extract instance-owned discovery

**Prerequisite:** L1.

**Complete within the offline, source-bootstrap scope below.**

**Objective and ownership.** [The concrete locator](ad/discovery/locator.go)
owns one domain's bounded memory cache, shared operations, endpoint inventory
and health. [Private DNS mechanics](ad/internal/dnsclient/) and
[router mechanics](ad/internal/route/) are shared with the legacy application
through narrow `compat` bridges; the algorithms are not copied into a second
implementation. Root packages retain global registries, metrics/logging,
the richer LDAP/Kerberos error classifier, listeners, host policy and durable
storage. The [state adapter](pkg/dcrouter/persist.go) preserves the existing
v1 cache keys and JSON formats. Full application adoption remains L6.

**Public contract and decisions.**

- `discovery.New(Options)` validates explicit ASCII domain/site/DNS options
  without network, filesystem/configuration reads, listeners or workers.
  Supply DNS servers or a borrowed cancellation-aware `Resolver`, never both.
  Owned DNS uses the extracted UDP/TCP, correlation, CNAME, TTL, invalidation
  and tier/fallback controls. Zero fallback delay means immediate fallback.
- `Locate(ctx, Request)` selects LDAP or Kerberos within one five-second
  total shared-work budget. Results preserve concrete FQDNs, advertised
  nonzero SRV ports, priority/weight, IPv4/IPv6 and site preferences.
  Identical records are deduplicated; one endpoint retains its lowest
  priority and combined distinct weights at that priority, with overflow
  refusal. Unlike legacy best-effort facades, the new API never substitutes
  an IP or bare domain on discovery failure, or calls TCP reachability
  authenticated identity. Unresolved candidates are omitted with explicit
  issues; no resolved candidates is an error.
  Only authoritative absence retires existing inventory; mixed, temporary
  and timeout errors preserve diagnostic state and the original error chain.
- Defaults are 256 controllers per role and a 4,096-entry/16 MiB wire cache.
  Each raw SRV response and the combined distinct endpoint set are bounded;
  configurable controller capacity is 1..4,096. DNS tiers allow 32 servers
  each and a host allows 64 addresses. Excess data returns `ErrCapacity`,
  including a partial response that would otherwise hide an address limit.
- `Request.Refresh` invalidates role SRV and known host records. A borrowed
  resolver must implement `Invalidate(string)` or refresh is rejected.
  Refresh re-probes inferred site hints; an explicitly configured site stays
  fixed. Optional hint/site failures appear in `Result.Issues`, not hidden
  success-shaped fallback errors.
- `BeginAttempt`/`FinishAttempt` use single-use owner-scoped tokens and
  FQDN:port/role health keys. Retirement and IP replacement fence stale
  results; arbitrary/foreign/stale-address candidates are rejected.
  Backoff, recovery and protection revisions retain the existing router
  semantics, including late protection evidence after a newer health result.
  `Snapshot` returns owned diagnostic slices without I/O.
- `Close(ctx)` stops admission, cancels and joins owned work, and reports
  incomplete drain. Repeated close may finish that drain. Shared
  [transport cancellation](ad/internal/conn/) also joins an already-running
  close callback. Borrowed resolvers/dialers/probes/hooks are never closed.
- [Optional Netlogon](ad/discovery/netlogon/) retains bounded EX parsing,
  malformed/truncated datagram and result/error controls without LDAP or
  Kerberos imports. `netlogon.NewProbe(Options)` composes unauthenticated
  site hints with a locator using copied endpoint addresses and UDP/389,
  independently of an endpoint's LDAP/Kerberos service port. A nonempty
  foreign domain hint is rejected. Authenticated site refinement stays out.

**Compatibility and acceptance.** Root DNS/router/CLDAP facades delegate the
extracted mechanics while retaining legacy defaults, error identities,
persisted data and legacy LDAP URL port behavior. Core lifecycle/health and
wire/fuzz controls move with their implementation; application registry,
persistence and compatibility assertions stay root-side.
[The separate consumer](integration/library-consumers/discovery/) is built
against an isolated SDK source copy, checks Linux/Windows dependency graphs,
and runs two independent owners from an empty read-only working directory.
Plain discovery imports neither Netlogon/BER nor LDAP/Kerberos/bbolt/daemon
packages. This is source-bootstrap consumption, not L7 archive/publication
proof. The SDK module still declares the optional BER dependency.

**Acceptance and reassessment.** The unchanged whole-project `make check`
passes with both fixed shuffle seeds/count2, random count3 and existing
120s/300s deadlines. Linux/Windows configured lint, native Linux/386 controls,
the canonical downstream LDAP consumer and independent discovery consumer
pass. Each Windows/amd64 and Linux/arm64 SDK cross-build checks 12 packages
and produces eight test binaries; these binaries are not executed. The
uncapped default-lint comparison preserves duplicate findings: root
1,158 to 1,138 (20 removed, none introduced), SDK zero. Fresh statement
coverage combines SDK and legacy adapter controls: discovery 311/321
(96.88%), Netlogon 223/238 (93.70%), private DNS 470/593 (79.26%) and
router 694/878 (79.04%); cancellation and bounded BER are 100%.

Reassessment corrected callback cancellation/join, optional-site capacity,
refresh/site policy, address-generation and late-protection fences, and
authoritative-negative versus outage handling. An additional race/coverage
run exposed completion publication before shared-work drain bookkeeping.
The forced-order regression failed before the fix; it and the locator drain
control pass race count100 afterward. Completion now cancels and removes
owned work before releasing waiters. The first whole gate's deleted-file
documentation link failure and the later drain failure are retained in
`library-l2-make-check-final.log` and
`library-l2-measurements-pre-completion-fix.log`; neither is erased by the
passing final receipts. Evidence includes
`library-l2-make-check-final-current.log`,
`library-l2-platform-final.log`, `library-l2-measurements-summary.txt`,
`library-l2-flight-completion-{red,green}.log` and the parent-commit/dirty-tree
`library-l2-contracts.json`. No reproducible L2-specific finding remains in
this verified scope. Publication, authenticated refinement, native
Windows/ARM and authorized live AD qualification remain open.

**Exit:** discovery-only external consumer builds without LDAP, Kerberos,
bbolt or daemon packages; two independent domains/instances have no state
bleed. Preserve SRV/site/fallback, cancellation, IPv4/IPv6, malformed/truncated
Netlogon, retirement and role-health controls. No listener or host write occurs
in the SDK path. Authenticated site refinement stays outside this phase.

### L3. Extract credential and ticket ownership

**Prerequisite:** L2, so the existing discovery adapter can be exercised.

**Complete within the offline, source-bootstrap scope below.**

**Ownership and structure.** [The credential owner](ad/kerberos/kerberos.go)
borrows an explicit KDC provider and optional cancellation-aware dialer.
Construction validates an absolute keytab path, exact principal/realm and
capacity policy without reading credentials, networking or starting workers.
The [metadata-only keytab API](ad/kerberos/keytab/) exposes inspection and safe
principal selection, never vendor keytabs or raw keys.
[Private file/keytab helpers](ad/internal/keytabfile/) preserve bounded,
no-follow/private-file platform controls. Machine-join checks, provisioning,
proxy listeners, default services and durable display metadata remain root-side.

Root facades and the SDK share one [credential core](ad/internal/credential/)
for AES policy, authenticated snapshots, bounded caches, serialized leases,
ticket copies/metadata and GSSAPI integrity/sealing. Root retains metrics and
legacy raw-client compatibility; the supported SDK surface exposes neither
raw clients, keys nor cache dumps. [KDC mechanics](ad/internal/kdc/) preserve
the four-worker race, five-second total budget, two-second transport budget,
UDP/TCP fallback and 1 MiB framing. Application adapters retain recursive-proxy
dial guards, topology and rich health classification. Error prose is
lowercased for SDK lint; sentinel identities and wrapped causes are preserved.

**Public contract and implementation decisions.**

- `kerberos.New(Options)` owns one principal/security scope. Explicit providers
  receive each requested realm, including referrals; the core never imports
  discovery or silently consults host Kerberos configuration. Provider outputs
  are bounded to 256 explicit host:port candidates. Password/protocol rejection
  is not replayed as an availability retry; KDC service-unavailable and network
  errors preserve failover.
- `Acquire(ctx)` rereads a maximum 1 MiB keytab and fingerprints its contents.
  Cache-miss work loads and owns its own verified copy; an independently
  canceled caller cannot erase shared authentication keys. Replacement retires
  the old generation and rejects stale publication/readers. SDK operations on
  old leases fail with `ErrCredentialsChanged`; operations already admitted
  retain their resources through completion.
- Authenticated clients are reconstructed from owned snapshots to avoid
  vendor renewal workers. Defaults remain 16 clients, 15-minute TTL and
  64 service identities per client. Limits include pending and retained retired
  generations. Expiry is bounded by the TGT, checked again after serialization;
  capacity and expiry are distinguishable errors.
- Opaque `Lease.ServiceTicket` returns only service/realm/expiry metadata.
  `Lease.NewSecurityContext` returns a scoped GSSAPI interface supporting
  mutual authentication and optional confidentiality, not a mutable client.
  `Release` is idempotent and safe during use. Context setup retains a lease;
  deletion/failure releases it. Sealed negotiation may release setup
  credentials once the context owns all required message keys.
- Cancellation/deadline/provider causes survive vendor networking errors that
  format rather than unwrap their causes. Transport error capture occurs
  within serialized use so a later operation cannot replace an earlier cause.
  Optional instance hooks use fixed operation names and never log secrets.
- `Close(ctx)` stops admission, cancels and joins authentication/operations,
  maintenance and diagnostics, and waits for outstanding leases/contexts.
  Uncooperative borrowers remain visible as incomplete drain; later close can
  finish it. No borrowed provider, dialer or locator is closed.
- [The optional locator adapter](ad/kerberos/discovery/) preserves SRV ports,
  role health and configured IPv4/IPv6 addresses, with joined bounded address
  dialing instead of ambient DNS. It explicitly routes one configured realm;
  multi-realm routing requires a caller-owned provider policy. The Kerberos
  core does not import it.

**Acceptance.** [The separate consumer](integration/library-consumers/kerberos/)
builds against an isolated SDK copy without LDAP, discovery, daemon or durable
storage dependencies. Private synthetic KDCs issue encrypted TGTs/service
tickets for two independent realms; the read-only-directory consumer performs
scoped service and AP-REQ operations, closes one owner and continues using
the other. Core protocol fixtures are shared with application tests; no live
AD or credential provisioning is used. Lifecycle tests cover coalesced caller
cancellation, expiry, replacement/capacity, failed authentication/recovery,
release during use, context retention and bounded/repeated shutdown.

This remains unpublished source-bootstrap evidence, not L7 archive consumption,
native Windows/ARM execution, native SSPI or authorized live AD certification.

**Final qualification and reassessment.** The unchanged full `make check`
passes on Go 1.26.9, retaining both fixed shuffle seeds/count2, random count3
and 120s/300s deadlines. Linux/Windows configured lint, native Linux/386 SDK
and selected application controls pass. Each Windows/amd64 and Linux/arm64
SDK cross-build checks 24 packages and produces 15 test binaries; none are
executed. Uncapped duplicate-preserving default lint is root 1,124 versus
L2's 1,138 (14 removed, none introduced), SDK zero. Combined SDK/legacy
statement coverage is credentials 531/672 (79.02%), KDC 138/148 (93.24%),
keytab core 81/82 (98.78%), fileguard 26/28 (92.86%), and public Kerberos
199/241 (82.57%); these are measured coverage, not exhaustive branch proof.

Reassessment corrected vendor error-cause loss, shared key ownership,
release-between-operation stages, operation/diagnostic drain accounting,
queued expiry checks and locator-address dialing without ambient DNS.
The queued-expiry control passes race count100; unchanged GSSAPI mutual,
untrusted-token, integrity/sealing and setup-reference controls move with
their implementation, while root sealed-LDAP wire/reuse controls remain.
An application control verifies that SDK construction/use/shutdown cannot
reconfigure its default service. No reproducible L3-specific finding remains
in the verified scope. Evidence includes `library-l3-make-check-final.log`,
`library-l3-final-measurements.log`, `library-l3-measurements-summary.txt`,
`library-l3-queued-expiry-count100.log` and the parent-commit/dirty-tree
`library-l3-contracts-reassessed.json`. Initial cancellation, syntax/lint
and evidence-path failures remain recorded in their earlier receipts; passing
rechecks do not turn setup failures into native/live certification.

**Exit:** Kerberos-only consumer obtains a scoped credential/service operation
using private synthetic KDC fixtures without LDAP or daemon dependencies.
Exercise expiry, keytab replacement, capacity, cancellation, release during
use, concurrent owners, failed authentication and bounded/repeated shutdown.
SDK use cannot mutate the daemon's default service; raw keys/clients are absent
from the supported public API.

### L4. Extract protected LDAP and directory reads

**Prerequisite:** L3 and a consumer-correct LDAP dependency from L0.

**Complete, scoped to offline protected-read extraction and source-isolated
consumption.** Neither a live-AD result nor an SDK release certification.

Separate endpoint/trust/session/paging mechanics from SID/POSIX conversion,
trust enumeration and daemon cache. Add the optional GSSAPI binder and generic
directory unique-read helpers. Reuse extracted helpers; retain existing
transport/confidentiality/cancellation behavior rather than rewriting the wire.
Migrate the corresponding legacy facade paths through adapters.

**Implementation:** [ldap](ad/ldap/client.go) is a no-I/O constructor
for one lazy, serialized, fixed-endpoint session. Explicit `NewTrust` or
`NewTrustFromPEM` takes the trust snapshot; default protection is verified
LDAPS/StartTLS, with optional borrowed
[GSSAPI credentials](ad/ldap/gssapi/binder.go). Plain LDAP needs neither
discovery nor Kerberos. The optional binder uses exact LDAP SPNs and scoped
security contexts, never global credentials. `gss_seal` requires `ldap://` and
mutual confidentiality; TLS plus seal is explicitly unsupported.

One existing implementation now owns protected transport, native trust,
framing, machine bind/sealing, context-aware reads and complete paging in
`ad/internal/ldaptransport` and `ad/internal/ldapread`. Legacy transport/read
facades and `QueryExecutor` delegate through narrow compatibility bridges.
Application dial guards, logging and Windows trust policy remain application
adapters, not SDK backedges. The canonical LDAP pin is source-equivalent to the
former root fork; neither module carries a vendor replacement.

Searches have a five-second total operation budget including the queue.
Defaults are page 256, 1,000 records and 16 MiB aggregate decoded accounting;
configured bounds are pages 1..4,096, records 1..100,000 and bytes
1 KiB..256 MiB. Shared framed transport additionally bounds individual wire
messages independently of aggregate result accounting. Only complete paging
with terminal receipts returns owned entry/byte snapshots. Partial results,
referrals, absent/repeated/stalled receipts and over-capacity replies fail;
failed operations are never transparently replayed. Cancellation closes only
the exclusively held connection. `Close(ctx)` stops admission, cancels and
joins owned work and diagnostics; it never closes borrowed trust, dialers,
binders or credential owners.

[directory](ad/directory/read.go) adds an escaped `UserBySAM` selector,
`FindUnique`, `RootDSE` and `SingleValue`. Missing objects, ambiguity, absent or
multi-valued attributes and upstream failure remain distinct; no SID/POSIX
eligibility or persistent cache projection is imposed. The
[LDAP-only consumer](integration/library-consumers/ldap/main.go) demonstrates
mail reads with explicit endpoint/trust, independent owners and no POSIX data.
It is a source-isolated offline fixture, not published-module certification.

**Qualification:** unchanged `make check` passes root and SDK formatting,
tidiness, configured lint, build, tests, vet, both historical fixed-seed
count2 races and random-shuffle count3, retaining 120-second package and
300-second automount deadlines. All 28 original transport Test/Fuzz names
across 14 files move with their implementation; existing root strict paging,
protected machine-wire and executable controls remain active.

The separate consumer runs mail/not-found/ambiguous/missing-mail/outage
controls against private TLS peers from an empty read-only working directory;
closing one owner leaves the other working. Linux/Windows dependency
selections reject discovery, Kerberos, daemon packages and copied LDAP
replacements. Root synthetic KDC tests exercise the real optional binder over
TLS and mutual GSS sealing, including sealed session reuse after credential
owner shutdown. Canonical and former-fork source equivalence covers 44
Go/module files; the frozen v3.4.6 negative still reaches its actual missing
API, independently of the corrected application/SDK version requirements.

Native Linux amd64 race/count3 coverage and SDK/root union measure:
`ldapclient` 132/153 statements (86.27%), optional GSSAPI 15/18 (83.33%),
`directory` 52/55 (94.55%), shared reads 119/148 (80.41%) and shared transport
557/683 (81.55%). These are statement measurements, not exhaustive branch
proof. Native Linux 386 SDK and affected root controls also pass. Windows
configured lint passes; Windows/amd64 and Linux/arm64 each cross-compile 33
SDK package selections/20 test binaries, with **no execution** claimed.
Native Windows certificate-store/revocation execution, live AD and publication
remain external gates. Default lint is SDK zero and root 1,092
(906 errcheck, 130 staticcheck, 56 unused): 32 removed, zero introduced
relative to L3, with duplicate findings preserved and line offsets ignored.

Reassessment corrected metadata snapshot ownership, malformed DNs, nil
attributes/responses, producer drain, no-binder wire framing and explicit
connection-cleanup error propagation. Initial failed setup/fixture/lint and
stale-link receipts remain recorded. One whole-gate run also saw an executable
startup cache-generation fence refusal; it did not recur in unchanged focused
race count30 or the complete rerun. No fence, assertion, seed or deadline was
weakened; the passing rerun is not proof against every intermittent failure.
No unresolved reproducible L4-specific finding remains in the verified scope.
Evidence includes `library-l4-final-measurements.log`,
`library-l4-measurements-summary.txt`, `library-l4-contracts-reassessed.json`,
`library-l4-startup-generation-repro.log` and `library-l4-make-check-final.log`.

**Exit:** fixed-endpoint protected LDAP consumer does not import discovery or
Kerberos unless its explicit adapter needs them. Preserve TLS and native trust,
wrong-host/CA/revocation rejection, GSSAPI/seal controls, cancellation without
cross-request close, complete paging, malformed/closed-session errors and
unique-result refusal. Mail reads work for users with no POSIX attributes.
External consumers need no copied LDAP `replace` directive.

### L5. Add the optional AD facade and real consumer examples

**Complete; prerequisite:** L4.

Compose discovery, KDC selection, credentials and protected query owners in
`client`; add owned-keytab and borrowed-owner construction paths. Implement the
recipient-resolution example and separate discovery-only, Kerberos-only,
LDAP-only and combined consumer fixtures. Keep unrelated schema helpers out
of the facade's mandatory imports.

**Implementation:** [adclient](ad/adclient/client.go) composes the existing locator,
discovery-backed KDC provider, credential owner and protected LDAP/directory
owners; it adds no daemon, POSIX schema, provisioning or disk-cache dependency.
`New(Options)` borrows the explicit locator and credentials; `NewKeytab` owns
both, not the provisioned keytab file. Constructors perform no I/O or background
work. DNS/resolver configuration is explicit; trust loading is separate I/O.
`Close(ctx)` stops admission, cancels and joins queued/active reads and hooks,
then closes LDAP, owned credentials and owned discovery, in that order.
Borrowed owners stay usable. Incomplete drain and cleanup errors are explicit;
a later `Close` can finish. Borrowed callbacks must honor cancellation and
return promptly; joining an uncooperative callback can outlast the work budget.

Each read has a five-second total budget including queue/discovery/authentication,
with at most one session and serialized operations per facade, inheriting L4's
read/session bounds. Discovery is consulted for every operation. The selected
endpoint's FQDN remains the TLS/GSSAPI identity, but LDAP dials only its explicit
numeric addresses, using a two-second, at-most-two-worker joined dial owner
shared with the KDC adapter. Health-only changes reuse a session; changed
endpoint/address sets retire it. Actual transport failures update route health;
missing/ambiguous recipients do not. Failed reads are never automatically
replayed; subsequent calls consult health/backoff. Explicit `BaseDN` is validated;
otherwise authenticated RootDSE must provide one valid `defaultNamingContext`.
Missing/malformed metadata is an error, never a base guessed from the realm.

The [recipient command](ad/examples/admail/main.go) imports only `client`,
`directory` and the standard library:

```sh
go -C ad run ./examples/admail \
  -domain example.test -dns 192.0.2.53:53 -realm EXAMPLE.TEST \
  -principal 'mailer@EXAMPLE.TEST' \
  -keytab /run/credentials/mailer.keytab -ca /etc/mailer/ad-ca.pem alice
```

Originally it requested only `mail`; the approved application-composition
extension now uses typed Users and primary-SMTP/single-mail selection described
in section 10. It validates one printable-ASCII bare mailbox of at most
254 bytes (no whitespace, CR/LF, display name or inferred address), and completes
independent one-second cleanup before emitting the address and newline.
Statuses are 0 success, 3 missing recipient, 4 duplicate recipient, 5 missing
mail, 6 multiple mail values, 7 rejected mailbox, 64 invalid invocation/configuration
and 75 directory/timeout/cleanup/output failure. Diagnostics go to stderr;
lookup/cleanup failures emit no recipient. Cleanup failure overrides a recipient
status without losing its cause. This policy is an example, not SMTP delivery,
sendmail CLI compatibility, Unicode mailbox support or relay authorization.

**Qualification:** [combined consumer](integration/library-consumers/combined/main.go)
joins the existing separate discovery, Kerberos and LDAP consumers. Source-isolated
`GOWORK=off` builds and real private DNS/KDC/LDAP TLS/GSS-seal controls exercise
independent concurrent owners, closing one while the other succeeds, exact CLI
output/status, scoped escaped queries, verified RootDSE, outage without replay
and visible cleanup failure. Empty read-only working directories, poisoned
host/config environment, unchanged keytab/CA hashes and bounded production-AST
listener/write guards check accidental host dependence. These are bounded offline
controls, not a general sandbox proof or archive/publication qualification.

The unchanged full `make check` passes with both historical fixed seeds/count2
and random shuffle/count3 across root and SDK. Native Linux amd64 race/count3
and Linux 386 SDK/affected-root controls pass. Windows configured lint passes;
Windows/amd64 and Linux/arm64 each cross-build 36 SDK package selections and
23 test binaries, with **no execution** claimed. Native statement-coverage union:
`client` 146/159 (91.82%), shared endpoint dialing 46/46 (100%),
`kerberos/discovery` 42/47 (89.36%) and `examples/admail` 65/78 (83.33%),
including three real spawned-command profiles. Default lint remains SDK zero,
root 1,092 (906 errcheck, 130 staticcheck, 56 unused), zero introduced/removed
versus L4. No live AD, native Windows or published-module certification is claimed.

Reassessment corrected canceled test-cleanup contexts, explicit loser-dial cleanup
and late cancellation handling, and measured the actual spawned CLI rather than
only parent unit tests. Initial fixture/lint/measurement failures remain recorded.
One full run timed out on the existing automount TLS >1 MiB page; the same
unchanged package seed/count2 and subsequent complete gate passed. No assertion,
seed, repetition count or deadline was weakened; this does not prove absence
of intermittent failures. No unresolved reproducible L5-specific finding remains
in the verified scope. Evidence: `library-l5-measurements-summary.txt`,
`library-l5-contracts-final.json`, `library-l5-make-check-automount-failure.log`,
`library-l5-automount-reassessment.log` and `library-l5-make-check-final.log`.

**Exit:** separately compiled consumer modules exercise the section 6 contract,
including not-found/ambiguous/missing-mail/outage cases and cleanup failures.
Run concurrent independent instances and close one while the other succeeds.
Read-only working-directory/private-network tests detect accidental host
writes, listeners and environment/config dependence.

### L6. Complete application adoption and compatibility

**Prerequisite:** L5.

**Complete in the documented offline/source-bootstrap scope.** The Linux
[generation factory](cmd/adbind/reconfigure.go) creates one
[machine credential service](pkg/krb5/machine.go) backed by the shared SDK-private
cache/GSSAPI owner before bootstrap binding. Bootstrap, domain pools, warmups
and separate TLS/sealed proxy variants borrow that same service. Retirement
drains domain/client users before closing the service. Constructor failures
and unsuccessful candidates retain explicit cleanup ownership and errors.

[Domain](pkg/domain/domain.go) owns a machine service when none is supplied,
otherwise validates and borrows one. Its credential verification joins the
existing admission/wait-group lifecycle: domain close cancels and joins active
verification without shutting a borrowed service. Windows startup verifies
through that domain owner instead of creating a second cache. Join candidate
verification uses the explicit operation-owned machine factory, retaining its
existing bounded lifetime and retry policy.

**Ownership and retained-mechanics inventory:**

| Surface | Owner and reason |
|---|---|
| Shared work, DNS wire/tiering, route health, credential/cache/GSSAPI, KDC exchange, protected LDAP transport/read mechanics | SDK-private implementations through the existing root compatibility bridges; no replacement copy added |
| Authoritative application discovery registry and prepared-generation route snapshots | Existing application scopes; frozen generation snapshots are intentional, not a second competing live registry |
| Public SDK locator and combined client | Independent-consumer composition; not instantiated beside the daemon's authoritative registry/domain pools |
| Root Kerberos/LDAP compatibility APIs | Preserve legacy types and richer application routing/error classification; standalone callers retain default-service or operation-owned fallbacks, while adopted generations do not reconfigure the default service |
| POSIX mapping, durable identity/query cache and refresh, host/join/admin writes, forwarding snapshots, protocol listeners, Windows SCM | Application policy and lifecycle, not SDK features |

Six additive callables provide generation construction/configuration validation,
context-aware GSSAPI/ticket/security-context operations and domain verification.
Optional borrowed `MachineService` fields are added to LDAP, domain and bootstrap
options. Platform-selected API controls retain old callable signatures and the
old exported fields/types/relative order. This supports keyed configuration
users; adding fields is not a compatibility guarantee for external unkeyed
struct literals. Persisted formats, protocol DTOs and generation/cache fences
are unchanged.

**Targeted qualification:** real synthetic KDC/TLS/seal controls demonstrate
eight concurrent checkouts sharing one AS exchange, TLS-seal-TLS binds sharing
one AS and one TGS, separate replacement caches, and retirement leaving the
replacement usable. Lease-drain failure/retry, stopped-owner admission,
identity mismatch, caller/lifetime cancellation and cleanup errors are covered.
Active domain verification cancellation/join passed race count20, including
preservation of a borrowed owner. The actual Linux generation factory is tested,
not only isolated constructor proxies.

Affected short suites and configured quality passed. Default lint measured
root 1,091 (906 errcheck, 130 staticcheck, 55 unused), SDK zero: zero introduced,
one removed versus L5. Native measured statement coverage is 100% for the new
service constructor, machine factory/config validation, context security
operation, lifetime-context merger and borrowed-bind/credential-owner helpers;
the latest verification profile is 90.9%. These profiles instrument parent/test
code, not spawned daemon binaries. Maintained inventory is Linux 84 / Windows
82 packages. Supported native Linux/386 core and new generation controls passed
without race; Linux/386 does not support Go's race detector. Windows/amd64 and
Linux/arm64 affected builds/test binaries and the 36-package SDK selection were
cross-compiled, not executed. Native Windows, live AD and archive publication
remain unqualified.

**Reassessment and startup-fence remediation:** four initial final-source
unchanged `make check` attempts stopped
on the shipped protected-LDAP ranged-read test's
`directory cache generation changed during lookup` refusal, also recorded in
L4. An isolated unchanged L5 checkout reproduced this same refusal twice in
focused count30. Final-source bounded diagnostics then captured unchanged pool
and authority, configuration generation 2, and directory revisions 7->8 / 8->9
during range completion. Concurrent legacy metadata observations invalidate the
query scope; this is correct fail-closed behavior, not competing L6 cache owners.

The executable fixture had mistaken successful LDAP readiness for completion
of asynchronous startup metadata writes. Existing scanner owners now log
completion of their initial trust/DC/domain-info scans. The fixture awaits all
three completions for each TLS/sealed domain before asserting stable ranged
membership. These are completion observations, not successful-scan, authorization
or production-readiness gates; runtime admission remains unchanged.
The [deterministic ranged control](pkg/ldapproxy/cache_range_fence_test.go)
pauses the second range, commits an actual legacy metadata observation, and
requires nil result, LDAP Unavailable, no cache fill, no automatic replay and
producer/lease drain. An independent stable read must then return both members.
The raw-value accessor correction from its first failing run is retained in
the receipts; cache snapshots intentionally hold raw bytes.

Combined executable/ranged-fence/complete-range/cancellation controls passed
race count30. The complete unchanged `make check` then passed on final source:
root and SDK short/build/vet/quality gates; both historical fixed seeds at
count2 (three commands per seed including SDK), and random count3, retaining
root 120s / automount 300s / SDK 120s deadlines. No fence or result assertion
was relaxed, read failure replayed, or gate altered. Refreshed default lint is
root 1,091 / SDK zero, with zero introduced and one removed versus L5.
New controls also passed native Linux/386 count3 without race; affected domain,
proxy and daemon packages/test binaries were refreshed for Windows/amd64 and
Linux/arm64 without execution. Fresh source captures retain the same six
additive L6 callables and Linux 84 / Windows 82 maintained selections.
No unresolved reproducible L6-specific finding remains in the verified scope;
a successful gate does not certify every intermittent failure or live deployment.

Evidence outside the repository includes `library-l6-api-qualified.txt`,
`library-l6-default-comparison-final.txt`, `library-l6-cancel-reassessment.log`,
`library-l6-make-check-final.log`, `library-l6-make-check-recheck.log`,
`library-l6-make-check-qualified.log`, `library-l6-make-check-final-source.log`,
`library-l6-executable-fence-reproduction.log`, `library-l6-fence-diagnostic.log`,
`library-l6-fence-context-diagnostic.log`, `library-l6-make-check-diagnostic.log`
and `library-l6-fence-error-only.log`. Remediation evidence includes
`library-l6-l5-baseline-fixed-seed.log`,
`library-l6-l5-baseline-executable-count30.log`,
`library-l6-executable-dimension-count60.log`,
`library-l6-ranged-fence-deterministic.log`,
`library-l6-startup-barrier-race-count30.log`,
`library-l6-make-check-remediated.log`,
`library-l6-default-comparison-qualified.txt`,
`library-l6-native386-remediated.log` and `library-l6-api-remediated.txt`.
Baseline/context probes also retain unrelated proxy-admission and site-state
failures; their controls were not modified. Earlier setup/parser/measurement mistakes
(invalid syntax, zero selected tests, wrong lint baseline/hash/platform count
and unsupported Linux/386 race invocation, plus an incorrectly rooted SDK lint
attempt and incomplete helper stages) are retained as failed receipts,
not qualification.

**Exit:** supported legacy API controls, persisted/wire compatibility, reload
and failure-lifecycle tests pass. No second discovery registry, credential
cache or competing generation owner exists for the same application scope.
Run the unchanged maintained full gate across root and SDK selections, retaining
historical seeds/repetition counts and package-specific deadlines.

### L7. Prove independent consumption and publishability

**Prerequisite:** L6.

**Complete within replacement-free offline candidate scope.** The
[archive gate](internal/librarycontract/archive_test.go) generates private file
proxy candidates using valid module zip prefixes, deterministic metadata and
the exact source tree. Six maintained consumers, including the later DNS leaves,
start with ordinary SDK
`require`, no inherited sum file, an empty per-consumer module cache,
`GOWORK=off`, explicit file-only proxy and no replacement. Go itself extracts
and verifies the archives. A separate root consumer requires the application
candidate and builds its public domain API and shipped daemon on Linux/Windows.
The SDK source archive passes tidy, all native short tests, selected
Linux/Windows dependency boundaries and package builds. The replacement-free
application source candidate is independently tidy-checked.

The user explicitly approved retaining the root checkout-only `replace ... =>
./ad` for development until publication. **Candidate application manifests
remove that replacement**, require SDK `v0.1.0-rc.1`, and regenerate sums using
only the private proxy; neither consumer receives a source replacement or
sibling checkout. The application candidate version is synthetic
`v0.0.0-library-rc.1`. These are not published tags or releases. The approved
development exception is not distribution evidence.

The [source/proxy helper](internal/librarycontract/archive_proxy_test.go)
enumerates tracked and new nonignored module sources, refuses nonregular files,
includes the approved MIT license and excludes nested modules. The historical
[test fixture module](test/go.mod) prevents old case-colliding trace directories
from entering an ordinary Go application archive; it is not a maintained
application package selection. No trace fixtures or existing test behavior
were deleted. Prerequisites are prepared in temporary manifests, never by
changing the root/SDK manifests or sums. Exact upstream `.mod`/`.info`/`.zip`
files are seeded from verified module downloads, including pruned and
dependency-test metadata. Prerequisite discovery evaluates all six SDK consumer
graphs and the ordinary application consumer, not just the root/SDK selected
versions. Graph endpoints retain alternate versions, and consumer-specific tidy
loads older versions' transitive requirements. A manifest-derived bootstrap
proxy bounds missing-import version discovery; only explicit online preparation
may fall back upstream. Source replacements serve prerequisite discovery only.
Seeding requires complete exact archive sets and does not copy optional files
merely because they happen to be cached. SDK source and application checks also
start with their own empty module caches. Qualification uses only a private file
proxy; it cannot fall back to public network lookup or a sibling checkout.

Module metadata is measured separately from production package closures:
downstream tidy can add YAML and other upstream dependency-test modules even
though the SDK's own manifest and production leaf closures exclude application
CLI, YAML, persistence and service integration. Do not claim feature-minimal
module metadata from the single SDK manifest. Initial proxy omissions, an
overbroad metadata deny rule, a deprecated zip timestamp setter, a readonly
integrity-fixture mutation and a command-only checksum preparation issue were
reproduced and corrected rather than treated as successful evidence.

Archived discovery runs natively without external domain access; the combined
consumer exercises actual private DNS/KDC/protected-LDAP recipient outcomes,
independent owner retirement and explicit cleanup failure propagation. The
archived admail CLI checks successful bare-mailbox output and distinct
not-found, ambiguous, missing/multivalued mail, injection rejection and outage
statuses. Read-only workdir and keytab-digest controls reject host writes.
Negative controls require Go's actual private-`internal` rejection, detect a
modified extracted module through `go mod verify`, and reject an absent
candidate version rather than resolving local source or the public network.

[SDK module documentation](ad/README.md), discovery Go documentation and an
executable no-I/O constructor example define ownership, concurrency, limits,
errors, secret handling, dependency policy, platform limits and compatibility.
The user approved MIT licensing, included in root and SDK; existing release
allowlists already carry a present root license. Review dependency licenses
independently before distribution.

SDK versions use `ad/v0.x.y`, independently of application `v...` tags; future
v2 requires `/v2`. Public leaf breaking changes require explicit migration
notes and pre-v1 minor increments; compatible fixes use patches. Unkeyed option
literals and private/application compatibility bridges are not blanket
compatibility guarantees. The new
[SDK CI workflow](.github/workflows/sdk.yml) runs on SDK/contract/consumer changes,
SDK pre-v1 tags and manual dispatch. It prepares prerequisites explicitly,
then runs original SDK gates and the offline archive gate with read-only
repository permissions. It neither publishes, creates tags nor uploads source.

`make sdk-archive-prerequisites` prepares required public archives (network);
`make sdk-archive-check` is the explicit offline test. An optional
`ADBIND_LIBRARY_ARCHIVE_OUTPUT` must name a new directory; only successful
qualification exports the proxy. Keep synthetic private-proxy `GOSUMDB=off`
separate from normal public checksum verification. Before an approved release,
qualify the exact immutable tag from a public proxy/checksum service, publish
SDK first, then update the root release requirement and remove its development
replacement. L7 does not authorize that publication or live AD/native Windows
qualification.

**Final qualification and reassessment.** The unchanged complete `make check`
passes: configured root/SDK quality, independent tidy/build/test/vet, original
fixed-seed race count2 and random-shuffle race count3, with the original
120-second root/SDK and 300-second automount deadlines. Both fixed seeds execute
in the root, automount and SDK commands; no maintained gate was reduced.
The archive, release-metadata and prerequisite controls also pass race count2.
Each archive iteration independently consumes fresh SDK archives, runs native
SDK short tests, builds the application candidate and checks the negative
controls above. Selected leaf package graphs contain:

| Consumer | Linux nodes | Windows nodes |
|---|---:|---:|
| Discovery | 124 | 126 |
| Kerberos | 256 | 259 |
| Directory/LDAP | 206 | 208 |
| Combined | 277 | 280 |

These are dependency/test-graph nodes, not coverage, module counts or native
Windows execution. Default lint remains root1091 (906 errcheck, 130 staticcheck,
55 unused), SDK0: a duplicate-preserving comparison against committed L6
finds zero introduced and zero removed occurrences. The initially introduced
tagged-switch suggestion was corrected; failed preliminary receipts remain
failed evidence. Configured maintained lint remains zero findings.
Reassessment checked archive source boundaries, canonical LDAP provenance,
fresh-cache extraction, file-only lookup, independent native owners, explicit
failure outputs, license/version policy and unchanged gate wiring; no
reproducible L7-specific finding remains. Evidence includes
`library-l7-make-check-final.log`, `library-l7-archive-race-reassessment.log`
and `library-l7-default-comparison-final.txt`. No public publication, live AD,
native Windows or extracted-use-case performance/SLO claim is made.

**Exit:** ordinary downstream `require` plus imports works from the candidate
archives, with no `go.work`, sibling checkout, hidden init or copied fork
replacement. Dependency deny lists pass on Linux/Windows selections; native
execution claims remain separate from cross-builds. Publishing or live AD
qualification still requires explicit approval.

## 9. Optional L8: stronger feature-module isolation

**Not a prerequisite for the two-module design; requires a separate decision.**
Use this only if SDK-level module requirements/version coupling are still too
large for actual consumers. Do not describe the initial SDK as satisfying this
stronger requirement.

One possible end state is separate modules for discovery, Kerberos, protected
directory access and the convenience AD client. Keep GSSAPI composition with
the upper adapter module if LDAP-only module metadata must not require Kerberos.
The convenience module depends downward on the feature modules, never vice versa.

Splitting changes module roots/import paths, tag prefixes and the visibility of
`ad/internal` helpers. First inventory genuine shared mechanics and type
ownership. Private helpers cannot simply be imported across unrelated module
paths: adopt a narrowly scoped shared owner only for demonstrated common code,
with Go `internal` visibility checked against the selected paths. Do not
duplicate lease/cancellation logic or create an ever-growing `common` module.

**Exit:** independently versioned manifests and external consumer builds
demonstrate both package and module isolation. The discovery consumer's build
list, not just its compiled packages, excludes LDAP/Kerberos modules. Document
the added multi-module release/compatibility cost and preserve SDK consumers
through an explicit migration policy.

## 10. Unified AD application composition

### Public namespace layout

The user approved a breaking import-only migration for this unpublished SDK:
flat feature names, no deprecated aliases or old package directories.
The SDK module remains `github.com/otuschhoff/adbind/ad`.

| Import suffix | Public role |
|---|---|
| `/adclient` | Combined AD-aware DNS, shared Kerberos and protected raw/typed LDAP application owner |
| `/addns` | Cache-free AD-aware DNS only |
| `/dns` | Generic explicit-server DNS only |
| `/ldap` | Fixed-endpoint protected LDAP/search only |
| `/directory` | Unique reads and AD Users/Groups metadata/mail policies |
| `/kerberos` | Keytab-backed credential leases and opaque ticket/security operations |
| `/discovery` | DC/KDC service discovery and health |

Optional adapters stay beneath their feature: `discovery/addns`,
`discovery/netlogon`, `kerberos/discovery` and `ldap/gssapi`.
Use the alias `dnsdiscovery` for the DNS-to-discovery adapter, and `adldap`
versus third-party `ldapwire` when both LDAP transport and request types are
imported. These aliases distinguish library roles, not alternate import paths.
The [SDK importer guide](ad/README.md#breaking-import-migration-unpublished-sdk)
owns the explicit old-to-new migration map and examples.

All independent consumers, SDK/application test closures, source inspection
rules and documentation use the new paths. Relocating `addns/internal/topology`
preserves its private visibility boundary. Namespace controls require exact
Linux/Windows public package names and explicit failure for retired imports.
The original D3 exported DNS/discovery hash is retained: only the authorized
AD-DNS import-path key is normalized to its historical name before hashing;
no signature/default/error inventory is regenerated to accept the migration.
Runtime behavior, constructors, limits, policies and module roots are unchanged.

Namespace qualification passed the SDK and consumer gates, affected root
contract races, and root quality/build/vet. All six replacement-free archive
consumers passed Linux/Windows compiled closures; the combined runtime passed
DNS, tickets, raw/typed LDAP, DC/keytab replacement and Close as UID 1000.
SDK default lint remains at zero issues. Windows results are cross-compilation,
not native runtime qualification.

**Status:** implemented and qualified in offline private-fixture and
replacement-free archive scope on `9d17954` plus the namespace migration;
unpublished.

**Objective:** one non-root-capable Go application owner provides AD-aware,
cache-free DNS, shared credential-source ticket/GSSAPI queries, and either caller-written
LDAP searches or typed AD Users/Groups metadata reads. This is additive SDK
composition, not optional L8 module splitting or daemon policy migration.

**Structure:** [adclient.NewAD](ad/adclient/ad.go) creates the public AD DNS facade,
the borrowed [discovery/addns adapter](ad/discovery/addns/resolver.go), a service
locator, its existing numeric KDC adapter, one credential owner, and protected
LDAP sessions. DNS qualification keeps its private control plane; service
discovery does not become a second authoritative DNS registry. Constructors
perform no I/O. Trust loading and keytab provisioning remain explicit external
operations. Competing DNS paths/KDC providers/credential dialers fail early.
DNS/credential leaf limits and hooks remain configurable.

**Implementation decisions:**

1. Borrowed `DNS()` and `Credentials()` references expose existing leaf query/
   lease contracts without exporting connections, clients, tickets or keys.
   They must not be closed separately or used after starting owner cleanup.
   Close order is LDAP work/sessions, credentials, service locator, AD DNS.
   Borrowed `New` owners and legacy `NewKeytab` DNS policy remain unchanged.
2. [Search and FindUnique](ad/adclient/client.go) share authenticated endpoint
   selection, numeric dialing, retained-session replacement, transport-health
   evidence, cancellation/drain and no-replay policy. Raw Search preserves
   caller base/scope/filter/projection/non-paging controls; empty base is not
   rewritten. The existing bounded paging engine owns pagination; nil/typed-nil
   and supplied paging controls fail explicitly. Caller requests cannot be
   mutated concurrently. Unique reads still use verified RootDSE when no
   explicit default base exists.
3. [Users/Groups](ad/directory/objects.go) layer escaped SAM selectors and
   complete unique reads over a borrowed `UniqueFinder`. Returned metadata is
   deeply owned; malformed DNs/classes/accounts and ambiguous scalar metadata
   fail explicitly. Optional metadata and mail absence do not invalidate an
   otherwise valid object. Computer objects are not accepted as typed Users.
   These are metadata abstractions, not membership enumeration, POSIX mapping,
   cross-domain referral traversal or transitive-group expansion. Raw searches
   expose AD ranged attributes unchanged; paging does not expand them.
4. [CanonicalMail](ad/directory/mail.go) uses the user-approved policy: exactly
   one primary uppercase `SMTP:` proxy address; single `mail` fallback only
   when no primary exists. Lowercase aliases/UPNs are never selected instead.
   Duplicate primaries/mail values/attribute blocks and malformed SMTP/mail
   values fail explicitly, even when another valid candidate exists. Other
   proxy address types are not interpreted. A different valid `mail` value
   does not override a primary. Ranged/optioned attributes return
   `ErrIncompleteAttribute` rather than treating missing primary evidence as
   permission to use the mail fallback. Output preserves stored spelling and
   the existing ASCII bare-mailbox/254-byte safety contract; it does not authorize
   delivery or relaying. The [mail command](ad/examples/admail/main.go) uses
   typed Users while retaining its explicit legacy DNS flags and exit codes.
5. Explicit composed Refresh requalifies DNS and rereads LDAP/KDC endpoints.
   Partial qualification can retain a usable pool, but returns the DNS error
   and completed topology results. The resolver's void Invalidate is a truthful
   cache-free no-op, never an error-discarding topology refresh. Adapter-compatible
   net results cannot carry DNS metadata; callers inspect the owned facade's
   snapshots/query metadata and configure its redacted observation hooks.
   Failed LDAP reads and credential operations are not automatically replayed
   across endpoint or credential-generation changes.

**Qualification:** focused SDK controls cover constructor/no-I/O rollback,
borrowed ownership, input validation, complete unique result shapes, selector
escaping, snapshots, class/account errors, mail absence/ambiguity/injection and
primary precedence. Native private peers exercise both TLS and GSS confidentiality,
raw root searches/non-paging controls, one shared LDAP session and AS/TGS cache,
partial DNS-refresh evidence and rejected partial LDAP results under race.
The independent combined consumer exercises the same supported surfaces,
multiple owners and downstream cleanup errors. Explicit Linux qualification
requires a non-root executable; the parent replaces a synthetic keytab and
switches private DNS to a different FQDN/SRV-port KDC/LDAP pair. It verifies
fresh service routing, opaque ticket/context operations, retired old credential
generation, new LDAP binding and owned-leaf Close without application writes.
Both copied-source and replacement-free archived executables run this handoff.
The keytab's machine key stays constant; an unrelated synthetic entry changes
its real byte generation. This proves replacement detection/retirement, not
live AD key rotation or cross-realm behavior.

**Maintained gates:** original root/SDK selections remain intact; additive
`sdk-combined-consumer-check` covers format, offline tidy, vet, pinned SA lint,
configured lint and shuffled invocation races, and is wired into SDK CI.
Archive consumers still use fresh caches and ordinary replacement-free SDK
requirements. No publication, live AD, native Windows/SSPI/password login,
system credential cache, stronger module isolation or production SLO is claimed.

**Verification:** the complete maintained `make check` passes all original
selections/deadlines and both additive consumer gates. `sdk-archive-check`
passes six independent Linux/Windows compiled consumers, the UID1000 combined
replacement workflow and the unchanged three DNS measurement runs. Combined
compiled closures are 301/304 package nodes; discovery/Kerberos/core-DNS/
AD-DNS leaf boundaries and the frozen DNS/discovery exported surface remain
intact. Configured lint is zero; uncapped default lint is root1084/SDK0/
combined-consumer0, with an identical root occurrence multiset to D5.
Owner-local directory/client/adapter coverage is 97.2%/70.9%/66.7%; the separate
instrumented private-peer races additionally exercise network/session paths.
One earlier full attempt hit the unchanged shipped password fixture's startup
cache-generation protection; its exact race30 replay and complete maintained
rerun pass. No production policy, assertion, deadline or selection was weakened.

### Application credential sources and OS bootstrap extension

**Objective:** an application can use an existing keytab, external FILE ccache
or Windows process-logon Kerberos SSPI without supplying a principal, and can
omit AD DNS bootstrap endpoints without bypassing AD qualification. Applications
can enable, disable or reorder credential, principal and bootstrap methods.

**Structure and decisions:** [the shared credential owner](ad/kerberos/source.go)
uses copied ordered allowlists for sources and principal methods. Nil source
methods prefer configured keytab, configured/KRB5CCNAME FILE cache, then Windows
SSPI; empty disables all methods and omissions disable individual methods.
Initial invalid/expired sources may fall back; successful source/path/principal
selection is pinned, with no later fallback or identity switching. Concurrent
initial callers share joinable discovery and separately retain credential leases;
canceled producers are serialized before another producer may select a source.
`SourceStatus` retains detached attempted-method failures, including failures
preceding a successful fallback, alongside fixed-cardinality observation hooks.
Explicit SourceKeytab/SourceCCache/SourceSSPI narrow the source allowlist.
Constructors
read neither the environment nor credential/OS resolver files.

Keytab identity uses an explicit principal, an application context-aware
metadata selector, or exactly one distinct file principal. Cache identity is
its default principal; SSPI identity is the acquired process-logon credential.
Explicit principal/realm constraints apply to every attempted method, including
when explicit principal selection is reordered or disabled. Nil principal
methods prefer explicit, selector, source identity; empty disables all methods.
NewAD defaults an omitted credential realm to its DNS domain; standalone
credential owners can derive it from the source. The first selected identity
is pinned for the owner's lifetime. Replacement or invalid file data retires
old generations; callers create a new owner to intentionally switch identity.

[External cache snapshots](ad/internal/credential/external.go) use bounded
private read-only files, owned memory, serialized ticket work and existing
generation leases. No AS exchange, renewal worker or cache write is introduced.
Cached service-only snapshots need no KDC provider; obtaining an uncached
service requires a valid TGT/provider. The external application owns renewal.
Default principal, duplicate/client/server metadata, key/ticket shape and
validity are checked before admission. In-memory snapshots are cleared during
cleanup; the borrowed file is never modified or destroyed.

[SSPI](ad/internal/sspi/) keeps Kerberos-only native credentials and contexts
opaque, refuses thread impersonation and validates logon identity, target,
mutual/replay/sequence/integrity protection, AES-sized keys and expiry. LDAP TLS
supplies verified endpoint channel bindings; confidentiality uses bounded
RFC 4121 records and SASL negotiation. MaxClients bounds native credential
checkouts; a separate 64-context bound permits one-client LDAP use.
Cleanup failures retain ownership for Release/Delete/Close retry. Native calls
remain OS-managed and cannot be forcibly canceled; Close explicitly reports
undrained operations/references. SSPI uses OS KDC routing, not the composed
numeric KDC dialer. Shared native/CBT/CFX primitives are borrowed by the legacy
machine transport through a narrow compatibility bridge; its machine-account
admission and W19 release gate are unchanged.

[AD DNS topology](ad/addns/internal/topology/) resolves omitted Bootstrap
lazily from OS-configured servers and rereads them at refresh. Its copied
`BootstrapMethods` ordered allowlist defaults to explicit then OS; empty
disables bootstrap, omission disables a method, and OS-first preferences are
honored even with explicit endpoints present. Hint-source failures can fall
back and remain observable in topology issues; failure to AD-qualify a chosen
hint set is not permission to admit bootstrap/public data. Unix uses bounded
resolv.conf parsing; Windows uses bounded active-adapter enumeration. Loopback
stubs and scoped IPv6 are valid control hints. Configuration failures are
returned and retained as bootstrap topology issues, with no public DNS fallback.
Membership/address/recursive-capability checks, numeric data pools, all-name
races, budgets, cache-free behavior and explicit generic DNS policy are unchanged.
The public DNS/discovery API digest remains unchanged. Windows resolver
enumeration adds x/sys only to the AD-DNS consumer's tidy metadata.

**Qualification:** source/expiry/identity/selector and replacement controls pass
under race, including read-only caches, service-only snapshots and no fallback.
Private peers pass raw/typed LDAP over TLS and GSS sealing with explicit and
discovered keytabs and external ccaches. Mocked SSPI proof/negotiation/record/
cleanup contracts and native resource accounting pass. OS bootstrap controls
prove no construction/preflight I/O, refresh rereads, qualification and visible
configuration failures. SDK/consumer and root quality/build/vet pass; all six
replacement-free archive consumers pass with combined 304/307 and AD-DNS
156/159 Linux/Windows compiled nodes, the UID1000 replacement workflow and
unchanged DNS measurement matrix. Windows SSPI/OS resolver and legacy machine
tests cross-compile only: no native Windows/AD execution, credential-cache
enumeration/export, password login, publication or W19 release is claimed.

**Ordered-policy qualification:** copied lists, nil/empty/omitted methods,
preference, failed/expired source fallback, explicit identity constraints,
successful pinning, selector isolation, shared cancellation and native cleanup
admission guards pass repeated focused races. Configured FILE fallback passes
raw/typed LDAP contracts under TLS and GSS sealing. Initial probe ownership is
released before publishing successful selection, avoiding transient native
capacity consumption at first use. The historical DNS inventory remains frozen
with only the exact authorized bootstrap declarations/field removed for legacy
comparison; the facade independently checks its additive public field inventory.
Full `make check sdk-archive-check` and a final SDK/consumer/archive rerun pass.
One initial existing protected-race fixture timeout did not reproduce in three
focused reruns; the unmodified full gate passed on retry. Default lint remains
SDK0/root1084 with exact root occurrence parity. Windows tests cross-compile,
not execute. Archive UID1000 composition and all three unchanged DNS matrices
pass. Evidence: `discovery-policy-make-check-retry.log`,
`discovery-policy-sdk-final.log`, `discovery-policy-windows-cross.log` and the
`discovery-policy-default-*.json` receipts in the session evidence directory.

**Source-extension baseline verification:** the complete maintained `make check` and final SDK/
consumer/archive rerun pass without changing selectors, deadlines, race counts
or the frozen DNS/discovery digest. That source-extension baseline pinned
failed selection too; the subsequent ordered-discovery policy intentionally
allows initial retries/fallback and pins only successful selection. Reassessment
bounds temporary SSPI ticket contexts,
and retains partial native acquisition/cleanup ownership for retry. Default lint
is SDK0/root1084 with an unchanged root occurrence multiset. The three DNS matrix
runs remain 13 scenarios/108 samples, 76 queries, 60 expected errors, 418 packets
and zero final connections. No remaining scoped implementation findings are
identified; native Windows/domain-joined qualification remains unperformed.

## AD-aware DNS track

### D0. Freeze the DNS design and importer contract

**Complete, design only; source baseline `0c20bd4cdaf580108edb5e5cde50fef496f5163c`.**
The user chose this phase rather than implementing the query engine, the whole
DNS client or original L8. No DNS API, resolver behavior, module path, manifest,
runtime default or application lifecycle changes are delivered by D0.

**Objective:** a Go application explicitly supplies its AD domain and bootstrap
DNS configuration, then uses an instance-owned DNS client which discovers and
qualifies AD DNS servers, races bounded queries, adapts to endpoint changes and
does not require LDAP, Kerberos, daemon state or a DNS answer cache.

**Approved initial behavior:**

The initial all-name recursive policy below remains the default. The later
explicit `addns.Options.QualificationPolicy` also supports namespace-only
owners: exact AD namespace SOA qualification without external probes, and
domain-confined questions/CNAME chains with no broader resolver fallback.
See the [current policy/API contract](ad/README.md#dns-qualification-policy).
This is a construction-time policy, not relay inference or mutable borrowed
owner configuration; the D0-D5 evidence below describes its original scope.

The subsequent `QualificationOptimistic` policy also proves namespace service
without advance recursion probes but permits actual external questions/CNAME
targets and authoritative responses without RA. Optional `Options.Diagnostics`
captures whole-lookup failure receipts for explicit `Client.Diagnose`, not
automatic probes. It is bounded to one failed endpoint, original deadlines,
shared capacity, a single-use receipt and an owner-wide cooldown, without
changing health/routing or replaying lookups. See the
[optimistic/diagnostic contract](ad/README.md#optimistic-resolution-and-explicit-failure-diagnostics).

Read-only reporting now exposes `adclient.Client.DiscoveryInventory` and
`discovery.Locator.Inventory` as consistent, deep-owned current service
snapshots, without discovery or route selection. Opt-in inventory events expose
validated advertisements, publications and retirement; consumers retain lifetime
history instead of adding unbounded SDK storage. Separate `Hooks.Trace` scopes
distinguish operation/OS-call timings, actual connections and protocol exchange
attempts. Parent/leaf forwarding preserves existing hooks; shared producers
inherit correlation without changing cancellation. DNS summary scopes link the
two explicit observation surfaces. SSPI wire endpoints remain OS-managed and
unavailable. See the [reporting contract](ad/README.md#observed-only-discovery-inventory-and-timing).

- Resolve **all names through qualified AD DNS servers**, not only the AD zone.
  Require demonstrated recursive-response capability for those servers. There
  is no implicit OS/public/external resolver fallback or split-horizon routing.
- Refresh topology automatically **on demand** when a lookup makes it due,
  plus explicit `Refresh`. No idle worker, timer goroutine or hidden `Start`.
- Supply typed DNS queries **and host/SRV convenience lookups** with bounded
  alias handling. This is a DNS client, not a recursive DNS server or a drop-in
  `net.Resolver`: no search suffixes, implicit short-name expansion or listeners.
- Cache neither positive nor negative application answers, and do not coalesce
  application queries. Retain bounded server addresses, topology/probe evidence,
  health, retry times and generation tokens; these are explicit operational
  state. Only concurrent topology refreshes may share control-plane work.

#### Existing implementation and extraction boundaries

| Source | Reuse | Do not export or assume |
|---|---|---|
| [SDK DNS wire engine](ad/internal/dnsclient/wire.go) | Question/response validation, UDP/TCP transport, bounded aliases and cancellation | `ResolveDNS` dereferences its cache and owns query flights; nil cache is not a cache-free mode. Current racing can accept the first negative response. |
| [SDK resolver options](ad/internal/dnsclient/options.go) | Explicit dial, planning and health hooks | Persistence/cache interfaces or application singletons in the public query contract |
| [Discovery locator](ad/discovery/locator.go) | Bounded DC/site candidates, borrowed resolver and independent ownership | `Locate` currently accepts LDAP/Kerberos roles, not `RoleDNS`; a DC is not proof of DNS or recursive capability. |
| [Application DNS planning](pkg/dns/servers.go) and [shared racing](ad/internal/dnswire/race.go) | Domain server snapshots, bounded admission and health feedback | Global OS configuration, topology registry, logging/statistics imports or compatibility defaults in the SDK |
| [Application DNS probe](pkg/dcrouter/dns_probe.go) | Evidence that DNS capability needs an actual query | Comparing a DC address query with a singleton resolver does not establish recursive capability. |

Extract beneath the existing cache wrapper; do not copy the whole cache-bearing
resolver and add a boolean bypass. Existing discovery/application caching,
negative-answer policy and compatibility behavior remain unchanged until an
explicitly tested adoption phase. New safety policies are not silent legacy fixes.

#### Package direction and public surface

`ad/dns` and the private wire leaf are implemented in D1; `ad/addns` is
implemented and qualified in D3's offline source-bootstrap scope:

```text
ad/dns                 cache-free query/lookup owner; no AD discovery dependency
ad/addns              AD-aware facade; imports ad/dns and ad/discovery
ad/discovery           continues to use the shared private DNS transport
ad/internal/dnswire    new shared cache-free transport/admission leaf
ad/internal/dnsclient  legacy cache wrapper; delegates to the new wire leaf
```

`ad/addns` owns bootstrap/control resolution, its locator and the data-query
owner; it adapts cache-free control lookups to the locator's borrowed resolver
interface. Invalidation is genuinely unnecessary for that no-answer-cache
adapter, not a way to hide an underlying cache. The lower query engine never
imports the facade, locator, LDAP, Kerberos or root application. Extract/reuse
one private transport and existing bounded ownership mechanics without moving
all caches into the public package or creating a generic shared framework.
The core must not import the cache-bearing `internal/dnsclient` package merely
to reach `Exchange`. The new lower leaf can support the facade's shared private
admission owner without exposing private types in public signatures.

Both packages initially remain in the existing SDK module. Package isolation
does not establish DNS-only module metadata; targeted L8 may later separate
manifests, import paths and tag prefixes after consumer evidence justifies it.

| Planned surface | Frozen semantic contract |
|---|---|
| `dns.New(Options) (*Client, error)` | Require/validate/copy nonempty explicit numeric server endpoints, limits, borrowed dialer and observation hooks; no I/O/workers. No ambient server selection. |
| `Client.Query(ctx, name, kind) (Result, error)` | One logical IN-class question; return a caller-owned parsed response and metadata, never raw shared packet storage. |
| `Client.LookupHost(ctx, name) (HostResult, error)` | Complete A/AAAA resolution, bounded aliases and copied addresses; preserve generation/issues metadata. |
| `Client.LookupSRV(ctx, name) (SRVResult, error)` | Fully qualified service name; copied SRV records, canonical-name/metadata and advertised priority/weight/port; no port guessing or target address lookup. |
| `Client.SetServers(endpoints) error` | Explicit, validated atomic replacement and bounded immutable plans; preserve retained endpoint tokens, retire removed tokens and allocate fresh tokens on reintroduction; never silently truncate. |
| `Client.Snapshot()` / `Client.Close(ctx) error` | Copied bounded state; stop admission, cancel/join owned work and report incomplete drain. |
| `addns.New(Options) (*Client, error)` | Explicit AD domain, bootstrap hints and typed qualification policy; recursion probe zone required by default, optional for namespace-only. Validate without discovery/provisioning/host I/O. |
| AD facade `Query`, `LookupHost`, `LookupSRV` | Same result/error semantics, with bounded on-demand topology preparation inside the lookup's total budget. |
| AD facade `Refresh(ctx) (TopologyResult, error)` / `Snapshot()` / `Close(ctx)` | Explicit refresh evidence, freshness/error state and ordered ownership drain; no externally mutable data-query owner. |

`kind` uses `golang.org/x/net/dns/dnsmessage.Type`; parsed query results use its
`Message` type, an explicit existing dependency rather than another DNS library.
Initial supported IN types: A, AAAA, SRV, MX, TXT, NS, SOA, PTR and CNAME.
Reject ANY, transfers, non-IN classes, malformed/oversized names and unsupported
types with `ErrInvalidOptions` before network I/O. Names are explicit ASCII
DNS names; a missing trailing dot is normalized, not expanded through a search
list. Query-name validation permits service-label underscores and DNS root `.`;
it must not reuse the stricter AD domain/hostname validator for SRV questions.
PTR is a typed question, not automatic reverse-zone discovery.

Metadata includes numeric answering endpoint, pinned generation, operation
stage and bounded nonfatal issues; convenience results retain per-question
answering endpoints/generations where multiple questions contribute. Host/SRV results preserve that metadata
rather than hiding a failed topology renewal behind a bare successful slice.
Result slices, nested records, message bodies and snapshots never alias owners
or other calls. Each phase freezes its exact Go declarations and public dependency
inventory against these semantics before implementation: core query/lifecycle
and convenience methods in D1, facade methods in D3. D2 adapts those existing
core lookups rather than duplicating alias/family logic. D1 freezes the core
declarations in [compile/field controls](ad/dns/api_test.go); D3 freezes facade
declarations in [its compile/field controls](ad/addns/api_test.go).

#### Bootstrap, qualification and topology lifecycle

1. Bootstrap endpoints are explicit numeric `netip.AddrPort` values. They resolve
   the configured domain's NS/SOA, LDAP DC SRV candidates and candidate host
   addresses. Site discovery is optional and unauthenticated. NS targets may be
   non-DC DNS servers; DC targets are only probe candidates. Out-of-bailiwick NS
   addresses require bootstrap resolution, not blindly trusted additional data.
2. Probe each selected candidate directly for the configured AD namespace and
   recursive-response capability. The caller supplies `RecursionProbeZone`,
   an explicit external zone not authoritatively hosted by those AD servers.
   Generate a fresh bounded random label beneath it and require a correctly
   matched, non-authoritative response with RA set and either usable positive
   data or a relevant SOA-backed negative. No hardcoded Internet probe target,
   implicit telemetry or automatic non-AD bootstrap is allowed.
3. Qualification proves observed DNS behavior, not cryptographic AD identity,
   DNSSEC validation or ability to recurse for every possible external name.
   External queries still reject unusable recursive responses/REFUSED/SERVFAIL.
   An AD-zone authoritative response is not itself a recursion failure.
4. Keep a bounded candidate inventory. Select/probe a deterministic site/health/
   DNS-source-preferred subset, rotate unverified candidates on later refreshes,
   and report unverified/skipped candidates explicitly. A server-selection limit
   is an intentional policy, not permission to truncate oversized wire records
   or describe partial discovery as the complete domain topology.
5. Initial lookup performs a shared bounded refresh; no qualified server means
   `ErrUnavailable`, not direct use of bootstrap servers. Bootstrap is control
   plane only, even though the user permits all data names through AD servers.
6. On-demand refresh is due by configured cadence, earlier topology TTL hints,
   qualification expiry or endpoint failure. A failed refresh records its cause and next permitted
   retry; it does not reset successful membership/address/capability timestamps.
   Minimum refresh spacing applies to successful and failed attempts, including
   zero-TTL hints, so busy callers cannot create a healthy-refresh storm.
   Retain prior still-qualified endpoints only within the explicit stale bound,
   with issues attached to results. Retained address mappings are operational
   state, not a general answer cache or a claim of strict DNS TTL expiry.
7. Complete accepted membership evidence withdraws endpoints absent from both
   NS and DC candidate sources. Interrupted/mixed-failure discovery cannot
   establish withdrawal. Publish withdrawals even if replacement probes fail;
   never resurrect a removed server by falling back to an older snapshot.
   Address replacement requires complete accepted address evidence for that
   retained hostname; a failed address lookup cannot establish address removal.
   Partial probe results can publish an explicitly qualified subset with issues,
   not unprobed endpoints or a successful complete-discovery claim.
8. Recheck the selected endpoint's eligibility before returning data. A removed,
   capability-expired or stale endpoint cannot publish its late reply. Return
   `ErrTopologyChanged` without partial data or transparent replay; a later call
   may use the new pool. An unrelated topology addition must not reject a reply
   from a retained eligible endpoint. Old health tokens cannot revive a retired
   endpoint, including an endpoint later reintroduced at the same address.

No long-lived credentials, LDAP connection or Kerberos operation participates
in bootstrap or qualification. The facade is single-domain; separate domains/
split DNS views use separate owners and explicitly configured trust boundaries.

#### Query racing, negative answers and lookup completeness

- Pin one immutable eligible server plan per logical question. Prefer healthy
  servers and bound workers/admission; do not launch a goroutine for every server.
  Every admitted invocation with a usable plan performs fresh wire work,
  including concurrent identical names/types. Invalid/capacity/unavailable-plan
  rejections need not send packets, but never return a reused answer.
  Do not read/write answer storage or query flights.
- Validate response source/connection, ID, QR/opcode, exact name/type/class and
  wire bounds before accepting records. Retry UDP truncation over TCP to the
  same server inside the existing attempt budget; never return truncated data.
  Do not merge positive RRsets from different servers or DNS views.
  Set RD for recursive service; this client does not perform iterative
  referral walks or discover arbitrary external authoritative servers.
- The first complete valid positive response may win; cancel/drain losers.
  A valid CNAME-only response is a typed `Query` result, not a completed address
  lookup. Clear any implied DNSSEC authentication claim; DNS remains routing
  evidence. Racing is not quorum consistency or protection against a trusted
  configured server serving stale positive data.
- A fast NXDOMAIN or NOERROR/NODATA is provisional. Accept absence only when
  every server in the pinned selected plan supplies a relevant SOA-backed,
  consistent definitive negative. Positive data wins over provisional negatives.
  A timeout, malformed reply, SERVFAIL, REFUSED, unattempted/backoff server or
  incomplete negative proof means `ErrUnavailable`, not absence. Conflicting
  NXDOMAIN/NODATA means `ErrInconsistent`. This proves only the selected plan's
  observed result, not agreement with every DNS server worldwide.
- Validated definitive negatives are DNS service success for endpoint health,
  not transport failures. Winner/owner/caller cancellation, capacity rejection
  and stale tokens do not penalize a server. Actual timeout/protocol/recursive
  service failures are explicit bounded health evidence, not permanent
  retirement based on one application name.
- `Query` returns `ErrNotFound` for proven NXDOMAIN and `ErrNoData` for proven
  NODATA, with structured stage/server causes and no successful answer payload.
  Other planned sentinels: `ErrInvalidOptions`, `ErrCapacity`, `ErrUnavailable`,
  `ErrMalformed`, `ErrInconsistent`, `ErrTopologyChanged`, `ErrClosed` and
  `ErrCleanupIncomplete`; cancellation/deadline causes retain `errors.Is`.
  Aggregate failures retain bounded distinct causes; no broad catch/default.
- Convenience lookups follow only validated aliases, reusing one outer deadline
  and alias/work budget across all wire questions and topology preparation.
  Pin one topology pool for the whole convenience lookup, not different DNS
  views for its families/aliases; recheck all contributing endpoints at final
  publication. Core per-question racing may select different servers in that
  same pool, but never merges competing answers to the same question.
  Cycles, duplicate conflicting aliases, excessive depth or incomplete transport
  fail the affected family without accepting its records. All alias targets, including outside the AD zone, still
  go through the qualified AD pool; there is no OS/public fallback.
- Host lookup accepts validated addresses from either family despite failure
  of the other, including
  malformed/empty responses without SOA evidence, SERVFAIL, attempt timeout,
  transport failure and contradictory NXDOMAIN. Failed-family records are never
  accepted; endpoint and aggregate failure evidence remains in `Metadata.Issues`
  and per-question observations, not the successful operation error. A failure
  in the first family permits trying the second against that resolver, without
  bypassing another operation's backoff or penalizing the endpoint twice for
  one failed host lookup. A resolver providing usable addresses remains available
  for subsequent discovery. Both NODATA means `ErrNoData`; consistent NXDOMAIN
  means `ErrNotFound`; no usable addresses otherwise fails. Cancellation, total
  deadline, closure, publication/topology, namespace and resource guards remain
  operation-wide failures. Different successful canonical names remain
  inconsistent. SRV target `.` denotes service
  unavailability: a sole `.` target gives `ErrNoData` with a service-disabled
  reason, while mixing it with usable targets gives `ErrInconsistent`.
  Neither permits synthesizing a host or port.

Per-phase host handling is configured by `dns.Options.HostPolicies`, keyed by
the existing Application, Discovery, Bootstrap, Qualification, Recursion and
Diagnostic purposes. Zero values retain liberal partial success and IPv4-first
query/result order. Independent service/transport, attempt-timeout,
malformed/inconsistent-data and NXDOMAIN rules may reject partial success;
NODATA still permits the other family. IPv6 preference changes query/result
order, survives discovery caching and controls recursion/diagnostic probe type.
Bootstrap contexts select the bootstrap policy before any address lookup, not
only when reporting observations. Unknown purposes/enum values fail explicitly.
Policy cannot relax raw-response validation or qualification proofs, extend
timeouts, or bypass namespace, lifecycle, publication or resource guards.

#### Bounded defaults, observability and ownership

These are **new planned DNS defaults**, not measured SLOs or changes to legacy
resolver defaults. Zero-valued optional limits select defaults; required
domain/endpoints/probe-zone fields have no ambient defaults. Invalid/oversized
inputs fail explicitly; no slicing fallback. Validate minimum refresh spacing
<= cadence <= maximum stale bound. Default refresh timeout is shortened to a
smaller configured lookup budget; an explicitly oversized refresh timeout fails.

| Budget/state | Initial default | Hard bound / interpretation |
|---|---:|---|
| Total logical lookup | 5 s | Configurable up to 30 s; caller deadline may only shorten it, including refresh, aliases and family queries |
| Shared topology refresh | 2 s | At most total lookup budget; explicit refresh uses this producer budget too |
| Server attempt | 2 s | At most remaining parent budget, configurable up to 10 s; UDP/TCP share it |
| Concurrent public lookup/refresh operations | 32 | At most 1024; excess admission is `ErrCapacity`, not an unbounded queue |
| Active attempts per question / owner | 4 / 16 | At most 32 / 128; control-plane probes share the facade's attempt bound |
| Selected servers / raw candidates | 32 / 256 | At most 128 / 4096; selection and complete-input capacity are distinct |
| Addresses per candidate / total retained | 64 / 512 | At most 64 / 4096; never unbounded hostname expansion |
| Alias steps per logical lookup | 8 | At most 16, shared across host families; validate work accounting |
| Message bytes / total decoded records | 65535 / 1024 | Wire maximum / at most 8192 records across all sections; reject excess |
| Refresh cadence / minimum spacing and retry floor | 30 s / 1 s | Positive finite durations; TTL hints may make refresh due, but spacing bounds all refresh attempts |
| Maximum stale qualification | 5 min | Finite configured bound, at most 1 h; failed refresh never extends it |

Bootstrap/control and data owners must not accidentally multiply the facade
attempt limit. D2/D3 share one admission owner across control queries, probes,
aliases and data work; reserved/bounded control admission must prevent refresh
starvation without unbounded queuing. Large topologies may remain partially
qualified; report that limitation rather than claiming all DCs fit two seconds.
Admit a facade lookup or explicit Refresh before it registers a refresh waiter,
including cold startup; one shared producer does not bound unadmitted waiters.
Nested family/alias/control queries use the admitted operation's budget rather
than acquiring additional public-operation slots or creating an unbounded queue.

Constructors/imports do no I/O or worker startup. Caller cancellation affects
only its operation; refresh sharing follows existing last-waiter cancellation
and producer-drain mechanics. Close stops admission, cancels and joins refresh/
data work, then closes owned locator/control dependencies in dependency order.
Expired cleanup reports incomplete drain; a later Close may finish it. Borrowed
dialers/providers/hooks remain caller-owned, concurrent-safe and cancellation/
deadline-conforming; bounded drain assumes those contracts. No background
refresh exists while idle; DC adaptation happens on subsequent calls.

Observation hooks expose stage, qtype, numeric server, generation, duration,
attempt count, cancellation/health and refresh outcome. No root logger, raw
packet/TXT payload, default query-name logging or mutable metric registry is
required. Snapshot exposes bounded last-refresh error, retry/freshness times,
eligible/retired/unverified counts and endpoint health without answer storage.

### D1-D5. Implementation phases and acceptance

Each phase ends with targeted tests, documentation, reassessment and a detailed
commit. D1 is complete in its explicit-server, source-bootstrap scope; D2's
private topology owner is complete in its offline fixture scope. D3's public
facade is complete in its offline private-fixture, source-bootstrap scope.
Public facade acceptance is supported by D3's own controls below, not inferred
from D2's private control-plane tests. D4's compatible adoption is complete
and qualified in offline compatibility scope. D5 implements independent DNS
archive consumers and controlled native measurements, and is complete in that
offline scope. Acceptance below is separate from production SLO qualification.

| Phase | Bounded work | Required exit |
|---|---|---|
| **D1: cache-free core** | Freeze exact declarations/import inventory; extract shared transport below the legacy cache; implement `ad/dns` typed queries, host/SRV lookups, atomic server updates, limits and lifecycle | Explicit-server native consumers; no AD/root/cache imports; fresh per-call wire work, positive/negative race matrix, TCP fallback, alias/family completeness, copied results, admission and drain controls pass |
| **D2: AD topology owner** | Implement the private topology owner beneath `ad/addns`: bounded bootstrap, NS/DC/address discovery, direct DNS/recursion probes and on-demand generations, using the borrowed cache-free locator adapter | Fake-clock refresh/expiry/retry controls, non-DNS DC rejection, non-recursive server rejection, candidate rotation, complete-withdrawal and interrupted-refresh tests pass without background work |
| **D3: AD-aware facade** | Compose query/topology owners with one budget/admission boundary; expose queries and delegate host/SRV lookups to the core, with retained-endpoint publication checks | All-name and external-alias queries use qualified AD endpoints; no bootstrap data fallback, subset result, late retired reply, transparent replay or cross-owner cancellation; cold/warm private fixture consumers pass |
| **D4: compatible application adoption** | Make application/discovery cache wrappers delegate shared mechanics rather than retain a second implementation; preserve globals only in compatibility boundaries | Frozen Linux/Windows exported inventory, cached/persistent semantics, old defaults, routing/proxy guards, negative policy, reload and shutdown tests plus unchanged full maintained gates pass; intentional policy changes require a separate decision |
| **D5: independent qualification** | Extend L7 private-proxy consumers/SDK CI; publish importer docs and controlled cold/warm/racing/failover/refresh/allocation/shutdown measurements | Ordinary replacement-free require, native private DNS runtime and Windows package builds; deny lists and zero introduced lint findings; maintained full gates and bounded qualification matrix pass |

**D1 implementation and reassessment:** [the public core](ad/dns) validates
explicit numeric endpoints without I/O, owns bounded independent operations
and server attempts, and provides Query, complete host/SRV lookups, atomic
SetServers, copied Snapshot and retryable Close. The private wire leaf now
serves both core and legacy cache wrapper; zero private wire limits preserve
the legacy error/short-write policy. Existing cached DNS/discovery defaults,
aliases, negative policy and host-family behavior remain above that transport.
Core dependency rejection controls exclude discovery, LDAP, Kerberos, cache
adapters and the root application on Linux/Windows; the new isolated consumer
uses a private numeric DNS endpoint with readonly working/home directories.

Reassessment reproduced partial host success and false absence matches caused
by provisional negative sentinels in aggregate failures. Provisional evidence
now remains diagnostic, not an `errors.Is` absence cause; mixed failures and
family conflicts cannot masquerade as missing data. Publication checks cover
definitive negatives as well as positives, so endpoint retirement supersedes
late absence. Same-packet terminal aliases avoid redundant target queries,
external-CNAME NXDOMAIN verifies the terminal SOA, and canceled/retired health
tokens cannot restore a removed endpoint. Regression failures are preserved in
`dns-d1-negative-reassessment-initial.log`, not counted as passing evidence.
Further regressions corrected elapsed attempt deadlines that arrived before
context timer notification, mapped unspecified/multicast destination validation,
and malformed server aliases/targets incorrectly classified as caller input.
The strict wire profile retains I/O causes while exposing the elapsed deadline;
the legacy zero-limit profile remains unchanged. Compile-blocked early API
test receipts are not runtime evidence; separate response-classification
failures were reproduced and corrected before qualification.

Final qualification passes the unchanged complete `make check`, public DNS
race/random-shuffle count30, targeted core/wire/legacy/discovery controls, and
isolated private DNS consumer/graph controls. Compiled graph counts are
110/Linux and 113/Windows for the DNS consumer, and 90/platform for the SDK.
Default lint is root1091/SDK0, with zero introduced or removed occurrences
versus L7. These are package/test graph and lint counts, not module isolation
or performance measurements. Receipts include
`dns-d1-make-check-qualified.log`, `dns-d1-public-race-qualified.log`,
`dns-d1-consumer-graphs-initial.log` and
`dns-d1-default-comparison-qualified.txt`.

The first complete gate missed the protected LDAP fixture's three-DC warm
barrier. Its exact fixed-seed test passed count30 and its package passed count2;
the second unchanged complete gate passed. The failed receipt remains
`dns-d1-make-check-final.log`; no LDAP source, assertion or gate was weakened.
A pre-change worktree comparison was not performed because approval was
unavailable; this does not establish that the initial miss was pre-existing.
No AD facade, topology/recursion probe, module split, live AD or SLO claim is
delivered in D1. Windows graph/build checks are not native Windows execution;
the DNS consumer uses the permitted local source-bootstrap replacement, not
D5's dedicated replacement-free DNS archive qualification.

**D2 implementation and reassessment:** the private
[topology owner](ad/addns/internal/topology) lives beneath the future facade's
`internal` boundary; D2 itself did not expose a public API. It reuses
the existing locator through a borrowed cache-free adapter. The adapter's
Invalidate is genuinely empty, and its per-refresh SRV/address evidence is
discarded before each serialized producer; it is not reusable answer storage.
The locator's existing cached construction path remains compiled but is not
constructed or invoked by this owner. The lower public DNS core still excludes
discovery and cache-bearing adapters from its compiled closure.

Bootstrap NS and domain/site DC membership are distinct evidence channels.
NS additional-section glue is not trusted as address evidence: all candidate
names, including out-of-bailiwick NS targets, use fresh complete bootstrap host
lookups. LDAP SRV ports remain discovery metadata, never guessed DNS ports.
Candidates receive direct AD-zone SOA and fresh random external-label probes;
only matched non-authoritative RA-positive or relevant SOA-backed negative
recursive responses qualify. This is observed routing capability, not proof of
AD identity, DNSSEC or recursion for every name.

Ensure and explicit Refresh bound admission before joining one producer, reuse
last-waiter cancellation/drain, and enforce minimum spacing on successful and
failed attempts. The shared private budget spans control aliases/families and
direct probes; above one-slot capacity it reserves one attempt against future
data starvation. Explicit producer timeouts reuse the shared-work owner without
changing legacy zero-value/New defaults. Minimum observed control TTL is a
bounded lifetime hint, not an answer cache. Membership, address and successful
qualification times have independent stale bounds; failed refresh/probes do
not renew successful capability evidence.

Complete accepted membership/address withdrawals publish before replacement
probes; interruption cannot invent withdrawal or resurrect the prior snapshot.
Selection prefers site/DNS-source evidence, reserves rotating unverified
candidates even beside a full qualified pool, and reports selection/unverified
limits explicitly. Copied plans use retained endpoint tokens: unrelated
additions remain valid, removed/reintroduced or expired contributors do not.
Token-guarded RequestRefresh signals endpoint-failure demand without bypassing
spacing. Ordered Close stops admission and drains refresh operations before
closing the owned locator and control client; borrowed dialers/hooks survive.

Reassessment reproduced three production defects rather than accepting the
first passing fixture suite: zero/oversized borrowed attempt budgets bypassed
the declared capacity, and matching namespace SOA plus co-owner CNAME could
qualify contradictory DNS evidence. Finally, a one-operation outer limit also
limited nested locator host work, producing internal capacity failures within
one admitted refresh. The control owner's bounded internal slots are now
separate from outer waiter admission, while every attempt still uses the one
declared shared budget. Constructor capacity validation and an order-independent
contradiction guard reject the first two defects. The failing controls
remain in `dns-d2-namespace-coowner-before-patch.log`; unchanged assertions pass
in `dns-d2-final-regressions-qualified.log`. The deterministic nested admission
failure reproduced count10 in `dns-d2-nested-control-admission-before-patch.log`;
all three late regression controls pass race/random count30 in
`dns-d2-admission-final-regressions.log`. Earlier fixture defects (irrelevant
out-of-bailiwick negative SOA and counting peer workers rather than owned
connection lifetime), a compile-blocked insertion and initial test lint findings
are not passing qualification evidence.

Settled-source topology race/random-shuffle count30 passes, with 91.5% statement
coverage in the topology package; the shared-work package reports 100% in the
focused coverage run. This is not a full SDK/wire coverage claim. Default lint
remains root1091/SDK0 with zero introduced/removed occurrences versus D1.
SDK graphs contain 93 package/test nodes/platform; the core DNS consumer
remains 110/Linux and 113/Windows. Graphs demonstrate compiled package boundaries,
not DNS-only module metadata or native Windows runtime execution.

Early whole-gate runs were deliberately interrupted when reassessment added
failing controls and corrected production; they are not passing receipts.
The settled-source unchanged complete `make check` passes, including both
fixed-seed count2 and random-shuffle count3 race matrices across root,
automount and SDK, with the original selections and deadlines. Final receipts
include `dns-d2-make-check-settled-source.log`,
`dns-d2-topology-race-shuffle30-admission-final.log`,
`dns-d2-settled-coverage.log`, `dns-d2-final-platform-graphs.log` and
`dns-d2-default-comparison-qualified.txt`. No reproducible D2-specific finding
remains after the corrected admission/protocol regressions and final gates.
D2 is complete in this private, offline fixture scope. Public data composition
belongs to D3 below; no application adoption, release, live AD or measured SLO
is delivered by D2.

**D3 implementation and reassessment:** [the public facade](ad/addns) exposes
New, Query, LookupHost, LookupSRV, Refresh, Snapshot and Close. Options require
Domain, Bootstrap and RecursionProbeZone; Site is optional, DNS specifies the
core's limits/borrowed hooks, and DNS.Servers is rejected. The data owner is
created lazily after qualification, never from bootstrap endpoints. Every data
operation pins one immutable topology plan and uses the existing core's typed
query/alias/family/SRV implementation, with no answer cache, application-query
coalescing, external fallback or transparent replay.

One facade admission bounds queries and explicit refresh before they register
topology waiters. Above single-slot capacity, one operation and one shared
attempt are reserved for control; single-slot owners necessarily serialize.
Topology preparation, data questions, aliases and TCP fallback share the
caller's total deadline and the same attempt owner. External data requires RA;
authoritative data from another hosted zone is usable if RA is set. AD-zone
authoritative data does not need RA. Only the deliberately external random
qualification probe additionally requires AA to be clear.

Private per-operation core policy carries the pinned generation, endpoint
tokens, recursive-response rule and final contributor guard without adding
public core methods/options or a second engine. A bounded qualified-token
inventory preserves health for eligible but unselected endpoints; selection
limits are not retirement. Removed/reintroduced tokens cannot publish old data
or health. Publication rechecks actual contributors, including negative proofs
and host-family evidence, both inside the core and at the facade return boundary.
Unrelated additions/unused removals do not invalidate a retained contributor.
Real service failures request spaced topology refresh; capacity, cancellation,
definitive absence and retired attribution do not penalize healthy endpoints.

The [independent AD DNS consumer](integration/library-consumers/ad-dns) uses a
private numeric UDP fixture with strict endpoint mapping. It checks cold
qualification, fresh warm answers, complete host-family evidence and exact
packet counts in readonly working/home directories. This is local
source-bootstrap consumer evidence, not D5's dedicated replacement-free DNS
archive qualification. Linux/Windows compiled closure excludes LDAP, Kerberos,
directory, composed AD clients and the application; the borrowed discovery
locator's cache-bearing construction path remains compiled but is not invoked.

Initial reassessment reproduced selection changes incorrectly retiring a still
qualified reply and a misplaced final-contributor callback allowing late
positive/negative publication. Token inventory and the correctly installed
facade-return guard fix these defects; failing and passing receipts are retained.
Further controls reproduced missing recursive validation of same-packet external
alias terminal records and terminal NXDOMAIN proof. Those paths now apply the
same private recursive rule to the terminal namespace before exposing either
payload or definitive absence, without redundant wire work. Typed CNAME results,
RA-positive same-packet reuse and default core policies remain unchanged.
Initial failures are preserved in `dns-d3-shared-validation-initial.log`,
`dns-d3-samepacket-external-alias-initial.log` and
`dns-d3-samepacket-external-negative-initial.log`. The exact late regression
matrix passes race/random count30 in `dns-d3-all-late-regressions-qualified.log`.

Settled facade race/random count30 passes; facade statement coverage is 94.2%
and private topology coverage is 91.1% in the focused run, not full SDK coverage.
Default lint is root1091/SDK0, with zero introduced/removed occurrences versus
D2. Linux/Windows SDK graphs contain 97 package/test nodes/platform; the AD DNS
consumer has 129/Linux and 131/Windows compiled nodes, while the lower DNS
consumer remains 110/Linux and 113/Windows. These are compiled closure counts,
not module isolation or native Windows execution.

The settled-source unchanged complete `make check` passes in
`dns-d3-make-check-settled-source.log`: configured quality/build/test/vet,
both fixed-seed race runs at count2 and random shuffle at count3 across
root non-automount, automount and SDK selections, with maintained deadlines
and assertions unchanged. Reassessment leaves no reproducible D3-specific
finding in this scope; it does not qualify live AD, native Windows, D4 adoption
or D5 archive/SLO acceptance.
Application/discovery cached policy and optional module isolation remain unchanged.

**D4 implementation and reassessment:** The objective is shared query mechanics,
not a policy migration or a second application topology registry. The
[application resolver](pkg/dns/resolver.go) now has only constructor-initialized
wire-cache delegates. Unreachable nil-wire query branches, root-only SRV/host/PTR
engines and their unused standard-resolver factory are removed. Compatibility
caches remain available for their existing interfaces and targeted invalidation.
Current discovery and application wire-cache owners both use the
[private compatibility resolver](ad/internal/dnsclient/wire.go).

The [bounded dispatcher](ad/internal/dnswire/race.go) now serves both that owner
and the [public DNS core](ad/dns/client.go). It bounds actual workers, cancels
and drains losers before returning, preserves the caller deadline through drain
and gates delayed tiers without reserving worker capacity. Compatibility tiers
are interleaved: preferred work starts immediately, while due fallback work can
use the next free slot rather than wait behind the entire preferred backlog.
The existing four-worker, 32-per-tier, five-second query, two-second attempt and
eight-alias limits are unchanged. Public core/ad-facade owner budgets and admission
remain above this shared dispatcher.

[Shared answer selection](ad/internal/dnswire/answers.go) preserves IN owner
matching, wire order and raw CNAME duplicates. Alias traversal and response
acceptance intentionally remain explicit owner policies, not one configurable
universal resolver:

| Policy | Compatibility cache wrapper | Public core / AD facade |
|---|---|---|
| Answer storage | Existing TTL, negative cap, coalescing, epoch invalidation and optional application persistence | No answer caching or coalescing |
| Negative race | First valid SUCCESS/NXDOMAIN packet; absence error mapping remains separate from SOA-backed cacheability | Positive beats provisional negative; consistent relevant proofs required for definitive absence |
| Host families | A result may survive an AAAA service failure; transient failed family is retried, not negatively cached | Either family's validated addresses survive failures of the other, with retained diagnostics; validation, lifecycle, namespace and resource guards remain mandatory |
| Duplicate CNAME | Duplicate aliases remain an ambiguous-CNAME error | Identical normalized aliases do not consume duplicate steps |
| External recursion | No new RA requirement or qualification registry | AD facade requires RA for external data/terminal proofs; direct core policy remains independent |

Application topology, routing/backoff feedback, local-proxy dial guards, metrics,
bootstrap/reload, persistence and shutdown ownership remain in their existing
boundaries. The router's role probe and transparent DNS forwarding remain
application capability/routing policy; neither is replaced by a competing
AD-DNS facade or its different negative/family/recursion rules.

[Frozen surface/delegation controls](internal/librarycontract/dns_adoption_test.go)
check the exact D3 exported declarations for six DNS/discovery packages on
Linux/Windows and reject a second root system query engine or independent query
worker loops. The digest was captured before production changes, not regenerated
to accept this implementation. [Compatibility controls](ad/internal/dnsclient/adoption_test.go)
first passed against the pre-adoption owner, preserving first-negative behavior,
partial-family/nonrecursive acceptance and duplicate-alias rejection.

Reassessment reproduced an introduced preferred-backlog starvation defect in
the first dispatcher draft. `dns-d4-fallback-starvation-reproduced.log` preserves
the failure. Readiness-aware dispatch plus tier interleaving fixes it without
changing the unchanged assertion or declared concurrency/delay limits.
Shared mechanics/compatibility and all DNS owner race/random count30 pass;
root compatibility, frozen platform inventory and private consumers pass count10.
Shared Answers coverage is 100.0%, Race coverage 96.8%; facade coverage remains
94.2% in the focused run. Default lint is root1084/SDK0 with zero introduced
occurrences and seven unused-engine findings removed versus D3.
Linux/Windows compiled closures remain SDK97/97, lower DNS110/113,
AD DNS129/131 and discovery125/127; these are not module-isolation or native
Windows claims. Existing L7 replacement-free archive controls also pass, including
application/SDK builds and the unchanged discovery/Kerberos/LDAP/composed private
consumers; this preserves L7 compatibility, not D5's dedicated DNS/SLO acceptance.
The settled-source unchanged complete `make check` passes in
`dns-d4-make-check-settled-source.log`, including quality/build/test/vet,
both fixed seeds at race count2 and random shuffle at count3 across root
non-automount, automount and SDK selections. Assertions, repetitions, selections
and deadlines are unchanged. Final reassessment leaves no reproducible
D4-specific finding in this offline compatibility scope.

D4 retains compatibility negative/family policies rather than switching old
callers to the new public policy. D4 stopped before D5 archive acceptance;
production SLO qualification and optional module isolation remain separate.
There is no SDK publication or live AD claim.

### D5. Independent DNS qualification

**Objective and structure.** Extend L7's existing private-proxy qualification,
not create a second release path or alter qualified DNS policies.
[Archive controls](internal/librarycontract/archive_test.go) now consume six
independent leaves: discovery, Kerberos, LDAP, composed, core DNS and AD DNS.
Each receives an ordinary synthetic `v0.1.0-rc.1` SDK requirement, fresh module
cache and exact private file-proxy archives, without replacements. Core/facade
Linux and Windows compiled closures retain their deny lists; Windows builds
are cross-build evidence, not native runtime execution.

The [AD-DNS consumer](integration/library-consumers/ad-dns) preserves its basic
cold/warm mode and adds explicit `--qualify` JSON output.
[Its fixture](integration/library-consumers/ad-dns/qualification_fixture.go)
uses three native loopback UDP sockets, mapping only known numeric bootstrap
and candidate endpoints. Unexpected transport/endpoints fail before I/O.
Barrier-controlled negative/SERVFAIL races prove overlap and intact slower
positive RRsets without sleeps. Changed warm payloads and three identical
concurrent requests prove fresh wire work, not caching/coalescing.

**Fixed measurement contract per executable:**

| Scenario | Samples | Successful queries | Expected API errors | Packets |
|---|---:|---:|---:|---:|
| core.cold / warm / negative | 8 / 16 / 8 | 8 / 16 / 0 | 0 / 0 / 8 | 8 / 16 / 8 |
| core.racing / failover | 8 / 8 | 8 / 8 | 0 / 0 | 16 / 16 |
| facade.cold / warm | 8 / 16 | 8 / 16 | 0 / 0 | 56 / 16 |
| facade.refresh / reload | 8 / 8 | 0 / 8 | 0 / 0 | 48 / 56 |
| facade.retire_positive / retire_negative | 4 / 4 | 0 / 0 | 4 / 4 | 28 / 28 |
| facade.nonrecursive | 4 | 4 | 4 | 44 |
| facade.admission_shutdown | 8 | 0 | 40 | 72 |

Totals are 13 scenarios, 108 samples, 76 successful API queries, 60 expected
API errors and 418 packets/dials (412 measured plus six setup), with zero final
connections. Positive/negative retired contributors must return topology-change
errors without payload or false absence. Partial qualification correctly
returns `ErrUnavailable` with one usable and one unverified server; subsequent
queries use the eligible server. The first consumer incorrectly expected nil
from that Refresh; reproducing the actual public outcome corrected the
consumer, not the SDK. That row uses one-minute retry spacing to measure one
explicit partial refresh; other explicit refresh rows use 1ns spacing. Neither
is a recommended daemon default.

Normal controls bound lookup/refresh to 2s, attempts to 1s, operations/attempts
to four, and candidates/concurrent servers to two. The shutdown row exercises
the facade's three data-admission slots, measures actual attempt/operation/connection peaks of
three, rejects the fourth operation, and observes three closed in-flight
requests plus post-close rejection. Deadline setup and drain verification
remain outside the directly timed public Close call. Eight Close samples must
finish within 1s and drain all public operations/attempts and fixture connections.

**Evidence and maintained gates.**
[Receipt validation](internal/librarycontract/dns_qualification_test.go)
requires every report/measurement field explicitly, including zero/false
evidence, and rejects null/unknown/trailing JSON, wrong version/replacements/native provenance,
configuration/count/outcome/packet drift, excess admission/attempts, invalid
percentiles, incomplete drain and leaks. Three fresh archived measurement
processes run in read-only working/home/temp paths with invalid ambient proxies.
Optional `ADBIND_DNS_QUALIFICATION_OUTPUT` accepts only a new absolute file and
exports schema-1 source commit/dirty state, SDK archive SHA256 and all three
reports only after the complete archive matrix passes. CI stores it temporarily
without uploads or publication.

The additive `sdk-dns-consumer-check` checks format, offline tidy, pinned SA
analysis/configured lint, vet and native shuffled race count3. Original full
maintained commands, selections, assertions, seeds, repetitions and deadlines
are retained. Synthetic clean/unformatted/invalid-syntax controls exercise the
new gate rather than relying only on wiring text. Settled archives and native
matrix race/random count30 pass; configured root/SDK/consumer lint is0/0/0 and
uncapped default lint is root1084/SDK0/consumer0, with zero introduced or removed
occurrences versus D4. Receipt/output and platform/contract controls pass count10;
synthetic quality controls pass shuffled race count10.

**Full-gate reassessment.** Two complete `make check` attempts passed both original
fixed-seed root/automount selections but failed the random root selection in
`TestLinuxShippedDNSAndKerberosEnablement`, explicitly reporting
a paired reservation/startup `EADDRINUSE` handoff collision. Neither attempt
reached the remaining random automount and SDK repeated selections. The first
failed seed1793466523694718366 passes the exact test at race count30 and the
whole package at count3; the second seed1793467258565943678 passes the whole
package at count3 when replayed independently. Those isolated passes were not
treated as complete-gate substitutes.

The user approved investigating the fixture prerequisite. Reassessment
reproduced missing fork exclusion on its six paired TCP/UDP reservations:
CLOEXEC closes at exec, not fork, so another fixture's concurrent child can
retain sockets past parent release. A shared existing ForkLock ownership
pattern now protects both TCP-only and proxy-pair reservations until close.
The new control failed before the guard and passes shuffled race count30,
checking exclusion, idempotent release and exact rebinding of all six sockets.
No production listener policy, startup assertion or handoff retry was changed.

A further complete attempt surfaced EINTR in a native terminal no-echo
observation and one short credential freshness miss. The terminal fixture now
retries interrupted polls within its original absolute 50ms window; the exact
test passes race count100. The credential case passes its failed-seed exact
replay at race count30; its 300ms TTL and 150ms/200ms waits remain unchanged,
with explicit elapsed-time/credential-counter failure diagnostics added.
No pre-change comparison establishes the original failures' provenance.

Final source-bound acceptance passes the entire `make check` in
`dns-d5-make-check-prerequisites-settled.log`: quality/resources/query support,
build/test/vet, all nine original root non-automount/automount/SDK race
selections (both original fixed seeds at count2 and random shuffle at count3),
plus the additive DNS consumer gate. Original assertions, selections,
repetitions and deadlines are retained. Independent archives pass in
`dns-d5-independent-archives-final.log`; three fresh reports each retain the
13/108/76/60/418 contract with zero leaks. Further receipt reassessment
reproduced omitted zero/false evidence being accepted by ordinary JSON defaults;
schema-derived required-field checks now reject absent/null evidence rather
than infer success. Final phase-specific reassessment leaves no reproducible
finding in this offline candidate/fixture scope.

**Limits.** Native timing min/median/p95/max/total uses nearest-rank percentiles;
the settled pre-commit Go1.26.9 Linux/amd64 receipt (16 CPUs/GOMAXPROCS16)
observed these ranges across three fresh processes:

| Scenario | Median range (us) | Process allocation KiB/sample |
|---|---:|---:|
| core.cold / warm | 115.8-203.6 / 141.7-722.9 | 72.8-72.9 / 71.1-71.2 |
| core.racing / failover | 286.9-323.8 / 311.9-519.2 | 143.4-144.2 / 142.4-142.7 |
| facade.cold / warm | 1169.5-1741.1 / 199.6-514.8 | 524.3-525.1 / 75.6 |
| facade.refresh / reload | 872.8-2046.7 / 1216.8-2663.8 | 441.5-441.8 / 516.6-516.7 |

The three run-wise maxima over eight direct Close calls were 283.5us,
1384.0us and 367.5us, all below the enforced 1s bound. Receipt
`dns-d5-independent-measurements-settled.json` binds the D4 base commit plus
dirty-state flag and SDK archive SHA256; it is pre-commit evidence, not a
clean published release. The core consumer closure remains110/113 package
nodes on Linux/Windows; the expanded AD-DNS consumer155/157 includes its
measurement/test harness and is not an SDK ownership regression.

8/16 samples give sparse p95 observations. Allocations are whole-process
MemStats deltas including fixture and Snapshot instrumentation, not isolated
library allocations. These receipts do not certify production latency,
throughput, real DC change cadence, Kerberos/LDAP SLOs, live AD or native Windows.
SDK module metadata still contains other features; optional L8 isolation and
public release remain separate decisions.

Required deterministic controls are allocated to the phases above:

| Control | Exact acceptance |
|---|---|
| No answer cache | Public core/facade sequential **and concurrent** identical lookups each send new packets; negative replies and changed TTL/data are not reused; no disk/home/config writes; D4 compatibility caches retain their separate policy |
| Race semantics | Faster negative versus slower positive returns one intact positive RRset; all consistent proved negatives yield correct absence; mixed failure/backoff/conflicting negatives do not |
| Transport/completeness | Wrong ID/source/question, malformed/oversized responses, UDP truncation/TCP failure and alias loops never supply accepted records; either family's validated addresses survive failures of the other with diagnostics, but resource, namespace and publication guards reject the entire host result |
| Recursive all-name policy | A DNS-capable but non-recursive DC is excluded; random caller-configured external probe is used; external names/aliases never reach OS/public/bootstrap data fallback |
| Bounded work | Barriers/counting dialers prove admission and global attempt thresholds, bounded probes/addresses/records, shared parent deadline and loser/last-waiter drain; measure requirements, not goroutine-count proxies |
| Topology change | Add/remove/change DC and NS addresses; retire a blocked old responder and require error/no replay; a retained responder survives an unrelated addition; stale tokens cannot resurrect reused endpoints |
| Refresh failure/expiry | Fake clock proves due refresh, retry floor and no stale-bound extension; complete removal with failed replacements cannot restore old membership; interrupted discovery cannot establish removal |
| Isolation/lifecycle | Two domains/owners with conflicting DNS views remain independent; cancel one waiter/owner without closing siblings; expired cleanup is explicit and later cleanup drains |
| Source/module boundaries | Core compiled graphs exclude discovery/LDAP/Kerberos/application/cache adapters; facade may import discovery, never LDAP/Kerberos/root; archive consumers have no replacements/copied sums |
| Measurements and limits | Report fixed fixture/load/configuration, native platform and successes/failures for cold/warm/failover/refresh/allocations/drain; cross-builds and configured budgets are not native execution or SLO proof |

**D0 reassessment:** the contract distinguishes answer storage from necessary
topology state, explicitly freezes the user's all-name/on-demand/lookup choices,
accounts for cache-bound existing APIs and DNS versus recursive capability,
avoids dependency cycles, defines negative/family/publication safety and bounded
failure/cleanup, and gives each follow-up phase measurable exits. D0 does not
claim those unimplemented tests or measurements pass. Original L8 splitting,
SDK publication and live AD/native Windows qualification remain separate
decisions; the existing project-wide backlog is not replaced by this track.

## 10. Verification and completion checklist

- [x] SDK package import allow/deny rules are checked on Linux and Windows,
      distinguishing production from test dependencies; tests are not allowed
      to hide a production root-application dependency.
- [x] A discovery-only build excludes LDAP/Kerberos; Kerberos core excludes
      LDAP/discovery implementations; base LDAP excludes Kerberos/discovery;
      the convenience client imports only the selected SDK features.
- [x] SDK manifests exclude application-only Cobra, YAML, bbolt, D-Bus and
      service/install dependencies unless an explicitly separate adapter owns
      them. Module metadata and compiled-closure claims are reported separately.
- [x] Separate-module consumers run with `GOWORK=off`, including archive/proxy
      consumption without SDK or fork replacements.
- [x] Constructors/imports have no service/host side effects; per-operation
      work is bounded and owned; two instances remain independent.
- [x] Failure controls cover routing, credentials, protection, query completion,
      ambiguity, malformed attributes, cancellation and cleanup, not only happy paths.
- [x] The recipient example needs no POSIX mappings, join, daemon state or
      privileged service and does not treat an outage as a missing recipient.
- [x] Application compatibility, release packaging and the full maintained
      gate still pass; module enumeration cannot silently drop moved tests.
- [ ] Before making extracted-use-case performance/SLO claims, benchmark
      cold/one-shot startup, warm queries, failover, allocation,
      credential renewal and shutdown for the extracted use cases. Do not
      inherit performance/SLO claims from the old domain-capacity harness.
- [x] Go documentation states concurrency, ownership, defaults, errors, secret
      handling, platform support, dependency policy and versioning.

Offline implementation acceptance means an external application consumes the
replacement-free candidate contract, not merely that the repository builds
with local replacements. Public distribution acceptance additionally requires
an approved immutable SDK release and public-proxy/checksum verification.
The unchecked performance item is a prerequisite for new use-case SLO claims,
not an implied benchmark result or a blocker to candidate consumption. The migration
does not close the existing lint backlog, 100K full-refresh limitation, native
Windows gaps or authorized live AD/release qualification gates.
