# Importable AD SDK and application separation

**Status:** proposed design, not an implemented or released API.
**Source examined:** `8cb881ebb71555e8111aac325906393ed235ccef`, 2026-10-28.
**Objective:** let another Go application reuse AD discovery, Kerberos and
protected LDAP queries without constructing the adbind daemon or importing
its host integration, protocol servers, POSIX identity engine or disk cache.

This document owns the proposed library migration. [REFACTORING.md](REFACTORING.md)
continues to own the project-wide backlog and external qualification gates.
Nothing here authorizes live AD tests, joining a host, publishing modules or
changing existing service behavior.

## 1. Recommendation and scope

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
resolver: discover DCs/KDCs, authenticate using an already-provisioned keytab,
perform a bounded LDAP lookup and obtain a user's `mail` attribute. SMTP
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
| [Kerberos providers](pkg/krb5/providers.go), [service](pkg/krb5/service.go) | Package-global providers/default service; the package also includes KDC proxy/listener and provisioning code |
| [LDAP client](pkg/ldapclient/ad_client.go) | Construction reaches global routing and, outside isolated mode, prepares the default Kerberos service; the facade imports query conversion, SID/POSIX mapping, trust and cache functionality |
| [Query executor](pkg/ldapquery/executor.go) | Generic paging shares a package with POSIX-oriented converters and lookup behavior |
| [CLDAP wire code](pkg/ldapclient/cldap_wire.go) | Discovery wire parsing is inside the large LDAP facade and uses LDAP constants plus transport BER validation |
| [Utilities](pkg/netutil/), [logging](pkg/logging/), [stats](pkg/stats/) | Broad utility boundaries and global instrumentation retain dependencies; Windows selections also reach `windowsplatform` |

Useful prior art must survive extraction: role-specific route health and
retirement, bounded DNS fallback, cancellation-aware work sharing, EX CLDAP
validation, protected sessions, keytab selection, leased Kerberos clients,
generation fencing, complete paging and safe error propagation. Extract these
mechanics; do not replace them with a few `net.LookupSRV` and `ldap.Dial` calls.

### Downstream module blocker: the LDAP fork

[go.mod](go.mod) currently replaces `github.com/go-ldap/ldap/v3 v3.4.6` with
`github.com/otuschhoff/ldap/v3 v3.0.0-20260212000640-570560be831a`.
Go does **not** apply a dependency module's `replace` directives in an
importer's main module; see [Go module replacement rules](https://go.dev/ref/mod#go-mod-file-replace).
An external build can therefore select different LDAP code from this checkout.
Whether that causes a build failure or a behavioral difference must be tested;
this design does not claim an external failure was already reproduced.

Before SDK release, inventory the fork changes actually required by supported
flows, then choose one consumer-correct solution:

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

The following paths are **proposed**, not current files:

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
    discovery/                   DNS/SRV, DC roles, route health, site hints
    discovery/netlogon/          bounded unauthenticated CLDAP discovery
    kerberos/                    in-memory credentials, KDC transport, leases
    kerberos/keytab/             principal selection, safe read-only loading
    kerberos/discovery/          optional locator-to-KDC-provider adapter
    ldapclient/                  protected connection and bounded search
    ldapclient/gssapi/           optional Kerberos-to-LDAP authentication adapter
    directory/                   AD metadata and schema-neutral unique reads
    client/                      optional discovery + credentials + query facade
    internal/
      flight/                    existing cancellable shared-work mechanics
      conn/                      operation-owned transport/cancellation helpers
      fileguard/                 minimal read-only file checks, OS-specific files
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
| `ldapclient/gssapi` | `ldapclient`, `kerberos` | Discovery or host integration |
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

Netlogon currently uses the LDAP library for protocol constants. Extract its
small wire vocabulary and BER validator with named, specification-linked
constants and existing wire/fuzz tests; do not retain the full LDAP dependency
just to access constants, or reinterpret the protocol during the move.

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
  zeroization of Go heap copies. Native SSPI remains unavailable unless its
  separate qualification gate is satisfied.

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

Names below describe the intended surface; they are **not callable APIs today**.
Finalize exact types against extraction prototypes and external consumers
before declaring a stable release.

| Capability | Intended surface |
|---|---|
| Discovery only | `discovery.New(Options)`, `Locator.Locate(ctx, Request)`, owned endpoint snapshots and `Close(ctx)` |
| Kerberos only | `kerberos.New(Options)` with an injected KDC provider; `Acquire(ctx)` returns a lease supporting scoped service-ticket/GSSAPI use; no raw client accessor |
| Protected LDAP only | `ldapclient.New(Options)` with explicit endpoint/trust/binder; context-aware bounded searches and `Close(ctx)` |
| Kerberos LDAP bind | `ldapclient/gssapi` implements the small binder seam using a credential owner; no global default service |
| AD reads | `directory` supplies root-DSE/metadata and typed selectors with unique-result semantics, independent of Unix identity conversion |
| Convenient AD client | `client.New(Options)` composes borrowed dependencies; `client.NewKeytab(KeytabOptions)` owns its locator/credentials/connections; both offer `FindUnique(ctx, selector, attributes)` and `Close(ctx)` |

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
`github.com/otuschhoff/adbind/ad/client` and
`github.com/otuschhoff/adbind/ad/directory`, plus the application's standard
library imports. Discovery-only and Kerberos-only consumers use their leaf
packages and do not import the convenience client.

Illustrative call sequence, not a currently buildable example:

```go
ad, err := client.NewKeytab(client.KeytabOptions{
    DNSDomain: "example.test",
    Realm:     "EXAMPLE.TEST",
    Principal: "mailer@EXAMPLE.TEST",
    Keytab:    "/run/credentials/mailer.keytab",
})
// Check err; arrange ad.Close with a separate bounded cleanup context.
entry, err := ad.FindUnique(ctx, directory.UserBySAM("alice"), []string{"mail"})
// Check err; validate exactly one mail value before using it as a recipient.
```

The implemented example must include the omitted error/cleanup handling,
explicit total deadlines and tests. It must not be a mail transport or a
privileged credential provisioner.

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

All phases below are **pending**. Each ends in a reviewable commit containing
tests, directly related documentation and a bounded evidence summary. Do not
implement all phases in one unreviewable file move.

### L0. Freeze contracts and resolve distribution decisions

**Prerequisite:** approval to implement this design.

Inventory exported APIs, selected production/test import graphs on Linux and
Windows, globals, workers, filesystem/network effects and ownership for the
chosen flows. Capture current discovery/bind/lease/query behavior with existing
fixtures. Inventory required LDAP-fork changes and select its downstream-safe
release path. Freeze supported SDK use cases and distinguish package isolation
from stricter module isolation.

**Exit:** agreed public boundary/compatibility inventory, dependency deny lists,
baseline errors/defaults, fork decision and separate-module consumer test
design. No speculative new API or claim that a dependency replacement propagates.

### L1. Establish the SDK boundary and minimal primitives

**Prerequisite:** L0.

Create `ad/go.mod` and the minimal private helpers needed by the first
extraction. Add instance observation seams, ownership rules and graph checks.
Do not import root packages into the SDK. Bootstrap an unpublished SDK with a
visible main-application-only replacement or a controlled development
workspace; record that these are not release evidence.

Update maintained tooling to enumerate both modules explicitly. Include SDK
format/tidy/lint/tests/vet/races and platform selections; root `./pkg/...`,
`./cmd/...`, `./internal/...` does not cover nested modules. Keep root scratch
programs excluded. Share existing linter policy rather than adding suppressions.

**Exit:** independent SDK build, no application imports, unchanged root gate,
and isolated two-owner cancellation/close controls for moved primitives.
Do not move whole utility/logging/platform packages.

### L2. Extract instance-owned discovery

**Prerequisite:** L1.

Separate DNS lookup/cache/tiering and router health from DNS listeners, host
resolver writes, persistence and global domain registries. Move EX Netlogon
wire/transport into its optional discovery package without full LDAP imports.
Provide optional state snapshots through an application adapter, and delegate
legacy DNS/router APIs to the daemon's owned instance.

**Exit:** discovery-only external consumer builds without LDAP, Kerberos,
bbolt or daemon packages; two independent domains/instances have no state
bleed. Preserve SRV/site/fallback, cancellation, IPv4/IPv6, malformed/truncated
Netlogon, retirement and role-health controls. No listener or host write occurs
in the SDK path. Authenticated site refinement stays outside this phase.

### L3. Extract credential and ticket ownership

**Prerequisite:** L2, so the existing discovery adapter can be exercised.

Move safe principal selection, bounded keytab reads, context-bound KDC
transport, ticket/client caches, lease serialization and generation retirement.
Keep provisioning, proxy listeners and default-service globals in root
packages. Add the optional locator adapter; the Kerberos core must not import it.

**Exit:** Kerberos-only consumer obtains a scoped credential/service operation
using private synthetic KDC fixtures without LDAP or daemon dependencies.
Exercise expiry, keytab replacement, capacity, cancellation, release during
use, concurrent owners, failed authentication and bounded/repeated shutdown.
SDK use cannot mutate the daemon's default service; raw keys/clients are absent
from the supported public API.

### L4. Extract protected LDAP and directory reads

**Prerequisite:** L3 and a consumer-correct LDAP dependency from L0.

Separate endpoint/trust/session/paging mechanics from SID/POSIX conversion,
trust enumeration and daemon cache. Add the optional GSSAPI binder and generic
directory unique-read helpers. Reuse extracted helpers; retain existing
transport/confidentiality/cancellation behavior rather than rewriting the wire.
Migrate the corresponding legacy facade paths through adapters.

**Exit:** fixed-endpoint protected LDAP consumer does not import discovery or
Kerberos unless its explicit adapter needs them. Preserve TLS and native trust,
wrong-host/CA/revocation rejection, GSSAPI/seal controls, cancellation without
cross-request close, complete paging, malformed/closed-session errors and
unique-result refusal. Mail reads work for users with no POSIX attributes.
External consumers need no copied LDAP `replace` directive.

### L5. Add the optional AD facade and real consumer examples

**Prerequisite:** L4.

Compose discovery, KDC selection, credentials and protected query owners in
`client`; add owned-keytab and borrowed-owner construction paths. Implement the
recipient-resolution example and separate discovery-only, Kerberos-only,
LDAP-only and combined consumer fixtures. Keep unrelated schema helpers out
of the facade's mandatory imports.

**Exit:** separately compiled consumer modules exercise the section 6 contract,
including not-found/ambiguous/missing-mail/outage cases and cleanup failures.
Run concurrent independent instances and close one while the other succeeds.
Read-only working-directory/private-network tests detect accidental host
writes, listeners and environment/config dependence.

### L6. Complete application adoption and compatibility

**Prerequisite:** L5.

Wire extracted instances from the existing daemon/control-CLI composition
roots. Keep POSIX identities, durable domain/cache refresh, join/host policy,
protocol listeners and Windows service ownership application-side. Inventory
remaining duplicated mechanics and remove only copies replaced by tested SDK
owners. Update developer/project-structure documentation to the actual tree.

**Exit:** supported legacy API controls, persisted/wire compatibility, reload
and failure-lifecycle tests pass. No second discovery registry, credential
cache or competing generation owner exists for the same application scope.
Run the unchanged maintained full gate across root and SDK selections, retaining
historical seeds/repetition counts and package-specific deadlines.

### L7. Prove independent consumption and publishability

**Prerequisite:** L6.

Run module tidy/build/tests with `GOWORK=off` for the SDK and application.
Validate an external consumer without inherited root/vendor replacements.
Use a private file module proxy containing candidate module archives for
offline publication tests; a local SDK `replace` alone is not sufficient.
Remove bootstrap-only replacements before declaring the release consumable.

Add release/version policy, Go documentation, examples, compatibility policy
and CI triggers for the new module. SDK tags use `ad/v0.x.y`; application tags
remain independent. Start pre-v1 until the consumer contracts settle; future
v2 SDK releases require the normal `/v2` import path.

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

## 10. Verification and completion checklist

- [ ] SDK package import allow/deny rules are checked on Linux and Windows,
      distinguishing production from test dependencies; tests are not allowed
      to hide a production root-application dependency.
- [ ] A discovery-only build excludes LDAP/Kerberos; Kerberos core excludes
      LDAP/discovery implementations; base LDAP excludes Kerberos/discovery;
      the convenience client imports only the selected SDK features.
- [ ] SDK manifests exclude application-only Cobra, YAML, bbolt, D-Bus and
      service/install dependencies unless an explicitly separate adapter owns
      them. Module metadata and compiled-closure claims are reported separately.
- [ ] Separate-module consumers run with `GOWORK=off`, including archive/proxy
      consumption without SDK or fork replacements.
- [ ] Constructors/imports have no service/host side effects; per-operation
      work is bounded and owned; two instances remain independent.
- [ ] Failure controls cover routing, credentials, protection, query completion,
      ambiguity, malformed attributes, cancellation and cleanup, not only happy paths.
- [ ] The recipient example needs no POSIX mappings, join, daemon state or
      privileged service and does not treat an outage as a missing recipient.
- [ ] Application compatibility, release packaging and the full maintained
      gate still pass; module enumeration cannot silently drop moved tests.
- [ ] Benchmark cold/one-shot startup, warm queries, failover, allocation,
      credential renewal and shutdown for the extracted use cases. Do not
      inherit performance/SLO claims from the old domain-capacity harness.
- [ ] Go documentation states concurrency, ownership, defaults, errors, secret
      handling, platform support, dependency policy and versioning.

Completion means an external application can consume a published SDK contract,
not merely that the repository builds with local replacements. The migration
does not close the existing lint backlog, 100K full-refresh limitation, native
Windows gaps or authorized live AD/release qualification gates.
