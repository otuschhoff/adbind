# Importable AD SDK and application separation

**Status:** L0-L7 complete within their offline qualification scope, including
replacement-free candidate archive consumption and release-readiness contracts.
No SDK version has been published; public release requires explicit approval.
**Source examined:** `8cb881ebb71555e8111aac325906393ed235ccef`, 2026-10-28.
**L0 baseline:** `b6361f3b0d93fe6fa9b19e20b35fb09c22512ce4`, 2026-10-28.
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
    ldapclient/                  protected connection and bounded search
    ldapclient/gssapi/           optional Kerberos-to-LDAP authentication adapter
    directory/                   AD metadata and schema-neutral unique reads
    client/                      optional discovery + credentials + query facade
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

Discovery, Kerberos, protected LDAP/directory and combined facade surfaces below
are implemented by L2-L5. None is a published stable API. Finalize
release contracts against external consumers before declaring stability.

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

API sketch using the implemented constructors; the runnable
[admail example](ad/examples/admail/main.go) includes all error checks,
mailbox validation and independent bounded cleanup:

```go
trust, err := client.NewTrust(client.TrustPolicy{
    CAFile: "/etc/mailer/ad-ca.pem",
})
// Check err; explicit trust loading performs I/O.
ad, err := client.NewKeytab(client.KeytabOptions{
    Discovery: client.DiscoveryOptions{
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
| Kerberos default/provider/cache constructors | Global provider/default service state; memory cache immediately starts a one-second pruning worker and creation flights; `ClientCache.Close(ctx)` owns joining |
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
| `ad/discovery` | Kerberos implementations (both gokrb5 module paths), LDAP implementations (canonical and fork), `ad/ldapclient`, `ad/directory`, `ad/client`, its Netlogon adapter |
| `ad/discovery/netlogon` | Full LDAP and Kerberos modules; use bounded wire helpers, not LDAP facade imports |
| `ad/kerberos` and keytab leaf | LDAP, directory/client, discovery implementation and discovery adapter |
| `ad/ldapclient` | Kerberos, discovery implementations, directory/client and its GSSAPI adapter |
| `ad/directory` | POSIX/domain engine, Kerberos/discovery implementations and convenience client |
| Optional adapters / `ad/client` | Application packages; only explicitly composed SDK dependencies are allowed, and parent leaves must not import their adapters |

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

**Implementation:** [ldapclient](ad/ldapclient/client.go) is a no-I/O constructor
for one lazy, serialized, fixed-endpoint session. Explicit `NewTrust` or
`NewTrustFromPEM` takes the trust snapshot; default protection is verified
LDAPS/StartTLS, with optional borrowed
[GSSAPI credentials](ad/ldapclient/gssapi/binder.go). Plain LDAP needs neither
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

**Implementation:** [client](ad/client/client.go) composes the existing locator,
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

It requests only `mail`, validates one printable-ASCII bare mailbox of at most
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
the exact source tree. Four independent consumers start with ordinary SDK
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
dependency-test metadata. Qualification uses only a private file proxy; it
cannot fall back to public network lookup or a sibling checkout.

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
