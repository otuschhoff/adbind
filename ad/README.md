# AD SDK

Module: `github.com/otuschhoff/adbind/ad`. Go 1.26.0 or newer is required;
qualification is pinned to Go 1.26.9. The SDK and application use the
[MIT license](LICENSE). Dependency licenses still apply independently.

## Choose a leaf

| Package | Contract |
|---|---|
| [discovery](discovery) | Explicit DNS/DC/KDC discovery, bounded health and instance ownership |
| [discovery/netlogon](discovery/netlogon) | Optional unauthenticated CLDAP site hints, not authorization |
| [kerberos](kerberos) | Provisioned keytab credentials and scoped leases; no LDAP/discovery dependency |
| [kerberos/keytab](kerberos/keytab) | Read-only principal inspection and selection |
| [kerberos/discovery](kerberos/discovery) | Optional locator-to-KDC-provider adapter |
| [ldapclient](ldapclient) | Fixed-endpoint protected LDAP with explicit trust; no Kerberos/discovery dependency |
| [ldapclient/gssapi](ldapclient/gssapi) | Optional borrowed Kerberos binder |
| [directory](directory) | Schema-neutral unique/mail reads; no POSIX mapping |
| [client](client) | Optional composed discovery/credential/directory owner |
| [observe](observe) | Instance hooks and redacted operation outcomes |

Importing a leaf selects its Go package closure, not the daemon. A single SDK
manifest still requires modules used by other SDK features. Downstream `go mod
tidy` may additionally select dependency-test modules, including YAML; that is
not a production import or a requirement added to the SDK's own manifest.
The archived discovery-only compiled closure excludes LDAP, Kerberos and BER;
the SDK manifest excludes application CLI, persistence, D-Bus and host-service
dependencies. Stronger feature-module isolation is an optional later decision.

The [AD-aware DNS design](../GO_LIBRARY_DESIGN.md#ad-aware-dns-track) defines a
future cache-free public query engine and facade: all-name queries through
qualified recursive AD DNS servers, on-demand refresh, and host/SRV lookups.
Only design phase D0 is complete. The proposed `ad/dns` and `ad/dns/ad` packages
are **not available APIs**; current discovery is not an automatically adapting
general DNS client, and its owned DNS resolver includes an answer cache.

The `internal/` packages are not importer APIs. `compat/` bridges exist for
the sibling application, not as a stable general-purpose consumer surface.

## Ownership and operations

Constructors validate explicit options without opening sockets, reading machine
credentials or starting workers. Trust/keytab inspection is separate explicit
I/O. There is no environment-driven domain/keytab configuration, hidden `init`,
daemon startup, listener, host-write or credential-provisioning API.

Owners must not be copied. Concurrent operations share bounded, instance-owned
work/cache state. Request cancellation does not close sibling owners. Close
stops admission, cancels and joins owned work; an expired cleanup deadline
reports incomplete drain and a later Close may finish it. Borrowed resolvers,
credential owners, binders and dialers remain caller-owned. Release leases
before closing their owner and use an independent cleanup context rather than
an expired operation context.

Kerberos leases expose service metadata and scoped security operations, not
long-term keys, raw credential clients or session keys. Provision and protect
keytabs outside the SDK. File replacement retires the prior credential
generation without destroying outstanding leases. Diagnostics never contain
passwords, keytab bytes, tickets or wire-token payloads.

Reads are bounded by context and configured entry/byte/page capacities; default
total work budgets are five seconds. Partial pages/ranges, protection failure
and cancellation are errors, not successful subsets or missing recipients.
The composed client does not replay failed reads; verified authenticated RootDSE
is required when BaseDN is omitted. Use `errors.Is` with package sentinel errors
for missing/ambiguous entries or attributes, closed/capacity/protection outcomes.
Neither discovery nor a `mail` attribute authorizes mail relaying.

See the runnable [admail example](examples/admail) and the
[independent consumers](../integration/library-consumers). The example resolves
one recipient; it does not implement SMTP delivery or sendmail compatibility.

## Versioning and compatibility

The SDK starts pre-v1: tags are `ad/v0.x.y`, while root application tags remain
`v...`. Candidate qualification currently uses synthetic `v0.1.0-rc.1`, not a
published tag. A future v2 SDK requires `/v2` in the module/import path.
Do not infer SDK versions or compatibility from application tags.

Public leaf contracts cover documented ownership, errors, dependency boundaries
and limits as well as signatures. Breaking changes require explicit migration
notes, consumer/regression controls, and a pre-v1 minor-version increment;
compatible fixes use patch increments. No silent new environment defaults,
credential exports, insecure fallback or host side effects are compatible.
Private and application-only compatibility bridges are not independently
versioned SDK guarantees. Adding public option fields can break external unkeyed
struct literals; use keyed literals.

Linux native and Windows selected-package builds are qualified separately.
Offline Windows cross-builds do not establish native trust-store, SSPI, live AD
or service-install behavior. Keep cleanup/cancellation and configuration errors
explicit. No performance/SLO claim transfers automatically from the daemon.

## Offline candidate archives and release checklist

From the repository root:

```sh
make sdk-archive-prerequisites   # explicit network dependency preparation
GOPROXY=off make check          # unchanged maintained application + SDK gates
make sdk-archive-check          # replacement-free private file-proxy qualification
```

The archive gate uses tracked/new nonignored SDK sources and approved license,
ordinary downstream `require`, `GOWORK=off`, empty per-consumer module caches and
a private file proxy containing exact prerequisite/candidate archives.
Application candidates require the SDK's candidate version and contain **no
replace** directive. The approved checkout-only `replace ... => ./ad` remains
for development until an actual SDK version is published. No fork replacement,
copied consumer sum file, workspace or sibling source checkout is accepted in
archive consumers. Module archives use deterministic synthetic timestamps;
they are evidence of source-bound consumability, not Go-proxy publication.

To retain the qualified proxy, set `ADBIND_LIBRARY_ARCHIVE_OUTPUT` to a new
absolute directory before `make sdk-archive-check`. Existing output is rejected.
It contains candidate `.mod`, `.info`, `.zip` files and upstream prerequisites;
never upload this directory indiscriminately. Failed qualification does not
export a success-shaped candidate directory. Local `GOSUMDB=off` is restricted
to this synthetic private proxy; real public consumers use normal checksum
verification. The gate verifies module integrity and rejects a deliberately
modified extraction and an illegal `internal` import.

Before an authorized public release:

1. Require a clean reviewed commit, matching SDK/application candidate manifests,
   complete offline gates and consumer/compatibility receipts.
2. Review SDK and transitive dependency licensing, checksum provenance and
   security/release requirements; inspect archives for secrets and correct
   nested-module boundaries. Historical `test/` artifacts are a separate module,
   avoiding case-colliding trace files in the application archive.
3. Approve the exact SDK version and changelog/migration notes. SDK-tag CI
   qualifies candidates only: it does not create tags, upload artifacts or publish.
4. With explicit owner approval, publish/tag the SDK first. Verify ordinary
   public-proxy/checksum consumption of that exact immutable tag, then replace
   the root development requirement/replacement with the approved SDK version
   and qualify the independently versioned application.

Current archive gates neither perform those publication steps nor claim a
released SDK, native Windows/live AD qualification or stricter feature modules.
