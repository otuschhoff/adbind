# AD SDK

Module: `github.com/otuschhoff/adbind/ad`. Go 1.26.0 or newer is required;
current-source qualification is pinned to Go 1.26.12. The SDK and application use the
[MIT license](LICENSE). Dependency licenses still apply independently.

Release: **v0.62.2**, tagged **ad/v0.62.2**. Consumers can pin:

```go
require github.com/otuschhoff/adbind/ad v0.62.2
```

See the shared [changelog](../CHANGELOG.md) for changes and migration guidance.
Repository access remains private; a version tag does not grant download access.

Build published v0.9.0 with `GOTOOLCHAIN=go1.26.11` or newer to avoid
[GO-2026-6859](https://pkg.go.dev/vuln/GO-2026-6859). Its immutable tag retains
the original Go 1.26.10 toolchain directive and qualification record.

## Choose a leaf

| Package | Contract |
|---|---|
| [adclient](adclient) | Combined AD application client: shared AD DNS, discovery, credentials, protected reads and explicitly enabled pinned broker mutations |
| [adcli](adcli) | Opt-in, flag-library-agnostic CLI glue for Kerberos credential selection/fallback (`CredentialConfig`), `adclient.ADOptions` wiring (`ClientConfig`), and actionable DNS failure summaries (`SummarizeDNSFailure`) |
| [addns](addns) | AD-aware DNS client: qualified AD servers and cache-free all-name queries; no LDAP/Kerberos |
| [dns](dns) | Generic DNS client: explicit servers, cache-free typed queries; no AD discovery |
| [ldap](ldap) | Fixed-endpoint protected LDAP with explicit trust, bounded reads and opt-in mutations; no Kerberos/discovery dependency |
| [directory](directory) | Validated SAM/principal selectors, schema-neutral unique reads, ranged multivalued retrieval, typed RootDSE, domain metadata, DC inventory, ADCS Enrollment Services, and Users/Groups metadata, and canonical mail; no POSIX mapping |
| [schema](schema) | Exact RootDSE, account, matching-rule, and ADCS PKI attribute names for callers that build or interpret their own LDAP searches; no read policy |
| [syntax](syntax) | Pure Go AD attribute syntax codecs: Windows FILETIME, GeneralizedTime, negative 100ns durations, objectGUID, bitmask flag decoders, and UTF-16LE `unicodePwd` encoding |
| [dnsrecord](dnsrecord) | Pure Go `[MS-DNSP]` `dnsRecord` binary encoder/decoder (A, AAAA, CNAME, PTR, SRV, TXT, MX, NS, SOA, tombstones) |
| [secdesc](secdesc) | Pure Go `[MS-DTYP]` self-relative `nTSecurityDescriptor` binary encoder/decoder, SID/GUID parsers, access-mask formatting, and canonical DACL sorting |
| [gpo](gpo) | Active Directory Group Policy Object (`groupPolicyContainer`) listing, linking, SYSVOL fetching/parsing (`GPT.INI`, `[MS-GPREG]` `Registry.pol` read/write, `GptTmpl.inf`, `scripts.ini`, `fdeploy.ini`, GPP XML), and LDAP/SYSVOL mutations |
| [dfs](dfs) | Active Directory Distributed File System (`Dfs-Configuration`) namespace/link listing, `[MS-DFSNM]` `msDFS-TargetListv2` XML binary decode/encode, UNC path helpers, and link mutations |
| [adtest](adtest) | In-process fake LDAP/LDAPS DC test server, synthetic `Binder`, and `Authenticator` with zero `go-ldap`/`asn1-ber` types in its public API |
| [adtls](adtls) | Hardened X.509 client-certificate and strict CA bundle loading, server trust policy (`RootsSystem`/`RootsAppend`/`RootsReplace`, CA SHA-256/SPKI allow/deny selectors, expiry grace), and TLS handshake evidence; pure stdlib leaf |
| [kerberos](kerberos) | Password, keytab, PKINIT (RFC 4556 / `[MS-PKCA]`), borrowed FILE ccache or Windows SSPI credentials and scoped leases; no LDAP/discovery dependency |
| [discovery](discovery) | Explicit DNS/DC/KDC discovery, bounded health and instance ownership |
| [readrace](readrace) | Dependency-light bounded immediate/hedged read scheduler; authorization and protocol/result policy remain caller-owned |
| [discovery/addns](discovery/addns) | Borrowed AD DNS-to-discovery adapter; bounded memory reuse in `NewCached` and `adclient.NewAD`; `New` stays cache-free |
| [discovery/netlogon](discovery/netlogon) | Optional unauthenticated CLDAP site hints, not authorization |
| [kerberos/keytab](kerberos/keytab) | Read-only principal inspection and selection |
| [kerberos/prompt](kerberos/prompt) | Opt-in interactive controlling-terminal (`/dev/tty` on Linux/macOS, `CONIN$`/`CONOUT$` on Windows) Kerberos password prompt leaf with injectable `Terminal` (no credential storage or network I/O) |
| [hostinfo](hostinfo) | Opt-in cross-platform host FQDN and AD DNS domain discovery leaf (`os.Hostname` + `/etc/resolv.conf` on Linux/macOS, `GetComputerNameExW` on Windows; no network I/O or implicit host integration) |
| [kerberos/gssapi](kerberos/gssapi) | LDAP SASL initiator when the caller already owns a service ticket and session key |
| [kerberos/discovery](kerberos/discovery) | Optional locator-to-KDC-provider adapter |
| [ldap/gssapi](ldap/gssapi) | Optional borrowed Kerberos binder |
| [observe](observe) | Instance hooks and redacted operation outcomes |

SYSVOL walks cap files, directory entries, depth, and total bytes; truncation is
reported in `SYSVOLDetails`. Stores can implement `BoundedDirectoryReader` to
avoid materializing large directories. GPP XML is limited to 4 MiB, 16,384
elements, and 65,536 attributes per file. Use `ParseRegistryPOLStrict` to report
malformed records.
GPO SMB clients share the `WithConcurrency` limit across fetches and admit at
most 64 distinct in-flight fetches; excess requests return `ErrSYSVOLCapacity`.

Every import starts with `github.com/otuschhoff/adbind/ad/`:

```go
import "github.com/otuschhoff/adbind/ad/adclient" // combined AD application client
import "github.com/otuschhoff/adbind/ad/addns"    // AD-aware DNS only
import "github.com/otuschhoff/adbind/ad/dns"      // generic DNS only
```

Use `adclient.NewAD` for an application needing DNS, tickets and LDAP together;
use `addns.New` for just AD-aware DNS. `dns.New` does not discover AD servers.
These are package names within one SDK module, not separate feature modules.
Optional adapters stay beneath the feature they extend.

When using both protected LDAP and LDAP request types, use distinct aliases:

```go
import (
    adldap "github.com/otuschhoff/adbind/ad/ldap"
    ldapwire "github.com/otuschhoff/ldap/v3"
)
```

`adldap.New` owns protected transport/search operations; `ldapwire.NewSearchRequest`
constructs request/filter/scope/control values. The third-party package is not
the SDK client. The DNS-to-discovery adapter may be imported as `dnsdiscovery`
from `github.com/otuschhoff/adbind/ad/discovery/addns` when composing leaves
manually; the combined client wires it without an extra application import.

Use `adldap.SocketDialer` only when your application owns an LDAP session and
needs to supply its own TCP dialer or physical-peer check. It verifies TLS or
completes the selected SASL bind before handing off `*ldapwire.Conn`. Close
that connection to release the session; the returned TCP socket is for peer
provenance and I/O control, not LDAP traffic. Select `TLSProxy` for bounded
proxy responses or `TLSAdministrative` when the caller also needs Add and
Modify responses. This boundary does not provide the SDK client's mutation
tracking or operation policy.

### Breaking import migration (before the first SDK tag)

The public paths were deliberately migrated, not retained as deprecated aliases:

| Retired import suffix | Current suffix | Package name |
|---|---|---|
| `client` | `adclient` | `adclient` |
| `dns/ad` | `addns` | `addns` |
| `ldapclient` / `ldapclient/gssapi` | `ldap` / `ldap/gssapi` | `ldap` / `gssapi` |
| `discovery/dnsad` | `discovery/addns` | `addns` (suggested alias `dnsdiscovery`) |

Update both import strings and qualifiers (`client.NewAD` becomes
`adclient.NewAD`; the formerly default DNS package name `ad` becomes `addns`).
Retired paths no longer build. API behavior, types, constructors, ownership,
limits and protection policies otherwise remain unchanged. The module path
and local development `replace` target remain `github.com/otuschhoff/adbind/ad`
and the SDK directory. This migration is included in the first SDK tag,
`ad/v0.3.0`; there are no deprecated aliases for the old import paths.

Importing a leaf selects its Go package closure, not the daemon. A single SDK
manifest still requires modules used by other SDK features. Downstream `go mod
tidy` may additionally select dependency-test modules, including YAML; that is
not a production import or a requirement added to the SDK's own manifest.
The archived discovery-only compiled closure excludes LDAP, Kerberos and BER;
the SDK manifest excludes application CLI, persistence, D-Bus and host-service
dependencies. Stronger feature-module isolation is an optional later decision.

The [AD-aware DNS design](../GO_LIBRARY_DESIGN.md#ad-aware-dns-track) separates
the explicit-server DNS core from the implemented AD-aware facade.
`ad/dns` has typed IN queries (A/AAAA/SRV/MX/TXT/NS/SOA/PTR/CNAME), complete
host/SRV convenience lookups, atomic server replacement and independent Close.
It does not discover AD servers, read OS resolver configuration or independently
retain positive/negative answers; direct public operations use fresh wire work.
Only the composed discovery adapter supplies private question-cache access;
the core's compiled closure still excludes the answer store.
The `ad/addns` facade is implemented and qualified in D3's offline
private-fixture, source-bootstrap scope and composes the
qualified private D2 topology owner. D4's compatible adoption is qualified in
offline compatibility scope: current discovery and application caches share bounded
dispatch/IN-owner answer selection with the public core. Cache TTLs, coalescing,
persistence and invalidation remain compatibility policy; its first-negative,
partial-host-family and nonrecursive-data acceptance are not silently switched
to the new public contract. Application topology remains authoritative, without
a competing facade owner. See the
[D4 decisions and controls](../GO_LIBRARY_DESIGN.md#d1-d5-implementation-phases-and-acceptance).

DNS core limits default to a five-second total lookup, two-second attempt,
32 admitted operations, four workers per question and 16 active owner attempts.
Servers must be nonempty numeric `netip.AddrPort` endpoints. Zero optional limits
select bounded defaults; invalid limits fail explicitly. A/AAAA and alias work
share one lookup deadline, pool and eight-step alias budget. TCP fallback stays
inside the same attempt. Query root `.` and service-label underscores are valid;
there is no short-name expansion, implicit address sorting or external fallback.

A provisional negative cannot beat a valid positive. `errors.Is(ErrNotFound)`
and `errors.Is(ErrNoData)` establish only consistent SOA-backed negatives from
the selected plan, not a partial/mixed failure; `ErrUnavailable` retains bounded
causes without falsely matching absence. Typed CNAME-only replies are valid
Query results, not complete address results. Host lookup accepts validated
addresses from either family when the other returns malformed responses
(including empty replies without SOA proof), SERVFAIL, attempt timeout, transport
failure, NODATA and even contradictory NXDOMAIN evidence. DNS validation is not
relaxed; failed-family evidence remains in `Metadata.Issues` and per-question
observations, not the successful host operation's error. A failure in the first
family does not prevent trying the second against the same resolver, and
working endpoints remain usable for subsequent DC/KDC queries. Existing
backoff from other operations is still enforced. No usable addresses means
failure; mixed negative/failure evidence is not definitive absence.
Cancellation/total deadline, closure, retired contributors, namespace policy
and resource limits still reject the whole result; conflicting successful
canonical names remain inconsistent. SRV preserves advertised fields and does
not resolve targets.
`Metadata.Answers` records contributing question endpoints, including proven
negative family evidence; `Issues` distinguishes provisional negative evidence
from transport failures; `partial_family` issues retain aggregate family errors
including alias-processing failures. Messages, records, metadata and snapshots are copied
per operation, not shared with an answer cache.

### Per-phase DNS host policies

`dns.Options.HostPolicies` configures independent value-copied `HostPolicy`
settings for `Application`, `Discovery`, `Bootstrap`, `Qualification`,
`Recursion` and `Diagnostic`, using the existing DNS observation purposes.
All zero values preserve liberal partial success with **IPv4 first**.
Set these options directly on `dns.New`, or through `addns.Options.DNS` /
`adclient.ADOptions.DNS.DNS` for the shared AD composition:

```go
policies := dns.HostPolicies{
    Bootstrap: dns.HostPolicy{}, // liberal; prefer IPv4
    Discovery: dns.HostPolicy{
        OnMalformed: dns.RejectPartial,
        OnTimeout:   dns.AllowPartial,
        Preference:  dns.PreferIPv6,
    },
    Application: dns.HostPolicy{
        OnFailure:   dns.RejectPartial,
        OnTimeout:   dns.RejectPartial,
        OnMalformed: dns.RejectPartial,
        OnNXDOMAIN:  dns.RejectPartial,
    },
}
options := dns.Options{Servers: servers, HostPolicies: policies}
```

`OnFailure` covers service failures such as SERVFAIL/REFUSED and transport
errors. `OnTimeout` covers **family attempt** timeouts; `OnMalformed` covers
malformed responses and inconsistent family/alias data; `OnNXDOMAIN` controls
contradictory name-absence evidence. Each accepts `AllowPartial` (the default)
or `RejectPartial`. Categories are independent: mixed endpoint failures reject
partial success if any actual failure's category rejects it. Provisional
negative evidence is not an extra service failure. Valid NODATA always allows
the other family; definitive host absence still requires consistent negatives
from both. Rejecting contradictory NXDOMAIN returns inconsistency, not false
definitive absence.

`Preference` accepts `PreferIPv4` (default) or `PreferIPv6`. It determines both
the first family queried and address order, without excluding the other family
or changing order within a family. Both lookups still share the alias budget
and total deadline. Preference survives the discovery adapter and its optional
question cache. Bootstrap preference also orders candidate addresses before
bounded DNS-server qualification. Recursion and diagnostic preference selects
the corresponding probe's A/AAAA question.

AD bootstrap and discovery set their purposes internally. Direct operations
default to Application; `dns.WithPurpose(ctx, dns.PurposeDiscovery)` explicitly
selects a purpose for direct DNS/facade work. Unknown purposes or policy enum
values fail with `ErrInvalidOptions` rather than silently selecting a fallback.
Policies are routing choices, not authorization or authentication evidence.

Failure handling governs **host-family partial results only**. Raw `Query`,
SRV results, namespace SOA qualification and recursive-capability proofs are
never made successful without valid evidence. Qualification remains strict
even with liberal policies. No setting permits malformed records, overrides
namespace scope, bypasses cancellation/closure/topology or resource guards, or
extends the total operation deadline. Timeout durations remain controlled by
the existing `Timeout`, `AttemptTimeout` and caller deadline options.

`SetServers` retains tokens/health for unchanged endpoints and retires removed
ones; reintroduction gets a new identity. A retired contributor cannot publish
late data or absence, and operations are not transparently replayed. Actual
service failures temporarily back off from one to 30 seconds; valid negatives,
capacity refusals and loser/caller cancellation do not penalize health. Queries
resume on demand after backoff; there is no idle probe worker. Attempt observation
hooks must not synchronously join the observing owner's Close. Use the
[no-I/O constructor example](dns/example_test.go) and
[independent private DNS consumer](../integration/library-consumers/dns).

D1 is qualified with the unchanged full root/SDK gate, repeated public DNS race
tests and a source-isolated private consumer. Its Linux/Windows compiled closure
excludes discovery, LDAP, Kerberos and answer-cache wrappers. This does not
claim DNS-only module metadata or native Windows execution. D5 separately
qualifies replacement-free core/facade archive consumers; see the
[phase evidence and limits](../GO_LIBRARY_DESIGN.md#d1-d5-implementation-phases-and-acceptance).

The private D2 topology owner remains an `internal` implementation, not an
importer surface. Use `addns`, not its private packages.

For AD-aware DNS, construct `addns.New(addns.Options{Domain: "ad.example",
Bootstrap: endpoints, RecursionProbeZone: "external.example"})`, importing
`github.com/otuschhoff/adbind/ad/addns` as `addns`. Bootstrap endpoints are
numeric and control-plane only.
Omit Bootstrap to read OS-configured DNS servers lazily and again on topology
refresh (`/etc/resolv.conf` on Unix, active adapters on Windows). Local resolver
stubs and scoped IPv6 endpoints are permitted bootstrap hints. Read/parse errors
are retained in topology diagnostics; discovery errors are returned if no enabled
method supplies usable hints. `BootstrapMethods` is an ordered allowlist:
nil prefers `BootstrapExplicit` then `BootstrapOS`; empty disables bootstrap;
`[]addns.BootstrapMethod{addns.BootstrapOS, addns.BootstrapExplicit}` reverses
preference, while listing only one disables the other. Selection errors may
fall back to the next enabled hint source, not to public DNS or unqualified
data servers. Reachable AD discovery/qualification is still required after
selecting hints. Every discovered AD data server must pass membership/address
checks and the selected qualification policy (namespace plus recursion by default).
DNS supplies the core's limits/dial/hooks; DNS.Servers must be empty.
Optional facade limits bound raw candidates,
addresses and probe workers; refresh cadence/spacing/stale bounds have the
[approved defaults](../GO_LIBRARY_DESIGN.md#bounded-defaults-observability-and-ownership).

Query/LookupHost/LookupSRV return the core's copied result types and proven
absence semantics. All names and alias targets use a pinned qualified AD pool.
By default, external data needs RA (AA is allowed for another hosted zone); AD-zone
authoritative data is valid without RA. The external random qualification probe
requires non-AA recursive evidence. No OS search expansion, bootstrap data
fallback, coalescing or answer cache is used. Results expose pinned topology
generations and nonfatal topology issues, rather than hiding failed renewal.

### DNS qualification policy

`addns.Options.QualificationPolicy` is a typed, construction-time choice,
also available through `adclient.ADOptions.DNS`:

| Policy | Candidate proof | Admitted data scope |
|---|---|---|
| Zero value or `addns.QualificationNamespaceAndRecursion` | AD-domain SOA plus random external recursion probe | All names through the qualified pool; existing recursion checks apply |
| `addns.QualificationNamespaceOnly` | AD-domain SOA only; no random name generation or external probe | Configured domain and its subdomains, including every required CNAME target |
| `addns.QualificationOptimistic` | AD-domain SOA only; no advance recursion probe | Actual internal/external questions and required CNAME targets through the qualified pool |

Unknown values fail construction with `ErrInvalidOptions`. Default behavior
is unchanged: an explicit valid external `RecursionProbeZone` is required.
Namespace-only does not require that zone; if supplied, it must still be a
valid external zone, but it is never probed. Optimistic mode also permits an
omitted zone unless explicit diagnostics are enabled (see below).
Every candidate must still prove
the exact AD namespace with IN-class SOA evidence; reachability or discovery
membership alone is not qualification. SOA evidence is not cryptographic AD
identity or DNSSEC authentication.

```go
dnsOptions := addns.Options{
    Domain: "corp.example.test",
    Bootstrap: endpoints,
    QualificationPolicy: addns.QualificationNamespaceOnly,
    // No RecursionProbeZone needed.
}
owner, err := adclient.NewAD(adclient.ADOptions{
    DNS: dnsOptions, Credentials: credentialOptions, Trust: trust,
    DNSSummary: onDNSSummary,
})
```

In namespace-only mode, authoritative in-domain answers do not need RA.
Responses with neither AA nor RA are still rejected, as are malformed,
inconsistent, incomplete, unbounded and unproven-negative responses. Queries,
host families and inline/wire CNAME chains use the same qualified pool,
limits, deadlines and topology tokens. There is no bootstrap-as-data fallback,
ambient resolver, automatic policy escalation or broadening retry. Direct DNS
APIs remain cache-free; composed discovery reuse is described below.

Out-of-domain `Query`, `LookupHost` and `LookupSRV` calls fail with
`errors.Is(err, addns.ErrNamespaceScope)` **before topology/data dispatch**.
Every CNAME target is checked even when an entire alias chain and its terminal
positive or negative evidence arrive inline, or the caller uses raw `Query`
(including `TypeCNAME`). An external required target fails explicitly; no
external question is sent and no partial data or false absence is returned.
Other advertised record targets (such as SRV/MX/NS/PTR names) remain metadata,
not automatic resolutions or guarantees of resolvability. Resolving an
external advertised target separately fails under the same policy.

Scope comparisons normalize case/trailing dots and require a DNS label
boundary: the domain itself, `mailgw.corp.example.test`, and
`nested.mailgw.corp.example.test` match `corp.example.test`; neither
`evilcorp.example.test` nor `mailgw.corp.example.test.attacker.test` matches.
The SDK does not inspect SMTP relay names or select this policy automatically.
Applications such as ztmail can make that decision before constructing their
CLI-owned client. Libraries borrowing a shared AD client must respect its
immutable policy, not mutate it or silently substitute another resolver.
Cross-domain aliases or targets require a separately constructed owner with an
appropriate policy.

Bootstrap discovery remains control-plane work through configured numeric/OS
hints; out-of-bailiwick discovery targets may require those hints to resolve
them. Such answers never become data answers or bypass candidate qualification.
Refresh, endpoint retirement, on-demand scheduling and resource/cleanup rules
are unchanged. Summary observations retain `qualification` events with actual
SOA attempts; namespace-only emits **no** `recursion_probe` event or fabricated
attempt. Rejected initial questions report a failed zero-attempt summary.
Existing default summaries and name-free hooks are unchanged.

### Optimistic resolution and explicit failure diagnostics

These APIs are available starting with the `ad/v0.4.2` tag.

Select `addns.QualificationOptimistic` to attempt the actual required names
first, including external questions and CNAME targets, through namespace-proven
AD servers. This does not prequalify recursion. Valid authoritative responses
are accepted without RA for internal **and external** questions; nonauthoritative
responses still require RA. Alias consistency/loop/step checks, complete
A/AAAA aggregation, relevant SOA-backed negative proof, response codes, bounded
wire validation and topology publication checks remain enforced. The SDK
does not guess SMTP policy, substitute bootstrap data, use an ambient data
resolver, expand the pool or resend failed application queries. Direct DNS
APIs remain cache-free; composed discovery may reuse validated dependencies.

Neither construction, successful qualification, refresh nor normal resolution
generates a synthetic recursion probe in optimistic mode. Diagnostics are a
**separate, explicit post-failure API**, not automatic child-question heuristics:

```go
dnsOptions := addns.Options{
    Domain: "corp.example.test",
    Bootstrap: endpoints,
    QualificationPolicy: addns.QualificationOptimistic,
}
if diagnosticMode { // e.g. a CLI-owned --test client, not normal sends
    dnsOptions.RecursionProbeZone = "probe.external.example.test"
    dnsOptions.Diagnostics = addns.DiagnosticOptions{
        Enabled: true,
        Observe: func(report addns.DiagnosticResult) {
            logger.Info("DNS supplementary diagnostic",
                "lookup_id", report.LookupID,
                "original_question_id", report.Original.QuestionID,
                "probe_question_id", report.QuestionID,
                "failure", report.Failure, "original", report.Original,
                "ran", report.Ran, "skip", report.Skip,
                "outcome", report.Outcome, "probe_failure", report.ProbeFailure,
                "server", report.Server, "peer", report.Address,
                "transport", report.Transport, "duration", report.Duration,
                "attempts", report.Attempts)
        },
    }
}
owner, err := adclient.NewAD(adclient.ADOptions{
    DNS: dnsOptions, Credentials: credentialOptions, Trust: trust,
    DNSSummary: onDNSSummary,
})
```

After checking construction errors, use the borrowed DNS facade:

```go
func resolve(ctx context.Context, resolver *addns.Client, host string, diagnose bool) (dns.HostResult, error) {
    result, err := resolver.LookupHost(ctx, host)
    if err != nil {
        if diagnose {
            resolver.Diagnose(ctx, err) // returns a report and calls configured Observe
        }
        return dns.HostResult{}, err // always preserve the original error
    }
    return result, nil
}
```

The option is available through `ADOptions.DNS.Diagnostics`; no custom dialer
or parent diagnostic hook is required. `owner.DNS()` remains borrowed: do not
close it or mutate an application owner's settings. If disabled, the API reports
`DiagnosticDisabled` with no probes, and errors retain their prior shape.
Enabling only summary observations does not enable diagnostics. Diagnostics
may also be configured with the default policy, but cannot bypass
namespace-only confinement.

**Supported trigger rules.** Only explicitly calling `Diagnose(ctx, lookupErr)`
can launch a probe. With diagnostics enabled, a failed whole data lookup
returns a `*addns.ResolutionError` wrapping its original error unchanged:
`Error()` and `errors.Is/As` preserve that error. `Details()` returns an owned,
bounded `ResolutionFailure` snapshot with process-local `LookupID` and
payload-free per-endpoint evidence. Call `Diagnose` on the same client with
that error and the same caller context. Arbitrary errors, forged/foreign
receipts or successful lookups cannot authorize probes.

An eligible receipt must contain an actually attempted **external** question
that itself failed: REFUSED, SERVFAIL, unusable/malformed response, transport
failure or attempt timeout. The external requirement may arise from a CNAME
target. Endpoint selection uses the first eligible failed endpoint in the
original plan order; it does not refresh or elect a different pool. One probe
does not diagnose every server or every cause.

Successful questions and provisional racing losers of a successful question
cannot trigger work. Internal-only failures, expected A/AAAA family negatives,
valid whole-lookup NXDOMAIN/NODATA, local validation/inconsistent-result errors,
namespace refusals, admission/capacity failures, closure, topology changes and
caller cancellation skip. A failure during bootstrap/qualification has no data
receipt and skips. Final semantic errors without eligible failed external wire
evidence also skip; this API deliberately does not infer a cause from unrelated
successful questions. Check `Skip` and `Failure` rather than guessing from text.

**Bounds and timing.** `Timeout` defaults to 500ms, supports 1ms through 2s and
covers attempt-budget wait plus the direct probe. It is also clamped to the
failed lookup's original total deadline and the diagnostic caller's remaining
deadline. Original caller cancellation remains binding even if a fresh context
is passed. An expired operation is not extended; nothing is detached.
One receipt is single-use, including busy/capacity skips after consumption.
At most one diagnostic runs per owner, to one still-qualified endpoint, with
one UDP dial and optional TCP fallback (maximum two dials), no retries.
Owner-wide cooldown is stronger than per-endpoint coalescing:
`MinInterval` defaults to 5s, supports 1s through 1h, and busy/cooling callers
return `DiagnosticThrottled` immediately instead of creating more probes.
These are diagnostic rate limits, not DNS answer caching.

Diagnostic operations share normal owner admission, attempt capacity and
Close cancellation/drain. Endpoint tokens are validated before dispatch and
again after the response. A retired endpoint skips before dispatch; retirement
during a probe reports `Ran=true` with `Skip=DiagnosticRetired`, marking the
observed response stale. Diagnostics do not update health/backoff, qualify or
promote servers, request refresh, alter the answer or replay the lookup.

**Observations and privacy.** `DiagnosticResult` distinguishes original failure
classification and endpoint/peer/transport from the probe's outcome, response
code, timing and actual attempt counts. `HasResponse` distinguishes no reply
from RCodeSuccess. `LookupID` and `Original.QuestionID` correlate with failed
question summaries; `QuestionID` identifies the probe summary. `Observe` is
called exactly once for each explicit API call, including skipped calls.
Skipped pre-data errors may have no lookup ID or endpoint evidence.
`Duration` includes this API call and cleanup, excludes its Observe callback,
and is distinct from the original lookup and per-question summary durations.

Probe summaries use purpose `diagnostic_recursion` and operation `diagnose`,
never `application`, `qualification` or `recursion_probe`. Existing name-free
hooks stay name-free; optional DNS attempt observations use stage
`diagnostic_attempt`, and completed exchanges use request `diagnostic_recursion`.
Summary callbacks are not replaced or forwarded twice. Callbacks are borrowed,
instance-scoped, concurrent-safe consumer code: return promptly and do not
close/reenter the owner. Reports/receipts include topology but no names, answer
payloads, credentials, tickets, LDAP filters or raw errors. The separately
opted-in DNS summaries reveal the random probe name and application names;
control diagnostic retention/access accordingly.

A successful probe proves only that **that probe** worked. A failed probe
does not establish why the original lookup failed. NXDOMAIN/NODATA can be valid
probe evidence, not broken recursion. Neither diagnostic result is resolution,
authentication or authorization; always preserve the original returned error.

Above one-slot capacity, one operation and one attempt are reserved for control:
default 32 total operations means at most 31 concurrent data operations; default
16 attempts means at most 15 data attempts, while the global bound stays 16.
Excess admission is ErrCapacity. Refresh is explicit and queries refresh only
when due; no idle worker exists. Retired/expired contributors return
ErrTopologyChanged without payload or replay, including late definitive absence.
Snapshot copies selected eligible topology and data health; its top-level
ActiveAttempts is shared control/data usage. Close stops/cancels/joins both
owners and can report ErrCleanupIncomplete for later retry. Borrowed hooks and
dialers survive and must honor cancellation; observers must not join Close
synchronously. See the [no-I/O example](addns/example_test.go) and
[private cold/warm consumer](../integration/library-consumers/ad-dns).

The `internal/` packages are not importer APIs. `compat/` bridges exist for
the sibling application, not as a stable general-purpose consumer surface.

## Ownership and operations

### Observed-only discovery inventory and timing

These APIs are available starting with the `ad/v0.5.0` tag.

`owner.DiscoveryInventory()` returns `discovery.Inventory`, with separate
`LDAP` and `Kerberos` service inventories, domain/site and locator-closed state
(a borrowed locator may outlive the adclient).
`locator.Inventory()` exposes the same read-only surface on a separately owned
locator. Neither method admits work, selects a route, discovers lazily, refreshes,
connects or probes. Both remain usable after Close. Every nested candidate and
address slice is caller-owned.

Each `ServiceInventory` contains `Discovered`, its last publication `Generation`,
the existing `ProtectionRevision`, and **current** candidates. Candidates preserve
the advertised host, service port, role, priority/weight, site preference, resolved
addresses and existing role-specific health evidence. An undiscovered role has
`Discovered=false`; published absence has `Discovered=true` and no candidates.
A proven service absence is published even though `Locate` returns `ErrNotFound`.
A failed discovery without publication does not erase the last published set.
Health is existing routing evidence, not a new service test. In particular,
unattempted services remain unknown; DNS candidates are never invented as DCs.

For lifetime history, opt into `ADOptions.Discovery.Inventory` **before** creating
the owner. The SDK retains bounded current topology, not an unbounded history:

```go
options.Discovery.Inventory = func(event discovery.InventoryEvent) {
    // Borrowed, concurrent-safe consumer recorder:
    // - Advertised: validated SRV identities, possibly still unresolved.
    // - Published: Current replaces this role's current set.
    // - Retired: removed/address-replaced entries; retain as historical.
    // Never call Refresh, Locate, Diagnose or a dialer while formatting a report.
    recordInventory(event)
}
options.Hooks.Trace = func(ctx context.Context, event observe.TraceEvent) {
    recordTrace(event) // Format later, using consumer-owned synchronization.
}
owner, err := adclient.NewAD(options)
// ... perform the application's actual work ...
snapshot := owner.DiscoveryInventory() // Reporting alone performs no network work.
```

Advertisement events occur after SRV validation, before address resolution, so
even a DC whose address resolution later fails can be retained as discovered
but **not tested**. They do not replace current routing candidates. Publication
events contain an owned current role snapshot and explicit retired entries.
They are topology events, not health-change notifications. Concurrent callbacks
can arrive out of generation order; compare publication generations per role.
Deduplicate lifetime identities by role and advertised host:port, tracking
addresses/generations separately. Inventory callbacks must be installed before
work begins; a late consumer cannot recover advertisements that preceded it.
Borrowing a client/locator never authorizes replacing its owner's callbacks.

#### Attempts versus results

`observe.Hooks.Trace` is a separate, explicit topology/timing opt-in. It emits
`TraceEvent` pairs with typed `Kind` and `Phase`, process-local `Scope.ID` and
`Scope.ParentID`, constant operation names, protocol, requested server, actual
peer/transport where available, outcome, duration and a `Response` flag.
The started event has no result; count **one** started/completed pair by ID:

| Kind | Meaning | Counting/latency |
|---|---|---|
| `ConnectionTrace` | One actual dial invocation, including failing numeric addresses in LDAP/KDC address races | Connection evidence/duration only, never a service response |
| `ExchangeTrace` | One actual DNS/KDC transport attempt, LDAP SASL bind round/StartTLS request, or admitted LDAP search page/base read | Group by protocol, operation and transport; count responses using completed events with `Response=true` |
| `OperationTrace` | A whole SDK operation or stage, possibly using cached credentials/reused sessions | Total stage duration, not another network attempt |
| `OSOperationTrace` | SDK call into Windows SSPI | OS-managed call duration only; no inferred KDC endpoint, retry or wire timing |

Attempts are not configured/scheduled candidates. Unscheduled candidates emit
no attempt; started failing or canceled race losers do. UDP/TCP fallback emits
two separate exchange attempts. For composed LDAP/KDC numeric address races,
connection events identify each attempted numeric address; the enclosing
protocol exchange has the logical service endpoint and its connected peer if
one was elected. Do not sum connection and exchange attempts.

`Response` means a complete transport reply, not usable DNS data, successful
authentication, protected-session validation or complete-result validation.
DNS REFUSED/SERVFAIL/negative replies and KDC errors can be completed responses.
LDAP server error replies can have `Response=true` and `Outcome=failed`.
Local LDAP encoding errors and early incomplete reads are not responses;
LDAP search attempts begin when a validated request is handed to the LDAP
request engine, before its asynchronous send. Transport framing/protocol errors
can fail an attempt even after bytes arrived.
Keep completed-response latency, failed-without-response duration, cancellation
duration, connection latency and whole-operation duration in different columns.
A canceled loser does **not** establish unreachability; an unattempted protocol
must remain **not tested**, not failed. Compute averages from individual completed
events, not elected exchanges, DNS summaries, or inventory health timestamps.

The existing `Hooks.Exchange` remains an elected/completed-result surface,
not an all-attempt feed. Do not count it again. Existing operation/name-free
hooks and DNS summary semantics are unchanged. `dns.SummaryEvent.Scope` links
the summary to its question trace (or admission/diagnostic scope); existing
`LookupID`/`QuestionID` still distinguish whole lookups and concrete questions.
Summary scope is zero when no tracing scope exists.

#### Stage boundaries and overlap

Trace durations span the observed entry through completion/cleanup, excluding
that scope's own callbacks. Parent durations include nested work and callbacks;
sibling races can overlap. **Nested durations are not additive total runtime.**
Public operation scopes include admission/queue waits; attempts exclude those
waits. Cached credential/ticket use and session reuse still yield operation
timings without invented network work.

Useful scopes include:

- `ad_find_unique`, `ad_search`, `ad_refresh`: composed operations.
- `discovery.locate`: caller's discovery wait; `discovery.producer`: actual
  shared producer; `discovery.site_probe` / `discovery.site_lookup`: existing
  optional site work, never enabled by tracing.
- `credential_acquire`, `credential_source`, `principal_selection`,
  `service_ticket`, `security_context`: SDK-managed acquisition/setup work.
  `kerberos_race` includes candidate transport racing and existing loser drain.
- `ldap_connect`: session setup; `ldap_start_tls`, `ldap_tls`, `ldap_bind`:
  protocol upgrade, TLS handshake and complete SASL setup. Bind duration includes
  nested security-context/ticket work; individual bind rounds are exchange events.
  `ldap_search` includes session setup, page reads and full-result validation.
- `ad_dns_query`, `ad_dns_lookup_host`, `ad_dns_lookup_srv`: facade calls,
  including topology preparation; `dns_topology`: preparation wait;
  `dns_query`, `dns_lookup_host`, `dns_lookup_srv`: leaf whole calls;
  `dns_question`: one concrete question/race including existing loser drain.
  Qualification/recursion/explicit diagnostic scopes remain labeled separately.

Scopes are unique across concurrent calls. Owner-managed shared producers
inherit the initiating caller's correlation only, not its cancellation or other
context values. Joined callers have their own wait scopes; the same producer
must not be attributed as separate network work to every waiter. Callers may
use `Hooks.StartOperation` to establish a parent for their application step.
Use IDs/parents and DNS summary scope links, not timestamp guessing.

Windows SSPI acquisition, native service-ticket and native security-context
setup are `OSOperationTrace` where visible. The OS chooses KDCs and owns its
network exchanges; their endpoints, retries and latencies are **OS-managed /
unavailable**. Do not manufacture SDK KDC attempts from SSPI call duration.
The SDK can still observe its own LDAP traffic using an SSPI-backed binder.

#### Ownership, privacy and consumer reporting

Tracing and inventory observation do not introduce probes, retries, discovery,
refresh, connections, caches, routing decisions or policy mutation. `NewAD`
forwards trace events to the combined hook and preserves independently configured
DNS/discovery/credential leaf hooks, once per configured callback. `adclient.New`
cannot retrofit hooks onto borrowed owners: configure those leaves yourself.
Existing `Observe`, `Exchange` and loggers are not replaced; `Trace` itself is
not automatically logged. All callbacks are borrowed, synchronous, instance-scoped
and concurrent-safe consumer code; return promptly and never close/reenter owners.

Inventory exposes DC hostnames/addresses; trace events expose service hosts,
peers and network topology. They contain no credentials, security tokens,
wire/answer payloads, LDAP filters or raw message/error content. DNS question
names remain confined to the separate explicit DNS summary opt-in. Control
access/retention accordingly; none of these surfaces is enabled globally.

The planned consumer main report remains consumer-owned, with exactly these
keys: `Hostname`, `Target relay` (including port), `AD domain`, `User`,
`Mail (from)`, `Cred source`, `Transport security`, `Authentication result`,
`Total runtime`. Debug inventory, per-protocol evidence and step-duration tables
are separate. The consumer measures its own SMTP/TLS/GSSAPI and overall wall
clock. An SDK DNS answer proves neither LDAP nor Kerberos reachability; a KDC
error response proves neither authentication nor authorization. Printing a
report must never call a work-producing SDK method to fill an unknown cell.

### Request-level server diagnostics

Configure `ADOptions.Hooks.Exchange` to receive instance-scoped server
attribution for SDK-managed Kerberos, DNS and LDAP requests:

```go
hooks := observe.Hooks{
    Exchange: func(ctx context.Context, event observe.ExchangeEvent) {
        logger.DebugContext(ctx, "AD request",
            "protocol", event.Protocol, "request", event.Request,
            "server", event.Server, "address", event.Address,
            "transport", event.Transport, "outcome", event.Outcome,
            "duration", event.Duration)
    },
}
owner, err := adclient.NewAD(adclient.ADOptions{
    DNS: dnsOptions, Credentials: credentialOptions, Trust: trust, Hooks: hooks,
})
```

Alternatively, set `Hooks.Logger` to a `slog.Logger` enabled at debug level:
exchange fields are logged automatically. Setting both produces both outputs.
The existing `Hooks.Observe` operation events remain separate and unchanged.
Callbacks are synchronous, concurrency-safe consumer code and must return
promptly; they must not close or reenter the observing owner.

- Kerberos events use protocol `kerberos` and request `AS-REQ` or `TGS-REQ`.
  `Server` is the elected KDC's logical host:port; `Address` is the connected
  peer. Racing losers are not reported as responders, and UDP-to-TCP fallback
  reports TCP. Preauthentication challenges and terminal KDC error replies are
  actual responses: exchange `success` does not mean successful authentication.
  Cached TGT/service-ticket use produces no invented network event.
- DNS events use protocol `dns` and the DNS type name (for example `TypeAAAA`).
  They identify the selected resolver response, including alias wire requests,
  bootstrap and qualification probes. Confirmed negative consensus reports
  every contributing resolver. A valid NXDOMAIN/NODATA reply is a successful
  exchange even when the lookup returns absence. Existing `dns.Options.Observe`
  still reports attempts and failures, and result metadata retains contributors.
  Legacy discovery's DNS cache hits do not replay historical exchange events.
  Compatibility qualification checks `Hooks` as an explicitly approved addition
  alongside the approved summary API in the frozen compatibility inventory.
  Delegation guards verify
  the public exchange wrapper and its shared answer/peer-aware wire helpers,
  rejecting separate worker engines.
- LDAP events use protocol `ldap` and request `connect` for protected session
  setup or `search` for each wire page or unpaged base-object read, including
  RootDSE reads. A completed bounded exchange is distinct from successful
  search validation: missing paging receipts, impossible multi-entry base
  results or aggregate budgets can fail the operation after exchange success.
  Receipt errors distinguish omitted, duplicate, malformed and oversized
  responses without including filters, cookies or payloads. Reused sessions
  continue to report their actual peer on every page; a successful TCP dial
  alone is not reported as successful protected LDAP setup. Failed LDAP
  requests report their outcome; no replay or referral following is added.

`NewAD` forwards the combined exchange hook to its DNS and credential owners
while retaining independently configured leaf hooks. `NewKeytab` also forwards
it to owned discovery DNS. For separately constructed leaves, configure
`dns.Options.Hooks`, `kerberos.Options.Hooks`, `ldap.Options.Hooks` or
`discovery.Options.Hooks` directly. `adclient.New` borrows its owners and cannot
replace their hooks; borrowed external resolvers likewise control their own
diagnostics.

Endpoint metadata is routing information, not authentication evidence, and may
identify a proxy or an injected test transport. Events never contain DNS query
names, principals, LDAP filters/entries, passwords, tickets, keys, tokens or
raw errors. A request with no selected DNS/KDC response emits no responder
event; use operation outcomes and DNS attempt diagnostics for those failures.
Windows SSPI uses OS-managed Kerberos routing and caches: the SDK cannot
observe its individual KDC exchanges and does not guess a KDC for native work.

### Opt-in DNS question summaries

For concise concurrent diagnostics, explicitly configure
`ADOptions.DNSSummary`. This is a separate **privacy opt-in**: summaries contain
DNS query names and network topology. Nothing enables or logs them by default;
the existing `dns.Event` and `observe` hooks remain name-free. Formatting,
verbosity, access control and retention belong to the consumer.

```go
owner, err := adclient.NewAD(adclient.ADOptions{
    DNS: dnsOptions, Credentials: credentialOptions, Trust: trust,
    DNSSummary: func(event dns.SummaryEvent) {
        logger.Info("DNS question completed",
            "lookup_id", event.LookupID, "question_id", event.QuestionID,
            "operation", event.Operation, "purpose", event.Purpose,
            "name", event.Name, "type", event.Type.String(),
            "outcome", event.Outcome, "duration", event.Duration,
            "winner", event.Winner.Server, "peer", event.Winner.Address,
            "transport", event.Winner.Transport,
            "servers_queried", event.ServersQueried, "attempts", event.Attempts)
    },
})
```

For standalone leaves use `dns.Options.Summary` or
`addns.Options.DNS.Summary`. With `NewAD`, set either `DNSSummary` or the nested
`DNS.DNS.Summary`, **not both**; conflicting registrations fail construction.
One copied registration reaches every owned DNS path without parent/leaf
double forwarding. `adclient.New` borrows preconstructed leaves and cannot
install hooks on them. Shared client ownership and all existing hooks are
unchanged. Callbacks run synchronously, may run concurrently, must return
promptly and must not close/reenter their owner. Neither callback nor logger
is closed by the SDK. Snapshots can be retained; their response slices are
owned copies, not mutable owner state. No raw errors, wire payloads, answer
records, credentials, tickets or LDAP filters are included.

- **Granularity/timing:** one completion per concrete question/race, including
  failures. `Duration` starts on question entry and ends after response
  selection/validation and the race's existing cancel-and-join of started
  losers. It includes attempt-budget waits, dialing, UDP/TCP fallback and
  losing attempts, not just the winning exchange; it excludes the summary
  callback and subsequent whole-lookup validation. It is not a logical
  LookupHost, topology refresh or AD-operation duration. Data questions exclude
  preceding topology preparation, which reports its own bootstrap/probe work.
  A rejected lookup validation/admission/preparation reports one zero-attempt
  completion, timed from that call's entry; no child questions are invented.
- **Correlation:** process-local opaque `LookupID` groups A/AAAA and additional
  wire alias questions for one core lookup; `QuestionID` uniquely identifies
  each completion across owners. Inline alias records do not create imaginary
  queries. Same-type concurrent names never require timestamp inference.
  Independent bootstrap lookups/probes have their own IDs. A coalesced topology
  producer reports its actual work once, not once per waiting caller. IDs are
  not persistent or distributed trace IDs.
- **Real work:** `ServersQueried` counts distinct numeric server endpoints at
  actual dial dispatch, including failing and canceled started losers, never
  just the configured candidates. `Attempts` counts dial invocations: UDP/TCP
  fallback is two attempts to one endpoint. A caller repeating a lookup gets
  fresh IDs/counts; the SDK adds no automatic retry. Counts are final only
  after started workers drain. These are network-attempt counts, not a claim
  that every attempted connection successfully sent a DNS packet.
- **Responses/outcomes:** `answered` means the concrete question elected a
  usable response, not that aliases/A+AAAA, topology qualification, resolution
  or authentication ultimately succeeded. `not_found`/`no_data` distinguish
  negative outcomes; `failed`, `canceled` and `deadline` remain visible even
  without an elected response. `Winner.Server.IsValid()` indicates a unique
  elected response, with actual connected peer/transport and response code.
  `Responses` contains all elected contributors; consensus negatives with
  multiple contributors have no unique winner. No response means no fabricated
  winner. Probe summaries describe the wire response/code, not the later
  candidate-qualification decision; their `not_found`/`no_data` outcomes alone
  do not prove SOA-backed absence or recursive capability. Keep qualification diagnostics
  and always check returned errors.
- **Coverage:** purposes `bootstrap`, `qualification`, `recursion_probe`,
  `discovery` and `application` distinguish topology control work, direct
  namespace/recursion probes, LDAP/DC/KDC service and target resolution, and
  borrowed-facade application/relay lookups. Native SSPI's OS-internal DNS/KDC
  traffic and arbitrary external borrowed resolvers remain outside SDK
  visibility; no activity is guessed for them.

For a ztmail-style concise mode, retain all summary outcomes (including
failures), and always print returned logical-lookup/application errors.
Existing operation/exchange/attempt detail can remain verbose-only. Never
interpret one DNS responder as the winner of an entire multi-question lookup.
Synthetic Linux fixtures and races validate this surface; they do not
establish native Windows SSPI or live AD behavior.

Constructors validate explicit options without opening sockets, reading machine
credentials or starting workers. Trust/keytab inspection is separate explicit
I/O. Automatic credentials consult only `KRB5CCNAME` during initial discovery;
domain and keytab paths are never inferred from the environment. There is no hidden `init`,
daemon startup, listener, host-write or credential-provisioning API.

Windows OS DNS bootstrap ignores the obsolete default IPv6 DNS addresses
`fec0:0:0:ffff::1`, `fec0:0:0:ffff::2` and `fec0:0:0:ffff::3`.
Real IPv4/IPv6 resolvers are retained, including scoped IPv6 link-local servers.
These defaults are not usable resolver evidence; including them can prevent
otherwise consistent AAAA NODATA replies from completing an IPv4-only host
lookup. Explicit bootstrap endpoints are not filtered, and a failure of a real
configured resolver still cannot be treated as proof of missing DNS data.

Owners must not be copied. Concurrent operations share bounded, instance-owned
work/cache state. Request cancellation does not close sibling owners. Close
stops admission, cancels and joins owned work; an expired cleanup deadline
reports incomplete drain and a later Close may finish it. Borrowed resolvers,
credential owners, binders and dialers remain caller-owned. Release leases
before closing their owner and use an independent cleanup context rather than
an expired operation context.

Kerberos leases expose service metadata and scoped security operations, not
long-term keys, raw credential clients or session keys. Provision and protect
credential files outside the SDK. File replacement retires the prior credential
generation without destroying outstanding leases. Diagnostics never contain
passwords, keytab bytes, tickets or wire-token payloads.

Reads are bounded by context and configured entry/byte/page capacities; default
total work budgets are five seconds. Partial pages, protection failure
and cancellation are errors, not successful subsets or missing recipients.
Base-object searches, including empty-DN RootDSE, use one bounded unpaged
response and reject more than one entry; a successful response need not contain
a paging receipt. One-level/subtree reads still require exactly one valid paging
receipt per page, bounded page sizes and cookies, and complete cookie progress
under the default automatic policy; explicit bounded unpaged reads are described
in [read profiles](#configurable-bounded-read-profiles-phase-3).
Result codes, referrals, malformed frames, cancellation and entry/byte budgets
remain enforced for both paths. Internal scope/control/size-limit normalization
uses a private request copy, never changing caller-owned requests.
The composed client does not replay failed reads; verified authenticated RootDSE
is required when BaseDN is omitted. Use `errors.Is` with package sentinel errors
for missing/ambiguous entries or attributes, closed/capacity/protection outcomes.
Neither discovery nor a `mail` attribute authorizes mail relaying.

### One application owner: DNS, tickets and LDAP

Use `adclient.NewAD(adclient.ADOptions{DNS: dnsOptions, Credentials: keytabOptions,
Trust: trust})`, where `DNS` is `addns.Options` and `Credentials` is
`kerberos.Options` with one of the credential sources described below.
An omitted credential realm defaults to the DNS domain; file/SSPI identity must
match that scope. Principals can be discovered without reading files at construction.
Load trust separately. Construction performs no file/network I/O.
Service discovery borrows the owned AD DNS facade through a bounded memory
cache; direct `owner.DNS()` queries remain cache-free. KDC and LDAP
connections dial discovered numeric addresses while retaining logical
FQDN/SRV-port identities for Kerberos and TLS. SSPI instead uses Windows' native
Kerberos ticket acquisition and KDC routing, not the SDK's KDC dialer.
Competing resolver/server options, KDC providers and credential dialers
are rejected. `Discovery.CacheMaxEntries` and `Discovery.CacheMaxBytes` bound
the owned discovery cache. DNS dial hooks and LDAP `DialContext` receive
numeric endpoints.

- `owner.DNS()` returns a borrowed AD DNS facade for typed queries and complete
  host/SRV lookups, including metadata and topology diagnostics.
- `owner.Credentials().Acquire(ctx)` returns a shared scoped lease for
  `ServiceTicket` metadata and opaque `NewSecurityContext` operations. Release
  leases and delete security contexts before closing the application owner.
  For actual authentication diagnostics, inspect the context used by that
  authentication with `kerberos.SecurityContextTicketMetadata`, not a separately
  acquired service ticket; see the read-only ticket metadata contract below.
- `owner.Search(ctx, request)` performs a complete bounded raw LDAP search with
  the caller's exact base, scope, filter, attributes and non-paging controls.
  Empty base is not replaced with `BaseDN`; it remains the caller's root search.
  Paging is managed internally; supplied paging/nil controls are explicit
  input errors. Base-object reads do not request paging. Caller requests must
  not be mutated concurrently.
- `owner.Users().FindBySAM(ctx, account)` and
  `owner.Groups().FindBySAM(ctx, account)` provide escaped, complete unique
  metadata reads through the same authenticated session and credential cache.
  These do not impose SID/UID eligibility, enumerate memberships, or expand
  AD ranged attributes. Use raw searches and explicit range handling for those
  schema-specific requirements; search paging alone does not prove complete
  `member`/`memberOf` values.
- `owner.Refresh(ctx)` requalifies AD DNS and refreshes LDAP/KDC service topology.
  A partially qualified usable pool still returns its DNS error alongside all
  completed results. The adapter's void `Invalidate` discards reusable
  discovery answers/dependency leases without I/O, not DNS topology refresh.
  Resolver-compatible results cannot carry DNS query metadata; inspect the
  borrowed facade and configure its observation hooks for that evidence.

### Account attribute names

The `github.com/otuschhoff/adbind/ad/schema` package exposes the canonical
LDAP spellings `AttrSAMAccountName`, `AttrObjectGUID`, `AttrObjectSID`,
and `AttrUserAccountControl`. These constants are vocabulary, not a read
projection or a decoder. Keep filter values LDAP-escaped and GUID/SID values
binary when using the names in your own requests.

### Typed machine-account metadata

Use `directory.ReadMachineAccount(ctx, searcher, baseDN, "WORKSTATION$")`
with an existing protected search owner and an explicit base DN. The lookup
requires one matching descendant and sends a critical AD domain-scope
control. For one wire request, use a search owner configured for unpaged
reads. The owner enforces protection, deadlines, and complete results without
following referrals. The helper does not establish a connection itself.

Use `directory.DecodeMachineAccount(entry)` if the caller already has a
complete LDAP entry. Both helpers return GUID and SID in LDAP byte order
and the numeric UAC without interpreting eligibility. A successful decode
or lookup does not prove a machine's identity, trust, or enabled state.

### Typed RootDSE metadata

Use `directory.ReadRootDSE(ctx, searcher)` for one unpaged base search through
an existing SDK search owner. For an adapter that already has a complete
empty-DN entry from its own search, use `directory.DecodeRootDSE(&entry)` to
decode it without I/O or changing the request policy.

`directory.RootDSEMetadata` requires `DefaultNamingContext`. The configuration
and forest-root naming contexts, `DNSHostName`, and `SupportedControls` are
optional. Projected attributes are matched case-insensitively; duplicate
blocks, ambiguous scalars, and ranged or optioned forms are rejected. DNs
and host text retain their spelling, and the supported control OIDs retain
their response order. An error yields no partial metadata; use `errors.Is`
with the directory attribute sentinels, or `errors.As` for LDAP result errors.
The advertised host and naming contexts do not authenticate the DC or prove
domain authority. Keep endpoint pinning and identity checks with the caller.
The raw `directory.RootDSE` helper keeps its existing behavior.

### Validated user-principal selectors (v0.8.1)

`directory.UserByPrincipal(principal, realm string) (directory.Selector, error)`
adds a bounded, opaque selector for authenticated-principal matching, without a
Kerberos credential-owner dependency or an arbitrary raw-filter constructor.
Supply the application's authenticated **full principal**, including its realm,
and the expected realm; the selector does not authenticate the supplied value
or implicitly compare it with the client's credential identity.

The principal must be valid UTF-8, at most 1024 bytes, with exactly one `@`,
a nonempty name and nonempty realm. The supplied realm is required and bounded
to 254 bytes. Existing Kerberos identity constraints reject malformed/empty
slash components, backslashes, ASCII spaces and invalid realm syntax; all
principal control characters are rejected. Realm matching is case-insensitive,
but neither principal filter value is uppercased, trimmed or otherwise rewritten.
Every value is escaped using the LDAP dependency's existing `EscapeFilter`.

The exact filter shapes are:

```text
(&(objectClass=user)(|(userPrincipalName=<full principal>)(sAMAccountName=<name>)))
(&(objectClass=user)(|(userPrincipalName=<full principal>)(servicePrincipalName=<name>)))
```

The second shape is used whenever the name contains `/`. There is deliberately
no `objectCategory` restriction, alternate identity fallback, or replica hunting.
The existing `UserBySAM` and `GroupBySAM` semantics are unchanged.

**Migration:** callers that previously preserved UPN/SAM or UPN/SPN alternatives
should use this constructor, not reduce the lookup to `UserBySAM`. It works with
ordinary, pinned and racing `FindUnique`, including `WithSearchOptions` views.
Return handling remains `ErrNotFound`/`ErrAmbiguous` versus transport/policy errors;
canonical-mail selection remains the separate `directory.CanonicalMail` policy.
The selector addition is available starting with `ad/v0.8.1` and is not present
in the earlier `ad/v0.8.0` tag.

### Opt-in immediate LDAP read racing (v0.8.0)

An ordinary `Client` still serializes one lazy session and does not replay failed
reads. `WithRacing` creates a separately closed, read-only borrower of the same
discovery, credential owner or broker, trust, read profile and hooks. It also
works on the composed `NewAD` path; construction performs no I/O.
Both paths use the configured LDAP protection and trust policy: the selected
controller's hostname identifies the TLS/GSS peer, while resolved addresses
are used for dialing. Racing does not inherit mutation enablement or share the
serial session or its connection provenance.

This principal-matching example requires `ad/v0.8.1` or newer.
The racing APIs themselves are available starting with `ad/v0.8.0`.

```go
import (
    "context"
    "errors"
    "time"

    "github.com/otuschhoff/adbind/ad/adclient"
    "github.com/otuschhoff/adbind/ad/directory"
)

func principalMail(ctx context.Context, owner *adclient.Client, principal, realm string) (address string, resultErr error) {
    selector, err := directory.UserByPrincipal(principal, realm)
    if err != nil {
        return "", err
    }
    racer, err := owner.WithRacing(adclient.RaceOptions{
        Mode: adclient.RacePooled,
        MaxCandidates: 3,
        MaxConcurrentOperations: 8,
    })
    if err != nil {
        return "", err
    }
    defer func() {
        cleanup, cancel := context.WithTimeout(context.Background(), 5*time.Second)
        defer cancel()
        resultErr = errors.Join(resultErr, racer.Close(cleanup))
        if resultErr != nil {
            address = ""
        }
    }()
    view := racer.WithSearchOptions(adclient.SearchOptions{SingleNamingContext: true})
    entry, err := view.FindUnique(ctx, selector, []string{"mail", "proxyAddresses"})
    if err != nil {
        return "", err
    }
    return directory.CanonicalMail(entry)
}
```

Both modes start admitted complete reads immediately, with no hedge delay.
Cold TCP/TLS/GSSAPI setup competes alongside healthy idle connections. Pooled
busy lanes are skipped, not queued behind or duplicated; if no lane/slot is
available, the operation returns `ErrRaceCapacity`. There is no prewarming,
background probing, automatic replenishment, or extra retry after a completed
race. Discovery health/backoff remains authoritative.

The **first complete usable response** wins, not the first connection/bind or
partial page. Complete empty, not-found, ambiguous and LDAP `noSuchObject`
results can win; the SDK does not hunt for a more favorable replica. Each
candidate keeps RootDSE/default-base discovery and its unique lookup on the
same lane; all internally managed search pages remain on that lane. Results
are not merged or voted on. Explicit pinned sequences reject `WithRacing` with
`ErrPinnedOperation`; mutations, password-bind voting and explicit range
aggregation are not racing APIs.

**Cancellation and reuse:** the elected result cancels losers immediately and
joins their workers before returning. The LDAP dependency has no supported
general wire-Abandon API: canceling an in-flight search closes its transport.
Such sessions are retired, never returned as healthy idle lanes. A completed
healthy attempt may be retained; pooled winning sessions normally reuse their
handshake. Consequently cold canceled competitors can require another
handshake in the next race. A pool is not a promise that every losing socket
survives. Cold credential-context factories are serialized per broker lease;
the broker need not implement concurrent calls on a single operation lease.
It must still honor cancellation and the existing promptness contract.

**Bounds and ownership:** zero options mean single-use, three candidates and
32 concurrent operations. Candidates must be 1..8 and concurrent operations
1..32. Pooled mode owns at most `MaxCandidates` retained/allocated endpoint
lanes, including busy/retiring lanes; single-use mode can own at most
`MaxCandidates * MaxConcurrentOperations` lanes. A lane represents one logical
hostname/port/address snapshot, not proof of physical controller identity.
The immutable parent `ReadProfile` limits each complete attempt; fan-out can
multiply the aggregate entry/byte envelope by admitted candidates and concurrent
operations. Topology changes retire removed address/port snapshots without
resetting endpoint health. Revoked broker generations cannot publish results or
reuse old authentication. One broker grant covers the entire race and is released
only after candidate workers, route settlement, and completion hooks drain.
Caller cancellation, deadline expiry, or closing either the view or its parent
during release suppresses returned entries, even if a candidate already won.
The read retains elected connection provenance for diagnostics and preserves a
custom caller cancellation cause alongside the standard context error.
`RaceClient.Close` cancels and joins owned work, honors the supplied cleanup
context, and is concurrently repeatable. Parent Close also initiates candidate
cancellation before waiting and drains racers before owned credentials. Retry
an incomplete Close; it does not reopen admission. Neither borrower closes the
shared broker/locator.

`RaceClient` provides `Search`, `SearchWithOptions`, `SearchWithProvenance`,
`FindUnique`, `FindUniqueWithProvenance`, `WithSearchOptions`, `Users`, `Groups`
and `ReadProfile`; search views preserve single-naming-context policy.
Elected provenance is a deep-copied per-call receipt. If no candidate completes,
there is no elected receipt; use leaf observations for attempted endpoints.
Caller requests and custom control implementations must be safe for concurrent
read/encoding during fan-out.

**Observations/privacy:** `ad_race_search` / `ad_race_find_unique` operation
scopes contain discovery and child `ad_race_candidate` scopes, each containing
the normal LDAP/Kerberos stages and actual wire attempts. Candidate scopes
include setup, complete reads and cleanup, not just response latency; parent
durations overlap them and must not be summed. Operation events are not wire
attempts. Existing leaf hooks are forwarded once; no elected/aggregate wire
event is synthesized. Skipped busy/backoff candidates do not generate wire
evidence. Canceled losers are not proof of unreachability. Opt-in leaf traces
and receipts disclose topology/hostnames, never filters, tokens or key bytes.

The shared public `readrace.Immediate` / `readrace.Hedge` scheduler is also used
by adbind's `netutil.Hedge`. It cancels/joins workers and discards nonwinning
values, but leaves admission, timeouts and retry/semantic classification to
callers. Adbind's protected password-bind race remains separate because its
authoritative-negative voting policy is not first-success read selection.
This additive API is available starting with `ad/v0.8.0`; earlier release tags
are unchanged. Applications opt in explicitly and close the borrowed racing view.

**Qualification:** deterministic multi-DC fixtures cover immediate fan-out,
cancel-before-winner-cleanup, idle reuse, busy/capacity rejection, backoff and
generation retirement, complete negative results, unmixed paging and observer/
grant drain. Real software-Kerberos `NewAD` fixtures cover TLS and sealed LDAP:
10 initial DNS exchanges, zero additional exchanges on a fresh repeated read.
`make sdk-check`, affected adbind race/vet tests, public SDK graph checks and
Windows amd64/arm64 cross-builds pass. The SDK's complete three-repeat shuffled
adclient race gate takes 113.5 seconds under two-CPU qualification, within its
unchanged 120-second timeout. Fixtures avoid loading unused per-peer system CA
pools; TLS still validates the combined authority. These are synthetic/offline
checks, not live AD, native Windows SSPI, or production latency qualification.

### Application-owned broker authentication (Phase 1)

`adclient.New` can borrow a broker instead of a concrete SDK credential owner:

```go
owner, err := adclient.New(adclient.Options{
    Locator: sharedLocator,
    Authentication: applicationBroker,
    Realm: "CORP.EXAMPLE",
    Principal: "collector@CORP.EXAMPLE", // Optional exact principal constraint.
    Trust: trust,
    Protection: "tls",
})
```

Set **exactly one** of `Credentials` or `Authentication`. The broker path
requires an explicit valid realm. Realms are normalized case-insensitively;
principal components remain case-sensitive. A bare configured principal uses
the configured realm, but leases must report a fully qualified identity.
Malformed identities, realm/principal mismatches, missing leases, zero
generations and noncancellable validity contexts fail before discovery or
authenticated network work. Existing credential-owner constructors and source
selection are unchanged; configure their principal constraints on that owner,
not the new `Options.Principal` field.

The public seam uses existing `ldap.SecurityContext` operations:

```go
type Authenticator interface {
    Acquire(context.Context) (AuthenticationLease, error)
}
type AuthenticationLease interface {
    Identity() (AuthenticationIdentity, error)
    Context() context.Context
    NewSecurityContext(context.Context, string, *tls.ConnectionState) (ldap.SecurityContext, error)
    Release()
}
type AuthenticationIdentity struct {
    Principal, Realm string
    Generation uint64
}
```

These types live in `adclient`; the snippet's `ldap` is the public SDK LDAP
leaf, not the wire dependency. `NewSecurityContext` receives the SDK-selected
exact `ldap/DC-host@REALM` service and verified TLS state (nil for explicit
`gss_seal`). The transport still requires mutual authentication, confirms the
bind, verifies TLS before invoking the factory, and requires confidentiality
for sealed LDAP. A missing context or failed context factory/negotiation is an
error, never anonymous authentication, another source, or a protection downgrade.
Returned contexts are deleted on failed setup or session retirement/Close,
including contexts returned alongside an error.

**Trust/ownership:** the broker is a trusted implementation of opaque
authentication, not an untrusted plugin whose asserted identity the SDK can
independently prove. It must use the declared principal, implement the supplied
mutual-authentication options, and enforce required TLS channel bindings using
the verified state or fail explicitly. All methods must be prompt, support
concurrent clients, and not close/reenter the observing client.
Returned security contexts transfer to the session and must independently
retain material until `DeleteSecContext`; a successful bound session outlives
the operation's lease and request context. Do not tie an established context
to the short-lived request context. No raw Kerberos client/key or temporary
secret file is needed.

An application that already owns an admitted in-memory ccache can implement
its factory with `kerberos.NewBorrowedSecurityContext`:

```go
security, err := kerberos.NewBorrowedSecurityContext(ctx, kerberos.BorrowedOptions{
    Cache: admittedCache,
    Principal: "collector@CORP.EXAMPLE",
    Realm: "CORP.EXAMPLE",
    ClockOffset: applicationKDCOffset,
    KDCProvider: explicitKDCProvider,
    DialContext: contextAwareDialer,
}, service, verifiedTLSState)
```

The factory requires one explicit cache or `Native: true` source and an exact
fully qualified identity. It never consults credential environment variables,
files, passwords or keytabs, creates secret files, persists/renews the caller's
cache, or falls back to another source. Software snapshots are copied (at most
16 MiB encoded) and privately owned until deletion. Cached-ticket validity and
AP-REQ timestamps honor the supplied KDC offset; the native path uses the OS
clock and rejects a nonzero software offset. Uncached software tickets use only
the explicit KDC provider/dialer under the operation budget/cancellation.
The caller still owns registration, renewal, persistence, generation contexts,
admission and publication fencing. Do not mutate the input during construction.
Later input mutation, operation release or request cancellation cannot destroy
the independently retained context. `DeleteSecContext` closes its private
credential owner, supports repeated deletion and surfaces cleanup errors.
`SecurityContextTicketMetadata` preserves the retained diagnostic snapshot.
The returned Kerberos context supplies the GSSAPI methods; the broker's
`ldap.SecurityContext` wrapper must also implement `ConfirmBind` by checking
its independently retained generation validity.

**Authorization and revocation contract:**

1. `Acquire` authorizes **every facade operation**, including warm-session
   `Search`/`SearchWithOptions`, typed/scoped `FindUnique` reads and `Refresh`.
   It runs after queue admission and before discovery/connection work, within
   the shared read-profile operation/caller deadline (five seconds by default). It is not merely
   a bind callback. The broker supplies application permission/lock/expiry
   decisions; the SDK does not implement a credential registry or inspect
   application query policy.
2. `Context()` is the immutable **generation-validity** context, not the
   request's context. It must have a cancellation channel. Cancel it before
   replacement, expiry, lock or policy revocation and deny new leases while
   locked. Use a generation deadline for credential/policy expiry; the SDK
   cannot infer ticket lifetimes from an opaque context.
3. Use a nonzero, strictly increasing generation on recovery/replacement;
   never reuse a generation/context for changed identity, material or policy.
   The client rejects rollback and resurrection of an observed canceled
   generation. New generations retire cached LDAP sessions and authenticated
   RootDSE/default-base metadata before reuse.
4. Revocation cancels active SDK work and disqualifies old warm sessions.
   Idle revoked sessions are physically closed on the next admission or
   client `Close`, not by an idle worker; they are never eligible for another
   operation. Use `Close` for immediate terminal suspension/drain, then create
   a new borrowing client after authorization is restored. A fresh generation
   can otherwise recover on the same live client.
5. Final publication checks occur after protocol work, synchronous observations
   and lease release. Cancellation, client closure or generation invalidation
   observed at that final check rejects/clears late results, preserving original
   errors and `errors.Is`. Generation failures match
   `ErrAuthenticationInvalidated`; identity constraints match
   `ErrIdentityMismatch`. Cancellation/deadline and broker cancellation causes
   remain inspectable. A stage/trace completion callback is not an authorization
   commit receipt; a revocation during that callback can still reject the return.
6. Release runs exactly once for each acquired lease, including validation and
   setup failures. Close joins active/queued operations and callbacks, closes
   only SDK-owned sessions, and never closes the borrowed locator or broker.
   A noncooperative callback can outlive a cleanup deadline: Close returns that
   deadline explicitly, admission stays closed, and a later Close can drain.

Reporting-only `DiscoveryInventory` does not acquire authorization or perform
network work. Borrowed leaf owners remain independently owned/policied; this
seam does not install a global authorization hook or mutate their configuration.
Callbacks receive no credentials, wire payloads or filters from new SDK logs.

For broker composition, construct/share a public `discovery.Locator` (optionally
using `discovery/addns.NewCached`) and pass it to `New`. `NewAD`, `NewKeytab` and
the `NewAD` password source retain their existing SDK-owned credential behavior. On a
broker-backed client, `Credentials()` returns nil; use the application broker,
not an SDK-created credential fallback. Use keyed option literals when adopting
the new fields.

The [public-only synthetic broker fixtures](adclient/authentication_broker_test.go)
exercise both verified TLS and sealed traffic without SDK internal/compat
imports, credential files, raw clients or keys. They validate protocol and
lifecycle contracts, not real broker Kerberos cryptography or native SSPI.
Existing SDK credential/protected-wire regressions remain the cryptographic
synthetic coverage. Endpoint pinning and configurable read profiles are described
below. The separately enabled mutation prerequisite follows.

### opsctl migration readiness (2026-11-13)

**The SDK prerequisites are met; no known Phase 6a SDK implementation or
publication blocker remains in adbind. The full opsctl migration is not
complete.** No additional SDK release is required for the qualified scope.
Published v0.9.0 supplies the public broker, pinning, bounded-read and bounded
mutation primitives required to continue the approved migration. The
[requirement checklist and evidence](../GO_LIBRARY_DESIGN.md#opsctl-ad-migration-readiness-2026-11-13)
separate SDK completion from application integration and rollout gates.

| Migration surface | SDK readiness | Still outstanding outside this SDK release |
|---|---|---|
| Phases 0-5: ordinary/pinned reads | Public broker admission, generation/drain, endpoint provenance, finite profiles, exact binary/control reads and isolated workload lanes are implemented. opsctl records its approved read cutover. | Preserve the existing application compatibility/publication policies; native opsctl Windows qualification and performance optimization remain its explicit follow-ups. |
| Phase 6a: membership | Opt-in pinned broker `Mutate` supports bounded add/modify/delete, exact owned inputs, four outcomes and no automatic replay. The immutable module was retrieved and qualified through public imports. | Authorized opsctl offline worktree integration/selected-graph qualification now passes. Consumer commitment/release, broader baseline failures and separately approved live/native rollout gates remain. |
| Phase 6b: DNS; Phase 6c: netgroup/automount/user creation | Generic LDAP mutations can carry binary attributes and critical request controls. | Migrate each family separately with application codecs/schema/idempotency and per-endpoint verification. DNS leaves are query APIs; multi-object writes are not transactions. |
| Optional Phase 7; Phase 8 cleanup | The LDAP broker seam need not replace other credential/protocol owners. | Independently qualify any HTTP/CIFS/WinRM/Kerberos consolidation; retire duplicate paths only after their migration gates and release-cycle evidence. |

At the initial inspected committed opsctl baseline `06911efc`, the dependency
was v0.8.9. Subsequent authorized work completed its v0.9.0 membership adapter
and offline gate, including the actual LDAP-fork/Kerberos graph, protected
action-ledger tests, exact counts, generation/owner-epoch fencing and read-only
reconciliation. The local manifests/runner now select Go 1.26.11; these
consumer edits were uncommitted at the recorded offline qualification and are
not evidence of a live or all-phase cutover. No local
SDK replacement or private import is needed; keep and requalify the application's
independently published LDAP fork rather than removing it opportunistically.

[Recorded SDK CI](https://github.com/otuschhoff/adbind/actions/runs/43251780674)
passes on Linux and native Windows 2022/2025 at
`ce9c8dc0674004b8cd44a570a264fcb7b41f0f0c`, including the reachable vulnerability
gate. The later toolchain and test fixture corrections did not alter the
immutable v0.9.0 archive. The separate downstream
gate passed all shipped SDK normal/race tests with opsctl's selected graph and
exercised its central broker against synthetic protected peers. Neither gate
certifies live AD writes, production-deployment broker interoperability or
native SSPI mutation behavior.
Mutation rollout requires its separately approved disposable-lab/platform gates;
this assessment authorizes no live changes.

Result-control payloads, ModifyDN/extended operations, transactions, automatic
reconciliation and AD schema/action policy are not public SDK features. These
are not current Phase 6a API blockers; a later family needing them must obtain
an explicit qualified extension, not bypass the SDK through a raw connection.

### Opt-in pinned mutations (SDK 0.9.0 / Phase 6a prerequisite)

This release supplies the SDK prerequisite only. It does not migrate opsctl
membership, DNS or user creation, and does not authorize live directory writes.
Existing reads, read-race borrowers and SDK-owned credential constructors do
not silently enable mutations.

Construct a dedicated, explicitly pinned broker-backed lane using public APIs:

```go
writer, err := adclient.New(adclient.Options{
    Endpoint: &adclient.Endpoint{
        Hostname: "dc01.corp.example", Port: 389,
        Addresses: []netip.Addr{netip.MustParseAddr("192.0.2.20")},
    },
    Authentication: broker, Realm: "CORP.EXAMPLE",
    Trust: trust, Protection: "tls", EnableMutations: true,
    ReadProfile: adclient.ReadProfile{OperationTimeout: 5 * time.Second},
})
// Check err. Close writer with an independent cleanup context.
// Only invoke after the operator has separately authorized the live change.
request := adclient.MutationRequest{
    Operation: adclient.MutationModify,
    DN: "CN=group,DC=corp,DC=example",
    Changes: []adclient.MutationChange{{
        Operation: adclient.MutationAddValues,
        Attribute: adclient.MutationAttribute{
            Name: "member", Values: [][]byte{[]byte("CN=member,DC=corp,DC=example")},
        },
    }},
}
result, receipt, err := writer.Mutate(ctx, request)
// Persist result + receipt + err together; do not infer outcome from err alone.
```

`Options.EnableMutations` defaults to false. The AD facade rejects enabled
configuration without both `Endpoint` and `Authentication`; it never synthesizes
credentials or performs discovery failover. Each admitted operation acquires and
releases one broker lease, including warm sessions. Generation changes retire
the old security context before rebinding. The fixed-endpoint `ldap.Client`
also exposes `Mutate`, with explicit TLS trust or a GSS confidentiality binder.
No pooled handle, raw credential client or private API is needed by consumers.

The public request/result/control/change/operation/outcome types are exported by
both packages; the facade additionally aliases `MutationAttribute` to
`ldap.Attribute`. Add uses nonempty `Attributes`, Modify uses nonempty ordered
`Changes` (add/delete/replace values), and Delete uses neither. Invalid operation
combinations, empty/invalid DN, malformed attribute descriptions/OIDs, duplicate
add attributes/control OIDs and paging controls are refused before dispatch.
All value and control bytes are copied, including NUL and non-UTF-8 values.
Nil control values omit the value; non-nil empty values encode an explicit empty
octet string. Critical controls are never downgraded or retried without controls.
Inputs must not be mutated concurrently during copying. `request.Snapshot(profile)`
provides the same validated ownership boundary without I/O; the facade snapshots
before broker admission/resolution and the leaf copies before connection work.

Mutation limits reuse the immutable normalized `ReadProfile`. `MaxAttributes`
independently bounds add attributes, modify changes and controls; `MaxValues`
bounds all attribute values in one request. `MaxFrameBytes` bounds replies and a
conservative request encoding budget: DN bytes + 64, attribute-name bytes + 32
per attribute/change, value bytes + 16 per value, and OID bytes + 32 plus value
bytes per control. Equality is accepted; this can refuse a request whose actual
BER encoding is smaller than the limit. DN/name/OID lengths are separately capped
at 4096/256/128 bytes. Default attribute/value/frame limits are 128/8192/1 MiB;
the total operation deadline defaults to five seconds, with finite overrides
up to five minutes and earlier caller/generation cancellation remaining binding.
Read-only paging/reference/permission-retention flags do not relax mutations.

| Outcome | Meaning and consumer action |
|---|---|
| `MutationNotSent` (`not_sent`) | No mutation bytes were physically transmitted on the selected socket. Validation, admission, setup or pre-send failure may still have performed non-mutation work. Fix the cause and obtain fresh authorization before an explicit new attempt. |
| `MutationApplied` (`applied`) | A correlated protected LDAPResult confirmed success. Retain it even if cancellation, revocation, extensions or cleanup subsequently return an error. |
| `MutationRejected` (`rejected`) | A correlated protected nonzero LDAPResult confirmed rejection. `ResultCode` is authoritative, including referral/permission rejection; no referral URL is followed. |
| `MutationUnknown` (`possibly_applied`) | Physical transmission occurred without a valid correlated result. The error matches `ErrMutationOutcomeUnknown`; reconcile against the same directory controller before deciding on any new write. Never automatically replay. |

`ResultCode` is meaningful only for applied/rejected outcomes. Unknown outcomes
do not mean rejection, and a non-nil error does not negate confirmed application.
Tracking is below TLS/GSS sealing: zero plaintext bytes returned by a protected
Write do not establish not-sent. Pending writes and cancellation callbacks join
before classification; malformed/wrong-ID responses cannot authorize success.
Duplicate replies cannot overwrite a known result. Known LDAPResult codes remain
authoritative if later response extensions fail. Typed transport/protection,
protocol, cancellation, broker-revocation and referral causes are retained
(`errors.Is` / `errors.As`), even when the wire dependency flattens errors.

The routing receipt retains the logical endpoint, numeric dial target, observed
peer and per-client connection ID, including failed operations. It is evidence
of the selected socket, not proof of physical controller identity; applications
must retain/revalidate directory invocation-ID/USN checkpoints themselves.
Any failed dispatched facade mutation makes that pinned lane terminal
(`ErrPinnedFailed`); later calls cannot reauthorize, redial or replay it.
Pre-dispatch validation/admission failures have `not_sent`. No automatic replay,
referrals, post-dispatch failover, dual writes or shadow writes exist.

**Rollback:** disable mutation enablement or pin the read-only SDK `v0.8.9`.
Downgrading software cannot undo an applied or unknown directory change.
Reconcile unknown outcomes manually; any compensating write needs independent
authorization and controller-specific evidence. Never substitute another DC,
legacy dual-write path, local module replacement or private SDK API.

Qualification uses synthetic verified TLS and toy GSS wire contexts, normal and
race tests, consumer archives and cross-builds. It is not live AD interoperability,
real application-broker Kerberos or native Windows SSPI mutation certification.
There is no transaction/exactly-once protocol, result-control payload API,
automatic reconciliation, schema policy or application-level membership plan.

Release qualification on Go 1.26.10 / Linux amd64 passed:

- Focused protected mutation normal/race matrices with repeated failure cases,
  plus the original full `make sdk-check`: formatting, tidy, pinned Staticcheck
  and golangci-lint (zero findings), build, normal tests, vet and seven shuffled
  race repetitions (two fixed seeds twice and a random seed three times).
- Full SDK boundary/external-consumer contract tests normally and under race;
  combined and AD-DNS consumer quality/vet/three-repeat race gates, including
  public mutation request/result method and snapshot ownership checks.
- Fresh replacement-free candidate archives for all six consumers on Linux
  and Windows amd64, archived SDK tests, and rejection controls for private
  internal imports, corrupted module cache and missing candidate archives.
- CGO-free SDK cross-builds for Windows amd64/arm64 and Linux arm64.

### Explicit endpoints and pinned DC sequences (Phase 2)

Use `Client.Pin` for a separate, explicitly owned LDAP session lane that borrows
the parent's authentication, trust, dialer, locator and hooks without mutating
them:

```go
pinned, err := owner.Pin(adclient.PinOptions{
    Endpoint: adclient.Endpoint{
        Hostname: "dc01.corp.example",
        Port: 389, // Required, not inferred.
        Addresses: []netip.Addr{netip.MustParseAddr("192.0.2.20")},
    },
})
// Check err; close pinned explicitly before an SDK-owned parent's credentials.
target, _ := pinned.PinnedEndpoint() // Copy; no I/O or admission.
// The application must authorize this exact target before performing reads.
rows, receipt, err := pinned.SearchWithProvenance(ctx, request, adclient.SearchOptions{})
// Only err == nil makes rows valid. Retain receipt with directory checkpoints.
```

Alternatively, construct `adclient.New` with `Options.Endpoint` and the normal
borrowed `Credentials` or `Authentication`, trust and dial options. A locator
is optional in this mode. `Pin` and `New` do not resolve names, authenticate,
read files or start workers. Use keyed option literals for the added fields.
Hostnames are normalized to lower case with one trailing dot removed and must
be ASCII DNS labels, not numeric IPs, URLs or host:port strings. Ports are
explicit nonzero `uint16` values. Static addresses and resolver answers must be
valid numeric IPs. IPv4-mapped addresses are converted to IPv4 before validation
and deduplication. Unspecified and multicast addresses are rejected even with a
zone; valid IPv6 dial targets retain their zones. Any invalid address rejects
the entire list with `ErrInvalidEndpoint` before dialing.

**Controlled resolution and affinity:**

- Supply either addresses or `PinOptions.Resolver`/`Options.Resolver`, not both.
  `HostResolver` has just `LookupHost(context.Context, string) ([]string, error)`.
  A public `discovery/addns.Resolver` implements it; explicitly share that
  application's qualified/cached adapter if desired. No ambient resolver,
  search expansion or discovery-candidate fallback is introduced.
- Resolution runs lazily after operation authorization, only for the exact
  configured hostname. The existing operation/caller budget includes queueing,
  resolution, connection, authentication and all pages. The raw and validated
  address sets are bounded by `discovery.MaxAddresses` (64).
- Successful resolution fixes an address snapshot for the sequence, deliberately
  not a general TTL cache. Initial socket election uses the existing bounded,
  joined numeric-dial machinery over those hints. Once elected, that address
  alone remains eligible. Later operations do not resolve again or select
  another address/controller. Failed, malformed, canceled or revoked resolution
  does not install a snapshot; a later explicit call may retry resolution while
  no LDAP sequence has failed.
- The logical hostname is retained for verified TLS and exact LDAP SPN
  construction; numeric routing never replaces it. The port is preserved in
  dialing and receipts. This pins LDAP, not Kerberos ticket acquisition:
  the borrowed credential owner's existing KDC routing/policy remains intact.
- Pinned reads do not enter locator `Locate`/`BeginAttempt`/`FinishAttempt`,
  reset health, fabricate discovery or modify the parent's topology. Parent
  refresh/retirement cannot reroute this explicit target. `Refresh` on a pin
  returns `ErrPinnedOperation`, after broker authorization but without network
  work. Inventory reports only an optional borrowed locator's real inventory;
  without one it is undiscovered/empty, not proof the target was discovered.

**Admission, failure and ownership:**

`PinnedEndpoint()` exposes a caller-owned configuration copy before any work.
`TargetFromContext(ctx)` exposes the same logical target to the broker's
`Acquire`, before resolution or authenticated network work; it returns false
for ordinary discovery admission, which has not selected a controller yet.
Pinning neither grants permission nor changes realm/principal/source constraints.
Every admitted warm read still acquires authorization under the Phase 1 contract.

Once LDAP connection/authentication/search fails, the pinned sequence is
**terminal**: the first failure retains its original causes and also matches
`ErrPinnedFailed`; later operations return the latched error before broker or
network work. There is no automatic resend, discovery failover, address switch
or idle-session reconnection. Explicitly close the failed client and construct
a new pin to restart collection; the application decides the next target.
LDAP error responses and paging/protection/protocol/budget errors are failures
too, not successful partial inventory. Pre-network input/resolver failures and directory-level
interpretation errors after successful reads do not themselves terminally
fail a healthy LDAP sequence.

Generation replacement and pre-wire broker denial/revocation remain Phase 1
authorization events, not automatic endpoint failover. They retire bound
sessions/default-base metadata; authorized recovery establishes a new connection
to the already elected address and exposes a new `ConnectionID` if no LDAP
operation was interrupted. Revocation that interrupts actual LDAP work is a
terminal sequence failure, just like caller cancellation: explicitly construct
a new pin after admission recovers. The latched failure retains final
authorization/cancellation/cleanup causes, including `ErrAuthenticationInvalidated`
and the broker's cancellation cause where available. Recovery never silently
restarts a failed collection. Cancellation drains the lane's owned work without
canceling sibling lanes or borrowed owners.
Close every pin independently. For a `NewAD`/`NewKeytab` parent,
close pins **before** closing its owned credential owner; no view keeps that
owner alive. A borrowing parent's Close does not close independently borrowed
owners or the pin's session. Resolvers/hooks remain borrowed and concurrent-safe.

**Per-read provenance and directory consistency:**

For new callers, `Query`, `QueryWithOptions`, and `QueryWithProvenance`
accept an SDK-owned `adclient.SearchRequest`. The lower-level `ldap.Client`
also provides `Query` with `ldap.SearchRequest`. The existing `Search*`
methods still accept go-ldap requests.

```go
rows, receipt, err := pinned.QueryWithProvenance(ctx, adclient.SearchRequest{
    BaseDN:     baseDN,
    Scope:      adclient.ScopeBaseObject,
    Filter:     "(objectClass=*)",
    Attributes: []string{"nTSecurityDescriptor;binary"},
    Controls: []adclient.SearchControl{{
        OID:         "1.2.840.113556.1.4.801", // AD SD Flags
        Criticality: true,
        Value:       []byte{0x30, 0x03, 0x02, 0x01, 0x04}, // DACL only
    }},
}, adclient.SearchOptions{SingleNamingContext: true})
if adclient.IsResultCode(err, adclient.ResultNoSuchObject) {
    // The base object does not exist.
}
```

Paging remains SDK-managed. A nil control value omits the value; a non-nil
empty slice sends a zero-length octet string. Critical controls are not
stripped. `ParseDN` and `DN.EqualOrAncestorOf` support structural containment
checks; `DN.RDNs` returns copies of the decoded components. Use `EscapeFilter`
on assertion values, not complete filters, and `ValidateFilter` to check
syntax offline. Both packages expose these helpers and LDAP result-code
inspection without requiring a direct go-ldap import.

`SearchWithProvenance` returns `([]Entry, EndpointProvenance, error)`;
`FindUniqueWithProvenance` returns `(*Entry, EndpointProvenance, error)`.
`SearchView` exposes both while retaining its copied search policy.
Existing `Search`, typed Users/Groups and `WithSearchOptions` continue to work.
`EndpointProvenance` contains:

- `Source` (`EndpointExplicit` or `EndpointDiscovered`).
- A copied `Endpoint` (logical hostname, explicit/advertised port, address hints).
- `DialAddress`, the elected numeric target passed to the dialer, and `Peer`,
  the connection's actual reported `RemoteAddr` where available.
- Instance-scoped `ConnectionID`, incremented for each actual elected socket;
  zero means no elected connection was observed for this result.

Each receipt belongs to its returned operation, not a racy last-operation
snapshot or timestamp inference. On error, rows/entries are cleared but
attempted-routing evidence may remain for diagnosis; that evidence does not
prove authentication succeeded or validate partial data. Receipts/configuration
copies are explicitly topology-disclosing opt-ins. No credentials, security
tokens, filters, wire or answer payloads are added to observations. Wire traces
remain actual attempts, not replayed receipts; `ad_pinned_resolve` times actual
resolver work only and overlaps the enclosing operation.

Protected RootDSE, explicit invocation-ID/USN, schema/category and caller-driven
ranged-attribute queries all use the same pin. Raw reads retain exact binary
values and attribute options; typed complete-value helpers still reject
incomplete ranges. Pinning does not implement automatic range aggregation;
bulk read profiles are described below. Read/retain the authenticated directory's `dnsHostName`,
`dsServiceName`, invocation-ID and relevant USNs with collection checkpoints.
Revalidate that metadata when `ConnectionID` changes. A logical hostname,
TLS/SPN match, numeric address or unchanged connection alone does **not** attest
one physical controller: aliases/load balancers, restarts and server changes
remain possible. The SDK does not manufacture physical-identity proof or
replication-consistency guarantees from configuration.

The [two-controller public fixtures](adclient/endpoint_test.go) and
[pinned lifecycle regressions](adclient/endpoint_lifecycle_test.go) qualify
TLS/sealed identity, ports, IPv6, metadata/binary ranges, failures, cancellation,
copies, concurrent receipts and borrowed ownership. A separate synthetic
SDK-credential fixture also exercises real test Kerberos/protected LDAP.
This is not live AD, production broker crypto or native Windows SSPI validation.

### Configurable bounded read profiles (Phase 3)

`adclient.ReadProfile` and `ldap.ReadProfile` are the same value type. Set
`ReadProfile` on `adclient.Options`, `ADOptions`, `KeytabOptions` or `ldap.Options`.
Constructors reject invalid profiles before
network work with `ErrInvalidReadProfile`. `DefaultReadProfile()` returns the
finite defaults; `ldap.ValidateReadProfile` returns a normalized copy.
`Client.ReadProfile()` and `SearchView.ReadProfile()` inspect effective
configuration without admission or I/O.

```go
bulk, err := owner.WithReadProfile(adclient.ReadProfile{
    PageSize: 750,
    MaxEntries: 20000,
    MaxBytes: 64 << 20,
    MaxAttributes: 512,
    MaxValues: 65536,
    MaxFrameBytes: 8 << 20,
    OperationTimeout: 30 * time.Second,
})
// Check err; close bulk before an SDK-owned parent's credentials.
// The owner and bulk have independent LDAP sessions and admission queues.
```

`WithReadProfile` creates a separately closed lane borrowing the same locator,
authentication, endpoint configuration, trust, dialer and hooks. It does not
mutate the parent's profile or shared owners. `PinOptions.ReadProfile` optionally
points to a profile copied at construction; nil inherits the parent's profile.
Pinned terminal-failure/no-replay semantics remain unchanged. A new lane/pin
explicitly restarts a sequence; profiles grant no authorization.

| Field | Default | Valid nonzero range / scope |
|---|---:|---|
| `PageSize` | 256, capped by `MaxEntries` | 1-4096, not above `MaxEntries`; automatic paging only |
| `MaxEntries` | 1000 | 1-100000 across the complete read |
| `MaxBytes` | 16 MiB | 1 KiB-256 MiB estimated retained entry/control memory across all pages |
| `MaxAttributes` | 128 | 1-4096 per entry; also bounds typed attribute projection |
| `MaxValues` | 8192 | 1-1048576 across entries/attributes in one LDAP response/page |
| `MaxFrameBytes` | 1 MiB | 1 KiB-64 MiB per decrypted LDAP message, before BER decoding |
| `OperationTimeout` | 5 seconds | Positive, at most 5 minutes, for the complete facade operation |
| `IgnoreSearchReferences` | false | Explicitly discard search-reference messages without following their URLs; final LDAP result errors still fail |
| `KeepPermissionRejectedSession` | false | Retain a healthy protected connection after a complete insufficient-access reply for caller-owned ACL fallback; never replay the rejected request |

Numeric zero selects a finite default, never unlimited work. An explicitly
supplied automatic `PageSize` larger than `MaxEntries` is an error, not silently
clamped. Frame, retained-memory, attribute and value limits are independent:
raise each relevant limit for a wide object. BER node bounds grow with permitted
attributes/values; structural depth, authentication-token and sealed-record
protection limits remain bounded.

Retained bytes use the existing complete-reader estimate: DN length plus 128,
each attribute name length plus 96, each dependency string/byte value
representation length plus 32, and paging cookie length plus 32 once per page.
Both retained value representations count toward bytes, but each logical value
counts only once toward `MaxValues`. This is not raw payload size or a promise
of exact process allocation. Entry/control bytes and entries accumulate across
pages; value counts reset per response. Raw reads preserve binary values and
attribute options. Typed complete-value helpers still refuse incomplete ranges;
no automatic range aggregation or mutation API is added.

**Paging and completeness:** `PagingAutomatic` is the zero/default policy:
base-object reads are unpaged, one-level/subtree reads require complete paging
receipts. `PagingUnpaged` explicitly permits bounded one-level/subtree reads
and requires `PageSize == 0`; these reads reject paging response controls.
Base reads retain compatibility with one empty paging receipt, never progress
or multiple entries. Caller paging controls (including zero-size controls) are
rejected before LDAP connection work rather than stripped. Nonpaging request
controls, including Microsoft SD Flags and Show Deleted, are copied/preserved.
Unsupported response controls fail explicitly and match
`ldap.ErrUnsupportedResponseControl` / `adclient.ErrUnsupportedResponseControl`.
Missing/duplicate/repeated/stalled receipts, oversized pages, final referral results and
capacity/protocol errors clear results; no successful first-N inventory exists.
A smaller request `SizeLimit` still applies.

Search-reference messages are rejected by default. From SDK `ad/v0.8.8`,
`KeepPermissionRejectedSession: true` supports explicit SACL-to-DACL fallback
within a pinned controller sequence. `ErrPermissionRejected` marks only a
complete LDAP insufficient-access response on a retained healthy connection;
the original typed LDAP error is preserved and partial rows are discarded.
Each subsequent read still requires fresh broker admission. Cancellation,
authentication invalidation, malformed/incomplete responses and other LDAP
errors remain terminal. The default continues to discard failed sessions.

`IgnoreSearchReferences: true` explicitly preserves legacy consumers that read
one naming context and discard references to other naming contexts. This never
follows a referral, discovers another endpoint, replays a request or suppresses
a final server error. References are discarded, not retained or returned;
at most `MaxEntries` reference messages are accepted per response/page.
This opt-in does not claim forest-wide completeness. Frame and operation
budgets still apply. The selected policy is immutable and lane/profile scoped.

**Timing and ownership:** the facade budget starts before queue admission and
covers discovery, broker authorization, connection, credential/service-ticket
acquisition, metadata reads and all pages without restarting. An earlier
caller deadline always wins. SDK LDAP response/handshake work uses the remaining
finite context rather than a competing dependency timer, preserving
`errors.Is` cancellation/deadline attribution. Shared default producers receive
the profile budget without copying broker grants or arbitrary application
context values. The software Kerberos cache runs one acquisition per credential
and generation. A longer-profile caller that joins a shorter producer can
retry after that producer's own deadline, within the caller's original budget;
provider rejections are not retried by the cache. Software service-ticket
acquisition uses the same scoped budget while waiting for the lease and
exchanging with the KDC. Last-waiter cancellation and joined Close remain
intact.

Independent attempt/policy limits remain: numeric connection attempts have a
two-second cap; DNS attempts and topology refresh retain their configured
limits. `NewAD` chooses an omitted owned DNS total lookup timeout from the
profile, capped at 30 seconds; explicitly configured DNS timeouts are unchanged.
Its discovery-cache producers honor the scoped profile rather than a hidden
five-second ceiling. A later `WithReadProfile` cannot widen an existing borrowed
DNS/topology owner's configuration or explicitly configured producer cap;
configure shared owners appropriately before constructing lanes. No profile
guarantees that an independently bounded or failed endpoint will succeed.

Existing name-free hooks, correlation, complete-response accounting and
borrowed callback ownership are unchanged. Early capacity/decoder rejection is
a failed attempt, not a fabricated completed response. Profiles add no cache,
probe, replay, background worker or payload logging.

**Migration:** zero/default options preserve finite ordinary-read limits.
Legacy `ldap.Options.PageSize`/`MaxEntries`/`MaxBytes` remain supported, but cannot
be mixed with a nonzero `ReadProfile`; their validated legacy page clamping
remains. Use keyed option literals. Replace caller paging controls with the
explicit policy and size fields; no paging control is silently discarded.
Public TLS/sealed fixtures qualify 1500-entry binary reads, 151-attribute
objects, more than 8192 values, exact frame/memory boundaries, a real lookup
longer than five seconds, shared discovery budgets, independent lanes and
cancellation. These are synthetic tests, not live AD or native SSPI verification.

### Public capability integration (Phase 4)

The [external consumer fixture](../integration/library-consumers/combined/capabilities_test.go)
is in a separate Go module and imports only public SDK APIs, canonical LDAP
request/control types and a test-side BER encoder. It combines the Phase 1-3
surfaces instead of qualifying each capability through isolated mocks:

| Capability | Public surface / combined evidence |
|---|---|
| Application admission | `Options.Authentication`, `Authenticator.Acquire`, immutable generation leases; every warm read acquires a grant |
| Shared infrastructure | One borrowed `discovery.Locator`, broker, trust and concurrent-safe hooks across all lanes |
| Independent reads | `WithReadProfile`; a stalled bulk read does not block an ordinary warm session |
| Explicit collection | `Pin`, `Endpoint`, `TargetFromContext`; the application can reject a target before resolution/authentication/wire work |
| Complete inventory | Two 600-entry pages, 1200 binary objects; request controls/options preserved, capacity errors return no subset |
| Controller checkpoints | Protected RootDSE/NTDS settings reads, invocation bytes and USN, with per-read `EndpointProvenance` |
| Revocation/recovery | Idle invalidation retires warm sessions; interrupted pins remain terminal and retain the complete guarded cause |
| Ownership/observations | Grants released once, contexts deleted, sibling/parent Close isolation, paired scopes and exact actual LDAP attempt counts |

Application-owned broker composition remains explicit; `NewAD` is not changed
to adopt or mutate an application's broker:

```go
ordinary, err := adclient.New(adclient.Options{
    Locator: sharedLocator,
    Authentication: applicationBroker,
    Realm: "CORP.EXAMPLE",
    Principal: "collector@CORP.EXAMPLE",
    Trust: trust,
    Protection: "tls",
    Hooks: applicationHooks,
})
// Check err and retain ownership of sharedLocator/applicationBroker.
bulk, err := ordinary.WithReadProfile(adclient.ReadProfile{
    PageSize: 600, MaxEntries: 20000, MaxBytes: 64 << 20,
    MaxAttributes: 512, MaxValues: 65536, MaxFrameBytes: 8 << 20,
    OperationTimeout: 30 * time.Second,
})
// Check err; ordinary and bulk do not share a queue or LDAP session.
collection, err := bulk.Pin(adclient.PinOptions{
    Endpoint: adclient.Endpoint{
        Hostname: "dc01.corp.example", Port: 389,
        Addresses: []netip.Addr{netip.MustParseAddr("192.0.2.20")},
    },
})
// Check err; collection inherits the copied bulk profile.
// Close collection, bulk and ordinary independently with a fresh cleanup
// context, checking every Close error, before retiring shared infrastructure.
```

The [broker contract](#application-owned-broker-authentication-phase-1),
[pin contract](#explicit-endpoints-and-pinned-dc-sequences-phase-2) and
[profile table](#configurable-bounded-read-profiles-phase-3) own exact validation,
defaults/maxima, limit scopes, paging and errors. Migration uses keyed options
and independent lanes, not global configuration, pooled raw connections or
credential-file export. A borrowed lane cannot widen shared DNS/credential
owner policy. A `SearchView` is a copied read policy on the same lane, not a
new queue; use `WithReadProfile`/`Pin` for independent sessions.

**Result handling:** only an error-free complete read validates its rows.
Capacity/referral/paging/protocol failures never validate a first-N inventory.
Interpret `directory.ErrNotFound`/`ErrAmbiguous` separately from transport failure.
Caller cancellation retains `errors.Is(context.Canceled)`; generation revocation
matches `ErrAuthenticationInvalidated` and its supplied cause. An interrupted
pin also matches `ErrPinnedFailed` on the initial and later terminal returns.
Idle/pre-wire denial can recover with a strictly newer generation; an interrupted
pin cannot. Explicitly restart and revalidate directory metadata after a
terminal failure, rather than continuing old collection checkpoints.

Provenance is per operation. `ConnectionID` belongs to one client instance,
not a globally unique physical controller; a newly constructed pin can start
at the same ID. Retain an application lane/collection identity alongside it.
Re-read authenticated RootDSE, NTDS invocation ID and relevant USNs when the
connection/generation changes. Logical hostname, certificate/SPN, numeric peer
and a single connection are not proof of replication consistency or physical
DC identity behind an alias/load balancer.

**Qualification and limits:** `make sdk-combined-consumer-check` maintains
format/tidy, vet, Staticcheck, golangci-lint and three shuffled race executions.
The new scenario runs over real TLS verification and a toy sealed-record
protocol. Its opaque broker/security contexts test admission, confidentiality
negotiation and lifetime contracts, **not production Kerberos cryptography or
TLS channel-binding implementation**. Do not copy these test contexts into an
application. SDK/root synthetic Kerberos regression fixtures remain separate.
The fixture's discovery resolver is an in-process routing fixture, not measured
DNS wire work; NewAD DNS qualification/cache behavior remains covered by its
existing integration tests. No performance improvement or benchmark claim is made.

Validation commands (from the repository root, with its supported Go toolchain):

```sh
go -C integration/library-consumers/combined test -race -short -shuffle=on -count=20 -timeout=120s -run '^TestPublicReadCapabilitiesTogether$' ./...
go -C ad test -race -short -shuffle=on -count=10 -timeout=120s ./adclient -run '^TestPinnedInterruptedGenerationRetainsFinalAuthorizationCause$'
make sdk-combined-consumer-check
make sdk-check
go test -race -short -shuffle=on -count=2 -timeout=180s ./internal/librarycontract
make build vet
# Compilation only, not execution of Windows binaries:
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go -C integration/library-consumers/combined test -exec /usr/bin/true ./...
GOOS=windows GOARCH=arm64 CGO_ENABLED=0 go -C integration/library-consumers/combined test -exec /usr/bin/true ./...
```

Native Windows SSPI endpoints/timings, production broker/channel-binding
cryptography, live AD interoperability, range aggregation and replication
consistency remain unverified or application-owned. The separate consumer module
uses a local SDK replacement for source qualification; this does not certify
a newly published/archive revision. No opsctl/ztmail adoption, new cache,
automatic replay, release/tag/push or mutation implementation is included.
The [deferred mutation proposal](../GO_LIBRARY_DESIGN.md#deferred-mutation-proposal-not-implemented)
records the next read-adoption blocker without expanding this phase.

### Bounded discovery reuse and migration from v0.5.0

`NewAD` now enables instance-owned, memory-only discovery caching automatically.
No consumer deduplication, disk store, background refresh or configuration
change is required. Fresh sequential `Locate` calls reuse current role/site
topology; LDAP and Kerberos retain distinct SRV questions but share identical
DC host A/AAAA and alias questions. Generic borrowed resolvers and
`discovery/addns.New` retain their existing cache-free behavior.

The public adapter inventory is:

```go
type CacheOptions struct { MaxEntries, MaxBytes int }
func NewCached(*addns.Client, CacheOptions) (*Resolver, error)
func (*Resolver) Close(context.Context) error
```

Separately composed callers close `NewCached` before its borrowed DNS owner.
`NewAD` owns and closes that adapter automatically; borrowing an AD client
neither changes its policy/hooks nor creates a new cache.

- **Freshness:** discovery reuse expires at the earliest required SRV,
  address, CNAME or expected-family negative dependency. TTLs start before
  question exchange, not after it. Zero-TTL questions are not retained and
  prevent persistent topology reuse. Negatives require existing consistent,
  relevant SOA proof and expire at the minimum of SOA TTL, SOA MINIMUM,
  alias-chain TTLs and one minute. No negative evidence means no negative
  cache entry.
- **Atomicity:** complete host/SRV validation precedes publication of newly
  fetched questions. Cancellation, deadlines, transport/protocol failures,
  inconsistent families and other partial failures publish no new answers.
  Previously valid independent entries are not erased by a failed lookup.
  Partial discovery/site/address issues do not become reusable successful
  topology, even when individual DNS dependencies remain valid.
- **Invalidation:** DNS generation changes discard the question store and
  invalidate dependent topology. Qualification expiry or due topology refresh
  also prevents locator reuse. `owner.Refresh` invalidates discovery once,
  requalifies DNS and freshly rebuilds both roles without discarding its newly
  refreshed sibling role. Standalone adapter `Invalidate(name)` conservatively
  invalidates **all** its discovery questions/leases; `Refresh` also forwards
  DNS requalification. Older in-flight work cannot repopulate invalidated/newer
  state. Already admitted overlapping operations may finish their validated
  result; subsequent calls must revalidate. There is no stale-on-error mode.
- **Bounds/lifecycle:** defaults are 4096 question entries and 16 MiB encoded
  packet/key accounting (not a total-process RSS limit); supported ranges are
  1–1,000,000 entries and 4096 bytes–1 GiB. Returned data is caller-owned.
  At most 32 adapter callers share finite producers (five seconds by default,
  or the scoped AD read-profile budget); equivalent
  normalized host/SRV calls coalesce. One canceled waiter does not cancel
  surviving waiters; the last waiter cancels/joins work. Temporary validation
  staging is bounded by the DNS alias/question/response limits and admission.
  Close stops admission, drains producers/callers and releases answer/dependency
  cache state; bounded final discovery inventory remains available.
- **Health/policy:** topology hits use the current route-health ordering and
  admission/backoff; they do not reset health, replay LDAP reads, or pin a failed
  endpoint. Namespace/policy isolation follows the immutable borrowed DNS owner;
  role/site questions remain separate. Only qualified data answers are cached,
  never bootstrap evidence or an ambient resolver's answers. Optimistic
  successful resolution adds no external recursion probes.
- **Observations/privacy:** cache hits emit no wire summary, exchange event,
  attempt trace, fresh peer evidence or reusable DNS diagnostic receipt.
  Operation traces remain paired; question operations on adapter hits can have
  no child wire work. Full topology hits emit only the caller's discovery
  operation, not a producer/publication or duplicate advertisements. Hooks
  remain borrowed and run outside cache locks; no extra names or payloads are
  logged. Existing topology/query-name opt-ins retain their privacy semantics.

The synthetic protected-LDAP/KDC `NewAD` integration fixture measures actual
DNS exchanges, not logical calls:

| Workflow | v0.5.0-style cache-free control | `NewAD` |
|---|---:|---:|
| Cold authenticated RootDSE | 14 | 9 |
| Three subsequent canonical-user reads, additional | 9 | 0 |
| Total through those reads | 23 | 9 |

The control reconstructs the original cache-free adapter composition; it is
not a benchmark of an old release binary or a live AD deployment. Necessary
remaining wire work includes cold bootstrap/qualification, distinct role/site
SRV questions, TTL/zero-TTL expiry, explicit refresh, changed DNS generations,
capacity eviction and incomplete discovery. Direct application DNS still
performs fresh wire work (two A/AAAA exchanges per host lookup in this fixture).

For the canonical-mail workflow:

With no explicit `BaseDN`, the first lookup obtains `defaultNamingContext` from
a protected, unpaged RootDSE read, then runs the strictly paged canonical-user
subtree lookup on the same LDAP session. This scope policy is independent of
keytab, FILE ccache or Windows SSPI credential acquisition. Synthetic verified
TLS and GSS-sealed composition fixtures qualify this sequence; cross-compiling
Windows tests is not native SSPI execution or live AD validation.

```go
user, err := owner.Users().FindBySAM(ctx, "alice")
if err != nil {
    return "", err
}
return user.CanonicalMail()
```

### Confine AD searches to one naming context

The default `Search` and directory helpers retain their existing policy:
referrals are rejected, never followed. To ask AD not to generate continuation
referrals, explicitly select a per-search policy:

```go
rows, err := owner.SearchWithOptions(ctx, request, adclient.SearchOptions{
    SingleNamingContext: true,
})
```

For ztmail-style canonical-mail lookup, use the same policy through a borrowed
directory view; no hand-built Microsoft controls or duplicate filter logic:

```go
func canonicalMail(ctx context.Context, owner *adclient.Client, account string) (string, error) {
    local := owner.WithSearchOptions(adclient.SearchOptions{
        SingleNamingContext: true,
    })
    user, err := local.Users().FindBySAM(ctx, account)
    if err != nil {
        return "", err
    }
    return user.CanonicalMail()
}
```

`SearchView` also implements `directory.Searcher` and `directory.UniqueFinder`:
use `directory.FindUnique(ctx, local, explicitBaseDN, selector, attributes)` for
an explicit naming-context base, or `local.FindUnique` for the client's configured
or verified default base. `local.Groups()` reuses the existing typed group reads.
Options are copied into the immutable view. Scoped and ordinary consumers can
share the same client concurrently without changing each other's policy.
The view owns nothing: close only `owner`; credentials, discovery, protected
LDAP sessions, deadlines, capacity bounds and observation hooks are unchanged.
There is deliberately no competing client-wide default or override precedence.

The policy sends Microsoft's
[LDAP_SERVER_DOMAIN_SCOPE_OID](https://learn.microsoft.com/en-us/previous-versions/windows/desktop/ldap/ldap-server-domain-scope-oid)
(`1.2.840.113556.1.4.1339`) as **critical and value-less** on every search page.
It confines the search to the naming context containing its base; it does not
validate that an arbitrary caller-specified base is the default domain.
Raw scoped searches require a nonempty valid base and base-object, one-level or
subtree scope. A typed/default-base lookup first reads RootDSE unpaged and
without this control, if necessary, then scopes the actual directory search.
Use ordinary `owner.Search`/`directory.RootDSE` for raw empty-DN metadata reads.
Nonempty base-object reads remain unpaged even with the policy.

Compatible caller controls are preserved and paging remains SDK-managed.
Caller requests, attribute/control slices and control objects are not mutated.
With the policy enabled, one equivalent `*ldapwire.ControlString` with this OID,
criticality true and empty value is normalized into one owned control;
duplicates, noncritical/value-bearing or other domain-control representations
return `adclient.ErrSearchPolicy`. No criticality is silently downgraded.
Existing `Search` calls keep their explicit-control behavior when no typed
policy is enabled. Supplied paging/nil controls remain invalid on the AD API.

A server rejection of the critical control is returned with its LDAP result
code (for example `LDAPResultUnavailableCriticalExtension`); there is no
unscoped retry or partial-result fallback. Unexpected referrals remain errors
even when the policy is enabled. `errors.Is(err, adclient.ErrReferralRejected)`
(also available as `ldap.ErrReferralRejected`) distinguishes SDK referral
rejection from a server-originated refusal. The bounded referral rejection
retains its legacy LDAP unwilling-to-perform classification for compatibility,
but its redacted message explicitly identifies the SDK; no referral URL or
payload is included. `ldapwire.IsErrorWithCode` still identifies server result
codes. A completed exchange may precede a failed complete-result validation;
per-page server/peer attribution remains available through the existing hooks.

This is **naming-context confinement, not referral chasing or forest-wide
search**. `directory.ErrNotFound` means absent in the selected naming context.
Cross-domain/forest lookup needs a separately designed search policy; never
silently broaden a failed or empty search. The SDK does not contact referral
URLs, forward credentials, introduce ambient DNS routing or downgrade TLS/GSS.
Synthetic Linux TLS/GSS-sealed fixtures cover scoped paging, session reuse,
concurrent policy isolation, refusal/completeness checks and canonical mail.
Windows amd64/arm64 test cross-compilation is not native Windows SSPI or live
AD validation.

`CanonicalMail` chooses exactly one uppercase `SMTP:` value in
`proxyAddresses`; only if none exists does it fall back to one `mail` value.
Lowercase `smtp:` aliases and UPNs are never fallback recipients. Duplicate
primary/mail values, repeated attribute blocks, malformed SMTP aliases and
mixed-case SMTP prefixes return explicit errors. A different valid `mail`
does not override a primary. Mail-less Users/Groups remain valid metadata
objects; explicit mail selection returns `ErrMissingAttribute`. Selected
mailboxes preserve stored spelling and must be printable ASCII bare addresses
of at most 254 bytes, without whitespace, display names or header injection.
`ErrInvalidMail` also matches `ErrMalformed`.
Ranged/optioned proxy or mail projections return `ErrIncompleteAttribute`
(also `ErrMalformed`), never a fallback recipient. Callers needing ranged
attribute retrieval must explicitly assemble a complete bounded projection.

`Close` drains LDAP, owned credentials, service discovery and AD DNS. Do not
close borrowed leaf references or use them after starting application cleanup.
`New` still borrows owners; `NewKeytab` retains its existing explicit-DNS/cache
policy and does not silently adopt AD DNS. Its `DNS()` accessor reports that
AD-aware DNS requires `NewAD`. The existing mail command retains its explicit
DNS flags but now uses typed Users and canonical-mail selection.
None of these APIs provisions credentials, exports ticket/key bytes or writes
LDAP. Explicit password credentials obtain a TGT for the shared ticket and
protected LDAP paths.

For password-based TGT retrieval, pass an explicitly selected password source:

```go
owner, err := adclient.NewAD(adclient.ADOptions{
    DNS: dnsOptions,
    Credentials: kerberos.Options{
        Source:    kerberos.SourcePassword,
        Principal: "alice",
        Password:  password, // supplied by the application, never hardcoded
    },
    Trust: trust,
})
if err != nil {
    return err
}
lease, err := owner.Credentials().Acquire(ctx)
if err != nil {
    return errors.Join(err, owner.Close(context.Background()))
}
lease.Release()
return owner.Close(context.Background())
```

The realm defaults to the AD DNS domain. Acquisition performs Kerberos
password preauthentication through the composed KDC route, not LDAP simple
bind. Bootstrap uses a verified AS exchange, not a temporary login session
with a renewal worker racing its teardown. TGTs are cached in memory and
reacquired on demand; no renewal worker,
keytab or ccache file is created. The password is immutable for that owner and
retained until Close completes; create a new owner to change it. Close drops
the SDK's password reference, but Go strings cannot guarantee secure erasure
of the application's or runtime's copies. Passwords must not be logged or
included when formatting options.

### Explicit Linux FILE credential caches

`kerberos.ResolveFileCCache(override)` selects a cache name without opening or
creating the cache. Use its result for `kerberos.Options{Source:
kerberos.SourceCCache, CCache: path, KDCProvider: provider}` on a later sign-in,
or pass it to `lease.SaveTGT(ctx, path)` after a password sign-in. This is
opt-in: existing credential discovery, acquire, bind, refresh, release and
close do not start using this resolver or write a cache implicitly.

Selection is the first nonempty explicit override, then `KRB5CCNAME`, then
`[libdefaults] default_ccache_name` in the profile selected by `KRB5_CONFIG`
or `/etc/krb5.conf`. The override and environment are literal. The profile
must be a single absolute regular file (at most 1 MiB) understood by the
pure-Go Kerberos parser, with one explicit default setting. Profile lists,
includes, modules and distro-specific compiled defaults are not inferred.
The configured name supports `%{uid}`, `%{euid}` and `%{TEMP}` (Go's
`os.TempDir`); other parameter forms, including `%{username}`, are not
supported. Only clean absolute paths, bare or prefixed with `FILE:`, are
accepted. Unsupported selections and missing defaults return
`ErrCCacheDestination`, with no fallback or guessed `/tmp` location.

For example, with a password-configured `*kerberos.Credentials` owner and a
trusted LDAP endpoint and service principal supplied by the caller:

```go
lease, err := owner.Acquire(ctx)
if err != nil {
    return err
}
defer lease.Release()

security, err := lease.NewSecurityContext(ctx, spn) // e.g. ldap/dc.example.test
if err != nil {
    return err
}
conn, _, err := (adldap.SocketDialer{}).DialSealed(ctx, endpoint, adldap.SealedBind{
    Client: security, SPN: spn, // DialSealed consumes the context.
})
if err != nil {
    return err
}
defer conn.Close()

if persist {
    path, saveErr := kerberos.ResolveFileCCache(override)
    if saveErr == nil {
        saveErr = lease.SaveTGT(ctx, path)
    }
    if saveErr != nil {
        reportCacheWarning(saveErr) // Application policy: the bind is still valid.
    }
}
// Continue using the bound connection.
```

`SaveTGT` serializes only the original password-acquired TGT and its reuse
metadata, not service tickets, even if they were acquired for the bind. It
does not contact the KDC or renew credentials. It is supported on Linux with
`CGO_ENABLED=0`. The SDK does not expose ticket or key material through the API.

Publication creates a mode-`0600` file owned by the effective OS user. Parent
directories must be owned by that user or root, cannot be symlinks, and must
be sticky if group/other writable. Use a user-controlled local directory.
The SDK syncs the complete staged file and atomically publishes with Linux
no-replace rename. The filesystem must support that operation; the parent
directory is not synced for crash durability. Cancellation observed before
rename prevents publication; a successful rename wins over concurrent or
later cancellation. Filesystem syscalls are not interruptible by the context.
A process crash can leave a private staging file. Once published, the cache
is independent of the lease or process lifetime.

`SaveTGT` stays **create-only**. It returns `ErrCCacheExists` without opening
or altering any existing entry. Concurrent creation is no-clobber.

Check `errors.Is` for `ErrCCacheUnsupported` (platform, credential source or
snapshot), `ErrCCacheExists` (create-only destination exists), `ErrCCacheUnsafe` (unsafe
destination), `ErrCCachePublish` (filesystem failure), `ErrClosed`, `ErrExpired`,
`ErrCredentialsChanged` and the standard context errors. Errors redact cache
contents and filesystem diagnostics. Fresh-process protected bind against an
isolated test realm remains to be qualified.

#### Opt in to updating an existing cache

After a verified bind, use the same password lease and an explicit policy:

```go
path, err := kerberos.ResolveFileCCache(override)
if err == nil {
    _, err = lease.SaveTGTWithPolicy(ctx, path, kerberos.CCacheCreateOrMerge)
}
if err != nil {
    reportCacheWarning(err) // The successful bind remains valid.
}
```

- `CCacheCreateOnly` (zero) is equivalent to `SaveTGT`.
- `CCacheCreateOrMerge` creates a missing cache or merges the home-realm TGT.
  It matches both the parsed client and server identities, collapses duplicate
  matches, and retains an existing usable TGT if its effective start time is
  later (or, on equal starts, its expiry is at least as late). It preserves
  unrelated tickets, configuration entries, and the original FILE header,
  including its clock offset. It does not import post-bind service tickets.
- `CCacheReplace` is destructive. It requires a valid, existing same-principal
  cache and replaces it with the original lease snapshot, discarding all
  other entries even if the existing TGT was newer. A missing file returns
  `fs.ErrNotExist`. Do not use this policy as a fallback from merge.

The result is `CCacheCreated`, `CCacheUpdated`, or `CCacheUnchanged` (no
rewrite); on error it is zero and this call did not publish. Both update
policies require a private, regular, effective-user-owned file with one
link. They accept only losslessly decoded v3/v4 caches, up to 4 MiB, and
compare primary realm and principal components exactly. They reject unsafe
files or paths (`ErrCCacheUnsafe`), malformed or unsupported caches
(`ErrCCacheInvalid`), different principals (`ErrCCachePrincipalMismatch`),
and unknown policies (`ErrCCachePolicy`). No rejected cache is recreated.

Use a local filesystem. `SaveTGTWithPolicy` stages and syncs a private file
and atomically renames it; it does not truncate the old file or sync the
parent directory. It takes a shared FILE record lock on the old inode but
still requires other writers to be quiescent: a writer with the old inode
open can otherwise finish after the rename and lose its update. The path
check is not a compare-and-swap. Both update APIs also use a nonblocking
parent-directory `flock` to serialize SDK TGT publications, so different cache
names in that directory can contend. Directory contention or detected path
replacement returns `ErrCCacheConflict`. Create-only calls do not clobber.
Cancellation observed before publication prevents it; a successful rename
wins over concurrent or later cancellation.

Use `lease.SaveTGTInPlace(ctx, path, kerberos.CCacheCreateOrMerge)` instead
when other processes need to read or append to the **same inode** while the
TGT is updated. This mode requires an owner-writable cache. It holds a
whole-file POSIX write lock through rewrite and sync. It preserves the
header and unrelated entries on merge, but does not offer crash atomicity
or protect unlocked readers. On failure it tries to restore the prior bytes;
`ErrCCacheIntegrity` means that restoration or its sync failed. Cancellation
does not interrupt a mutation that has already started.

Neither mode protects against external unlink or rename, including MIT
operations that reinitialize or replace the FILE path. Traditional POSIX locks
also cannot protect against unrelated code in the **same process** closing
another descriptor for that inode. Do not mix independent FILE implementations
in the same process while these operations are running.

#### Reuse and optionally persist service tickets

On Linux, FILE-backed leases check usable in-memory tickets and then the
current same-principal FILE cache before asking the KDC. This applies to
`ServiceTicket` and the security-context constructors. A newly acquired TGS
stays in memory; to also append it to the cache, set
`kerberos.Options.CCacheWriteBack` to `true`. The destination is the lease's
FILE source or, for a password lease, the last path successfully saved by
that lease. Saving the TGT does not retroactively persist tickets already
acquired during the bind.

Append validates the destination again, writes a single FILE v4 record under
an exclusive record lock, skips equivalent or newer usable records, and
preserves the original bytes. It does not compact expired records. Reads use
a shared record lock. Optional service-ticket lookups and appends each use a
250 ms lock-wait budget, bounded by the caller's context. Lookup failures are
observable as `ccache_ticket_lookup`; append failures are observable as
`ccache_write_back` through `Options.Hooks`. Neither optional cache failure
discards a usable ticket. Acquiring again after FILE contents change still
uses the SDK's existing source-generation checks.

The write-back option requires Linux; a non-Linux constructor rejects it
with `ErrCCacheUnsupported`. No production path requires CGO or invokes
Kerberos tools. Run the synthetic MIT reader check with
`ADBIND_TEST_MIT_KLIST=1 go test ./kerberos -run '^TestFILEServiceTicketWriteBack$'`
from the SDK module. Live protected LDAP bind in an isolated realm remains
separate.

### Credential sources and principal discovery

`kerberos.Options.SourceMethods` and `PrincipalMethods` are copied ordered
allowlists. Nil lists use automatic defaults; explicitly empty lists disable
all methods; omitted methods are disabled. Default sources prefer a configured
keytab, a configured CCache (otherwise KRB5CCNAME FILE cache), then Windows SSPI.
Password login is never an automatic fallback: select `SourcePassword` or
include it in an explicit `SourceMethods` list. It requires a nonempty password,
explicit principal and KDC provider (supplied by `NewAD`). As with other
sources, an explicitly empty allowlist disables even the selected source.
Both file paths may be configured; ordering determines preference. Default
principal methods are `PrincipalExplicit`, `PrincipalSelectorMethod`,
`PrincipalSource`. The selector applies only to keytabs.

Initial discovery can fall back after missing, invalid, expired or rejected
sources. `SourceStatus()` exposes detached attempted-method errors even after
successful fallback; observation hooks also report source/principal attempts.
If none succeeds, Acquire returns joined failures. Syntactically invalid
enabled configuration is rejected at construction. Cancellation, owner closure
capacity failure and incomplete native cleanup are not alternative-credential
discovery signals. Native cleanup ownership is retained for Close retry.

Only successful source/path/principal selection is pinned for the owner's
lifetime. Later failures retire old file generations and return errors, never
switch sources or principals. Failed initial discovery can be retried after
repair. Explicit principal/realm constrain every candidate, even if explicit
principal selection is disabled or reordered. `SourceKeytab`, `SourceCCache`
`SourceSSPI` and `SourcePassword` narrow the allowlist to one explicitly selected source; they
do not override a method disabled by the list.

```go
credentials := kerberos.Options{
    Keytab: "/secure/app.keytab",
    CCache: "FILE:/run/user/1000/app.ccache",
    SourceMethods: []kerberos.Source{kerberos.SourceCCache, kerberos.SourceKeytab},
    PrincipalMethods: []kerberos.PrincipalMethod{kerberos.PrincipalSource},
}
// Or disable OS bootstrap while keeping explicit DNS endpoints:
dnsOptions.BootstrapMethods = []addns.BootstrapMethod{addns.BootstrapExplicit}
```

- **Keytab:** requires an absolute path and a KDC provider (wired by NewAD).
  Principal may be explicit, or an application `PrincipalSelector(ctx, entries)`
  can select a fully qualified identity from detached nonsecret metadata.
  Without either, exactly one distinct principal matching explicit constraints
  must exist during initial discovery. Replacement reuses the pinned principal,
  without reentering the selector. The selected
  principal must have usable AES keys and match any configured realm.
- **External ccache:** CCache accepts an absolute path or `FILE:/absolute/path`;
  `SourceCCache` with no path consults KRB5CCNAME. The default cache principal
  supplies identity; an explicit principal must match. Private regular files
  are bounded to 1 MiB and copied into owned memory. The SDK never writes,
  renews, chmods or destroys the borrowed file. Cached service tickets work
  without a KDC provider; uncached services require a usable TGT and provider.
  Service-only caches cannot obtain uncached tickets. The external application
  owns renewal/replacement; replacement or invalidation retires old leases.
- **Windows SSPI:** uses Kerberos only under the current process logon, refuses
  thread impersonation, discovers the acquired credential's principal, and
  checks explicit identity/realm constraints. NTLM and alternate authorization
  identities are not fallback mechanisms. Tickets/security contexts remain
  opaque native operations; no OS credential cache is exported or destroyed.
  LDAP TLS supplies verified endpoint channel bindings; sealed LDAP requires
  mutual authentication, integrity/confidentiality, AES-sized keys and bounded
  RFC 4121 records. Delete all native contexts and release leases before Close;
  cleanup failures remain observable and can be retried.
  MaxClients bounds concurrently checked-out native credentials (default 16);
  up to 64 native security contexts are admitted separately, so MaxClients=1
  still permits a context. Native SSPI calls cannot be forcibly interrupted;
  cancellation is checked around them and timed-out Close reports an
  incomplete drain rather than releasing in-use handles.

```go
// Read-only external cache, identity discovered from its default principal.
credentials := kerberos.Options{CCache: "/run/user/1000/app.ccache"}

// Or explicit Windows current-logon SSPI:
credentials = kerberos.Options{Source: kerberos.SourceSSPI}

// Or automatic KRB5CCNAME FILE cache / Windows SSPI selection:
credentials = kerberos.Options{}
```

These options can be passed directly to `adclient.ADOptions.Credentials`.
Standalone `kerberos.New` uses the same source policy. `Lease.Identity()` returns
only source/principal/realm metadata. A borrowed LDAP GSSAPI binder may omit
its realm and derive it from the acquired lease.

SSPI shares native primitives with the legacy application's machine transport,
but does not relax that transport's virtual-account checks or W19 release gate.
Linux synthetic cache/LDAP and mocked SSPI contracts plus Windows cross-builds
are qualification evidence, not native Windows/domain-joined certification.

The independent combined consumer qualifies raw/typed/ticket access, separate
owners and cleanup failures. Its explicit Linux `--qualify` mode requires a
non-root process and externally coordinated private DC/keytab replacement.
The same workflow runs against copied-source and replacement-free archived
executables. This is offline synthetic qualification, not live AD or native
Windows certification.

See the runnable [admail example](examples/admail) and the
[independent consumers](../integration/library-consumers). The example resolves
one recipient; it does not implement SMTP delivery or sendmail compatibility.

## Read-only service-ticket metadata

**Released in `ad/v0.7.0`:** these diagnostic additions are not present in
`ad/v0.6.0` or earlier. No ztmail/opsctl application was modified.

Public diagnostic API inventory:

- `Ticket.Metadata() TicketMetadata`: snapshot returned by `Lease.ServiceTicket`.
- `SecurityContextTicketMetadata(SecurityContext) TicketMetadata`: read the
  snapshot associated with the **same context used for authentication**.
- Optional `TicketMetadataProvider` with `TicketMetadata() TicketMetadata`.
  No methods were added to the mandatory `SecurityContext` interface. External
  providers can opt in, or return explicit `MetadataUnsupported` through the helper.
- Value types `TicketMetadata`, `EnctypeMetadata`, `ContextMetadata` and
  `MetadataField[T]`; typed `MetadataProvenance` and `MetadataReason` constants
  in [kerberos/metadata.go](kerberos/metadata.go).

All getters return detached value snapshots and perform no file reads, ticket
acquisition, DNS/KDC/LDAP work, retries, refreshes or native queries. Callers
may modify their returned copies without changing the context, ticket or owner.
The metadata can be read concurrently with negotiation/deletion and persists
after successful negotiation, credential replacement and context cleanup.
Ordinary context/lease deletion and owner cleanup remain required.

### Actual ticket, cryptography and validity

`Service` and `Realm` describe the selected ticket, not the TGT or another SPN.
`TicketEncryption` describes encryption **under the service-account key**.
`SessionKey` describes the session key in the selected ticket; it is separate
from ticket encryption and from later GSSAPI initiator/acceptor subkeys. No
subkey negotiation overwrites these values.

Each ID, name, nominal key size and time has `Available`, `Provenance` and
`Reason`. Never interpret a zero/unavailable value as evidence. Known names and
nominal encoded key sizes come from the dependency's enctype registry; unknown
IDs remain available with explicitly unavailable name/size. Nominal encoded
size is not effective cryptographic strength (and can include parity bits).
No NIST-equivalent, combined or certified security rating is supplied.

For software password/keytab and FILE-cache credentials, the snapshot captures
the exact selected ticket/key and matching retained credential times under
one serialized operation. Temporary in-memory credential exports are erased;
they are never exposed or written. Times come from the credential associated
with that exact ticket/key, not acquisition/current time, TGT expiry or a
credential-handle lifetime. `MetadataCredential` can reflect a validated KDC
reply or an application-provided FILE cache; it does not independently prove
authenticity of the latter.

- `AuthTime` is the retained authentication time.
- `StartTime` is the unambiguously retained start field.
- `ValidFrom` is effective validity. An unset FILE-cache start uses `AuthTime`
  with `MetadataAuthTime` provenance. The dependency normalizes omitted KDC
  StartTime to AuthTime before caching. When these retained times are equal,
  original presence cannot be established: `StartTime` is unavailable with
  `MetadataNotRetained`, while `ValidFrom` uses `MetadataNormalizedStart`
  (`start_time_or_auth_time`). This explicitly covers both an omitted start
  and an explicitly equal start; the SDK does not guess between them.
- `EndTime` is ticket expiry. `RenewUntil` is optional retained renewal time;
  its presence alone does not establish renewal eligibility or promise renewal.

Unavailable optional diagnostics do not fail an otherwise successful ticket
acquisition or authentication. Each unavailable field explains the limitation.
The snapshots contain no tickets, tokens, passwords, key material, credential
paths, cache contents or message payloads. They **do** disclose the service SPN,
realm, cryptography and times; applications own display/logging policy.

### Windows SSPI limits and migration

The SDK retains attributes from its existing successful SSPI proof queries:
proved server name (realm only if supplied by that name), context lifetime and
context protection `ALG_ID`/name/key bits. They are reported under `Context`
with `MetadataSSPIContext` provenance. Before proof completion, context service
evidence is `MetadataNotEstablished`; it is not fabricated from the requested SPN.
No additional native query is issued by the diagnostic getter.

[Supported Kerberos context attributes](https://learn.microsoft.com/en-us/windows/win32/secauthn/querycontextattributes--kerberos)
do not expose authoritative ticket encryption/session-key enctype IDs or ticket
AuthTime/StartTime/EndTime/RenewUntil without retrieving other credential data.
Those ticket fields remain `MetadataOSUnavailable`. Context `ALG_ID` is **not**
a Kerberos enctype ID; context key bits need not describe the ticket session key.
No `SECPKG_ATTR_SESSION_KEY`, ticket export, LSA cache query/inference, external
command or credential-file access is added.

`Lease.ServiceTicket` already initializes a temporary native context to obtain
a service token. Its snapshot can retain that initialization's **context**
expiry without calling it ticket expiry, and cannot prove the completed peer
identity. Its legacy `Service`/`Realm` retain the requested target for
compatibility. **SSPI `Ticket.Expires` is now zero** rather than misleadingly
containing context expiry; use `ticket.Metadata().Context.Expires` for explicitly
labelled context lifetime, or check `EndTime.Available` for actual ticket expiry.
Use keyed `Ticket` literals: the added private snapshot state requires external
positional literals to migrate.

### Authentication report example

Use the context already passed to your SMTP GSSAPI exchange, after that exchange
has completed successfully. Do not call `Lease.ServiceTicket` or construct
another context just for the report:

```go
// security is the same kerberos.SecurityContext used by SMTP authentication.
metadata := kerberos.SecurityContextTicketMetadata(security)
if metadata.TicketEncryption.ID.Available {
    fmt.Printf("Ticket enctype: %d\n", metadata.TicketEncryption.ID.Value)
}
if metadata.SessionKey.ID.Available {
    fmt.Printf("Ticket session-key enctype: %d\n", metadata.SessionKey.ID.Value)
}
if metadata.ValidFrom.Available && metadata.EndTime.Available {
    fmt.Printf("Ticket validity: %s - %s\n",
        metadata.ValidFrom.Value, metadata.EndTime.Value)
} else {
    fmt.Printf("Ticket validity unavailable: %s\n", metadata.EndTime.Reason)
}
if metadata.Context.Expires.Available {
    fmt.Printf("SSPI context expiry (not ticket expiry): %s\n",
        metadata.Context.Expires.Value)
}
```

For an explicitly requested ticket, `ticket, err := lease.ServiceTicket(ctx,
service)` and `ticket.Metadata()` provide the same safe field contract; that
ticket does not establish which context an application actually authenticated.
ztmail owns authentication success, strength calculations and relative-time
formatting. Synthetic software-KDC/GSSAPI and mocked-SSPI tests plus Windows
cross-builds are not live AD/native Windows certification.

## Versioning and compatibility

### Migrating to v0.12.0

This pre-v1 minor release removes the entire `ad/compat` import tree,
including its test fixtures. Check application and test imports on each
target platform before upgrading. Keep test peers and application policy
in the consumer. Use the supported [DNS](dns), [discovery](discovery),
[keytab](kerberos/keytab), and [LDAP](ldap) packages for shared operations.
Applications that own the wire protocol can use `ldap.SocketDialer`,
the ticket-backed [GSSAPI initiator](kerberos/gssapi), or the Windows-only
`kerberos.OpenSSPIExchange` as applicable. These APIs do not take over
the application's routing, credential rotation, or identity checks.

If migration is not ready, keep the previous SDK pin (for example
`v0.11.0`, if it contains all bridges you use). Roll back the consumer
code and dependency manifests together. Do not move an SDK tag or use a
local replacement to bridge the upgrade.

The SDK starts pre-v1: tags are `ad/v0.x.y`, while root application tags remain
`v...`. The first SDK tag is `ad/v0.3.0`, intentionally aligned with application
`v0.3.0`; the module version consumed by Go is `v0.3.0`, not `ad/v0.3.0`.
Archive qualification still uses synthetic `v0.1.0-rc.1` independently of
release tags. A future v2 SDK requires `/v2` in the module/import path.
Do not infer future SDK versions or compatibility from application tags.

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

For DNS-specific consumer quality and native private-fixture controls, run
`GOPROXY=off make sdk-check sdk-dns-consumer-check sdk-combined-consumer-check`.
The archive gate additionally
builds independent `dns` and `ad-dns` consumers with ordinary SDK requirements,
fresh module caches and no replacements. It runs three fresh AD-DNS measurement
processes in read-only working/home directories. Source-bootstrap runs of
`go -C integration/library-consumers/ad-dns run . --qualify` are useful for
development but are not replacement-free archive evidence.

Optionally set `ADBIND_DNS_QUALIFICATION_OUTPUT` to a **new absolute JSON file**
before `make sdk-archive-check`. Existing files/directories and relative paths
are rejected before archive preparation; export occurs only after every
qualification case succeeds. The schema-1 envelope records source commit/dirty
state, SDK archive SHA256 and three strictly validated native reports. SDK CI
writes this receipt under runner temporary storage without uploading it.
Timings use nearest-rank percentiles over small fixture samples; allocation
deltas cover the whole process, including fixture and Snapshot instrumentation.
These are controlled observations, not library-only allocation costs,
production SLOs, public publication, live AD or native Windows certification.
See [D5 scenarios and decisions](../GO_LIBRARY_DESIGN.md#d5-independent-dns-qualification).

From the repository root:

```sh
make sdk-archive-prerequisites   # explicit dependency and compiler-cache preparation
GOPROXY=off make check          # unchanged maintained application + SDK gates
make sdk-archive-check          # replacement-free private file-proxy qualification
```

Prerequisite preparation also compiles the independent consumers' Linux/Windows
dependency closures with `-trimpath` and `CGO_ENABLED=0`. This keeps cold
cross-compiler work outside their unchanged 90-second probes. It does not run
those probes or qualify archives; the offline gates still perform every graph,
build, runtime, race and lifecycle check.

The archive gate uses tracked/new nonignored SDK sources and approved license,
ordinary downstream `require`, `GOWORK=off`, empty per-consumer module caches and
a private file proxy containing exact prerequisite/candidate archives.
Application candidates require the SDK's candidate version and contain **no
replace** directive. The approved checkout-only `replace ... => ./ad` remains
for monorepo development; release tagging does not change that wiring. No fork replacement,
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
