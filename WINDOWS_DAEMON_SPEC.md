# Windows Daemon and Proxy-Race Service Specification

Status: proposed; not an implementation or a claim of current Windows support.

## 1. Objective and compatibility

Run `adbind.exe` on Windows, normally under the Windows Service Control Manager
(SCM), with an equivalent foreground mode for manual operation. Windows serves
DNS, Kerberos, and LDAP proxy requests; it does not implement the winbind Unix
socket, NSS, PAM, systemd socket activation, or Linux host-file integration.

This is a new platform feature, not a replacement for the active resilience
roadmap in [REFACTORING.md](REFACTORING.md). Preserve the Linux behavior and the
bounded work, DC health, directory-cache freshness, and validated configuration
replacement described in [README.md](README.md). Trusted-local LDAP access and
optional password caching below are explicit Windows-profile exceptions to the
existing credential policy; they must not silently change Linux behavior.

Current reusable foundations:

- [DNS service](pkg/dns/resolver_service.go) and
  [Kerberos proxy](pkg/krb5/proxy_service.go), currently requiring both TCP and UDP
  binds to succeed.
- [DC router](pkg/dcrouter/), [LDAP clients](pkg/ldapclient/),
  [query executor](pkg/ldapquery/executor.go), and
  [LDAP object cache](pkg/ldapcache/store.go).
- [Configuration reconciliation](pkg/reconfigure/) and
  [bounded work](pkg/netutil/work.go).
- [Logging](pkg/logging/logger.go) and [adctl](cmd/adctl/main.go), which require
  Windows-specific backends and new service commands.

An inbound LDAP proxy is new work; the existing LDAP client/cache is not itself
an LDAP listener. Existing password authentication deliberately contacts only
one DC. The race policy below is an explicit, separately configured behavior
change for the Windows LDAP proxy, not a change to Linux PAM authentication.

Initial qualification targets are Windows Server 2019/2022/2025 and Windows 11,
amd64. Other architectures require their own build and runtime qualification.

The user added Server 2019 to the target matrix on 2026-10-12. A consenting
read-only preflight identified `labd1-node01` as Windows Server 2019 Datacenter
amd64, build 17763.9245, joined to `eu.example.com`. Earlier references to
"Windows 10.0.17763" recorded the kernel version, not the verified product
edition. Historical checkpoint results retain their original scope; adding
the OS does not retroactively pass unexecuted qualification gates.

| Target (amd64) | Native offline execution | Live qualification |
|---|---|---|
| Server 2019 | W19 native prechecks and scoped virtual-account campaign reviewed PASS on `labd1-node01` | Strict current-DC transport checkpoint passed; legacy DC channel-binding and remaining W17/W19/W21 gates unpassed |
| Server 2022 | Existing hosted CI | Consenting designated domain-joined host required |
| Server 2025 | Existing hosted CI | Consenting designated domain-joined host required |
| Windows 11 | Designated host required | Consenting designated domain-joined host required |

Server 2019 uses manually authorized lab execution, not an assumed hosted
`windows-2019` runner. All four targets require the applicable section 9 gates.
See the [native qualification commands](DEPLOYMENT_GUIDE.md#windows-native-qualification-commands-w19).

On 2026-10-12 the native/offline test bundle built from the W19 checkpoint was
uploaded to `labd1-node01` with pinned SSH host verification; its server-side
SHA-256 matched `f0d9af5aa1613158bdc81b10578cb5bfdd39dc8286b291099be4132f4eeadb2b`.
The user subsequently reported `PASS` for administrator execution. Individual
test transcripts and measurements have not yet been independently reviewed.
This result is scoped to the ordinary-process native/offline bundle, not positive
virtual-account acquisition, live SSPI LDAP, rotation or production activation.

## 2. Runtime and service lifecycle

- Provide `adbind.exe --config PATH` for foreground execution and
  `adbind.exe --service --config PATH` for SCM execution. Both use the same proxy
  engine, configuration validation, limits, and status model.
- Detect invalid execution context: `--service` outside SCM reports an error;
  foreground execution never installs or enables a service implicitly.
- SCM service name is `adbind`, with automatic delayed start and bounded recovery
  actions after unexpected process failure. Graceful stop does not restart it.
- Default identity is the least-privileged virtual service account
  `NT SERVICE\adbind`, not LocalSystem. Current AD access uses the configured
  keytab; the proposed SSPI extension below may use Windows-managed machine
  credentials without changing the local service identity.
- Use `%ProgramFiles%\adbind` for installed executables and
  `%ProgramData%\adbind` for configuration, credentials, state, and optional logs.
  Resolve paths through Windows known-folder APIs, not a caller-controlled
  environment variable. Never depend on SCM's working directory.
- Report SCM start/stop pending states and checkpoints. Start reaches running
  once local initialization and the retry supervisor are active; unavailable
  DCs or occupied ports must not hold SCM startup pending indefinitely.
- Distinguish process state from readiness: `ready`, `degraded`, or `unavailable`.
  A running process with no active endpoints is unavailable, not healthy.
- Stop/Ctrl+C cancels retries and upstream work, stops admission, closes accepted
  connections, and drains within the existing 10-second default shutdown budget.
  Surface incomplete shutdown as an error.
- Expose local status through a versioned, ACL-protected Windows named pipe.
  This is an administrative control channel, not a winbind socket. Restrict
  mutation to administrators; allow explicitly authorized status/log readers.
- Reject a second process using the same service instance/state directory with a
  clear error. A foreground test instance needs separate state and listener ports.
- Isolate Unix signals, sockets, ownership checks, journal integration, and host
  configuration behind platform-specific implementations/build constraints.
  Windows must neither require nor silently attempt Linux integration.

## 3. Listeners and recovery

Default endpoints:

| Protocol | Default address | Transports | Notes |
| --- | --- | --- | --- |
| DNS | `127.0.0.1:53` | UDP, TCP | Existing resolver/cache and upstream racing |
| Kerberos | `127.0.0.1:88` | UDP, TCP | Protocol-aware KDC forwarding |
| LDAP | `127.0.0.1:389` | TCP | Trusted-local queries and simple binds; optional StartTLS |

LDAP on UDP/389 (CLDAP), Global Catalog, password-change services, and arbitrary
LDAP writes are outside this milestone. An optional LDAPS endpoint may be
configured separately; it is disabled by default. Do not advertise unsupported
protocols or LDAP extensions.

Requirements:

1. Configure each endpoint's enabled state, explicit IP address, port, and
   transports independently. Accept ports 1-65535; reject malformed addresses,
   duplicate/conflicting configured endpoints, and port zero before startup.
   Support explicit IPv6 endpoints without relying on implicit dual-stack behavior.
2. Default to loopback. Non-loopback listening requires an explicit allowlist of
   client networks and an explicit installation choice for any firewall rule.
   Never alter host DNS, Windows domain membership, or existing services to win a
   port conflict. Do not silently switch to a random port.
3. Bind each address/transport independently. UDP failure must not close a
   working TCP listener, and LDAP failure must not stop DNS or Kerberos.
4. Occupied, excluded/reserved, inaccessible, or temporarily unavailable
   addresses enter a retry state. Retry after 5 seconds, exponentially backing
   off to a hard 60-second maximum, with 20% jitter clamped to that maximum.
   Continue indefinitely until disabled or stopped, with one retry worker per
   failed endpoint and no retry of already bound endpoints.
5. Log the first failure, changes of error, recovery, and a rate-limited summary
   at most once per minute for unchanged failures. Include Windows error code,
   endpoint, retry count, and next retry time.
6. Invalid configuration, invalid credentials on disk, and unsafe permissions
   are startup errors, not bind-retry conditions. Remote DC unavailability is a
   runtime health condition; rejected machine credentials need operator action.
7. Unexpected listener failure closes its resources and enters the same recovery
   path without restarting unrelated endpoints.
8. Listener settings are restart-only for this milestone. Reject a reload that
   changes them, preserving the active generation. Stop cancels all scheduled
   retries, and obsolete generations cannot publish listeners.
9. Preserve per-listener admission, byte, frame, I/O, and shutdown limits.
   Outbound discovery must not recurse through any local proxy endpoint,
   including custom ports. Local port overrides do not change upstream DC ports.

Document application configuration for alternate ports. Some DNS/Kerberos
clients cannot select arbitrary ports; an alternate listener does not
automatically reconfigure Windows or make those clients compatible.

## 4. LDAP proxy and directory-query caching

### Supported protocol surface

Support LDAPv3 Bind, Search, Unbind, Abandon, and StartTLS. In the Windows
profile, a listener bound exclusively to loopback permits local clients to
search without Bind, TLS, or GSSAPI and to perform simple password binds without
StartTLS. Explicit anonymous Bind selects the same trusted-local query context.
This also applies to explicitly configured loopback custom ports and IPv6.

Loopback is a host trust boundary, not encryption or caller authentication:
any local process able to connect can use the exposed directory rights, and a
privileged local attacker may inspect passwords. TCP loopback alone cannot
identify a particular webapp or Windows user. Document this shared-host risk.
Determine local eligibility from both the bound address and actual peer address,
not a supplied hostname or forwarded header. Wildcard/non-loopback listeners
must require TLS and authenticated clients and cannot enable this anonymous
machine-query policy. Allow operators to disable trusted-local access entirely.

Unbound local queries execute using protected, machine-authenticated
connections under a distinct `trusted_local` authorization context. Restrict
that context to read-only user/group identity and membership data within
configured domain search bases, with an explicit attribute allowlist, query
limits, and no write/administrative operations. Reject broad attribute selectors
unless they can be safely restricted to the allowlist. Do not expose password,
LAPS, managed-service-account secret, recovery-key, or security-descriptor data.
Default policy includes names, DNs, SIDs/GUIDs, object classes, and group
membership; additional attributes require configuration.

### Optional inbound TLS and certificate provisioning

No manually provisioned certificate is required. If neither certificate nor key
is configured, generate a per-installation self-signed server certificate
(ECDSA P-256/SHA-256, serverAuth EKU, 90-day validity) with SANs for localhost,
the validated local hostname, and configured loopback addresses. For SCM
installations, elevated `adctl service enable` provisions/renews the certificate;
the service identity has read-only private-key access. Foreground-only instances
may generate it in their own private instance directory under the caller's
identity. Retain it across restarts, warn at least 14 days before expiry, and
document rerunning enable for renewal. Expose the public certificate/fingerprint
for explicit client trust; report renewal and document pin/trust updates.
Never silently serve an expired certificate or automatically install it into a
global trust store.

Self-signed TLS encrypts traffic but authenticates the server only when clients
explicitly trust/pin the certificate. Never instruct clients to disable
certificate verification. A configured certificate/key pair takes precedence;
an incomplete, invalid, or inaccessible configured pair is an error, not grounds
to silently replace it with a generated certificate. Certificate generation or
renewal failures are explicit operational errors. Non-loopback TLS clients must
likewise trust the configured/generated certificate before sending credentials.

### Protection on every outgoing LDAP connection

Default to verified StartTLS on LDAP/389 or verified LDAPS, including for machine
queries, root-DSE reads, searches, paging, referrals, change tracking, probes,
and password verification. Only the StartTLS protocol exchange may precede
transport protection. TLS 1.2 is the minimum; prefer TLS 1.3 where supported
and use platform/library secure cipher defaults without legacy overrides.

Authenticate directory connections with Kerberos GSSAPI using the selected
credential backend and validated DC SPN (currently a keytab principal; proposed
SSPI below uses the confirmed Windows computer identity). Support an explicitly selected alternative
of mutually authenticated GSSAPI with an actual SASL confidentiality layer
(sign **and** seal) protecting every subsequent LDAP message. Authentication-only
GSSAPI or signing without sealing is not equivalent to confidentiality.
StartTLS plus GSSAPI authentication is the default; explicit `gss_seal` uses
SASL confidentiality instead of TLS for machine connections. Active Directory
does not permit SASL-layer protection over TLS, so `tls_gss_seal` is rejected
rather than treated as TLS-only. A simple password bind requires TLS even when
machine connections use GSS sealing, since it cannot inherit their protection.

Fail closed if the configured transport/security layer cannot be established.
Do not automatically switch to GSS-only after a TLS validation failure, fall
back to NTLM, or send plaintext LDAP. Verify sequence/integrity and negotiated
confidentiality on the actual wire path, not merely a successful SASL bind.
The current dependencies in [go.mod](go.mod) and
[GSSAPI adapter](pkg/krb5/gssapi_client.go) require explicit qualification for
post-bind sign/seal; bind-token wrapping alone is not evidence of support.
LDAP CLDAP discovery remains outside the protected LDAP service scope.

Use the Windows certificate-chain verifier and machine trust stores accessible
to the service identity, including enterprise CA roots/intermediates installed
by domain policy. Do not depend on the interactive installer's user trust store.
Support an explicit additional PEM CA bundle through `ldap.tls_ca_file`.
Build/verify the chain against trusted roots, validate SAN hostname, expiry,
server-auth usage, and the documented revocation policy; intermediate certificates
are not automatically trust anchors. Missing enterprise trust yields a clear
diagnostic with remediation, never certificate-verification bypass or trust on
first use of a remote DC certificate. Validate trust changes before replacing
connections, retaining the old valid generation on invalid reload.

W04 applies mandatory verified TLS to Linux as well as Windows, including the
administrative and diagnostic commands. Omitted `use_tls` defaults true;
explicit false is rejected on Linux. W05 permits it only with explicitly selected
Windows `gss_seal`; password, administrative and diagnostic connections still
require verified TLS. `ldap.tls_revocation` defaults to `none`: chain,
SAN, expiry and server-auth checks remain mandatory. Explicit `strict` fails
closed. Windows verifies the non-root chain using native CRL/OCSP retrieval with
a 2-second accumulated budget. Linux requires valid, fresh, good stapled OCSP;
intermediate-CA chains are rejected in strict mode because a leaf-only staple
cannot establish intermediate revocation. No revocation-availability fallback
is allowed. These defaults were explicitly selected during W04 implementation.

Return explicit LDAP errors for writes, unsupported SASL mechanisms, controls,
and extensions. Advertise only implemented capabilities in root DSE. Do not
silently ignore critical controls. Preserve message IDs, search result ordering,
size/time limits, paging state, and connection authentication state. A rebind
clears the old identity immediately; a failed rebind must not retain privileges.
Empty-password binds must never confirm a user's password.

A live successful password bind establishes the winning DC's authenticated
upstream session for subsequent user-scoped operations. Never execute those
searches under a more privileged machine identity. A cached bind establishes
only a locally confirmed identity, not an upstream session; the restrictions in
section 5 apply. A failed rebind leaves a restricted unauthenticated context
(capability discovery only); it must not silently select `trusted_local`.
The client may explicitly return to the trusted-local context with anonymous
Bind or a new eligible loopback connection.

### Cache eligibility and correctness

- Cache complete, read-only directory results where access and freshness are
  known, especially repeated user-to-group and group-to-member queries.
  Reuse existing LDAP cache limits, TTL machinery, invalidation, and singleflight
  helpers rather than introduce an unbounded second cache.
- Cache keys include domain, base DN, scope, canonical filter, requested
  attributes, relevant controls/limits, authorization identity, and configuration
  generation. Only normalize syntax where LDAP equivalence is established.
  Do not share machine-authorized results with user-bound sessions. Unbound
  trusted-local callers may share the explicitly restricted `trusted_local`
  context; that context and its policy generation belong in every cache key.
- The trusted-local context may reuse machine directory data only after applying
  its base/attribute policy. Never treat a caller's possession of a group DN or
  filter as permission to access data outside that policy.
- Default positive directory TTL remains 300 seconds, configurable through
  existing cache policy. Bound a result by the earliest contributing attribute
  expiry; group membership must not outlive any dependency.
- Cache nested-group results only if traversal completed with cycle/depth limits
  and complete membership/ranged-attribute handling. Cache complete paged
  results only; never reuse a DC-specific paging cookie for another DC/client.
- Cache authoritative empty/not-found query results for at most 5 seconds,
  scoped by the same authorization key. Never negative-cache bind results,
  transport errors, partial responses, timeouts, or access-denied results.
- Invalidate affected entries on observed changes, deletes, credential/access
  context changes, or generation replacement. TTL remains the freshness bound
  when change notifications are unavailable. Expired data must not grant access
  during an outage.
- Provide a configuration-level cache bypass for applications requiring fresh
  group authorization. Document that cached membership permits revocation delay
  up to its TTL; it is unsuitable where immediate revocation is required.
- Directory caches never confirm a password. Only the separate, explicitly
  enabled credential cache in section 5 may do so. Never merge concurrent
  password attempts through directory-query singleflight.
- Preserve existing entry/byte limits (10,000 LDAP entries, 64 MiB total, 1 MiB
  per record by default). Account for query-result indexes within that budget.
  Sensitive user-scoped result caches are memory-only for this milestone.

Eligible cache misses use the existing bounded read hedge/failover policy.
Do not apply password-vote semantics to arbitrary directory searches.

### What to cache: exact queries plus safe object reuse

Use two cooperating layers, not a general offline replica or an unrestricted
LDAP filter evaluator:

| Content | Recommended caching | Important boundary |
| --- | --- | --- |
| Repeated user/group search with the same filter and projection | Complete exact-query result and membership of the result set | Fastest safe first milestone; authorization/control/limit key must match |
| DN/SID/GUID/name to stable identity attributes | Per-object, per-attribute records and bounded lookup indexes | Reusable across query shapes only when identity, freshness, and authorization are known |
| Direct `member`/`memberOf` relationships | Complete relationship sets plus exact membership-query results | Handle AD ranged attributes; distinguish direct, nested, and primary-group membership |
| Nested membership / matching-rule-in-chain results | Complete exact-query result; optionally a dependency-tracked derived set | Never infer absence from a partially traversed graph |
| Group member lists reused to test several users | Complete set in the same authorization context | Safe only for supported membership semantics; a partial set cannot answer "not a member" |
| Empty result or missing object | Short-lived exact negative result | Absence is proven only for that scope/filter/context, not all directory searches |
| Root DSE, schema, server capabilities, USNs | Short-lived, DC-specific metadata where needed | Do not merge DC-local values; do not use as cached credential/account-policy evidence |
| Partial paging, DirSync/change streams, unsupported controls, volatile/computed attributes | Bypass general query-result cache | Use dedicated semantics or contact a DC; never replay opaque cookies |

For example, repeated `(sAMAccountName=alice)` queries with the same requested
attributes benefit immediately from exact caching. A later DN lookup for Alice
can reuse already fetched fresh attributes. It cannot infer an unfetched
attribute is absent. Attribute supersets may satisfy smaller projections only
with complete visibility/projection semantics; do not broaden a cached search
to a different filter merely because some matching objects are present.

Checking whether Alice is in group G and listing every member of G are different
queries. A complete, fresh direct-member set can answer direct membership checks;
it cannot by itself answer nested or primary-group membership. AD `memberOf`
does not include primary-group membership, and an absence there is not proof of
non-membership. Security-token group calculations have their own semantics and
must not be approximated by flattening a partial `memberOf` list.

Implement exact-query caching first, backed by the existing bounded object
store where its authorization model permits. Then add the small set of proven
identity/membership reuse paths above. This gives useful hits without attempting
to evaluate arbitrary LDAP queries against incomplete cached directory data.

## 5. Password confirmation racing

### Explicit policy and AD risks

Offer `single_dc` and `race` modes. Default remains `single_dc`; the requested
webapp deployment selects `race` explicitly. `adctl service enable` must require
an explicit `--acknowledge-auth-race-risk` when enabling race mode.

Sending a wrong password to multiple DCs can multiply bad-password counters and
trigger lockout; cancellation cannot undo a submitted bind. Accepting the first
success can also accept an old password or policy state on a stale DC. There is
no client-side rule that both always accepts first success and guarantees
immediate revocation across replication lag. Document both tradeoffs and require
live qualification against the deployment's lockout/replication policy. Operators
requiring strict authoritative revocation must use `single_dc` with credential
caching disabled; even then AD replication/policy determines authoritative state.

### Optional memory-only credential verifier and short-lived password cache

Support explicit `password_cache.enabled: true` for the requested repeated
webapp authentication and DC-outage use case. Keep it disabled by default and
require `--acknowledge-password-cache-risk` on service enable. The approved
amendment separates 8-hour verifier retention, 60-second online freshness,
1-hour outage acceptance, and at most 5-minute recoverable-password retention.
Never describe cached confirmation as equivalent to fresh AD authentication.

- Cache only a password that just completed a real successful protected DC bind.
  Use a canonical domain + immutable user identity key, with only aliases proven
  by that live authentication. Store one current verifier per identity; a new
  live success replaces and best-effort wipes the previous value.
- Derive an identity-bound HMAC-SHA-256 verifier from the submitted password and
  a cryptographically random 256-bit store-owner key. Keep both memory-only;
  never use a bare fast hash or reusable NT hash. Fixed-size verifier comparison
  must be timing-resistant, without password case folding or normalization.
  Independent owners/restarts must use independent keys. Full process-memory
  compromise can expose the key and permit offline guessing; this is not a
  password-database KDF and does not remove stale-credential risk.
- Retain recoverable password bytes only to support protected query-miss upgrades,
  for at most 5 minutes from live success (or the absolute acceptance lifetime,
  if shorter). Erasure must not erase the verifier or extend its age.
- Hold both only in a dedicated bounded in-memory store: default maximum
  1,000 entries and 4 MiB including metadata, evicting least recently used entries
  within both caps. Never write it to bbolt, files, logs, syslog, telemetry,
  exported status, or crash diagnostics. Do not expose a verifier/key/password
  dump API.
- Default fresh-hit lifetime is 60 seconds from the last **live DC success**.
  A matching password within that interval may confirm a repeat bind immediately
  without contacting AD, including while DC health is unknown.
- Permit outage-only use until an absolute age of 1 hour from that same live
  success. After the fresh window, attempt normal live validation first unless
  all eligible DCs are already in transport-unavailable backoff. If the result
  is solely connectivity/timeouts/unavailability and the supplied password
  matches, return cached success before the overall authentication deadline.
  No eligible routes qualifies only for a previously validated unchanged domain
  context with recorded connectivity/discovery failure, not bad configuration.
- Fresh lifetime is configurable from 0-300 seconds; zero disables the online
  fast path. Absolute lifetime is configurable from 1 second to 24 hours and
  must be at least the fresh lifetime. `verifier_ttl` defaults to 8 hours, is
  configurable up to 7 days, and must be at least the absolute lifetime.
  Verifier retention after absolute expiry is not permission to authenticate.
  No hit, outage, service restart or unchanged directory observation extends any
  deadline. Only a new protected live success starts new ages.
- A cache mismatch is a miss, not a cached rejection: try live AD within the
  usual budget, or return unavailable if offline. Never learn a password from a
  failure or allow one successful password to confirm a different password.
- Definitive rejection of the stored credential, observed account
  disable/lockout/password-change state, or identity/security-policy generation
  change invalidates the entry. A rejection of a different submitted password
  does not by itself prove the stored password invalid. Never let cached success
  override a definitive rejection of the current request, an observed policy
  denial, a TLS/SPN/integrity failure, or an administrative disable.
- Observed `uSNChanged` is an early-invalidation hint, not permission to retain
  credentials indefinitely. USNs are DC-local, not comparable across raced DCs;
  replication/watcher gaps and time-based expiry or policy changes mean absence
  of observed change is not fresh authentication. Current conservative handling
  retires a proven-DN credential on any explicit `uSNChanged`/`pwdLastSet`
  observation. No continuous watcher or DC-independent USN baseline is implied.
- Outage fallback requires operational failures only, not even a minority
  negative credential vote. Cache misses/disabled caching follow the race
  decision table below without change.
- Compare supplied passwords exactly without Unicode normalization or case
  folding and use timing-resistant equality for equal-length byte sequences.
  Use mutable buffers where practical, minimize copies, best-effort clear
  passwords, verifiers and owner keys on their respective expiry/eviction/
  shutdown, and restrict service debugging/dump access.
  Managed-runtime copies, paging, and administrator-controlled dumps prevent a
  guarantee of complete erasure or never reaching disk; document that limit.
- Cache-backed Bind success creates a `cached_identity` session capped by the
  credential's absolute expiry. Subsequent user-scoped searches may use only
  still-fresh results previously authorized for that identity. A cache miss
  requires a new protected upstream user bind; failure returns unavailable,
  never a machine-identity fallback. If recoverable bytes have been erased,
  return LDAP unavailable with a live-rebind-required diagnostic and force the
  next simple Bind on that frontend through protected live authentication,
  without fresh/outage fallback. Successful live rebind may start new ages;
  a failed live rebind must not be turned into cached success. Existing
  authorized fresh query hits and pinned user leases do not require password
  reconstruction. Do not retain a second password copy in
  the session or extend the credential TTL to keep a session alive.
- Record safe outcome metadata distinguishing `live`, `cache_fresh`, and
  `cache_outage`, with hit/miss/expiry/eviction counters in status. Plain LDAP
  BindResponse cannot express offline confidence; document this limitation.
  Apply bounded local admission/rate limits to cache hits as well as misses.

Passwords can change, accounts can be locked/disabled, and rights can be revoked
without the daemon learning of it during an outage or cache-hit window. Thus
fresh hits can accept superseded credentials for up to 60 seconds by default,
and outage hits for up to 1 hour. Keeping a verifier for 8 hours does not extend
that acceptance window. This is a deliberate availability tradeoff,
not a substitute for MFA or immediate revocation. Group-cache TTLs remain
independent: cached password success must never revive expired authorization
data or cause user data to leak into the trusted-local context.

### Candidate set and budgets

- Freeze a deduplicated set of eligible writable DC identities for the user's
  authoritative domain at request admission, using shared discovery, site
  preference, and per-service health. Multiple addresses for one DC get one vote.
  Do not add newly discovered DCs mid-request or chase password-bearing referrals
  into unvalidated domains.
- Race at most three DCs by default, configurable from one to eight. The selected
  set, not every DC in the forest, is the electorate. Report selected/excluded
  counts; an excluded or unreachable DC is not a negative vote.
- Start selected attempts concurrently on dedicated TLS connections. At most one
  password submission per selected DC per logical request, with no password
  retry, hedge, or health probe after that submission.
- Default overall authentication deadline is 10 seconds, configurable from
  1-30 seconds and shortened by caller cancellation/deadline. Discovery, TLS,
  identity resolution, and binds all consume that single deadline; it never
  resets per DC. Dial/TLS steps retain a 2-second ceiling within it.
- Override the existing 5-second request default only for this explicitly
  configured LDAP authentication operation. Ensure listener/context deadlines
  do not truncate it accidentally; unrelated protocol budgets remain unchanged.
- Bound global concurrent password races and per-caller/per-account admission.
  Default to 64 active races and one active race per normalized account; rate
  limit to 10 new races/second per caller and one/second per account, burst one.
  Rate-limit state itself must have bounded memory and expiry.
  Reject excess work with LDAP `busy`, without queueing password material.

### Decision rules

| Observation | Client result |
| --- | --- |
| First validated successful bind | Return LDAP success immediately; cancel losing attempts |
| All selected DCs give definitive credential rejection, no success | Return LDAP `invalidCredentials` immediately |
| Some negatives, other attempts pending | Continue waiting for a success or the deadline |
| Deadline, no success, strict majority of selected DCs definitively negative | Return `invalidCredentials` |
| Deadline without a strict negative majority | Return LDAP `unavailable`; do not call the password wrong |
| All attempts complete with mixed negatives/operational failures, no success | Apply the same majority rule; no need to idle until deadline |
| No eligible DCs | Return LDAP `unavailable`, except an eligible outage-cache hit under the separate policy above |
| Caller disconnect/Abandon | Cancel work; send no late authentication verdict |

Strict majority is `floor(N/2) + 1` for the fixed selected set. Transport failures,
TLS failures, busy/unavailable results, malformed replies, and timeouts are
operational failures, not credential rejections. Classify AD credential/account
policy rejections explicitly, retaining safe internal reason codes but returning
a non-enumerating client error. A processed success wins over a concurrently
arriving negative decision; completion must be serialized to emit exactly one
BindResponse. Replies arriving after the request deadline cannot change a verdict.

Do not wait for losing DCs before sending success. Close loser connections and
perform tracked, bounded cleanup (target at most one second); retain resource
credit until cleanup finishes. Log cleanup failures without changing the already
sent result. Do not mark a DC unhealthy for an ordinary wrong password.

Kerberos forwarding remains protocol-aware: preauthentication challenges are
not successful password confirmation, and normal protocol continuations must
not be held for a password-vote quorum.

## 6. Logging

Use one structured event model across sinks: UTC timestamp, severity, stable event
ID, service instance, configuration generation, component, correlation ID,
endpoint/DC identifier, outcome, duration, and safe error code. Never log
passwords, keytab bytes, tickets, SASL tokens, raw LDAP packets, or full
credential-bearing command lines. Apply the same redaction to debug output.

Independently selectable sinks:

- **Windows Event Log:** default for SCM mode, using a registered `adbind`
  provider/source with stable event IDs and severity mapping. Register/install
  resources during enable, not on every event. Foreground mode additionally
  logs to the console unless explicitly disabled.
- **TCP syslog:** when enabled without an explicit destination, connect to
  `syslog.<ad-dns-domain>:514` over plaintext TCP, where the suffix is the
  daemon's validated primary AD DNS domain, not its NetBIOS name, a queried
  user's domain, or an untrusted DNS search suffix. Resolve A/AAAA and retry
  through bounded backoff; no UDP/broadcast fallback. If that domain cannot be
  determined, report syslog configuration as incomplete and retain local logs.
  Explicit host/port overrides take precedence. Use RFC 5424 messages with RFC
  6587 octet-counted framing. Also support explicitly selected verified TLS over
  TCP, default port 6514, with host CA trust and optional client certificates.
  Selecting TLS never downgrades to plaintext on failure. Show the effective
  destination and transport in status; warn that default TCP/514 provides
  neither encryption nor collector authentication, so sensitive deployments
  should select TLS. No credentials may appear in either transport.
- **Local files:** optional structured JSON-lines files in a private log
  directory. Rotate before exceeding 10 MiB/file by default; retain at most
  seven closed files, gzip-compress closed files, and remove the oldest first.
  Size and retention count are configurable positive bounded values.

File rotation must work on Windows without relying on renaming open handles.
Close/flush before rotation, atomically publish archives, recover interrupted
compression on startup, and account for uncompressed pending archives in the
retention count. Permit only one bounded compression job and one bounded scratch
file. Limit each event to 64 KiB after serialization with explicit truncation
metadata; never exceed the file cap to fit an event. Disk-full/ACL failures must
be visible, not reported as a successful write.

Logging must not block authentication on collector or filesystem latency.
Use bounded per-sink queues (default 1,024 events and 4 MiB, whichever fills
first), time-bounded writes, reconnect backoff capped at 60 seconds, and counters
for dropped events. Prefer dropping debug/info before errors; bounded queues
cannot promise lossless audit delivery. Emit a loss summary when a sink recovers.
No unbounded disk spool. Shutdown flush is bounded by the process drain budget.
Each sink may additionally own one in-flight event. Context-aware writes honor
the configured deadline; a watchdog marks overdue writes degraded. If the OS
cannot safely interrupt a regular-file call, retain only that sink's single
worker/handle until it returns, never authentication workers or accumulating
per-event timeout goroutines. Drain timeout remains an explicit error.
Timestamp-suffixed managed mirrors share the unsuffixed path's owner lock,
archive namespace and retention count, including across suffix-option changes.

Sink initialization errors are explicit. Require at least one working local
diagnostic channel in SCM mode (Event Log or bounded files); TCP syslog can be
the sole normal destination but still needs a local emergency channel for
failures. Runtime sink failure degrades logging health and reports through
another local channel/control status rather than silently disabling diagnostics.
Do not recursively log sink failures back into the failed sink.

Windows Event Log retention follows host/channel policy; document effective
capacity/overwrite policy and do not silently change shared Application-log
retention. File retention rules apply to all adbind-managed ordinary file logs,
not only debug recordings.

## 7. `adctl service` management

All commands accept `--name` (default `adbind`) and machine-readable `--json`
where applicable. Mutations require elevation and fail clearly without it.
Quote SCM executable/config paths correctly and use Windows APIs rather than
constructing shell commands. Never put credentials in the SCM command line.

| Command | Required behavior |
| --- | --- |
| `enable` | Install/update an owned service, provision secured config/keytab, register logging, set automatic delayed start, then start and verify control-channel responsiveness |
| `disable` | Stop and set disabled startup; preserve configuration, keytab, logs, and AD account |
| `show` | Show installed/effective non-secret configuration, executable, identity, startup/recovery policy, config/keytab paths, listeners, sinks, and ACL-check results |
| `restart` | Bounded stop/start; report failure if stop times out or the restarted process is not responsive |
| `status` | Show SCM state plus daemon readiness, each listener/retry, DC health, active generation, keytab validation summary, cache/race metrics, and logging health |
| `log` | Read local Event Log or active/rotated files through a common filtering interface |

`enable` is idempotent for owned installations and must refuse to overwrite an
unrelated service. Expose `--dry-run`, `--config`, `--binary`, `--keytab`,
`--principal`, `--acknowledge-auth-race-risk`,
`--acknowledge-password-cache-risk`, and an explicit opt-in firewall flag.
Port overrides belong in configuration, not undocumented SCM arguments.
Firewall changes must be scoped to the configured executable, addresses, ports,
transports, and allowed clients; preserve unrelated rules.

For mutation commands, exit 0 means the requested operation completed and the
daemon, when started, is responsive. Degraded readiness is prominently reported,
not confused with service-start failure; `--require-ready` waits within
`--timeout` and returns nonzero unless fully ready. `status` returns 0 for ready,
2 for degraded/unavailable/stopped/not-installed, and 1 for inspection errors.
JSON includes a schema version and the same explicit states.

### Keytab provisioning as part of enable

This is the existing `keytab` backend contract. The proposed `sspi` backend
instead requires actual-identity native verification and no keytab, as defined
below; neither backend may silently fall back to the other.

1. Require an explicit existing keytab or an already provisioned managed one.
   Validate format, intended principal/realm, usable encryption types, and
   compatibility with configured AD identity without printing key material.
   Windows domain membership alone does not supply an exportable keytab.
   If `kerberos.principal` is absent, use the selection rules below rather than
   requiring the installer to supply it.
2. Copy to `%ProgramData%\adbind\secrets\adbind.keytab` using a private staging
   file on the destination volume. Reject reparse points and unsafe parent
   paths; verify final file identity/ACLs before publishing.
3. Disable inherited broad access on the secrets directory and keytab. Permit
   Administrators and SYSTEM full control and the service SID read/traverse only.
   Deny access by ordinary Users/Authenticated Users through the effective ACL,
   without broad deny entries that override the service's own access.
4. Secure config, state, executable, log directory, and any TLS private key too.
   Ordinary users must not replace the executable/config/keytab or change their
   parent directories. Service identity may write only required state/log paths.
5. Atomically install the keytab and set the managed configuration's
   `kerberos.keytab` and `kerberos.principal` to the validated values. Test access
   under the actual service identity, not just the elevated installer account.
6. Before first successful enable, verify a TGT and a protected LDAP machine
   bind under that identity with a bounded provisioning deadline (default
   30 seconds). Unreachable DCs or rejected credentials fail enable explicitly;
   an already installed daemon may subsequently start degraded during outages.
7. Roll back newly created local service/config/keytab/firewall/provider changes
   on failure, preserving pre-existing state. Backups and staging files require
   equivalent ACLs and bounded cleanup. Surface rollback failures. Never mutate
   or delete the source keytab or automatically rotate/reset AD credentials.
8. Keytab replacement requires explicit operator action and validated generation
   replacement; never overwrite a working keytab merely because a DC is down.

`enable` consumes credentials; it does not implicitly join/rejoin AD.
Document how an administrator provisions a dedicated keytab using the existing
[join workflow](cmd/adctl/join.go) where supported or approved AD tooling.
Do not assume the current join command's Linux file outputs work on Windows.

### Proposed native SSPI and Windows-aware account provisioning

**Status:** specification only, not implemented or qualified by W00-W17.
These are two independent extensions: native Windows machine authentication
without a keytab, and explicit provisioning of a separate AD account/keytab.
Neither authorizes implicit Windows domain join/rejoin or AD mutation during
service enable. Linux join, authentication and defaults remain unchanged.

#### Credential backend selection and identity

- Add Windows-profile `kerberos.credential_backend: keytab|sspi`, defaulting
  to `keytab` for existing installations. Linux rejects `sspi`; unsupported
  values/field combinations are explicit errors. W18 implements the selector;
  native credential acquisition and provisioning commands remain unsupported
  until their separate phases are implemented and qualified.
- `keytab` retains the existing private-input, principal-selection, TGT and
  protected LDAP rules. Accept either an approved imported keytab or one from
  the dedicated-account provisioning command below.
- `sspi` uses Windows-managed credentials for the domain-joined host's confirmed
  computer account. Never extract machine passwords/LSA secrets, export tickets
  or session keys, or create a host-machine keytab. Windows manages computer
  password and ticket rotation; adbind does not reset the secure channel.
- Acquire native credentials under the actual `NT SERVICE\adbind` network
  context. Verify intended computer identity, domain membership and protected AD
  access through supported native APIs and directory checks; a hostname suffix,
  local username or successful credential-handle acquisition is insufficient.
  Do not run as LocalSystem or broaden privileges to obtain a pass.
- Ordinary foreground default credentials belong to the interactive user.
  Reject SSPI foreground unless its actual token/network identity can be proven
  to be the intended computer identity. Never substitute user directory authority.
  Keep current-user, non-domain-joined keytab foreground operation available.
- In SSPI mode reject keytab/principal configuration and `--keytab`/`--principal`
  overrides rather than ignore them. No automatic keytab, NTLM, simple-bind or
  alternate-user fallback. Report missing domain membership, wrong identity,
  expired/unavailable credentials and broken secure channel distinctly.
- Backend/identity changes require transactional re-enable and restart, positive
  candidate verification, old-session retirement and cache invalidation.
  Include backend and confirmed identity in generation/cache scope. Failed
  switches preserve the working installation; never transfer user authority.

#### SSPI Kerberos and protected LDAP

- Reuse DC routing, pinned endpoints/validated `ldap/<dc-fqdn>` targets, bounded
  work, LDAP framing, authorization and generation ownership. Add a native
  credential/security-context adapter, not a replacement proxy/policy engine.
- Select the Kerberos SSPI package explicitly rather than unrestricted Negotiate.
  Require mutual authentication and handle continuation/final server tokens
  plus LDAP SASL security-layer negotiation. Verify negotiated identity and
  capabilities before any application request; do not equate API success with
  protected LDAP.
- For `tls`, retain verified StartTLS/LDAPS, trust/revocation policy and the
  existing TLS minimum. Implement applicable TLS channel binding and qualify
  with AD LDAP channel-binding enforcement; never weaken AD policy or certificate
  verification. For `gss_seal`, negotiate actual SASL confidentiality and native
  SSPI wrap/unwrap for every record; authentication-only/signing-only contexts,
  unencrypted QOP, tampering, replay and invalid sequences fail closed.
  `tls_gss_seal` remains rejected.
- Bound native tokens/records with the existing transport budgets. Test stream
  fragmentation/coalescing, concurrency, paging, referrals and disconnects.
  Unsupported realm/SPN/confidentiality combinations fail without downgrade.
  No ambient user impersonation or unconstrained delegation.
- Caller password confirmation remains verified-TLS user simple Bind, including
  the existing race/negative/cache rules. SSPI host success cannot confirm a
  user's password or grant machine rights to a user session.
- Free credential handles, contexts and native allocations exactly once on
  success, failure, cancellation and retirement; zero owned sensitive buffers.
  Never log tokens/keys/passwords. Integrate setup deadlines and 10-second drain;
  retain ownership/admission for uninterruptible native calls rather than spawn
  unbounded workers or report disposal before it finishes.
- Reacquire usable native credentials for new contexts after ticket expiration
  or Windows computer-password rotation. Existing contexts may drain normally.
  Recovery is bounded and visible; restart neither resets AD credentials nor
  extends cached-password ages. No native session secrets are persisted.

#### Windows `adctl join`: separate account and keytab

Windows `adctl join` will mean **provision an adbind AD account**, not join the
Windows OS. Initially support a dedicated computer-style account ending in `$`,
separate from the server's Windows computer account. Ordinary user accounts,
gMSA password retrieval, host join/rejoin and automatic account deletion are
outside this extension.

```powershell
# Non-mutating Windows planning is supported; live provisioning remains gated.
adctl.exe join --domain ad.example.com --server dc01.ad.example.com `
  --account 'ADBIND-PROXY01$' --user provisioner@ad.example.com `
  --ou "OU=Service Computers,DC=ad,DC=example,DC=com" `
  --keytab "C:\Provisioning\adbind-inputs\machine.keytab" `
  --ownership-record "C:\Provisioning\adbind-inputs\ownership.json" --dry-run --json
```

- Resolve omitted domain from the physical host DNS domain, prompting if absent
  or unsuitable; discover an in-domain port-389 DC using domain LDAP DC SRV
  records, bounded to 10 seconds or a shorter configured timeout. Explicit
  domain/DC options override detection. Surface API/DNS failures without guessed
  fallback. Missing username prompts interactively; append `@REALM` to
  unqualified names only, preserving UPNs and down-level usernames.
- Default dedicated account to `_<SHORTNAME>$` and target container to
  `CN=Computers` beneath the domain naming context. Never truncate an overlong
  default account; require an explicit dedicated name instead. Default outputs
  to `%ProgramData%\adbind-provisioning\secrets\adbind.keytab` and
  `ownership.json`; one explicit output anchors the other beside it.
  Provisioning inputs remain separate from managed installed-service inputs.
  Validate the fully resolved domain, account, OU, paths and authority; keep
  durable plans explicit rather than rediscovering identities during recovery.
  Resume must not invent account/OU/keytab inputs or relax the recorded DC pin.
  A different discovered DC requires explicit recorded `--server`, not retargeting.
  Validate names, escaping and realm/OU.
  Refuse the host's existing account by confirmed SID/GUID as well as name,
  including renamed-host aliases. Never reset its password with join/`ktpass`.
- Default to new-account creation and refuse existing names. Adoption requires
  explicit SID/GUID, proven durable ownership and separate acknowledgement;
  rotation is an explicit operation, never a consequence of repeated join,
  service enable, startup or a DC outage. Define mutually exclusive
  `--adopt-existing` and `--rotate` modes with `--account-guid`,
  `--ownership-record` and `--acknowledge-account-change`; default creation
  requires neither mode. A `--resume OPERATION-ID` mode reconciles a recorded
  recovery state and cannot be combined with a new operation. All modes expose
  `--dry-run`, `--json` and the documented bounded `--timeout`.
- Obtain provisioning credentials through secure interactive input or a
  documented explicit noninteractive secret-input channel. No passwords in
  arguments, environment, SCM command lines, plaintext config or logs.
  Explicit ambient native authentication may be supported but must report
  non-secret authority metadata. Use least-privileged OU/account delegation,
  not a Domain Admin requirement. Local elevation does not imply AD authority.
- Require elevation for protected local publication. Dry-run consumes no
  password and performs no local/AD mutation or LDAP/KDC authentication.
  It may resolve DNS SRV records and prompt for non-secret domain/username,
  with prompts on stderr and no redirected-input consumption. Disclose any read-only AD lookups
  and distinguish an unverified permission estimate from a successful operation.
  Live AD mutation requires separately authorized hosts/accounts.
- Use authenticated, verified protected AD APIs for creation/password writes.
  Generate a strong random secret with a cryptographic RNG and derive AES keys
  from confirmed AD salt/principal/encryption-type/key-version semantics.
  Do not guess salt from display names or permit RC4/DES fallback. Never change
  domain/lockout/encryption policy, host secure-channel credentials, unrelated
  attributes, DNS/firewall or global CA trust. SPN management is not implicit.
- Validate TGT and protected machine LDAP on the selected DC before publication;
  report replication readiness without blind password retries against lagging
  DCs. Reuse keytab validation/writing and anchored private staging/ACL helpers.
  Output only usable AES keys for the dedicated machine principal; record that
  explicit principal rather than rely on hostname-based fallback.
- Publish keytab and non-secret ownership metadata only after validation.
  Reject unsafe ACLs/reparse points/hardlinks; protect backups and staging
  equally. Existing destinations require explicit replacement/generation checks.
  Service enable is a separate action validating actual service-SID access.
- Journal the AD/local stages with non-secret operation ID, account SID/GUID,
  owning DC, version and stage, never recoverable account passwords. This is
  not an atomic cross-system transaction. Bound each network step and total
  operation (default 60s, maximum 5m), with independent 30s compensation.
- Compensate only newly created objects proven owned and unchanged. Never
  delete/reset a pre-existing account as rollback. Ambiguous writes,
  replication uncertainty or AD/local divergence return nonzero
  `recovery_required` and safe recovery guidance. Resume proves remote state/
  ownership before mutation; no blind account-creation/password-reset retry.
- Define explicit rotation coordinated with local installations, preserving
  prior local inputs until validated publication and reporting the unavoidable
  remote password-change boundary. An old local keytab cannot roll back a
  changed AD password. Verify versions/replication and publish replacement
  through service enable; document administrator-managed expiry/rotation policy.
  Disabled/deleted/expired accounts are health failures, not triggers to reset.
- Disable preserves the account/keytab. Duplicate names, wrong authority,
  uncertain publication and incomplete cleanup are explicit sanitized errors,
  with schema-versioned JSON; join does not install/start the service implicitly.

The gated operator checkpoint additionally provides local-only
`adctl join status --ownership-record PATH [--operation-id ID] [--timeout 10s]`.
It inspects existing protected published ownership or the latest journal for an
exact operation, including ambiguous creation without a confirmed object.
It acquires the existing lifecycle lock without creating artifacts, refuses
unsafe/concurrent access, validates bounded candidate/keytab hashes and AES
principal/KVNO, and exposes no keys or passwords. Historical publication must be
distinguished from corrupt evidence after a proven newer generation replaces it.
Recovery/invalid evidence is nonzero with non-secret structured status where
available. Published-only scope does not hide its limitation by claiming that
later operations or retained candidates were checked. Remote state/replication
are explicitly `not_checked`; production join stays `unqualified`. This is not
an account-health, live authentication, production resume or service command.
Omitting the status ownership path selects the default provisioning ownership
record without domain/DC discovery or prompts. Live provisioning remains gated
before any convenience resolution, DNS reads or interactive input.

#### Proposed configuration, migration and visibility

These extend section 8 and are **not accepted by the current loader**:

```yaml
kerberos:
  credential_backend: sspi
  # No keytab/principal; use the confirmed Windows host computer identity.
```

```yaml
kerberos:
  credential_backend: keytab
  keytab: 'C:\ProgramData\adbind\secrets\adbind.keytab'
  principal: 'ADBIND-PROXY01$@AD.EXAMPLE.COM'
```

Omitting the new selector preserves existing keytab behavior. Provisioning
credentials are never daemon configuration. Managed manifests/configuration and
service show/status/control JSON expose backend, intended/confirmed non-secret
account, verification state, ownership reference and recovery errors; SSPI
reports keytab `not_applicable`, not fabricated validity. Unsupported newer
manifest backends fail closed. Upgrade cannot silently change identity.

Document both deployment paths, native foreground limitations, local service
vs network identity, delegated account lifecycle/recovery and temporary-secret
cleanup. Packages/release notes identify qualified backends/targets; proposed
commands remain labelled unsupported until their phases pass.

### Automatic machine-principal selection

1. An explicit principal wins and must exist with usable keys in the keytab.
   Never silently substitute another identity when an explicit one fails.
2. Otherwise derive `<SHORTNAME>$@<REALM>` from the local Windows computer short
   name and the configured/validated AD realm (normally the uppercase AD DNS
   domain). Inspect the keytab for that machine-account principal first.
3. Only if that principal is absent, look for single-component machine-account
   names ending in `$` in the same realm. Exclude SPNs such as `host/name`,
   `ldap/name`, and `cifs/name`, user principals, and entries in other realms.
   Deduplicate multiple key versions/encryption types of the same identity.
4. If exactly one eligible alternate exists, select it and report the hostname
   mismatch and selected principal (never keys). This handles renamed hosts or
   deliberately provisioned machine accounts without guessing an SPN.
5. No eligible candidate or multiple distinct eligible alternates is an explicit
   error requiring `--principal`; do not choose the first keytab entry. If the
   expected principal exists but its keys are unusable or AD rejects it, report
   that problem rather than falling through to a different machine identity.
6. Validate the selected identity by TGT and protected machine LDAP bind during
   enable, then record it in managed configuration. Re-evaluate a missing
   principal only on validated configuration/keytab replacement, not per query.

These rules apply only to keytabs. Dedicated-account provisioning records its
explicit principal; SSPI verifies native computer identity and rejects overrides.

### Log inspection

Provide `adctl service log` with:

- `-f`/`--follow`, `-n`/`--lines` (default 100), `--since`, `--until`;
- `-p`/`--priority` (severity threshold or range), `--component`, `--event-id`,
  `--grep` (validated regular expression);
- `--output short|json`, `--source auto|eventlog|file`, and `--no-pager`.

Accept RFC 3339 times and documented relative times such as `10m ago`; use UTC
in JSON and reject invalid/reversed ranges. Apply filters before the line limit.
Output oldest-to-newest within the selected tail, with bounded streaming follow.
File queries include retained gzip archives; follow survives rotation without
duplicates. Event Log follow uses bookmarks and reports retention gaps.
Access denied, missing sources, corrupt archives, and disconnected control
channels are explicit errors; no matching events is a successful empty result.

`auto` selects Event Log when configured, otherwise local files; it does not merge
duplicate copies across sinks. TCP syslog is an output, not a query API:
`service log` cannot retrieve historical collector data. Explain this limitation
and show the configured collector when local history is unavailable.

## 8. Proposed configuration contract

W18 implements the backend selector in section 7, with omitted selection retaining
the keytab default. SSPI is planning-only and every operational entry point rejects
it explicitly until W19 qualification. Windows account provisioning remains
proposed W20 work. These additions do not retroactively complete W17 live gates.

W01 implements the following **planning schema**, not an operational Windows
daemon. `config.LoadConfigPlan` parses and validates it without starting resources.
`config.LoadConfig`, domain bootstrap, and generation publication explicitly return
`ErrRuntimeUnsupported` for `windows_proxy`. Do not use the planning API as a
runtime-support check. Existing Linux defaults and `cache_limits`, `ldap`, and
`kerberos` keys remain intact; Windows-only blocks on a Linux profile are errors.

```yaml
runtime:
  profile: windows_proxy
domain:
  dns_domain: example.com  # Required AD DNS domain; not inferred from host DNS.
listeners:
  dns:
    enabled: true
    address: "127.0.0.1"
    port: 53
    transports: [udp, tcp]
  kerberos:
    enabled: true
    address: "127.0.0.1"
    port: 88
    transports: [udp, tcp]
  ldap:
    enabled: true
    address: "127.0.0.1"
    port: 389
    transports: [tcp]
    trusted_local: true
    # Certificate/key omitted: generate a secured self-signed StartTLS certificate.
ldap_proxy:
  cache_enabled: true
  negative_ttl: 5s
  # search_bases: ["DC=example,DC=com"]  # Default: ldap.base_dn.
  # allowed_attributes: [cn, sAMAccountName, member, memberOf]
  auth:
    mode: race
    deadline: 10s
    max_dcs: 3
    max_concurrent: 64
    caller_rate_per_second: 10
    account_rate_per_second: 1
    password_cache:
      enabled: true  # Explicit availability/security tradeoff; default is false.
      fresh_ttl: 60s
      absolute_ttl: 1h
      verifier_ttl: 8h
      max_entries: 1000
      max_bytes: 4194304
kerberos:
  keytab: 'C:\ProgramData\adbind\secrets\adbind.keytab'
  # principal omitted: prefer <SHORTNAME>$@<REALM>, then unique machine fallback.
ldap:
  protection: tls
  use_tls: true
  tls_revocation: none  # Explicit strict is fail-closed; see upstream policy.
  # Use host/enterprise CA trust; tls_ca_file may supply additional trusted CAs.
logging:
  max_queue_events: 1024
  max_queue_bytes: 4194304
  eventlog:
    enabled: true
  syslog:
    enabled: true
    # Defaults to tcp and syslog.<validated-ad-dns-domain>:514.
    # For protected delivery, set transport: tls (default port 6514).
  file:
    enabled: false
    path: 'C:\ProgramData\adbind\logs\adbind.jsonl'
    max_size_mib: 10
    max_retained_files: 7
    compress: true
```

For example, changing DNS to 1053, Kerberos to 1088, and LDAP to 1389 changes only
local listener ports. Installation validation must report the effective ports
and the need to configure each consuming application.

### W01 schema defaults, validation, and reload contract

Omitting `runtime.profile` preserves `linux_winbind` on Linux; native Windows
rejects that profile before legacy defaults or domain detection. `windows_proxy`
must be explicit. AD DNS domains are validated, lowercased, and stripped of one trailing
dot before deriving the realm/base DN/syslog host. Windows planning never fills
Unix socket, `/etc/krb5.keytab`, or `/home` paths and does not pick a principal
without keytab metadata. W02 implements trusted known-folder defaults in the
Windows platform backend/qualification command; pure planning APIs still leave
unprovisioned paths unresolved. W14 owns actual service credential provisioning.
Paths are literal (no environment expansion); NUL/newline and whitespace-only
paths are rejected. Empty optional file-log paths remain unresolved until W02.
Planning can omit a keytab path; `Config.Validate` and `reconfigure.FileSource`
require an explicit provisioned path. Existence validation alone does not qualify
keytab contents or permissions; `FileSource` separately requires a bounded regular
file and usable identity metadata, and W14 owns Windows ACL/install validation.

| Setting | Effective default | Accepted bounds/options |
| --- | --- | --- |
| Listener enabled/address/port | Enabled, `127.0.0.1`, DNS 53 / Kerberos 88 / LDAP 389 | Explicit IP, port 1-65535 |
| Listener transports | DNS/Kerberos TCP+UDP; LDAP TCP | Nonempty, unique; no CLDAP |
| LDAP trusted local | True for loopback, false otherwise | Cannot be true on non-loopback |
| Directory cache / negative TTL | Enabled / 5s | TTL 0-5s; zero disables negative caching |
| Query search bases | `ldap.base_dn` (derived from AD DNS domain when omitted) | 1-64 nonempty DNs within that base |
| Allowed attributes | `objectClass`, `objectGUID`, `objectSid`, `distinguishedName`, `cn`, `name`, `sAMAccountName`, `userPrincipalName`, `member`, `memberOf`, `primaryGroupID` | 1-128 unique named descriptors; no wildcards, OIDs, options, or known sensitive attributes |
| Authentication mode / deadline / DCs | `single_dc` / 10s / 3 | `single_dc` or `race`; 1-30s; 1-8 DCs |
| Concurrent authentication / caller rate / account rate | 64 / 10 per second / 1 per second | 1-4096 concurrent; rates 1-1000 per second |
| Credential cache enabled / fresh / absolute / verifier retention | False / 60s / 1h / 8h | Fresh 0-300s; absolute 1s-24h, at least fresh; verifier at least absolute, at most 7d; recoverable bytes at most 5m |
| Password cache entries / bytes | 1000 / 4 MiB | 1-100000 / 1 KiB-1 GiB |
| Outgoing LDAP protection | `tls`, with `ldap.use_tls: true` | `tls` or `gss_seal`; TLS flag must agree; `tls_gss_seal` explicitly rejected |
| Event Log / syslog / file enabled | True / false / false | At least Event Log or file must be enabled for local diagnostics |
| Syslog transport / address | `tcp` / `syslog.<ad-dns-domain>:514` | `tcp` or `tls`, explicit `host:port` override; TLS defaults to 6514 |
| File size / retained files / compression | 10 MiB / 7 / true | 1-1024 MiB / 1-1000 files |
| Per-sink queue events / bytes | 1024 / 4 MiB | 1-65536 / 64 KiB-64 MiB |

These upper bounds are explicit W01 schema safeguards, not claims that runtime
admission, caching, queues, or rotation already operate. Pointer-valued fields
distinguish omission from explicit false/zero; disabled policies still require
valid settings. New blocks use strict YAML: unknown/duplicate keys, aliases,
merges, nulls, empty required string values, and non-boolean flag spellings are
rejected. Windows documents also reject null/alias/merge ambiguity in existing
identity/security fields. An explicit empty list is not an omitted default.

Listener addresses reject hostnames, zones, IPv4-mapped IPv6, multicast, and
limited broadcast. Non-loopback enabled listeners require `allowed_clients`
CIDR networks. Conflicting address/port/transport endpoints, including same-family
wildcard overlap, are rejected; disabled listeners and disjoint transports/IP
families do not conflict. W03 owns actual dual-stack socket behavior and
custom-port bootstrap recursion guards. Only LDAP accepts `trusted_local`,
`tls_certificate`, and `tls_private_key`; configured certificate/key pairs are
all-or-neither. Omission reserves generated certificates for W06/W14, not an
insecure runtime fallback.

Windows machine queries reject LDAP bind credentials and inconsistent/unknown
protection modes. `gss_seal` selects no TLS for machine queries; actual sealed
records are implemented and qualified in W05. Separate simple password binds
still require verified TLS; W09 owns racing, not this transport requirement.
Host/enterprise trust is W04; `ldap.tls_ca_file` is the configured additional
bundle. Attribute validation denies known password, LAPS/gMSA/recovery secrets
and security descriptors. This schema check does not replace W06/W08 runtime
filter, authorization, sensitive-data, or cache-eligibility checks.

Syslog overrides are destinations, not URLs or UDP endpoints; unspecified,
multicast, limited-broadcast, or scoped IP destinations are rejected. TLS client
certificates require their key; TLS files under `tcp` are errors rather than
silently ignored settings. No sinks are implemented by W01.

`EffectiveWindowsSettings` returns fresh, non-secret metadata: effective Windows
policies, paths, and selected identity/source/mismatch status, never key bytes,
passwords, tickets, or private-key contents. JSON durations are nanoseconds.
An omitted planning identity is empty; an explicit configured identity can be
shown before keytab resolution, but its presence/key usability is not yet
established. Explicit principals must be fully
qualified in the configured AD realm, without escapes, whitespace, NUL, or
empty components. `ResolveWindowsPrincipal` returns a copied snapshot and selects:
explicit existing identity; otherwise `<SHORTNAME>$@<REALM>`; otherwise a unique
same-realm single-component machine account ending `$`. Implicit SPNs/users are
excluded. Alternate identities are case-insensitively deduplicated, not chosen by
file order. Ambiguity (even an alternate with unusable keys), absent explicit
identity, or selected identity without correctly sized AES 17-20 keys is an error.
An existing but unusable expected identity never falls back. Explicit SPNs remain
possible only when deliberately configured and present with usable keys.

`Config.ValidateReload` classifies LDAP proxy policy, outgoing LDAP security, and
same-account Kerberos keytab replacement as generation-reloadable. W18 makes
Windows backend and machine-account changes restart/re-enable-only; Linux
Kerberos reload semantics remain unchanged. Runtime, listeners,
logging, domain/discovery, LDAP base DN, DNS/cache/service limits, protocol/socket,
and host integration remain restart-only. Static comparison is conservative:
rewriting omitted settings as explicit equivalent defaults can require restart.
Snapshots deep-copy nested policy pointers/slices. `FileSource` fingerprints
semantic configuration, keytab content and freshly selected identity, configured
LDAP trust/certificate/key content, enabled TLS syslog security files, and topology.
Disabled LDAP listener/syslog TLS resources are not read. File content changes
invalidate a generation even when the path is unchanged; YAML formatting does
not. Raw credential buffers are best-effort wiped; this is not a guarantee of
secure zeroization of all Go/library copies. Publication remains runtime-gated.

## 9. Acceptance criteria and release gates

1. **Native Windows:** build and run both executables on each target Windows
   version. Exercise SCM enable, reboot/autostart, stop, restart, disable, and
   foreground Ctrl+C without Unix dependencies. Cross-compilation alone is not
   Windows qualification.
2. **Port conflicts:** occupy each TCP/UDP port separately and then all ports.
   Startup remains responsive; unaffected endpoints serve traffic; status names
   failures. Release a port and verify binding within the next 60 seconds plus
   a 2-second scheduling allowance. No duplicate listeners or retry leaks.
3. **Custom ports:** verify actual DNS UDP/TCP on 1053, Kerberos UDP/TCP on 1088,
   and unbound LDAP search/simple bind on loopback 1389 with optional StartTLS.
   Default ports remain unused. Test explicit IPv6, reserved ports, permission
   errors, and shutdown during retry.
4. **Fast authentication:** with mock DCs returning success at 50 ms, rejection
   at 10 ms, and hanging until deadline, return success within 250 ms on an
   unloaded test host. Verify exactly one client result and loser cleanup within
   one second, without making response delivery wait for cleanup.
5. **Negative aggregation:** with three selected DCs, all definitive negatives
   return promptly; two negatives plus one hang return negative at the 10-second
   deadline, not earlier; one negative plus two hangs returns unavailable.
   Use deterministic clocks plus a wall-clock test bounded to 10.5 seconds.
   Test zero/one/two DCs, mixed operational failures, simultaneous success and
   final negative, caller cancellation, and late replies.
6. **Authentication safety:** verify no unprotected upstream LDAP operations,
   TLS downgrade, duplicate DC votes, post-submission retries, or credentials in
   any sink. Verify rate/admission limits and health classification. Use
   dedicated lab accounts to measure failed-password lockout multiplication,
   stale-password acceptance, disabled accounts, replication lag, and expiry.
   Test credential caching both disabled and enabled.
7. **LDAP cache:** 100 sequential identical eligible group searches within TTL
   perform one logical upstream search; 100 concurrent cold requests coalesce
   into one logical search (with only the bounded read-policy attempts).
   Test identity/control/filter separation, nested/ranged/paged completeness,
   invalidation, TTL expiry, bypass, empty results, failed rebinds, and byte/entry
   bounds. An expired membership never authorizes during DC outage. Verify
   exact-query hits and safe cross-query object reuse; partial graphs/attributes
   must not establish absence, nested membership, or primary-group membership.
8. **Keytab installation:** under a normal user, reads/replacement of keytab,
   TLS key, config, and executable fail; the service account can read credentials
   but not replace them. Test spaces in paths, hostile reparse points, wrong
   principal, corrupt keytab, unreachable DC, repeated enable, and rollback after
   every provisioning stage. No secret bytes appear in command output/logs.
9. **Logging:** validate Event Log provider/events and collector-side RFC framing,
   TLS verification, reconnect, full queues, loss counters, and bounded shutdown.
   Force multiple rotations and interrupted compression; active files stay
   within 10 MiB and retained closed logs never exceed seven. Exercise disk-full
   and permission errors without blocking authentication.
10. **Log CLI:** compare identical filter results from Event Log and file fixtures.
    Test compressed history, follow across rotation/restart, time bounds,
    priorities, invalid regex, access denial, retention gaps, and JSON output.
11. **Regression/soak:** run existing Linux suites and relevant Windows-native
    unit/integration tests, including race detection where supported. Soak port
    conflicts, DC outages/recovery, collector outage, authentication races, and
    repeated restarts; handles, goroutines, queues, and memory remain bounded.
    Replace platform-dependent test assumptions, not Linux functionality.
12. **Local LDAP and TLS:** fresh installation without a supplied certificate
    supports unbound loopback identity/group searches and optional StartTLS.
    Test generated certificate persistence/renewal and explicit client trust.
    Non-loopback anonymous/unencrypted access, forbidden attributes, failed-bind
    privilege retention, and user-to-machine authorization fallback must fail.
    Verify protected upstream searches/probes, not only protected password binds.
13. **Upstream trust and GSS:** exercise enterprise CA trust under the actual
    service identity, explicit CA bundles, hostname/expiry/revocation failures,
    trust reload, and unsupported GSS confidentiality. Prove post-bind signing
    and sealing when selected; never mistake authentication-only GSS for sealing.
14. **Password cache:** after live success, 100 permitted identical fresh checks
    make zero new upstream password submissions. Test wrong-password misses,
    zero fresh TTL, fixed-age expiry despite repeated hits, 1-hour outage
    cutoff, no extension by restart, limits/eviction, and invalidation. Mixed
    negative votes, TLS failure, and policy denial must not trigger outage
    fallback. Test independent 5-minute password erasure/8-hour verifier expiry,
    process-local keys, retained-verifier rejection, and mandatory protected
    rebind after erasure. Cached sessions must not obtain machine rights or stale groups.
15. **Principal and syslog defaults:** test expected machine principal, unique
    renamed-host alternate, SPN-only keytab, ambiguous alternatives, unusable
    expected keys, and explicit override. Enabling syslog with only `enabled`
    connects to `syslog.<primary-ad-dns-domain>:514`; test unknown domain,
    DNS/connect failure/retry, explicit destination, and TLS with no downgrade.
16. **Native SSPI:** on each target OS under the actual virtual service account,
    prove intended host-computer authentication without keytab/password export,
    explicit Kerberos/no NTLM, mutual LDAP authentication, verified TLS including
    enforced channel binding, and actual GSS confidentiality when selected.
    Test computer-password rotation, ticket expiry, secure-channel/DC outages,
    cancellation, wrong SPNs, tamper/replay, unsupported referrals and handle/
    context cleanup. Ordinary-user foreground must not gain machine authority.
    Password-confirmation racing and user-session authorization remain unchanged.
17. **Dedicated-account join:** with explicit delegated lab authority, create a
    new isolated computer-style account and protected AES keytab, then enable
    under the actual service identity. Verify host-account name/SID/GUID refusal,
    minimum delegation, duplicate/adoption ownership, AES salt/KVNO correctness,
    secret-free output, ACL/reparse/hardlink protection, dry-run nonmutation,
    wrong/expired authority, unreachable DC and replication lag. Inject failures
    before/after every remote/local stage, including uncertain write completion;
    prove compensation scope and explicit recovery-required outcomes.
18. **Backend/lifecycle migration:** preserve old keytab installs with omitted
    selector; test verified keytab-to-SSPI and SSPI-to-keytab changes, unsupported
    manifest downgrade, actual authority/cache separation and failed-switch
    preservation. Qualify dedicated-account rotation and recovery without
    pretending old local keys undo remote password changes. Run the two-hour
    fault soak and 100 restarts for each newly qualified backend on applicable
    target OSes; verify settled resource bounds and no restart cache-age extension.

Gates 16-18 qualify the proposed credential extensions separately in W21.
They do not retroactively invalidate recorded W00-W16 implementation evidence
or count as passed by W17's original 1-15 qualification.

## 10. LLM-executable implementation plan

This section is the implementation queue for this feature. Sections 1-9 remain
the behavior contract; completing a phase does not waive their requirements.
The ledger below records current phase status; unstarted phases remain
**pending**. An inventory phase completing does not mean the feature is
implemented or Windows-qualified.

### Execution rules

Execute one phase, or one explicitly identified checkpoint within a phase, per
coding session. Before editing:

1. Read this phase, its referenced requirements, and the prerequisite handoffs.
   Inspect current source, repository instructions, and worktree changes.
   Suggested package paths below are starting points, not permission to replace
   existing implementations wholesale.
2. Confirm prerequisites are complete. If an interface or capability is missing,
   report the specific blocker instead of creating a success-shaped stub.
   Do not bypass transport, authorization, or credential safeguards to reach a
   later phase.
3. Write down the bounded change and the tests that will prove it. Reuse existing
   router, lifecycle, cache, limits, configuration, and logging helpers wherever
   their semantics fit. Do not add a generic framework for speculative phases.
4. Implement with tests, update directly affected documentation, and run focused
   build/test/vet checks. Preserve Linux defaults; unfinished Windows features
   must remain disabled or explicitly unsupported, not silently accepted.
5. Stop at the phase boundary. Report changed surfaces, exact commands/results,
   unmet gates, and the next ready phase. Do not automatically install a service,
   join AD, alter host trust/firewall/DNS, or commit changes.

If a phase exceeds one reviewable change, split it at the listed checkpoints,
keeping its dependencies and exit gate. Never mark it complete after only the
first checkpoint. Separate pure logic, OS adapters, and native integration tests
where useful, without inventing mock-only production behavior.

Use the current [Go module](go.mod), [Makefile](Makefile), and
[offline workflow](.github/workflows/check.yml) as the validation baseline.
Typical focused checks are `go test -short -count=1 -timeout=120s <packages>`,
`go vet <packages>`, and targeted `go test -race` where supported. Follow the
repository's pinned toolchain rather than independently upgrading Go.
Use `./pkg/... ./cmd/...` for repository-wide package tests, not the root's
historical standalone fixtures. A Linux `GOOS=windows GOARCH=amd64 go build
./cmd/...` checks compilation only; native Windows execution is a separate gate.

Record status and a concise handoff in this section when execution begins:
phase/checkpoint, prerequisite revisions, implementation status, tests and
platform, measured outcomes, outstanding native/lab gates, and next action.
Use `pending`, `in_progress`, `blocked`, or `done`. A blocked native/lab gate may
be distinguished from completed offline implementation, but the phase is not
`done` until its exit gate passes. Do not create parallel completion-report files.

### Phase/dependency ledger

Dependencies refer to completed prerequisites, not merely earlier row numbers.
The order below is a recommended serial execution order; independent branches
may proceed separately, but avoid concurrent edits to shared files.

| Phase | Deliverable | Requires | Section 9 gates covered | Status |
| --- | --- | --- | --- | --- |
| W00 | Baseline and requirement/test inventory | None | Baseline for all | done |
| W01 | Configuration and principal selection | W00 | 15, configuration portions of 3/6/14 | done |
| W02 | Platform separation and foreground runtime | W00 | 1, 11 | done |
| W03 | Independent listener supervisor | W01, W02 | 2, 3 | done |
| W04 | Protected upstream LDAP and host CA trust | W01, W02 | 6, 13 | done (Linux + native library qualification; Windows runtime remains gated) |
| W05 | Actual GSSAPI sign-and-seal transport | W04 | 13 | done (synthetic, native Windows and consenting read-only AD qualification; TLS-plus-seal rejected by AD design) |
| W06 | Inbound LDAP protocol and local trust policy | W03, W04 | 3, 12 | done (Linux + native Windows library qualification; forwarding/auth/runtime remain gated) |
| W07 | LDAP search forwarding and read racing | W06 | 6, 7, 12 | done (bounded opt-in library; Linux/native/read-only AD qualification; user Bind/cache/runtime remain gated) |
| W08 | Exact-query cache and safe object reuse | W07 | 7 | done (bounded memory-only scoped cache; Linux/native qualification; authentication/runtime remain gated) |
| W09 | Live password binds and race decisions | W07 | 4, 5, 6 | done (protected user sessions, offline/native race gates; live policy W17 remains gated) |
| W10 | Optional credential cache and cached sessions | W08, W09 | 6, 14 | done (opt-in bounded memory store, fixed-age live/fresh/outage decisions, restricted cached authority and offline/native gates) |
| W11 | Structured logging and bounded file sink | W01, W02 | 9 | done (structured events, bounded independent queues, private rotating/gzip files, offline/native qualification) |
| W12 | Event Log and TCP/TLS syslog sinks | W04, W11 | 9, 15 | done (registered Application source/resources, framed TCP/verified TLS/mTLS, local failure diagnostics and offline/native gates; runtime/installation/log CLI remain gated) |
| W13 | SCM lifecycle and local control/status | W03, W12 | 1, 11 | done (shared bounded lifecycle, authenticated local named pipe, SCM checkpoints/stop/recovery and native qualification; production bootstrap/install/CLI remain gated) |
| W14 | Transactional installation and secure provisioning | W01, W06, W13 | 1, 8, 12, 15 | done (owned secure publication, virtual account, actual-identity TGT/protected LDAP, native enable/update/rollback; optional firewall publication remains an authorized release qualification) |
| W15 | Service management and log-query CLI | W14 | 1, 10 | done |
| W16 | Integration, packaging, CI, and operator docs | W05, W10, W15 | Cross-cutting | done (supported offline CI and isolated clean-install evidence; live release certification remains W17) |
| W17 | Native Windows/AD qualification and release gate | W16 | All 1-15 | supported offline prerequisite done; live qualification blocked pending designated environments/consent |
| W18 | Explicit credential-backend contract and adapters | W16 | Configuration/migration portions of 16-18 | done (offline contracts, ownership, migration and preserved keytab gates; SSPI remains unavailable) |
| W19 | Native SSPI machine authentication and protected LDAP | W18, W05, W13 | 16, SSPI portions of 18 | offline adapter and isolated SCM harness implemented; complete native qualification and production activation blocked |
| W20 | Windows dedicated-account join and keytab lifecycle | W18, W14 | 17, account portions of 18 | in progress; isolated native lifecycle/service checkpoints and gated operator/status wiring; full qualification pending |
| W21 | Extended credential deployment and release qualification | W17, W19, W20 | 16-18 plus regressions of 1-15 | pending |

### W00 - Establish the baseline

**Scope:** inspect current implementations and map every section 9 criterion to
an existing test or a missing test. Identify Windows compile blockers, OS-specific
imports, LDAP security-layer support, and shared lifecycle ownership. Record
reusable helpers and concrete gaps, without refactoring them.

**Checkpoints:** capture Linux focused/full baseline as appropriate; attempt
Windows cross-build; identify available native Windows and isolated AD lab
environments. Record existing failures separately from new feature failures.

**Exit gate:** baseline commands/results and a test ownership map are recorded;
each unavailable environment is identified with the exact gate it blocks.
Missing lab access does not prevent this inventory phase from completing.
**Non-goals:** dependency upgrades, unrelated fixes, live authentication against
production accounts, or claiming Windows support from a build.

#### W00 completion record - 2026-10-07

**Status: done (inventory only).** Source/test inventory, Linux baseline,
Windows compile probe, dependency capability checks, and environment/access
limitations are recorded below. No production code, dependencies, test behavior,
service installation, AD accounts, or host settings changed. W01-W17 are still
pending; the known feature gaps are their work, not failures to complete W00.

**Prerequisite revision:** `eae755c76cfe2a1f7086f163fe1472494f57f602`
(`docs: specify Windows proxy daemon and phased implementation`). The worktree
was clean before these checks. Evidence describes that revision, using its
existing [Go module](go.mod), [Makefile](Makefile), and CI configuration.

##### Baseline commands and outcomes

Host: Linux/amd64. Toolchain: `go1.26.8`; module language version: `go 1.26.0`.
`CGO_ENABLED=1` was the observed Linux test environment, not a promise that the
Windows race detector or native dependencies work. The package selectors
`./pkg/... ./cmd/...` resolve to 38 packages: 26 with executed tests and 12
reporting no test files. Root standalone programs and `integration`-tagged
tests are intentionally outside this offline baseline.

| Check | Exact command | Outcome |
| --- | --- | --- |
| Toolchain/environment | `go version`; `env -u GOROOT GOTOOLCHAIN=go1.26.8 go env GOOS GOARCH GOVERSION CGO_ENABLED` | `go1.26.8`, `linux`, `amd64`, CGO `1` |
| Module integrity | `env -u GOROOT GOTOOLCHAIN=go1.26.8 go mod verify` | All modules verified; no downloads/manifest changes needed |
| Full Linux baseline | `make check` | Exit 0; all six commands below ran successfully |
| Windows command cross-build | `env -u GOROOT GOTOOLCHAIN=go1.26.8 GOOS=windows GOARCH=amd64 go build ./cmd/...` | Exit 1; existing platform compile blockers below |
| Isolated portable packages | `env -u GOROOT GOTOOLCHAIN=go1.26.8 GOOS=windows GOARCH=amd64 go build ./pkg/netutil ./pkg/persist ./pkg/protocol` | Exit 0; compile evidence only |
| Upstream dependency cross-build | `env -u GOROOT GOTOOLCHAIN=go1.26.8 GOOS=windows GOARCH=amd64 go build github.com/go-ldap/ldap/v3 github.com/otuschhoff/gokrb5/v8/client github.com/coreos/go-systemd/v22/journal` | Exit 0; does not qualify OS behavior or LDAP security layers |
| GSS protection primitive tests | `env -u GOROOT GOTOOLCHAIN=go1.26.8 go test -count=1 -timeout=120s github.com/otuschhoff/gokrb5/v8/gssapi -run '^Test(SecurityContext\|ChannelBindings)' -v` | Exit 0; five top-level tests, including both rotated-token subtests, passed |
| Explicitly unavailable live gate | `env -u GOROOT -u ADBIND_LIVE_AD_DOMAIN -u ADBIND_LIVE_KEYTAB GOTOOLCHAIN=go1.26.8 go test -v -short -count=1 -timeout=120s ./pkg/krb5 -run '^TestLiveADReadOnlyInterop$'` | Test skipped for missing explicit domain/keytab; package PASS is **not** live qualification |

The successful `make check` expanded to:

```sh
env -u GOROOT GOTOOLCHAIN=go1.26.8 go build ./cmd/...
env -u GOROOT GOTOOLCHAIN=go1.26.8 go test -short -count=1 -timeout=120s ./pkg/... ./cmd/...
env -u GOROOT GOTOOLCHAIN=go1.26.8 go vet ./pkg/... ./cmd/...
env -u GOROOT GOTOOLCHAIN=go1.26.8 go test -race -short -shuffle=1789043125467111301 -count=2 -timeout=120s ./pkg/... ./cmd/...
env -u GOROOT GOTOOLCHAIN=go1.26.8 go test -race -short -shuffle=1789043125432650147 -count=2 -timeout=120s ./pkg/... ./cmd/...
env -u GOROOT GOTOOLCHAIN=go1.26.8 go test -race -short -shuffle=on -count=3 -timeout=120s ./pkg/... ./cmd/...
```

There were no Linux failures in this baseline. The Windows compiler reported:

```text
pkg/logging/private_record.go:34:36: undefined: syscall.Stat_t
pkg/hostconfig/ownership.go:64:35: undefined: syscall.Stat_t
pkg/hostconfig/ownership.go:68:93: undefined: syscall.O_NOFOLLOW
pkg/hostconfig/ownership.go:73:20: undefined: syscall.Flock
pkg/hostconfig/ownership.go:73:38: undefined: syscall.LOCK_EX
pkg/hostconfig/ownership.go:73:54: undefined: syscall.LOCK_NB
pkg/hostconfig/ownership.go:293:57: undefined: syscall.O_NOFOLLOW
pkg/hostconfig/ownership.go:303:35: undefined: syscall.Stat_t
```

These are pre-existing failures for the new target, not regressions introduced
by W00. They are the **first observed blockers**, not an exhaustive compiler
error list: failures in prerequisite packages can hide downstream compilation
errors. W02 must re-run the cross-build after each coherent platform split.

##### Platform and lifecycle inventory

| Surface and current evidence | Reuse or required boundary | Owner |
| --- | --- | --- |
| [Private recordings](pkg/logging/private_record.go) use Unix owner IDs, mode bits, and `syscall.Stat_t`. | Preserve redaction/caps; use Windows effective ACL and safe-path validation rather than bypassing ownership checks. | W02, W14 |
| [Host ownership](pkg/hostconfig/ownership.go) uses Unix stat/UID/GID, `O_NOFOLLOW`, `Flock`, and chown-based atomic replacement; [include integration](pkg/hostconfig/includes.go) checks Linux paths and invokes SSH/systemctl. | Keep the Linux adapter intact and exclude it from Windows runtime behavior. Windows install rollback needs a separate ACL/reparse-point implementation, not chmod substitutions. | W02, W14 |
| [Socket server](pkg/server/socket_server.go) contains more `syscall.Stat_t` checks, Unix socket bind/dial, and UID/mode rules; [systemd activation](pkg/server/systemd_socket.go) adopts file descriptor 3. | Additional source-confirmed separation work hidden behind the first compiler failures. Windows proxy mode must not instantiate this winbind server. | W02 |
| [Main orchestration](cmd/adbind/main.go) unconditionally creates the Unix server, uses SIGTERM/SIGHUP, starts listeners before validating the initial generation, and exits on initial generation validation failure. | Extract shared process ownership and platform startup/reload triggers. Windows must remain responsive during remote outage, without publishing unvalidated credentials/configuration. | W02, W13 |
| [Configuration](pkg/config/config.go), [persistent store](pkg/persist/store.go), [join](pkg/join/join.go), and [Kerberos file output](pkg/krb5/proxy_krb5conf.go) default to `/run`, `/var/lib`, `/etc`, and `/home`. | Use known-folder/private instance paths in the Windows profile, not environment-based or working-directory defaults. Existing POSIX modes are not proof of Windows ACL protection. | W01, W02, W14 |
| [DNS OS bootstrap](pkg/dns/resolver.go) and [resolver parsing](pkg/dns/resolver_resolvconf.go) read `/etc/resolv.conf`. | Windows needs actual OS resolver discovery and recursion guards for every configured local proxy port; retain Linux bootstrap behavior. | W02, W03 |
| [Regular-file reader](pkg/netutil/files.go) uses `O_NONBLOCK` and bounded regular-file checks. It cross-compiles in the isolated probe. | Preserve size/regular-file guarantees, but independently validate Windows reparse-point, handle identity, and blocking behavior. Compilation is not a Windows safe-file test. | W02, W14 |
| [DNS listener](pkg/dns/resolver_service.go) and [Kerberos listener](pkg/krb5/proxy_service.go) require UDP then TCP; a TCP failure closes working UDP. [Infrastructure startup](pkg/domain/bootstrap.go) hardcodes loopback 53/88, logs individual failures, and has no listener retry supervisor. | Reuse packet handlers, forwarder injection, and work limits; add per-transport supervision and readiness. Do not silently change the existing Linux all-or-nothing listener contract. | W03 |
| [Logging](pkg/logging/logger.go) synchronously writes console/journal/file output; the ordinary file mirror is unrotated and lacks the proposed queues. [adctl](cmd/adctl/main.go) registers only join/SPN commands. | Preserve existing logging callers and command patterns, then add Windows sinks, installation, service management, and log inspection explicitly. | W11-W15 |
| [Configuration tests](pkg/config/config_test.go) call `syscall.Mkfifo`; [socket tests](pkg/server/socket_server_test.go), [ownership tests](pkg/hostconfig/ownership_test.go), and [recording tests](pkg/logging/private_record_test.go) assume Unix sockets or POSIX ownership/mode semantics. | Separate genuinely Linux-specific tests and add Windows equivalents for common guarantees. A production cross-build does not compile or qualify these test files; do not skip whole shared suites to obtain a green Windows job. | W02, W16 |
| [Offline CI](.github/workflows/check.yml) uses Ubuntu; [release CI](.github/workflows/release.yml) emits Linux/amd64 artifacts; no repository `*windows*.go` implementations were found. | Add native Windows jobs/resources/artifacts later, with separate qualification of each named Windows version. | W02, W16, W17 |

Shared resource ownership must remain explicit:

- [Process infrastructure](pkg/domain/bootstrap.go) owns the process DNS/Kerberos
  listeners. [Reconfiguration](pkg/reconfigure/reconciler.go) owns validated
  generations and borrower retirement; [runtime preparation](cmd/adbind/reconfigure.go)
  uses `ExternalInfrastructure` so generations do not recreate those listeners.
  Reuse this ownership split for LDAP/control/sink lifetimes rather than creating
  one listener or retry loop per generation.
- [Domain lifecycle](pkg/domain/domain.go) owns LDAP pools, recovery/scanner/
  refresh workers, lifecycle cancellation, and tracked leases/retirement.
  Its `Close` waits on its worker group; this is not by itself proof of a single
  end-to-end SCM drain deadline.
- [Bounded work](pkg/netutil/work.go) owns admitted connections, workers, byte
  reservations, cancellation, and default 10-second drain per owner.
  [Shared flights](pkg/netutil/flights.go) supports independent waiter cancellation.
  [Kerberos service](pkg/krb5/service.go) owns leased credential clients.
  Do not confuse separate owners' deadlines with one overall shutdown budget:
  current main also uses 20-second generation drains and a 5-second Kerberos drain.
- [Runtime health](pkg/domain/state.go), [DC health](pkg/dcrouter/health.go), and
  [local observer](pkg/stats/observer.go) provide useful status inputs. They do
  not yet implement SCM status, named-pipe ACLs, or per-failed-listener retry state.

##### LDAP, cache, and dependency capability inventory

The effective LDAP dependency is the replacement in [go.mod](go.mod):
`github.com/go-ldap/ldap/v3 v3.4.6` resolves to
`github.com/otuschhoff/ldap/v3 v3.0.0-20260212000640-570560be831a`.
Kerberos is `github.com/otuschhoff/gokrb5/v8 v8.5.3`.
Checks inspected these pinned local module sources; no third-party code or
credentials were sent to external services.

| Current capability | Evidence and gap | Owner |
| --- | --- | --- |
| Verified password-bind transport | [AD client](pkg/ldapclient/ad_client.go) rejects empty passwords and `use_tls: false`, requires hostname-verified StartTLS/TLS 1.2+, and uses an operation-owned connection. Tests cover trusted/untrusted/expired/wrong-host/refused TLS and invalid credentials. User auth currently has a 5-second total and 2-second step/write ceilings; it does not supply the requested 10-second race budget or retained winner session. | W04, W09 |
| Machine directory protection | The same constructor enables StartTLS only when `UseTLS` is true, otherwise performing authentication-only GSSAPI; `ldaps://` is rewritten to `ldap://`. Existing protected password tests do not prove protection of every machine/search/probe/referral path. Windows defaults must enforce protection while preserving Linux policy. | W04 |
| CA trust | `loadLDAPTLSConfig` reads a Linux CA bundle by default, or leaves `RootCAs` nil when it is absent; an explicit bundle builds a new pool rather than augmenting host roots. Go's native Windows verification path is potentially reusable, but service-context enterprise trust, additional roots, revocation policy, and live chain handling are not qualified. | W04 |
| GSSAPI handshake | [Adapter](pkg/krb5/gssapi_client.go) verifies AP-REP and SASL integrity/sequence but selects payload `{1,0,0,0}`: **no post-bind SASL layer**. [Its tests](pkg/krb5/gssapi_client_test.go) assert that selection and reject sealed negotiation tokens. | W05 |
| Post-bind sign/seal building blocks | Pinned gokrb5 `gssapi.SecurityContext` exposes `NewSecurityContext`, `Wrap(message, confidential)`, `Unwrap`, MIC, and sequence/integrity support for AES enctypes 17-20. Five selected primitive tests passed, including tamper/replay and rotated confidential tokens. However, the LDAP dependency's `GSSAPIClient` interface has handshake methods only, `GSSAPIBindRequestWithAPOptions` defers `DeleteSecContext`, and its connection reader/writer consumes/emits ordinary BER over `net.Conn`. A retained negotiated context and bounded SASL record transport are missing. Reuse primitives after qualification; do not replace dependencies speculatively or claim sealed LDAP already works. | W05 |
| Directory hedging | [Domain read helper](pkg/domain/domain.go) starts a preferred DC, hedges after 100 ms, caps at two launched attempts, uses 2-second attempt/5-second total budgets, feeds DC health, and cancels/joins losers. Its inputs are machine-authorized typed queries, not inbound LDAP sessions. | W07 |
| Password behavior | [Domain authentication](pkg/domain/winbind.go) returns after one submitted DC attempt. `TestPasswordAuthenticationIsSingleAttempt` protects that contract. The AD-client method closes the successful user-bind connection; returning only `error` cannot preserve the winner for subsequent user-authorized searches. Add a Windows-specific ownership/result interface without altering PAM defaults. | W09 |
| Object cache | [Store](pkg/ldapcache/store.go) supplies bounded domain/DN records, projections, per-attribute expiry, indexes, and persisted freshness; defaults already match 300 seconds/10,000 entries/64 MiB/1 MiB. Keys do not include user authorization context or full query shape. [Persistent searcher](pkg/ldapclient/persistent_searcher.go) adds identity attributes and saves successful projections into the global object store. Do not reuse it unchanged for restricted user sessions or blindly return its expanded attributes. | W06, W08 |
| Cache/query semantics | [Domain lookups](pkg/domain/query.go), [membership resolution](pkg/domain/member_resolver.go), and [refresh](pkg/domain/refresh.go) provide identity/membership/invalidation prior art. They are not a general exact-query result cache with client controls, authorization, paging, completeness, or singleflight keys. | W07, W08 |
| Principal discovery | [Config defaults](pkg/config/config.go) already derive `<SHORTNAME>$@<REALM>`. [SPN/keytab helpers](pkg/join/spn.go) match same-realm single-component machine entries and deduplicate key versions/types for a known account. Neither performs the new unique alternate-account selection. Do not reuse the live interop test's first-eligible-entry selection as production policy. | W01 |
| Missing Windows features | No inbound LDAP proxy state machine, anonymous-local allowlist, generated server certificate lifecycle, password-race majority state machine, cleartext credential cache, or cached-identity session policy exists in the inspected surfaces. | W06, W09, W10, W14 |

##### Requirement-to-test ownership map

Each row maps **all of that numbered acceptance criterion** to current evidence
and missing work. Named existing tests ran in the Linux baseline unless explicitly
marked excluded/skipped. They are reusable partial evidence, not a passing
Windows/proxy release gate. Owners must add tests for every listed missing case;
W17 owns native/live/soak qualification across the applicable rows.

| Section 9 criterion | Existing tests / reusable evidence | Missing tests and implementing owner |
| --- | --- | --- |
| 1 - Native Windows/service | [Work tests](pkg/netutil/work_test.go) (`TestWorkBoundsAndDrain`, `TestWorkReportsShutdownTimeout`); [reload tests](pkg/reconfigure/reconciler_test.go) (`TestShutdownCancelsPreparationAndReportsBorrowedTimeout`). Neither executable has a Windows lifecycle test. | W02/W13-W15: actual Windows binaries, foreground Ctrl+C, SCM enable/start/stop/restart/disable, reboot/autostart and recovery on each target OS; no Unix resources; identity/ACL and handle cleanup. |
| 2 - Port conflicts/recovery | [DNS binding](pkg/dns/resolver_binding_test.go) `TestResolverRequiresBothTransports` and [KRB binding](pkg/krb5/proxy_binding_test.go) `TestProxyRequiresBothTransports` deliberately prove today's all-or-nothing behavior. | W03/W06: independent TCP/UDP and all-port conflicts, responsive degraded status, unaffected traffic, one retry worker, capped/jittered retry, recovery within 62 seconds, no duplicates/leaks. Preserve existing Linux tests unless a profile explicitly changes behavior. |
| 3 - Custom ports | [DNS service tests](pkg/dns/resolver_service_test.go) and [KRB service tests](pkg/krb5/proxy_service_test.go) exercise custom ephemeral addresses, real traffic, framing, idle/unread deadlines, overload and drain. | W01/W03/W06: configured 1053/1088/1389 actual UDP/TCP protocols, unbound local search/simple Bind and optional StartTLS, default ports unused, IPv6, excluded/reserved ports, access denied, and stopping during retry. |
| 4 - Fast password race | [Read failover tests](pkg/domain/failover_test.go) `TestWithLDAPFailoverReturnsParallelSuccess` and `TestDomainQueryBudgetCancelsAndJoinsWorkers` are **directory-read**, not password-race timing tests. | W09: password-specific 50-ms success/10-ms rejection/hung DC fixture; response within 250 ms; exactly one verdict; losers cleaned within one second without delaying BindResponse. |
| 5 - Negative aggregation | [DC classifier tests](pkg/dcrouter/errors_test.go) cover failure classes; no password quorum/deadline tests exist. | W09: frozen unique electorate, zero/one/two/three DCs, all-negative early result, two-negative/one-hang at 10 seconds, one-negative/two-hang unavailable, 10.5-second wall bound, mixed failures, simultaneous success/final negative, cancellation and late replies. |
| 6 - Authentication safety | [AD-client tests](pkg/ldapclient/ad_client_test.go) `TestPasswordAuthenticationRequiresTLS`, `TestAuthBindTLSVerification`, `TestOwnedAuthCloseInterruptsBlockedBindWrite`, `TestLDAPPacketCaptureOmitsPayloadAndCloses`; [single-attempt test](pkg/domain/failover_test.go) `TestPasswordAuthenticationIsSingleAttempt`; [legacy facade test](pkg/ldap/ldap_test.go) `TestUserSearcherAuthenticationFailsClosed`. | W04/W07/W09/W10/W11-W12: protection on every upstream operation, no downgrade/duplicate vote/retry, per-account/caller limits, winner-session ownership, redaction across all new sinks, both credential-cache modes. W17: dedicated-account lockout multiplication, stale/expired passwords, disabled accounts and AD replication-policy behavior. |
| 7 - LDAP query cache | [Cache tests](pkg/ldapcache/store_test.go) `TestAtomicProjectionRenameDeletionAndFreshness`, `TestCorruptRecordFreshnessFailsClosed`, `TestCacheCapsAndPartialUpdateDoesNotRenewMembership`; [identity-cache tests](pkg/domain/winbind_cache_lookup_test.go) and [refresh tests](pkg/domain/refresh_test.go). | W07/W08: measured 100 sequential/100 concurrent query counts, scoped singleflight, identity/filter/control/limit separation, complete nested/ranged/paged results, empty-result TTL, generation invalidation, bypass, failed rebind, capped memory-only user records, expiry during outage, cross-query reuse and no false absence/primary-group inference. |
| 8 - Secure keytab installation | [Keytab/SPN tests](pkg/join/spn_test.go) cover machine-entry selection/key preservation; [host ownership tests](pkg/hostconfig/ownership_test.go) cover Linux rollback/conflicts/symlink refusal. Not Windows ACL or installation evidence. | W14: actual ordinary-user/service-SID access and replacement tests, executable/config/keytab/TLS-key parents, spaced paths, reparse attacks, corrupt/wrong principal keys, unreachable DC, idempotent enable, injected rollback at every stage, source preservation and secret-free output. |
| 9 - Logging sinks/rotation | [Logger test](pkg/logging/logger_test.go) `TestDefaultConcurrentFirstUse`; [private recording tests](pkg/logging/private_record_test.go) cover bounded diagnostic recordings, not ordinary mirror logs. | W11/W12: Event Log provider/IDs/severities, collector-side RFC framing and TLS, reconnect/full queues/loss counters, bounded flush, 10-MiB cap/seven compressed archives, interrupted compression, disk-full/ACL failures and authentication responsiveness. |
| 10 - Log CLI | No `adctl service log` or log-filter/follow test exists; [current command registration](cmd/adctl/main.go) is join/SPN only. | W15: equivalent Event Log/file filter results; gzip history; bookmarks/gaps; rotation/restart follow without duplicates; ordering/limit, times/priorities/regex/access denial, JSON and explicit remote-syslog history limitation. |
| 11 - Regression/soak | `make check` passes; [router health tests](pkg/dcrouter/health_test.go), [domain state](pkg/domain/state_test.go), [recovery/failover](pkg/domain/failover_test.go), [generation tests](pkg/reconfigure/reconciler_test.go), and [observer tests](pkg/stats/observer_test.go) cover bounded offline building blocks. | W16: preserve full Linux and add Windows-native checks/race where supported. W17: combined port/DC/collector/authentication faults, two-hour soak and 100 restarts with handle/goroutine/queue/memory measurements, baseline comparison, and recovery without monotonic growth. |
| 12 - Local LDAP/TLS | [TLS-bind tests](pkg/ldapclient/ad_client_test.go) are outgoing-client tests; no inbound LDAP/certificate lifecycle tests exist. | W06/W07/W14: certificate-free clean install, unbound loopback identity/group reads, optional trusted StartTLS and renewal/persistence, non-loopback restrictions, denied attributes, failed-bind clearing, user/machine context isolation, all outgoing search/probe protection. |
| 13 - Upstream trust/GSS | [GSS adapter tests](pkg/krb5/gssapi_client_test.go) verify mutual auth and negotiation integrity, **not sealing**; selected dependency primitive tests pass. [Live interop](pkg/krb5/interop_test.go) `TestLiveADReadOnlyInterop` is explicitly skipped. | W04/W05: service-identity enterprise roots/extra CA bundle, hostname/expiry/revocation and trust-reload behavior, actual bounded post-bind confidentiality with tamper/replay checks, unsupported-layer refusal. W17: protected LDAP operations and negotiated sign/seal against lab AD. |
| 14 - Credential cache | W10 [store/auth/session tests](pkg/ldapproxy/credentials_test.go), [edge tests](pkg/ldapproxy/credentials_edges_test.go), [actual TLS test](pkg/ldapproxy/credentials_tls_test.go), [wire/persistence test](pkg/ldapproxy/credentials_wire_test.go), [deadline test](pkg/ldapproxy/credentials_deadline_test.go), [idle expiry test](pkg/ldapproxy/credentials_expiry_test.go), and [domain authority tests](pkg/domain/proxy_credentials_test.go). Kerberos ticket metadata is a different cache and is not counted. | Implemented/qualified: 100 permitted hits/zero new submits, mismatch/zero fresh/fixed expiry, caps/wiping, recorded-outage versus unknown eligibility, minority negative and protection/protocol vetoes, policy/generation invalidation, user-only upgrade and independent group TTL. Installation/dump policy and live AD revocation/replication behavior retain W14/W17. |
| 15 - Principal/syslog defaults | [Configuration tests](pkg/config/config_test.go) `TestLoadConfig`/`TestConfigDefaults` cover derived machine principal; [SPN tests](pkg/join/spn_test.go) `TestSelectMachineEntryIndexesAndContains` covers known-account key selection. No syslog backend/default-discovery tests exist. | W01/W12/W14: expected/unique alternate/SPN-only/ambiguous keytabs, unusable expected keys and explicit overrides, live chosen identity validation; primary-domain TCP/514 discovery, missing domain, DNS/connect failures/retry, destination overrides and TLS no-downgrade. |

Cross-cutting configuration/reload tests to retain include
`TestImmutableSnapshotsAndRestartPolicy` and
`TestReloadInputsAreStrictBoundedAndNonblocking` in
[configuration tests](pkg/config/config_test.go), plus
`TestFileSourceTracksCredentialCertificateAndTopologyContent`,
`TestFailedReloadPreservesGenerationAndBorrowersDrain`, and
`TestProxyRoutingRemainsOnValidatedGeneration` in
[source tests](pkg/reconfigure/source_test.go) and
[generation tests](pkg/reconfigure/reconciler_test.go).
W01 must test strict acceptance of new keys and unchanged Linux defaults; later
phases must test cancellation, invalid/stale publication, and deadline propagation
on their actual wire paths, not only helper return values.

##### Environment availability and deferred gates

- **Native Windows:** no Windows execution environment or remote Windows test
  host was supplied/authorized. Local discovery found no PowerShell, Wine, or
  `virsh`; in any case, an emulator would not satisfy the named-OS SCM gates.
  Both configured CI workflows are Linux-only. Native gates in W02-W17 remain
  unexecuted until an authorized Windows host/runner is provided.
- **Docker:** the CLI exists and its active context is `default`, but
  `docker info --format '{{.OSType}} {{.Architecture}}'` fails with permission
  denied for the daemon socket. No container was launched, no privilege
  escalation attempted, and no alternative context/remote host probed.
  Docker availability is not evidence of native Windows SCM support.
- **AD lab:** `ADBIND_LIVE_AD_DOMAIN` and `ADBIND_LIVE_KEYTAB` were unset; no
  dedicated domain, DC allowlist, or disposable user accounts were authorized.
  The explicit no-live test invocation above confirms a skip. Repository-local
  keytabs/configs/historical traces were not used to infer authorization or
  inspected for credentials. Read-only interop alone would not cover password
  lockout/replication, sign/seal, or install validation even if it ran.
- **Excluded harnesses:** [Linux integration](pkg/integration/) requires the
  `integration` build tag, local config, Samba tooling, and root/passwordless
  sudo; it is not part of `make check`. The
  [R6 Docker harness](test/live/r6-docker/) and
  [its qualification guide](R6_DOCKER_QUALIFICATION.md) are prior art for
  consented Linux host-configuration testing, not Windows qualification.
  Neither was run here. No daemon was started with the deployment configuration.
- **Additional release checks:** `make security`, release packaging/attestations,
  benchmarks, and live tests are separate targets, not implicit in `make check`.
  W00 did not install analysis tools or run these targets. W16/W17 must record
  them where required by the existing release pipeline.

##### Completion re-evaluation and handoff

First review of W00 evidence identified three inventory gaps: the first Windows
compiler failure could be mistaken for all porting work; GSS bind success could
be mistaken for sealing capability; and existing typed identity-cache tests could
be mistaken for query/session-cache coverage. Follow-up source inspection,
isolated cross-builds, pinned primitive tests, and the per-criterion map above
resolved those evidence gaps without implementing later phases.

Final W00 exit-gate check:

- [x] Exact clean source revision and pinned environment recorded.
- [x] All Linux baseline stages ran; no baseline failure hidden.
- [x] Windows build attempted; observed errors distinguished from masked
      downstream/platform-runtime work and from new regressions.
- [x] Platform imports, path/file semantics, lifecycle owners, LDAP protection,
      cache boundaries, principal prior art, and dependency capabilities traced.
- [x] Every section 9 criterion maps to existing partial/skipped evidence and
      explicit missing tests with implementation owners.
- [x] Native Windows, Docker, live AD, excluded integration, and separate release
      targets have explicit availability/authorization limitations.
- [x] No credential/host mutation, unrelated fix, dependency upgrade, or later
      feature implementation was needed for W00.

Handoff validation: `git diff --check` passed. A read-only `python3` audit verified
that all relative documentation links resolve, all 15 criterion rows are present
exactly once, named repository tests exist, the 18-phase ledger is intact, and
the baseline log contains all six stages and 26 passing test-bearing packages
per test invocation. Manual re-evaluation also distinguishes Windows test-file
portability work from the production cross-build's first observed failures.

**No unresolved W00 inventory finding remains.** Windows build failures and
unavailable native/AD gates are deliberately recorded future-phase blockers,
not claims of successful Windows qualification. Next ready phases are **W01**
(configuration/principal selection) and **W02** (platform separation); recommended
next session is W01. W01 can proceed with pure configuration/keytab metadata
fixtures, but must not activate incomplete endpoints or authentication policies.
W02 can begin source separation/offline builds; its native foreground exit gate
will require an authorized Windows environment.

### W01 - Define configuration and machine identity

**Scope:** extend [configuration](pkg/config/) and validated reload handling with
Windows profile, listener, LDAP policy, race/cache, and logging settings.
Implement pure machine-principal selection against keytab metadata as specified
in section 7. Expose resolved non-secret settings for later status output.

**Checkpoints:** parsing/defaults/validation; restart-only versus reloadable
classification; principal selection and configuration-generation invalidation.
New keys must not silently activate unfinished capabilities.

**Exit gate:** table-driven tests cover omitted/explicit values, ranges, conflicting
endpoints, disabled policies, TCP/514 discovery defaults, principal ambiguity and
SPN exclusion. Existing Linux configuration tests pass unchanged in intent.
**Non-goals:** service installation, port binding, AD account modification.

#### W01 completion record - 2026-10-07

**Status: done.** Prerequisite W00 revision:
`8f53acbcc96afd73e25fc3331062951358f3db9d`. All three checkpoints and the offline
exit gate pass; section 9's native/runtime criteria remain with their phase owners.
Section 8 is now the implemented planning schema and records exact defaults,
ranges, intentional conservative reload behavior, and deferred platform policies.

Implemented surfaces:

- [Configuration](pkg/config/): profile opt-in, effective defaults and strict
  validation; deep snapshots; restart-only/reloadable classification; safe
  effective metadata; production loader explicitly gates the unfinished profile.
- [Keytab metadata/selection](pkg/keytabutil/): pure AES-capable machine identity
  selection and syntax validation. Existing [join/SPN](pkg/join/spn.go) matching
  prior art is reused without changing Linux join behavior.
- [Generation inputs](pkg/reconfigure/source.go): bounded file hashing,
  re-selection after keytab replacement, additional TLS inputs, topology, and
  no Linux trust/path fallback for Windows. Missing/corrupt/unusable inputs fail.
- [Reconciler](pkg/reconfigure/reconciler.go) and
  [bootstrap](pkg/domain/bootstrap.go): reject Windows plans before preparation,
  publication, cache/resolver initialization, or legacy listener startup.

Validation on Linux with the pinned Go 1.26.8 toolchain:

| Evidence | Result |
| --- | --- |
| `env -u GOROOT GOTOOLCHAIN=go1.26.8 go test -short -count=1 -timeout=120s ./pkg/config ./pkg/keytabutil ./pkg/join ./pkg/domain ./pkg/reconfigure` | Pass |
| `make check` command build, all `./pkg/... ./cmd/...` short tests, and vet | Pass |
| `make check` race/shuffle seeds `1789043125467111301` and `1789043125432650147`, count 2 each | Pass |
| `make check` randomized race/shuffle, count 3 | Pass |
| Final targeted `go test -race -short -shuffle=on -count=3 -timeout=120s ./pkg/config ./pkg/keytabutil ./pkg/reconfigure ./pkg/domain ./pkg/join` with the pinned toolchain | Pass, including the last dependent-default regression |
| `env -u GOROOT GOTOOLCHAIN=go1.26.8 GOOS=windows GOARCH=amd64 go build ./pkg/keytabutil` | Pass; portable helper compilation only |
| `git diff --check` | Pass |

Tests cover omitted/explicit/disabled policies, exact defaults including TCP/514,
lower/upper/out-of-range bounds, conflicting and disjoint endpoints, TLS-policy
consistency, strict YAML, sensitive projections, and snapshot isolation. Synthetic
keytabs cover expected/alternate/explicit principals, SPN/user/foreign-realm
exclusion, unusable keys, ambiguity, duplicates, and order independence.
Source tests exercise key material/identity replacement, every configured TLS
input (including a shared CA path), policy/topology changes, formatting stability,
disabled/missing resources, corrupt keytabs, cancellation, and immutable prior
snapshots. Runtime tests prove rejected initial/reload attempts never invoke
preparation or replace an active Linux generation, and all three bootstrap
entry points reject the unfinished profile.

Re-evaluation fixed strict boolean traversal, explicit principal syntax and
Unicode whitespace handling, duplicate input reads, malformed path and broadcast
handling, identity-field null ambiguity, and trailing-dot domain consistency in
programmatic defaults. Subsequent targeted/full checks passed. **No unresolved W01
finding remains.** No dependencies, services, host configuration, AD accounts,
firewall/trust settings, or real credentials were changed.

**Handoff:** W02 is the next serial phase. Whole-command Windows build blockers,
native foreground/SCM tests, actual upstream TLS/GSS sealing, LDAP proxy/cache/race
behavior, log sinks, provisioning/ACLs, and Windows/AD qualification remain W02-W17.
W00's unavailable native/AD environments remain unchanged; they do not block
W01's pure configuration/metadata gate. Do not remove production runtime gates
merely because planning validation succeeds.

### W02 - Separate platform code and run in the foreground

**Scope:** isolate systemd, Unix sockets/signals, host-file integration, path
defaults, file ownership, and logging initialization from common orchestration.
Add Windows known-folder/private-state handling and foreground cancellation.
Retain only abstractions needed by actual platform differences.

**Checkpoints:** make both commands cross-build; run a Windows foreground
instance with an explicit temporary configuration/state directory; handle Ctrl+C
and duplicate-instance rejection.

**Exit gate:** Linux affected-package checks pass; native Windows foreground
startup/shutdown works without Unix resources and leaves no handles/workers.
Unsupported command surfaces report explicit errors.
**Non-goals:** working SCM installation or enabling unfinished LDAP endpoints.

#### W02 completion record - 2026-10-07

**Status: done.** Prerequisites: W00 `8f53acb`, with the completed W01 planning
interfaces from `fd2523e`. The user-approved phase boundary is an explicit
`--platform-check` foreground lifecycle, not a success-shaped proxy/service stub.
Native Windows access became available during this phase; W00/W01's historical
environment records remain historical, not current availability claims.

**Implemented surfaces:**

- [Windows command](cmd/adbind/main_windows.go) separates foreground qualification
  from the existing Linux orchestration. Normal Windows startup and `--service`
  fail explicitly. Qualification starts no Unix sockets/systemd/resolver/host
  integration, discovery, Kerberos/LDAP operations, proxy endpoints, pprof,
  observer listeners, cache workers, or configured log sinks. Readiness is
  explicitly `unavailable`, even while the qualification process is running.
- [Windows platform backend](pkg/windowsplatform/) resolves ProgramData and
  ProgramFiles using Windows known-folder APIs, not environment variables.
  Defaults are `ProgramData\adbind\config.yaml`, `state`, `secrets\adbind.keytab`,
  `logs\adbind.jsonl`, and `ProgramFiles\adbind` for installation. This exposes
  paths; it does not install binaries, create credentials, or qualify their ACLs.
- Missing private-state path components are created with an explicit protected
  DACL granting full control only to the current process user, SYSTEM, and
  Administrators, inheriting to files/directories. Existing state must already
  meet that policy; unsafe ownership, null/inherited/broad/unsupported ACLs are
  errors, not silently repaired. Foreground state is not an SCM service-account
  provisioning policy; W14 owns that transition.
- State ownership retains a non-delete-shared directory handle and an exclusive
  `instance.lock` file handle. The lock opens relative to the validated directory
  handle with no reparse traversal, rather than re-resolving its pathname.
  A competing process fails clearly; idempotent close releases both handles.
  The empty lock file may remain after exit; it is the handle, not file existence,
  that determines ownership. No PID deletion or stale-lock override is needed.
- Native file inputs use bounded regular-file handling and no-follow final opens.
  Local absolute fixed-drive/RAM-disk paths are required; UNC/device/alternate
  stream/reserved/ambiguous paths and reparse/junction ancestors are rejected.
  File handles allow atomic credential/certificate replacement while reads remain
  tied to the opened file. Linux retains its existing nonblocking FIFO protection.
- [Configuration](pkg/config/) adds policy-only `ValidatePlan` so foreground
  budgets and existing bounds can be checked without pretending credentials are
  provisioned. Native Windows rejects Linux profiles before defaults. Production
  runtime/bootstrap/publication gates stay in place.
- [Host integration](pkg/hostconfig/), [socket/systemd code](pkg/server/), Unix
  orchestration/signals, and journal/UID/private-record handling now have platform
  boundaries. Shared handler interfaces retain their existing behavior. Windows
  host integration returns explicit unsupported errors and never fills Unix paths.
- [Logging](pkg/logging/) uses stdout on Windows, regardless of spoofed systemd
  environment. Legacy unbounded file mirroring is explicitly rejected (W11 owns
  bounded Windows logging). Existing bounded metadata recordings use the private
  ACL backend. Event Log/TCP syslog remain W12, not silently activated.
- [Process accounting](pkg/stats/) keeps Linux proc/rusage behavior and adds real
  Windows working-set, process-handle, and CPU-time accounting. Windows reports
  `handles` rather than pretending POSIX file descriptors were measured.
- [Control commands](cmd/adctl/) build and show version/help on Windows; join,
  host SPN actions, and `service` helpers fail before prompts or mutations.
  SCM/service implementations remain W13-W15. Existing Linux command behavior
  and test intent are preserved.

**Foreground qualification usage:** provide a real absolute temporary config
with `runtime.profile: windows_proxy` and an explicit AD DNS domain, then run:

```powershell
.\adbind.exe --platform-check --config 'C:\absolute\test\config.yaml' --state-dir 'C:\absolute\test\private-state'
```

The config is policy-validated; no real keytab/CA/AD access is needed. The command
reports the selected state/keytab paths and the lack of operational endpoints.
Ctrl+C cancels the foreground context, closes state ownership, and reports released
handles. Console Ctrl+C acceptance is explicitly restored because launchers/SSH
can pass an inherited ignore flag. Pre-cancelled startup creates no state; output
failures are errors and also release ownership. Use a separate private state
directory for each qualification instance; unsafe existing directories are refused.

**Validation:** pinned Go 1.26.8; Linux plus an authorized native Windows
10.0.17763 amd64 host using a non-administrator token. This older Windows build
is platform-development evidence, **not** release qualification of Server
2022/2025 or Windows 11. No live AD, real keytab, host policy, installed service,
firewall, resolver, CA store, or system-wide permission changes were performed.

| Evidence | Result |
| --- | --- |
| `GOOS=windows GOARCH=amd64 go build ./cmd/...` with the pinned toolchain | Pass: both primary commands and diagnostic commands compile |
| Windows-targeted `go vet` for both primary commands and changed configuration/host/logging/file/reconfigure/stats/platform packages | Pass |
| `make check` (build, all short pkg/cmd tests, vet, two fixed-seed race/shuffle runs count 2 each, randomized race/shuffle count 3) | Pass, including final standalone full run |
| Native test executables for `pkg/config`, `pkg/logging`, `pkg/hostconfig`, `pkg/netutil`, `pkg/stats`, `pkg/reconfigure`, `pkg/windowsplatform`, `cmd/adbind`, `cmd/adctl`; `-test.count=3 -test.shuffle=on -test.timeout=120s` | All nine packages pass; repeated after final rooted-lock changes |
| Actual `adbind.exe` selected via `ADBIND_W02_BINARY` in native foreground integration test; dedicated real console and generated Ctrl+C | Pass: final shutdown measurements 2.3223 / 2.2843 / 5.9244 ms, below the 5-second test bound and 10-second default budget |
| Cross-process competing `adbind.exe` with identical config/state | Rejected; state can be reacquired after Ctrl+C |
| 50 repeated private-state ownership/duplicate/release cycles after native cache warmup | No handle growth: final measured pairs 136/136, 208/208, 208/208 |
| Caller-controlled ProgramData/ProgramFiles environment; native junction; permissive existing ACL; attempted active state rename; output failure and pre-cancellation | Defaults unchanged; unsafe paths/ACLs/replacement rejected; failures cleanly release resources |
| Native primary command `--version` | Both pass |
| `go mod verify`; `git diff --check` | Pass |

Native tests compile with `GOOS=windows GOARCH=amd64 go test -c -o OUTDIR/` and
the nine package selectors above, then execute on Windows. Alternatively, with
the pinned native Go toolchain, run the corresponding package tests directly.
Set `ADBIND_W02_BINARY` to the absolute built daemon path to exercise the real
executable; otherwise the integration test executes the same command constructor
in its isolated helper process. Native tests are non-AD and use only synthetic
fixtures and dedicated temporary paths. Linux-only fixtures/integration tests
retain Linux build constraints; portable Windows planning/source tests run natively.

**Re-evaluation:** native execution exposed inherited Ctrl+C suppression; fixed
and verified against the real executable. Resource tests were corrected to measure
steady-state handle counts after native DLL/runtime cache warmup and compare
before/after ACLs rather than assuming Windows preserves input SDDL formatting.
Review additionally anchored lock creation to its validated directory handle,
validated shared foreground budgets, rejected the native Linux profile, retained
portable logger tests, and preserved existing integration build conditions.
`golang.org/x/sys v0.47.0` became a direct dependency; no dependency versions changed.

One intermediate full run under concurrent cross-compilation hit the unchanged
Kerberos fixture's one-second transport-start timeout; its fatal-path deferred
`Destroy` raced the still-running login goroutine. That pre-existing scheduling/
fixture issue is outside W02: no Kerberos source/test changes were made. The
isolated race test passed 20 repetitions, and the final full standalone check
passed. This observed failure is retained here rather than concealed.

**No unresolved W02 implementation finding remains.** All W02 offline/native
exit gates pass at the agreed qualification boundary. Section 9 operational
proxy/service/release gates remain with their existing owners. Next serial phase:
**W03 independent listener supervision** (W01/W02 now complete); W04 is also
dependency-ready. Keep production runtime gates until the corresponding protected
proxy capabilities exist. Native qualification of the release target Windows
versions and live AD still belongs to W17.

### W03 - Supervise independent listeners

**Scope:** adapt the existing DNS/Kerberos listeners to independent
address/transport ownership and add the reusable supervision needed for LDAP.
Implement bind recovery, health snapshots, bounded retry/logging, cancellation,
and custom ports while preserving Linux startup policy unless explicitly opted in.

**Checkpoints:** deterministic retry/state tests using a controlled clock;
real loopback socket tests for partial binds, recovery, and shutdown.

**Exit gate:** section 9 gates 2-3 pass for DNS/Kerberos, including actual wire
requests on custom ports, 60-second retry cap, and no retry of working endpoints.
LDAP integration is completed in W06, not claimed here.
**Non-goals:** killing competing services, implicit firewall/DNS changes.

#### W03 completion record - 2026-10-07

**Status: done.** Prerequisites: W01 `fd2523e`, W02 `92d04a8`.
This phase implements the reusable transport ownership layer and explicit
DNS/Kerberos library opt-in, without bypassing the production runtime gates.
The W02 `--platform-check` command still never activates endpoints.

**Implemented surfaces:**

- [Supervisor](pkg/listeners/supervisor.go): one serial bind/retry/serve owner per
  enabled address/transport. Disabled endpoints never bind. All endpoint/IP/port/
  allowlist/conflict validation happens before workers start; malformed settings
  cannot become endless socket retries. IPv4/IPv6 use explicit `tcp4`/`udp4` or
  `tcp6`/`udp6`, with no implicit dual-stack dependency.
- Retry starts at 5 seconds, doubles through 10/20/40 to a capped 60-second base,
  applies +/-20% jitter, then clamps again to a **hard 60-second maximum**.
  At the cap the jittered interval is 48-60 seconds; the initial interval is
  4-6 seconds. Only failed endpoints retry, and successful recovery resets the
  consecutive failure count. Cancellation stops the active timer and drains its
  endpoint; a bind completing after cancellation is closed without publication.
- Owned health snapshots report service, address/port, transport, state
  (`disabled`, `binding`, `bound`, `retrying`, `draining`, `stopped`, or terminal
  `failed`), consecutive retry count, error text, numeric OS/Winsock error code,
  and next retry time. Readiness is `ready`, `degraded`, or `unavailable` for
  **the endpoints owned by that supervisor**, not a claim of AD/LDAP/daemon
  readiness. Readiness is withdrawn before draining work.
- First failure, changed error, recovery, and unchanged-error summaries no more
  than once per minute emit structured event data. The
  [proxy coordinator](pkg/proxylisteners/service.go) supplies bounded warning/
  information logging through the existing logger when no event callback is
  supplied. Callback/clock injection allows deterministic tests; callbacks must
  not block, binders must honor cancellation, and bound adapters must respect
  their drain budgets.
- [DNS](pkg/dns/resolver_service.go) and
  [Kerberos](pkg/krb5/proxy_service.go) add single-transport constructors using
  existing packet handling, TCP framing, work/byte/connection admission, request/
  I/O deadlines, and drain limits. Actual peer allowlists run before admission
  for both UDP and TCP. Terminal receive/accept failure closes that transport and
  follows the same recovery path, not an infinite immediate error loop.
- Close is idempotent, surfaces resource/drain failures, and cancels admitted
  work and connections. An undrained endpoint is **terminal**, not replaced
  alongside surviving workers. Its error is returned by `Wait`/`Close`; caller
  action/process restart is required. Safety exclusions are retained on failed
  drains instead of allowing surviving work to recurse.
- The existing Linux paired DNS/Kerberos entry points and orchestration remain
  all-or-nothing, including their original failure-cleanup tests. Independent
  behavior requires an explicit call to `proxylisteners.Start` with a validated
  Windows planning profile and generation-aware DNS/Kerberos forwarding callbacks.
  That API does not create a domain, load credentials, initialize global caches,
  claim outgoing LDAP protection, provision state, or publish a generation.
  Production credential/security validation and active-generation-aware dispatch
  remain prerequisites for its eventual daemon wiring; invalid credentials never
  enter this API's bind recovery loop.
- [Outbound exclusion](pkg/netutil/local_endpoints.go) reference-counts configured
  local endpoints, including custom ports and enabled future LDAP addresses,
  across overlapping owners. Each standalone transport also registers its own
  address. DNS wire and SRV/A/AAAA/PTR resolver paths and KDC forwarding check the
  **resolved** address before connection, preventing hostname aliases, wildcard
  local interfaces, or shared/detached DNS work from evading exclusions. Guard
  lifetime covers work drain; normal close synchronously removes ownership without
  removing another owner's registration. Local ports never replace upstream
  DNS/KDC ports. LDAP outbound transport integration belongs to W04/W06.
- Listener reconfiguration remains restart-only via the existing W01 generation
  diff/publication gate. The API is process-owned, not for constructing a listener
  set per generation; existing external-infrastructure orchestration is unchanged.
  LDAP can reuse the supervisor's `Bound`/`Binder` interface in W06, but there is
  no LDAP engine, LDAP socket, or 1389 protocol claim in W03.

**Alternate port configuration** (planning/library input, not permission to start
the still-gated Windows daemon):

```yaml
runtime:
  profile: windows_proxy
domain:
  dns_domain: example.test
listeners:
  dns:
    address: 127.0.0.1
    port: 1053
    transports: [udp, tcp]
  kerberos:
    address: 127.0.0.1
    port: 1088
    transports: [udp, tcp]
  ldap:
    enabled: false
    port: 1389
```

Use `::1` for an explicit IPv6 instance. Non-loopback addresses require explicit
`allowed_clients` CIDRs and a separate operator firewall decision; no firewall,
resolver, host-service, or upstream-port settings are changed by this API.
Alternate ports do not make clients which hardcode 53/88 compatible or automatically
reconfigure Windows. W06 owns enabling/testing the planned LDAP port.

**Validation/evidence:** pinned Go 1.26.8, Linux amd64 plus native Windows
10.0.17763 amd64 under the authorized non-administrator token. Native executables
were cross-compiled with `GOOS=windows GOARCH=amd64 go test -c -o OUTDIR/` and
executed with `-test.count=3 -test.shuffle=on -test.timeout=120s`.

| Gate | Evidence/result |
| --- | --- |
| Controlled retry, jitter and cap | Tests prove 5/10/20/40/60 progression at midpoint jitter, exact 4/6/32/48/60-second extrema, repeated capped failures, one active retry timer, error changes/codes, minute-limited summaries, recovery/reset, and no rebind/close of the healthy transport |
| Lifecycle/obsolete ownership | Tests cover pre-cancellation, a bind returning after cancellation, unexpected listener failure, stop during retry, disabled endpoints, readiness withdrawal before drain, and terminal drain failure without a replacement |
| Real DNS/Kerberos ports | Native and Linux wire tests send/parse real DNS requests/responses and Kerberos AS-REQ/KRB-ERROR frames on **1053/1088**, both UDP/TCP; no default-port fallback |
| Partial conflicts | Actual occupied TCP or UDP on both protocol ports leaves the other transports answering; releasing conflicts and firing controlled retry restores all four endpoints |
| All-port conflicts | All four occupied endpoints remain unavailable but responsive; cancellation drains the four retry owners in less than the one-second test bound |
| Real scheduling/recovery | Real clock, actual occupied TCP, maximum initial jitter: final native measured 6.0026916 / 6.0027025 / 6.0028234 seconds, within the 6-second interval plus 2-second allowance; every later interval is deterministically capped at 60 seconds (62 with the allowance) |
| IPv6 | Native/Linux real UDP/TCP DNS and Kerberos requests on explicit `::1` custom addresses pass, without IPv4/dual-stack dependency |
| Faulted native sockets | DNS/Kerberos tests forcibly close actual owned TCP/UDP sockets, observe terminal errors, then verify zero admitted work/connections and successful cleanup |
| Permissions/reserved/unavailable addresses | Controlled bind-error tests cover access denied, address unavailable, and conflicts; native tests additionally preserve/retry actual Winsock error classes 10013/10048/10049. Occupied-port errors are native OS evidence; excluded-range/permission faults are injected, not claims of altering/testing host excluded-port policy |
| Recursion/allowlists | Tests reject custom-port/hostname recursion, wildcard local interfaces, and disallowed peers; independent overlapping owners and snapshot/input copies retain correct exclusion lifetimes |
| Linux regression | Full standalone `make check`: command builds, all short pkg/cmd tests, vet, both fixed-seed race/shuffle count-2 runs, randomized race/shuffle count 3 pass |
| Windows regression | All command packages cross-build; affected listener/proxy/DNS/Kerberos/netutil packages pass Windows-targeted vet; all supervisor/coordinator/netutil/config native tests and selected DNS/Kerberos endpoint/legacy paired-binding tests pass count 3 |

No credentials, AD accounts, trust/service settings, excluded-port ranges, or
firewall policy were changed. The older native host provides platform evidence,
not W17 certification of Server 2022/2025 or Windows 11 or live AD forwarding.
Native race-detector results are not claimed; race tests ran on Linux.

**Re-evaluation/fixes:** cap the exponential base before jitter as well as after
jitter; retain explicit peer checks and immutable endpoint/limit snapshots;
withdraw readiness before draining; make failed drain terminal; close obsolete
bind results; synchronize normal exclusion release; cover standalone adapters
and all DNS resolver paths rather than only the coordinator/wire path. Repeated
native and Linux tests verify these changes.

One intermediate randomized affected-package run hit the unchanged
`TestWorkReportsShutdownTimeout` fixture's 1-ms second-wait scheduling threshold
after its worker was released. No work-helper/test changes were made for that
pre-existing timing issue. Twenty isolated race repetitions and the final full
standalone check passed; this observed failure is recorded rather than hidden.

**No unresolved W03 implementation finding remains.** DNS/Kerberos portions of
section 9 gates 2-3 pass at this phase's library boundary. LDAP portions remain
W06; production Windows runtime/SCM remain gated. Next serial phase:
**W04 protected upstream LDAP and CA trust discovery**.

### W04 - Protect upstream LDAP and discover CA trust

**Scope:** route every outgoing LDAP operation through verified TLS by default,
including discovery reads, probes, paging, and machine GSSAPI connections.
Use Windows service-context chain validation and the configured additional CA
bundle. Keep simple user binds on separate verified TLS connections.

**Checkpoints:** consolidate transport/security policy; deterministic TLS-server
tests; native machine-store tests and validated trust reload.

**Exit gate:** no application LDAP request escapes before protection; certificate,
SPN, hostname, trust, expiry, and configured revocation failures are explicit.
Tests distinguish certificate rejection from an ordinary transport outage.
Run Linux transport regressions and native Windows trust checks.
**Non-goals:** trust-on-first-use, certificate-verification bypass, claiming that
successful GSSAPI authentication implies message sealing.

#### W04 completion record - 2026-10-07

**Status: done.** Prerequisite W03 revision: `cccd3e1`. The exit gates pass at
the protected transport/client library boundary. Production Windows proxy/SCM
startup remains explicitly gated; this is not service installation or W17
release/live-AD certification.

Implemented surfaces:

- [Shared transport/trust](pkg/ldaptransport/): mandatory TLS 1.2+ StartTLS/LDAPS,
  strict endpoints, setup bounds/cancellation, wrapper ownership and recursion
  exclusions. No LDAP client is exposed before certificate protection succeeds.
  StartTLS negotiation has a definite-length, non-recursive 64-KiB response
  boundary and preserves original handshake/IO errors.
- [Machine/trusted/password clients](pkg/ldapclient/), [domain
  bootstrap/recovery](pkg/domain/) and [daemon generations](cmd/adbind/):
  immutable trust/policy propagation, exact connected-DC/target-realm LDAP SPNs,
  protected discovery/probes/paging, and separate password connections retaining
  the chosen LDAP/LDAPS scheme and custom port. Authentication-only GSS is not
  advertised as sign/seal.
- [Configuration](pkg/config/) and [reload source](pkg/reconfigure/source.go):
  secure omitted-TLS defaults, explicit plaintext rejection on both profiles,
  additive bounded signing-CA PEM validation, fresh host trust fingerprints and
  pinned preparation. File replacement cannot change an already-validated
  snapshot; invalid trust preserves the working generation.
- [Join/SPN administration](pkg/join/) and [Kerberos
  diagnostics](cmd/krbdiag/main.go): use the same verified transport; remove the
  join helper's implicit unverified-certificate retries. The opt-in [live
  interop fixture](pkg/krb5/interop_test.go) also uses this policy and permits an
  explicit `ADBIND_LIVE_LDAP_CA_FILE`; it was not run against AD in this phase.
- Windows trust snapshots LocalMachine ROOT/CA stores read-only, uses a
  machine-store exclusive-root CryptoAPI engine plus Go signature/chain
  verification, and never promotes configured intermediates to final anchors.
  The mandatory callback checks the full anchored chain even when the initial
  TLS verifier can terminate at supplied intermediate material. Unsupported
  machine certificates are excluded with explicit fingerprint-only diagnostics
  and a bounded 256-entry warning cache, not accepted or silently ignored.
  Serialized certificate contexts preserve native store properties (including
  EKU restrictions) in both verification and generation fingerprints. A
  duplicate CA from PEM or peer chain material cannot erase machine policy;
  explicitly adding a root already present in the CA store preserves its
  properties while extending trust.
- Linux discovers readable host bundle/directory trust afresh, including
  `SSL_CERT_FILE`/`SSL_CERT_DIR`; inaccessible optional OS-alternate directories
  produce bounded diagnostics. Explicit unavailable inputs fail. Actual CA
  bytes, not cached subject names, participate in generation identity.

Policy decisions explicitly approved during implementation: require verified
LDAP TLS on Linux as well as Windows; default revocation to `none` while
retaining mandatory chain/SAN/expiry/server-auth checks; offer explicit
fail-closed `strict`. Windows strict verifies non-root chain CRL/OCSP status
with a 2-second accumulated retrieval budget. Linux strict requires valid,
fresh, good stapled OCSP and rejects intermediate-CA chains when their
revocation cannot be established. There is no best-effort fallback.

Validation with pinned Go 1.26.8:

| Evidence | Result |
| --- | --- |
| Affected Linux race/short tests: transport, client, config, reconfigure, domain, router, join and commands | Pass |
| Standalone `make check`: command builds, complete short pkg/cmd suite, vet, both fixed-seed race/shuffle count-2 suites, randomized count-3 suite | Pass |
| Windows amd64 build of every command and vet of every pkg/cmd package | Pass |
| Native Windows transport and configuration suites, randomized count 3 | Pass |
| Native W04 client TLS/SPN/owned-bind selectors, randomized count 3 | Pass |
| Final native chain handles, 50 successful plus 50 native-rejected chain verifications per repetition | 304/304, 314/314, 318/319; maximum +1, within the <=2 runtime-variation gate; prior repetitions were exactly stable |
| `go mod verify` and `git diff --check` | Pass |

Native evidence uses the authorized non-administrator Windows 10.0.17763 host,
synthetic ECDSA CAs and local TCP fixtures. Machine stores are read but never
modified. Tests prove StartTLS/LDAPS before bind/root-DSE/paging; unknown CA,
wrong SAN, expiry, EKU, refused StartTLS and unanchored intermediate rejection;
configured intermediate chain completion; cancellation/wrapper drain; typed
handshake EOF versus protection rejection; native exclusive-anchor rejection
even after provisional Go trust is deliberately widened; strict missing-status
rejection, actual locally served good/revoked CRLs, and preserved machine EKU
restrictions despite duplicated additional/peer certificates. Unix tests additionally
cover fresh/additive bundle-directory trust and OCSP good/revoked/unknown,
stale/future/missing expiry, wrong serial and invalid signature.

Re-evaluation fixed a real legacy machine intermediate that Go cannot parse,
an unsupported native restricted-store/engine combination, loss of typed TLS
causes in the LDAP dependency, configured intermediate completion, mutable CA
file reloads, administrative/diagnostic transport bypasses, and loss of native
certificate-store policy properties. The final
repeated checks pass. One broader native client run failed only the unchanged
metadata-capture fixture's Unix `0600` assertion (Windows reports permissions
differently); no runtime ACL failure was observed or inferred from that check.
The relevant native W04 selectors and all Linux capture tests pass. That
pre-existing cross-platform test assertion is not claimed as fixed.

An intermediate full regression repetition also hit an unchanged Linux
paired-listener fixture: UDP's ephemeral port was already occupied for TCP
(`TestResolverServiceTCPDeadlineAndSuccess`, bind `address already in use`).
Twenty isolated race repetitions and the final complete standalone
`make check` passed. No DNS implementation/test change was made to conceal that
observed environmental/fixture collision.

**No unresolved W04 implementation finding remains.** Native SCM identity,
consenting AD operation/sign-and-seal, and Server 2022/2025/Windows 11 release
qualification remain with their owning phases. Next serial phase:
**W05 actual GSSAPI sign-and-seal**.

### W05 - Implement and prove GSSAPI sign-and-seal

**Scope:** qualify the current LDAP/Kerberos adapters for a negotiated SASL
confidentiality layer; implement missing framing, wrapping/unwrapping, sequence,
integrity, cancellation, and limits if required. Keep TLS as the default.

**Checkpoints:** inspect the actual dependency API and supported layer;
implement a minimal adapter or identify a narrowly justified dependency change;
exercise post-bind search/paging and connection reuse.

**Exit gate:** tests prove confidentiality/integrity for subsequent LDAP messages,
reject tampering/replay/unsupported negotiation, and preserve TLS behavior.
The selected mode works against a consenting AD lab with sign/seal policy.
If dependency capability is missing and cannot be added safely, mark this phase
blocked; never advertise authentication-only GSS as the requested feature.
**Non-goals:** NTLM fallback or a general Kerberos library rewrite.

#### W05 completion record (2026-10-07)

**Complete: actual post-bind confidentiality, not authentication-only GSSAPI.**
The operator approved bounded read-only qualification against the existing AD
lab and the explicit rejection of AD-incompatible `tls_gss_seal`.
[Microsoft's SASL specification](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/989e0748-0953-455d-9d37-d08dfbf3998b)
forbids SASL integrity/confidentiality layers on TLS-protected AD connections.
The first live double-layer experiment also failed closed; no fallback was added.

Implementation and repeated completeness reviews:

- The pinned `otuschhoff/ldap` replacement remains in use without an upgrade.
  Its bind helper deletes the GSS context and has no post-bind layer hook.
  The shared transport instead completes bounded mutual SASL bind negotiation
  before constructing/starting its LDAP client reader.
- [The GSS adapter](pkg/krb5/gssapi_client.go) explicitly requests confidentiality,
  selects layer 4, verifies the offer's integrity/direction/key/sequence, and
  advances both sequence counters past negotiation. Layer 1 remains the default
  for TLS authentication; signing-only and unsupported offers never satisfy seal.
- [Per-message sealing](pkg/krb5/gssapi_seal.go) uses the dependency's public AES
  encryption/decryption primitives, with adapter-owned erasable keys, strict
  CFX headers, protected-header verification, rotation handling and fail-closed
  replay/sequence exhaustion. AES128/AES256 work with either initiator or
  acceptor subkeys. The dependency's generic security context lacks a key-disposal
  API and permits unknown wrap flags; the minimal strict adapter therefore reuses
  public crypto primitives rather than its private key-owning context. No unsafe
  access to private dependency state is used.
- [The framed connection](pkg/ldaptransport/seal.go) enforces four-byte SASL
  framing, 1 MiB token/handshake caps and the peer's advertised token limit
  including the 60-byte AES overhead. Direction serialization, split writes,
  fragmented/coalesced records and read residuals preserve the LDAP byte stream.
  Close interrupts IO, disposes the context once and clears plaintext residuals.
- [Production AD clients](pkg/ldapclient/security.go), including trusted-domain
  and replacement clients, select sealing only through explicit protection
  policy. Anonymous/pure-seal and LDAPS/pure-seal combinations are rejected.
  Separate password connections retain verified TLS and immutable trust.
  Linux runtime configuration still requires TLS. Windows runtime/SCM startup
  and the inbound LDAP listener remain gated by their later phases.
- Live qualification exposed valid fixed-width AD BER lengths rejected by the
  W04 parser. StartTLS and SASL now share a non-recursive bounded frame reader
  supporting four-byte lengths and bounded nonnegative BER integers, without
  weakening allocation limits or TLS validation.
- A retained setup-client lease initially delayed service shutdown by five
  seconds. Sealed negotiation now releases setup leases and erases unused
  handshake keys while retaining only the message key. Unit tests prove prompt
  cache drain and continued sealing; the production live constructor finishes
  in under a second instead of exhausting its five-second operation budget.

Qualification evidence:

| Gate | Result |
| --- | --- |
| Synthetic AES128/AES256 bidirectional CFX interoperability, both subkey styles and rotated replies | Pass |
| Tamper, replay, unsealed/unknown flags, direction/subkey/filler/padding/rotation/sequence rejection and counter exhaustion | Pass; owned keys erased on failure |
| Real-loopback sealed LDAP paging, fragmented headers/BER, negotiated send splitting and five concurrent reused searches | Pass |
| Exact receive/send/frame thresholds, oversized/truncated frames, malformed bind replies, active cancellation and close residual cleanup | Pass |
| Consenting read-only AD transport fixture, repeated three times | Pass: rootDSE, two one-entry pages, cursor release and reuse after setup-service shutdown |
| Production AD-client fixture, repeated three times | Pass: constructor, sealed search/paging and independent hostname/chain-verified TLS password channel; no password bind performed |
| Native Windows GSS/sealed-wire selectors, full config and targeted sealing/TLS/trust suites, shuffled count 3 | Pass |
| Full native protected-transport suite, count 3 with recorded shuffle seed 1791373317800210200 | Pass; handle counts 302/302, 320/320, 326/326 |
| Offline `make check`, Windows command cross-build/all-package vet, module verification and whitespace checks | Pass |

No AD accounts, passwords, SPNs, directory data or policy were changed. Native
Windows qualification used the existing non-admin Windows 10.0.17763 amd64 host,
not Server 2022/2025 or Windows 11 release certification. No machine CA-store,
service or firewall changes were made.

During broader validation, the legacy paired-ephemeral UDP/TCP Kerberos fixture
once collided with an occupied TCP port; 20 isolated race repetitions passed.
Native cold-process runs occasionally triggered the process-wide handle assertion
(including 203/209); later repetitions were stable. A separately archived and
built, unchanged W04 HEAD reproduced the assertion (201/213 and 215/221),
confirming it is not introduced by W05. An earlier standalone full count-3 run
passed with 308/308, 324/324 and 328/328 handles; the final full recorded-order
run also passed as listed above. The cold-process assertion remains a baseline
qualification limitation, not a fixed issue, relaxed threshold or hidden failure.

**No unresolved W05 implementation finding remains.** The next serial phase is
**W06 inbound LDAP protocol and local trust policy**. W17's broader interoperability,
service-identity and release qualification gates remain open.

### W06 - Implement the inbound LDAP boundary

**Scope:** add the bounded LDAPv3 protocol engine and listener. Implement message
IDs, StartTLS state transitions, Bind/Unbind/Abandon handling, capability reporting,
unsupported-operation errors, and trusted-local eligibility/attribute policy.
Add reusable self-signed certificate provisioning/loading helpers for W14.

**Checkpoints:** parser/framing and limits; connection/authentication state machine;
local policy enforcement; supplied/generated certificate behavior. Bind/search
operations not yet wired must return explicit unsupported/unavailable results.

**Exit gate:** protocol and real-loopback tests cover fragmentation, oversized
frames, concurrent requests, TLS upgrades, failed rebinds, denied attributes,
non-loopback rejection, and generated certificate trust. LDAP port recovery
integrates with W03. No path executes arbitrary unbound queries as the machine.
**Non-goals:** LDAP writes, unsupported SASL/controls, password caching.

#### W06 completion record

Implemented the inbound boundary as an explicitly opted-in library, without
enabling normal Windows daemon/SCM startup or changing the Linux winbind runtime:

- `pkg/ldapproxy` owns bounded LDAPv3 framing/state, real TCP endpoints, message
  IDs, concurrent searches, duplicate-ID disconnects, Bind authorization reset,
  cancellation/Abandon/Unbind, and synchronous verified StartTLS transitions.
  Reads never prefetch plaintext beyond the TLS boundary. Malformed/oversized
  frames receive bounded protocol-error disconnects where transport permits.
  Non-loopback/wildcard listeners require TLS and never gain anonymous machine
  context; configured CIDRs are enforced against the actual peer.
- Static rootDSE reports only LDAPv3, available StartTLS and configured naming
  contexts. No SASL, paging or backend capability is advertised. Ordinary
  directory Search explicitly returns unavailable pending W07; nonempty-password
  Bind returns unavailable pending W09. The asynchronous fixture hook is private
  to package tests; no production path queries AD or validates passwords.
- Physical loopback eligibility is separate from enabling trusted-local queries.
  Search DN ancestry, requested attributes and filter attributes are restricted;
  shared `pkg/ldappolicy` retains configuration denylist behavior and covers LAPS
  password families/options. Wildcards are narrowed and deduplicated; `1.1` stays
  an explicit no-attribute selection. Aliases cannot escape the local policy:
  dereferencing is unsupported, as are extensible filters, controls, writes and
  administrative requests. Loopback remains shared-host trust, not per-user identity.
- Admission uses existing Work connection/worker/byte/deadline/drain ownership.
  Each connection and asynchronous Search reserves two 1 MiB frames plus 16 KiB
  (2,113,536 bytes), one worker, and at most 16 outstanding searches per connection.
  Search defaults/ceilings are 1,000/5,000 entries and 5/30 seconds, further bounded
  by service request timeout. Filters cap at 32 KiB, depth 16 and 256 nodes;
  attributes at 128 and configured DN subtrees at 64.
- `pkg/ldapcert` provides retained/supplied identities and explicit renewal for
  W14 reuse: generated P-256/SHA-256, serverAuth, 90-day certificate; localhost,
  validated local hostname and loopback SANs; exclusive private initial creation,
  synchronized writes and temporary-file replacement on explicit renewal.
  Invalid supplied pairs never trigger generation. Corrupt/expired retained
  identity, bad self-signature or missing current required SANs requires operator
  action. TLS refuses live expiry; endpoint-owned warning timers cover crossing
  the 14-day renewal threshold without startup or implicit rotation.
  Public PEM/fingerprint metadata supports explicit client trust only.
- Unix state/key ownership/mode/no-follow validation and Windows protected
  creation/owner/trusted-ACL/reparse validation preserve private inputs.
  Read-only supplied Windows key loading neither creates nor modifies its parent;
  strict W02 directory/instance-lock validation is not relaxed.
- `proxylisteners.Start` now supervises LDAP together with DNS/Kerberos and takes
  explicit `Forwarders.LDAPStateDirectory` for generated identity. Certificate
  errors fail before binding; disabled LDAP has no filesystem side effects.
  Real occupied-LDAP-port qualification keeps all four DNS/Kerberos transports
  operational, then recovers LDAP on W03's deterministic five-second retry.
  Review found and fixed a typed-nil LDAP bind result at the Bound interface:
  failed binds now return a genuinely nil interface, preserving graceful retry.

**Qualification and re-evaluation:** complete offline Linux `make check`, repeated
shuffled race checks of all six related packages, Windows command/test cross-builds
and changed-package vet, plus bounded framing/message/query/filter fuzzing
(413,918 executions in the final 20-second run). Real wire tests cover fragmentation,
coalescing, exact frame/filter thresholds, concurrency and admission, cancellation,
deadline/Unbind cleanup, failed Bind forms, controls/operations, TLS trust/repeat/
plaintext-pipeline rejection, actual wildcard and IPv6 bindings, CIDR rejection,
denied attributes/filter predicates and listener retry/exclusion cleanup.
Certificate fixtures verify persistence, SANs, supplied precedence, mismatched
keys, weak signatures/keys, EKU/validity, corruption and explicit renewal.

Native Windows qualification on the consenting non-admin Windows 10.0.17763
amd64 host ran real certificate/LDAP/listener/platform/config suites three times
with shuffling. The final certificate/protocol/platform run used seed
`1791376480481759100`; the new private-file ACL/accepted-and-rejected handle paths
also passed 20 repetitions. File renames with opens that omit FILE_SHARE_DELETE
verify exact handle release rather than treating process-wide runtime event/thread
handle growth as a proxy for owned-file leakage.

**Baseline limitations remain explicit:** the existing W02 process-wide private
state assertion intermittently failed (214/218 handles); unchanged archived W05
HEAD reproduced the same failure under the identical seed (215/220, 226/232,
232/238). The final full native platform repetition passed without relaxing its
threshold. One full Linux run hit the existing partial-conflict fixture's
asynchronous readiness race (TCP connection refused); 20 isolated repetitions
passed. These are recorded, not silently hidden or claimed fixed by W06.
This older native host is portability evidence, not Server 2022/2025 or Windows 11
release certification. W17 qualification remains open.

**No unresolved W06 implementation finding remains.** The next serial phase is
**W07 bounded LDAP search forwarding/read racing**. Authentication, caching, SCM,
installation/logging and production runtime wiring retain their later phase gates.

### W07 - Forward LDAP searches with bounded read racing

**Scope:** wire trusted-local searches to protected machine connections and
identity-bound searches to appropriately authenticated connections. Exercise the
latter with authenticated-session fixtures until W09 wires live user Bind;
never claim production user authentication works in this phase. Reuse shared
DC health and discovery. Start one preferred DC and hedge to one additional DC
after 100 ms, or sooner on retryable failure; return the first complete successful
result, including a valid empty result, without password-vote aggregation.

**Checkpoints:** basic search forwarding and result/error mapping; bounded
hedging/cancellation; paging/ranged attributes and controls. Pin opaque paging
state to its owning context/DC rather than racing continuations on another DC.
Buffer bounded competing results until a winner is selected; never interleave
entries from losing searches into the client's result stream.

**Exit gate:** delayed/hung/faulty-DC fixtures prove the 100-ms hedge behavior,
two-attempt cap, cancellation/cleanup, complete-result selection, and correct
authorization contexts. A user-context hedge cannot reuse machine privileges
or secretly multiply password binds; if a second authorized session is absent,
use the single existing session and report that the hedge was not eligible.
**Non-goals:** cache hits, arbitrary all-DC fan-out, general offline LDAP execution.

#### W07 completion record (2026-10-07)

**Implemented and re-evaluated:**

- Explicit library wiring: `domain.Config.LDAPProxyReads` creates protected
  bounded machine sessions; `Forwarders.LDAPDomain`, `ldapproxy.NewBackend`
  and `PrepareWithBackend` connect the frontend. Non-opted-in legacy/unbound/
  anonymous clients cannot be borrowed. Omitted backend preserves W06's
  unavailable directory-search boundary, and disabled LDAP performs no
  backend/certificate initialization. No normal Windows bootstrap is enabled.
- Existing domain discovery, ordering, borrowing, generation ownership,
  transport retirement and DC health are reused. A shared two-attempt hedge
  helper also preserves legacy typed-query failover, named-DC errors and the
  disable-timer setting. Proxy attempt deadlines are distinguished from caller
  deadlines, winner cancellation and retired generations for health feedback.
- Preferred immediately, one additional DC after 100 ms or immediate retryable
  failure, at most two launched searches. Timer disable retains failure
  failover. First complete successful result, including empty, wins. Losers are
  canceled/joined, every lease is released or explicitly transferred, and
  errors/partial entries never become a success or interleave on the wire.
  Static error diagnostics do not disclose upstream payloads.
- Identity-bound tests use private authenticated-session contexts only:
  matching identity, live existing user session and different DC are required;
  machine sessions are excluded even if their identity matches. Single-session
  reads report hedge ineligible. Actual verified-StartTLS fixtures authenticate
  each synthetic user connection once and prove read hedging performs no
  additional password Bind, machine fallback or projection expansion.
  Production password Bind still returns unavailable until W09.
- RFC 2696 is the only supported control. Response cookies become random
  32-byte, connection/query-bound, single-use tokens. Continuations and
  size-zero abandonment retain the exact owning authenticated session/DC/
  generation and never re-race/reborrow. Cross-client reuse, replay, query
  mutation, stale owners and size overflow are refused. Bind, StartTLS,
  connection close and two-minute expiry invalidate pins.
- Plain requested AD ranged attributes are completed before winner selection
  on the same owning DC/object. Explicit range requests preserve their slices.
  Binary values survive encoding. Gaps/cardinality errors, changed objects,
  out-of-query DNs, duplicate/unrequested attributes, referrals and unsupported
  controls fail closed; partial membership cannot be mistaken for absence.
- Raw async searches bypass persistent projection caches entirely. Cancellation
  drains/joins the LDAP fork's response producer, including early byte/value
  refusal. Opted-in readers cap decrypted frames before dependency allocation,
  bound BER traversal and validate response shapes before unchecked fork
  decoding. Legacy clients keep their previous transport limits.
- Measured limits: upstream frame and complete emitted result <= 1 MiB;
  upstream BER body depth <= 8 and nodes <= 8,192; result values <= 8,192; range
  follow-ups <= 32; at most 16 pins/connection; upstream cookies <= 4,096 bytes.
  A wired search reserves 16,842,752 bytes/one worker; a pin reserves
  131,072 bytes/one worker. Pins retain query/cursor state, not completed entries.
  The default 64 MiB LDAP admission pool allows at most three wired searches,
  fewer with existing connections/pins; credits are not total-process RSS.
  `Backend.Snapshot` exposes reads/attempts/second-attempt races or failovers/
  hedge-ineligible reads/failures without query or password payloads.

**Re-evaluation fixes:** removed retained completed page entries outside cursor
credit; increased cursor-state credit; made expiry cleanup part of Work drain;
rechecked generation after range completion; validated explicit-range
cardinality, primitive/constructed tags and nontruncating result codes/message
IDs; launched retry before potentially slow discarded-cursor cleanup; preserved
disable-timer retry failover; distinguished attempt timeout health from caller
cancellation. Each has focused or wire regression coverage.

**Qualification:** final three shuffled race repetitions passed across netutil,
domain, ldaptransport, ldaputil, ldapclient, ldapproxy and proxylisteners; the
expanded wired frontend also passed five repetitions. Linux command build and
full pkg/cmd vet passed. A broad three-pass randomized pkg/cmd race run passed
with exactly the two baseline fixtures below explicitly excluded. Earlier
unmodified full runs passed build/test/vet/fixed-seed races but failed random
qualification on those fixtures; a clean complete `make check` is **not claimed**.
Upstream response fuzzing passed 380,098 executions/20 seconds; final inbound
framing/message/query/filter/control fuzzing passed 346,987/20 seconds.
Three race-instrumented consenting read-only AD repetitions passed both bounded
verified-TLS and GSS-seal machine search/paging and the existing sealing fixture.
No password authentication attempt or directory mutation was performed.

Both Windows commands and all seven related test packages cross-built;
changed-package Windows vet passed. Native Windows 10.0.17763 amd64 ran
shuffled three-pass framing/proxy/range/paging/user-wire/domain/hedge/bounded
search/listener suites, with the disclosed native baseline assertions isolated.
Final proxy/domain/netutil/bounded-transport repetitions passed after the last
health/cancellation changes. This is portability evidence, not W17 release
certification for Server 2022/2025 or Windows 11.

**Explicit baseline limitations, not W07 fixes:** unmodified `make check`
intermittently fails the previously documented partial-conflict test's
asynchronous readiness probe (connection refused), or Kerberos' UDP-selected
ephemeral port colliding with TCP (`TestProxyCloseDrainsUDPAndIdleTCP`).
The broad qualifying command excluded exactly
`TestCustomPortsPartialConflictRecoveryAndDrain` and
`TestProxyCloseDrainsUDPAndIdleTCP`; all seven W07 package race suites passed
without exclusions. An initial loaded run also hit the existing one-millisecond
Work shutdown fixture; 30 isolated repetitions and final related-package races
passed. Native certificate verification's aggregate process-handle assertion
failed 197/215 and 314/320; archived unchanged W06 HEAD reproduced 203/215 under
the same seed `1791382195502439800`. The final native transport scope excluded
only that assertion. Native legacy packet-capture qualification also has a
Unix permission-bit assertion incompatible with Windows; it was excluded from
the qualifying legacy client suite, not relaxed or reported as passing.

**Deliberate limits:** known discarded paging cookies get a bounded 200-ms
size-zero cleanup on their owner. Cancellation before receiving a cookie cannot
remove unknown server cursor state; server expiry still applies. The required
LDAP fork's concrete-type `TLSConnectionState` accessor is unavailable behind
the bounded proxy wrapper; trust and confidentiality remain construction-time
requirements, never inferred from that accessor or silently downgraded.
User authentication is still fixture-only; W08 caching, W09 password decisions,
W10 cached credentials, SCM/logging/installation and production Windows startup
retain their later gates. No unresolved W07 implementation finding remains;
repository-wide clean baseline qualification and W17 certification remain open.

### W08 - Add directory-query caching

**Scope:** implement authorization-scoped exact-query caching and singleflight
first; then add proven identity/attribute and complete-membership reuse using
existing cache storage/limits. Keep user-scoped sensitive results memory-only.

**Checkpoints:** cache key/completeness/freshness tests; request-path integration;
safe object reuse and membership invalidation, including primary-group semantics.

**Exit gate:** section 9 gate 7 passes with measured upstream-attempt counts.
For singleflight tests distinguish one logical lookup from its permitted hedged
attempts. Verify byte/entry caps, cancellation of one waiter, cold concurrent
requests, authorization separation, bypass, TTLs, and no inference from partial
attributes/member sets. Race/cache statistics are exposed without payloads.
**Non-goals:** password verdict storage or evaluating arbitrary filters over a
partial directory replica.

#### W08 completion record (2026-10-07)

**Implemented and re-evaluated:**

- `ldapcache.QueryCache` is a bounded memory-only snapshot overlay using the
  existing `Policy`, defaults and normalization. Persistent machine records
  cannot safely carry user authorization data, so they are not replayed,
  expanded or modified by proxy fills. A single backend pool combines all its
  policy/auth namespaces and charges result bytes, projections, query indexes
  and an index-entry credit within 10,000 entries/64 MiB/1 MiB defaults.
  LRU eviction, record rejection, expiry and invalidation are observable.
  This bounded proxy pool is distinct from the existing persistent machine
  store; their combined storage/process RSS is not claimed to be 64 MiB.
- `NewBackend` uses current LDAP policy; `NewBackendWithCachePolicy` and the
  listener service carry configured `cache_limits` explicitly. The existing
  `ldap_proxy.cache_enabled` bypasses cache and singleflight entirely;
  `negative_ttl` is wired with its zero-to-five-second bound. Positive TTL
  defaults to 300 seconds and starts at the earliest live lookup contribution,
  not completion, hit, reuse or later range chunk.
- Exact keys include domain/authenticated pool and topology/stop generation,
  server policy generation, trusted-local or authenticated identity/context,
  base/scope/filter/projection/types-only and size/time limits. Only proven
  equivalences are normalized. Access-context/pool/policy changes cannot turn a
  user hit into a machine result. User disconnect, failed Bind and StartTLS
  invalidate snapshots; obsolete fills carry revision fences.
- Existing cancelable `netutil.Flights` coalesces cold queries, not password
  submissions. One waiter cancellation does not cancel another; the last
  waiter cancels and joins. Immutable complete winner snapshots are cloned
  per caller and own no DC/cursor lease after filling. Cold leaders retain
  W07's preferred-plus-one race and two-attempt cap.
- One eligible request charges 2,113,536 bytes/one worker; a shared cold
  lookup additionally charges 16,842,752 bytes/one worker once. Bypasses retain
  W07 credits. Real 100-client wire tests use valid explicit 512 MiB/256-worker
  admission; default limits continue to reject excess concurrency instead of
  implicitly exceeding memory/worker budgets.
- Complete authoritative empty/not-found results cache for at most five
  seconds, never errors/partial responses/timeouts/access denial. Derived
  negative membership proof also respects five seconds and zero-TTL disable.
  Hits/reuse do not extend source age; expired groups cannot authorize offline.
- Proven object reuse is base-object presence/DN equality and complete smaller
  projections; proven membership reuse is base-object direct `member`/
  `memberOf` DN equality. Every output/predicate attribute must have been
  requested in one complete snapshot. No unfetched attribute absence,
  membership graph traversal, primary-group inclusion or arbitrary filter
  evaluation is inferred. Missing `memberOf` is not evidence against
  primary-group or nested membership.
- Plain AD ranges finish before filling; explicit range projections are
  excluded. All client paging, even terminal pages, bypasses the general
  cache, retaining W07 ownership and never storing opaque cookies. RootDSE,
  unsupported controls/filters and volatile/computed predicates/projections
  do not enter query storage.
- Observed changed/deleted projections and missing objects invalidate query
  dependencies conservatively and fence older flights. Legacy
  `SaveProjectedEntries`/`DeleteRecord`/`FlushAll` and policy updates advance an
  observer revision; old scopes are unreachable. DN invalidation handles
  Unicode simple-fold and multivalue RDN equivalence. Types-only responses
  cannot masquerade as deleted member values.
- `CacheSnapshot` exposes hits/object hits/request misses/shared waits/bypasses/
  fills/invalidation, entries/bytes/evictions/expiry/rejection, and active
  flights/waiters. Existing `Snapshot` retains logical upstream-read versus
  attempt counts. Neither diagnostics nor stats export query/password payloads.

**Measured exit-gate evidence:** 100 sequential eligible queries execute one
logical read/one attempt; 100 cold concurrent lookups execute one logical
read/one attempt, or exactly two with the permitted 100-ms hedge. A real
100-client cold wire cohort followed by 100 warm searches executes one
upstream search. Verified-StartTLS fixtures serve 100 cached user reads using
exactly their two pre-existing user binds and two initial hedged searches,
with zero machine reads or additional password submissions. A complete ranged
group needs two initial same-DC search calls and one logical read for 100
requests; a failed range never fills or proves absence.

**Re-evaluation fixes:** charged shared cold leaders separately from waiter
buffers; added revision-fenced result delivery as well as insertion; removed
mutable/leased sharing; bounded derived negatives by the original observation
age; invalidated deleted values/objects even when negatives are disabled;
prevented types-only false deletion; handled LDAP-equivalent Unicode/multivalue
DNs; rejected duplicate object DNs. Tests cover policy/filter/projection/limit/
control/identity separation, stale sessions, TTL exact boundaries and outage,
zero negatives, authoritative not-found, bypass, cancellation/drain, changed
generation during fill, deep-copy mutation, oversized/entry/byte caps, observer
invalidation, no persistent user data, failed Bind and partial/nested/primary
semantics.

**Qualification:** related Linux cache/proxy/domain/netutil/listener suites passed
three randomized race repetitions, plus both historical shuffle seeds twice,
without exclusions; the complete cache/proxy scope also passed five shuffled
race repetitions. Command build and full pkg/cmd vet passed. Broad pkg/cmd
three-pass randomized races passed with the two W07 baseline fixtures explicitly
isolated. The unmodified full `make check` hit the previously recorded Kerberos
UDP-selected ephemeral TCP port collision, not a W08 regression; a clean strict
full-gate pass is not claimed. The qualifying broad command excluded exactly
`TestCustomPortsPartialConflictRecoveryAndDrain` and
`TestProxyCloseDrainsUDPAndIdleTCP`, without modifying their assertions or code.

Both Windows commands and all five affected test packages cross-built, and
changed-package Windows vet passed. Complete native Windows 10.0.17763 amd64
cache/proxy/domain/netutil/listener suites passed three shuffled repetitions
without exclusions, including the 100-client cohort, protected-user wire tests,
private temporary persistence proof and drain/expiry/limit/generation tests.
DN-equivalence invalidation fuzzing passed 529,563 executions; expanded bounded
request/cache-key/predicate fuzzing passed 340,392 executions (20-second runs).
Final re-evaluation additionally tested exact 1,024/1,025-byte record boundaries,
real legacy save/delete/flush/policy observer hooks, memory-only flush, and
worker/byte refusal of shared cold leaders without searches, fills or retained
waiters. After these additions, the five related Linux suites passed three
shuffled race repetitions, Linux command build/full pkg/cmd vet passed again,
and both Windows commands/all five native test binaries were rebuilt. Windows
vet and all five refreshed native suites passed three shuffled repetitions
without exclusions.
No live password attempt, AD mutation, CA/service/firewall change or new
production user authentication was introduced; live AD cache policy/revocation
qualification remains W17, not inferred from synthetic fixtures.

**No unresolved W08 implementation finding remains.** Reuse remains deliberately
small and memory-only, not a general offline replica. Revocation delay remains
bounded by positive TTL; use bypass where immediate freshness is required.
The next serial phase is **W09 live password Bind and race decisions**.
Credential caching, logging/SCM/installation, production Windows bootstrap and
W17 release certification retain their later gates.

### W09 - Implement live password binds and race aggregation

**Scope:** wire ordinary protected single-DC user Bind first, then the explicit
race mode with frozen DC identities, bounded fan-out, deadlines, admission,
negative classification, exactly-once decisions, and winner-session ownership.

**Checkpoints:** pure decision-state tests; controlled DC adapter tests;
end-to-end LDAP Bind and user-authorized search tests through the proxy.
Use distinct protected connections per attempt, never shared machine sessions.

**Exit gate:** section 9 gates 4-6 pass offline, including success within 250 ms
for the specified fixture, negative deadline within 10.5 seconds, one-second
loser cleanup target, and no repeated password submission to a selected DC.
Verify user searches after success and failed-rebind privilege clearing.
Live lockout/replication policy validation is explicitly reserved for W17.
**Non-goals:** credential caching, changing Linux PAM defaults.

#### W09 completion record (2026-10-07)

**Implemented:** the opt-in backend now resolves an authoritative DN/SID using
bounded raw protected machine reads and existing read racing/failover, then
freezes writable DCs from shared discovery/site/health ordering. Internal
machine reads cannot produce a user credential vote: lookup transport/policy
failures return unavailable; only a confirmed missing/invalid authoritative
identity returns the non-enumerating credentials error. Submitted names support
bare sAMAccountName, own-domain UPN, DNS-domain-qualified names and in-scope DN.
Unknown short NetBIOS domains/foreign UPN suffixes are intentionally rejected,
not guessed or routed to another domain.

Writable capability comes from protected RootDSE `dsServiceName`/
`configurationNamingContext` and an own-DC NTDS settings query for explicit
`msDS-isRODC: FALSE` plus a unique 16-byte `objectGUID`. Unknown metadata is
excluded rather than assumed writable. Stable DSA GUIDs deduplicate aliases/
multiple addresses; canonical host identity supplies another duplicate fence.
Discovery generation changes during eligibility or Bind cannot publish a
winner. Eligibility is bounded to 64 known protected candidates, with at most
the configured selected count of concurrent probes, before password submission.
These cold prerequisite reads can add latency within the same overall budget;
the fast-auth fixture uses ready eligible adapters.

`single_dc` remains the default and submits a password to one selected DC only.
Explicit `race` starts at most three dedicated verified-TLS user connections by
default, bounded to 1-8. The required LDAP fork and W04 trust/revocation policy
are reused; machine GSS sealing never weakens password TLS. One submission per
selected DSA, no password retry/hedge/probe or referral chasing. After a successful
Bind, a bounded own-user SID/DN query verifies that the name was not reassigned
between resolution and authentication. The returned winning session contains
only identity/transport ownership, no retained credentials.

The serialized decision reducer handles zero through eight selected DCs,
immediate first validated success, immediate all-negative decisions, strict
majority at deadline or complete mixed outcomes, and unavailable without
majority. Result 49 explicitly covers AD credential/account policy failures;
only fixed known reason categories (unknown account, password, restriction,
disabled, expired, reset-required, locked) enter counters. Operational,
security, authorization, malformed and late results never become negative
votes. Raw upstream diagnostics and account/password payloads are not exported.

The existing ten-second configurable 1-30-second authentication budget covers
resolution, eligibility, dial/TLS and Bind without resetting per DC; dial/TLS
retain two-second ceilings. Only Bind overrides the ordinary request default.
Asynchronous frontend operation ownership supports disconnect, Abandon, rebind,
late replies and exactly-once response delivery. Pending Bind prevents other
directory operations. New/failed Bind immediately clears old authority and
cached user snapshots; explicit anonymous Bind restores eligible local trust.
Winning user searches/paging use only the retained user session, never a machine
fallback or another password submission.

Admission is shared per backend: 64 active authentications, one active canonical
SID account, ten new races/second per peer IP and one/second per account, burst
one. Hash-keyed caller/account rate records cap at 8,192 and expire after five
inactive minutes; active cleanup records cannot be evicted to admit more work.
Overload returns busy without queueing password material. Each retained session
charges 1,114,112 bytes/one worker; each Bind worker charges
`selected_max * 1,114,112 + 65,536` bytes/one worker, plus existing connection
credits. Ordinary admission can reject below the configured auth concurrency.

Response delivery never waits for loser cleanup. Tracked cancellation closes
owned raw transports before joining the LDAP producer; global/account/worker/
byte credits remain until cleanup, and winning-session credit remains until
rebind/disconnect. A one-second watchdog reports a stalled adapter without
rewriting the sent decision or silently freeing its reservation. Owned secret
buffers are cleared after all attempts; managed-runtime/library copies are
best-effort lifetime reduction, not guaranteed erasure. `AuthSnapshot` reports
counts, admission/rate-state sizes, cleanup overruns and fixed safe reason
categories without secrets.

**Re-evaluation fixes:** used NTDS settings rather than assuming a RootDSE RODC
flag; deduplicated stable DSA GUIDs as well as hosts; confirmed the winning SID/DN
after Bind; rejected ambiguous, malformed, multivalued/duplicate and missing
identity/capability attributes while respecting LDAP attribute-name case;
distinguished machine lookup failure from user rejection; fenced topology
changes throughout election and completion; reserved session and worker credits
independently; kept cleanup credit after a fast response; extended only Bind's
read/deadline budget; synchronized authorization publication and rebind clearing;
avoided publishing shared backend policy on failed listener preflight. Existing
anonymous-root override cannot enter the machine proxy pool and was not weakened
for qualification fixtures.

**Offline/native evidence:** pure state tests cover every electorate/quorum size,
zero/one/two DCs and mixed results. A 50-ms success/10-ms rejection/hang fixture
passes the 250-ms bound and one-second normal cleanup target. Real protected
synthetic DCs prove the same through LDAP Bind and user searches; cancellation
detaches the winner, closes losers, and never repeats submitted passwords.
Thirty simultaneous-success/final-negative schedules per test preserve exactly
one winning session. Real ten-second tests verify two negatives plus one hang
returns invalid credentials at deadline, while one negative plus two hangs
returns unavailable, within 10.5 seconds. A real frontend Bind proves the
ordinary five-second listener/search budget does not truncate this deadline.
Wire disconnect/Abandon/rebind tests prove no late/duplicate verdict or retained
privilege. Tests also cover exact whitespace/case-sensitive passwords, failed
trust before submission, malformed/referral/busy results, resource/rate caps,
aliases, expiry, SID reassignment and duplicate/unknown writability, direct
machine/user connection separation and intentionally stalled cleanup warnings.

Strict full offline `make check` passed without exclusions, including builds,
vet, both historical two-pass shuffle seeds and three randomized race passes.
Final related Linux suites also passed three shuffled race repetitions after
preflight/cleanup refinements; command build/full pkg/cmd and fixture-helper vet
passed. Identity-query fuzzing passed 202,193 executions in a 20-second run.
Both Windows commands and all five affected test packages cross-built; Windows
vet passed. Native Windows 10.0.17763 amd64 proxy/domain/adapter/netutil/listener
suites passed three shuffled repetitions, with exactly the previously documented
Unix permission-bit assertion `TestLDAPPacketCaptureOmitsPayloadAndCloses`
excluded from the legacy adapter suite. No W09 test was excluded. Refreshed
native ownership/adapter and simultaneous-decision tests passed three more runs.
This is portability evidence, not W17 Server/Windows 11 certification.

**No unresolved W09 implementation finding remains.** No live user password,
AD mutation, lockout/replication experiment, CA/service/firewall change or new
production Windows runtime was introduced. Live AD policy/replication/lockout
qualification remains W17. At W09, enabled credential-cache policy was explicitly
refused rather than silently ignored; W10 below now completes that opt-in path.
Linux PAM defaults and single-attempt behavior remain unchanged. Logging/
SCM/installation/Windows bootstrap retain later gates.

### W10 - Add the opt-in credential cache

**Scope:** implement the section 5 bounded memory-only credential cache, live-success
insertion, fixed-age fresh/offline decisions, invalidation, and cached session
authorization. Keep disabled by default and segregated from directory storage.

**Checkpoints:** pure clock/identity/cache-policy tests; integration with race
outcomes and admission; cached-session searches and secret-lifetime cleanup.

**Exit gate:** gate 14 passes, including 60-second fresh, 1-hour absolute,
8-hour verifier retention and independent 5-minute recoverable-password erasure
defaults, no expiry extension, matching-password-only hits, outage classification,
bounded memory, and no credentials in persistent stores or diagnostics.
Verify a rejection/security failure cannot be overridden and a cached session
cannot turn into a machine-authorized session on a directory-cache miss.
**Non-goals:** persistent/offline credential databases, password export, promises
of perfect erasure from managed-runtime memory.

**Completed implementation and gate-14 evidence (2026-10-07):**

- Added a private store separate from directory/persistent caches, defaulting to
  1,000 records/4 MiB with record/index charges and both LRU bounds. Only an actual
  successful protected live user Bind learns one password/domain+SID. Aliases
  are the proven submitted spelling and authoritative DN, not guessed UPN/SAM/
  NetBIOS routes. Name aliases fold ASCII only; DN aliases reuse W08's canonical
  LDAP Unicode/simple-fold and multi-valued-RDN key. Dotted-I/lowercase-i and
  invalid UTF-8 name bytes cannot accidentally merge. Password equality remains
  byte-exact and timing-resistant for equal-length buffers.
- Original W10 fresh/absolute defaults were fixed at 60/300 seconds from live
  success; the approved verifier amendment below supersedes those defaults.
  configured zero fresh remains zero. Hits/outages/query upgrades do not renew
  age. Replacement, eviction, expiry and shutdown clear owned mutable buffers.
  A single revision-fenced store timer also wipes idle expired secrets without
  waiting for another request; closing the owner stops it and rejects late fills.
- Fresh hits apply the same caller/global/account admission. After freshness,
  normal live validation is tried unless every eligible route has recorded
  connectivity backoff. Unknown/empty eligibility, unverified writable capability
  or bad configuration is not an outage. Sole transport/timeout/unavailability
  can fall back before the overall deadline; matching requests reserve up to
  500 ms/10% of remaining time for joined cleanup and the final decision.
  A minority negative, disabled/locked/expired-password policy reason, TLS/SPN/
  integrity/protocol failure or invalid identity cannot become cached success.
  A different ordinary wrong password alone preserves the old validated entry.
- Race observers run before reply publication, success insertion precedes
  request-secret clearing, and revision fences prevent unsafe in-flight fills.
  Late negative/security observations also retire a just-learned credential.
  Writable-selection failures retain typed causes even when another eligible
  DC may still produce a real live success. Bounded BER/truncated/shape failures
  have a protocol marker, not an undifferentiated network failure.
- Domain/security authority survives ordinary transport-pool retirement for
  outage use, but includes domain/base/principal/protection/trust, bounded-read
  opt-in, stop state and a monotonic protection-observation fence. Shared router
  health cannot preserve old transport-backoff evidence after a protocol/TLS
  failure, nor clear the security fence on recovery. Directory observation/
  owner flush revisions conservatively invalidate credentials; observed
  disable/lockout does so by proven DN. Explicit `pwdLastSet` observations retire
  credentials rather than manufacture a password-change baseline.
- Cached identity holds only its immutable credential token, DN/SID and original
  absolute expiry. It can reuse fresh query snapshots previously authorized
  under that token/listener policy, including during transport-pool churn.
  Rebind/disconnect always removes frontend authority; preserving token-scoped
  snapshots never restores machine privileges after a failed rebind.
  Cold/bypassed queries perform a new protected user Bind with the original
  identity proof, retain no session password copy, and close temporary user
  sessions/losers under tracked worker/session/byte credits. Pinned pages retain
  that user owner and expiry checks. Query upgrades never refresh credential age;
  expired group snapshots require live user validation, not offline stale data.
- `Backend.CredentialSnapshot` exports only counts/charged sizes, distinguishing
  live fills/fresh/outage hits and misses/expiry/eviction/invalidation/upgrades.
  No entry/password dump API exists. `InvalidateCredentials`/`InvalidateCache`
  support owner-observed changes; `Backend.Close` terminally wipes and retires
  the backend. The listener service invokes it on shutdown/failed drain/preflight
  failure; direct owners must close the backend and stop their endpoints.
  Restart creates a new empty store, never reloads or extends credentials.
- Gate 14 passes in injected-clock, actual verified-TLS and actual frontend
  fixtures: 100 permitted fresh Binds cause exactly zero additional upstream
  password submissions; previous user query snapshots survive safe rebinding
  without another Bind/search. Tests cover default/fixed age, zero fresh,
  mismatches/live replacement, exact 1,024/1,025-byte refusal, LRU, buffer wiping,
  idle expiry, alias collisions, rate caps, minority negatives, strict aggregate
  error causes, real CA rejection before password submission, late hazards,
  unknown routes/configuration, observed policy/security generations, timely
  outage decisions, user-only cache-miss upgrade and expired directory data.
  Persistent state is byte-compared before/after authentication and safe exported
  statistics are checked for password/identity absence.
- Affected Linux suites passed three shuffled race repetitions; refreshed
  credential/security gates passed three more. Strict full offline `make check`
  passed initially without exclusions. Final default-parallel retries encountered
  unrelated ephemeral DNS TCP/UDP port collision and the existing partial-listener
  readiness fixture; the unchanged final gate then passed with `GOFLAGS=-p=1`,
  including build/vet, both historical two-pass seeds and three randomized race
  repetitions, without skipping any test or changing its thresholds.
  Both Windows commands cross-build and affected Windows vet passes.
  Six native Windows 10.0.17763 amd64 suites
  passed three shuffled repetitions, with no W10 test excluded. The legacy
  adapter Unix permission assertion remains excluded on Windows; the legacy
  router site-persistence fixture's open-bbolt-handle cleanup failure was
  reproduced on archived unchanged W09 HEAD, then explicitly excluded there.
  An additional explicit [restart gate](pkg/ldapproxy/credentials_restart_test.go)
  passed three Linux race and three refreshed native repetitions, proving a
  stopped/recreated owner cannot restore the password or manufacture outage success.
  This is portability evidence, not W17 target-platform/live-policy certification.

**Re-evaluation:** corrected conservative alias equivalence, secret expiry during
idle periods, background protection-observation invalidation, eligibility-error
propagation, account-state observation, shutdown/fill fencing, pre-deadline outage
grace and frontend publication-time authority checks. No unresolved W10
implementation finding remains. No live user password, AD mutation, lockout/
replication experiment or CA/service/firewall policy change was performed.
Recoverable-secret compromise/stale-credential grace and managed-runtime copying/
paging/dump limits remain explicitly documented. Linux PAM defaults are unchanged.
Service-install risk acknowledgement, structured/redacted sinks, SCM/control,
dump/access policy and production Windows bootstrap retain their later gates;
the next serial phase is **W11 structured logging and bounded local files**.

**Approved verifier amendment (2026-10-07):** the user selected 8-hour memory-only
verifier retention, 60-second fresh acceptance and 1-hour outage grace. This
supersedes the original W10 5-minute acceptance default without allowing
indefinite USN-based authentication. Recoverable password bytes retain a separate
at-most-5-minute lifetime. A random owner key produces identity-bound keyed
verifiers; status exports neither verifiers nor keys. Acceptance and verifier
retention expire independently; stored-password rejection still invalidates
after cleartext erasure. Query misses after erasure explicitly require a
protected live rebind, and that rebind cannot fall back to cached success.
Explicit observed `uSNChanged` retires credentials conservatively; there is no
continuous watcher or claim that unchanged DC-local USN proves current eligibility.
Configuration supports `verifier_ttl`, clones it independently and validates its
ordering/cap alongside fresh/absolute acceptance. Tests qualify verifier-only
outage confirmation, hard acceptance/retention cutoffs, key isolation/wiping,
erased-password rejection, earlier timer rescheduling, and actual frontend
query-miss/rebind escalation with no machine rights or persistent secret state.
The affected configuration/proxy/listener/CLI Linux suites passed three shuffled
race repetitions; refreshed verifier/USN/boundary gates passed three more.
Command builds and full package/command vet pass. Both commands cross-build for
Windows, affected Windows vet passes, and native configuration/proxy/listener
suites passed three shuffled repetitions without exclusions. No live AD password
or host policy mutation was used. See [verifier tests](pkg/ldapproxy/verifier_test.go),
[exact-byte tests](pkg/ldapproxy/verifier_exact_test.go),
[wire escalation test](pkg/ldapproxy/credentials_wire_test.go), and
[configuration boundaries](pkg/config/password_cache_bounds_test.go).

### W11 - Structure logging and bound local files

**Scope:** preserve the existing logging call surface while adding shared
structured events/redaction, sink health, bounded queues, emergency diagnostics,
and rotating JSON-lines files with compressed retention.

**Checkpoints:** event encoding and loss accounting; file rotation/compression;
failure/restart recovery and bounded flush.

**Exit gate:** tests enforce 64-KiB events, 1,024-event/4-MiB queues, 10-MiB files,
seven retained archives by default, and only one bounded compression scratch file.
Native Windows tests verify closed-handle rotation and interrupted recovery.
Disk-full and slow sinks never stall authentication workers.
**Non-goals:** remote collector querying or unlimited audit durability.

**Implementation/qualification (2026-10-07):**

- [Shared version-1 events](pkg/logging/event.go) preserve the requested UTC,
  severity/ID, instance/generation, component/correlation, endpoint/outcome,
  duration and safe-error-code fields. Serialization, including the newline,
  never exceeds 64 KiB, even for escaping-heavy or invalid-UTF-8 inputs; truncation
  records original message size. Legacy methods retain their signatures and
  use the same conservative credential-sensitive redaction, including debug.
  Arbitrary payload attachments/raw errors are absent; callers must never
  submit unlabeled credentials or command lines.
- [Dispatcher](pkg/logging/dispatcher.go) gives each sink one worker, bounded
  event/serialized-byte admission, lower-priority eviction, safe disk-full/ACL/
  timeout diagnostics, loss summaries, capped backoff, and health snapshots.
  Emergency diagnostics have a separate 16-event queue and one worker.
  A noncooperative sink cannot hold the emitter or another sink. Shutdown
  drains accepted events or explicitly reports budget expiry; an idle-worker
  stop-versus-enqueue race found during native qualification is fixed and has a
  repeated regression gate.
- [Private file owner](pkg/logging/file.go) enforces 10-MiB/seven-archive/gzip
  defaults, OS owner exclusion, close-before-rename, one serial compression
  job/scratch path (input cap plus 1 MiB gzip overhead), atomic publication,
  pending-source retention, and startup recovery. Corrupt published gzip does
  not discard its source; incomplete active tails are repaired, but incompatible
  plaintext logs fail explicitly. Private ACL/mode, reparse/symlink, hardlink
  and competing-owner checks remain fail-closed.
- Timestamped mirrors retain their active-file naming but share bounded family
  archives; repeated starts and suffix-option changes cannot bypass retention.
  Windows active writers permit properly sharing readers; native tests prove
  rotation/compression while a reader remains open.
- [Effective logging owner](pkg/config/logging.go) wires validated file/queue
  limits and instance/generation context. Explicitly selected W12 sinks are
  rejected, not ignored. Listener transitions use typed events without raw
  upstream error strings. Linux console/journal-only presentation remains;
  `--log-file` migrates to private bounded JSON-lines and initialization/flush
  failures are explicit. See [operator migration and limits](LOGGING.md).
- [Event tests](pkg/logging/event_test.go), [queue/deadline/loss/drain tests](pkg/logging/dispatcher_test.go),
  [file/restart/family tests](pkg/logging/file_test.go),
  [native reader/ACL gates](pkg/logging/platform_windows_test.go), and
  [configuration integration](pkg/config/logging_test.go) pass repeated offline
  Linux races and three shuffled native Windows repetitions without W11 test
  exclusions. Full offline Linux package/command short suites, command builds,
  full vet, Windows command cross-builds and affected Windows vet pass.
- Broader native platform qualification exposed the unchanged W02 process-wide
  handle-count fixture growing by six handles under seed 1791401549819427200.
  The same failure is reproduced on archived unchanged commit `89c0e30`.
  No threshold/exclusion or unrelated test fix was applied; the broader suite
  passes three repetitions under its previously passing seed
  1791401091767066200. W11-specific private-file/reader/rotation/recovery gates
  remain unexcluded and passing.

Normal Windows proxy/SCM bootstrap, Event Log/syslog, installation, control/log
querying and live AD qualification remain later-phase gates. Native
Windows 10.0.17763 amd64 portability is not W17 production certification.
No AD credential experiments or host policy changes were used.

### W12 - Add Event Log and direct syslog

**Scope:** implement the registered Windows event provider and direct RFC
5424/6587 TCP sender with TLS option, domain-derived default destination,
reconnect, bounded queues, and explicit health/loss reporting.

**Checkpoints:** provider resource registration helper; mock collector framing
and transport tests; native Event Log integration and source metadata for W15.

**Exit gate:** event IDs/severity round-trip correctly; syslog defaults to
`syslog.<primary-ad-dns-domain>:514`, explicit overrides work, TLS never downgrades,
and collector failures preserve a working local diagnostic channel.
Use controlled registration/cleanup in tests, not production host changes.
**Non-goals:** UDP fallback or querying syslog collector history.

**Implementation/evidence (W12 complete):**

- `pkg/logging` now owns independently selectable Event Log and TCP/TLS
  syslog sinks under W11's bounded workers, queues, priority admission, deadlines,
  backoff, loss accounting and drain. `EffectiveLogging.NewLogger` wires
  effective selections and bounds, requires a local Event Log/file channel,
  rejects invalid overrides, and closes opened owners on construction failure.
  Linux console/journal presentation and opt-in Windows runtime gates are
  unchanged.
- The classic registered `adbind` Application source has IDs 1000-1003 and
  one shared JSON insertion string. Native Error/Warning/Information mapping
  preserves all eight exact severities in JSON. The explicit elevated
  install/remove helpers reject unowned registrations, validate data-only
  message resources, support idempotent owned updates and report rollback
  errors. Initialization requires valid registration; event writes never
  install it. Failed native handles retire and reopen on subsequent attempts.
  Source metadata exposes effective capacity/retention/overwrite policy without
  modifying the shared Application channel.
- Event Log JSON is capped at 24 KiB, conservatively accounting for UTF-16 and
  the native 61,440-byte event limit. Common schema/redaction/truncation metadata
  is shared; other sinks retain their 64 KiB event budget. Pure-Go reproducible
  COFF message objects for amd64/arm64/386 link into Windows binaries without
  an SDK dependency. `make resources` checks them; `make check` includes that
  gate and the internal generator tests.
- Syslog uses daemon facility, RFC 5424 UTC timestamps with no more than six
  fractional digits, stable event MSGID, UTF-8 BOM/versioned JSON, and RFC 6587
  encoded-byte framing. JSON preserves nanosecond timestamps. The complete
  message (excluding the octet prefix) stays within 64 KiB. Primary-domain
  defaults are TCP/514 and explicitly selected TLS/6514; explicit bounded
  unicast destinations override them. There is no UDP/broadcast/downgrade.
- One lazy persistent socket per sink uses a single two-second maximum budget
  for resolution/connect/handshake/write, honors shorter deadlines and early
  cancellation, retires failed/short streams, and reconnects for queued events
  through bounded backoff. TLS requires destination identity verification,
  host/Windows LocalMachine trust plus optional CA additions, TLS 1.2+, and no
  renegotiation. Optional mTLS loads bounded private key input and rejects
  mismatched, expired, future, CA or inappropriate-EKU client identities.
- Plain TCP emits an explicit confidentiality/authenticity warning. Health
  exposes destination/transport/plaintext/connected state. Safe runtime failure
  notices fan out to another healthy local sink through its existing bounded
  priority queue, excluding the failed sink, and retain the bounded emergency
  channel. Failed records are not replayed; recovery reports loss before
  normal events. TCP write completion is not a collector acknowledgement:
  delivery is best-effort, with no spool or remote history API.
- Three shuffled Linux race repetitions pass for logging/config/netutil/
  ldapcert/ldaptransport/proxylisteners/ldapproxy, both daemon commands and
  internal helpers. Full offline short regression, Linux command builds,
  complete vet and reproducible-resource verification pass. Windows amd64
  command builds/complete vet and arm64/386 daemon command links pass.
- Native Windows 10.0.17763 amd64 logging and configured syslog/mTLS suites
  pass three shuffled repetitions, including collector refusal/local-file
  diagnostics/recovery ordering, hostname/CA refusal, blocked handshake/write,
  early cancellation, short-write retirement and fixed write budget. With
  explicit user consent and an elevated terminal, three shuffled native
  repetitions pass temporary-source installation/idempotence/unowned refusal,
  resource loading, native ReportEvent/ReadEventLog ID/severity/metadata/size
  round-trip and unchanged channel retention. All temporary sources are
  removed, with absence independently checked. Synthetic Application entries
  remain as disclosed; production `adbind` registration and log policy were
  not changed.
- Re-evaluation corrected repeated normalization in the PID loop, malformed
  DNS-label admission, RFC 5424 fractional precision, private-input close
  errors, deadline/cancellation error classification, and collector fixtures
  that closed before consuming frames or lacked private Windows key
  directories. Added direct default-budget, short-write, cancellation and
  invalid-client-identity regressions; no remaining W12 exit-gate findings.

SCM/runtime bootstrap, transactional production registration/install and
`adctl service log` remain W13-W16 gates. This portability qualification is
not W17 Windows/AD production certification; no live AD/password experiments,
production collector use or trust/policy changes were performed.

### W13 - Add SCM lifecycle and a local control channel

**Scope:** implement SCM run/start/stop/checkpoints and ACL-protected named-pipe
status/control, sharing foreground lifecycle ownership. Separate SCM process
state from endpoint/DC/logging readiness; protect mutation operations.

**Checkpoints:** control schema and authorization; SCM adapter; native temporary
service tests for stop, recovery, duplicate instances, and drain timeout.

**Exit gate:** authenticated local status reports effective generation, listeners,
retry schedule, DC health and sinks; unauthorized mutations fail. Native tests
show bounded start/stop and no false readiness when every listener fails.
**Non-goals:** production installation or weakening ACLs to make tests pass.

**Implementation/evidence (W13 complete):**

- `pkg/windowsservice` supplies `RunForeground` and `RunSCM` over the same
  factory/engine owner. Private Windows state locking and the named-pipe owner
  precede engine preparation; name collisions and cross-process state collisions
  reject startup. Factories receive the full process lifetime context, not a
  startup context canceled immediately after initialization. Start and shutdown
  budgets default to 10 seconds, bounded to 1 ms-30 seconds. Context cancellation,
  Ctrl+C, authenticated pipe stop and SCM Stop/Shutdown converge on one drain.
- The SCM adapter validates actual service context, reports start/stop pending
  with wait hints and advancing checkpoints, accepts stop/shutdown while running,
  answers interrogate, and reports lifecycle/drain failures through nonzero
  service-specific exit status. Running means local ownership/supervision is
  initialized, not that listeners/DCs/logging are ready. It does not configure
  production SCM recovery/account settings; that is W14's transaction.
- `NewProxyEngine` transfers prepared W03 proxy, W12 logger and protected domain
  owners into this lifecycle, with generation-aware listener/retry, domain
  role-health and sink snapshots. Close cancels/drains proxy work, then domains
  and logging. It owns only one close worker. An explicit logger option and the
  prepared engine's logger receive safe lifecycle/control diagnostic codes.
  W16 still owns automatic effective-config/keytab/discovery bootstrap.
- Status/control uses the local-only `\\.\pipe\<name>.control.v1` namespace,
  names restricted to `adbind` / bounded `adbind-...` instances. Maintained
  go-winio supplies cancellable overlapped I/O, exclusive first pipe creation
  and remote-client rejection. The protected DACL grants SYSTEM, Administrators
  and the owner full access; at most 16 explicitly supplied canonical reader
  SIDs receive data I/O rights, without named-pipe-instance creation rights.
  Both user and enabled group membership are checked.
- Read operations impersonate the actual pipe client on a locked OS thread
  after reading its request, query its token, and revert before dispatch.
  Reversion failure terminates the locked thread rather than returning an
  impersonated thread to Go's pool. Status allows authorized readers/admins;
  stop requires an enabled administrator token or SYSTEM. An unelevated
  filtered administrator token is not mutation authority. No caller-supplied
  identity or PID grants authorization.
- Client calls require a trusted expected process ID (from SCM or a known
  foreground process) and verify the kernel-reported server PID before sending
  requests. Identification-level client tokens allow authorization without
  granting the service delegation. Versioned four-byte big-endian framing is
  capped at 64 KiB, with strict fields, duplicate-field and trailing-data
  rejection, explicit errors and status identity/schema validation. Supported
  operations are `status` and accepted asynchronous `stop`; reload/log querying
  remain unsupported, not no-op successes.
- Control admission permits at most 16 active clients and one accept owner,
  with a two-second per-connection/call budget, deadlines and cancellation.
  Idle/partial connections cannot spawn unbounded tasks. Status contains
  process state/instance/PID, effective generation, listener state/retry count/
  error code/UTC retry schedule, typed role-health and logging health. Raw
  listener error strings are never exported. DC rows cap at 64 with an explicit
  omitted count; responses exceeding the frame cap fail explicitly.
- Readiness is recomputed from real endpoint states, not a supplied readiness
  string: no bound endpoints is unavailable even under SCM Running; partial
  endpoints, missing healthy required roles or unhealthy/local-missing logging
  are degraded. Ready requires all configured endpoints, healthy required roles
  and healthy sinks including a local channel. Starting/stopping never imply
  readiness.
- Late initialization/uncooperative close has one retained worker/owner, not
  expanding timeout goroutines. Deadlines return explicit errors. The state
  lock is retained until late work relinquishes its resources; a failed drain
  conservatively keeps duplicate protection until process exit. Close cannot
  publish success or permit a second engine to overlap surviving work.
- Windows `--platform-check` now uses this shared lifecycle/control API; explicit
  `--service --platform-check` qualifies it under an already installed SCM
  instance. `--name` selects a distinct foreground/qualification instance.
  Outside SCM, `--service` errors clearly. Foreground never installs anything;
  normal foreground/service proxy bootstrap remains explicitly unsupported
  until W16. Qualification activates no AD, credentials, proxy endpoints or
  configured log sinks.
- Portable tests pass strict authorization/versions/framing/output-shape,
  unavailable/degraded/ready separation, cancellation/start/fatal-engine/drain
  errors, late work ownership and real disabled-proxy/domain/logger ownership.
  Three shuffled Linux race repetitions pass for windowsservice and related
  listener/proxy/config/logging/command packages. Full offline short regression,
  Linux builds/complete vet/resource freshness, Windows amd64 builds/complete
  vet and arm64/386 daemon command links pass.
- Native Windows 10.0.17763 amd64 foreground/control/command tests pass three
  shuffled repetitions, including kernel server identity, duplicate pipe/state
  owners, authenticated read, unelevated mutation denial, pre-cancellation,
  Ctrl+C and released handles. With explicit consent/elevation, three isolated
  SCM repetitions pass native pending checkpoints/wait hints, Running with all
  configured listeners failing, reported retries, duplicate instance refusal,
  actual process-crash recovery to a new PID, authenticated stop, no graceful
  restart, released-state restart and explicit bounded drain timeout.
- Re-evaluation tightened strict response/request shape, duplicate fields,
  client cancellation/close errors, UTC/status bounds, graceful engine-done
  cancellation races and configured diagnostic routing. Initial qualification
  exposed a cleanup race while SCM was still starting and a dependency query
  helper that omits checkpoint/wait-hint fields. Tests now inspect raw
  `QueryServiceStatusEx` and retry cleanup through pending states. Three initial
  leftover services were stopped/deleted by exact verified names with user
  assistance; subsequent test cleanup succeeds and independent registry
  inspection finds no W13 services. No remaining W13 exit-gate findings.

Native test services used explicitly consented LocalSystem solely to execute
private synthetic test binaries; this is not the production identity. W14 must
provision the least-privileged virtual account/service SID, recovery policy and
production paths transactionally. No production services, firewall, CA/AD
policy or credentials were modified. Service-management/log CLI, full bootstrap,
packaging and W17 production certification remain later gates.

### W14 - Provision the service transactionally

**Scope:** implement the installation transaction used by `service enable`:
ownership checks, executable/config placement, service SID, keytab selection and
copy, effective ACL checks, certificate/provider provisioning, optional scoped
firewall rules, SCM settings, live identity validation, and rollback.

**Checkpoints:** transaction/rollback with fault injection; secure Windows paths,
reparse-point defense and service-identity access; native install/update/re-enable.
Expose the minimally complete enable command with risk acknowledgments here.

**Exit gate:** gate 8 passes, including failures after every mutation, unchanged
source credentials, unrelated-service refusal, repeated enable, and verification
under the real service identity. Test TGT/protected LDAP provisioning in an
isolated lab within the 30-second budget. Incomplete rollback is reported.
**Non-goals:** implicit AD join/reset, arbitrary ACL repair, secrets in arguments.

**Implementation and qualification:** complete for the W14 provisioning gate.
[Installer](pkg/windowsinstall) provides bounded immutable input snapshots,
principal/risk admission, a protected installer mutex, manifest/digest ownership,
same-volume secured publication, retained/generated LDAP identity, provider/SCM/
recovery provisioning and independent reverse rollback. The minimal
[`service enable`](cmd/adctl/commands_windows.go) emits schema-versioned JSON and
supports explicit sources, instance name, principal, risk acknowledgments,
dry-run, timeout, readiness and optional scoped firewall rules. An existing
installation's opted-in rules stay owned and are reconciled on re-enable.
Obsolete copied TLS inputs are removed transactionally. Native SCM creation
retains the service handle before subsequent configuration, so partial failure
belongs to the transaction rather than a helper's unreported cleanup.

[Managed ACLs](pkg/windowsplatform/managed_windows.go) use SYSTEM/Administrators
full control and an exact virtual-service SID: immutable inputs are read/execute,
state/log directories writable. Ancestor handles prevent rename/reparse swaps;
files are opened relative to protected parents, require a single link and a
protected exact DACL, and are never silently ACL-repaired.
[Managed admission](pkg/windowsinstall/identity_windows.go) checks the actual
process user, generation, all owned input digests and denied individual
write/append/delete/ACL/owner rights. Config parsing consumes the verified bytes,
not a second pathname read.

[Installed factory](pkg/windowsservice/installed.go) activates real supervised
DNS/Kerberos/LDAP proxies, configured trust/sinks and a live protected domain.
First enable/re-enable verifies TGT and protected LDAP as the virtual account
inside the apply deadline (default/max 30 seconds), then removes first-enable
verification from the persistent SCM command. Ordinary subsequent starts may
run degraded during a DC outage. `--require-ready` additionally requires listener,
DC-role and logging readiness. Global legacy diagnostics stay attached until
proxy/domain work closes, even if the caller's shutdown deadline expires.
General foreground/reload integration and the remaining CLI are not enabled here.

Native qualification used an explicitly approved read-only lab keytab copy and
isolated `adbind-w14-*` virtual-account services on Windows 10 amd64 build 17763:

- Initial enable and repeat enable acquired a machine TGT, completed protected
  GSS-sealed LDAP and returned authenticated PID/SID/generation status. Healthy
  initial enable explicitly requires `ready` within 30 seconds. A separate held
  LDAP-port fixture succeeds as responsive/verified/degraded by default, while
  `--require-ready` reaches its 5-second deadline and restores the prior installed
  state. Source credential bytes remained unchanged.
  Repeat enable also uses the installed managed configuration, re-reading TLS
  keys through the managed service-SID policy without granting the installer user
  extra final-file access.
- Ordinary-user restricted-token reads and individual write/append/delete/
  ACL/owner probes fail for executable/config/keytab/TLS key and parents; the
  actual service reads all owned inputs and cannot replace them. Program Files
  paths exercise spaces.
- Dry-run creates no roots and contacts no AD. Wrong principal, corrupt keytab,
  expired caller deadline, unreachable KDC, unowned roots, a hostile directory
  symlink and an unrelated service fail without adoption. The unreachable-KDC
  fixture uses a 5-second apply deadline; observed total including rollback was
  10.93 seconds in the final suite, below the separate bounded apply/rollback budgets.
- All 18 recorded stages passed fresh-install and existing-install injected
  rollback. Update comparisons include every owned file digest, manifest bytes,
  SCM config/running state, recovery settings and provider/channel metadata.
  Both obsolete TLS-input removal stages restore prior state on injection;
  successful update deletes the obsolete inputs.
- Windows executable deletion can briefly return access/sharing failure after
  SCM/process/resource use. File and root rollback retry for at most 5 seconds
  per object within the shared cleanup context, preserving the original error
  on timeout. Native held-file release/deadline tests pass ten repetitions.
  Independent registry/known-folder inspection found no leftover W14 services,
  providers or managed roots.
- Native adapter DNS discovery fixes the Unix resolver-file assumption.
  Bounded active-adapter/server collection, filtering, deduplication, nil/cyclic/
  oversized chains and explicit buffer lifetime are covered natively.
  `domain.Config.FollowDiscovery` opts the installed factory into live topology;
  tests preserve frozen external-generation routing by default.
  Exact readiness qualification exposed stale bootstrap-DNS failure history
  contaminating current DC-role health. Opted-in live domains now use
  `Router.RouteHealth`: only current role-capable routes count, and hostname/IP
  evidence coalesces by latest outcome. Bootstrap/retired failures cannot poison
  readiness, but failed active DCs still degrade it and topology alone establishes
  no healthy state. Legacy `ServiceHealth`/Linux aggregation is unchanged.
  Focused shuffled race tests and live native role evidence verify this boundary.
- Scoped firewall plans reject unrestricted clients and collisions. Native
  detached COM object construction/read-only collection lookup passed three
  repetitions, including native subnet-mask normalization and exception-wrapped
  not-found HRESULTs. **No firewall rule was published or mutated:** permission
  expressly prohibited host firewall changes. Native publication/removal and
  rollback need an authorized W17 release fixture; this is not recorded as a pass.
- Windows enable flag/JSON/failure tests passed three native repetitions.
  Installed logging uses the lifecycle's process-instance ID and the verified
  installation generation, rather than an unrelated instance or generation zero.
  Lifecycle/file-event identity tests exercise the exact metadata wiring.
  Portable fault injection/snapshot/principal/risk/certificate/serialization
  tests, focused shuffled races, full offline short regressions, resource checks,
  Linux build/vet and Windows-target vet pass. Full `make check` passes with
  `GOFLAGS=-p=1`, including both fixed-seed race runs and random shuffled races.
  The concurrent run hit existing DNS-port, work-shutdown and proxy-port fixture
  timing failures; the same failing seed passes with serialized packages.
  Cross-target amd64/arm64/386 links remain portability checks, not
  OS/architecture certification. The final expanded native suite passed in
  148.24 seconds; all temporary lab-keytab copies and the native staging files
  were removed.

No AD credential, production service, host CA or firewall policy was changed.
The native host is not one of the W17 release targets; reboot/autostart,
target-OS matrix, firewall publication and fault soak remain release gates.
W15 service/log commands and W16 general integration/packaging remain pending.

### W15 - Complete service commands and log inspection

**Execution handoff (done):** W14 prerequisite `8f3b6a1`. Implementation, native
qualification and final repeated Linux validation are complete.
No target-OS release-certification claim is made.

- Owned `disable/show/restart/status/log` are wired alongside enable, with common
  instance selection and JSON flags. Inspection uses query-only SCM access;
  mutations require elevation and the same protected installer mutex. Roots,
  manifest/file digests, SID/account/command, keytab AES metadata, exact immutable
  and writable ACL policies and provider resources are verified before use.
  Show includes non-secret effective configuration, resource limits, upstream
  protection, startup/recovery policy and host Event Log capacity/overwrite policy.
- Disable stops the process and changes only startup type using the precise
  native API. Configuration, credentials, certificates, logs, provider, recovery
  and AD account remain. Restart never enables a disabled service implicitly,
  waits for actual process exit, and checks authenticated PID/SID/generation
  responsiveness. `--require-ready` distinguishes responsive degraded operation
  from healthy listeners/DC roles/logging. Deadlines are shared across operations;
  failures are explicit, not success-shaped output.
- Status JSON is schema version 1, with SCM state, readiness, active generation,
  listener retry details, DC roles, usable-keytab summary, real aggregate LDAP
  read/cache/authentication/credential-cache counters and logging health.
  Status exit 0 is ready, 2 is inspected non-ready/stopped/not-installed, and 1 is
  inspection failure. Non-service/Linux command failures retain their prior exit 1.
  Credential fields are structurally excluded from shown configuration.
- Common local-history queries validate relative/RFC3339 ranges, severity names/
  numbers/ranges, component/event ID and message regexp before inspection. Filters
  precede the bounded tail, and output is oldest-to-newest source-record order
  rather than clock sorting. UTC JSON, quoted short messages, no-pager, clean
  Ctrl+C, explicit empty/error distinction and collector-history limitations
  are documented. Auto selects one configured local source, never sink merging.
- File history includes retained gzip and timestamped/ordinary active members.
  Follow preserves separate byte-identical events and suppresses proven
  rotation/compression/restart replay, using bounded cursor metadata and streaming
  reads. Windows reader traversal is anchored relative to validated directory
  handles, rejecting file/ancestor reparse points and multiple links while sharing
  read/write/delete with the actual writer. Readers never repair ACLs or own the
  writer lock. Exact payload/cursor/member/handle limits are in `LOGGING.md`.
- Native Event Log history and strict bookmark follow pin one OS thread.
  Pull subscription obeys initially-signaled bootstrap, signal/drain/reset/wait;
  native errors remain precise and are mapped to cancellation only when warranted.
  The decisive fixture independently queried newly appended native record IDs,
  verified matching delivery/excluded records, and clean caller cancellation.
  Missing-bookmark gaps are exercised with a deterministic native strict-subscribe
  fixture, without clearing or changing the shared Application channel.
- Native full service command sequence passed in 24.08 seconds, including
  unrelated-service refusal, ready/degraded deadlines and verified unchanged
  keytab/configuration/certificate/manifest digests after disable. Native CLI
  flags/schema/exit tests passed three repetitions. The final elevated full local
  log suite passed three repetitions, including Event Log/file filter parity,
  actual bookmark delivery/cancellation/gaps, gzip history, rotation/restart,
  identical-event/out-of-order-time handling, writer sharing and hardlink/ancestor
  reparse refusal. Existing-overwrite-gap observation was explicitly skipped
  because the shared channel still begins at record 1; this is not recorded as
  an overwrite-policy pass. W17 still owns real retention/clear release scenarios.
- Portable repeated shuffled races, complete serialized Linux `make check`,
  final full Windows-target vet, and amd64/arm64/386 command cross-builds pass.
  The final complete serialized Linux repeat also passed. Temporary protected
  lab-keytab copies, scoped services/providers/managed roots, staging assets and
  compiled qualifier binaries were removed. The original lab keytab is unchanged
  and remains mode 0600. No production service, AD state, firewall or host CA change.

W16 integration/packaging is next; W17 OS matrix/reboot/soak and real host-policy
release qualification remain unpassed. The native Windows 10 build 17763 fixture
provides portability evidence only.

**Scope:** wire enable/disable/show/restart/status/log to the installed service
and local log sources. Implement documented exit codes, JSON schema,
`--require-ready`, timeouts, filters, tail/follow, and compressed archive reading.

**Checkpoints:** lifecycle/status CLI tests; pure filtering/time/priority tests;
Event Log bookmarks and rotation-safe file follow integration.

**Exit gate:** native Windows command sequences satisfy sections 7 and 9 gate 10.
Filters apply before the line limit, rotation does not duplicate events, errors
are distinguishable from an empty result, and syslog-only history limitations
are explained. Confirm no destructive credential cleanup on disable.
**Non-goals:** a full journalctl clone or a remote management server.

### W16 - Integrate, package, and document the feature

**Implementation boundary:** normal Windows foreground execution and immutable
managed SCM execution share the proxy generation factory, listener supervisor,
protected LDAP backend, logging, status and lifecycle. Foreground private-file
sources are polled for validated credential/trust/LDAP-policy replacement.
Managed installation inputs remain immutable manifest resources and must be
changed through transactional `service enable`; directly editing them is not
a supported reload API. Installation generation and policy revision are distinct.
Old LDAP sessions are explicitly disconnected/cancelled on publication; no
credential authority or cache is transferred between policy generations.
Listener/logging/domain/limit changes remain restart-only.

**Scope:** connect all feature paths to effective config/status, add Windows CI
and release artifacts alongside Linux, and update operator/configuration/logging
documentation. Include generated provider resources and everything required by
a clean installation; do not depend on a developer machine's files.

**Checkpoints:** end-to-end mock-DC suite for combined behavior; native CI and
packaging checks; install/run examples and migration/rollback documentation.
Document exactly which controls require elevation, restart, or risk acknowledgment.

**Exit gate:** focused tests plus repository-wide build/test/vet/race/shuffle
checks pass on supported runners; Linux `make check` remains intact. Windows
artifacts install in a clean test environment, report versions, and include no
credentials, test certificates/private keys, or local configuration.
**Non-goals:** declaring all Windows versions supported from one CI runner.

#### W16 implementation and qualification handoff

- Both actual Windows execution modes share a proxy-only generation factory;
  no synthetic winbind handler or Unix host-infrastructure path is activated.
  Foreground resolves usable AES machine identity, private input ACLs, bounded
  host/enterprise/additive trust and the configured logging before listeners.
  Normal execution retains independently retrying DNS/Kerberos/LDAP endpoints.
  Standalone logging includes console output without provider installation.
- The shared reconciler now explicitly owns proxy candidates as well as its
  unchanged Linux handler candidates. Generation publication cancels/disconnects
  old LDAP connections, waits for their asynchronous operation cleanup and
  disposes authorization/cache/domain resources after borrowed work drains.
  Cached-query password-upgrade loser cleanup is explicitly borrowed until its
  release completes; retirement closes cache admission but retains the domain
  owner for uncooperative cleanup, instead of returning success-shaped disposal.
  Failed/unverified/input-changing/restart-only replacements preserve active
  ownership; at most two borrowed retired generations are allowed.
- Foreground's two-second source polling holds private anchored config,
  credential and configured trust/TLS input handles during fingerprinting.
  Ancestor reparse points and hard links are refused. Risk acknowledgments
  apply on every load, so reload cannot silently turn on auth racing or password
  caching. Listener identity and logging TLS content changes are restart-only
  even when pathnames do not change. Managed updates remain manifest-validated
  transactions through `service enable`, not direct config/keytab editing.
- Live status exposes bounded effective authentication/query/security policies,
  actual backend counters, installation generation, policy revision,
  preparation/rejection state and retired counts. Structured event generation
  updates atomically at foreground commit without relabeling queued events.
- Native Windows 2022/2025 CI is wired alongside Linux. It runs real common
  build/test/vet/race/shuffle and clean extraction/version/resource/package
  checks, not cross-builds disguised as native tests. Supported-host qualification
  subsequently passed in the W17 prerequisite checkpoint recorded below.
- `make release-windows` builds both commands with the same requested version
  and embedded Event Log resources. The deterministic amd64 ZIP uses a strict
  public-input/artifact whitelist, manifest, hashes and per-command SBOMs.
  Required public examples and linked operator/security documentation are
  present; local configs, credentials, TLS keys/certificates, test programs and
  extra staging files are rejected. Linux artifacts/release behavior remain.
- Combined real mock-DC LDAP tests cover verified TLS before every operation,
  positive/negative/faulty racing, conflicting-verdict credential invalidation,
  replication convergence, 100 repeated scoped queries/password confirmations,
  verifier-only outage restrictions and explicit retirement. Admission remains
  bounded; no machine fallback rights or persistent credentials are introduced.
- Native common-suite qualification exposed actual Windows constructor/DNS
  integration and test lifecycle/portability issues. Fixes retain strict ACL
  checks and Linux behavior: platform DNS discovery is reused by public lookup
  planning; silent logger construction respects explicit dispatcher bounds;
  named-pipe close never waits while holding its active-connection lock;
  bbolt fixtures close before Windows TempDir removal. TCP/UDP transport tests
  synchronize actual endpoint readiness and use a common available port.
  Kerberos cancellation tests use a genuine UDP-too-big/TCP path instead of
  relying on a closed-port ICMP response. Deadline measurement includes context
  creation rather than starting after its budget has begun.

**Recorded passing implementation evidence:**

- Full serialized Linux `make check` passed after integration; targeted affected
  suites passed race/shuffle repeated runs. Full Windows-targeted vet and
  production cross-builds for amd64/arm64/386 passed.
- A complete native offline run of `./pkg/... ./cmd/... ./internal/...`
  test binaries passed on the approved Windows 10.0.17763 amd64 lab.
  Tests requiring live consent/elevation were explicitly skipped in that run,
  not counted as live qualification.
- Complete native race/shuffle suites executed three repetitions; all but the
  two original process-wide handle-baseline assertions passed. Chain verification
  was requalified with ten native race/shuffle repetitions after exercising both
  native success/failure paths and collecting setup garbage before its baseline:
  every measured 50-cycle before/after handle pair was equal. Final source/
  reload/lifecycle suites passed ten native race/shuffle repetitions.
- Clean extracted `v0.0.0-w16` package manifest/resources/SBOMs, both native
  `--version` outputs and deterministic regeneration passed repeated tests.
  Isolated clean service enable/show/restart/Event Log/file queries/disable
  passed twice (12.94s and 13.41s), including real virtual-account TGT and
  protected LDAP validation and preservation of managed credentials on disable.
- Packaged normal foreground passed conflict/retry, five endpoint recovery,
  unbound local/protected outgoing LDAP traffic, query-cache counters,
  restart-only rejection, positively validated policy publication, old-session
  disconnection and Ctrl+C. Elevated and unelevated runs took 8.58s/8.57s;
  native drain was 14.98ms/15.62ms. Separate provisioning/admin and foreground
  accounts require separately scoped fixture input ACLs; neither production
  ACL validation nor installed service ACLs were weakened.
- Final held-input/restart-content-classified package/foreground requalification
  passed (8.61s, 10.79ms drain), and final cached-query retirement ownership
  passed complete native LDAP race/shuffle suites three repetitions. Exact W16
  service/provider/managed roots, temporary credential copy and native staging
  were removed; the original repository keytab remains unchanged and mode 0600.

**Historical W16 handoff blocker, resolved by supported hosted execution:** the rebuilt native race-instrumented
`windowsplatform.test.exe` disappeared from its task-owned staging path twice,
including after a verified copy; launch first reported missing-file, then access
denied, then the file was absent again. A runnable peer retained the expected
private ACL. Manually elevated read-only Defender/CodeIntegrity/AppLocker and
existing object-audit queries provided no explanation (visibility/audit coverage
is incomplete). No exclusion, renamed/rebuilt evasion, protection setting change,
quarantine restore or host audit reconfiguration was attempted. Its revised
private-state test retains the original +2 handle threshold, warms setup GC and
additionally proves closed directory handles permit rename. That revised native
race test subsequently passed on both independently approved Server 2022/2025
CI hosts, without protection changes or threshold relaxation. The old lab's
unexplained removal remains unexplained, but no longer blocks W16's offline gate.

Session evidence is retained outside the repository under the W16-named files:
Linux checks, initial/final native suites, race failures and requalification,
clean package/install/foreground logs, read-only host diagnostics and exact
reproduction scripts. No native-lab trace/keytab enters the release package or
git. The lab OS remains portability evidence, not Windows 11/Server 2022/2025
certification; the W17 live OS/reboot/soak/lockout/retention/firewall release
qualification remains an explicit future gate.

### W17 - Qualify and authorize release

#### Supported-runner prerequisite checkpoint

The first authorized hosted run, [38164125397](https://github.com/otuschhoff/adbind/actions/runs/38164125397),
executed the committed W16 implementation on Ubuntu and native Windows Server
2022/2025. Both Windows clean-package, common-test and vet steps passed.
The full run failed and is not qualifying evidence:

- Ubuntu's socket diagnostic test captured stdout, but the runner selected
  journal-only logging. The test now binds a private structured file logger and
  drains it before checking that sensitive response bytes are omitted.
- Server 2022's protected wire Bind completed successfully in 281.203ms, above
  the test's 250ms threshold measured before TLS handshakes. The wire test now
  measures from the successful mock DC's protected password request, preserving
  the 250ms positive-decision bound and the separate core race timing test.
- Server 2025's 1101-record full-refresh removal exceeded the 120-second package
  budget while synchronously flushing one durable transaction per deletion.
  Removal now commits bounded batches of at most 128 records and their indexes,
  retaining durable sync, query invalidation and failure-before-checkpoint
  semantics. Tests assert batch rollback and complete multi-page removal.

These are prerequisite corrections, not W17 live qualification. Supported-host
full race/shuffle reruns are required before changing the W16 ledger; actual AD,
Windows 11, reboot, two-hour soak and 100 service restart gates still require
designated environments and explicit phase-specific consent.

The corrected local serialized Linux `make check` passed. The second hosted
run, [38166265755](https://github.com/otuschhoff/adbind/actions/runs/38166265755),
passed Ubuntu build/test/vet and both fixed race seeds, then exposed a separate
random-shuffle fixture collision: UDP port-zero allocation selected a port
already occupied in TCP's independent ephemeral pool. Shared resolver tests now
retry only paired TCP-listen fixture failures, with diagnostics and a 32-attempt
bound; production fixed-port failure behavior and both-transport checks are
unchanged. The exact failing seed passed 30 native Linux race repetitions.

Both native Windows jobs in run 38166265755 completed every fixed/random
race/shuffle pass, including the revised private-state ownership/handle test.
Run [38167536996](https://github.com/otuschhoff/adbind/actions/runs/38167536996)
also passed Server 2022 and the complete Ubuntu `make check`, but exposed two
further gates:

- Server 2025's combined credential-cache test assumed the negative DC's TLS
  connection finished before the positive DC's 30ms delay. When cancellation
  prevented an actual negative verdict, caching the live success was correct.
  The fixture now fences the positive response on receipt of the protected
  negative verdict, explicitly exercising the conflicting-vote cache rule.
  The final fixture passed 15 local race repetitions.
- The reachable vulnerability gate reported newly published Go standard-library
  and `x/net` advisories. Build/module/release/CI now consistently select Go
  1.26.9 and `x/net` 0.60.0, with the dependency graph's required `x/crypto`
  0.57.0, `x/sys` 0.48.0 and `x/term` 0.46.0. The module's minimum language
  version remains 1.26.0. The patched local `make security` reports zero
  reachable vulnerabilities; an uncalled module advisory is not a reachable
  pass failure.

The patched local full Linux gate passed. Hosted run
[38168893300](https://github.com/otuschhoff/adbind/actions/runs/38168893300)
exposed a paging fixture that read its release counter immediately after the
client received the response, before the asynchronous search worker's deferred
lease cleanup. Paging tests now wait up to the existing one-second cleanup
budget and still assert exactly one release, no reborrow and no switched DC.
The exact failing seed passed 100 focused race repetitions. Response delivery
still does not block on cleanup.

The subsequent documentation-commit run
[38171373476](https://github.com/otuschhoff/adbind/actions/runs/38171373476)
exposed the equivalent UDP/TCP ephemeral-port collision in the Kerberos shutdown
fixture. That fixture now uses the same bounded 32-attempt, logged TCP-listen
retry as the DNS fixture; other errors fail immediately. Production bind failure
behavior remains unchanged. The complete Kerberos package passed 50 race
repetitions with the exact failing seed `1789043125432650147`.

Run [38178608822](https://github.com/otuschhoff/adbind/actions/runs/38178608822)
passed Ubuntu and Server 2025, but Server 2022 selected TCP ephemeral ports
60242-60319 unavailable to UDP (Winsock access-denied). Sequential TCP port-zero
retries did not escape the transport-specific exclusion range. Shared DNS/KDC
paired-port fixtures now reserve both transports at randomized explicit loopback
ports, retaining both sockets until ownership is deliberately transferred.
Allocation has 64 logged attempts and fails explicitly on exhaustion; no host
port exclusions or production listener behavior are changed. Endpoint, malformed
DNS response, paired-bind cleanup and Kerberos UDP-to-TCP fixtures reuse this
helper. DNS, Kerberos and helper suites passed 30 race/shuffle repetitions locally.

**Verified prerequisite completion:** final source `bc890e9` passed all jobs in
[38170089872](https://github.com/otuschhoff/adbind/actions/runs/38170089872)
with Go 1.26.9. Ubuntu's full build/test/vet/two fixed-seed race passes (two
repetitions each)/random race pass (three repetitions) and reachable vulnerability
gate passed in 8m46s. Native Server 2022 passed in 13m14s and Server 2025 in
17m29s, including production builds/resources, clean package/SBOM/version/
reproducibility checks, common tests/vet and every repeated race/shuffle pass.
The private-state 50-cycle test retained its +2 handle threshold and closed-root
rename checks. No live/elevated fixture skips are counted as passing live tests.
Full patched local serialized Linux `make check`, affected Windows vet, and
`make security` also passed. Sanitized logs and run metadata are retained in the
session evidence directory, not packaged credentials or AD traces.

Re-evaluation: W16's supported offline/native execution blocker is resolved;
its previous isolated clean-install/foreground evidence remains scoped to that
approved lab. W17 release authorization is **not complete**. No Windows 11
target, dedicated AD mutation/lockout/replication fixtures, target-host reboot
permission, two-hour combined-fault soak, 100 restart cycles or authorized
firewall publication/rollback environment was supplied for this checkpoint.
These actual tests, applicable service-identity trust/retention checks and their
measured section 9 evidence must be executed on designated consenting hosts
before release. Hosted mock/offline success cannot substitute for them.

#### Limited consenting-lab follow-up

The user supplied only `labd1-node01` and authorized isolated `adbind-w17-*`
instances, protected temporary keytab copies and read-only AD checks, with manual
elevation and no reboot, AD-account/password/policy changes, firewall changes or
protection-setting changes. The host reports Windows 10.0.17763; this is **not**
the required Windows 11/Server 2022/2025 live certification matrix.

Existing native clean-package and foreground fixtures now accept only the
explicit `adbind-w16-` or `adbind-w17-` qualification prefixes (default unchanged).
The credential must be `lab.keytab` directly inside a matching isolated staging
directory; no production service-name/path override is introduced. The patched
Go 1.26.9 `v0.0.0-w17` package was built with both SBOMs, manifest, resources and
matching executable versions, then extracted into the private isolated stage.

- Unelevated actual foreground qualification passed three repetitions in
  8.58s/8.58s/8.52s. Verified GSS-sealed read-only AD queries, unbound loopback
  LDAP, exact-query hits, independent endpoint recovery, duplicate ownership
  refusal, rejected restart-only reload, positively verified policy publication,
  old-session retirement and Ctrl+C all passed. Native shutdown measured
  10.7205ms/17.0771ms/11.0706ms.
- Manually elevated clean service qualification passed three repetitions in
  9.36s/9.29s/9.44s: service-SID credential verification/readiness, effective
  managed/live status, restart, Event Log/file queries and disable preserving
  protected managed inputs. Each fixture cleaned its exact service/provider/
  managed roots; no production service or firewall was modified.
- Cleanup confirmed no isolated service/provider/managed roots. The temporary
  credential's elevated-account ACL correctly denied SSH deletion; manual
  elevated cleanup removed it, the exact staging directory and bootstrap.
  Independent SSH checks confirmed both staging/bootstrap absent. Local compiled
  fixtures were removed; original ignored source keytab remains mode 0600.

Session-only `w17-lab-*` logs/scripts retain the commands and measured evidence.
Affected native fixtures compiled and passed Windows vet. This checkpoint
qualifies the patched package on the supplied lab and preserves strict input
ACLs; it does not complete W17. Unsupported host OS, missing dedicated-account
mutation/lockout/replication fixtures, reboots, two-hour soak, 100 restart cycles
and firewall publication/rollback remain unexecuted and block release.

**Scope:** execute all section 9 gates on Windows Server 2019/2022/2025 and Windows 11
amd64, including SCM reboot behavior, actual AD trust and sign/seal, replication
lag, dedicated-account lockout tests, offline credentials, and failure soak.

**Checkpoints:** environment/permission confirmation; measured functional gates;
soak/recovery and clean-install/upgrade/rollback; final evidence review.
Run at least a two-hour combined-fault soak and 100 service restart cycles.
Record configured limits, queue/cache peaks, handles/goroutines, settled memory,
and pre/post baselines; investigate monotonic growth instead of calling it
bounded merely because the process survived.

**Exit gate:** every original section 9 criterion (1-15) has a recorded passing result on its
applicable target, with commands, versions, fixtures, measured thresholds, and
sanitized evidence. No missing DC/Windows test may be counted as a pass.
Security/availability tradeoffs and unsupported surfaces are in release notes.
If access or prerequisites are missing, leave the release blocked with the
exact remaining tests; offline implementation may still be handed off.
**Non-goals:** tests against real users or production domain policy, uploading
credentials/traces, or substituting mocked AD behavior for live qualification.

### W18 - Define explicit credential-backend ownership

**Scope:** implement the section 7 selector/validation and minimal credential/
security-context adapter contracts after inspecting current keytab ownership,
LDAP transport, installed/foreground factories and status schemas. Preserve
Linux behavior and default Windows keytab semantics. Native SSPI remains
explicitly unavailable until W19, not a stub that reports success.

**Checkpoints:** schema/effective policy; backend-owned initialization and
generation/cache scope; manifest migration/install validation and non-secret
status; preserved keytab tests and documentation.

**Exit gate:** targeted/full offline gates pass; omitted selector behaves
identically to current installs; incompatible keytab/principal/SSPI fields and
unsupported platforms fail explicitly. Manifest ownership/downgrade checks,
failed backend replacement and cache retirement are tested. No new AD mutation,
native credential acquisition or privilege broadening occurs in this phase.
**Non-goals:** implementing account provisioning or claiming native SSPI works.

#### W18 implementation and verified handoff

- [Backend contracts](pkg/credentialbackend/backend.go) define the explicit
  keytab/SSPI selector, stable unavailable error and non-secret identity scope.
  Omitted selection retains keytab operation; Linux rejects SSPI. Planning
  accepts SSPI only without keytab, principal or simple-bind credentials.
  Explicit empty/null/non-string/unknown selections are rejected.
- [Configuration ownership](pkg/config/credentials.go) is checked before private
  inputs in installed/foreground sources, installation planning, proxy factories,
  domain initialization/start and operation-owned LDAP credential acquisition.
  SSPI cannot invoke keytab selection, acquire native credentials or report
  success. CLI keytab/principal overrides are incompatible, not ignored.
- [Machine credential/context adapters](pkg/krb5/machine.go) preserve existing
  operation-owned keytab services and the existing mutual-authentication,
  confidentiality and bounded LDAP wrapping contract. Existing service/context
  cleanup remains with its caller; no native SSPI handle or parallel proxy engine
  is introduced.
- Windows backend/account changes now require restart/transactional re-enable.
  Same-account keytab replacement and LDAP/trust policy generation replacement
  remain supported. Linux Kerberos reload semantics are unchanged. Both query
  and password-verifier generation scopes include the backend and identity.
  Rejected backend candidates preserve active LDAP sessions and owners; successful
  permitted replacements retain existing retirement/drain behavior.
- New installation manifests add non-secret `credentials.backend` and
  `credentials.principal`. All ownership readers validate support and cross-check
  managed configuration before interpreting credentials. Legacy manifests without
  that object retain keytab behavior; unsupported/mismatched/incomplete ownership
  fails closed. Re-enable requires the owned configuration/keytab/executable
  inputs. Older strict decoders reject the new object rather than downgrade its
  meaning. Use matched controller/daemon versions.
- Effective policy/status reports the backend and existing principal, alongside
  the existing actual-credential-verification/readiness fields. The public Windows
  example, README and deployment guide describe the unavailable SSPI boundary and
  restart/downgrade requirements.

**Verified gates:** focused package race tests; repeated backend/manifest/source/
factory/status/cache-scope/replacement tests; complete serialized `make check`
(build, short tests, vet, both fixed-seed race passes and randomized three-pass
race/shuffle); full Windows amd64 vet; Windows arm64/386 command cross-builds;
`make security` reports zero reachable vulnerabilities; whitespace/format checks.
Native-only manifest decoder coverage is compiled by Windows vet, not claimed
executed on Linux. No new native Windows or live AD qualification was performed.
W17 live release certification remains blocked, and W19-W21 remain pending.
Repeated completeness review found no unresolved W18 implementation findings.

### W19 - Implement and prove native SSPI machine transport

**Scope:** Windows Kerberos SSPI credential/context adapter for the actual
virtual service account; mutually authenticated LDAP SASL over verified TLS
with applicable channel binding and explicit native GSS sealing. Integrate
shared routing, health, generation ownership and status without changing
user-password confirmation or introducing fallback.

**Checkpoints:** owned native credentials/tokens/context cleanup; actual
computer-identity verification; LDAP SASL/framing and protection negotiation;
service bootstrap/reload/retirement and documented foreground restrictions;
native target-OS and consenting read-only AD transport qualification.

**Exit gate:** section 9 gate 16 has recorded native evidence on every target,
including enforced channel binding and sign/seal payload protection, password/
ticket rotation and bounded handle/resource cleanup. Gate 18's backend-switch/
cache-isolation checks pass; full Linux and native Windows regressions remain.
Missing suitable domain-joined hosts or rotation permissions block qualification,
not justify extracting secrets or weakening host policy.
**Non-goals:** host domain join/reset, NTLM/delegation, password export, dedicated
account mutation or automatic conversion of existing keytab installations.

#### W19 gated offline implementation checkpoint

The user explicitly selected offline-testable implementation with SSPI kept
gated, rather than extending earlier lab consent. This checkpoint is **not**
the W19 native exit gate and does not complete W17/W21 release qualification.

- [Native Windows provider](pkg/sspimachine/native_windows.go) acquires the
  explicitly selected Kerberos package, with no password/auth-data or alternate
  credentials. Acquisition is on the same non-impersonating thread whose actual
  process token must equal the requested virtual service SID. Domain-join status,
  native machine role, DNS/flat domain and computer name are checked before
  acquiring a handle. Interactive and LocalSystem callers fail; there is no
  privilege broadening, machine-secret export, NTLM or delegation request.
- Native credential/context handles and native query buffers have explicit
  owners. The provider supports continuation/completion statuses, queries actual
  negotiated package, client/server names, mutual/replay/sequence/integrity/
  confidentiality/delegation flags, context lifetime, effective key length and
  security-buffer sizes.
  It uses native EncryptMessage/DecryptMessage, not exported session keys or a
  substitute cipher. Contexts require 128/256-bit effective keys and bounded
  RFC 4121 CFX records with correct direction/confidentiality, refusing legacy
  DES/RC4 envelopes without exporting secrets or guessing reserved algorithm IDs.
  Native failures retain bounded stage/status diagnostics.
  Partial contexts, failed preparation and disposal errors are handled explicitly.
- [Context state machine](pkg/sspimachine/client.go) accepts only the exact
  pinned `ldap/<dc>@<realm>` target and mutual-only options; it verifies actual
  computer-account identity and refuses user authority, another DC/realm,
  delegation, missing security capabilities, expired contexts and unbounded
  tokens/continuations. Eight context steps and one-MiB tokens/records are hard
  bounds. SASL selects no extra layer only over verified TLS, or actual
  confidentiality for GSS-only LDAP. Signing-only offers cannot satisfy sealing.
  Alternate authorization identities, replay/tamper, sequence exhaustion and
  message-size violations dispose the owner.
- [Channel binding](pkg/sspimachine/bindings.go) builds RFC 5929
  `tls-server-end-point` data in the SEC_CHANNEL_BINDINGS layout from the actual
  completed, hostname-verified TLS connection. It binds the verified leaf DER
  using the certificate signature's SHA-256/384/512 hash (MD5/SHA-1 signatures
  require SHA-256 hashing); unknown signature-hash mappings fail explicitly.
  The binding is passed to every native context-establishment step. TLS is not
  combined with AD SASL sealing, and TLS failure never selects GSS-only/plaintext.
- [Shared transport](pkg/ldaptransport/machine.go) adds bounded general SASL
  continuation while preserving the existing keytab negotiation path. No LDAP
  reader/application operation starts before server-confirmed machine SASL.
  Existing verified StartTLS/LDAPS, endpoint/dial/cancellation constraints,
  proxy framing and bounded sealed-record transport are reused. Connection
  closure releases the native context exactly once; the returned owned raw
  connection also reports native cleanup errors that the LDAP library's void
  Close method cannot return.
- [Protected directory verification](pkg/sspimachine/directory.go) checks the
  pinned DC/root naming context and exactly one enabled computer account within
  the joined domain before exposing the connection/confirmed identity. It
  rejects referrals, another account/domain, malformed or duplicate identity
  attributes, ambiguous results, non-machine UAC, invalid SID/GUID and disabled
  accounts. LDAP attribute matching is case-insensitive. Confirmed account
  SID/GUID join backend/principal in non-secret authority scope; a changed
  directory object retires the previous context instead of transferring authority.
  Legacy keytab identity serialization/scope remains unchanged.
- Public [SSPI construction/dialing](pkg/sspimachine/dial.go) and the existing
  configuration/runtime/install gates still return `ErrUnavailable`. The
  native provider is not reachable through a production runtime flag. This
  checkpoint deliberately does not activate service/bootstrap/cache integration
  before actual-identity qualification, and does not report SSPI readiness.

**Offline evidence:** synthetic provider tests exercise lifecycle, cancellation,
failed acquisition/proof, cleanup-error reporting, expiry and authority retirement.
Protected in-process LDAP peers cover TLS/channel-binding handoff and AES sealed
queries/responses, multistep SASL, failed/tampered/negative binds and directory
identity refusal. These peers use the existing Go cryptographic test primitive,
not native SSPI, and do not count as Windows/AD interoperability evidence.
Windows-only tests cover ABI/buffer/name bounds and an ordinary-process
acquisition refusal; cross-vet compiles them but does not execute them on Linux.

**Verified local gates:** complete serialized `make check` (resources/build,
short suite, vet, both fixed-seed count-two race passes and randomized count-three
race/shuffle); final focused count-ten randomized race passes for the SSPI,
LDAP transport and credential-scope packages; full Windows amd64 vet and
arm64/386 SSPI cross-vet; `make security` with zero reachable vulnerabilities;
formatting and whitespace checks. Later completion review added explicit
uninitialized-owner refusal and modern-record checks, validated by those final
focused/native static gates. No native positive credential acquisition, service
installation, live AD request, account/password/policy mutation or host
configuration change was performed. There are no unresolved findings within the
approved gated/offline checkpoint; the following phase-level blockers remain.

#### W19 isolated SCM qualification harness checkpoint

Following the Server 2019 native/offline user-reported PASS, the user explicitly
authorized a qualification-only harness, upload and manual elevated execution
on `labd1-node01`. Scope is fresh `adbind-w19-*` virtual-account services and
read-only native Kerberos LDAP against `labd1dc01.eu.example.com` and
`labd1-sdc19.eu.example.com`. No production service, AD account/password,
ticket purge, reboot, outage injection or host/firewall/DC-policy change is
authorized by this checkpoint.

The [Windows test-only harness](pkg/sspimachine/qualification_windows_test.go)
uses the private native provider, never a public production bypass. Its SCM
worker verifies that public SSPI construction still fails. Normal package
tests skip live SCM work unless the explicit consent/domain/DC/hash flags are
provided with manual elevation. The controller creates a uniquely owned
manual-start service, hash-verifies its protected read/execute-only executable,
uses separate writable evidence, and verifies the SCM process image and actual
virtual-account SID before retaining any termination capability.

Each DC has 13 required records: three fresh StartTLS, LDAPS and GSS-sealed
contexts, and missing/wrong channel-binding refusals for both TLS variants.
Native context flags, Kerberos package/modern key length, pinned server,
computer principal and protected object SID/GUID must match; authority cannot
transfer across records/DCs. Positive controls precede negative binding tests.
Only typed LDAP invalid-credentials result 49 can count as a peer refusal;
network/local failure cannot. Sealed contexts require at least three native
encrypted writes/reads; task-owned replay/tamper response copies must cause
native cryptographic rejection. No token/session-key/password bytes enter
JSON or diagnostic output.

The [portable campaign tests](pkg/sspimachine/qualification_test.go) cover unsafe
plans, omitted/reordered cases, missing proof/timing, wrong package/target/client,
delegation/weak keys, object replacement, false negative votes, failed native
cleanup, handle growth, expiry, accepted replay/tamper and withheld negatives
after failed controls. The shared LDAP parser preserves its refusal text while
exposing a bounded typed result for unambiguous qualification evidence.

The first native trial reached actual Kerberos machine contexts with 256-bit
keys and verified TLS/native sealing on both DCs, but failed directory proof;
it is not a PASS. The machine-object subtree search now sends the critical,
valueless AD domain-scope control (`1.2.840.113556.1.4.1339`) to constrain it to
the joined naming context without subordinate DNS-partition referrals.
Returned referrals are still refused, never followed or ignored. Portable
wire tests require that exact critical control and escaped account filter.

The trial also recorded cold handle initialization from 115 to a stable 278.
Three positive-only warmup cycles now record initialization separately and
must prove cleanup, identical authority and +16 endpoint settlement relative
to the first cycle before establishing one fixed campaign baseline. A portable
regression rejects continuing growth during calibration. Every campaign case
must finish within ten seconds and every measured native API group within
five; process handles must settle within +16 of the fixed post-warmup worker
baseline, not a moving per-case baseline. These are finite-run measurements,
not an interruptible SSPI API or rotation/soak proof. A cooperative 90-second
campaign deadline, 120-second worker timeout and 150-second controller watchdog
bound this fixture. Only the verified task-owned process handle can be used
for last-resort termination, which fails qualification. Cleanup confirms exact
service deletion and removes the copied executable; protected evidence remains.
Unsafe/incomplete cleanup reports recovery required without deleting unrelated
services, providers, files or processes.

See the [operator commands](DEPLOYMENT_GUIDE.md#consenting-live-sspi-scm-qualification).
Implementation/cross-compilation does not assert a live PASS. Native evidence
for this checkpoint was subsequently collected and reviewed as follows.

**Reviewed Server 2019 native evidence (2026-10-12):** the version-two test bundle
SHA-256 is `7db6e4cbe23609c58462597c9fe6ccfb7a147c478c2fcbaa8eb2b38303eed54b`;
its SSPI executable is
`4392f890c4d932b43446d3a7883b62c82231861d5d3bdd44bbdf8c27f91ae9d1`.
The user manually executed it with the approved scope. Native prechecks,
including process-image/token refusal and campaign/calibration regressions,
passed three repetitions. Full native transcripts were retrieved for review,
not inferred from the earlier user-reported offline PASS.

- The two-DC trial proved actual virtual-account machine authentication and
  256-bit Kerberos context keys on both endpoints; enabled computer-object
  SID/GUID, exact targets and authority remained identical. All positive
  StartTLS, LDAPS and GSS-sealed records passed, including native replay/tamper
  refusal. Warmup cycle endpoints were 278/280/280 handles; campaign peak was
  290 against its fixed 280 baseline, within the +16 limit.
- `labd1dc01` rejected all four missing/wrong channel-binding probes with LDAP
  result 49. `labd1-sdc19`, explicitly designated by the user as a legacy DC,
  accepted all four over StartTLS/LDAPS. The complete two-DC trial correctly
  returned FAIL. This is legacy compatibility evidence, **not** strict TLS
  channel-binding certification; the fixture never altered DC policy or
  removed that criterion.
- At the user's direction, the same executable/criteria then ran only against
  `labd1dc01` as the current DC. Service
  `adbind-w19-7488-1791820151006063100` completed 9 warmup and all 13 strict
  records with PASS in 6.17 seconds. Campaign handles stayed at 280/280;
  maximum case duration was 66.332ms and maximum measured native API group
  3.938ms. All records retained native cleanup success and identical machine
  authority; replay/tamper and the four channel-binding refusals passed.
  The parent independently revalidated case shapes, proof, fixed baseline,
  timings and SCM exit status before returning PASS, confirmed service
  deletion and removed its copied executable.
- Complete logs and JSON remain in protected isolated evidence directories.
  Non-secret transcripts were explicitly copied to Downloads and retrieved.
  The non-elevated SSH account cannot enumerate SCM independently, so cleanup
  verification comes from the elevated controller's checked operations and
  PASS, not an unprivileged service-list claim.

The approved harness/current-DC checkpoint is complete. Full W19 still requires
the other target OSes and the activation/qualification work below; the legacy
DC's accepted channel bindings remain a strict TLS qualification blocker.

**Final offline validation:** complete serialized `make check` passed after
the naming-context correction; final count-ten race/shuffle tests for SSPI,
LDAP transport and credential ownership passed. Full Windows amd64 vet and
changed-package arm64/386 vet passed, as did `make security` with zero reachable
vulnerabilities and whitespace checks. Final review preserved detailed
per-record failure diagnostics and StopPending status during SCM interrogation;
those test-only changes passed the final focused/native static gates and do
not alter the recorded version-two transport criteria or production availability.
The approved checkpoint has no unresolved implementation findings. Missing
phase-level evidence is still a blocker, not a success-shaped fallback.

**Remaining activation/qualification gate:** actual virtual-account execution on
Server 2019/2022/2025 and Windows 11; consenting read-only AD with enforced channel
binding and real native sealed payloads; machine-password/TGT rotation, outage/
secure-channel recovery and attributable diagnostics; keytab-free installation,
real service/bootstrap/generation/cache/status integration and migration, and
handle/resource retirement under load. Native SSPI calls
are synchronous: cancellation is checked before/after acquisition and handshake
calls, but it cannot preempt a stalled Windows API. Actual call latency and safe
bounded shutdown must be measured/resolved before opening the gate; the five-
second cooperative context budget is not claimed as a proven native wall-clock
limit. No existing lab consent authorizes these tests or OS/account/policy changes.
W19 stays blocked until this evidence and activation work are complete.

### W20 - Provision a separate AD account/keytab on Windows

**Scope:** explicit Windows `adctl join` and dedicated-account rotation/recovery
according to section 7. Reuse current keytab and secure publication helpers,
but do not route Windows execution through Linux file/shell assumptions.
Inspect existing join/SPN behavior before selecting protected AD APIs.

**Checkpoints:** pure option validation/host-account exclusion and dry-run;
secure delegated authority input; protected new-account/AES key derivation and
positive validation; journal/compensation/ambiguous-state recovery; coordinated
explicit rotation; CLI/ownership/status and native delegated-lab qualification.

**Exit gate:** gate 17 and account-lifecycle portions of 18 pass with dedicated
disposable accounts and separately authorized mutation/cleanup. Test every
remote/local failure boundary and ensure no host account or unrelated object
changes. No passwords/keys in sinks, arguments or journal; current service-enable
and source-preservation guarantees remain. Full offline/native regressions pass.
**Non-goals:** resetting existing Windows computer credentials, implicit service
installation, automatic account deletion, gMSA support or unsafe secret export.

**Implementation in progress (not an exit-gate claim):** portable pure option/
identity validation, failure-stage coordinator, non-secret recovery metadata,
single-attempt selected-DC protected LDAP prototype, explicit AES256 salt/TGT
derivation and independent GSS-sealed machine LDAP proof; anchored Windows
Administrators/SYSTEM publication, private candidate/prior-generation retention;
Windows dry-run CLI; isolated manually consenting qualification harness. Linux
join and production SSPI availability are unchanged. Production live join remains
fail-closed before authority input or mutation.

The user separately authorized manual elevated qualification on `labd1-node01`
against `labd1dc01.eu.example.com`, only freshly created `ADBW20T01$` and
`ADBW20T02$` in `CN=Computers,DC=eu,DC=example,DC=com`, including explicit
owned-object cleanup, rotation and client-side recovery/failure tests. This does
not authorize unattended AD mutation, existing account takeover, host-account/
production-service changes, policy changes, purges, reboot or server fault injection.
The selected authority path is secure terminal password input over verified TLS,
not ambient user/machine SSPI.

A credential-free, read-only verified-StartTLS rootDSE preflight confirmed the
selected DC/domain and absence of standard assertion control `1.3.6.1.1.12`.
Microsoft's [documented AD controls](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/3c5e87db-4728-4f29-b164-01dd7d7391ea)
likewise do not list that control. The user approved explicit nonzero
`recovery_required` plus administrator cleanup when safe automatic compensation
cannot be proven. The prototype refuses automatic deletion rather than weakening
the unchanged-object boundary to read-then-delete. Remote password writes remain
non-atomic with local publication; GUID addressing prevents DN-name substitution,
but pre-write version reads do not establish a general AD compare-and-swap
transaction and must not be documented as one.

The initial Server 2019/current-DC campaign reached verified-TLS account creation,
password write/KVNO confirmation and explicit AES candidate derivation, but stopped
before publication with `recovery_required`. Native API evidence corrected the
joined NetBIOS/DNS domain distinction; AD initializes the newly disabled object
with KVNO 1. Read-only exact-GUID replication metadata subsequently proved that
the post-password USN advance was solely AD-maintained `lastLogonTimestamp` from
first authentication. The prototype now permits that advance only after positive
candidate authentication and a bounded same-object metadata proof accounting for
the current USN. Any other replicated change, changed identity/KVNO, absent,
duplicate, malformed or non-accounting metadata still fails closed. General
version comparisons and conditional-cleanup requirements are not weakened.
The exact retained-operation resume subsequently passed on Server 2019/current
DC: independent candidate TGT, GSS-sealed directory proof, protected publication
and installer-input compatibility, with unchanged GUID/SID/KVNO and no password
reset, recreation or service action. Native offline prechecks passed three
repetitions; the new metadata/recovery/local-host tests passed ten. This is only
resume evidence, not the full account lifecycle exit gate. Continue the exact
published operation with explicit consent; never rerun creation as recovery.

The manually consenting continuation then passed duplicate refusal, exact-owned
rotation/adoption (increasing selected-DC KVNO without changing GUID/SID),
creation of the second disposable account, client-side publication refusal and
resume without another password write. Native private-input compatibility and
retained prior-generation publication were exercised. Both proven-owned test
objects remain for explicitly acknowledged administrator cleanup; no automatic
deletion was performed. These are isolated Server 2019/current-DC results, not minimum-delegation,
replication-lag or full fault-soak qualification. The operator confirmed the
authority had broader AD administrative privileges, so the minimum-delegation
gate remains unproven.

With separate consent for one temporary `adbind-w20-t01` service and read-only
discovered-domain DC authentication, the provisioned dedicated keytab also passed
under the actual `NT SERVICE\adbind-w20-t01` virtual account. The test verified
ready loopback-only high-port listeners, explicit dedicated-principal selection,
AES source/managed-input compatibility, GSS-sealed LDAP returning the expected
disposable object's GUID/SID, restart/logging and unchanged provisioning source.
Owned temporary service/provider/roots were removed, then credential-free local
inspection confirmed `not-installed`. No production service, firewall, policy,
global trust or host-account changes were authorized or performed.

Elevated native private publication, hardlink rejection and genuine Windows
sharing-failure partial-publication recovery passed ten repetitions with zero
skips. Recovery reconciles a keytab-only publication and an authenticated USN
refresh without stale ownership staging blocking completion. The full serialized
offline `make check` passed again after the recovery changes.

**Gated operator checkpoint:** Windows join now wires explicit validation,
secure interactive authority input and schema-versioned operation outcomes
behind the qualification gate; every production live mode still fails before
input or mutation. Console-only shared input refuses redirected stdin without
consumption, preserves password whitespace, sanitizes errors and clears returned
buffers on completion. No plaintext-line, environment, file or password-argument
fallback is accepted. Local read-only ownership/recovery status distinguishes
interrupted/ambiguous operations, missing/corrupt credentials and proven
superseded generations without claiming AD health, replication or readiness.
Existing record validation for resume/publication is not relaxed to let an
unconfirmed creation journal authorize mutation.

This operator checkpoint passed focused Linux `windowsjoin`, existing `join`
and `adctl` race/shuffle tests ten times, Linux vet, affected Windows
amd64/arm64/386 vet and Windows amd64 binary builds. On Server 2019, the final credential-free
bundle passed sixteen selected native input/status/CLI/publication test
functions ten times each, with zero failures or skips. This includes exact
4096-byte acceptance/4097-byte refusal, no redirected-input consumption, every
production live-mode gate, original publication/recovery regressions, local
nonmutation/locking, ambiguous creation inspection and historical-generation
reconciliation. Manually elevated production-CLI inspection of the retained
fixtures confirmed A's published KVNO 4, B's published KVNO 2 and A's historical
KVNO 2 candidate superseded by published generation 3. Every output explicitly
reported remote/replication `not_checked` and live join `unqualified`. No
authority input, AD access, retained-fixture writes or service operations were
part of this checkpoint qualification.

Still pending: explicit cleanup evidence, broader remote/local
failure and partial-publication recovery qualification, unjoined/cross-domain
host exclusion, production activation/coordinated installation ownership and all
remaining gate 17/account gate 18 requirements. Do not mark W20 complete or enable
production mutation based on offline/mock tests or a limited successful campaign.

### W21 - Qualify and release both credential extensions

**Scope:** package/document qualified SSPI and dedicated-account paths; execute
gates 16-18 and regressions of 1-15 on Windows Server 2019/2022/2025 and Windows 11.
Preserve W17's exact missing/live gate record rather than replace it with mocked
extension evidence. W18-W20 may be implemented independently of the blocked W17
lab gate, but extended release requires W17, W19 and W20 to be complete.

**Checkpoints:** environment and separate native/AD mutation permission; both
deployments and verified migration/rotation/recovery; at least two-hour combined
fault soak and 100 service restart cycles per newly qualified backend; final
evidence/release notes, migration and rollback review.

**Exit gate:** all applicable extension/original gates have measured passing
results under actual identities on target hosts, with sanitized commands,
versions, limits, queue/cache peaks and settled handle/goroutine/memory baselines.
No unsupported OS, absent account, skipped mutation or missing reboot/soak test
counts as passing. Block release with exact remaining requirements if needed.
**Non-goals:** extending old lab consent, testing production users/policies,
uploading credentials, or declaring proposal-only commands operational.

### Suggested prompt for an execution session

```text
Implement phase Wxx [or checkpoint name] from WINDOWS_DAEMON_SPEC.md only.
First verify its dependencies and the current repository/worktree state.
Follow sections 1-9 as the behavior contract and section 10 as the execution
boundary. Reuse existing helpers; preserve Linux defaults and unrelated changes.
Implement the phase with focused tests and directly related documentation.
Do not activate incomplete capabilities or weaken security to bypass a blocker.
Do not install services, alter host configuration, or contact live AD without
explicit authorization for the designated test environment.
At the end, record phase status, changed surfaces, exact validation results,
missing native/lab evidence, and the next ready phase in the existing handoff.
Stop when the requested phase/checkpoint is complete or concretely blocked.
```
