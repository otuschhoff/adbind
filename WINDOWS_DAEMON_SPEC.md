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

Initial qualification targets are Windows Server 2022/2025 and Windows 11,
amd64. Other architectures require their own build and runtime qualification.

## 2. Runtime and service lifecycle

- Provide `adbind.exe --config PATH` for foreground execution and
  `adbind.exe --service --config PATH` for SCM execution. Both use the same proxy
  engine, configuration validation, limits, and status model.
- Detect invalid execution context: `--service` outside SCM reports an error;
  foreground execution never installs or enables a service implicitly.
- SCM service name is `adbind`, with automatic delayed start and bounded recovery
  actions after unexpected process failure. Graceful stop does not restart it.
- Default identity is the least-privileged virtual service account
  `NT SERVICE\adbind`, not LocalSystem. AD access uses the configured keytab.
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

Unbound local queries execute using protected, keytab-authenticated machine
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
keytab principal and validated DC SPN. Support an explicitly selected alternative
of mutually authenticated GSSAPI with an actual SASL confidentiality layer
(sign **and** seal) protecting every subsequent LDAP message. Authentication-only
GSSAPI or signing without sealing is not equivalent to confidentiality.
StartTLS plus GSSAPI authentication is the default; additional GSS sealing may
be selected when supported. A simple password bind requires TLS even when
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

### Optional cleartext credential cache

Support explicit `password_cache.enabled: true` for the requested repeated
webapp authentication and short DC-outage use case. Keep it disabled by default
and require `--acknowledge-password-cache-risk` on service enable. This stores
recoverable passwords, not just identity data: compromise of the daemon's memory
can expose reusable AD credentials. A non-reversible verifier would reduce that
exposure for local comparison, but does not meet the requested cleartext-cache
mode. Never describe this mode as equivalent to fresh AD authentication.

- Cache only a password that just completed a real successful protected DC bind.
  Use a canonical domain + immutable user identity key, with only aliases proven
  by that live authentication. Store one current password per identity; a new
  live success replaces and best-effort wipes the previous value.
- Hold cleartext only in a dedicated bounded in-memory store: default maximum
  1,000 entries and 4 MiB including metadata, evicting least recently used entries
  within both caps. Never write it to bbolt, files, logs, syslog, telemetry,
  exported status, or crash diagnostics. Do not expose a password-cache dump API.
- Default fresh-hit lifetime is 60 seconds from the last **live DC success**.
  A matching password within that interval may confirm a repeat bind immediately
  without contacting AD, including while DC health is unknown.
- Permit outage-only use until an absolute age of 5 minutes from that same live
  success. After the fresh window, attempt normal live validation first unless
  all eligible DCs are already in transport-unavailable backoff. If the result
  is solely connectivity/timeouts/unavailability and the supplied password
  matches, return cached success before the overall authentication deadline.
  No eligible routes qualifies only for a previously validated unchanged domain
  context with recorded connectivity/discovery failure, not bad configuration.
- Fresh lifetime is configurable from 0-300 seconds; zero disables the online
  fast path. Absolute lifetime is configurable from 1-900 seconds and must be
  at least the fresh lifetime. No hit, outage, service restart, or background
  touch extends either age. Expired credentials cannot authenticate offline.
- A cache mismatch is a miss, not a cached rejection: try live AD within the
  usual budget, or return unavailable if offline. Never learn a password from a
  failure or allow one successful password to confirm a different password.
- Definitive rejection of the stored credential, observed account
  disable/lockout/password-change state, or identity/security-policy generation
  change invalidates the entry. A rejection of a different submitted password
  does not by itself prove the stored password invalid. Never let cached success
  override a definitive rejection of the current request, an observed policy
  denial, a TLS/SPN/integrity failure, or an administrative disable.
- Outage fallback requires operational failures only, not even a minority
  negative credential vote. Cache misses/disabled caching follow the race
  decision table below without change.
- Compare supplied passwords exactly without Unicode normalization or case
  folding and use timing-resistant equality for equal-length byte sequences.
  Use mutable buffers where practical, minimize copies, best-effort clear them
  on eviction/expiry/shutdown, and restrict service debugging/dump access.
  Managed-runtime copies, paging, and administrator-controlled dumps prevent a
  guarantee of complete erasure or never reaching disk; document that limit.
- Cache-backed Bind success creates a `cached_identity` session capped by the
  credential's absolute expiry. Subsequent user-scoped searches may use only
  still-fresh results previously authorized for that identity. A cache miss
  requires a new protected upstream user bind; failure returns unavailable,
  never a machine-identity fallback. Do not retain a second password copy in
  the session or extend the credential TTL to keep a session alive.
- Record safe outcome metadata distinguishing `live`, `cache_fresh`, and
  `cache_outage`, with hit/miss/expiry/eviction counters in status. Plain LDAP
  BindResponse cannot express offline confidence; document this limitation.
  Apply bounded local admission/rate limits to cache hits as well as misses.

Passwords can change, accounts can be locked/disabled, and rights can be revoked
without the daemon learning of it during an outage or cache-hit window. Thus
fresh hits can accept superseded credentials for up to 60 seconds by default,
and outage hits for up to 5 minutes. This is a deliberate availability tradeoff,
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

The following is a design example, not configuration accepted by today's binary.
New keys must be documented and strictly validated when implemented; preserve
existing Linux defaults and existing `cache_limits`, `ldap`, and `kerberos` keys.

```yaml
runtime:
  profile: windows_proxy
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
  auth:
    mode: race
    deadline: 10s
    max_dcs: 3
    password_cache:
      enabled: true  # Explicit availability/security tradeoff; default is false.
      fresh_ttl: 60s
      absolute_ttl: 5m
      max_entries: 1000
      max_bytes: 4194304
kerberos:
  keytab: 'C:\ProgramData\adbind\secrets\adbind.keytab'
  # principal omitted: prefer <SHORTNAME>$@<REALM>, then unique machine fallback.
ldap:
  use_tls: true
  # Use host/enterprise CA trust; tls_ca_file may supply additional trusted CAs.
logging:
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
    zero fresh TTL, fixed-age expiry despite repeated hits, 5-minute outage
    cutoff, no extension by restart, limits/eviction, and invalidation. Mixed
    negative votes, TLS failure, and policy denial must not trigger outage
    fallback. Cached sessions must not obtain machine rights or stale groups.
15. **Principal and syslog defaults:** test expected machine principal, unique
    renamed-host alternate, SPN-only keytab, ambiguous alternatives, unusable
    expected keys, and explicit override. Enabling syslog with only `enabled`
    connects to `syslog.<primary-ad-dns-domain>:514`; test unknown domain,
    DNS/connect failure/retry, explicit destination, and TLS with no downgrade.

## 10. LLM-executable implementation plan

This section is the implementation queue for this feature. Sections 1-9 remain
the behavior contract; completing a phase does not waive their requirements.
All phases below are initially **pending**. Do not interpret this plan as
evidence that any feature is implemented or Windows-qualified.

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
| W00 | Baseline and requirement/test inventory | None | Baseline for all | pending |
| W01 | Configuration and principal selection | W00 | 15, configuration portions of 3/6/14 | pending |
| W02 | Platform separation and foreground runtime | W00 | 1, 11 | pending |
| W03 | Independent listener supervisor | W01, W02 | 2, 3 | pending |
| W04 | Protected upstream LDAP and host CA trust | W01, W02 | 6, 13 | pending |
| W05 | Actual GSSAPI sign-and-seal transport | W04 | 13 | pending |
| W06 | Inbound LDAP protocol and local trust policy | W03, W04 | 3, 12 | pending |
| W07 | LDAP search forwarding and read racing | W06 | 6, 7, 12 | pending |
| W08 | Exact-query cache and safe object reuse | W07 | 7 | pending |
| W09 | Live password binds and race decisions | W07 | 4, 5, 6 | pending |
| W10 | Optional credential cache and cached sessions | W08, W09 | 6, 14 | pending |
| W11 | Structured logging and bounded file sink | W01, W02 | 9 | pending |
| W12 | Event Log and TCP/TLS syslog sinks | W04, W11 | 9, 15 | pending |
| W13 | SCM lifecycle and local control/status | W03, W12 | 1, 11 | pending |
| W14 | Transactional installation and secure provisioning | W01, W06, W13 | 1, 8, 12, 15 | pending |
| W15 | Service management and log-query CLI | W14 | 1, 10 | pending |
| W16 | Integration, packaging, CI, and operator docs | W05, W10, W15 | Cross-cutting | pending |
| W17 | Native Windows/AD qualification and release gate | W16 | All 1-15 | pending |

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

### W10 - Add the opt-in credential cache

**Scope:** implement the section 5 bounded cleartext-memory cache, live-success
insertion, fixed-age fresh/offline decisions, invalidation, and cached session
authorization. Keep disabled by default and segregated from directory storage.

**Checkpoints:** pure clock/identity/cache-policy tests; integration with race
outcomes and admission; cached-session searches and secret-lifetime cleanup.

**Exit gate:** gate 14 passes, including 60-second fresh and 5-minute absolute
defaults, no expiry extension, matching-password-only hits, outage classification,
bounded memory, and no credentials in persistent stores or diagnostics.
Verify a rejection/security failure cannot be overridden and a cached session
cannot turn into a machine-authorized session on a directory-cache miss.
**Non-goals:** persistent/offline credential databases, password export, promises
of perfect erasure from managed-runtime memory.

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

### W15 - Complete service commands and log inspection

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

### W17 - Qualify and authorize release

**Scope:** execute all section 9 gates on Windows Server 2022/2025 and Windows 11
amd64, including SCM reboot behavior, actual AD trust and sign/seal, replication
lag, dedicated-account lockout tests, offline credentials, and failure soak.

**Checkpoints:** environment/permission confirmation; measured functional gates;
soak/recovery and clean-install/upgrade/rollback; final evidence review.
Run at least a two-hour combined-fault soak and 100 service restart cycles.
Record configured limits, queue/cache peaks, handles/goroutines, settled memory,
and pre/post baselines; investigate monotonic growth instead of calling it
bounded merely because the process survived.

**Exit gate:** every section 9 criterion has a recorded passing result on its
applicable target, with commands, versions, fixtures, measured thresholds, and
sanitized evidence. No missing DC/Windows test may be counted as a pass.
Security/availability tradeoffs and unsupported surfaces are in release notes.
If access or prerequisites are missing, leave the release blocked with the
exact remaining tests; offline implementation may still be handed off.
**Non-goals:** tests against real users or production domain policy, uploading
credentials/traces, or substituting mocked AD behavior for live qualification.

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
