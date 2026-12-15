# adbind

A Go implementation of a winbind-like service for Active Directory integration on Linux, with phased Windows proxy/service support.

Current release: **v0.21.0**; AD SDK: **ad/v0.62.0**; PKI module: **pki/v0.1.0**.
See [CHANGELOG.md](CHANGELOG.md) for release notes, SDK migration guidance and
qualification boundaries.

See [REFACTORING.md](REFACTORING.md) for the current architecture, implementation
decisions, code-review findings, and consolidated refactoring roadmap.
Operational instructions and qualification boundaries are in
[DEPLOYMENT_GUIDE.md](DEPLOYMENT_GUIDE.md).

The [Linux query protocol design history](LINUX_QUERY_PROTOCOL_DESIGN.md)
records the source-verified query profiles and qualification evidence. The
[central refactoring plan](REFACTORING.md#linux-query-contracts-and-qualification)
owns follow-up work.
LQ01-LQ05 implement shared semantics, owned multi-endpoint lifecycle and opt-in
native winbind identity/domain/DC and SSSD NSS/idmap queries for eight exact
frozen client/ABI tuples on Linux amd64, including 32-bit NSS/libwbclient callers.
The mixed SSSD tuple uses 32-bit NSS and the frozen 64-bit idmap helper.
Bounded, source-fenced passwd/group enumeration has a separate default-false
opt-in and per-connection cursors. Query-only operation does not construct a
legacy authentication handler.
LQ06.1 adds separately opt-in RFC2307 netgroups on a provisioned AD schema/base,
with protected coherent inventories, bounded nesting and whole client-local
snapshots. LQ06.2 adds independently opt-in directory services, hosts and IPv4
networks with explicit RFC2307-AD schema/base, shared protected censuses and
source-fenced enumeration. LQ06.3 adds a separate opt-in SSSD autofs socket for
map/key lookups and indexed iteration over complete protected snapshots, without
enabling mount synchronization or host publication. LQ06.4 adds a separate opt-in
SSSD SSH socket for explicitly provisioned user/host public keys, protected
complete inventories and mandatory per-peer UID allowlisting (including root).
LQ06.5 adds a separate opt-in SSSD sudo rule socket with protected provisioned
sudo LDAP-on-AD records, invoking name/UID consistency, complete bounded
candidate/default projections and its own mandatory per-peer UID allowlist.
It does not evaluate sudo authorization or change host sudoers policy.
LQ06.6 adds independently enabled SSSD InfoPipe core user/group identity,
membership and configured-domain objects on system D-Bus, with its own mandatory
authenticated-sender UID allowlist. No raw attributes, list/filter methods,
backend control, host bus-policy installation or SSSD name takeover is enabled.
LQ06.7 adds opt-in subordinate UID/GID range reads on the NSS socket from an
explicitly provisioned IPA-compatible AD schema/base. One complete, independently
valued UID/GID pair is linked to the validated user's actual DN; complete
inventories reject duplicate owners, same-namespace overlaps and overflow.
Seven genuine libsubid/plugin pairs are qualified, including ELF32; the frozen
Ubuntu 22.04 tuple cannot enable this family. No allocation or host subuid/subgid
file mutation is performed.
LQ06.8 adds opt-in NSS certificate-to-name/list lookups by exact DER-byte
association with scoped AD `userCertificate` values. Canonical users retain
configured-domain priority for single-name selection; lists include all
qualified associations. This is not certificate authentication, trust validation,
subject/SAN guessing or a certificate-mapping rule engine.
LQ06.9 adds default-off native winbind WINS queries using an explicit literal
IPv4 server and CIDR-restricted direct NetBIOS node-status targets. It performs
one bounded UDP exchange, without DNS/broadcast fallback, and does not require
AD identity readiness or authenticate the returned names.
LQ07.2 adds a separate default-off, query-only nslcd socket for five exact
nss-pam-ldapd vendor client/ABI tuples, including genuine ELF32. It reuses shared
passwd/group/membership and optional netgroup/services/hosts/network sources;
bounded enumeration is separately opt-in. It is not PADL direct LDAP or PAM.
NSCD is deferred until complete host NSS aggregation is designed: directory-only
authoritative NSCD misses can hide local accounts.
LQ07.3 adds an independent default-off public systemd userdb/Varlink provider
for canonical user/group records and authoritative membership edges, with
bounded complete streams, precise errors and no NSS/multiplexer recursion.
Only an owned `io.adbind.*` provider socket is served; privileged/password
interfaces and automatic host registration remain excluded.
LQ08.1 adds reproducible offline query-capacity measurements and cross-adapter
overload/lifecycle/resource-drain assertions. Run `make query-bench` on Linux;
see [measurement scope and limits](LINUX_QUERY_PROTOCOL_DESIGN.md#720-lq081-offline-capacity-and-reliability).
LQ08.2 adds opt-in container deployment rehearsals (`make query-deployment`):
actual libc NSS ordering, positive SSSD mmap/bypass controls, recoverable
original-provider migration, process restart and native userdb discovery.
See [reproduction and safe handoff](DEPLOYMENT_GUIDE.md#container-deployment-rehearsals-lq082).
These synthetic/container results are not live AD or booted-host certification;
booted service-manager qualification and release integration remain open.
LQ06's selected extension families are now implemented and synthetically
qualified; other extensions/transports remain unsupported. Sensitive-family UID
allowlists authorize callers, not provider enablement, SSH login or sudo policy
decisions.
This synthetic qualification does not establish live AD/host integration;
other native server ABIs and authentication/private/mutating
commands are not enabled by the new adapters. See the
[endpoint deployment contract](DEPLOYMENT_GUIDE.md#identity-query-endpoints-lq02-lq05).

Linux automount synchronization (AM00-AM06) compiles a selected AD subtree to
owned systemd mount/automount units. Activation is explicitly root-only;
failed or incomplete snapshots preserve the last working generation, and
stopping adbind does not remove units. AM07 live deployment, reboot, and
distribution qualification remains open.

The Linux LDAP cache proxy is independently opt-in; winbind remains enabled by
default. Host join, host integration, and credential replacement are explicit
administrative actions. Offline L01-L10 implementation does not establish live
L03-L12 qualification. See [linux-proxy.yaml.example](linux-proxy.yaml.example)
and the [Linux deployment guide](DEPLOYMENT_GUIDE.md).

Build clean Linux amd64/arm64 ZIPs with `RELEASE_VERSION=vX.Y.Z make
release-linux`. Packaging does not join AD or change host policy. See the
[release handoff](DEPLOYMENT_GUIDE.md#clean-linux-packages-and-join-to-service-handoff-l12).

Windows foreground and SCM execution share the proxy engine, with independently
supervised endpoints and transactional service ownership. Use
[windows.yaml.example](windows.yaml.example), the
[Windows deployment guide](DEPLOYMENT_GUIDE.md#windows-proxy-service-and-foreground-w16),
and [logging](LOGGING.md). W17 target-OS release certification remains open.
`adbind.exe --platform-check` is a platform-only check and does not activate
proxy or AD services.

### Shared Windows lifecycle and local control (W13)

W13 adds [SCM/foreground lifecycle and authenticated local control](pkg/windowsservice)
with bounded start/drain, private instance ownership, native checkpoints, and
readiness separate from process state. Prepared proxy/domain/log owners can use
`windowsservice.NewProxyEngine` with the same foreground/SCM runner.
Status exposes generation, listener retry schedules, DC role health and sinks
without raw listener errors. Local named-pipe readers need explicit SID access;
mutation requires an enabled administrator token. Clients verify a separately
trusted server PID. See the [consolidated review and qualification gates](REFACTORING.md#f6--p1-offline-checks-do-not-close-release-qualification).

Named-pipe transport uses published go-winio v0.6.3, which fixes a lost shutdown
signal when a pending connect races listener close
([upstream fix](https://github.com/microsoft/go-winio/pull/388)).
Shutdown still joins listener I/O, active requests and state ownership.
Caller waits remain bounded: a timeout is not a successful drain. The
generation engine retains its process-owned finalizer, diagnostic binding and
logger until manager disposal and the reload watcher have both completed;
only then does it restore the binding and drain logging, exactly once.
Later close callers can rejoin with their own contexts and receive final
cleanup errors rather than a latched earlier caller timeout. Duplicate-instance
protection is not released on an incomplete or failed drain.
Native Server 2022/2025 CI runs
repeated owner/startup-failure regressions and the upstream pipe-close matrix
in addition to the existing full normal/race/shuffle gates. This dependency
change does not alter immutable SDK releases or authorize live AD writes.

Explicit `--service --platform-check` now supports lifecycle qualification under
an already installed SCM instance; outside SCM it errors. `--name adbind-test`
selects a separate qualification/control instance (also use a separate
`--state-dir`). This never installs a service or activates AD/proxy/log sinks.
W14 wires managed `--service --config PATH` proxy bootstrap and virtual-account
provisioning; W15 adds the owned service and local-history commands below.
Normal foreground execution now uses the same proxy engine; see the deployment
guide for private inputs, console cancellation and reload boundaries. Consenting
native tests verified isolated SCM crash recovery, clean stop without restart,
duplicate refusal and bounded drain failures; LocalSystem was only a synthetic
test identity, not the intended production account.

### Windows foreground and runtime policies (W16)

`adbind.exe --config ABSOLUTE_PATH --state-dir ABSOLUTE_PRIVATE_DIRECTORY
--name adbind-manual` starts DNS/Kerberos/LDAP proxies without installing a
service, changing host DNS or registering a provider. Ctrl+C drains the same
owners used by SCM. Foreground config/keytab/TLS identity and configured CA inputs must have
private local ACLs; the keytab is selected and validated before listeners start.
Use file logging with Event Log disabled for a standalone unregistered instance.
`--verify-credentials` additionally requires initial actual-identity TGT/protected
LDAP validation; otherwise the process may start degraded during DC outages.
Authentication race/password-cache policies require the same explicit risk
acknowledgments as service enable.

Foreground checks its source every two seconds. Allowed same-account keytab/trust/LDAP
policy replacements are prepared, positively validated, and fingerprint-rechecked
before publication. Failed replacements retain the current generation and emit
diagnostics. Listener/logging/domain/limit changes require restart. Publication
disconnects old LDAP sessions, cancels their operations and drains borrowed
generations before disposing authorization/cache/domain owners; clients reconnect.
Proxy generation disposal is tracked asynchronously, including when its last
borrower releases. A blocked destructor neither holds reload admission nor
delays that request's return. It still consumes retirement capacity until
disposal actually returns; new reloads fail at the existing two-generation
retirement limit rather than abandoning owners.
No winbind handler is constructed. Live status includes effective non-secret
policy, policy revision, reload-failure/preparation state and retired-generation
count in addition to listener/DC/log/cache/auth counters.

Managed inputs are immutable ownership-manifest resources, **not** watched
editable foreground files. Apply service credential/config/binary changes with
`adctl service enable`; verification failure restores the previous installation.
The managed installation generation and the in-process policy revision are
separate status fields.

Build a credential-free Windows package with
`RELEASE_VERSION=vX.Y.Z make release-windows`. Both commands report that version;
the ZIP contains provider-enabled executables, public examples/operator docs,
per-command SBOMs, an explicit manifest and checksums. No keytab, actual local
config, certificate/private key, DLL from a workstation, or test binary belongs
in the package. Native CI on Server 2022/2025 does not authorize a Windows release
or substitute for W17 live-AD/reboot/soak gates.

### Transactional Windows service enable (W14)

W18 makes `kerberos.credential_backend` explicit: omitted means `keytab`.
`sspi` is accepted only as a Windows configuration plan and is **not operational**;
runtime, source loading and service enable fail before acquiring credentials.
It cannot be combined with keytab/principal overrides or simple-bind credentials.
Windows machine backend/account changes require restart or transactional re-enable,
not hot reload; same-account keytab replacement remains generation-reloadable.
New installations pin non-secret backend/account ownership in the installation
manifest. Legacy keytab manifests remain readable, but older binaries reject the
new manifest rather than silently interpreting another backend as keytab.
W19's [native transport adapter](pkg/sspimachine) has offline-tested credential/
context ownership, actual virtual-account/domain/machine checks, TLS endpoint
channel binding, bounded SASL continuation and confidentiality framing, and
protected directory identity verification. It is deliberately release-gated:
public construction and dialing fail before native acquisition or network work.
No runtime flag bypasses qualification. Native virtual-account execution,
enforced AD channel binding/sign-and-seal, rotation/recovery and resource bounds
still require designated Server 2019/2022/2025 and Windows 11 hosts and fresh consent.
Service/bootstrap activation remains blocked; keep using the keytab backend.
W20 now has a dedicated-account lifecycle prototype and a non-mutating Windows
`adctl join --dry-run --json` planner and read-only local `adctl join status`
inspection of protected ownership/recovery evidence. Status never contacts AD
or proves current replication/account health. Windows planning defaults to the
host DNS domain, LDAP DC SRV discovery, `_<SHORTNAME>$`, `CN=Computers`, and
separate private provisioning paths; missing domain/username can prompt.
Unqualified usernames receive `@REALM`. Dry-run may read DNS but never passwords
or LDAP/KDC credentials. Live join/adoption/rotation/resume remain
unavailable in production before password input or AD mutation. Its isolated
manual qualification harness is not a supported deployment path; use an existing
approved keytab until native lifecycle and recovery gates pass. See
[W20 qualification and planning](DEPLOYMENT_GUIDE.md#windows-dedicated-account-planning-and-qualification-w20).
Server 2019 is now in the qualification matrix; adding it does not certify the
existing lab or open SSPI availability. See the
[native qualification commands](DEPLOYMENT_GUIDE.md#windows-native-qualification-commands-w19).
The [test-only W19 SCM harness](pkg/sspimachine/qualification_windows_test.go)
can collect actual virtual-account, channel-binding and native sealing evidence
on an explicitly consenting host. It is not linked into production binaries
and does not make the SSPI backend available.
The Server 2019/current-DC checkpoint has reviewed native evidence for actual
machine authority, enforced channel binding, sealing, replay/tamper refusal and
finite-run cleanup/resource bounds. The tested legacy DC passed positive
transport compatibility but accepted missing/wrong TLS channel bindings, so it
does not pass strict qualification. Other OSes, rotation/soak and production
activation remain gated.

Run from an elevated terminal with an existing approved machine keytab; Windows
domain membership does not provide an exportable keytab, and enable never joins,
resets or rotates AD credentials:

```powershell
.\adctl.exe service enable --config "C:\Provisioning\proxy.yaml" `
  --binary "C:\Provisioning\adbind.exe" --keytab "C:\Provisioning\machine.keytab"
```

The source config must select `runtime.profile: windows_proxy`. Supply private
source keytab/TLS-key files, secured for the provisioning account, Administrators
and SYSTEM. The installer selects a usable AES machine principal (or validates
`--principal`), copies bounded snapshots, and never changes source bytes.
`--acknowledge-auth-race-risk` and `--acknowledge-password-cache-risk` are required
when the corresponding risky features are configured. This is not implicit consent
to enable either feature.

The managed executable is under the Program Files known folder and configuration,
credentials, state and logs under the ProgramData known folder. `--name adbind-test`
uses distinct sibling roots, not arbitrary install paths. The account is
`NT SERVICE\adbind` (or the selected instance), not LocalSystem. Protected ACLs
grant SYSTEM/Administrators full control, the service read/execute on immutable
inputs and write only on state/log directories. Ordinary users cannot read or
replace inputs. Existing roots/services/providers must prove installation ownership;
unsafe ACLs/reparse points are refused, not repaired.

Enable sets delayed automatic start, service SID and crash recovery delays of
5/30/60 seconds with a daily reset, registers the owned Event Log provider when
configured, provisions/retains a local self-signed LDAP identity if needed, starts
real proxy listeners and verifies a TGT plus protected LDAP under the actual
virtual account. Default apply/verification deadline is 30 seconds
(`--timeout` may lower it; zero selects the default). SCM responsiveness does not
imply readiness: `--require-ready` additionally waits for all configured listeners,
DC roles and sinks. Subsequent ordinary SCM starts may run degraded during DC
outages rather than require first-enable credential verification again.

`--dry-run` validates inputs/ownership and emits schema-versioned, credential-free
JSON without mutation or AD contact. Re-enable uses the existing managed keytab
when `--keytab` is omitted, including when the installed managed config is used
as the source; managed TLS keys retain their service-SID ACL policy. Replacement
requires an explicit source. Updates are
generation-checked, staged on the destination volume and rolled back in reverse
order, with an independent 30-second cleanup budget and explicit incomplete-rollback
errors. Removed TLS inputs are deleted transactionally, not left as orphaned keys.
Retained generated identities are validated, not silently renewed; replace expired
or changed identity explicitly using paired `listeners.ldap.tls_certificate` /
`tls_private_key`, and update client trust.

Firewall changes are **opt-in** with `--firewall`: rules are restricted to the
executable, service, nonloopback address/port/transport and explicit client CIDRs;
unrestricted clients/collisions are refused. Previously owned rules remain managed
and are reconciled on re-enable. No global CA or firewall-policy changes are made.
Native COM construction/inspection is qualified without publication; native rule
mutation/rollback still needs an authorized release qualification environment.

The isolated native installer suite verifies live TGT/GSS sealing, service/ordinary
ACL access, repeated enable, unsafe inputs and every recorded new/update rollback
stage. This is portability qualification on Windows 10 build 17763, not certification
of the W17 target OS matrix. General foreground/reload/package integration remains W16.

### Owned Windows service commands and local history (W15)

```powershell
.\adctl.exe service show --json
.\adctl.exe service status --require-ready --timeout 10s --json
.\adctl.exe service restart --require-ready --timeout 30s --json
.\adctl.exe service disable --json
.\adctl.exe service log -n 100 --since "10m ago" -p warning --output json
.\adctl.exe service log -f --source file --component listener.ldap --no-pager
```

Each command accepts `--name adbind-test` for an isolated managed instance.
Enable continues to emit schema-versioned JSON by default (`--json` is accepted);
show/status/restart/disable use a readable summary unless `--json` is supplied.
`show` includes non-secret effective settings/resource limits/upstream policy,
executable/account/paths, offline usable-AES keytab validation, exact ACL checks,
startup/recovery policy, and configured Event Log capacity/retention. It never
prints bind credentials or key material. `status` adds the authenticated live
generation, listener retries, DC roles, aggregate LDAP read/cache/authentication/
credential-cache counters and logging queue/loss health. Backend counter members
retain their existing Go names beneath the stable lower-case category names.

Disable stops the process and sets only disabled startup: installed configuration,
keytab, certificates, logs, provider registration, and the AD account are retained.
Repeated disable is safe. Restart does not implicitly enable a disabled service;
use explicit enable with the approved executable and configuration. Mutations
require elevation and serialize with enable's protected installation lock.
Read-only inspection requests only SCM query rights, but managed input ACLs still
require an authorized principal (normally an elevated administrator); access
denial is an error, not an empty result. Unowned or altered installations are
refused, never repaired by these commands.

Command deadlines default to 30 seconds, accept 1ms through 30s (zero selects the
default), and cover stop/start/inspection. Mutation exit 0 means completion and,
when started, authenticated control responsiveness. Default restart can succeed
**degraded**; `--require-ready` also waits for all listeners, DC roles and sinks.
A failed readiness deadline leaves the restarted service running if it can run;
restart is not an installation rollback. Stop/start/control failures exit 1.
Status exits 0 only for ready, 2 for an inspected degraded/unavailable/stopped/
not-installed result (including a readiness wait deadline), and 1 for inspection
errors. Show of an absent installation succeeds with explicit `not-installed`.

Log queries support RFC3339 and positive duration-relative times (`"10m ago"`),
inclusive `--since`/`--until`, severity names/numbers and inclusive ranges such as
`err..debug`, exact `--component`/`--event-id`, and a validated message `--grep`.
Filters apply before `--lines` (default 100); the selected tail is oldest source
record first (archive/offset or Event Log record ID), not reordered by clock jumps.
`--lines 0 -f` skips history and follows only new records. JSON is one structured
event per line with UTC times; short output quotes message controls/newlines.
Output is never paged; `--no-pager` is an explicit accepted no-op. Ctrl+C cancels
follow cleanly. Gzip history, active-file rotation and process-restart follow are
supported, and Event Log follow uses bookmarks with explicit gap errors.

`--source auto` selects configured Event Log, otherwise configured files; it never
merges duplicate copies across sinks. `--json` aliases `--output json` for log.
Missing/denied sources, corrupt archives, invalid filters, retention gaps and
disconnected control channels fail explicitly; no matching events is successful
empty output. TCP syslog is output-only: the command cannot query remote collector
history, and reports the configured collector when no local history is available.
See [logging](LOGGING.md) for reader bounds and rotation/follow behavior.

### Inbound LDAP boundary (W06 library API)

`proxylisteners.Start` now includes an enabled LDAP TCP listener in independent
bind/retry, health and bounded drain. For generated TLS identity, explicitly set
`Forwarders.LDAPStateDirectory` to an absolute private state directory. Disabled
LDAP touches no certificate state. Alternatively configure both
`listeners.ldap.tls_certificate` and `tls_private_key`; an invalid supplied pair
fails preflight, never falls back to generation.

Only an exclusively loopback-bound listener **and** an actual loopback peer can
use `trusted_local` access, which is shared-host trust, not caller authentication:
other local users/processes may connect. Wildcard bindings are never trusted-local.
Plain loopback LDAP needs no TLS or Bind. Other bindings require TLS and explicit
client CIDRs, but have no anonymous machine-query access. RootDSE exposes local
LDAPv3/StartTLS/naming-context metadata only. Without an explicit W07 backend,
ordinary Search and password Bind return LDAP `unavailable`. With a protected
backend, W09 provides real user Bind as described below; W10 credential caching
is disabled by default and must be explicitly enabled. Failed Bind cancels old work
and removes local authorization; Unbind/Abandon and StartTLS barriers are enforced.
Writes, SASL, alias dereferencing and extensible filters are explicitly unsupported.
Controls require the W07 backend and are restricted to RFC 2696 paging; rootDSE
does not support paging. Do not interpret listener readiness as working AD
forwarding/authentication without an explicitly supplied backend.

Queries are constrained to configured DN subtrees and explicit identity/membership
attributes, including filter predicates. Empty/`*` selections narrow to that list;
`1.1` remains no attributes, while `+`, credential/LAPS/gMSA/recovery/security
descriptor attributes are denied. Frames are capped at 1 MiB; filters at 32 KiB,
depth 16 and 256 nodes; connections allow at most 16 outstanding searches.
Search defaults are 1,000 entries/5 seconds, with ceilings of 5,000/30 seconds
and the service request deadline also enforced. Existing connection/worker/byte
admission applies: each accepted connection and asynchronous search reserves
2,113,536 bytes and one worker credit for the boundary-only API, so default 64 MiB memory admission can
limit concurrency before the 128-connection ceiling.

### Bounded LDAP read forwarding (W07 library API)

Create a protected machine `domain.Domain` with the Go-library option
`domain.Config.LDAPProxyReads: true`, then supply it through
`Forwarders.LDAPDomain`. Alternatively use `ldapproxy.NewBackend` and
`ldapproxy.PrepareWithBackend`. This opt-in creates per-connection bounded
upstream readers; an ordinary legacy domain/client cannot be borrowed as a
proxy session. It is not a YAML switch or Windows runtime bootstrap.

Trusted-local reads lease existing authenticated machine DC sessions in shared
discovery/health order. One preferred search starts immediately; at most one
additional DC starts after 100 ms, or sooner on retryable failure. Each attempt
has a two-second budget within the request deadline. The first **complete**
success, including empty, wins; losing/partial/error entries are never emitted.
`DisableLDAPReadHedge` suppresses the timer, not retryable failure failover.
Losers are canceled and joined before release. Raw searches bypass projection
expansion and persistent caches; W08's scoped query layer operates above them.

RFC 2696 cookies are replaced with connection-local, query-bound, single-use
random tokens. Continuations/size-zero abandonment stay on the owning DC and
authenticated connection generation, never re-race or fall back. Pins expire
after two minutes (or earlier on connection close, Bind or StartTLS), with at
most 16 per connection and total requested size enforced across pages. Pins
retain cursor/query state only, not completed entries. Plain requested AD
ranged attributes are completed on the same DC before selection; explicit
range requests remain explicit slices. Gaps, referrals, unsupported controls,
out-of-scope DNs or unrequested/duplicate attributes fail closed.

Decrypted upstream frames and complete emitted results cap at 1 MiB; upstream
BER body depth/node caps are 8/8,192. Result values cap at 8,192, with at most 32
range continuation reads. Each uncached/bypassed wired search reserves 16,842,752 bytes and one
worker; each pin reserves 131,072 bytes and one worker. Thus the default 64 MiB
LDAP admission pool permits at most three simultaneous wired searches, often
fewer depending on connection/pin reservations. These are admission credits,
not a claim that total process RSS equals the configured budget.

`Backend.Snapshot` reports reads, attempts, second-attempt races/failovers,
hedge-ineligible reads and failures, without request/password payloads.
Identity-bound user tests use only already authenticated matching user sessions;
they never borrow machine privileges or open extra password binds. Production
user Bind is now provided by W09 below. Known discarded server paging cursors receive bounded
200-ms size-zero cleanup; cancellation before receiving a cookie cannot clean
unknown server state, which remains subject to server expiry. The LDAP fork's
concrete-type `TLSConnectionState` getter is unavailable behind the bounded
proxy reader; verified TLS/GSS protection is enforced by construction, not
inferred from that getter. Legacy unwrapped transports retain it.

### Authorization-scoped LDAP cache (W08 library API)

With a W07 backend, `ldap_proxy.cache_enabled` (default `true`) enables complete
exact-query snapshots and cancelable singleflight. Setting it to `false` bypasses
both cache and query coalescing for applications requiring fresh authorization.
`cache_limits.ldap_ttl_seconds` defaults to 300 seconds; authoritative empty or
not-found results use `ldap_proxy.negative_ttl` (default 5 seconds, zero disables
negative caching). Errors, timeouts, partial results and access denials are not
cached. Hits never refresh age; expired memberships cannot authorize during an
outage. Cached groups permit revocation delay up to their TTL and are unsuitable
for immediate-revocation requirements.

Keys include the backend's domain/authenticated pool generation, server policy
generation, trusted-local versus identity-bound authorization context, base,
scope, exact bounded filter, canonical projection, size/time limits and
types-only flag. Only attribute ordering/case and proven DN equality are
normalized; arbitrary filter equivalence is not assumed. User contexts are
separate even for the same principal after a new authentication context.
Failed Bind, StartTLS and user disconnect clear scoped snapshots. Observed
legacy store updates/deletes/flush, changed cached projections or missing
objects fence old fills; pool/topology/stop changes and new policy generations
cannot reuse old keys. Invalidation is deliberately conservative.

All proxy snapshots are memory-only, including user data; none are written into
the legacy machine-authorized object store/indexes. One pool per backend,
shared across its authorization/policy namespaces, uses the existing LDAP
policy defaults: 10,000 charged entries, 64 MiB total, 1 MiB per query record.
Results, projections and query indexes share that budget; a query consumes an
additional index-entry credit. LRU eviction and fixed-age expiry are bounded;
oversize results bypass storage without disabling admission or singleflight.
`proxylisteners.Start` passes configured limits explicitly; direct library
users can use `NewBackendWithCachePolicy`, while `NewBackend` uses
`ldapcache.CurrentPolicy`. These are logical cache budgets, not process RSS.
The legacy persistent machine cache remains a separate existing allocation;
its storage plus proxy snapshots is not advertised as a combined 64 MiB limit.

Safe cross-query reuse is deliberately small: a base-DN object lookup using
`(objectClass=*)` or DN equality can reuse a complete entry and a fully covered
smaller projection. Base-object `member`/`memberOf` equality can use an explicitly
fetched complete direct relationship set; a derived negative answer has the
same five-second bound as exact negatives. Unfetched attributes, types-only
sources and explicit partial ranges cannot establish absence. Plain requested
AD ranges must complete before filling. Direct `memberOf` does **not** include
primary-group membership; no total/nested/primary membership is inferred from
it, and matching-rule-in-chain remains unsupported by the inbound policy.
There is no general offline filter evaluator or partial-directory replica.

All client paging requests bypass the general cache, including terminal pages:
no opaque cursor/page is stored or replayed. RootDSE and volatile/computed
projections or predicates also bypass it. Each eligible cache request reserves
2,113,536 bytes/one worker; its shared cold lookup additionally reserves
16,842,752 bytes/one worker once. Canceled waiters leave surviving waiters intact;
the last waiter cancels and joins the producer. Tests with explicit
512 MiB/256-worker admission prove 100 cold concurrent wire requests use one
logical lookup; the default pool may reject excess concurrency.

`Backend.CacheSnapshot` exposes hits, object hits, request misses, shared waits,
bypasses, fills, invalidations, charged entries/bytes, evictions/expiry/rejections
and active lookup/waiter counts without payloads. `Backend.Snapshot` distinguishes
logical upstream reads from their permitted hedged attempts. `InvalidateCache`
is available for an owner observing external authorization changes. Cache data
never confirms passwords; W09 live Bind and the optional W10 credential store
are separate.

### Live user Bind and explicit password racing (W09 library API)

An explicitly supplied protected `NewBackend`/`NewBackendWithCachePolicy`
now supports ordinary LDAPv3 simple user Bind. `ldap_proxy.auth.mode` defaults
to `single_dc`: one writable DC, one password submission, no password failover.
The requested webapp use case may explicitly select `race` (three DCs by default,
configurable 1-8). Race mode can multiply bad-password counters/lockouts and
accept stale password/account state from a replica. Operators requiring strict
authoritative revocation should choose `single_dc`, disable credential caching,
and qualify AD replication/policy; even this does not eliminate replication lag.
The future installer must require its auth-race risk acknowledgment.

Names may be authoritative-domain UPNs, bare sAMAccountNames, DNS-domain-qualified
`domain.example\user`, or DNs within the configured domain search base.
Unverified short NetBIOS domains, foreign UPN suffixes and password-bearing
referrals are rejected rather than guessed or routed to a trust. A bounded
protected machine read resolves one DN/SID using existing read failover/racing;
it never authorizes subsequent user searches. The shared discovery/site/health
snapshot supplies eligible protected DCs. RootDSE `dsServiceName` and
`configurationNamingContext` locate the NTDS settings; explicit
`msDS-isRODC: FALSE` and a unique 16-byte `objectGUID` establish writable DC
identity. Unknown/RODC/missing metadata is excluded; aliases/addresses cannot
add a second vote or password submission. Eligibility probes happen before
submission and may add cold-start latency.

Every selected attempt opens its own verified StartTLS/LDAPS connection, even
when machine reads use GSS sealing. No pooled machine connection is rebound,
no submitted password is retried/probed/hedged, and referrals are not followed.
After success, an own-user SID/DN read confirms the pre-resolved identity before
accepting the winner. Only that credential-free winning user connection is
retained; user searches/paging/cache misses never gain machine privileges or
submit the password again. If it closes or its generation changes, searches
return unavailable until the client reauthenticates.

The overall Bind deadline defaults to ten seconds (configurable 1-30), covering
identity resolution, eligibility, TLS and Bind together; dial/TLS steps retain
their two-second ceiling. It overrides only the ordinary five-second search
budget. First validated success returns immediately. All definitive negatives
return promptly; pending attempts otherwise wait until the deadline. A strict
majority of the frozen electorate can return `invalidCredentials` at deadline,
or when all attempts finish; lacking that majority returns `unavailable`.
Only result 49 is a credential/account-policy rejection. TLS/network/protocol
errors, referrals, busy, denied searches and timeouts are operational failures.
Client diagnostics are non-enumerating; fixed AD policy reason categories are
kept as counters, not raw upstream diagnostic text.

Bind runs asynchronously. Disconnect, Abandon and rebind cancel its work;
operation ownership serializes exactly one response and fences late replies.
Pending Bind prevents other directory operations. A new/failed Bind immediately
removes old authority and query snapshots; only explicit anonymous Bind or a
new eligible connection restores trusted-local query access.

Admission defaults are 64 active authentications, one per canonical SID account,
10 new races/second per peer IP and one/second per account, all burst one.
Caller ports/username aliases cannot bypass them. Rate state is capped at 8,192
hashed caller/account records, expires after five inactive minutes, and refuses
excess work with LDAP `busy` without queueing password material. These limits
are shared by listeners using one backend; ordinary worker/byte admission may
reject sooner. A retained user session reserves 1,114,112 bytes/one worker;
the Bind worker reserves `selected_max * 1,114,112 + 65,536` bytes/one worker
until cleanup, separately from the connection's existing buffer credits.

Success does not wait for losers. Cancellation closes owned transports; tracked
cleanup targets one second and retains global/account/worker/byte credit until
finished. A stalled adapter emits a payload-free warning and keeps its credits
instead of pretending to have drained. Owned password buffers are best-effort
wiped after all attempts finish; Go/library copies are not guaranteed erased.
`Backend.AuthSnapshot` reports selected/excluded/submitted counts, verdicts,
admission/rate-state size, cleanup overruns and fixed credential-policy reason
counters, with no account names, passwords or LDAP payloads.

Linux PAM authentication/defaults are unchanged. Native Windows fixture
qualification is not live AD lockout/replication qualification or production
Windows/SCM readiness; those retain W17 and later runtime/install gates.

Generated identity is a persistent, self-signed P-256/SHA-256 serverAuth certificate
valid for 90 days, with localhost, validated local hostname and loopback SANs.
Private storage is caller-owned 0700/0600 on Unix and validated owner/trusted
Windows ACLs; supplied keys may be read-only. Public fingerprints/expiry are logged;
the listener warns at the 14-day renewal threshold and refuses expired TLS identity.
Use `ldapcert.Provision` and its `PublicPEM` for **explicit client trust**, never
disable verification or install global trust automatically. Explicit
`ldapcert.Options{Directory: ..., Renew: true}` renewal replaces the persisted
identity; update client pins/trust and restart/reprepare the listener. Expiry,
corruption or changed required SANs never silently rotate identity. Service
installation now provisions/retains the certificate in W14; a dedicated Windows
certificate-management CLI remains future work. Linux L03 provides offline
`adbind --print-ldap-certificate` / `--renew-ldap-certificate` for a stopped,
privately owned instance; both emit only public PEM and refuse concurrent daemon
ownership. See the [Linux certificate procedure](DEPLOYMENT_GUIDE.md#linux-protected-ldap-boundary-and-tls-identity-l03).
Inbound TLS policy
does not weaken outgoing verified TLS or GSS sealing.

### Optional memory-only credential verifiers (W10 library API)

Explicit `ldap_proxy.auth.password_cache.enabled: true` enables a dedicated
memory-only credential store, disabled by default. **Daemon memory compromise
can expose short-lived reusable passwords or the verifier key and enable offline
guessing.** Only a protected live user Bind can populate
it: one identity-bound HMAC-SHA-256 verifier per canonical domain/SID, with the proven submitted name
and resolved DN as aliases. Name aliases fold ASCII case only; DN aliases use
LDAP-equivalent Unicode/multi-valued-RDN comparison, not unsafe lowercasing.
Passwords are never case-folded or Unicode-normalized.

Defaults are 1,000 entries/4 MiB including charged record/index metadata, LRU
eviction, **60 seconds fresh / 1 hour absolute acceptance / 8 hours verifier
retention** from live success. YAML `fresh_ttl` accepts 0s-300s (zero disables
the fast path); `absolute_ttl` accepts 1s-24h and must be at least fresh;
`verifier_ttl` must be at least absolute and at most 168h (seven days). Retention is not permission
to accept a login after the absolute cutoff. Recoverable password bytes are
erased after at most five minutes, even though the verifier remains. A random
256-bit memory-only owner key binds verifiers to identity and daemon ownership;
this is neither an unkeyed SHA hash nor an NT hash, and is never persisted.
Hits, outages and query upgrades renew none of these ages. A single store-owned
expiry timer wipes idle passwords/verifiers at their separate deadlines;
replacement, eviction, flush and shutdown also best-effort clear owned buffers.
Terminal shutdown wipes the verifier key.

Permitted matching fresh Binds need no upstream password submission, even with
unknown DC health. After freshness expires, live validation is attempted unless
all eligible routes have recorded connectivity backoff. Outage fallback requires
sole connectivity/timeouts/unavailability in an unchanged validated domain;
unknown/missing eligibility or invalid configuration is not an outage.
Live attempts reserve up to 500 ms (10% of remaining time) to join cleanup and
publish fallback before the overall deadline. Even a minority credential
rejection, TLS/integrity/protocol failure or observed account-policy denial
vetoes fallback. Different wrong-password attempts do not alone erase the old
credential; disabled/locked/password-state observations and security/identity
generation changes do. Explicit `pwdLastSet` or `uSNChanged` observations
conservatively retire credentials rather than infer a password/version baseline.
USNs are DC-local; no update observed is not evidence of continued account
eligibility, and no continuous change watcher is implied. Transport-pool retirement
does not itself erase outage credentials.

A cache-backed Bind holds a token, **not another password copy or machine
authorization**, capped by the original absolute expiry. It may reuse only
still-fresh query snapshots previously authorized under that token and listener
policy. On query miss/bypass it must perform another protected user Bind,
confirm the same immutable identity, and close the temporary user lease after
search/paging; this does not refresh credential age. After password bytes are
erased, a query miss returns LDAP `unavailable` with a protected-live-rebind
diagnostic. The next simple Bind on that connection is forced live, never
satisfied by fresh/outage fallback; only actual live success establishes new
ages. Directory TTLs are
independent, so cached password success cannot revive expired group data.
Caller/account/global and worker/byte limits still apply: cold query upgrades
can explicitly return `busy` when a recent Bind exhausted the account rate.
Failed rebind immediately clears frontend authority without restoring machine
rights; retained token-scoped snapshots remain inaccessible to that frontend.

`Backend.CredentialSnapshot` exports only counts/charged sizes for live fills,
fresh/outage hits, misses, expiry, eviction, rejection, invalidation and upgrades,
plus recoverable-password count/bytes/erasure count. Verifiers and keys are not exported.
LDAP BindResponse itself cannot express cached/offline confidence. Owners can
use `InvalidateCredentials` or `InvalidateCache` for externally observed changes.
The listener service closes its owned backend on shutdown, including failed
drain; direct backend owners must call `Backend.Close` and stop their endpoints.
Restart never reloads credentials. There is no password dump/persistence API.
Go/LDAP string copies, paging and administrator-controlled dumps prevent any
promise of perfect erasure or never reaching disk.

Fresh hits can accept changed passwords or revoked account state for up to
60 seconds by default, outage hits for up to one hour if no denial was
observed. This is an explicit availability tradeoff, not fresh AD authentication
or a substitute for MFA/immediate revocation. W14 enforces service-install risk
acknowledgement and wires the managed SCM runtime. Dump/access policy, live AD
lockout/replication certification and general foreground/release qualification
retain their later gates.

## Objective

**adbind** enables Linux systems to authenticate against Active Directory using LDAP, implementing the winbindd protocol to provide seamless integration with standard Linux NSS (Name Service Switch) and PAM (Pluggable Authentication Modules) libraries.

### Key Features

- **Winbindd Protocol Compatibility**: Implements the winbindd request/response protocol
- **Unix Socket Server**: Listens on `/var/run/samba/winbindd/pipe` (configurable)
- **AD LDAP Integration**: Direct LDAP queries to Active Directory for authentication and directory lookups
- **GSSAPI/Kerberos Authentication**: Full SASL GSSAPI support with keytab-based authentication
- **Auto-Discovery**: Automatic DC and KDC discovery via DNS SRV records
- **NSS Support**: Works with `libnss_winbind` for user/group name resolution
- **PAM Support**: Integrates with `libpam_winbind` for authentication
- **Pure Go**: Built without CGO dependencies for easy deployment

### Supported Operations

- `WINBINDD_GETPWNAM` / `WINBINDD_GETPWUID` - User information lookup
- `WINBINDD_GETGRNAM` / `WINBINDD_GETGRGID` - Group information lookup
- `WINBINDD_PAM_AUTH` - User authentication
- `WINBINDD_LIST_USERS` / `WINBINDD_LIST_GROUPS` - Directory enumeration
- `WINBINDD_PING` - Health check
- `WINBINDD_INFO` - Server information
- `WINBINDD_DOMAIN_NAME` - Domain identification
- `WINBINDD_INTERFACE_VERSION` - Protocol version negotiation

## Usage

### Security Migration (R1)

Verified TLS remains the default for **all outgoing LDAP operations on Linux and Windows**, including machine GSSAPI binds, discovery/root-DSE reads, probes, searches/paging, separate user password binds, join/SPN administration, and Kerberos diagnostics. Omitted `ldap.use_tls` defaults to `true`; explicit `false` remains a Linux configuration error. `ldap://` uses mandatory StartTLS and `ldaps://` retains TLS and its configured port. The library's zero-valued client configuration is secure by default. W05 adds explicitly selected machine-channel `gss_seal`, not a TLS-failure fallback. There is no plaintext, unverified-certificate, or NTLM fallback. The old implicit unverified join fallback is removed.

Provision a valid LDAP server certificate on every eligible DC, with the DC's DNS hostname in its SAN and server-auth usage. Linux freshly reads its host CA bundle and certificate directories, honoring `SSL_CERT_FILE` and colon-separated `SSL_CERT_DIR`. Windows snapshots LocalMachine ROOT/CA stores, performs Go chain verification and mandatory native exclusive-root/SSL policy verification, and never trusts an interactive user's roots instead of service-context machine trust. Unsupported machine certificates are excluded with a bounded, fingerprint-only warning; they do not prevent using valid anchors. A configured `ldap.tls_ca_file` adds valid PEM signing CAs without replacing host roots. Additional intermediates complete chains but never become anchors by themselves.

`ldap.protection: tls` remains the default. Windows `ldap.protection: gss_seal` selects mutual Kerberos authentication and an actual RFC 4752 confidentiality layer on `ldap://`, with `ldap.use_tls: false` for the machine channel. Every subsequent LDAP message is carried in bounded RFC 4121 AES128/AES256 sealed records; signing-only and authentication-only offers fail closed. Separate password connections still use verified TLS and the pinned trust snapshot. Anonymous root-bind overrides and `ldaps://` are incompatible with `gss_seal`. Trusted-domain and replacement clients inherit the protection policy. Linux keeps global `ldap.protection: tls` / `ldap.use_tls: true`; an enabled proxy may independently opt in with `ldap_proxy.machine_protection: gss_seal`. Combined Linux winbind/proxy mode then owns separate TLS and sealed machine domains. User Bind, winbind, join/SPN administration and diagnostics never inherit the proxy's non-TLS mode. An explicit upstream endpoint must be `ldap://` for this opt-in; its configured port is preserved, using StartTLS on the independent TLS channels. There is no TLS-failure fallback.

`tls_gss_seal` is explicitly rejected during planning and runtime validation: [Microsoft's AD protocol specification](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/989e0748-0953-455d-9d37-d08dfbf3998b) forbids SASL-layer signing/sealing on TLS-protected connections. Choose verified `tls` or explicitly selected `gss_seal`; no mode is silently weakened. The original planned double-layer mode was removed with operator approval after live qualification confirmed this limitation. The LDAP imports continue to resolve to the pinned [`otuschhoff/ldap`](https://github.com/otuschhoff/ldap) fork through the module replacement.

`ldap.tls_revocation` defaults to `none`: chain, SAN, expiry and server-auth verification remain mandatory, but revocation availability is not required. Explicit `strict` fails closed: Windows checks non-root chain revocation with CryptoAPI and a 2-second accumulated retrieval budget; Linux requires a correctly signed, fresh, good stapled OCSP response. Linux also rejects intermediate-CA chains in strict mode because a leaf-only staple cannot prove intermediate revocation. DCs without the required revocation evidence cannot use strict mode; there is no best-effort downgrade. Configure `none` only as a deliberate policy choice.

Configuration, additional CA bytes and host trust changes use validated generation reloads. Preparation uses the already-validated trust snapshot rather than rereading a replaced CA file; invalid trust never replaces the working generation. Certificate/protection rejection is explicit and distinct from retryable network outages. Linux PAM password rejection still is not retried across DCs; the separate W09 proxy API owns explicitly configured password racing.

`--record-socket DIR` now records metadata only. Use a dedicated directory owned by the daemon user with mode `0700`; unsafe existing directories are rejected rather than silently chmodded. Files are `0600`, capped at 1 MiB each, with at most 32 retained/active recordings per recorder prefix in a directory. The oldest closed recording is removed when a new one needs space; if all slots are active or a file reaches its cap, recording stops without interrupting authentication. See [LOGGING.md](LOGGING.md) for LDAP capture behavior.

Old raw traces may contain recoverable passwords and authentication material. Restrict and handle them under your incident/retention policy, assess credential rotation, and do not add them to Git or test fixtures. New recordings intentionally cannot be used for raw protocol replay.

### Runtime Limits (R2)

The optional `service_limits` block in [config.yaml.example](config.yaml.example) applies independently to DNS, Kerberos, and Unix listeners. Defaults are 128 accepted connections, 64 admitted workers, 64 MiB of reserved protocol-buffer credit, 5-second frame/read/write and request budgets, and a 10-second drain budget. Omitted or zero fields select defaults; negative values are rejected. Restart to change limits.

Admission occurs before frame allocation or UDP request copying. Excess TCP clients are closed; excess UDP packets are dropped. Credit stays reserved through response writes. DNS reserves 266,236 bytes per admitted client/request, Kerberos 12 MiB (including bounded upstream races), and Unix 6 MiB per client; the byte cap can therefore limit concurrency before the worker cap. These are buffer reservations, not a total process-memory limit: caches and LDAP result processing need separate capacity qualification. Kerberos and Unix frames/responses are capped at 1 MiB; DNS TCP framing remains 16-bit, with one question per query.

Shutdown stops admission, cancels work, closes accepted sockets and listeners, and drains tracked TCP/UDP workers. Repeated close is safe; a worker that does not finish within the budget produces an error rather than an unlimited wait. Custom request handlers should implement `server.ContextRequestHandler` and honor cancellation; a legacy handler cannot be forcibly stopped by Go. Shared LDAP search cancellation never closes unrelated operations. Dial and TLS/bind steps are individually limited to 2 seconds within a 5-second total directory/authentication budget. GSSAPI setup uses private context-bound Kerberos clients and destroys them after bind rather than mutating singleton cached clients. Live AD, referral, and ticket-policy qualification remains the R0.3 lab gate.

DNS and Kerberos share only [listener shutdown/drain](pkg/netutil/listener_drain.go):
stop admission/cancel work, close sockets once, join listener loops, then
wait for admitted work. The existing drain timeout applies to the worker wait,
not a new deadline around socket close or listener-loop joining. A late worker
can be rejoined by calling `Close` again; a socket-close failure remains
inspectable with `errors.Is`. Local recursion exclusions are released only
after a clean drain, never on a timeout or close failure.
Binding/rollback, endpoint terminal signals and legacy host-integration flags
remain adapter-owned. DNS keeps its 16-bit framing and connection-held credit;
Kerberos keeps 32-bit framing and per-request credit. DNS can continue a TCP
session after a handler error; Kerberos closes it after a forwarding error.
Native/SSSD framing, enumeration and streaming lifecycles are not generalized
through this helper.

Legacy [Domain.Close](pkg/domain/domain.go) preserves that retry contract:
it stops domain admission/cancels owned work once, serializes close attempts
across context-scoped views, and attempts both DNS and Kerberos drains without
holding locks needed by their callbacks. Errors identify the failed children
and preserve their underlying causes. A failed child remains owned until a
later successful `Close`; retain the domain handle and retry after the work
finishes. A stopped domain cannot be restarted.

The LDAP pool is fenced and retired atomically. Borrowed clients and physical
transport retirement remain tracked until their last release/close completes.
The LDAP lease/retirement wait gets one `service_limits.shutdown_timeout`
budget per close attempt (10 seconds by default); partial progress does not
restart it, and timeout preserves `context.DeadlineExceeded`. Owned machine
credentials shut down only after both infrastructure children and all LDAP
dependents drain. Injected/shared credential owners are never shut down by
the domain. Concurrent callers serialize retry attempts; a successful child
is not closed again, and an earlier timeout is not latched after clean drain.

Finish `Start` before calling `Close`. Infrastructure ensure/startup ownership
is synchronized with close, including a start already in progress; canceled
ensure waiters cannot start listeners after acquiring the startup lock.
Release LDAP leases and honor cancellation; do not call `Close` from work
that it must join. These worker/LDAP wait budgets are not a new whole-domain
shutdown deadline: domain background joins, socket close and listener-loop
joins retain their existing completion contracts. There is no forced goroutine
termination or automatic background retry.

Managed DNS/Kerberos listeners enforce `allowed_clients` immediately after
successful TCP accepts and UDP reads, before connection/request admission,
frame processing, per-request copying or dispatch. Denied TCP peers are closed
(including idle peers); denied UDP packets are silently dropped. Refusal does
not stop the endpoint or count as admission-capacity rejection. With no
explicit CIDRs, only loopback clients on loopback-bound endpoints are allowed;
non-loopback binds require explicit CIDRs. Legacy constructors without a
managed endpoint retain their existing behavior and do not provide this
configured ingress policy. These checks complement, rather than replace,
host firewall and protocol authentication policy.

Unix listener accept failures are explicit: permanent errors stop the listener;
temporary errors retry with a shutdown-interruptible delay from 5 milliseconds
up to 1 second. In-flight authentication borrows its LDAP client through
completion, so topology retirement does not prematurely close that attempt;
password authentication remains single-attempt and is never replayed.

Self-managed Unix socket setup uses the request timeout and is cancelled by
`Stop`. Temporary directory ownership must be restored before startup succeeds;
restoration and rollback have independent shutdown budgets so cancellation
does not suppress cleanup. Failed startup is terminal for that Server instance.
Cleanup errors preserve all causes and failed ownership state for a subsequent
`Stop`; repeated `Stop` returns its cached cleanup result. Only owned socket
paths and newly created empty final directories are removed, never pre-existing
directories or recursive trees. Non-root setup/cleanup still requires explicit
passwordless sudo permissions, including `rmdir` for owned-directory cleanup;
no host privilege policy is installed automatically. Commands retain at most
8 KiB of output. Pre-bound listener startup bypasses this setup path.

Cached Domain identity, reverse mapping, membership and enumeration work
observes request cancellation between records/pages and before returning
results, including while waiting for group-index refresh admission.
Cancellation returns no partial identity payload and does not bypass mapping
uniqueness/revision checks or count as a persistence failure. The legacy
best-effort DN-to-name helper returns no name on cancellation.

### DC Health and Recovery (R3)

Domain LDAP reads start with one preferred candidate. At most one additional candidate is attempted, either after a retryable failure or as a delayed hedge after 100 ms. Each attempt has a 2-second budget within the existing 5-second total; losing work is canceled and joined. Set `ldap.disable_read_hedge: true` to disable delayed hedging on the next validated reload while retaining sequential failover, health feedback, deadlines and generation guards. Password authentication always submits to one leased DC and is never hedged or retried.

The router tracks health independently for DNS, Kerberos and LDAP. Typed transport, timeout and unavailable/busy failures enter exponential backoff starting at 250 ms, with 20% jitter and a hard 30-second cap. Only one half-open probe is admitted; two successful outcomes restore healthy status. Valid authorization, credential-rejection and not-found responses establish reachability rather than marking a DC dead. Caller cancellation does not poison health. Selection prefers health, then site and SRV priority, with relative SRV weights within each group. Candidates older than 15 minutes require single-probe revalidation before concurrent reuse.

Discovery is coalesced per domain, with independent caller cancellation, a 5-second flight budget and 30-second successful/1-second failed refresh cooldowns. Recovery invalidates only discovery SRV records and known DC addresses, preserving unrelated caches. LDAP binds are coalesced per host; changed addresses retain the working client until a replacement is probed, removed endpoints retire matching clients, and old results cannot retire replacements or publish obsolete binds. Reconnects use snapshot IPs while retaining the hostname for TLS and Kerberos SPNs. A single lifecycle-owned worker retries unknown/degraded/unavailable LDAP recovery once per second, subject to endpoint backoff and a two-candidate probe/refill limit within a 5-second run budget. Retained unhealthy connections receive a bounded root-DSE probe; transport failures retire only the matching generation. Rejected machine credentials/authorization do not trigger automatic bind retries.

`Domain.RuntimeHealth` exposes status, reason, generation, revision, timestamp and next probe; `Domain.StartupMilestones` preserves startup history separately. Readiness can degrade and recover. Canceled waiters unregister, stopped waiters wake with an error, and old lifecycle/revision events are rejected. User hooks have four concurrent dispatch slots; excess events are dropped rather than creating an unbounded queue. Hooks must return promptly, since Go cannot terminate a blocked callback. Kerberos lifecycle is described below; full live qualification remains R0.3.

### Cache Freshness and Migration (R4)

DNS A/AAAA/SRV/PTR answers retain wire TTLs, CNAME chains, response status and authority. SOA-backed NXDOMAIN/NODATA expire at the smaller SOA TTL/minimum, capped by `dns_cache.negative_ttl_mins`. SERVFAIL, timeout, cancellation and TTL-zero replies are not cached. DNSSEC validation is not implemented and composed replies do not assert authenticated data. Queries use four active upstream attempts, at most 32 candidates per tier, a 2-second attempt budget and a 5-second total budget. Fallback starts after its configured delay from query start; a zero delay in the resolver API starts it immediately. Cached TTLs age on every response and persisted packets are revalidated at restart.

The optional `cache_limits` block in [config.yaml.example](config.yaml.example) defaults to 4,096 DNS entries/16 MiB, 10,000 LDAP records/64 MiB, 1 MiB per LDAP record, a 300-second LDAP TTL and 4,096 watched DNs per domain. Zero/omitted fields select defaults; invalid or incompatible limits are rejected. Restart to apply changes. LDAP indexes have separate limits of six entries per record and one-quarter of the record byte budget. Non-authoritative domain hints are bounded to 16,000 entries/16 MiB; only bounded, expiring enumeration timestamps are persisted. These are logical payload limits, not RSS or database-file-size guarantees; bbolt can retain free pages. Whole-process capacity qualification remains R8.

Configuration allows 1-1,000,000 DNS/LDAP entries, 4 KiB-1 GiB per cache,
1 KiB per LDAP record up to its pool size, 1-86,400 seconds for LDAP TTL,
and 1-100,000 watched DNs. Zero still selects the individual default: a small
explicit LDAP pool must also specify a record cap that fits it.
[Cache configuration](pkg/config/cache_limits.go) validates before converting
seconds to a duration and supplies the same normalized policy to bootstrap,
proxy generations and service reporting. LDAP defaults/minima belong to
[the cache owner](pkg/ldapcache/store.go); DNS defaults/bounds belong to
[the wire cache](pkg/dns/wire.go). The low-level LDAP API intentionally has no
configuration upper ceiling, and domain watch fallback still treats a
nonpositive limit as default; neither relaxes configuration validation.
Protocol framing caps, password-cache policy and test deadlines are separate
contracts, not aliases of these retention settings.

LDAP objects and identity indexes are updated transactionally and scoped by domain. Explicit projections clear requested-but-absent attributes; unrelated updates do not renew membership freshness. Expired records/attributes and index-only membership hints cannot authorize access. There is no stale-identity fallback during an outage: fresh cached identity data remains usable only until its TTL, then lookups require a working directory. Legacy cached enumeration is best-effort over currently fresh records, not proof of a complete directory inventory; expiry/eviction can omit entries. New native/SSSD session enumeration instead requires a complete bounded authoritative search and invalidates snapshots on source/generation changes. Password authentication always contacts AD and is never satisfied from cached identity data.

Refresh uses an explicit attribute projection, 500-entry pages, at most 100 pages and a 5-second flight budget. Checkpoints belong to one DC, naming context and invocation ID; they advance only after all pages and durable writes succeed. Cancellation, client replacement, repeated/missing paging cookies, identity reset and write failure leave the checkpoint unchanged. Invocation changes, USN regression or aged checkpoints trigger a full resync. Tombstones/GUID renames remove old identity indexes. Complete resync removes absent records conservatively; replication lag can therefore cause a cache miss rather than preserve a potentially revoked identity. Large directories exceeding the page/time budget fail without advancing, and require separately qualified sizing.

The daemon stores all bbolt cache payloads as CBOR in `adbind-cbor-v1.db`. It does not read or migrate the old JSON cache (`adbind.db`). Authoritative LDAP records/indexes and refresh checkpoints still use schema v2; DNS wire packets use a separate v1 namespace.

On upgrade, leave the old file untouched and start with reachable bootstrap DNS and AD so the new cache can populate. For a rebuild or rollback, stop the daemon, privately back up its persistence directory, and move aside the cache file used by the version you are about to start (`adbind-cbor-v1.db` for CBOR, `adbind.db` for JSON). Do not rename a cache across formats or restore an old identity-cache snapshot to regain offline authorization. Rebuilding also clears cached discovery and ticket-display metadata. Cold-cache directory operations are unavailable until the network recovers.

Rolling back to pre-R4 code also loses cache freshness guarantees and requires an explicit security review.

Persistence errors are visible independently of debug logging: bounded warnings
and JSON `/metrics` persistence counters use only fixed area, operation, and
error categories. DNS and valid live LDAP results survive optional cache-write
failure; failed/corrupt authoritative cache scans return errors, never partial
complete-looking lists. Wire-cache mutation failure disables that cache
instance's disk fallback to avoid resurrecting old answers. See
[persistence diagnostics and recovery](DEPLOYMENT_GUIDE.md#persistence-diagnostics-and-recovery).

### Kerberos Lifecycle (R5)

Each managed cache defaults to 16 retained/in-flight client slots and a 15-minute TTL, shortened to the authenticated TGT's expiry. Retired borrowed clients still consume slots; when every slot is borrowed, creation fails rather than exceeding capacity. Idle clients are evicted by last use. Each factory briefly owns a keytab login client while transferring its authenticated `CCache` snapshot into a non-renewing client; the temporary login client is always destroyed. Native client creation and operations have five-second budgets. Whole-process sizing, including multiple operation-owned caches, remains R8.

Client identity includes principal, realm, keytab contents, configuration generation, crypto policy, SPN policy and KDC override. Observed keytab-content changes retire the prior generation and cancel its pending creation; delayed old readers cannot publish afterward. The cache detects changes on acquisition; the daemon also polls these inputs through R6 reconciliation. Factories run outside the cache mutex and coalesce per key. One canceled waiter does not cancel other borrowers; the last pending waiter cancels its factory, and later callers can recover after it drains.

Use `Service.AcquireClient`, `ClientLease.Use`, and `ClientLease.Release` for explicit ownership. `Use` serializes all native client/config operations; do not operate on or retain `lease.Client` outside its lifetime. `Clear` retires resources without destroying active users. `Shutdown(ctx)` reports a drain timeout/cancellation and can be called again after borrowers release. Factories and callbacks must cooperate with context cancellation. The compatibility `ClientCache.GetOrCreate` pins raw clients until cache close and is deprecated for new callers; raw `Service.GetOrCreateClient` is restricted to operation-owned services. Delete every returned GSSAPI context, including probes; the TLS bind helper does so on return. `DialSealed` consumes its context: failed setup deletes it, and successful setup transfers ownership to the returned LDAP connection until close.

Both LDAP and diagnostic paths use one ticket-backed GSSAPI adapter. It requires a matching AP-REP authenticator timestamp, AES keys, valid integrity/sequence checks and one-use context state. TLS authentication selects the offered no-SASL-layer bit; explicit sealing selects confidentiality and rejects weaker offers. SASL negotiation tokens are integrity-protected, not sealed; post-bind records in sealing mode must be confidential. Unknown flags, wrong direction/subkey/sequence, tampering, replay, invalid framing and exhausted counters fail closed and dispose the context. The pre-client bind exchange prevents a live LDAP reader from consuming SASL frames as BER. A configured home-realm KDC override never routes foreign-realm requests to the home DC.

Sealed tokens and handshake frames are capped at 1 MiB; outgoing records also respect the peer's advertised maximum, including the 60-byte AES CFX overhead. Fragmentation, stream residuals and concurrent LDAP requests are supported. Setup retains the existing two-second transport steps within the five-second constructor budget. Only the message key remains after negotiation: setup leases/credentials are released without waiting for connection close. Close interrupts reads, erases owned keys and plaintext residuals, and is idempotent.

Only whitelisted ticket metadata is extracted through the fork's supported `Client.CCache()` API. Exported key/ticket/auth-data copies and owned snapshots are erased after use; no credential snapshot is logged or persisted. Display records use `krb5:display:v2:`, are scoped to the authenticated TGT identity, and are limited to 512 records of at most 2 KiB with at most 24 hours' validity. Historical `krb5:ticket:v1:`/`krb5:tgt:v1:` records are ignored, not upgraded. Persisted expiry is never proof of usable credentials: live expiry queries require a live client. Cache rebuild/rollback follows the R4 policy above.

The explicit read-only lab test discovers the keytab principal without printing keys and uses verified StartTLS. The MIT baseline uses `/usr/bin/kinit` with a private temporary cache and a temporary client keytab containing only the selected principal's keys. Both files are removed by test cleanup:

```bash
env -u GOROOT GOTOOLCHAIN=go1.26.11 GOPROXY=off \
  ADBIND_LIVE_AD_DOMAIN=eu.example.com \
  ADBIND_LIVE_KEYTAB="$PWD/krb5.keytab" \
  go test -race ./pkg/krb5 -run '^TestLiveADReadOnlyInterop$' -v -count=1 -timeout=120s
```

Keep these variables unset for the offline gate. Set optional `ADBIND_LIVE_LDAP_CA_FILE` to an additional PEM CA bundle when host trust is insufficient; this fixture now uses the shared W04 transport policy. Keytabs are Git-ignored and must be protected by local file permissions. On 2026-10-06, home-realm TGT/burst, verified-TLS mutual SASL, AES256 TGS reuse, TTL retirement/reacquisition, native worker teardown and the isolated MIT AS baseline passed. Referrals and mutual SASL to `us.example.com` passed in earlier read-only runs, but the final certificate-verified cross-realm run failed closed: both sampled foreign candidates presented certificates expired on 2022-05-25. Renew the foreign certificates and rerun; do not disable verification. Live SPN/password/keytab mutations and wrong-password/Samba parity were not authorized, and actual AD ticket-lifetime expiry was not observed. Full R0.3/R5 promotion remains pending.

With MIT `kinit` installed at `/usr/bin/kinit`, run `ADBIND_TEST_MIT_KINIT=1 go test ./pkg/krb5 -run '^TestMITKeytabBaselineLoopback$'` to verify the MIT baseline against a loopback KDC using synthetic keys, without contacting AD.

W05's narrower consenting-lab fixtures exercise only read-only bind/search/paging,
sealed connection reuse, and the independent verified-TLS password transport
(without performing a password bind):

```bash
env -u GOROOT GOTOOLCHAIN=go1.26.11 GOPROXY=off \
  ADBIND_LIVE_AD_DOMAIN=eu.example.com \
  ADBIND_LIVE_KEYTAB="$PWD/krb5.keytab" \
  go test -race ./pkg/krb5 ./pkg/ldapclient \
  -run '^TestLiveADSealed(Client)?ReadOnly$' -v -count=1 -timeout=120s
```

On 2026-10-07 both fixtures passed three repetitions. `tls_gss_seal` is checked
for explicit rejection, not reported as working AD double-layer protection.

### Runtime Reload and Host Ownership (R6)

One reconciler owns the active NSS/LDAP, DNS and Kerberos generation. Every request borrows its generation until completion. Replacement LDAP/GSSAPI resources are built and RootDSE-probed before publication; DNS routes, KDC IPs and Domain router policy are copied rather than following mutable desired topology. Preparation has a 20-second budget and a final input fingerprint fence. Failed preparation or host commit keeps the previous generation selected. At most two retiring generations remain alongside the current generation and one preparation; both borrowed owners and blocked destructors consume that capacity. Protected proxy/native runtimes dispose asynchronously, while the compatibility manager retains its synchronous retirement behavior. Capacity exhaustion fails rather than destroying active borrowers.

Every two seconds the daemon checks semantic config, keytab and CA contents, DC IP/SRV/site/trust state and local interface addresses. Formatting-only YAML edits do not reload. `SIGHUP` forces a retry; transient failures back off from 30 seconds to five minutes. Host-commit and credential/authorization failures wait for changed inputs or explicit reload. CLI SPN overrides remain applied after reload. Unknown YAML keys, multiple documents, oversized/nonregular inputs and recursive localhost KDC overrides are rejected.

LDAP settings other than `base_dn`, and Kerberos credentials/SPN/KDC settings, are reloadable. `ldap.tls_ca_file` selects a PEM trust bundle; without it, Linux reloads `/etc/ssl/certs/ca-certificates.crt` when available. Verification is never disabled. Domain/discovery settings, LDAP naming context, socket/protocol, service/cache limits, DNS policy and host-integration policy require restart. A rejected restart-only change is reported without changing the active generation.

[Configuration planning](pkg/config/config.go) keeps parsing, defaults and
validation ordered. `ParseOfflineConfigPlan` neither discovers a missing domain
nor resolves credential metadata; `ParseRuntimeConfigPlan` may read the controlled
join binding but does not discover a domain. The compatibility
`ParseConfigPlan` path still defers general validation for plain legacy Linux
plans, while proxy/explicit-runtime plans validate during parsing. Do not treat
a parse-only legacy result as runtime admission.
`ValidatePlan` does not construct/match cached LDAP trust or stat the machine
keytab. Runtime `Validate` retains backend, trust, runtime-policy, common-policy,
authentication and protocol error precedence, including filesystem causes.
It may cache trust before a later rejection; only install a candidate after
validation and generation preparation succeed.

Host integration is **disabled by default**, including SSH. Explicit `host_integration` policy uses a private `0700` state directory, exclusive process lock and durable `0600` ownership journal. Existing administrator content, mode, UID and GID are preserved and restored exactly; newly owned includes are removed. Failed writes or validation restore the previous managed generation. Restart recovers interrupted transactions before applying a new plan. External edits are never overwritten: conflicts leave the journal for administrator resolution. Keep the journal private and do not delete it to suppress a conflict.

Kerberos and SSH use exclusive owned includes. Administrators must first enable their directories in the existing parent files; SSH declarations must precede any `Host`/`Match` block. Parent files are not rewritten. SSH additionally requires working `sshd -t` and `systemctl reload ssh.service`; failure triggers file rollback and a bounded reload of restored state. Verify include precedence and effective SSH policy on the designated deployment host. A pre-existing unowned include is refused.

Direct resolver ownership is only for a plain administrator-managed file with a reachable nonloopback bootstrap nameserver. Symlinks and rename-incompatible bind mounts fail closed; for NetworkManager/systemd-resolved, use administrator-managed platform configuration instead, with direct ownership disabled. Both UDP and TCP must bind before a proxy is considered ready, and KDC routes must exist before rendering Kerberos/SSH integration. Internal discovery and pinned LDAP dialing do not depend on these host proxies.

Preview without listeners, journal ownership or host writes:

```bash
adbind --config config.yaml --host-config-dry-run
```

Dry-run uses the bounded offline config parser: provide an explicit domain;
it does not discover a domain, load keytabs/join identity, initialize logging,
flush caches or start profiling/listeners. Runtime flags do not activate those
features during preview; certificate-management flags cannot be combined with
it. An enabled resolver plan still reads its configured administrator baseline.
Missing/invalid policy or failed/short preview output returns an error; valid
text and ordering are unchanged. Preview checks rendering/readiness assumptions,
not real bind availability, AD authentication, include precedence or service
activation. Offline generation/failure/borrow, loopback proxy and temp-directory
crash/conflict tests qualify implementation behavior. Actual daemon reload
under live AD traffic and privileged disposable-host activation/recovery were
not run; R0.3/R5 live blockers remain unchanged.

On Unix, `adctl spn add`, `list` and `del` also fail explicitly if their result
report cannot be written completely. An error saying the operation completed
but result output failed means **only reporting failed**: AD/keytab changes
may already be committed. Output can be partial; do not automatically retry a
mutation or infer rollback from its exit status. Inspect current state first,
for example with `adctl spn list` and approved directory administration tools.
The commands never replay an operation merely because its output failed.

### Protocol Contract (R7)

Production handler generations use Domain for reads and an explicit single-submission authentication backend. Native opcode mappings, unsupported operations, enumeration and machine-verification limits, replay exceptions, ABI measurements and fuzz/native-client evidence are documented in [PROTOCOL_COMMANDS.md](PROTOCOL_COMMANDS.md). Unsupported native commands return ERROR on the wire; internal replay aliases are not native opcodes. Complete Samba/AD parity is not implied.

The production compatibility handler validates user and group name qualifiers
through the typed identity service. Standalone legacy handlers retain their
replay conventions, including the legacy group-ID response tail; production
does not emit that tail.

Legacy user and group list commands keep separate 30-second reply caches.
Production uses the typed identity service instead of these reply caches.

### Offline Development Gate

Use Go 1.26.11 and a C compiler for the race detector. Linux InfoPipe tests also
require `dbus-daemon` on PATH (the `dbus-daemon` package on Debian/Ubuntu);
they start isolated temporary buses, never the host system bus. Prepare
dependencies and the pinned linter explicitly before running offline:

```bash
env -u GOROOT GOTOOLCHAIN=go1.26.11 go mod download  # network preparation
env -u GOROOT GOTOOLCHAIN=go1.26.11 go mod tidy -diff
env -u GOROOT GOTOOLCHAIN=go1.26.11 go -C ad mod download
env -u GOROOT GOTOOLCHAIN=go1.26.11 go -C ad mod tidy -diff
make lint-tools sdk-archive-prerequisites       # explicit online preparation
GOPROXY=off make check                          # no automatic tool installation
```

The network `tidy -diff` passes populate dependency-test imports needed by the
later offline tidy checks, without rewriting module files. Plain `mod download`
does not fetch that complete tidy closure. Avoid `mod download all` as a
substitute: it adds unrelated checksums that the tidy gate would remove.
The archive prerequisite target prepares isolated root/SDK manifests and all
six SDK plus the application consumer's tidy/test graphs. It downloads exact
graph versions, including older transitive versions selected downstream, without
changing the application's manifests. Missing test imports resolve against a
bounded manifest-derived file proxy, with configured upstream fallback only
during explicit online preparation. Offline archive qualification has no network
fallback, stages complete `.mod`/`.info`/`.zip` sets rather than incidental warm
cache files, and uses independent empty caches for SDK and application consumers
and SDK source checks. Source replacements used to discover prerequisites are
never passed to those qualification consumers.
Repository attributes keep text checkouts LF on all
platforms so Windows checkout conversion cannot invalidate tidy comparisons or
frozen fixture digests; native provider resource objects remain binary.
Native Windows CI invokes the same archive preparation before going offline.
Shared tests use native runtime profiles, canonical mock paths and socket error
codes, and close databases before deleting temporary directories. Linux
deployment-example checks run on Linux; Windows SPN tests instead verify that
unsupported host-join mutations are refused without changing active keytabs.
The DNS host-family deadline fixture uses standard synthetic time so native
scheduling cannot consume its unchanged 60 ms budget before both families start;
both attempt deadlines and complete cancellation/drain remain asserted.
Protected-directory process fixtures wait for initial metadata scans, which
can invalidate credentials and query authority independently of listener
readiness; the short credential-age test's 300 ms freshness policy is unchanged.
Native repeated race gates budget 120 seconds per package iteration, rather
than sharing one 120-second alarm across all archive-consumer repetitions.
Individual operation deadlines and single-pass package budgets are unchanged.
Credential wire controls wait for live Bind admission cleanup before checking
invalid-password refusal; a successful LDAP response alone does not end the
account's bounded cleanup reservation.
Combined credential fixtures keep the convergence phase active until canceled
peer handlers drain, so queued old Binds cannot enter a later warm-race barrier.
Native private-state handle accounting runs its unchanged 10 warm-up and 50
ownership cycles in an isolated helper process, retaining the +2 handle ceiling
without attributing unrelated suite/runtime activity to the state owner.
The dual DNS listener binds TCP first and then UDP on the same actual port;
each transport validates its own reservations and partial binds are closed.
Shared DNS fixtures reserve a common TCP/UDP port before handover: neither
transport's ephemeral allocator guarantees availability in the other namespace.
Hosted Linux check, release-candidate and SDK archive jobs pin `ubuntu-26.04`.
Native Windows qualification has a 40-minute job budget to complete all race
phases and post-job Go-cache archiving; Linux offline checks also have 40 minutes
because complete root/SDK repeated gates can exceed 30 minutes on hosted runners.
Release candidates have a 45-minute job budget for the same complete offline
qualification plus vulnerability checks, cross-platform builds, delivery
verification and provenance publication. Package and operation deadlines are
unchanged.
IPv6 multi-service wire fixtures reserve common TCP/UDP ports before endpoint
handover rather than assuming a TCP-only ephemeral port is also available to UDP.
Foreground pipe identity controls wait for published running/generation status,
not merely entry into the asynchronous engine factory; the existing three-second
startup budget and independent readiness/authorization assertions remain intact.
Protected LDAP process controls open their machine-boundary connection after
initial metadata scans, rather than reusing a readiness probe that can legitimately
expire under the unchanged listener idle deadline while those scans complete.
Source-specific Kerberos rejection tests explicitly select FILE/keytab rather
than allowing Windows SSPI fallback. Timed LDAP fixtures deliberately span a
native clock tick while retaining the positive-duration assertions.
Go 1.26.11 replaces the previous qualification toolchain to address
[GO-2026-6859](https://pkg.go.dev/vuln/GO-2026-6859) and retains the fix for
[GO-2026-6809](https://pkg.go.dev/vuln/GO-2026-6809); the Go 1.26.0 language
minimum is unchanged. Build deployed binaries with the patched toolchain.

`make check` checks formatting, module tidiness and high-signal lint, builds
all commands, then runs short tests, vet, both historical failing shuffle seeds
twice under `-race`, and three randomly shuffled race passes across
`./pkg/... ./cmd/... ./internal/...`. Formatting covers all Go files in those
three trees, including files excluded by the current platform's build tags.
The independent `ad/` SDK module is explicitly checked by `sdk-check`, with
the same format/tidy/lint/build/test/vet/race/shuffle policy and `GOWORK=off`;
root package patterns do not include it. Both modules share the pinned lint
configuration. Tidy checks each module's metadata. The four root scratch programs remain
outside the maintained build/test/lint selection.

Linux daemon tests install a small, separately owned synthetic host CA snapshot
before parallel work; child daemons inherit it. Only public CA material is
readable across fixture privilege drops, and the owner removes it after tests.
Peer CAs remain independent, including wrong-CA controls; production trust
discovery and fresh-generation fingerprints are unchanged. Explicit
`ADBIND_LIVE_AD_DOMAIN`, `ADBIND_LIVE_JOINED_IDENTITY` or
`ADBIND_QUERY_REHEARSAL=1` runs retain administrator host trust instead.
Activation exec helpers retain their parent's snapshot rather than creating an
owner that would disappear across exec. Shipped-daemon fixtures build the
explicit command package and verify its build identity, not a cwd-dependent
root example. Independent executable copies are published with Go forks
excluded until writable descriptors close. LDAP/observer reservations hold
the same exclusion for the whole pair until both sockets close: `CLOEXEC`
alone does not prevent transient inheritance at fork. The synthetic KDC owns
both UDP and TCP so valid machine authentication does not rely on immediate
ICMP refusal followed by TCP fallback; production fallback is unchanged.
These controls reduce fixture cost and inherited-descriptor races, not test
counts or deadlines. Bind handoffs against arbitrary external processes on
a shared host are still not exclusive socket activation.

`make quality` runs root and SDK formatting, tidiness and high-signal lint
without rewriting files. `make build`, `make test`, `make vet`, `make race`
and `make shuffle` retain the existing root gates; their `sdk-` counterparts
and `make sdk-check` select the SDK explicitly. Commands clear inherited `GOROOT`.

Standalone lint is pinned to [Staticcheck 2026.2.2](https://github.com/dominikh/go-tools/releases/tag/2026.2.2),
module version `v0.8.2`, verified with Go 1.26.11. It enables the complete `SA*`
bug-finding family, including tests, not the optional `S*`/`ST*` style or
`U1000` cleanup families. Missing or wrong-version tooling fails visibly;
`TOOLS_DIR=/absolute/tool/path` selects the install/check directory.
Line-local directives preserve intentional nil-context rejection tests
and the legacy temporary-Accept retry contract; there is no broad suppression
or temporary diagnostic baseline.
[golangci-lint v2.15.0](https://github.com/golangci/golangci-lint/releases/tag/v2.15.0)
runs the explicit blocking policy in [.golangci.yml](.golangci.yml).
Root, SDK and consumer Make targets and native Windows CI use the pinned
`golangci-lint-report` module-plugin binary because this profile enables
NilAway; the stock binary is retained as its builder. NilAway analyzes
`github.com/otuschhoff/adbind`, including tests, with ungrouped diagnostics.
`make lint-tools` installs both binaries; a missing plugin binary, wrong
fingerprint or failed version command fails the gate before analysis.
The blocking-policy contract pins all 37 analyzers, formatter settings, scope,
thresholds and permitted test exclusions against an independently reviewed
[policy fixture](internal/qualitygate/testdata/blocking-policy.yml). It rejects
analyzer removals and new policy overrides while allowing comments, analyzer
ordering and explicit/default-enabled tests. Deliberate policy changes require
reviewing that fixture and its negative controls, not regenerating it from the
live configuration during tests.
The expanded blocking policy still has diagnostic debt; reconciling its contract
does not make the blocking lint gate green. Its existing pinned-tool output
defaults are retained (50 issues per linter, three identical messages and
unique-by-line output); use the separate full reports below for uncapped,
duplicate-preserving inventories.
The current inventory and phased remediation are maintained in the
[consolidated review](REFACTORING.md#r4--p2-the-broader-lint-backlog-needs-contract-based-ownership),
not duplicated here.
Linux CI installs prerequisites before the offline gate; Windows 2022/2025 CI
runs equivalent native checks without removing build/test/race coverage.

The broader requested analyzer set is enabled in
[.golangci-report.yml](.golangci-report.yml), including `exhaustive`,
`gochecksumtype`, `exhaustruct_v5`, NilAway and the complexity, error, security,
modernization, allocation and logging analyzers. The official NilAway module
adapter is pinned in [.custom-gcl.yml](.custom-gcl.yml); it is compiled into
`golangci-lint-report`, not loaded as a platform-specific `.so`. The application
and SDK dependency manifests do not acquire lint dependencies.

```bash
make lint-tools                       # online: standard tools + pinned plugin build
make golangci sdk-golangci            # offline: blocking profile, with NilAway
make lint-report                      # offline: root + SDK, native GOOS/amd64
make lint-report LINT_REPORT_GOOS=windows  # Windows/amd64 analysis, not native execution
make sdk-lint-report                  # offline: SDK only
```

`make check` automatically includes root/SDK reports; `make sdk-check`
includes the SDK report. The push/PR Linux gate uses `make check-core` for
the same blocking checks without duplicating report generation. The independent
analyzer-report CI matrix runs Linux and Windows selections, uploading
the complete JSON/text diagnostics and enabled-analyzer manifest from
`lint-reports/`. `LINT_REPORT_DIR` changes that ignored output directory.
Per the adoption policy, findings are **report-only**, not a passing
zero-findings claim: only diagnostic exit status is made non-blocking.
Wrong/missing binaries or plugin versions, invalid config, loading/analyzer
errors and timeouts still fail. A JSON validator also rejects typecheck issues,
NilAway internal errors/recovered panics, incomplete results and tool warnings;
golangci-lint's report-only exit flag alone does not distinguish these failures.
Existing correctness gates remain blocking.
No new-code baseline, diagnostic truncation or duplicate-by-line filtering
is used; tests/generated sources are included, and NilAway analyzes this
repository's package prefix. Experimental NilAway struct/closure modes are
not enabled. Defaults and measured counts belong in the consolidated review.

Ordinary tests and all non-automount race packages keep a 120-second
per-package timeout. Isolated SDK consumer/composed qualification fixtures use
the test runner's existing parallelism limit to overlap independent temporary
module builds and private peers; no assertions or repeated coverage are skipped.
Copied-source consumer binaries use the release `-trimpath` convention so
identical source copies can reuse content-validated Go build-cache entries
instead of recompiling solely because a temporary directory changed.
The Linux automount fault/boundary suite runs separately
with a 300-second timeout for each repeated race invocation: one measured pass
takes about 72 seconds, two take 146 seconds, and the random gate repeats three
times. No tests, shuffle seeds or repetitions are removed. The Linux CI job has
a 40-minute overall limit to accommodate all three race invocations plus the
complete root/SDK gates and dependency checks. These are validation budgets, not daemon
request or shutdown timeouts; Windows-native checks retain their existing
budgets because the Linux-only publisher/lifecycle matrix is not selected there.

R8's bounded diagnostics, scoped capacity runner, patched toolchain, release inventory/provenance workflow and hardened deployment units are described in [R8_QUALIFICATION.md](R8_QUALIFICATION.md). R8 remains partial until its authorized lab, full-daemon 24-hour soak and signed canary rollback gates pass. `make tools`, `make security`, `make bench` and `make release` are explicit online-tooling/qualification targets, separate from the offline gate.

### Offline identity refresh availability

`make identity-availability` runs the opt-in synthetic domain qualification,
separate from ordinary tests and the release gate. It writes a new
`identity-availability.json`; an existing receipt is never overwritten. To
retain multiple runs:

```bash
GOPROXY=off make identity-availability \
  IDENTITY_AVAILABILITY_OUTPUT=/absolute/private/new-receipt.json
```

The [test-owned runner](pkg/domain/availability_test.go) uses the real paged
refresh, persistence, checkpoint and identity-candidate paths, not a live DC.
Three fresh trials use exactly 10K objects under shipped defaults
(300-second TTL, 64 MiB) and 100K under an explicit enlarged policy (512 MiB).
Each population is split across two domains. Authoritative-only initial
records expose cold candidate building and persistent restart behavior;
secondary hints are populated by actual refreshes.

Four readers cycle name/UID/GID/SID, absent and ambiguous queries against a
fixed hot user/group per domain, not a uniform walk of all objects, paced at
50 ms per reader, with `GOMAXPROCS=4`, race instrumentation off and the existing
five-second operation budget. Workloads are warm reads, two 1%-per-domain
delta waves starting one minute apart, unpaused small-delta waves for two
seconds, then full refresh. A started wave finishes even beyond its nominal
window; every workload includes one second of quiet recovery. Small-delta
stress precedes full refresh so failed full-refresh recovery cannot masquerade
as delta throughput. Missing/expired checkpoints still require the complete
synthetic source, just as a real DC would.

The receipt records exact source/dirty state, runtime, policies, attempts,
positive/negative/expected-ambiguous replies, specific revision fences,
deadlines, latency distributions, refresh progress, candidate rebuilds,
allocations and retained bytes. Its semantic fraction counts correct positive,
negative and expected-ambiguous outcomes per **attempt**, including the quiet
interval; it is not time-weighted uptime or an all-positive success rate.
Empty latency categories are `null`, not fabricated zero-latency successes.
Accounting scans are outside timed/allocation windows. Allocation totals and
heap snapshots describe the whole test process, not per-request memory;
object/index bytes, per-domain candidate accounting and database file size are
separate. Cache byte caps are not a process-memory cap.

On the measured Linux/amd64 host, both populations fit five seconds for
cold/restart reads and minute/small-delta refreshes. Full refresh fits at 10K
but times out at 100K; individual non-preemptible transactions can finish
slightly beyond the deadline. Correct revision refusals remain visible even
within budget. This is an offline operating envelope, not a production SLO,
cross-platform performance promise, live-directory or release qualification.
See [R8's measurements and remaining limits](REFACTORING.md#r8--p2-bounded-capacity-is-not-a-refreshread-availability-guarantee).
For isolated maintenance comparisons, run
`GOMAXPROCS=4 go test ./pkg/domain -run '^$' -bench '^BenchmarkIdentityAvailabilityMaintenance$' -race=false -benchmem -benchtime=1x -count=3 -cpu=4 -timeout=5m`.
These compare two/500-entry persistence, legacy-index rebuilding and candidate
rebuilding with setup excluded; they are not end-to-end availability results.

### Complete candidate delivery

`RELEASE_VERSION=vX.Y.Z make release` produces seven required publication files:
raw Linux amd64 `adbind`/`adctl`, the module inventory `sbom.cdx.json`,
`adbind-vX.Y.Z-{linux-amd64,linux-arm64,windows-amd64}.zip`, and `SHA256SUMS`.
The packager validates all six payloads before atomically finalizing checksums.
With the pinned toolchain, use
`go run ./cmd/release-package -verify-delivery -version vX.Y.Z` to recheck
the complete `dist` set against this checkout without writes.

Every archive includes canonical operator documents, two command/target/version-
checked executables and their binary-bound CycloneDX inventories. The legacy
raw commands exactly match the Linux amd64 archive. The separate module
inventory describes source/module dependencies, not individual binary bindings;
its source version is available only when VCS metadata is present.
Validation checks all payload hashes, exact manifests and reproducible ZIP
bytes; unlisted staging files are never publication subjects.
The operator allowlist also includes
[LINUX_QUERY_PROTOCOL_DESIGN.md](LINUX_QUERY_PROTOCOL_DESIGN.md) and the sanitized
[LINUX_QUERY_SUPPORT.json](LINUX_QUERY_SUPPORT.json): eight exact original-client
tuples, extension availability, binary hashes and protocol limits, restricted
to a Linux amd64 query server. `make query-support` checks the catalog against
frozen source references without rewriting it; collection and delivery
verification reject stale catalogs too. Neither an arm64 cross-build nor this
catalog certifies native arm64 clients, booted hosts or live AD.

The manual [query qualification workflow](.github/workflows/query-qualification.yml)
is separate from unprivileged PR checks. Configure the protected environment and
dedicated fixture runner before dispatch; see the
[operator setup and exact local reproduction](DEPLOYMENT_GUIDE.md#cirelease-query-qualification-lq083).
It measures capacity and runs one normal plus three actual nested-race
container matrices. Configuration/local reproduction is not a hosted CI run.

Candidate CI uses the same exact allowlist for direct provenance and uploads:
`adbind-linux-amd64` retains the raw files and adds its ZIP;
`adbind-linux-arm64` and `adbind-windows-amd64` contain their ZIPs.
Each group includes the complete checksum manifest. A platform group is a
subset, not a complete release; verify its selected files against externally
trusted checksums/provenance before use. GitHub does not support hosted artifact
attestations for user-owned private repositories. In that context only, CI
explicitly warns, labels its summary UNATTESTED and appends `-unattested` to
artifact group names; all qualification, vulnerability and exact-delivery
checks remain mandatory. Repository visibility is unchanged. Other repository
contexts retain mandatory hosted attestation and fail if it is unavailable.
Checksums, SBOMs and build metadata are not substitutes for trusted signed
provenance; unattested candidates do not satisfy signed promotion gates.
Local checks do not issue hosted OIDC
attestations or qualify live AD, native platforms, soak or promotion.

`go run ./cmd/adbench analyze --input samples.jsonl --limits limits.json` analyzes
existing private daemon-observation artifacts offline with mandatory explicit
budgets. See [input, limits and report semantics](R8_QUALIFICATION.md#offline-daemon-evidence-analysis).
Passing evidence checks never qualifies a release; Phase 5 live gates remain
blocked pending designated targets and explicit authorization.

The gate uses loopback DNS/TLS and synthetic traces generated by [pkg/testutil/strace.go](pkg/testutil/strace.go). It needs no AD credentials, privileged ports, local configuration, or ignored captures. Root-level scratch programs and `integration`-tagged lab tests are intentionally outside this scope. The latter may modify host state and must run only on a designated disposable lab host. CI runs the same gate from a checkout. Command source, including `cmd/adctl`, is tracked; root binaries and private captures remain ignored.

### Requirements

- Go 1.26.0 or later (Go 1.26.11 selected by the module toolchain)
- Access to an Active Directory LDAP server
- LDAP service account with read permissions
- [xc](https://github.com/joerdav/xc) task runner (optional, for build tasks)

### Configuration

Create a configuration file (default: `./config.yaml` or specify with `-config` flag):

```yaml
# Minimal configuration using the joined machine's keytab
domain:
  dns_domain: example.com  # Your AD domain

ldap:
  use_tls: true
```

**Advanced configuration with overrides:**

```yaml
# Domain settings
domain:
  dns_domain: example.com   # Required: AD DNS domain
  name: EXAMPLE             # Optional: NetBIOS name (auto-generated if not set)
  enable_cldap: false        # Optional: enable CLDAP site detection (default: false)

# LDAP configuration
ldap:
  server: ldap://dc.example.com:389  # Optional: auto-discovered via DNS SRV
  base_dn: DC=example,DC=com         # Optional: auto-generated from dns_domain
  use_tls: true

# Socket path (optional)
socket_path: /var/run/samba/winbindd/pipe

# Protocol version (optional)
# Supported: 31, 32, 33
protocol_version: 33
```

**Configuration Options:**

**Required:**
- `domain.dns_domain` - AD DNS domain name (e.g., `example.com`)

**Authentication:**
Directory queries use the machine's Kerberos/GSSAPI credentials. The default keytab is `/etc/krb5.keytab`; the default principal is `<SHORTNAME>$@<REALM>`. Override these with `kerberos.keytab`, `kerberos.principal`, and optionally `kerberos.service_spn`. The legacy `bind_dn` and `bind_password` fields do not select a simple-bind directory backend.

User password verification uses a separate, certificate-verified StartTLS connection and requires `ldap.use_tls: true`. There is no plaintext fallback.

**Optional (auto-discovered):**
- `domain.name` - NetBIOS domain name (defaults to uppercase first part of dns_domain)
- `ldap.server` - LDAP server URL (auto-discovered via DNS SRV records for `_ldap._tcp.dc._msdcs.DOMAIN`)
- `ldap.base_dn` - Base DN for searches (auto-generated from dns_domain, e.g., `DC=example,DC=com`)

**Optional (other):**
- `socket_path` - Unix domain socket path (default: `/var/run/samba/winbindd/pipe`)
- `ldap.use_tls` - Enable verified StartTLS for LDAP; must be true for password authentication (omitted/false disables password authentication)
- `protocol_version` - Winbind protocol version (31-33, default: 33)
- `domain.enable_cldap` - Enable CLDAP site detection (default: false, uses subnet scan when disabled)

### Optional CLDAP site discovery

`domain.enable_cldap` remains **false by default**. When enabled in the domain
metadata scanner, site discovery tries CLDAP against the connected DC, then
LDAP rootDSE `msDS-SiteName`, then the existing subnet mapping. The LDAP value
describes the connection endpoint and need not be the client's actual site.
No CLDAP request authenticates a user, changes directory state or proves the
DC's identity: UDP discovery is unauthenticated and must not establish trust.

The supported wire profile is a base-object rootDSE LDAP search over **UDP/389**,
requesting `Netlogon` with binary `NtVer=0x00000006`. With no domain filter the
DC selects its default naming context. The decoder accepts the extended
`NETLOGON_SAM_LOGON_RESPONSE_EX` profile (opcodes 23/25, returned version 5,
eight compressed names and both `0xffff` tokens). Optional IP/closest-site
extensions and older NT4/NT5 response layouts are not requested or guessed:
unsupported responses fail explicitly and allow the normal LDAP fallback.
Both entry and successful `SearchResultDone` are required, in one or two
datagrams, with the matching message ID; an incomplete search is not success.

Resolution, dialing and all UDP I/O share a **5-second** budget and inherit
caller cancellation. There is no retry or reconnect. Each datagram is limited
to **4,096 bytes** (oversize/truncation is rejected); BER is bounded before the
dependency decoder runs, and names are limited to 255 decoded bytes with
validated label boundaries and acyclic backward compression pointers.
Cancellation is terminal for fallback and checked before publishing a completed
site scan; a CLDAP-only failure or timeout may still use LDAP/subnet detection.
Error causes remain inspectable.

**API migration:** `CLDAPPing` and `ADClient.GetClientSiteViaCLDAP` remain
available; use `CLDAPPingContext`, `GetClientSiteViaCLDAPContext`, or an
`ADClient.WithContext` clone to supply cancellation. A nonempty `clientAddr`
now binds an actual local source IP rather than being silently ignored; leave
it empty for route-selected addressing. It cannot assert or spoof a different
client's address. The scanner uses a locally enumerated address, not a DNS
guess of its hostname. `ComputerName` now contains the DC's DNS name,
`DomainName` its NetBIOS domain, and `CommandVersion` the returned version
bitmap. Guessed legacy header fields and `DcGUID` remain source-compatible
but deprecated/zero; EX carries `DomainGUID`, not a DC GUID. Parsing/search
failures return errors, not a synthetic `Result` status.

The implementation is qualified with independent specification-derived wire
fixtures, an independent DNS-name decoder, private UDP peers, truncation/race
controls and fuzzing. This is **not live Windows/Samba AD interoperability
certification**. Wire references:
[LDAP ping](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/895a7744-aff3-4f64-bcfa-f8c05915d2e9),
[LDAP over UDP](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/3fad0ec9-414c-432a-ba0b-837c74091dd6),
[extended response](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/8401a33f-34a8-40ca-bf03-c3484b66265f),
[name compression](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/b0ef9479-78d8-40c1-b6d2-0baad834ed39).

### Kerberos/GSSAPI Authentication

**adbind** supports Kerberos GSSAPI authentication as an alternative to simple bind. This is more secure and aligns with enterprise AD best practices.

**Configuration example:**

```yaml
domain:
  dns_domain: example.com

# Kerberos authentication (replaces bind_dn/bind_password)
kerberos:
  keytab: /etc/adbind/adbind.keytab
  principal: host/server.example.com@EXAMPLE.COM

ldap:
  use_tls: true  # Recommended with Kerberos
```

**Setup steps:**

1. **Create service principal in AD:**
   ```powershell
   # On AD domain controller
   setspn -A host/server.example.com@EXAMPLE.COM adbind-service
   ```

2. **Generate keytab:**
   ```powershell
   # Export keytab for the service account
   ktpass -out adbind.keytab -princ host/server.example.com@EXAMPLE.COM `
          -mapUser adbind-service -pass * -ptype KRB5_NT_PRINCIPAL
   ```

3. **Deploy keytab:**
   ```bash
   sudo cp adbind.keytab /etc/adbind/
   sudo chmod 600 /etc/adbind/adbind.keytab
   sudo chown root:root /etc/adbind/adbind.keytab
   ```

4. **Configure adbind** with Kerberos settings (see example above)

**Auto-discovery:**
- KDCs are automatically discovered via DNS SRV records (`_kerberos._tcp.dc._msdcs.DOMAIN`)
- Internal Kerberos needs no host krb5.conf rewrite; host applications require explicitly enabled owned includes

**GSSAPI Implementation:**
Ticket-backed SASL GSSAPI authentication uses the enhanced go-ldap fork with:
- Complete RFC 4752 SASL GSSAPI mechanism support
- AP-REQ/AP-REP token exchange
- GSS-API token wrapping and verification
- RFC4752 no-security-layer selection; verified TLS is required for post-bind transport protection

### Running the Service

**Standalone:**

```bash
# Run with default config (./config.yaml)
./bin/adbind

# Run with custom config
./bin/adbind -config /etc/adbind/config.yaml

# Show version
./bin/adbind -version

# Debug Kerberos authentication
./bin/adbind --debug-krb5 --debug-gssapi-auth

# Debug LDAP request/response traffic
./bin/adbind --debug-ldap
```

**Debug Flags:**

When troubleshooting Kerberos/GSSAPI authentication, use these flags for detailed logging:

- `--debug-krb5` - Log Kerberos exchange metadata, never keys or credential/token payloads
- `--debug-gssapi-auth` - Enable detailed GSSAPI auth logging (LDAP server, SPN selection, ticket details)
- `--debug-gssapi-spn-candidates` - Log GSSAPI SPN candidates
- `--debug-ldap` - Record bounded LDAP direction/length/timing metadata; never record packet payloads

Example with debug logging:
```bash
./bin/adbind -config /etc/adbind/config.yaml --debug-krb5 --debug-gssapi-auth --debug-ldap 2>&1 | tee debug.log
```

**As systemd service:**

**Recommended: systemd socket activation (root-owned socket, unprivileged service):**

1. Create a socket unit at `/etc/systemd/system/adbind.socket`:
```ini
[Unit]
Description=adbind socket

[Socket]
ListenStream=/var/run/samba/winbindd/pipe
SocketMode=0777
SocketUser=root
SocketGroup=root

[Install]
WantedBy=sockets.target
```

2. Create a service unit at `/etc/systemd/system/adbind.service`:
```ini
[Unit]
Description=adbind - Active Directory authentication service
After=network.target
Requires=adbind.socket

[Service]
Type=simple
ExecStart=/usr/local/bin/adbind -config /etc/adbind/config.yaml
Restart=always
RestartSec=5
User=adbind
Group=adbind

[Install]
WantedBy=multi-user.target
```

3. Enable and start:
```bash
sudo systemctl daemon-reload
sudo systemctl enable --now adbind.socket
sudo systemctl enable --now adbind.service
```

**Running without systemd socket activation:**

When not using systemd socket activation, adbind uses passwordless sudo to manage socket directory ownership.
Configure passwordless sudo for the mkdir, chmod, and chown commands to allow adbind to create the socket directory with proper ownership (root:root 0755).

When adbind creates the socket itself (non-systemd), it removes the socket on clean shutdown and refuses to start if the socket path already exists.

1. Copy binary to system location:
```bash
sudo cp bin/adbind /usr/local/bin/
```

2. Create config directory and file:
```bash
sudo mkdir -p /etc/adbind
sudo cp config.yaml.example /etc/adbind/config.yaml
sudo chmod 600 /etc/adbind/config.yaml
sudo nano /etc/adbind/config.yaml
```

3. Create systemd service file at `/etc/systemd/system/adbind.service`:
```ini
[Unit]
Description=adbind - Active Directory authentication service
After=network.target

[Service]
Type=simple
ExecStart=/usr/local/bin/adbind -config /etc/adbind/config.yaml
Restart=always
RestartSec=5
User=root

[Install]
WantedBy=multi-user.target
```

4. Enable and start:
```bash
sudo systemctl daemon-reload
sudo systemctl enable adbind
sudo systemctl start adbind
sudo systemctl status adbind
```

5. View logs:
```bash
sudo journalctl -u adbind -f
```

### NSS Configuration

Configure `/etc/nsswitch.conf` to use winbind for name resolution:

```
passwd:         files winbind
group:          files winbind
shadow:         files winbind
```

The native Winbind and SSSD NSS responders process requests sequentially on each
connection. They apply a socket I/O timeout to each request read and reply write,
and a separate request timeout to dispatch. On Linux, a full Unix peer disconnect
cancels active work; a write-side half-close still allows the pending reply.
Winbind requires interface negotiation before other commands; SSSD does not.

### PAM Configuration

Configure PAM for authentication. Edit `/etc/pam.d/common-auth` (Debian/Ubuntu) or `/etc/pam.d/system-auth` (Red Hat/CentOS):

```
auth    sufficient      pam_winbind.so
auth    required        pam_unix.so use_first_pass
```

### Testing

**User lookup:**
```bash
# By username
getent passwd username
getent passwd DOMAIN\\username

# By UID
getent passwd 10000
```

**Group lookup:**
```bash
# By group name
getent group groupname

# By GID
getent group 10001
```

**Authentication:**
```bash
# Test login
su - username
```

### Strace Decoder Helper

Decode wbinfo strace logs and print a field-by-field packet breakdown. `show`
and `compare` are offline; only `live-test` contacts a selected endpoint.

```bash
go run ./cmd/strace-decode show --file recording.strace
go run ./cmd/strace-decode compare --ref-file reference.strace --file recording.strace

# Replay only against an intentionally selected test socket.
go run ./cmd/strace-decode live-test --file recording.strace \
  --socket /absolute/private/test/winbind.sock --timeout 5s
# Alternatively: --config /absolute/private/test/config.yaml (not --socket too).
```

Check the exit status before using a decoder report: a failed stdout write
can leave a partial report. `live-test` stops before sending another request
if report output fails. A failed report does not undo requests already sent.
Generated help also exits nonzero if it cannot be written. If error usage
cannot be written, the original command error still applies.
Shell completion scripts and queries exit nonzero on incomplete output.

Use regular capture files for `--file` and `--ref-file`; symlinks to
regular files are accepted. Each command checks the opened file before
scanning. On Unix, a named pipe (FIFO) is rejected without waiting for a
writer, even through a symlink. Non-regular inputs fail before a packet
report or replay connection can start.

If interrupted with SIGINT or SIGTERM while loading a capture, `show`,
`compare`, and `live-test` exit nonzero without a report or replay
connection. Cancellation is cooperative: it does not interrupt blocked
filesystem operations or stop report rendering once it has started. The
Unix FIFO guarantee is not a general timeout for device opens, filesystem
stalls, or opens on other platforms.

All three commands accept trace lines up to **4,210,944 encoded bytes**
each, excluding the LF or CRLF terminator. The last line can also end at
EOF. The limit budgets four characters per byte for octal escapes in a
maximum-size Winbind frame, plus syscall metadata. An oversized line
reports the file and one-based line number without printing its contents.
The decoder stops before producing a packet report or dialing for replay.
This is a per-line input limit, not a file-size limit or a change to replay
frame validation.

`--packet` selects one-based packet numbers; `--ignore-cmd-mismatch`
selects command IDs for `live-test` mismatch reporting. Both accept
comma-separated numbers and inclusive ranges (for example `1,3,6-9`).
Large ranges are stored without expanding every number. An empty packet
filter selects all packets; an empty mismatch list ignores no mismatches.
`--cmd` still accepts individual command IDs only.

In a completed `show` report, `packets:` counts the packet sections that
follow after all filters. Packet numbers are assigned after command
filtering and before `--packet` selection, so the numbers can have gaps.
Warnings are not counted as packets.

Packet hexdumps are off by default. Pass `--dump-packet` to include them in
decoded packet details; it does not override redaction.
`compare` interprets each recording with its own invocation hints and
detected protocol version. A credential-bearing packet on either side
still redacts the paired payloads.

**Replay migration and safety contract:** previous versions silently tried
`config.yaml` and then the system winbind socket. There is now **no default
target**: supply exactly one `--socket` or `--config`. The socket must be a
canonical absolute filesystem path. Config loading uses a bounded, offline
snapshot: invalid configuration fails visibly, without domain discovery,
credential loading or fallback. The file must explicitly set `socket_path`;
configuration defaults are not consent to replay against a host service.

The default timeout is **5 seconds**, configurable to a positive duration at
most **1 minute**. Dialing and each request's combined write/read exchange own
that budget and inherit caller cancellation; Ctrl+C/SIGTERM cancels CLI replay.
This is not a whole-capture timeout. Existing DC-name variation checking may
query DNS, with a separate budget of `min(--timeout, 5s)` and the same caller
context. Selected reference packets must form complete request/response pairs
before dialing. Request frames must parse, have a nonzero complete declared
length, and total at most **1 MiB**, including sideband. Response lengths are
checked before allocation: **8 bytes** minimum (historical header-only replies),
**4,008 bytes + 1 MiB** maximum. Truncated, oversized and stalled replies fail;
short successful writes are completed, but failed requests are never retried
or reconnected. Explicitly ignored mismatches are counted separately from
matches.
Existing compatibility variation policies remain in effect; any payload-derived
comparison notes are redacted whenever the corresponding packet is redacted.

Credential-bearing, unknown and ambiguous legacy/native command IDs require
the additional `--allow-sensitive-replay` acknowledgement. This may include a
query whose numeric ID also denotes authentication in another supported
layout. Only use it with a trusted, authorized test endpoint: replay can submit
captured credentials and change remote state. It does **not** enable sensitive
output. All invocation arguments and complete credential-bearing/ambiguous
packet payloads are redacted in `show`, `compare`, live mismatches and
`--dump-packet` output. Raw parsed bytes remain private and are transmitted
separately from rendered views, including existing compatibility remapping and
sideband segmentation. Redaction is not a general personal-data scrubber:
ordinary query fields can still contain identities. Protect the original
trace files, which remain unmodified and may contain passwords.

Sample output:
```
wbinfo invocation: [arguments redacted; 2 arguments]
packets: 12

packet 1: write fd=3 len=2136 line=2
  request: cmd=18 (WINBINDD_LIST_USERS)
  @   0 Length       uint32         len=4    value=2136
  @   4 Cmd          uint32         len=4    value=18 (WINBINDD_LIST_USERS)
  @  24 Domain       fstring[256]   len=256  value="LABD"
  @1048 Data         byte[1024]     len=1024 value=0000000000000000
```

### Security Considerations

1. **Protect credentials** - Secure the configuration file:
   ```bash
   sudo chmod 600 /etc/adbind/config.yaml
   sudo chown root:root /etc/adbind/config.yaml
   ```

2. **Use TLS** - Enable `use_tls: true` for production LDAP connections

3. **Minimal permissions** - Use a dedicated service account with read-only AD access

4. **Socket permissions** - The Unix socket is created with 0777 permissions for NSS/PAM compatibility

### Troubleshooting

**Socket permission denied:**
```bash
sudo mkdir -p /var/run/samba/winbindd
sudo chmod 775 /var/run/samba/winbindd
```

**LDAP connection fails:**
- Verify LDAP server is reachable: `telnet dc.example.com 389`
- Check bind credentials in config
- Ensure firewall allows LDAP traffic (port 389 or 636 for LDAPS)

**Users not found:**
- Verify base DN is correct
- Check users have POSIX attributes (uidNumber, gidNumber) if using RFC2307
- Review logs: `sudo journalctl -u adbind -f`

**Service won't start:**
- Check logs: `sudo systemctl status adbind`
- Verify config syntax: `./bin/adbind -config /etc/adbind/config.yaml`
- Ensure socket directory exists

## Implementation

The [central refactoring plan](REFACTORING.md#ad-sdk-boundaries-and-consumer-status)
owns SDK follow-up work. [Go SDK/library separation](GO_LIBRARY_DESIGN.md)
preserves links to the original migration and qualification evidence.
L0 freezes contracts and verifies the canonical LDAP dependency; L1 establishes
the independent SDK module, shared work, diagnostics and dual-module gates.
L2 implements instance-owned discovery and optional Netlogon without importing
the daemon, LDAP, Kerberos or disk persistence. L3 implements independent
keytab-backed credentials, scoped ticket/GSSAPI operations and optional
locator routing. L4 implements fixed-endpoint protected LDAP, the optional
borrowed-credentials GSSAPI adapter, and schema-neutral unique/mail reads.
L5 implements the optional combined discovery/credential/query facade and real
recipient example. L6 completes generation-owned application credentials and
[application compatibility qualification](GO_LIBRARY_DESIGN.md#l6-complete-application-adoption-and-compatibility).
L7 implements [replacement-free candidate archive consumption](GO_LIBRARY_DESIGN.md#l7-prove-independent-consumption-and-publishability)
and [SDK release/compatibility documentation](ad/README.md), qualified by the
unchanged full gate and repeated archive controls. The root's `./ad`
replacement remains an approved development
bootstrap only; candidate application manifests remove it. No SDK is published.

The separately approved [AD-aware DNS track](GO_LIBRARY_DESIGN.md#ad-aware-dns-track)
has completed D0 and qualified the D1 [cache-free DNS core](ad/dns) with explicit
servers and an isolated source-bootstrap consumer. D2's private topology owner
is qualified; D3's [AD-aware facade](ad/addns) is qualified in offline
private-fixture, source-bootstrap scope,
with on-demand refresh and explicit recursive probes, independently of optional L8.
Existing application DNS behavior remains unchanged. D4's compatible adoption
is qualified in offline compatibility scope: cached wrappers and the public core share
bounded dispatch and answer selection while retaining distinct response policies.
D5 adds replacement-free core/facade archive consumers and bounded native
private-fixture measurements, with strict source-bound JSON receipts. These
measurements are not production SLOs or native Windows/live AD qualification;
see [D5 evidence and limits](GO_LIBRARY_DESIGN.md#d5-independent-dns-qualification).

The application composes SDK-private owners through its root compatibility
bridges, rather than creating a competing public SDK locator/client beside its
authoritative discovery registry. One machine credential service is shared by
bootstrap, domain pools, protected LDAP variants and verification within each
generation. Domains own or borrow that service explicitly; borrowed owners
survive domain/client close. Generation retirement drains users before closing
owned credentials. POSIX identities, persistence/refresh, host/join policy,
listeners and platform-service integration remain application-owned.

For one AD-aware DNS/ticket/LDAP application owner, use `ad/adclient.NewAD` with
`addns.Options`, source-selecting `kerberos.Options` and verified trust.
Credentials support keytabs, borrowed FILE ccaches and Windows current-logon
Kerberos SSPI; principal discovery is supported for all three. Omitted DNS
bootstrap endpoints use OS-configured DNS only as AD discovery hints, not
unqualified data servers. Ordered allowlists enable, disable and prioritize
credential, principal and DNS bootstrap methods; credential fallback is initial
only, with the successful source/principal pinned afterward.
See [credential source policy](ad/README.md#credential-sources-and-principal-discovery).
`DNS()` borrows its cache-free AD-aware DNS facade; `Credentials()` shares the
LDAP binder's credential cache. `Search` supports self-written complete bounded
LDAP reads, while `Users().FindBySAM` and `Groups().FindBySAM` provide typed
metadata helpers. `User.CanonicalMail` selects one primary uppercase `SMTP:`
proxy address, falling back to a single `mail` only if there is no primary;
conflicting/malformed data is an error, not an arbitrary address selection.
Explicit `Refresh` requalifies DNS and LDAP/KDC endpoints with partial failures
returned. See [application composition decisions](GO_LIBRARY_DESIGN.md#10-unified-ad-application-composition)
and [ownership, query and mail contracts](ad/README.md#one-application-owner-dns-tickets-and-ldap).
The public SDK uses flat feature imports: `github.com/otuschhoff/adbind/ad/adclient`
for the combined client, `/addns` for AD-aware DNS only, `/dns` for generic DNS,
and `/ldap` for protected LDAP only. Old SDK import paths were removed, not
retained as aliases; see the [breaking import map](ad/README.md#breaking-import-migration-unpublished-sdk).

For legacy composed AD reads, use `ad/adclient.NewKeytab` with explicit `Discovery`
domain/DNS options, realm, principal, provisioned absolute keytab and trust.
`New` instead borrows an existing locator and credential owner. Both constructors
perform no I/O; load trust explicitly first. `FindUnique` consults route health,
dials numeric discovered addresses while verifying the endpoint FQDN, and never
replays failed reads. A missing `BaseDN` requires verified authenticated RootDSE,
not a guessed domain scope. Reads have a five-second total work budget; use an
independent cleanup context. Close drains reads, then LDAP, owned credentials
and discovery; borrowed dependencies remain open.

The runnable [admail example](ad/examples/admail/main.go) requires explicit
`-domain`, numeric `-dns IP:port`, `-realm`, `-principal`, `-keytab`, `-ca` and
one account. It uses typed Users and primary-SMTP/single-mail selection, emitting
one validated ASCII bare mailbox only after successful
cleanup, with distinct missing/ambiguous recipient/mail, invalid-mailbox and
directory/cleanup outcomes. It neither sends mail nor authorizes relaying.
See the [independent combined consumer](integration/library-consumers/combined/main.go)
and [L5 ownership, exit statuses and measured limits](GO_LIBRARY_DESIGN.md#l5-add-the-optional-ad-facade-and-real-consumer-examples).

For fixed-endpoint reads, use `ad/ldap.New` with an explicit endpoint and
trust snapshot (`NewTrust` or `NewTrustFromPEM`). Construction performs no I/O;
`Search(ctx, request)` lazily opens a verified TLS session and returns owned,
bounded, complete snapshots, never partial successes. Optional
`ad/ldap/gssapi.New(credentials, realm)` borrows a Kerberos owner for
machine authentication or `gss_seal`; importing plain `ldapclient` does not
pull discovery or Kerberos implementations. No raw pooled connection is exposed.
`directory.UserBySAM`, `FindUnique` and `SingleValue` support a user's mail
attribute without any POSIX attributes; `RootDSE` reads naming-context metadata.
Use a separate bounded cleanup context for `Close`; client shutdown does not
close borrowed dependencies. See the [LDAP-only consumer](integration/library-consumers/ldap/main.go)
and [L4 ownership, bounds and qualification](GO_LIBRARY_DESIGN.md#l4-extract-protected-ldap-and-directory-reads).

For discovery-only use, import `github.com/otuschhoff/adbind/ad/discovery`:

- Construct `New(Options)` with `Domain` and explicit `DNSServers`, or a borrowed
  cancellation-aware `Resolver`. Construction makes no network requests and
  changes no host state. State/cache/health and optional hooks are per owner.
- Call `Locate(ctx, Request{Role: RoleLDAP})` or `RoleKerberos`; candidates retain
  concrete FQDN, SRV port/priority/weight and IPv4/IPv6 dial addresses.
  Results are unauthenticated routing hints, not service-health proof.
- Optional `discovery/netlogon.NewProbe` adds bounded UDP/389 site hints; the
  discovery-only package does not import it. Optional failures are explicit
  `Result.Issues`; primary failure never creates a bare-domain candidate.
- Record role-specific outcomes with `BeginAttempt`/`FinishAttempt`, inspect
  owned `Snapshot` results, and close with a separate bounded cleanup context.
  `Close` cancels/joins owned work, reports incomplete drain, and never closes
  a borrowed resolver. `Request.Refresh` requires `Invalidate(string)` on a
  borrowed resolver.

See [options and result contracts](ad/discovery/types.go), the
[separate SDK-only consumer](integration/library-consumers/discovery/main.go)
and [L2 ownership/limits](GO_LIBRARY_DESIGN.md#l2-extract-instance-owned-discovery).
These APIs are implemented but not published or certified against live AD.

For Kerberos-only use, import `github.com/otuschhoff/adbind/ad/kerberos`:

- Construct `New(Options)` with an absolute provisioned `Keytab`, explicit
  `Principal`/realm and borrowed `KDCProvider`. Construction performs no I/O.
- `Acquire(ctx)` returns an opaque lease. `ServiceTicket(ctx, spn)` returns
  nonsecret metadata; `NewSecurityContext(ctx, spn)` supplies scoped GSSAPI
  operations without exposing a vendor client or session keys.
- Release leases and delete security contexts, including failed negotiation.
  Replacement retires old credential generations; existing admitted work
  retains its state. `Close(ctx)` cancels and joins work and reports leases or
  uncooperative providers that have not drained.
- Optional `kerberos/discovery.New` borrows a locator for explicit single-realm
  SRV/health routing and configured-address dialing. The core does not import
  discovery or LDAP. Providers must honor cancellation.

See the [independent Kerberos consumer](integration/library-consumers/kerberos/main.go)
and [L3 ownership and limits](GO_LIBRARY_DESIGN.md#l3-extract-credential-and-ticket-ownership).
The SDK does not join machines, write keytabs, run KDC proxy listeners or mutate
the daemon's default service.

### Architecture

```
┌─────────────────────────────────────────────┐
│  libnss_winbind / libpam_winbind            │
└───────────────────┬─────────────────────────┘
                    │ Unix Socket
                    │ /var/run/samba/winbindd/pipe
┌───────────────────▼─────────────────────────┐
│  adbind Server                              │
│  ┌─────────────────────────────────────┐   │
│  │ Socket Server                       │   │
│  │ - Accept connections                │   │
│  │ - Parse winbind requests            │   │
│  └──────────────┬──────────────────────┘   │
│                 │                           │
│  ┌──────────────▼──────────────────────┐   │
│  │ Request Handler                     │   │
│  │ - Route commands                    │   │
│  │ - Process requests                  │   │
│  └──────────────┬──────────────────────┘   │
│                 │                           │
│  ┌──────────────▼──────────────────────┐   │
│  │ LDAP Client                         │   │
│  │ - Connect to AD                     │   │
│  │ - Query users/groups                │   │
│  │ - Authenticate                      │   │
│  └──────────────┬──────────────────────┘   │
└─────────────────┼───────────────────────────┘
                  │ LDAP Protocol
┌─────────────────▼───────────────────────────┐
│  Active Directory Domain Controller         │
└─────────────────────────────────────────────┘
```

### Project Structure

```
adbind/
├── ad/                       # Independent github.com/otuschhoff/adbind/ad module
│   ├── discovery/            # Instance-owned DNS/DC discovery and optional Netlogon
│   ├── kerberos/             # Opaque keytab credentials and scoped checkout
│   ├── ldap/                 # Fixed-endpoint protected LDAP/session ownership
│   ├── directory/            # Schema-neutral unique and mail reads
│   ├── adclient/             # Combined AD DNS/Kerberos/LDAP application client
│   ├── observe/              # Instance diagnostics
│   ├── internal/             # Shared mechanics, inaccessible to ordinary importers
│   ├── compat/               # Narrow root-application compatibility bridges
│   ├── examples/admail/      # Runnable recipient resolver, not a mail transport
│   └── go.mod                # SDK manifest; source-bootstrap distribution pending
├── cmd/
│   └── adbind/               # Daemon/control CLI and platform composition roots
├── pkg/                      # Root application policy and supported legacy APIs
│   ├── domain/               # Identity/cache refresh, topology views and pool ownership
│   ├── dns/, dcrouter/       # Application discovery policy over shared mechanics
│   ├── krb5/, ldapclient/    # Generation credentials/protected LDAP compatibility
│   ├── persist/, ldapcache/  # Durable application state and bounded query cache
│   ├── handlers/, protocol/  # Legacy protocol and identity-query dispatch
│   ├── identityquery/, *query/ # Shared query service and platform adapters
│   ├── listeners/, server/   # Admission, transport and protocol lifecycles
│   ├── ldapproxy/, proxygeneration/, proxylisteners/ # Protected proxy policy
│   ├── reconfigure/          # Prepare/publish/retire generation lifecycle
│   ├── automount/, automountmap/ # Application snapshot/synchronization policy
│   ├── config/, hostconfig/, join/ # Configuration and authorized host/admin writes
│   └── windows*/, sspimachine/ # Platform service/install/join/SSPI integration
├── internal/                 # Contract/quality/release gates and private fixtures
├── integration/
│   └── library-consumers/    # Independent source-isolated SDK consumer modules
├── test/go.mod               # Historical live/trace boundary, excluded from root archives
├── config.yaml.example       # Sample application configuration
├── go.mod                    # Application module; unpublished ./ad bootstrap
├── GO_LIBRARY_DESIGN.md       # Historical SDK migration links
├── REFACTORING.md             # Consolidated project-wide backlog
└── README.md                 # Product, configuration and development entry points
```

The tree groups related application packages rather than listing every file.
An SDK leaf importer uses the selected SDK package graph, not these root
application packages. A single SDK manifest still declares requirements for
other SDK features; stricter feature-module isolation is a separate decision.

### Components

**Protocol Layer** (`pkg/protocol/winbind.go`):
- Defines winbindd protocol structures and constants
- Implements request/response parsing and serialization
- Handles protocol version negotiation (interface version 33)

**Unix Socket Server** (`pkg/server/socket_server.go`):
- Creates and manages Unix domain socket
- Accepts client connections from NSS/PAM libraries
- Handles concurrent requests via goroutines
- Implements proper request/response framing

**Request Handlers** (`pkg/handlers/handler.go`):
- Routes winbindd commands to appropriate handlers
- Translates between winbind protocol and LDAP queries
- Marshals LDAP results into winbind response format
- Implements all supported operations

**Domain cache and routing capacity** ([pkg/domain/](pkg/domain/)):
- Uses bounded, domain-scoped candidate sets to accelerate cached identity
  lookups, while rereading authoritative records and retaining duplicate,
  numeric-ID and SID reverse checks. Complete candidate sets are valid only
  for an unchanged store/query generation and before their earliest expiry.
- Request views share one coalesced candidate builder; cancellation and
  concurrent mutation discard answers, including negative results.
- Candidate metadata is accounted against one quarter of the existing LDAP byte
  policy per Domain (16 MiB with defaults), plus fixed owner/decoder overhead.
  Over-budget candidates are discarded; authoritative scans remain available.
  `IdentityCapacity()` reports accounted bytes, builds, hits and scan fallbacks.
- Router removal/address replacement retires unowned endpoint health while
  preserving shared addresses. Unrouted bootstrap history expires lazily on
  health activity; `HealthCapacity()` exposes retained/pruned counts.
  Historical service health is still distinct from current-route readiness.
- See the [capacity measurements and operating assumptions](REFACTORING.md#phase-10--establish-and-enforce-capacity-ownership-q8).
  Stable-generation microbenchmarks do not establish availability under
  continuous mutation or qualify a daemon soak or deployment.

**LDAP Client** ([pkg/ldapclient/](pkg/ldapclient/)):
- Establishes protected LDAP connections; request-scoped views borrow the
  shared connection and do not own its cleanup.
- Delegates strict identity mapping and paging to dedicated query/SID owners.
  Paging retains caller controls without mutating the caller's request;
  cancellation and failures discard partial results.
- Resolves a unique user DN before a separately owned verified-TLS password
  bind. DN resolution does not require POSIX attributes, password bytes are
  not normalized, and failed authentication is not replayed.
- Uses [trusted-session ownership](pkg/ldapclient/trusted_session.go) for
  one-shot trusted GUID/site reads; every query exit closes that connection,
  not the joined-domain connection. Child connections retain configured
  dialers and trust policy.
- Rejects missing/ambiguous metadata and foreign or malformed SID memberships
  rather than selecting the first entry or returning incomplete membership.
  See the [critical-owner contract matrix](REFACTORING.md#phase-9--cover-critical-owners-before-further-extraction-q7)
  for offline evidence and live boundaries.

**Configuration** (`pkg/config/config.go`):
- Loads and validates YAML configuration
- Provides structured config access
- Sets sensible defaults

### Technical Details

- **Pure Go**: Built with `CGO_ENABLED=0` for static binaries without C dependencies
- **Concurrency**: Each Unix socket connection handled in separate goroutine
- **Protocol**: Binary protocol compatible with Samba's winbindd
- **LDAP Library**: Uses `github.com/go-ldap/ldap/v3` (replaced with `github.com/otuschhoff/ldap/v3` for enhanced GSSAPI support) for AD queries
- **UID/GID Mapping**: Requires explicit AD `uidNumber` / `gidNumber` in
  **1–4294967294**; rejects missing, malformed, multi-valued and ambiguous
  mappings. No RID fallback or automatic allocation. See
  [identity policy and rationale](REFACTORING.md#phase-2--correct-identity-mapping-f1).

### Limitations

- Simplified winbind implementation (not feature-complete with Samba winbind)
- Unix identities require administrator-provisioned unique POSIX IDs; AD
  accounts without them remain usable for name-only discovery and credential
  verification, not Unix passwd/group records.
- No offline caching
- Single LDAP connection per instance (no connection pooling)
- Subset of winbindd protocol commands implemented

### Future Enhancements

- Complete winbindd protocol implementation
- Advanced SID mapping with persistent ID allocation
- LDAP connection pooling
- Result caching layer
- Kerberos authentication support
- Unit and integration tests

# Tasks

## build
Build the adbind binary without CGO.

```bash
mkdir -p bin
VERSION="v0.16.0+$(date +%Y%m%d-%H%M%S).$(git rev-parse --short HEAD)"
CGO_ENABLED=0 go build -ldflags "-X main.version=$VERSION" -o bin/adbind ./cmd/adbind
```

## build-strace-decode
Build the strace decoder helper without CGO.

```bash
mkdir -p bin
VERSION="v0.16.0+$(date +%Y%m%d-%H%M%S).$(git rev-parse --short HEAD)"
CGO_ENABLED=0 go build -ldflags "-X main.version=$VERSION" -o bin/strace-decode cmd/strace-decode/main.go
```

## build-krbdiag
Build the Kerberos diagnostic helper without CGO.

```bash
mkdir -p bin
VERSION="v0.16.0+$(date +%Y%m%d-%H%M%S).$(git rev-parse --short HEAD)"
CGO_ENABLED=0 go build -ldflags "-X main.version=$VERSION" -o bin/krbdiag ./cmd/krbdiag
```

`krbdiag legacy-discovery` and `krbdiag tgs <spn>` send progress and final
reports to stderr. On Linux, an interrupt or `SIGTERM` can cancel diagnostic
progress (including the Kerberos client's log), final reports, and command
errors blocked on an anonymous byte-stream pipe. If the command is already
canceled when reporting an ordinary error, it makes one nonblocking write
attempt. A partial line may be visible; it is not retried, and the command
exits nonzero. This requires `/proc/self/fd`. Terminals, named FIFOs, other
writers and non-Linux sinks still write synchronously. Shared library
warnings and Cobra help output are unchanged.

Run `go test ./cmd/krbdiag` for offline regression checks. The command
entrypoint tests use temporary configuration and keytab fixtures with
injected KDC discovery. They verify failure status and cleanup without
contacting a KDC or LDAP server.

## build-dnsdiag
Build the DNS subsystem diagnostic helper without CGO.

```bash
mkdir -p bin
VERSION="v0.16.0+$(date +%Y%m%d-%H%M%S).$(git rev-parse --short HEAD)"
CGO_ENABLED=0 go build -ldflags "-X main.version=$VERSION" -o bin/dnsdiag ./cmd/dnsdiag
```

## build-adctl
Build the AD control helper without CGO.

```bash
mkdir -p bin
VERSION="v0.16.0+$(date +%Y%m%d-%H%M%S).$(git rev-parse --short HEAD)"
CGO_ENABLED=0 go build -ldflags "-X main.version=$VERSION" -o bin/adctl ./cmd/adctl
```

## clean
Remove build artifacts.

```bash
rm -rf bin/
rm -rf build/
```

## deps
Download and verify dependencies.

```bash
go mod download
go mod tidy
go mod verify
GOWORK=off go -C ad mod download
GOWORK=off go -C ad mod tidy
GOWORK=off go -C ad mod verify
```

## test
Run all tests.

```bash
CGO_ENABLED=0 go test -v ./pkg/... ./cmd/... ./internal/...
CGO_ENABLED=0 GOWORK=off go -C ad test -v ./...
```

## run
Build and run adbind with default config.

Requires: build

```bash
./bin/adbind -config config.yaml
```

## install
Install binary and example config to system locations.

Requires: build

```bash
sudo install -m 755 bin/adbind /usr/local/bin/adbind
sudo mkdir -p /etc/adbind
sudo install -m 600 config.yaml.example /etc/adbind/config.yaml.example
echo "Installed to /usr/local/bin/adbind"
echo "Example config: /etc/adbind/config.yaml.example"
```

## fmt
Format Go source code.

```bash
go fmt ./pkg/... ./cmd/... ./internal/...
GOWORK=off go -C ad fmt ./...
```

## vet
Run go vet for static analysis.

```bash
CGO_ENABLED=0 go vet ./pkg/... ./cmd/... ./internal/...
CGO_ENABLED=0 GOWORK=off go -C ad vet ./...
```

## lint
Run formatting and static analysis.

Requires: fmt, vet

```bash
echo "Linting complete"
```

# Additional Information

## License

The application and SDK are licensed under the [MIT license](LICENSE), also
included in [the SDK module](ad/LICENSE). Dependency licenses apply separately.
Review security, compliance and dependency licensing before deployment or
distribution; licensing does not establish live AD or platform qualification.

## Contributing

Contributions welcome! Areas for improvement:
- Additional winbindd commands
- Advanced SID mapping
- Connection pooling
- Caching layer
- Test coverage
