# Linux Identity Query Protocol Compatibility

**Status:** LQ00-LQ05 are implemented: frozen profiles, shared identity semantics,
owned endpoint lifecycle, native winbind and SSSD NSS/idmap queries, bounded
enumeration, membership and cache coherence. The eight frozen client tuples
are synthetically qualified on a Linux amd64 server. New endpoints and
enumeration remain separately opt-in. LQ06.1 adds RFC2307 netgroups;
LQ06.2 adds independently opt-in directory services, hosts and networks.
LQ06.3 adds a separately opt-in, query-only SSSD autofs endpoint.
LQ06.4 adds independently provisioned user/host public-key sources on a separate,
UID-allowlisted SSSD SSH endpoint.
LQ06.5 adds a separate UID-allowlisted, read-only SSSD sudo rule endpoint with
an explicitly provisioned sudo LDAP-on-AD source.
LQ06.6 adds independently enabled, UID-allowlisted SSSD InfoPipe core identity
objects on system D-Bus, backed by the existing typed query generation.
LQ06.7 adds provisioned subordinate UID/GID ranges; LQ06.8 adds exact
certificate-to-user associations on the public NSS socket, without an
authentication decision. LQ06.9 adds explicitly configured, default-off native
WINS/name-service queries with CIDR-restricted direct node-status targets.
LQ06's selected Level B families are DONE offline/synthetically; LQ07-LQ08 remain open;
this is not live AD, host-integration or additional platform qualification.
Baseline: `c6fbe02` (`v0.2.0`), 2026-10-15.
See [LQ00 evidence](#71-frozen-lq00-evidence) and
[LQ01 decisions](#72-implemented-lq01-boundary) and
[LQ02 lifecycle](#73-implemented-lq02-lifecycle-boundary). This is a forward design, not an extension of the
completed Phases 1-11 in [REFACTORING.md](REFACTORING.md). No host socket,
NSS/PAM configuration, service or credential is changed by this document.

## 1. Objective and support contract

Allow applications using ordinary Linux identity client libraries to query
adbind through their existing local transports, without implementing identity
rules or keeping an independent directory database in every adapter.

The primary targets are:

- Samba `libnss_winbind`, `libwbclient` and read-only `wbinfo` operations across
  explicitly identified recent/modern winbind interface/ABI profiles.
- SSSD `libnss_sss` and the identity-query portion of `libsss_nss_idmap`,
  including its NSS socket and client fast-cache bypass behavior.
- An explicit inventory and implementation path for other common local query
  transports. A socket existing on a host does not make it a winbind or SSSD
  socket, nor authorize adbind to replace it.

**Do not claim "all Linux queries supported" from two listening sockets.**
Publish support as a tested tuple:

```text
distribution/package revision + client library + libc + CPU/ABI/endianness
  + protocol/interface profile + endpoint + command family + backend schema
```

Each tuple is `verified`, `implemented-unqualified`, `unsupported`, or
`not-tested`. "All recent winbind variants" means every profile in the
maintained source-derived matrix, not every downstream build ever released.
Unknown profiles fail explicitly. Version numbers are not ordered feature
levels; an unknown higher version is not treated as the last known version.

### 1.1 Scope levels

| Level | Required coverage | Completion claim |
|---|---|---|
| A: host identity | passwd/group by name and numeric ID, supplementary groups, correctly stateful enumeration, public winbind SID/name/ID conversion, version/status discovery; SSSD NSS and idmap identity operations | Identity adapters usable by the listed client packages |
| B: query extensions | netgroup, service, host/network database queries where the client exposes them; SSSD automount, SSH public keys, read-only sudo rules, selected read-only InfoPipe, provisioned subordinate IDs and exact certificate associations; optional native winbind WINS | Only enabled families with configured, qualified data providers |
| C: other local identity transports | NSCD socket-only query compatibility, nslcd NSS query compatibility, systemd userdb Varlink identity records | Separate optional adapters, not aliases for A |
| Excluded auth/control | PAM authentication/account/session/password changes, Kerberos credentials/ccache/GSS/PAC, Samba machine-account changes, ID allocation, SSSD backend IPC, privileged administration | No new implementation or implied compatibility in this plan |

Level B is read-only but not automatically safe: sudo rules are authorization
policy, SSH key answers affect login, and automount answers can cause remote
mounts. Each requires independent schema/policy review and deployment consent.
The existing winbind PAM path is not evidence of SSSD PAM compatibility.
Existing DNS/Kerberos/LDAP network proxies remain independent.

## 2. Current implementation and gaps

The current path is:

```text
shared endpoint owner -> isolated native profile / legacy parser and packing
  -> identityquery -> Domain request-context view -> validated identity/cache lookup
     -> protected LDAP operation/failover -> existing object/index persistence
```

Opt-in native WINS commands instead branch to the independent `wins` network
provider; they neither borrow nor publish AD identity readiness.

| Existing owner | Observed behavior | Required change or preserved boundary |
|---|---|---|
| [configuration](pkg/config/config.go), [endpoint plans](pkg/config/identity_queries.go), [Linux startup](cmd/adbind/main.go) | Legacy settings preserved; exact native winbind profiles available opt-in on Linux amd64; SSSD gated | LQ02/LQ03 implemented; no guessed profile or automatic host socket takeover |
| [command registry](pkg/protocol/commands.go) | Native tables for 31/32/33; separate compatibility-number table; some native commands deliberately unsupported | Replace broad version labels with verified profile metadata; keep unsupported distinct from decoded |
| [codec](pkg/protocol/winbind.go) | Little-endian parsing, recognized native request sizes 2128/2136, legacy layouts, fixed 4008-byte response serialization | These are current assumptions, not a universal Samba ABI specification |
| [dispatch](pkg/handlers/dispatch.go), [request compatibility](pkg/handlers/handler_requests.go) | Command/data heuristics, replay tails and request-specific overlays | Isolate trace-replay behavior from live codecs; never copy captured uninitialized bytes into a new live profile |
| [user handlers](pkg/handlers/users.go), [group handlers](pkg/handlers/groups.go) | Production reads use typed shared identity semantics; explicit replay retains captured behavior | Preserve semantic authority while adding profile-specific packing |
| [enumeration](pkg/protocol/commands.go) | Registry explicitly describes stateless batches/no connection cursor | Add bounded connection state; no repeat-first-page implementation |
| [server](pkg/server/socket_server.go), [endpoint lifecycle](pkg/server/query_endpoints.go) | Shared Linux runtime uses safe owned listener sets and aggregate/per-endpoint budgets; older standalone setup remains separate | New codecs must use this owner, not historical automatic socket repair |
| [systemd activation](pkg/server/systemd_query.go) | Named descriptor-set validation plus preserved single-descriptor API | Ownership guard precedes listener conversion; no unit-owned path cleanup |
| [Domain](pkg/domain/query.go), [identity validation](pkg/domain/identity.go) | Cache-aware lookups, strict explicit POSIX mapping and reverse checks | This remains semantic authority; adapters do not call raw LDAP for shortcuts |
| [LDAP facade](pkg/ldapclient/ad_client.go) | Protected directory operations owned by Domain/lower-level helpers | Add missing cohesive query helpers here only when needed; do not turn this facade into a protocol switchboard |

The native and SSSD NSS responders are now implemented opt-in; there is no mmap
writer. The table retains the original baseline owners for navigation.
The shared lifecycle and typed identity router are implemented;
automatic multi-domain production configuration remains future work.
"Implemented" below refers to the target design unless explicitly labeled
existing or covered by a completed phase.

## 3. Endpoint ownership and deployment

### 3.1 Host socket inventory

These are conventional locations/build choices, not permission to bind them.
`/var/run` often resolves to `/run`; that alias is not a second independent
socket. Inspect target package build paths/configuration and socket activation
units in an authorized deployment plan; do not scan/connect to every private
socket. A missing socket can mean a responder is disabled or socket-activated.

| Client/service | Typical location or discovery mechanism | Planned handling |
|---|---|---|
| Samba public NSS/wbclient | Build-selected directory plus `pipe`; adbind currently defaults to `/run/samba/winbindd/pipe` | Level A winbind endpoint, per-host interface profile |
| Samba privileged client pipe | Lock-directory `winbindd_privileged/pipe`, discoverable through `PRIV_PIPE_DIR` | Not a second public query endpoint; no new privileged/auth support |
| SSSD NSS and idmap helpers | Commonly `/var/lib/sss/pipes/nss`, build-selected `PIPE_PATH` | Level A SSSD NSS endpoint; idmap is on this responder, not a new socket |
| SSSD fast mmap files | Commonly `/var/lib/sss/mc/{passwd,group,initgroups,...}` | Client optimization, not a Unix query socket; no mmap writer in this plan |
| SSSD autofs, sudo, SSH | Commonly `/var/lib/sss/pipes/{autofs,sudo,ssh}` | Separate Level B responders, payloads and version profiles |
| SSSD PAM/private PAM, PAC, KCM | Build-specific pipes/private paths; KCM is a Kerberos credential service | Excluded; do not impersonate or expose these to obtain "socket coverage" |
| SSSD InfoPipe | System D-Bus name `org.freedesktop.sssd.infopipe` | Selected Level B read-only object API, not SSSD NSS framing |
| glibc NSCD / compatible cache daemons | Commonly `/var/run/nscd/socket` | Level C socket-only adapter; NSCD is a cache in front of NSS, not an `nsswitch.conf` backend named `nscd` |
| nss-pam-ldapd/nslcd | Commonly `/var/run/nslcd/socket` | Level C native nslcd query adapter; not LDAP BER on a Unix path |
| systemd userdb | `/run/systemd/userdb/<service>`, including the multiplexer | Level C `io.systemd.UserDatabase` provider, not a replacement for the multiplexer |
| systemd-resolved/DNS, Avahi, LDAP, D-Bus AccountsService | Their own resolver/network/object interfaces | Inventory as adjacent services; not user/group protocol aliases or part of this identity replacement contract |

Reading `nsswitch.conf` and package metadata may inform a **non-mutating**
deployment report; it must not cause adbind to listen at all these paths.
glibc `files`, `compat`/NIS and other NSS providers can coexist. Implementing
those database/provider services is not implied by accepting their results.

### 3.2 No universal auto-detection socket

Choose the protocol and command/ABI profile from endpoint configuration.
A version handshake can select only alternatives actually distinguishable by
the verified client exchange. Do not infer a command table from a username,
PID, caller tag, request timing or a plausible numeric command.

In particular, a winbind interface query does not necessarily identify the
client's expected interface version. Different versions may send identical
first packets and later reuse a command number for different operations.
Where that ambiguity exists, one public pathname cannot transparently serve
all such clients. Use one verified host profile at its conventional path;
test other profiles at isolated paths with clients built/configured for those
paths. A proxy/socket multiplexer cannot remove missing on-wire information.

ABI/layout selection may use an exact, collision-free fixed request length
only after the profile matrix proves it unambiguous for that interface.
Otherwise require a distinct endpoint. Never probe a live host with guessed
credential-bearing requests to identify it.

### 3.3 Endpoint configuration

LQ02 accepts and validates this declarative schema. **New endpoints default
disabled; LQ03/LQ04 implement the exact frozen native winbind and SSSD NSS/idmap
profiles on Linux amd64.** Profile IDs below are illustrative; select a
registered frozen tuple as described in the implementation/deployment sections:

```yaml
identity_queries:
  endpoints:
    - name: winbind-host
      enabled: false
      kind: winbind
      path: /run/adbind/query/winbind
      profile: samba-host-qualified-profile
      mode: "0666"
    - name: sss-nss
      enabled: false
      kind: sssd-nss
      path: /run/adbind/query/sss-nss
      profile: sssd-host-qualified-profile
      mode: "0666"
  enumeration:
    enabled: false
```

Paths above are private test/deployment alternatives. Stock clients may use
compiled-in paths and ignore environment overrides, especially in secure
execution. A successful custom harness on these paths does not prove stock
`getent` integration. Conventional-path activation requires an isolated host
or explicit operator migration; do not recommend `LD_PRELOAD` as deployment.

Keep legacy `socket_path`/`protocol_version` semantics when the new section is
absent. Initially reject simultaneous legacy/new definitions of the same
listener rather than guessing precedence. New endpoint paths, profiles, limits
and ownership changes require restart; do not claim hot-reload support.
The legacy listener remains separately enabled by `winbind.enabled` (default
true), including when this section is present. To replace rather than supplement
it in a future codec phase, explicitly disable winbind and remove legacy socket
and protocol settings. Do not reinterpret the existing codec as a new profile.

Each explicit endpoint defaults to `enabled: false`, mode `"0666"`, and inherited
`service_limits`. Optional numeric `uid`/`gid` select socket ownership;
`activation_name` requires a matching named descriptor instead of self-binding.
`limits` may reduce, but not exceed, aggregate caps/timeouts. At most sixteen
explicit endpoints are accepted, in addition to the translated legacy listener.
Only `winbind`, `sssd-nss`, `sssd-autofs`, `sssd-ssh`, `sssd-sudo`, `nslcd` and `userdb` kinds are accepted, never authentication/private
families. `enumeration.enabled` is a separate, default-false, restart-only opt-in
for the bounded LQ05 cursors on new endpoints; legacy behavior is unchanged.

### 3.4 Listener invariants

1. Disabled by default. No automatic edits to `nsswitch.conf`, PAM stacks,
   SSSD/Samba configuration, systemd units, resolver state or mmap caches.
2. Public identity and privileged/auth endpoints are different trust domains.
   A query-only winbind instance must not hand clients a writable fake
   privileged pipe. No SSSD PAM/private/backend socket is opened.
3. Preflight canonical absolute paths, Unix path-length limits, ownership,
   protected parent directories, symlinks, duplicate paths/inodes and collisions
   with all configured listeners. Do not chmod/chown another daemon's directory,
   kill its process or unlink a live or unowned socket.
4. Prefer operator-provisioned parent directories and named systemd socket
   activation. Validate descriptor type, address, expected name and peer policy;
   reject duplicate/unmatched/missing descriptors and close owned descriptors on
   failure. Preserve the legacy one-descriptor API until callers migrate.
5. Acquire the existing process/state ownership guard before preparing the
   listener set. On partial startup, roll back only sockets created by this
   instance and leave previously active services untouched.
6. On shutdown, close admission, cancel contexts, interrupt I/O, drain workers
   and release all cursor/snapshot leases. Unlink only the exact owned socket
   inode, not a later replacement. Permission failures are errors, not success.
7. Linux `SO_PEERCRED` is the peer identity where needed. A PID or UID supplied
   in a packet is data, not authorization. Public queries must expose only the
   same approved public projection regardless of transport.
8. Multiple endpoints share a global admission/byte budget in addition to
   per-endpoint caps; multiplying sockets must not multiply the host's capacity
   budget accidentally. No unbounded work queue or per-name metric labels.

## 4. Shared internal query contract

### 4.1 Placement and result model

Introduce one narrow transport-neutral query boundary, proposed
`pkg/identityquery`, only after tests characterize the existing handlers.
It owns domain selection, public projection, typed outcomes and enumeration
leases. It delegates data access to existing Domain owners; it is not another
LDAP connection pool or persistent identity database.

```text
winbind codec ----\
SSSD NSS codec ---+-> QueryService(ctx, scope, operation)
optional codecs -/      -> selected Domain.WithContext(ctx)
                         -> authoritative objects + validated candidates
                         -> existing LDAP executor/failover on permitted miss
```

Use typed methods, not a map of arbitrary string commands. Types should include:

- Qualified name: explicit domain selector plus account name; retain the
  original qualifier until it is validated against configured domains.
- Unix ID plus `user`/`group` kind; never conflate UID and GID namespaces.
- Canonical SID, account type, identity record and complete membership result.
- Query scope: domain set, generation/policy revision, public projection and
  request deadline. Peer credentials only participate where policy varies.
- Outcome categories: `Found`, authoritative `NotFound`, `Unsupported`,
  `InvalidRequest`, `InvalidMapping`, `Ambiguous`, `Unavailable`, `Busy`,
  `TooLarge`, `Cancelled`, `Deadline`, and `EnumerationEnd`.

Preserve wrapped causes internally. Do not classify by matching error strings,
convert timeout/storage failures to absence, or return empty group success
after a failed expansion. If a wire protocol cannot represent every category,
encode its proven failure form while retaining the internal diagnostic.

### 4.2 Domain and identity rules

- Route `DOMAIN\name`, qualified DNS-domain forms and UPNs by explicit verified
  aliases. UPN suffixes need configured/trusted resolution, not a blanket
  `split("@")`. Unknown qualifiers never fall through to the local domain.
- Unqualified names follow a documented configured domain policy. Resolve
  collisions explicitly; do not return the first concurrent result.
- Numeric ID lookup searches the enabled domain set and requires a unique
  identity within each class. Same UID and GID is allowed; duplicate UIDs or
  duplicate GIDs across domains are not silently first-wins. A failed/unavailable
  domain is not an empty domain: do not certify global uniqueness from only the
  successful subset. Domain-qualified names still need globally safe emitted
  numeric IDs for the host's selected namespace.
- Do not let an adapter mint IDs from a SID RID, assume UID equals RID, allocate
  IDs, or add an SSSD-style idmap range policy. Current explicit provisioned
  `uidNumber`/`gidNumber` policy remains **1..4294967294**, excluding root and
  the all-ones sentinel. Preserve local `files` ownership of root.
- POSIX lookups require valid POSIX attributes. SID/name metadata queries can
  legitimately describe a non-POSIX AD object; that does not grant it a UID.
- Keep canonical object identity separate from client-specific display naming.
  Domain-qualified formatting, shell/home rules and group member names are
  explicit profile/policy projections, not persistent cache-key rewrites.
- Membership must define primary versus supplementary groups, nested/security
  versus distribution groups, domain-local aliases and cross-domain behavior
  per operation. `initgroups`, token SIDs and domain-group SIDs are not synonyms.
  Return complete, unique, validated IDs, never partial success after a failed
  page or an unresolved mandatory member.

### 4.3 Mapping to existing functions

All calls below are through a request-scoped Domain view. Methods without a
context parameter inherit `Domain.WithContext(ctx)`.

| Logical operation | Existing implementation to reuse | Adapter inputs/outputs and missing work |
|---|---|---|
| User by name | [`GetUserContext`](pkg/domain/query.go), `GetUserTimed` | winbind passwd lookup / SSSD passwd lookup; route qualifiers first, return approved passwd projection |
| User by UID | [`GetUserByUID`, `GetUserByUIDTimed`](pkg/domain/timing.go) | Checked numeric user ID; cross-domain uniqueness added at boundary |
| Group by name/GID | [`GetGroupContext`](pkg/domain/query.go), [`GetGroupByGIDTimed`](pkg/domain/timing.go) | Checked group record and complete normalized member names; remove wire-specific ordering from semantic results |
| Supplementary groups | [`GetUserGroupsTimed`](pkg/domain/timing.go) | Define primary-group inclusion per client, deduplicate, preserve no-user versus user-with-no-supplementary-groups |
| User/group enumeration | [`ListPOSIXUsers`, `ListPOSIXGroups`](pkg/domain/posix_enumeration.go) | Reuse validated records, but add completeness proof and bounded paging/cursors; name-only lists are not passwd/group enumeration |
| AD name-only inventories | [`ListUsers`, `ListGroups`](pkg/domain/enumeration.go) | winbind LIST commands; do not pass sparse name-only user objects to passwd encoders |
| SID/name and account type | [`LookupSID`, `LookupName`](pkg/domain/winbind.go) | Winbind SID/name, SSSD idmap names; remove first-match/error-loss paths before sharing authoritative results |
| SID to typed Unix ID | [`SIDToUID`, `SIDToGID`](pkg/domain/winbind.go) | Preserve object class and mapping/uniqueness checks; generic SID-to-ID tries typed candidates and handles ambiguity explicitly |
| Typed Unix ID to SID | [`UIDToSID`, `GIDToSID`](pkg/domain/winbind.go) | Preserve caller's ID kind; unknown-kind SSSD ID requests need collision tests, not "try UID, then GID" |
| User by SID | [`GetUserBySID`](pkg/domain/winbind.go) | Winbind passwd-by-SID; SSSD original-attribute query is a separate allowlisted projection, not this passwd struct |
| Token/domain/alias SID sets | [Native token/alias proof](pkg/domain/native_membership.go), [native group projection](pkg/domain/native_group_membership.go); legacy [SID handlers](pkg/handlers/sid.go) remain separate | Separate result types and tests for each native command; never infer authorization from transport availability |
| Domain/trust/DC metadata | [metadata](pkg/domain/metadata.go), [DC handlers](pkg/handlers/dc.go), [trust helper](pkg/trustdomain/domain.go) | Public winbind discovery; readiness metadata is not a machine-password check or successful NETLOGON exchange |
| Netgroup | [Bounded RFC2307 reader](pkg/netgroup/), [shared domain routing](pkg/identityquery/netgroup.go) | Explicit schema/base opt-in; protected coherent census, validated nesting and whole client-local snapshots; no identity-cache-derived triples |
| Service/host/network | [Typed RFC2307-AD providers](pkg/nssdb/), [shared routing and leases](pkg/identityquery/databases.go) | Independent explicit schema/base opt-ins; shared [protected census](pkg/directoryquery/), no passwd/group-derived entries or DNS-cache substitution |
| Automount queries | [protected snapshot reader](pkg/automount/reader.go) supplies relevant schema/data | Read-only map/key provider is new; do not invoke sync/render/publish/systemd activation to answer a query |
| SSH keys | LQ06.4: separate UID-allowlisted SSH responder and explicit public-only user/host providers | No private-key projection, account/login decision, alias learning or known-hosts publication |
| sudo rules | LQ06.5: separate UID-allowlisted responder, invoking identity/UID checks and provisioned public sudoRole projection | Candidate queries only; sudo retains policy evaluation; no stale/partial success or host sudoers mutation |
| InfoPipe | LQ06.6: selected core user/group identity, membership and configured-domain objects | Independent bus-sender UID policy; no raw attribute dump, login decision, list/filter API, backend/control passthrough or mutation |
| Subordinate ID ranges/certificate-to-name queries | No complete public query contract exists | Optional provisioned range/certificate-mapping readers; no range allocation, certificate authentication or assertion of credential validity |

### 4.4 Cache ownership and freshness

| Layer | Current owner | Target behavior for all query adapters |
|---|---|---|
| Persisted LDAP objects/attributes | [`pkg/ldapcache`](pkg/ldapcache/store.go) over [`pkg/persist`](pkg/persist/store.go) | Existing scoped `ldap:obj:v2:` records, record/attribute expiry, corruption reporting and budget enforcement remain authoritative |
| Derived identity candidates | [`identity_candidates.go`](pkg/domain/identity_candidates.go) | Reuse complete candidate multimaps; store pointer, even mutation epoch, query revision and earliest expiry fence every derived answer |
| Single-value indexes/summaries | [`Domain index`](pkg/domain/index.go) | Hints only; load/validate authoritative records, including reverse uniqueness, before returning an identity |
| Existing winbind list payloads | [`handler state`](pkg/handlers/handler.go) | Current 30-second encoded caches are not a generic semantic cache; isolate them or replace with generation/freshness-fenced semantic snapshots before reuse |
| LDAP proxy search results | [`QueryCache`](pkg/ldapcache/queries.go) | Authorization-scoped memory-only search cache stays separate; never promote a user-bound LDAP result to a public NSS answer |
| New membership/enumeration/extension snapshots | Query boundary plus Domain/provider owners | Bounded records/bytes/leases; scoped by domain, operation, source/projection and generation; no per-protocol directory copy |
| SSSD/NSCD client-side cache | External client process/files | Not the server cache; see each transport's opt-out/migration rules. No editing another daemon's files |

Current defaults are 5-minute LDAP record TTL, 10,000 records, 64 MiB total
object policy and 1 MiB maximum record; candidate accounting has a separate
one-quarter share of the byte policy and the same entry ceiling. Do not assume
these independent accounts are an exact RSS limit. Retain the established
capacity diagnostics and measure added adapter/session memory separately.

A local cache miss is not proof of directory absence. Negative caching may be
added only for a completed authoritative lookup with known domain coverage;
cache key, TTL and capacity must be explicit. No negative entry for denied,
ambiguous, corrupt, oversized, partial, timed-out or unavailable results.
Invalidate/fence positives and negatives on refresh, delete, policy changes,
store replacement and generation retirement. A single-flight builder must not
allow one cancelled waiter to invalidate another request's borrowed data.

Default public identity queries do not serve expired data merely because a
transport is called "SSSD". SSSD offline password authentication and stale
offline identity policies are not inherited automatically. Any future stale
identity mode requires a separate explicit policy and tests.

### 4.5 Enumeration and large results

Create connection/session-scoped `set/get/end` state where the actual client
protocol requires it. Multiple cursors must not share a global offset. A reset
releases the old snapshot; end/disconnect/cancellation/shutdown releases it
exactly once.

The current cache can contain only a partial domain inventory because of
expiry, eviction or incomplete refresh. Therefore `ListPOSIXUsers` returning
some records does not establish a complete enumeration. Publish snapshots only
after a successful inventory-completion watermark for the selected domains and
all required attributes. Build through a bounded provider/paged scan; never
hold a bbolt read transaction across client I/O.

Pin immutable snapshot data until the cursor lease ends, with a bound on count,
bytes and idle/lifetime duration. Choose and test one explicit generation policy:
retire affected cursors with a retryable failure on semantic generation change;
never append a new generation to an old cursor. Enumeration disabled is an
explicit configured capability, not a successful empty directory.

If a complete snapshot exceeds its budget, refuse the start with the profile's
proven failure form. Do not truncate, repeat a page forever, or claim EOF on
resource exhaustion. If later measurements justify external bounded snapshots,
design their ownership separately before adding them.

## 5. Wire protocol profiles

Protocol-specific layouts, commands and source evidence are specified in the
following subsections. Each codec consumes bounded bytes and returns typed
operations; it must not acquire an LDAP connection, read configuration from
globals or mutate shared caches while parsing.

### 5.1 Winbind native struct protocol versus replay

Upstream `winbind_struct_protocol.h` defines a private local struct protocol.
It is not MS-NRPC, DCE/RPC, SMB or LDAP, and is not the public C ABI of
`libwbclient` itself. Clients use a fixed request struct plus explicitly sized
extra data and receive a fixed response struct plus command-specific extra
data. Request `length` and response `length` must follow their different
upstream definitions; do not assume both mean "entire stream packet".

Directly inspected upstream release headers establish this initial catalog:

| Header/revision | Interface | Relevance |
|---|---|---|
| [4.13.0](https://github.com/samba-team/samba/blob/3fe82c204f0d88cb6db50b7bd1f798b591a918f8/nsswitch/winbind_struct_protocol.h), [4.14.0](https://github.com/samba-team/samba/blob/9b49519cae3e967af9ea48dc5fcfb6c145e31db4/nsswitch/winbind_struct_protocol.h) | 31 | Older enterprise/LTS client lineages; downstream support must be checked separately |
| [4.15.0](https://github.com/samba-team/samba/blob/fc8342bd26d1c55ca5780b427f675f31147b27f9/nsswitch/winbind_struct_protocol.h), [4.15.13](https://github.com/samba-team/samba/blob/861b4f9fde0128609abcb4eafce6192fbf0a959a/nsswitch/winbind_struct_protocol.h) | 31 | Includes the upstream lineage used by Ubuntu 22.04-era clients |
| [4.16.10](https://github.com/samba-team/samba/blob/32d0bb892727ccdfc7bc81d93ab255898041c02b/nsswitch/winbind_struct_protocol.h) | 31 | Retained enterprise/legacy baseline |
| [4.17.0](https://github.com/samba-team/samba/blob/fbec737d9d3d992b54f52defcba62a304efef8f7/nsswitch/winbind_struct_protocol.h) | 32 | Adds trace ID/removes `INIT_CONNECTION` relative to 31 |
| [4.18.0](https://github.com/samba-team/samba/blob/a597a8767fabfe85ee0bcf869407e770a0c3e184/nsswitch/winbind_struct_protocol.h), [4.19.0](https://github.com/samba-team/samba/blob/b7921852ad6ac048abbbe577b9faced2d694c685/nsswitch/winbind_struct_protocol.h), [4.20.0](https://github.com/samba-team/samba/blob/8fdd82c8b9ccc39f0b5f5d6cc22fa69f67c913a4/nsswitch/winbind_struct_protocol.h), [4.21.0](https://github.com/samba-team/samba/blob/1c7d4b5b388ae2647732ed54834d5547a8c1357a/nsswitch/winbind_struct_protocol.h) | 32 | Inspect downstream builds even where the number is unchanged |
| [4.22.0](https://github.com/samba-team/samba/blob/7b3228b88eea776d092be2338fc70135f2e128f0/nsswitch/winbind_struct_protocol.h), [4.23.0](https://github.com/samba-team/samba/blob/942092eadf52c46f9bd913525015d53cb1cc8fb1/nsswitch/winbind_struct_protocol.h) | 33 | Removes `SHOW_SEQUENCE` and shifts following enum values |
| [4.24.0](https://github.com/samba-team/samba/blob/86f97e92d182c19435a8b60221a4ca383da77111/nsswitch/winbind_struct_protocol.h) | 33 | Separately inspected, not inferred from a later header |
| [4.25.0](https://github.com/samba-team/samba/blob/b439e3ec13425de85e03eb4ac394ad15273decf7/nsswitch/winbind_struct_protocol.h) | 33 | Recent inspected release point; not a promise about future releases |

These exact headers define `WINBINDD_MAX_EXTRA_DATA` as **128 KiB**, not
adbind's current 1 MiB extra-data constant. Honor the actual profile/client
limit. The baseline comment "4.17+ =33" is not a valid release mapping:
4.17.0 has interface 32. Identical interface values do not eliminate build,
patch, flag or client feature differences. Do not extrapolate this table to
every point release or a missing release series without inspecting its header.

Fields include command, PID, flags, domain/client metadata, a command union
and extra-data length. Some versions add metadata or remove enum members.
The interface query is command zero, returning the server's interface value;
it is a compatibility check, not proof the server has negotiated a version
chosen by the client. Client/server reconnect and mismatch behavior must match
the pinned official client.

Native struct fields use the supported local host ABI/byte order, not network
order. Upstream explicitly intends 32-bit NSS clients to work with 64-bit
winbind and uses padding/fixed-width time fields to preserve compatibility.
Therefore do **not** assume pointer width alone produces a different wire
layout; prove `sizeof`/offsets with multilib probes. Initially qualify Linux
little-endian amd64 and arm64 separately and include an i386-client/amd64-server
job where the target distro supplies multilib NSS. LQ00 freezes amd64 and one
actual i386/amd64 tuple; arm64 is explicitly not tested, not inferred from
amd64. Big-endian or other ABIs remain unsupported until their fixtures exist.

The current local 2128/2136 request sizes and 4008-byte serialization are
baseline observations, not substitutes for a source-derived profile. Probes
must cover union offsets, trailing fields and extra-data offsets, passwd/group
element sizes, response union/padding and all relevant scalar widths.
Do not serialize native pointer values or reproduce memory residue.

The [compiled probes](pkg/protocol/testdata/query_profiles/winbind_layout.c)
freeze requests of 2128 bytes (31) / 2136 bytes (32/33), with data at 312/320,
extra pointers at 2112/2120 and extra lengths at 2120/2128. Request `length`
is the fixed struct size; `extra_len` describes the separately transmitted tail.
Response `length` includes its 4008-byte fixed struct and tail; response data
starts at 8 and its pointer at 4000. Passwd elements are 1288 bytes; group
elements are **524**, including `gr_mem_ofs` at 520. UID/GID/PID/enums are
4 bytes, `SMB_TIME_T` is 8. Tested i386 retains the interface-32 wire sizes
despite 4-byte pointers. The artifacts contain the remaining probed offsets,
active command enums and flags, not a guessed architecture-wide layout.

The intentionally zeroed interface-query packets for 32 and 33 are identical.
Their common first packet cannot select different enum tables on one pathname;
use an explicit endpoint profile. Real clients supply incidental process fields
which are not a profile discriminator. The [Go controls](pkg/protocol/query_profiles_test.go)
assert this ambiguity and keep replay constants separate.

In the pinned `wb_common.c`, both public and privileged paths check directory
and socket type and root ownership using `lstat` (with a uid-wrapper exception).
There is no universal peer-credential check in that path.
`SELFTEST_WINBINDD_SOCKET_DIR` is conditional on nss-wrapper, not a supported
stock-client socket override. Fixtures therefore use the stock paths only
inside disposable containers.

Protocol facts that affect identity mappings:

| Wire family | Payload semantics | Logical query |
|---|---|---|
| `GETPWNAM`, `GETPWUID`, `GETPWSID` | Name, typed numeric UID or SID request; fixed passwd record with name/password placeholder/UID/GID/gecos/home/shell | User lookup with POSIX validation |
| `GETGRNAM`, `GETGRGID`, `GETGRLST` | Group record includes count and member-list offset into extra data; verify no-member/list variants separately | Group lookup/projection; never copy local simplified `Wingroup` blindly |
| `GETGROUPS` | Username request and typed GID array reply | Supplementary groups with client-specific primary-group handling |
| `SETPWENT/GETPWENT/ENDPWENT`, group equivalents | Client session and requested batch/count; passwd/group array plus any member payload | Enumeration lease and bounded page |
| `LIST_USERS`, `LIST_GROUPS` | Name inventory and explicit entry count where defined | AD name-only inventory, not POSIX enumeration |
| `LOOKUPSID`, `LOOKUPNAME`, `LOOKUPRIDS`, `LOOKUPSIDS` | SID/domain/name/RID inputs, account types, per-result mapping semantics | Domain-aware metadata and batch lookup |
| `SIDS_TO_XIDS`, `XIDS_TO_SIDS` | Batch ordered typed mappings, including the profile's unmapped representation | Checked typed ID/SID conversions; no compacting away failed items |
| `GETUSERSIDS`, `GETUSERDOMGROUPS`, `GETSIDALIASES` | Different token/domain/alias expansion contracts | Distinct membership operations |
| `INFO`, `DOMAIN_NAME`, `DOMAIN_INFO`, `NETBIOS_NAME`, `LIST_TRUSTDOM` | Server/domain/trust metadata | Public configuration plus validated Domain metadata |
| `GETDCNAME`, `DSGETDCNAME`, `DC_INFO`, `PING_DC` | Different DC lookup/status contracts | Real corresponding query; cached selected-DC metadata alone is not a successful active DC ping |
| `SHOW_SEQUENCE`, WINS queries, remaining public queries | Version-dependent read semantics | Explicit provider or unsupported result; never generic `OK` |
| `PRIV_PIPE_DIR` | Discovery of a distinct privileged pipe | Profile-correct refusal when no privileged service exists |
| PAM, ccache, machine-password checks/changes, `ALLOCATE_*`, `DUAL_*` | Authentication, mutation or internal daemon IPC | Not implemented by the new query adapters |

Modern native `SID_TO_UID`/`SID_TO_GID`/`UID_TO_SID`/`GID_TO_SID` public commands
were replaced by batch `SIDS_TO_XIDS`/`XIDS_TO_SIDS` before interfaces 31..33.
The similarly named methods remain useful internal semantic operations;
the current compatibility command IDs are not their modern native wire IDs.
Raw command numbers must be generated/tested per interface, not copied from
the replay constants or from a neighboring release.

Top-level response results are `ERROR=0`, `PENDING=1`, `OK=2`.
There is no universal top-level errno. Command-specific payloads may carry
additional status, unmapped items or counts. Do not write a generic NTSTATUS
into every failure union. Use the verified client interpretation per command;
do not emit `PENDING` unless the exact upstream exchange supports it.
An unmapped element in a batch is not permission to lose its position or call
an interrupted batch complete.

**Replay isolation:** move captured layout aliases, artificial response lengths,
nonzero captured padding and fixture-specific member ordering behind an explicit
replay-only codec/test path. Preserve historical replay evidence, but make live
profiles deterministic, padding-zeroed and source-derived. No live profile is
selected by `nss_winbind` caller strings or packet-content heuristics.

### 5.2 SSSD NSS framing and core commands

SSSD NSS is a separate protocol. Its header is **16 bytes**, four host-order
32-bit unsigned words:

| Offset | Request | Reply |
|---|---|---|
| 0 | Complete packet length, including header | Complete packet length |
| 4 | Command | Corresponding command |
| 8 | Reserved | Server status/errno |
| 12 | Reserved | Reserved |
| 16 onward | Command-specific body | Command-specific body |

The client framing implementation and responder-specific builders, not an
assumed generic TLV format, define the body. Reserved fields are zero on output;
reject incompatible input only according to the pinned profile's contract.
Validate the echoed command and packet length. Native scalar copying means a
little-endian codec is not automatically portable to a big-endian Linux host.

`SSS_GET_VERSION=0x0001` selects/checks each responder's independent protocol:
NSS **1**, autofs **1**, sudo **1**, SSH **0** in the verified definitions.
PAM **3** and PAC **1** are separate excluded protocols. Do not use the NSS
version for every socket or call this "SSSD version 1" in a capability report.
At the pinned SSSD source below, a client supplies a 32-bit requested version;
the common version handler returns a matching supported value or zero.
The client checks this result. Common command dispatch does not itself make
this exchange a mandatory authorization/command-capability gate. Match the
verified client flow rather than inventing downgrade negotiation, assuming the
version proves peer identity, or declaring every extension available afterward.

The NSS command registry must account for the following active query codes;
presence in this table is **not** current adbind implementation:

| Codes | NSS operations | Shared semantic mapping |
|---|---|---|
| `0x0011`, `0x0012` | `GETPWNAM`, `GETPWUID` | User name/UID |
| `0x0013`, `0x0014`, `0x0015` | `SETPWENT`, `GETPWENT`, `ENDPWENT` | Passwd enumeration |
| `0x0019`, `0x001A` | `GETPWNAM_EX`, `GETPWUID_EX` | Same lookup with validated cache-control semantics |
| `0x0021`, `0x0022` | `GETGRNAM`, `GETGRGID` | Group name/GID |
| `0x0023`, `0x0024`, `0x0025` | `SETGRENT`, `GETGRENT`, `ENDGRENT` | Group enumeration |
| `0x0026`, `0x002E` | `INITGR`, `INITGR_EX` | Initgroups, not a group struct |
| `0x0029`, `0x002A` | `GETGRNAM_EX`, `GETGRGID_EX` | Group lookup with validated cache-control semantics |
| `0x0051`..`0x0056` | Host symbols; active name2/address and set/get/end | LQ06.2 directory hosts; frozen name/name2 entry points both send `0x52`, not the unused `0x51` |
| `0x0061`..`0x0063` | Netgroup set/get/end symbols | LQ06.1 implements only the active `SETNETGRENT` request; frozen getters/end operate on client-local data, not wire get/end commands |
| `0x0071`..`0x0075` | Network name/address and enumeration family | LQ06.2 explicit IPv4 network provider |
| `0x00A1`..`0x00A5` | Service name/port and enumeration family | LQ06.2 explicit service/protocol provider |
| `0x0130` | `GET_SUBID_RANGES` | Optional provisioned subordinate ID ranges |

Core bodies, derived from the actual pinned client/parser functions, not only
their comments (`u32` below is host-order unsigned 32-bit; `s` is a terminated
string):

| Exchange | Body layout |
|---|---|
| `GETPWNAM`, `GETGRNAM`, `INITGR` request | `name s` / `username s` |
| `GETPWUID`, `GETGRGID` request | `id u32` (4 bytes, not 8) |
| Name `_EX` request | `name s`, followed immediately by `flags u32` |
| ID `_EX` request | `id u32`, `flags u32` (exactly 8 bytes) |
| `GETPWENT`, `GETGRENT` request | Requested maximum record count `u32`; set/end bodies are empty |
| Passwd/group query reply prefix | `num_results u32`, `reserved u32`, then records |
| One passwd record | `uid u32`, `gid u32`, then `name s`, `passwd s`, `gecos s`, `home s`, `shell s` |
| One group record | `gid u32`, `member_count u32`, then `name s`, `passwd s`, then exactly `member_count` member-name strings |
| `INITGR` reply | `gid_count u32`, `reserved u32`, then exactly that many `gid u32` values |

Enumeration replies use the same passwd/group record packers and count/reserved
prefix, not a distinct invented element structure. Each string above is
NUL-terminated, with no individual length prefix.

**Source-hygiene trap:** the inspected `nss_group.c` request comments describe
an old GID/count-shaped initgroups request and an incorrect GID byte range.
Actual `_nss_sss_initgroups_dyn` sends `user_len+1` bytes from `user`; the
initial group and caller's limit are local client bookkeeping, not those wire
fields. `_nss_sss_getgrgid_r` sends `sizeof(uint32_t)`. Pin and test function
bodies; copying a nearby upstream comment would create a broken responder.

The exact active set varies with the pinned release. Header blocks for
aliases/ethers/protocols/RPC/shadow may be disabled with `#if 0`; their symbolic
presence is not an implemented feature and does not justify exposing password
hashes. Resolve platform-specific sockaddr/scalar/string structures from each
client, not a guessed copy of the winbind representation.
Identical NSS version 1 values do not prove identical extension availability.
LQ00 must include still-deployed LTS SSSD 2.6/2.8 package lineages, the
enterprise/LTS 2.9 line and each selected newer stable line/client package
separately, with its active enum and entrypoints.
The matrix must also record removed/deprecated clients, not merely a surviving
command constant in a shared header.

### 5.3 SSSD SID/idmap extensions and public attributes

These commands share the NSS responder, with independent result type semantics:

| Code(s) | Operations | Query mapping |
|---|---|---|
| `0x0111`, `0x011C`, `0x011D` | `GETSIDBYNAME`, `GETSIDBYUSERNAME`, `GETSIDBYGROUPNAME` | Qualified name to SID, preserving requested class |
| `0x0112`, `0x0118`, `0x0119` | `GETSIDBYID`, `GETSIDBYUID`, `GETSIDBYGID` | Untyped/typed Unix ID to SID; untyped collisions are not first-wins |
| `0x0113` | `GETNAMEBYSID` | SID to qualified name and identity type |
| `0x0114` | `GETIDBYSID` | SID to checked Unix ID and type |
| `0x0115`, `0x011A`, `0x011B` | `GETORIGBYNAME`, `GETORIGBYUSERNAME`, `GETORIGBYGROUPNAME` | New public allowlisted original-attribute projection |
| `0x0116`, `0x0117` | `GETNAMEBYCERT`, `GETLISTBYCERT` | LQ06.8: opt-in exact DER-to-user associations, not authentication |

`sss_id_type` distinguishes unspecified, UID, GID and BOTH. A shared numeric
UID/GID alone does not prove BOTH: require the pinned client's/provider's
identity-type contract and corresponding authoritative mappings.
Result strings, attribute pairs and type tags must match the official helper
library's parser. Preserve ordered input/output association for batch helper
APIs even if the library issues several requests internally.

Single idmap replies start with `count u32`, `reserved u32`, `id_type u32`,
then the command's terminated string or numeric `u32`. `GETORIG*` has count 1
and the same prefix, followed by alternating key/value NUL strings to the end;
there is **no attribute-pair count**. `GETLISTBYCERT` instead starts with
count/reserved and repeats type/name pairs. Do not apply the single-result
prefix to every list. These positive provider-dependent shapes are
source-derived, not AD-qualified by the proxy/files fixture.
LQ06.8 separately qualifies the certificate API/client behavior and protected
synthetic source under [the exact mapping policy](#715-lq068-exact-certificate-to-user-associations);
live AD and certificate authentication remain outside that evidence.

Never return raw cached object attributes for `GETORIG*`. Define allowed keys,
types, multiplicity and normalization, omit secrets and security descriptors,
and fence the projection by domain/source/policy revision. Treat client cache
flags and cache-only requests as semantics, not hints to ignore: an adapter
unable to honor them returns the profile's unsupported/invalid outcome.
Implement explicit query execution policy only after tracing each flag through
the actual helper and responder. Client mmap bypass, server-cache-only access,
fresh directory reads and local invalidation are different operations. A public
flag cannot authorize foreign-cache mutation, bypass domain/ID validation or
create unlimited backend refreshes. Rate/admission-limit any supported refresh.

### 5.4 SSSD client fast-cache and side responders

NSS clients can read mmap identity caches without contacting the responder.
The mmap ABI has its own versions/barriers/record lifetime rules independent
of NSS protocol version. A socket responder does not need to write this ABI,
but its tests must prove the official client reaches the socket after an
eligible miss or an explicit cache bypass.

At the pinned client, `SSS_NSS_USE_MEMCACHE=NO` is the environment opt-out
(case-insensitive `NO`): the mmap context returns `EPERM` before opening a file,
and the ordinary NSS call falls through to socket lookup. It is not a wire
flag or the `NO_CACHE` backend-query extension. On normal calls the client
tries mmap, and may repeat that check under its lock before querying the socket.
A hit or caller-buffer `ERANGE` returns from the mmap path; a miss/unusable
mapping falls through. Tests must count actual socket/backend calls.
Secure-execution/client builds and already mapped long-running clients need
their own evidence; an environment bypass in a normal test process is not an
operator-wide invalidation procedure.

The `_EX` helper flags at this source are `NO_FLAGS=0`, `NO_CACHE=1<<0` and
`INVALIDATE_CACHE=1<<1`; combining the latter two is invalid. The responder
uses distinct backend/cache bypass paths. Some helper declarations are
build-conditional. The old `nss_trusted_users` header comment is not evidence
of an implemented confdb option: it is absent from the researched pins.
NSS `eval_flags` does not check `cctx->priv`. That field means a private
listening socket in 2.6-2.9, but peer effective UID 0 in 2.10+; neither proves
an NSS cache-flag ACL. Public NSS socket creation uses umask 0111 (mode 0666),
with a build-selected pipe directory. New adapters intentionally reject cache
mutation/refresh flags until explicit policy and client qualification exist;
this is an adbind boundary, not an inherited upstream restriction.
No undocumented cache-only mode is added by inventing a spare bit.

No mmap writer is proposed. Do not read or mutate SSSD sysdb files, reuse a
foreign daemon's mmap directory, emulate its invalidation tool, or certify
socket correctness from cached `getent` output. Authorized migration must
handle stale client mappings and existing NSCD caches as separate ownership
problems; do not assume unlinking a file refreshes every long-running client.

Other SSSD query responders reuse common framing but not NSS payloads:
sudo `0x00C1/0x00C2`, autofs `0x00D1`..`0x00D4`, SSH `0x00E1/0x00E2`.
Each needs its own handshake, peer/policy checks, encoder, backend and test
matrix. InfoPipe is system D-Bus with its own introspectable object interfaces,
access policy and errors. No generic NSS packet dispatch to PAM/PAC, sudo or
D-Bus method names is permitted.
The pinned ordinary NSS request path does not apply the same filesystem/peer
credential checks as the PAM client's checked path. This is not permission to
relax server-side path protection; it makes protected socket ancestry essential.
Do not infer PAM trust or arbitrary stock-path compatibility from a rootless
NSS fixture using a specially built client.

### 5.5 Other local query protocol profiles

| Adapter | Protocol shape | Non-goals and required client proof |
|---|---|---|
| NSCD compatible | Native request header containing version/type/key length; glibc NSCD protocol version 2; database-specific response headers and strings/arrays | No `SCM_RIGHTS` shared-cache descriptors or admin flush/shutdown/stats implementation; verify fallback from shared-memory requests to socket queries and prevent NSS recursion |
| nslcd | Version 2, network-byte-order typed primitives; version/action request, echoed version/action response, begin-marked records and explicit end marker | Separate from host-order winbind/SSSD. Only NSS query actions; no PAM authentication, password changes, secret shadow data or unbounded stream |
| systemd userdb | Varlink JSON messages over Unix stream with NUL message boundaries; `io.systemd.UserDatabase` user/group/membership methods | Correct streaming continuation/error semantics and service selection, public JSON record projection, no recursive NSS/multiplexer loop, no privileged password/auth record section |

The [upstream userdb API](https://systemd.io/USER_GROUP_API/) defines
`GetUserRecord`, `GetGroupRecord` and `GetMemberships`, with a `service` selector,
streaming enumeration and an `incomplete` record indication. The first
successful user/group result can win among providers; the API does not resolve
ID/name collisions for us. Reserve a non-colliding configured namespace and do
not assume adbind's cross-domain checks detect an independent local provider's
conflicting answer. Membership aggregation and reverse group membership need
their own complete-query API; `GetUserGroups` is not sufficient for every
`GetMemberships` selector. Provider registration must avoid recursion through
`io.systemd.NameServiceSwitch`/`nss-systemd`.

Freeze each optional profile's exact constants, error/result layouts and IDL in
LQ07 before implementing it. The selected nslcd subset is recorded in
[section 7.18](#718-lq072-query-only-nslcd); the inventory alone is not complete
NSCD/nslcd/userdb conformance. Userdb integration must register an
owned provider name, not bind or replace the system multiplexer socket.
The implemented userdb contract is recorded in
[section 7.19](#719-lq073-public-systemd-userdb).

## 6. Error, resource and observability contract

Every adapter must have its own source-derived wire-error mapping table and a
shared internal outcome table. `NotFound` is not `Unavailable`; invalid mapping
and ambiguity are not negative-cacheable absence. An unrepresentable value is
not silently truncated. An unsupported extension returns the client's proven
unsupported outcome; where an older protocol has no distinct outcome, preserve
failure without claiming support and document the resulting NSS behavior.

| Outcome | Winbind native | SSSD NSS / helper consequence |
|---|---|---|
| Found | `OK`, command-specific exact result | Zero header status and valid command result count/body |
| Authoritative absence | Profile/command-specific failed or unmapped result | Core singular lookups recognize a successful empty result set as `NSS_STATUS_NOTFOUND`; do not assume every absence is header `ENOENT` |
| Multiple matches for one identity | Failure; no chosen winner | Singular passwd/group client parser rejects unexpected multiplicity; never emit several records as a successful single lookup |
| Backend/storage unavailable | `ERROR` with only status fields defined for that command | Nonzero error status mapped through the actual client; not a zero-result success |
| Unknown/unsupported | Verified command failure, never a fabricated empty identity | Helper API can distinguish `ENOSYS`; verify ordinary NSS library mapping separately |
| Caller result buffer too small | Official client/NSS buffer handling, not truncated wire record | Client `ERANGE`/`NSS_STATUS_TRYAGAIN`; retry must preserve the record/cursor contract |
| Server budget/deadline/cancellation | Proven failure/connection termination with internal cause | Proven server failure/termination, not an artificial `ERANGE` loop or `EnumerationEnd` |

The helper API documents domain/type-specific errors such as `ENOENT`,
`ENETUNREACH`, `ENOSYS`, `EINVAL` and `EIO`; do not assume every entrypoint maps
these identically to glibc NSS statuses. LQ00 records one expected client-visible
status/errno for each operation/outcome, then adapter tests assert it.

For the initial corpus, native `ERROR` yields NSS `NOTFOUND`/errno 0; transport
failure or interface mismatch yields `UNAVAIL`/errnop 0. The latter zero is not
a successful lookup. SSSD's successful zero-result reply yields `NOTFOUND`/0.
Ubuntu/Debian/Leap NSS clients map header `ENOENT` to `UNAVAIL`/2, `EIO` to
`UNAVAIL`/5 and `EAGAIN` to `TRYAGAIN`/11. Wrong echoed commands yield
`UNAVAIL`/`EBADMSG` (74), bad versions `UNAVAIL`/`EFAULT` (14), and bad
single-result counts/short records `TRYAGAIN`/`EBADMSG`. Missing sockets yield
`UNAVAIL`/2. Native positive-record oracle calls prove tiny-buffer
`TRYAGAIN`/`ERANGE` (34), then same-process success.

**Downstream exception:** Rocky 9 and Fedora 44 enable upstream
`--enable-sss-default-nss-plugin` (`NONSTANDARD_SSS_NSS_BEHAVIOUR`), collapsing
the above NSS `UNAVAIL` branches into `NOTFOUND`/0. `TRYAGAIN` and the idmap
helper's own errno are not transformed. Do not collapse internal unavailable
outcomes merely because these clients do. This is measured binary behavior,
not a universal SSSD rule. Immutable build-spec provenance:

- Fedora `2.13.1-2.fc44`, Koji build 3033018:
  [spec at b2dadd5](https://src.fedoraproject.org/rpms/sssd/raw/b2dadd5d343d4b1b3c71562fe5641e74caea45ba/f/sssd.spec),
  flag at line 513, SHA-256
  `f7e6299ad316228c04a42435a46091f24a0851809cdd1e47b4241fb4cf89ccbe`.
- Rocky `2.9.8-4.el9_8.1`, import tag `imports/r9/sssd-2.9.8-4.el9_8.1`:
  [spec at 656a0ef](https://git.rockylinux.org/staging/rpms/sssd/-/blob/656a0ef127b68cf3669f01ad96bbc8295fd0558f/SPECS/sssd.spec),
  flag at line 525, SHA-256
  `73a260febc59dececf8cecb83fdbfb7b5c9006f5cd6b7c14372042d2645b7d69`.

The remaining distributions' flag absence is not inferred from an uninspected
build spec; their recorded stock binary outcomes are the evidence.

Use `io.ReadFull`-equivalent framing with fixed headers, overflow-checked total
sizes, bounded terminators, exact nested counts/offsets and full-write handling.
Reject trailing/duplicate fields unless upstream explicitly permits them.
Reject inconsistent lengths before allocation. EOF after a partial header/body
is a protocol failure, not an empty query. Do not use idle-time sideband sniffing
for newly implemented native frames.

Initial protocol-frame cap: 1 MiB total request and 1 MiB encoded response,
matching the existing winbind extra-data scale but accounted as actual total
allocation. Native fixed headers/structs count toward the request cap.
This is an outer adbind safety ceiling, **not** a replacement for a smaller
upstream profile limit (notably winbind's source-defined extra-data limit).
Enforce the smaller applicable profile/host budget before allocation.
Commands that need larger replies are not supported by raising a constant
without large-group/client tests and an approved budget. Refuse oversize with a
documented protocol outcome; client `ERANGE`/caller-buffer retries must never be
confused with server frame-budget exhaustion.

Reuse [netutil limits](pkg/netutil/work.go): currently defaults of 128 accepted
connections, 64 admitted workers, 64 MiB accounted bytes, 5-second I/O/request
timeouts and 10-second shutdown. Enforce one shared aggregate and bounded
per-endpoint shares. Cursor default proposal: at most one passwd and one group
cursor per connection, 30-second idle / 120-second maximum lifetime, within the
aggregate byte pool. These are proposed safety limits, not measured SLOs;
source fixtures must establish native client behavior before freezing them.
Do not wait five seconds for an LDAP request when the client has already
disconnected; propagate cancellation and release borrowed generations.

Record fixed-cardinality family/profile/operation/outcome counts, cache
hit/miss/fallback, LDAP work, active cursor/bytes, rejected frames and shutdown
drains. Separate dispatch wait, cache, backend and encoding latency.
Malformed-client logs are rate-limited and contain stage/size/profile, not raw
payloads, names, group lists, credentials or paths controlled by the request.
Use peer identity only in protected diagnostics when necessary.

Readiness reports which configured adapters have bound and which data providers
are usable. A version handshake proves codec availability, not AD health.
Unknown command counters never grow a map keyed by untrusted opcode.
Disable raw production recording on new public/auth-adjacent endpoints by
default; sanitized synthetic fixtures are the normal debug artifact.

## 7. Verification and compatibility evidence

An adapter is not complete because hand-crafted Go packets round-trip.

1. Generate ABI/command fixtures using small maintained C probes compiled
   against pinned upstream/distro headers. Record source revision, downstream
   patches, compiler flags, libc, architecture, `sizeof`/`offsetof`, enum values,
   byte order and fixture hashes. Store only intentionally public synthetic
   data, not captures containing real identities, passwords or memory residue.
2. Run independent official client libraries against both the reference daemon
   and adbind with the same synthetic directory fixture. Compare semantic
   results and protocol-required bytes, not uninitialized padding or incidental
   group ordering. Never use adbind's encoder to generate its only decoder
   oracle.
3. Include glibc NSS `getent passwd/group`, `id`/initgroups, enumeration with tiny
   caller buffers/retries, read-only `wbinfo`/libwbclient and libsss idmap tests.
   Test actual stock-library paths on disposable images; custom clients alone
   do not qualify host integration. A musl build passing Go tests does not
   establish glibc NSS module support.
4. Test split/coalesced frames, multiple requests, partial writes/EOF, reconnects,
   bad versions/opcodes, boundary counts, string termination, integer overflow,
   32/64-bit ABI and unsupported endian refusal. Fuzz codecs without AD access.
5. Assert root exclusion, cross-domain collision/qualification, class/UID/GID/SID
   reverse uniqueness, duplicate object records, expired and missing attributes,
   partial cache inventory, deletion, refresh races, cancellation and corruption.
   Group expansion must not silently drop unresolvable mandatory results.
6. Exercise real client fast-cache paths and socket-only bypass, reference
   client `NOTFOUND`/`UNAVAIL`/`TRYAGAIN` distinctions and `ERANGE` retry behavior.
   Never certify an endpoint from a lookup answered entirely by another cache.
7. Repeat bounded concurrency/race/drain and startup rollback; measure 1K/10K/100K
   mixed-domain fixtures, warm/cold/negative/ambiguous paths, membership fanout,
   enumeration, cache churn, endpoint count and client retry amplification.
   Report successful responses separately from refused/cancelled attempts.
8. Preserve the complete maintained offline scope, fixed race seeds/counts,
   timeouts, pinned SA tooling, release output contract and credential exclusion.
   Gate native/libc/distro tests separately; do not remove them because emulation
   or a CI image lacks a package. Absence is `not-tested`.

Release notes and diagnostics must list each verified tuple and unsupported
family. Qualification of this feature does not close F6/Phase 5 live AD,
Windows/native-platform, full-daemon soak or signed-release gates.

### 7.1 Frozen LQ00 evidence

**LQ00 DONE for the following initial profiles; LQ01/LQ02 implemented below;
LQ03 native, LQ04 SSSD NSS/idmap and LQ05 enumeration/membership/coherence implemented below;
LQ06 authorization, netgroups and NSS databases implemented below; remaining LQ06 families and LQ07-LQ08 open.**
The [catalog](pkg/protocol/testdata/query_profiles/catalog.json) is the canonical
machine-readable source/client/ABI/socket/error matrix. Its status explicitly
means **query fixtures, not runtime support**. Each linked artifact records exact
source commits/header hashes, active enums/flags, C sizes/offsets, compiler/libc,
actual module paths/ELF classes/hashes, public base-image manifest/layer digests,
downloaded package/source-package revisions/archive hashes, official client call
sequences and client outcomes. Table versions include downstream revisions;
RPM epoch 0 is omitted here, not in receipts.

| Frozen artifact / distribution | Samba package | SSSD package | Interface / glibc |
|---|---|---|---|
| [Ubuntu 22.04 LTS amd64](pkg/protocol/testdata/query_profiles/ubuntu2204-amd64.json) | `2:4.15.13+dfsg-0ubuntu1.13` | `2.6.3-1ubuntu3.9` | 31 / 2.35 |
| [Ubuntu 24.04 LTS amd64](pkg/protocol/testdata/query_profiles/ubuntu2404-amd64.json) | `2:4.19.5+dfsg-4ubuntu9.8` | `2.9.4-1.1ubuntu6.8` | 32 / 2.39 |
| [Debian 12 LTS amd64](pkg/protocol/testdata/query_profiles/debian12-amd64.json) | `2:4.17.12+dfsg-0+deb12u4` | `2.8.2-4+deb12u1` | 32 / 2.36 |
| [Debian 13 stable amd64](pkg/protocol/testdata/query_profiles/debian13-amd64.json) | `2:4.22.11+dfsg-0+deb13u1` | `2.10.1-2+b1` | 33 / 2.41 |
| [Rocky Linux 9 amd64](pkg/protocol/testdata/query_profiles/rocky9-amd64.json) | `4.23.5-12.el9_8` | `2.9.8-4.el9_8.1` | 33 / 2.34 |
| [openSUSE Leap 16.0 amd64](pkg/protocol/testdata/query_profiles/leap16-amd64.json) | `4.22.11+git.560.f0322ab554-160000.1.1` | `2.10.2-160000.5.1` | 33 / 2.40 |
| [Fedora 44 amd64](pkg/protocol/testdata/query_profiles/fedora44-amd64.json) | `2:4.24.7-1.fc44` | `2.13.1-2.fc44` | 33 / 2.43 |
| [Debian 12 i386 client / amd64 server](pkg/protocol/testdata/query_profiles/debian12-i386.json) | Same Debian 12 revision, actual i386 NSS libraries | Same Debian 12 revision, actual i386 NSS libraries | 32 / 2.36 |

All selected stock SSSD clients use `/var/lib/sss/pipes/nss`; winbind uses
`/var/run/samba/winbindd/pipe` on Ubuntu 22.04/Leap, `/run/samba/winbindd/pipe`
elsewhere. The container's `/var/run` aliases `/run`. Server ABI is amd64,
little-endian/glibc throughout. New typed SSSD `GETORIGBYUSERNAME/GROUPNAME`
appears in the selected 2.8+ profiles; typed `GETSIDBYUSERNAME/GROUPNAME` in
2.9+. Disabled enum blocks never become capabilities. Every exercised core NSS
entrypoint and `sss_nss_getsidbyname` remains present in these selected builds;
build-conditional timeout helpers are not inferred from a header declaration.
Retired native `INIT_CONNECTION` (after 31) and `SHOW_SEQUENCE` (after 32)
are recorded by the per-profile enum probes, not aliased to surviving commands.

**Measured:** 8 tuples x 28 independent reference client calls = **224** calls,
plus 8 x 14 isolated client controls = **112** controls. Real Samba standalone
SAM answers synthetic SID/name and discovery queries; real SSSD proxy/files
answers passwd/group/numeric/initgroups queries and first-entry enumeration
with same-process small-buffer retries. Calls use stock `wbinfo`, stock NSS
modules loaded by the [C client](pkg/protocol/testdata/query_profiles/nss_client.c),
stock `getent` for responder readiness, and the official idmap library through
the [helper probe](pkg/protocol/testdata/query_profiles/idmap_client.py).
Full synthetic SSSD wire frames are retained; native captures retain only
length/command/result/path metadata, never PIDs, pointers or memory residue.
Native canonical version frames come from the zeroed C probe.

**Evidence boundaries:** local SAM returns NOTFOUND for these POSIX NSS
queries. Positive native passwd/group decoding and ERANGE retry are separately
proven by a source-layout oracle, not claimed as positive daemon evidence.
Proxy/files has no SID: the real idmap helper's absence/errno and call sequence
are measured; positive SID/original-attribute provider responses remain
source-derived. The i386 tuple qualifies actual 32-bit NSS calls, not its
64-bit Python/idmap helper. Enumeration fixtures cover first-entry/retry flow,
not LQ05's complete bounded cursors. Pinned upstream headers plus exact
downstream binaries do not claim every downstream patch was rebuilt.
Package receipts describe the downloaded/extracted dependency closure, not a
fully installed dpkg/rpm database or a vendor-certified OS image.

SUSE-derived evidence is Leap, **not licensed SLES certification**; Rocky is
not distinct RHEL-vendor qualification. The catalog explicitly rejects those
unavailable vendor tuples, arm64, big-endian, musl NSS, unlisted package/ABI
tuples, unselected Ubuntu ESM/EOL Debian, and optional Level B/C families.
Their absence is not a nearest-profile fallback. No live AD was used and no
host NSS/PAM configuration, identity socket or identity service was modified.

#### Reproduce and extend

Offline owner controls require neither Docker nor a C toolchain.
Scoped [line-ending rules](pkg/protocol/testdata/query_profiles/.gitattributes)
keep the hash-bound JSON/C/Python inputs byte-stable on Windows checkouts too:

```sh
go test -count=1 -run '^TestFrozenQuery' ./pkg/protocol
```

Fixture-tool tests additionally compile a synthetic header using the local C
compiler; they do not run daemons:

```sh
python3 -m unittest discover -s pkg/protocol/testdata/query_profiles -p '*_test.py' -v
```

For new reference evidence, explicitly provision a disposable local image with
the recorded stock daemons/libraries, Python 3, GCC/binutils, libc development
headers and strace (plus actual multilib development/NSS packages for i386).
Use exact public package archives/base manifests recorded in the artifact,
verify hashes, and retain new image-bound package receipts. Fixture image IDs
are local import identities, **not publicly pullable image names**. Public
image/package preparation is not performed by the collector; no host package
installation or maintainer scripts are required.

Download and hash-check the catalog's exact original upstream headers:
Samba `nsswitch/winbind_struct_protocol.h`; SSSD `src/sss_client/sss_cli.h`
and `src/shared/safealign.h` at their corresponding recorded commits.
The support-header SHA-256 across all selected SSSD commits is
`27d1f69a53b5b94ed7a76fade2d8687a5aa111dca012d98dc3b69ab62cf92da8`.
The [probe](pkg/protocol/testdata/query_profiles/probe.py) preprocesses active
enums and compiles original headers, rejecting hash drift. For 2.13's generated
`config.h` include, the supplied empty header is explicitly constants-only:
it is not a reconstruction of downstream client build flags.

Run the [collector](pkg/protocol/testdata/query_profiles/collect.py) with
explicit paths/digests and a new dedicated evidence directory:

```sh
python3 pkg/protocol/testdata/query_profiles/collect.py \
  --image "$IMAGE_SHA256" --client-abi amd64 \
  --header "$WINBIND_HEADER" --header-sha256 "$WINBIND_HEADER_SHA256" \
  --sssd-header "$SSSD_HEADER" --sssd-header-sha256 "$SSSD_HEADER_SHA256" \
  --sssd-support-header "$SAFEALIGN_HEADER" --sssd-support-sha256 "$SAFEALIGN_SHA256" \
  --output "$NEW_EVIDENCE_DIRECTORY"
```

`--sudo` is opt-in and requires separate explicit authorization. Containers use
`--rm --network none`, read-only harness/header mounts and empty tmpfs state,
with only a dedicated evidence output writable on the host. The guarded
[reference runner](pkg/protocol/testdata/query_profiles/reference.py) refuses
host execution. It never runs adbind. The separate
[client oracle](pkg/protocol/testdata/query_profiles/client_errors.py) labels
malformed/error/source-layout controls separately from daemon replies.
Transport tests cover split/coalesced/short IO, i386 socketcall names,
descriptor reuse, MSG_PEEK, invalid lengths and truncated streams.

Freeze a report using [freeze.py](pkg/protocol/testdata/query_profiles/freeze.py):

```sh
python3 pkg/protocol/testdata/query_profiles/freeze.py \
  --evidence "$NEW_EVIDENCE_DIRECTORY/collected.json" \
  --provenance "$IMAGE_PACKAGE_PROVENANCE_JSON" --output "$NEW_SNAPSHOT_JSON"
```

Provenance contains the matching `image_id`, `package_archives` (file, package,
version, architecture, source_package, SHA-256), `package_archive_scope` and
`base_image` manifest/layer receipts. An existing artifact can supply these
fields only when rerunning its **identical immutable image**. The freezer
rejects image/harness drift and incomplete counts, writes a new file exclusively,
and prints its SHA-256; all eight stored artifacts have byte-identical
round-trip tests. Deliberately review/import the snapshot and update its catalog
hash/source/profile metadata, then run the offline controls. Do not rewrite
recorded harness hashes to make unexecuted tools appear qualified.

### 7.2 Implemented LQ01 boundary

**LQ01 DONE.** [`pkg/identityquery`](pkg/identityquery/) owns context-aware typed
passwd/group, membership, SID/name, typed Unix-ID/SID, metadata and existing
stateless inventory operations. Its backend interface contains no authentication,
transport or mutation methods. Name inventories return strings; POSIX inventories
return validated records, never sparse name-only passwd objects.

- **Integration:** [`NewDomainHandler`](pkg/handlers/handler.go) and the
  [generation factory](cmd/adbind/reconfigure.go) require Domain read ownership
  and a separate authentication owner. `NewHandler`/`NewHandlerWithLDAP` remain
  explicit legacy/replay factories; attaching a Domain does not silently change
  their mode. Existing configured PAM authentication remains a separate,
  single-attempt credential path. No query-only authentication endpoint is added.
- **Selection:** production currently registers only its primary Domain and
  explicitly configured NetBIOS alias. The reusable service accepts multiple
  selected scopes; it does not discover trust domains or guess UPN suffixes.
  An auto-derived `domain.name` DNS label is not a NetBIOS alias: configure
  `domain.name` explicitly or use `domain.netbios_name`; otherwise use the DNS
  qualifier/unqualified form. Verified dynamic alias/configuration discovery is
  not inferred from a client-supplied string.
  Unqualified names search every selected scope and reject collisions. DNS/alias,
  UPN and separate LOOKUPNAME domain fields are validated before account lookup;
  conflicting/unknown qualifiers never become local unqualified names.
- **Mappings:** IDs retain user/group kind and the existing non-root 32-bit
  provisioned range. Selected scopes must agree on global class-specific numeric
  uniqueness, including emitted primary GIDs in multi-scope passwd results.
  Required inverse lookups, SID identity and account class are checked; an
  unavailable scope cannot certify uniqueness. SID/name metadata does not require
  POSIX eligibility, and no RID-derived IDs are synthesized.
  Canonical user/group records retain the selected DNS owner in `Domain`, even
  without a DN, so future codecs can format names without guessing ownership.
- **Membership:** known-user results separate primary GID from deduplicated
  supplementary GIDs; the existing GETGROUPS projection emits the supplementary
  set. Direct group members must resolve to validated users in selected domains.
  Unknown, corrupt, non-POSIX, nested-group, computer or unselected-domain members
  fail the whole group rather than disappearing. Token, same-domain group and
  domain-local alias SID sets remain distinct provider operations/projections;
  failures never fall back to primary-GID guesses or empty successful aliases.
  Unassembled ranged `member`/`memberOf`/`tokenGroups` replies are refused.
  Successful identity-validated empty token replies retain existing semantics;
  range assembly and provider coverage proofs belong to LQ05.
- **Freshness:** [`Domain.QueryFence`](pkg/domain/query_scope.go) reuses the
  bounded identity-candidate snapshot and checks store ownership, even mutation
  revision, query policy and earliest record/attribute expiry across composed
  reads. A successful/authoritative-absent result invalidated by cache population
  is retried once, then fails closed as `Busy`. Unrelated writes/expiry can
  conservatively invalidate a query; no new throughput or latency SLO is claimed.
  Metadata ignores single-value hints and stale in-memory shortcuts, detects
  duplicate candidates, and uses protected context-aware LDAP failover on misses.
- **Errors and replay:** typed outcomes preserve wrapped causes and cancellation;
  production does not classify absence by message text. Membership and touched
  SID/RID/XID adapters cannot turn storage/provider errors into shortened success.
  Captured group/SID/RID pointer trailers and unfenced encoded list caches remain
  replay-only. Existing core/name-inventory Cache/LDAP timing uses Domain timings.

**Evidence:** the direct operation/outcome matrix, mixed-domain collision and
ownership controls are in [service tests](pkg/identityquery/service_test.go) and
[outcome tests](pkg/identityquery/outcome_test.go). Real persisted-cache controls
cover duplicate/corrupt/closed/stale metadata, strict member resolution,
revision changes and attribute expiry in [Domain query tests](pkg/domain/query_scope_test.go),
[metadata tests](pkg/domain/query_metadata_test.go) and
[expiry tests](pkg/domain/query_expiry_test.go). Production-handler controls cover
native v31/v32/v33 qualified passwd requests, separate-domain LOOKUPNAME,
complete members, inventories, metadata and SID/RID/XID failure/replay isolation
in [handler query tests](pkg/handlers/query_test.go),
[native regressions](pkg/handlers/query_regression_test.go) and
[metadata/batch controls](pkg/handlers/query_metadata_test.go).
Existing replay and authentication tests remain unchanged.

**Validation:** maintained `make test`, `make quality`, `make vet` and
`make build` pass. The six query/LDAP owners pass race/shuffle with both
established fixed seeds twice and a random seed three times, retaining the
120-second package budget; startup-owner race tests also pass both fixed seeds
twice. Direct `identityquery` statement coverage is 88.7%, not a whole-project
coverage claim. All seven affected owners' Windows test binaries and the daemon
cross-compile; this is not native Windows execution. One earlier concurrent
full-suite run hit the protected-LDAP executable's GSS-observation assertion;
five isolated repetitions and the final complete serial run pass, without
changing its expectations or budgets. That observation does not establish a
fixture-intermittency fix or live GSS qualification.

**Limits:** no new listener, SSSD codec, automatic multi-domain configuration,
complete-directory enumeration proof, cursor lease, transitive POSIX membership,
live AD or host-integration qualification. Stateless batches remain the old
inventory surface, not a claim of exhaustive enumeration. LQ02 owns endpoint
lifecycle, LQ03 owns complete native codec/profile isolation, and LQ05 owns
bounded complete enumeration/nesting/coherence. Phase 5/F6 remains
**BLOCKED / UNQUALIFIED**.

### 7.3 Implemented LQ02 lifecycle boundary

**Status: DONE for isolated endpoint lifecycle; new codecs/endpoints remain
disabled and unqualified.**

- `config.EffectiveQueryEndpoints` translates the existing socket into one
  `winbind-legacy` / `adbind-existing` plan, without changing legacy protocol
  selection. Explicit declarations select the shared Linux engine, even when
  disabled. Validation rejects duplicate names/paths, legacy collisions,
  non-canonical/NUL/oversized Unix paths, unsupported kinds, invalid ownership,
  unsafe modes, excessive limits and unbounded endpoint/profile identifiers.
  Snapshots copy slices and owner pointers; source fingerprints include the
  policy and every endpoint change is restart-only.
- `--check-config` adds effective endpoints, inherited per-endpoint limits and
  codec availability to its non-secret JSON. It does not inspect paths,
  activation descriptors, credential files or providers. Enabled staged profiles
  report `runtime_available: false`; startup refuses them before runtime side
  effects. This is not a fallback to the legacy parser or a black-hole listener.
- `server.QueryEndpoints` owns the entire prepared listener set. It preflights
  all paths, refuses existing files/live/stale sockets and inode aliases, and
  requires operator-provisioned trusted parents for new endpoints. Only the
  translated legacy path retains parent creation and inherited activation-mode
  compatibility. New self-bound sockets are bound, assigned ownership/mode and
  validated **before listen**, avoiding a permissive startup admission window.
  No historical sudo/chown-directory/foreign-process/stale-removal helper is used.
  The superseded shared-runtime single-socket helper was removed; ownership
  assertions now exercise this listener-set owner directly.
- The state lock precedes listener preparation. A partial bind/permission failure
  closes descriptors and rolls back only newly owned exact socket inodes.
  Shutdown closes admission/listeners/connections, cancels request contexts and
  joins accept loops and workers. Replaced paths are left untouched with an
  explicit error. A drain overrun reports failure and retains real outstanding
  reservation counts instead of pretending workers released their leases.
- All query sockets share one connection/worker/byte owner, with additional
  per-endpoint caps and no application work queue. Reservations happen before
  launching connection workers and are released exactly once on every path.
  The translated codec retains its established 6 MiB per-connection reservation;
  generic adapter fixtures reserve their own explicit bounded working set.
  This aggregates query sockets, not the independent DNS/Kerberos/LDAP proxy
  budgets. The LQ03/LQ04 adapters separately enforce their frame/profile
  ceilings and reserve 2 MiB per connection.
- Every accepted connection obtains Linux `SO_PEERCRED`; contexts carry the
  kernel PID/UID/GID, never packet identity. Credentials are not logged.
  Diagnostics expose configured endpoint/kind/profile, bound versus activated
  state, peer/adapter failures and aggregate/per-endpoint admission. Provider
  usability remains the separate runtime directory-readiness signal.
- Named activation checks names, required/missing/unmatched/duplicate
  descriptors, stream/listening state and Unix address, closes consumed originals
  and converted listeners on failure, and never unlinks unit-owned paths.
  The old one-descriptor API and absent-section runtime behavior remain
  compatible; the shipped socket unit now names its descriptor `winbind-legacy`.
  Inherited FD presence is captured before acquiring the state guard, so its
  newly opened lock FD cannot be mistaken for a missing inherited descriptor;
  listener conversion still occurs only after ownership is acquired.

**Evidence:** temporary multi-socket fixtures cover canonical/path/inode
collisions, symlinks, live foreign and stale-socket refusal, an actual
unprivileged permission failure after a successful first bind, partial rollback,
named descriptor mismatches and closure, inherited ownership, replacement-safe
cleanup, exact worker/byte/connection ceilings and per-endpoint independence,
kernel peers, interrupted I/O, joined drain, overruns, permanent/temporary accept
failures, deep snapshots, source fingerprints and restart-only changes.
Shared-engine tests verify the legacy socket uses the aggregate owner and
disabled declarations do not bind; policy/codec gates are non-mutating.

**Validation:** the complete maintained `make test` suite, `make quality`
(format/offline tidy/pinned SA lint), `make vet`, `make build` and resource
consistency gate pass. Config, netutil, server, reconfigure and daemon startup
pass both established fixed race/shuffle seeds at count=2, retaining the 120s
package budget. The four lower-level owners and new runtime tests also pass
random shuffle/race count=3; the final server fault matrix is repeated at random
count=3 after the last peer/nil-descriptor fixtures. Windows amd64 and Linux
arm64 affected test owners and daemon cross-compile (the Windows server package
has no platform tests). This is not native Windows/arm64 execution. The real
permission-failure fixture runs unprivileged, rather than being skipped or
replaced with a success-shaped mock. No dependency manifests or budgets changed.

**Limits:** multi-socket adapters in these fixtures are synthetic framing, not
winbind/SSSD compatibility evidence. Native profiles, SSSD wire handling,
enumeration/cursor leases, conventional host socket migration and live/platform
qualification remain LQ03 onward. No NSS/PAM/SSSD/systemd/resolver/cache
configuration was installed or changed on the host. Phase 5/F6 remains
**BLOCKED / UNQUALIFIED**.

### 7.4 LQ03 native profile implementation

**LQ03.1-LQ03.4 DONE (offline/synthetic qualification).** The
[immutable registry and framing codec](pkg/protocol/native_winbind.go) selects
only the eight exact LQ00 tuple IDs, never a guessed interface or packet-length
fallback. Interface 31 uses its measured 2128-byte request; 32/33 use 2136 bytes,
including the frozen i386-client/amd64-server tuple. Request length excludes
extra data; response length includes it. Native extras are bounded at 128 KiB.
Framing tolerates fragmented/coalesced streams, ignores native pointer values,
rejects malformed lengths/strings/terminators, and clears packet buffers.
Every response starts zeroed, including the pointer union and unused padding;
legacy replay overrides, command aliases and tails are not used.

The [codec tests](pkg/protocol/native_winbind_test.go) compare every profile and
enum against the independently frozen C measurements, exercise exact limits and
malformed/truncated frames, and provide a framing fuzz target. Both maintained
race/shuffle seeds pass with count=2; a 30-second, two-worker fuzz run passes.
The [opt-in stock-client matrix](pkg/protocol/native_winbind_client_test.go)
passes separately for all eight tuples: official `wbinfo` negotiates the exact
interface and successfully pings; official NSS decodes an explicit unsuccessful
lookup, including the actual 32-bit NSS module in the mixed-ABI tuple.
The runner checks ELF classes and binary hashes against LQ00 plus immutable
restoration receipts and uses disposable `--rm --network none` containers.
Run with `ADBIND_NATIVE_CLIENT_INVENTORY=/absolute/owned/inventory.json
go test -count=1 -timeout=120s ./pkg/protocol
-run '^TestNativeWinbindStockFramingMatrix$' -v` after restoring those clients.
The inventory supplies immutable image IDs, binary receipts and read-only NSS
probe paths; its restoration is not an automatic dependency install.

The [native responder](pkg/winbindquery/responder.go) additionally implements
public version/info/ping, name/UID/SID passwd lookup, name/GID group lookup and
primary-plus-deduplicated supplementary groups. Native fixed strings are checked
instead of truncated; group members use the measured comma-separated extra
payload, and GIDs use native 32-bit little-endian elements. Exact fixed-string
and 128 KiB membership-payload boundaries are tested. Unsupported commands and
flags cannot enter the semantic provider. Only the stock client's
`WBFLAG_RECURSE` **version bootstrap** is allowed; it does not enable internal
commands or private sockets. Version negotiation must precede provider work.

Read-only [generation borrowing](pkg/reconfigure/identity_queries.go) pins the
owner through query projection encoding, cancels on retirement, and refuses an
unavailable provider. [Atomic projections](pkg/identityquery/service.go) share
one existing backend/freshness fence across nested semantic reads and retry the
whole projection once, rather than mixing passwd/member/metadata revisions.
The [Domain factory](pkg/handlers/query.go) exposes that same semantic boundary
without constructing a credential-capable legacy handler. No protocol-specific
directory cache is added.

The [POSIX stock-client matrix](pkg/winbindquery/clients_test.go) passes all
eight frozen tuples, one profile at a time: official NSS passwd/group name/ID
lookups, missing identities, one-byte-buffer ERANGE retries, canonical names,
members and initgroups; official `wbinfo`/libwbclient ping, user/group records
and groups. Its fixture uses the LQ02 owned endpoint lifecycle and checks kernel
peer metadata through the actual native provider context. Run with the same
inventory variable and `go test -count=1 -timeout=120s ./pkg/winbindquery
-run '^TestStockNativeQueryMatrix$' -v`. Full affected-owner normal/vet checks
and both race/shuffle seeds at count=2 pass.

The [SID adapter](pkg/winbindquery/sid.go) implements typed name/SID and
UID/GID mappings, ordered ID/SID and RID/name batches, translated SID/domain
tables, and distinct token/domain-group SID sets. Batches retain duplicates and
unmapped positions, with source-defined `-` versus empty-line representations;
they are bounded to 4096 items and 128 KiB. Ambiguity, provider failures, unknown
foreign domains and stale generations discard the entire encoded result.
`GETSIDALIASES` is not approximated by a user-token lookup.
Explicit computer identity and optional domain-property facts support stock
client metadata bootstrap; missing property providers fail unsupported rather
than inventing native-mode/AD flags.

The same eight-tuple matrix now verifies exact official CLI output and compiles
an [independent C caller](pkg/winbindquery/testdata/wbc_native_client.c) against
each exact public header and stock libwbclient, including a real `-m32` caller.
It checks account types, unmapped positions, duplicate ordering, domain/name
arrays and SID values. All frozen libraries omit the `wbcLookupSids`
domain-count output; the caller explicitly verifies this upstream defect while
checking the returned domain table. Consequently `wbinfo --lookup-sids` is not
a usable oracle: older clients display `<none>`, newer ones use an uninitialized
count, and pinned 4.23+ source additionally writes a SID through a freed pointer.
The unmodified official library API, not an unsafe CLI workaround or changed
server bytes, qualifies this operation. Other listed CLI operations remain
qualified. A 30-second SID-batch fuzz run passes over 492,000 executions;
affected-owner tests/vet and both maintained race seeds at count=2 pass.

The [strict Domain metadata provider](pkg/domain/query_metadata.go) reads
protected request-scoped LDAP rootDSE and the exact owned domain base object.
AD capability, domain class and `nTMixedDomain` prove domain flags; malformed,
missing, duplicate, unauthorized and wrong-owner facts fail explicitly.
Controller metadata joins the authenticated server's DNS name, real domain GUID,
forest root and optional server-site DN to an address in the owned LDAP discovery
snapshot. It does not use the legacy handler's cached/fabricated flags.

| Native command group | Semantic owner / contract |
|---|---|
| `DOMAIN_NAME`, `NETBIOS_NAME`, `DOMAIN_INFO` | Real domain NetBIOS name, explicit machine identity, owned SID/DNS name and provider-backed native/AD/primary flags |
| `GETDCNAME` | Actual observed LDAP controller name |
| `DSGETDCNAME` | Owned controller UNC/address, domain GUID/DNS/forest and observed server site; absent client site stays absent |
| `DSGETDCNAME` flags | Both stock header and extended-union locations supported; directory/IP requirements, DNS/flat input selectors and DNS return names only; conflicting locations/selectors, unavailable GUID/site and other requirements fail |
| Enumeration commands, including `GETGRLST` | LQ05 bounded session cursors, separately enabled; disabled is explicit unsupported, never EOF |
| `GETSIDALIASES` | LQ05 bounded arbitrary SID-set proof for selected AD-domain-local security groups; host SAM/BUILTIN authority remains unavailable |
| `PING_DC`, `DC_INFO` | Explicit unsupported: selected-controller metadata is not active NETLOGON health/inventory |
| Every other source enum / unknown number | Explicit empty native ERROR before borrowing a provider; no auth, credentials, machine-account checks/changes, private/internal forwarding, allocation or replay aliases |

The [complete command policy](pkg/winbindquery/policy.go) enumerates every frozen
source command independently of legacy support flags, supplies observer
capabilities, and is exhaustively tested for refusal-before-provider behavior.
Discovery reports only LDAP/DS and DNS-name capability bits, not unproven
GC/KDC/time/writable/closest-site facts or successful forced rediscovery.
Official C callers for all eight tuples verify basic/extended request flag
locations, every returned fact/GUID/flag, and unavailable-site, forced-rediscovery,
allocation and enumeration failures. Protected LDAP fixtures cover positive
native/mixed mode, denied/malformed/ambiguous/wrong-owner reads and cancellation.

Exact registered IDs now pass the Linux amd64 codec gate; unknown IDs, other
server platforms remain unavailable. SSSD has its separate LQ04 gate below. Disabled declarations still bind
nothing. [Linux startup](cmd/adbind/linux_runtime.go) serves native-only and mixed
sets through the existing owned lifecycle, named activation, peer contexts and
aggregate/per-endpoint admission; native working-set reservation is 2 MiB per
connection. Pending generations answer local version/info/ping but return
explicit unavailable identity reads. Ready native generations must supply the
read-only service, with protected identity ownership retained separately from a
GSS-sealed proxy owner. No credential-capable legacy handler is constructed for
native-only startup. NSS home/domain metadata settings work independently of
the legacy socket/protocol settings. Observer readiness counts all enabled query
endpoints, does not label native-only sockets as legacy-bound, and lists native
the configured enumeration policy independently of capabilities (default false;
LQ05 adds the explicit opt-in).

Final re-evaluation passes `make check`: maintained format/tidy/Staticcheck,
resources/build/tests/vet, both full race seeds at count=2 and random race
shuffle at count=3, without increasing the 120s/300s budgets. Runtime fixtures
reuse immutable synthetic key derivation while retaining independently owned
keytab files; this removes repeated cryptographic setup from those budgets.
Metadata fuzzing passes over 594,000 executions in 30 seconds across all eight
profiles. Windows amd64 and Linux arm64 cross-builds are compilation checks
only, not additional native protocol qualification.

This qualifies source-derived synthetic framing, POSIX/SID/batch/domain/DC
queries and runtime lifecycle, not authentication, enumeration, live AD,
host NSS/PAM integration or a native server ABI beyond Linux amd64. No host
service path or NSS/PAM/resolver configuration was changed.

### 7.5 LQ04 SSSD NSS/idmap implementation

**LQ04 DONE (offline/synthetic qualification).**

The [separate SSSD codec](pkg/protocol/sssd_nss.go) registers all eight exact
frozen SSSD/client tuples, including source-dependent typed original/name
commands. Tests compare every active opcode, version, byte order and 16-byte
header with LQ00. Length includes the header; all four words and numeric
payloads use the frozen little-endian ABI. Requests require zero reserved
fields, bounded complete packets (128 KiB including header) and strict
terminated UTF-8 names. Fragmented/coalesced frames are supported, invalid
lengths/reserved fields close the connection, and request bodies are cleared.
Reply command echoes the request, status is a Linux errno, reserved words are
zero and errors contain no data. NSS version 1 is returned only for a matching
requested version; otherwise zero is returned. Unlike native winbind, the
actual source does not make negotiation a mandatory authorization gate.

The [responder](pkg/sssdquery/) uses the existing owned lifecycle, kernel peers,
request deadlines, 2 MiB connection reservation, finite NSS metrics and
generation-pinned `Service.Atomic` projections. It creates no protocol-specific
directory cache. SSSD-only, native-only and mixed legacy/native/SSSD operation
share the read-only generation factory and protected identity owner, including
its separation from a GSS-sealed LDAP proxy owner. Ready query generations
require a semantic provider; pending generations can negotiate versions but
identity reads fail unavailable, never successful absence. Capability and
enumeration status remain distinct; enumeration defaults false and LQ05 adds the
bounded explicit opt-in.

| SSSD command family | Shared semantics and wire projection |
|---|---|
| `GETPWNAM`, `GETPWUID` | `UserByName`/`UserByUID`; count/reserved, UID/GID, five terminated passwd strings |
| `GETGRNAM`, `GETGRGID` | `GroupByName`/`GroupByGID`; count/reserved, GID/member count and exact canonical member strings |
| `INITGR` | `Groups`; count/reserved and primary plus deduplicated supplementary GIDs |
| POSIX `_EX` variants | Same read-only projection for flags zero; every refresh/invalidation/unknown flag refused before borrowing, for root and non-root alike |
| `GETSIDBYNAME`, typed username/group variants where present | `LookupName`/`LookupNameKind`; filter object class before cross-domain ambiguity checks |
| `GETSIDBYUID`, `GETSIDBYGID`, `GETSIDBYID` | Typed inverse-validated mappings; untyped lookup checks both classes and refuses collisions, including equal numeric IDs |
| `GETNAMEBYSID`, `GETIDBYSID` | `LookupSID`/typed `SIDToUnixID`; qualified canonical names or typed numeric ID |
| `GETORIGBYNAME`, typed original variants where present | `OriginalIdentity`; the two-key public projection below, not arbitrary LDAP/sysdb attributes |
| Enumeration and optional NSS databases | Default unsupported; LQ05/LQ06.1/LQ06.2 add independent explicit opt-ins below |
| Certificates, subid, hosts/networks/services and unknown commands | Explicit unsupported before provider borrowing; no cross-responder/authentication/private dispatch |

Returned names, including group members and SID-to-name results, are
`account@selected.dns.domain`. Inputs use the shared strict unqualified,
DNS-qualified or explicitly configured NetBIOS-qualified selection rules.
The fixed public original allowlist is exactly:

| Key | Type/multiplicity | Source/validation |
|---|---|---|
| `originalDN` | One nonempty UTF-8 LDAP DN string | Existing typed POSIX identity record; parsed and checked against the exact selected DNS domain (including child-domain exclusion), never a client-provided or guessed DN |
| `objectSIDString` | One canonical SID string | Same record, equal to the reverse-validated account SID |

The projection requires an eligible typed POSIX record and shares its
source/policy/generation fence. Group metadata does not resolve or disclose
members just to return original DN/SID. There is no pair count on the wire:
count/reserved/type precede alternating terminated key/value strings to packet
end. Raw cached attributes, credentials, security descriptors, token data and
unrequested passwd fields cannot enter this structurally closed projection.
No `BOTH` type is inferred; the current shared provider proves only UID/GID.

The [official-client harness](pkg/sssdquery/clients_test.go) verifies restored
binary hashes/ELF classes and exact public header receipts in all eight
immutable `--rm --network none` images. Its independently authored
[public-header C caller](pkg/sssdquery/testdata/sss_native_client.c) invokes
normal/timeout SID and original APIs, every available typed name API and
extended passwd/group/grouplist calls. Extended declarations require the
upstream `IPA_389DS_PLUGIN_HELPER_CALLS` build define; functions are named
`_timeout`, not `_ex`. The mixed Debian tuple genuinely runs 32-bit NSS but
links its frozen **64-bit idmap** library; it is not 32-bit idmap qualification.
All clients use `SSS_NSS_USE_MEMCACHE=NO`; actual provider counters prove socket
use. No AD, sysdb/backend process, mmap cache or host service change is involved.

Qualification verifies exact passwd/group/name/SID/ID/type/original values,
absence and ERANGE retry, root/non-root public reads, no provider borrowing for
cache-control flags, and actual deadline/denied/unavailable/busy responses.
Source-grounded upstream normalization is tested, not hidden:

- Absence is status zero plus count/reserved zero. Header `ENOENT` is an
  unavailable error to ordinary NSS, not the absence representation.
- Every frozen idmap helper discards the header errno on unavailable and
  returns `ENOENT`; retry preserves `EAGAIN`.
- The frozen Rocky/Fedora default-plugin builds normalize unavailable to NSS
  `NOTFOUND`/errno 0; extended POSIX helpers then report `EIO`. Other frozen NSS
  builds preserve the error errno. Independent LQ00 errno controls select this
  expected behavior, not a guessed source-version cutoff.
- The extended grouplist helper prepends its caller GID without deduplicating
  server GIDs; the ordinary NSS helper filters the caller's primary GID.

Run the reproducible matrix after independently restoring the exact client
inventory (image IDs, binary/probe/header paths, hashes and ELF receipts):

```sh
ADBIND_SSSD_CLIENT_INVENTORY=/absolute/owned/inventory.json \
  go test -count=1 -timeout=120s ./pkg/sssdquery \
  -run '^TestStockSSSDQueryMatrix$' -v
```

Without this explicit inventory, ordinary tests skip stock-client restoration
but retain all offline registry, framing, projection, refusal, privacy,
ownership, collision, cancellation and runtime tests. All eight stock tuples
pass separately. Framing and projection fuzz targets each pass 30 seconds with
two workers (over 557,000 and 463,000 executions respectively).
The complete maintained `make check` passes, including static analysis,
resource/build checks, normal tests and fixed/random shuffled race gates with
unchanged counts and timeouts. Offline adapter statement coverage is 87.8%.
Re-evaluation reproduced a CLI race-gate timeout at seed
`1792063373116556592`: repeated identical daemon relinks consumed the package
budget. A single immutable build per test process now supplies independently
owned executable files; that exact seed/count-three run passes in 89.179 seconds.
All lifecycle fault cases remain enabled. Windows amd64 and Linux arm64
cross-builds establish compilation only, not protocol qualification.
This LQ04 evidence is synthetic Linux amd64 query qualification, not live
AD/host NSS/PAM, other server ABIs, trusted-domain discovery, authentication,
cache mutation or arbitrary SSSD configuration support. LQ05 adds enumeration
and membership qualification below; LQ06-LQ08 remain open.

### 7.6 LQ05 enumeration and coherence implementation

**Status: DONE (offline/synthetic) for all eight frozen client tuples on Linux
amd64.** The phase does not qualify live AD, host NSS/PAM integration, other
server ABIs or host SAM/BUILTIN alias authority.

The [shared snapshot owner](pkg/identityquery/enumeration.go) gives each serial
connection one passwd and one group cursor. Reset releases the previous lease;
get can initialize the first lease implicitly; end/disconnect/shutdown release
both data and timers. Exhaustion is a distinct `EnumerationEnd`, not absence,
unsupported, unavailable, expired or too-large. A failed/invalidated cursor
requires reset rather than restarting at the first entry. Source checks cover
positive rows and empty inventories equally.

The new [complete Domain inventory](pkg/domain/complete_enumeration.go) uses the
existing protected LDAP owner for authoritative paged searches with explicit
record/byte bounds. It deliberately does not promote resident cache scans,
list-index timestamps or name-only inventories to complete coverage. Search
errors, missing bases, unresolved referrals, malformed mappings and over-budget
results cannot publish a partial snapshot or successful EOF. Existing legacy
stateless inventory methods retain their compatibility behavior.
The census suppresses projection-cache writes: ordinary read-through persistence
invalidates query revisions even for equal projections and would otherwise
invalidate every retry itself. Numeric inverse/metadata reads still use the
existing validated cache owner. Wire encoders consume the validated census DTOs,
not a second point lookup that could replace authoritative fields with older
cached fields.

Shared validation checks exact DN ownership, canonical SID/name/class agreement,
numeric inverse mappings and cross-scope uniqueness before publishing anything.
Rows sort by globally unique class-specific numeric ID. Encoding happens inside
one retryable source-fenced atomic read; no backend/request context escapes.
Leases retain only immutable bounded rows, detached source checkpoints and an
opaque generation cancellation identity, not a generation borrow or another
directory database. Durable checkpoints copy only revision/expiry metadata and
the context-free storage owner; they do not pin obsolete candidate-index maps
or a request view. Compiler capture evidence confirms those constant-size
captures, preventing cache refreshes from multiplying retained index memory
per idle connection. Every page checks the current owner and source again.
Observed writes/deletes, cache-policy changes, expiry, eviction/store replacement
and generation retirement invalidate old results instead of mixing generations.
This is a fence against observed local source changes, not a remote AD
transaction or unsolicited-change notification; unobserved remote changes remain
subject to the bounded lease and existing directory/cache freshness policies.

Both adapters implement their own source-defined wire representation:

| Adapter | Reset/page/end representation |
|---|---|
| Native winbind | `SETPWENT`/`GETPWENT`/`ENDPWENT`, group equivalents and `GETGRLST`; requested entry count, bounded extra data, whole fixed passwd/group structs; group member offsets relative to the member area after **all** group structs |
| SSSD NSS | Empty set/end requests, one uint32 requested page count; count/reserved prefix followed by complete ordinary passwd/group records; exhaustion is a zero-count successful body |

No page truncates a record. Native EOF uses the source's empty ERROR response;
SSSD EOF uses count zero. Neither wire format lets the responder conceal provider
failure as complete EOF. Re-evaluation with official negative clients proved
that native ERROR is indistinguishable from EOF and SSSD default-plugin builds
normalize other provider errno **and socket closure** to EOF. Therefore failed
native enumeration closes its transport without an ERROR packet; failed SSSD
enumeration sends header `EAGAIN` with no body, then closes. Both cursor slots
are released and the next walk needs a new session/reset. The typed server error
remains unchanged for accounting; only the enumeration wire projection differs.
Normal EOF does not increment request failure totals. Point-query errno behavior
documented in LQ04 is unchanged.
Official NSS clients hold the fetched record/page during tiny-buffer retries,
so the responder advances once per fetched page, not once per buffer attempt.

Enumeration remains a separate default-false, restart-only configuration opt-in.
Capabilities and endpoint status reflect that effective policy; disabled
enumeration refuses before borrowing. Each snapshot is bounded to 4,096 records
and 512 KiB including record overhead, with a conservative **30-second absolute**
lifetime rather than the earlier proposed 120-second maximum. There is no
unbounded external spill, cursor sharing, refresh-on-page or policy knob that
silently raises these bounds. Native/SSSD connection admission reserves 4 MiB
with enumeration enabled (2 MiB otherwise), covering both cursor slots and
inventory/encoding scratch within existing endpoint/aggregate byte limits.
Policy-only planning and both adapter constructors share those reservation
constants; exact and one-byte-below thresholds are tested for explicit and
inherited budgets. Invalid enabled native/SSSD plans fail before runtime state is created,
and effective endpoint plans report the enumeration policy explicitly.
The observer reports finite active-lease and accounted-byte gauges. Timers and
generation retirement release idle snapshots without another client packet.

The [independent stock-NSS caller](internal/querytest/testdata/nss_enumeration_client.c)
interleaves both families over 262 records each, retries every record with a
one-byte buffer, exhausts and resets twice, and runs in three concurrent
processes per frozen tuple. This crosses both real client/server page boundaries
and validates exact IDs, names, memberships and offsets rather than checking
only the first entry. No host NSS/PAM, conventional socket or service is changed.
The same frozen clients prove disabled/denied/unavailable/busy/timeout/too-large
enumeration cannot become successful EOF. The libwbclient oracle independently
checks ordered typed batches, unmapped positions and token/alias projections.
Its zero-alias assertion checks count, not a null allocation: the pinned stock
library may return an allocated zero-length output which callers must free.

Native batches preserve ordering, duplicates, typed UID/GID distinctions and
unmapped positions under one source fence. Malformed, ambiguous or stale results
cannot leak a partial batch. Native token/domain-token commands include the
user SID, Windows primary group and nested groups, following the pinned Samba
`wb_gettoken.c`/`winbindd_getuserdomgroups.c` behavior; domain-token does **not**
mean filtering out the user or foreign memberships. The explicit POSIX primary
GID is separately retained for Unix initgroups. Legacy projections are unchanged.

Both new adapters' ordinary and enumerated group records use the same bounded
nested-user projection, including primary-only users at every traversed group
(`winbindd_ads.c`'s primary-members rule), not just explicit `member` values.
Foreign nested DNs, unresolved/ranged records and exceeded traversal/result
bounds fail closed. `GETSIDALIASES` is a distinct authoritative arbitrary-SID-set
operation for domain-local security groups in the selected AD domain, including
FSP membership; a user's token is not an alias proof. The semantic account kind
remains Group, while native SID name type distinguishes domain groups from
Alias (4). Host SAM/BUILTIN authority is unavailable, never an invented empty
successful result. Synthetic provider fixtures isolate wire behavior; real
LDAP/cache controls separately exercise production membership and source fences.

Re-evaluation closed four material integration findings: self-invalidating
censuses, client error-as-EOF normalization, retained candidate-index/request
state in durable checkpoints, and effective plans accepting byte caps too small
to start their adapters. Cancellation controls additionally prevent expected
peer/lifecycle cancellation from becoming a false adapter-failure report.
The unchanged maintained `make check` passes with the full fixed/random repeated
race gates. Targeted shuffled races pass twice; 30-second/two-worker fuzz runs
pass 325,899 native SID-batch and 447,318 SSSD projection executions.
Offline package statement coverage is 87.2% for shared identity queries, 78.6%
for native winbind and 88.3% for SSSD; stock-client tests are separately opt-in,
not silently counted as offline coverage. Windows amd64 and Linux arm64
cross-builds pass as compilation checks only.

Each of the sixteen adapter/tuple combinations passes three concurrent
processes, two complete passwd/group walks per process and 1,048 tiny-buffer
retries per process: 50,304 exact record observations and 50,304 retries overall,
in addition to native libwbclient enumeration and SID/batch/membership controls.
Real protected LDAP/cache controls prove native membership and cold point-fill
stabilization, including positive and negative alias results; local source
deletion, eviction, raw writes, attribute expiry and store replacement reject
stale snapshots. No live AD, host service, credential or NSS/PAM setting was
changed. These results close LQ05, not LQ06-LQ08 or release/live qualification.

### 7.7 LQ06 caller authorization prerequisite

The approved policy separates local caller permission from directory authority
and provider enablement. `identity_queries.access.{ssh,sudo,infopipe}.allowed_uids`
contains independent explicit UID lists. Missing/empty lists deny everyone,
including root; there is no implicit machine-credential, socket-owner, group,
request-payload or cross-family authorization. Each list has a maximum of 64
distinct UIDs, accepts 0 through 4294967294 and rejects Linux's invalid UID
sentinel. Strict YAML shape/type checks, immutable policy copies, detached
configuration snapshots, restart-only changes and effective policy output are
implemented.

[Caller policies](pkg/queryaccess/policy.go) are transport-neutral and immutable;
their zero value denies access. The [Unix endpoint owner](pkg/server/query_endpoints.go)
binds each policy to the responder kind, reads kernel peer credentials, and
rejects unauthorized connections before entering an adapter or provider.
Access-denial counters are separate from missing-peer and adapter failures;
logs do not expose caller IDs or request contents. Known public native winbind
and SSSD NSS identity responders retain public access under their existing
socket admission policy. Unknown kinds and cross-family policy assignments fail
before listener creation.

The policy can be staged without any endpoint. It does not select schemas,
providers, projection allowlists or methods and cannot enable a query family.
In particular, InfoPipe requires authenticated D-Bus sender resolution,
bus policy, per-method/property projection and real-client denial controls;
sharing the UID policy alone does not qualify that transport. Sections 7.11-7.13
qualify the separately enabled SSH/sudo/InfoPipe responders. Optional public NSS databases still require explicit qualified
provider opt-in; machine LDAP readability alone is not such an opt-in.

This prerequisite is implemented, **not full LQ06 or Level B completion**.
The family work units are tracked independently below. Targeted policy,
configuration and real Unix listener tests cover empty/missing lists, explicit
root/non-root permission, family isolation, bounds, trusted peers, denial before
adapter entry, resource drain, policy copying and restart behavior. Existing
eight-profile native and eight-profile SSSD reference-client matrices continue
to pass; these prove identity-query compatibility, not extension qualification.
The unchanged full `make check` passes, including fixed-seed count-two and
randomized count-three races (final CLI 95.022 seconds; automount 228.896 seconds
within its unchanged 300-second budget). Targeted count-two races and Windows
amd64/Linux arm64 daemon cross-builds also pass. Cross-builds do not extend the
qualified Linux amd64 query-server support boundary.

### 7.8 LQ06.1 netgroup implementation

**LQ06.1 is implemented and offline/synthetically qualified for the eight frozen
SSSD NSS clients on Linux amd64.** It is not full LQ06/Level B completion,
live-directory qualification or an authentication/authorization decision.

**Source and projection.** `identity_queries.netgroups` defaults disabled.
Enabling requires the explicit `rfc2307` schema and a bounded LDAP `base_dn`
within the exact configured AD DNS naming context. Both base and returned
entries are checked: a child-domain DN suffix is not parent-domain authority.
The protected machine session reads RootDSE
and certifies the RFC2307 `nisNetgroup`, `nisNetgroupTriple` and
`memberNisNetgroup` schema names/OIDs before searching data. An unknown or
inaccessible schema cannot certify an empty inventory. This is a provisioned
RFC2307-on-AD profile, not guessed `msSFU30` mappings or general OpenLDAP support.
This bounded [RFC2307 profile](https://www.rfc-editor.org/rfc/rfc2307.html) requires unique
ASCII `cn` names, optional triple/member arrays, and readable AD `objectGUID`/
`uSNChanged` metadata. Ranged, duplicate, malformed, foreign-DN or missing
required attributes are failures. Full read visibility of the configured
subtree/attributes must be provisioned; LDAP does not prove invisibility-based
ACL omissions are absent data. No raw LDAP dump or private attributes are exposed.

**Coherence and capacity.** The reader pins one positively authenticated machine
session, checks its identity/controller/generation, and requires two identical
consecutive complete paged scans within at most four scans. Hashes include
canonical source identities, GUIDs, USNs and projected values. Missing bases,
referrals, missing/invalid paging receipts, repeated/stalled/oversized cookies,
source retirement and instability fail closed. Bounds are 4,096 definitions,
4,096 unique output triples, 32 nesting levels, 1,024 bytes/name or triple field,
512 KiB of accounted inventory and 128 entries/page. Each LDAP page is also
bounded before result accumulation. The final whole response must fit the
128 KiB SSSD packet limit; it is never truncated or paged invisibly.
The source has no protocol-specific object or negative cache and performs no
identity-cache writes. A netgroup-enabled connection reserves 4 MiB; combining
it with passwd/group enumeration reserves 6 MiB so live cursor leases and
census scratch cannot share the same reservation. These are accounted work
limits, not exact RSS guarantees.

**Names and nesting.** Shared DNS/explicit NetBIOS qualifiers select a domain;
an unqualified collision is ambiguous, and an unconfigured requested domain
cannot certify absence or uniqueness. Netgroup names/references are
case-insensitive with case-colliding definitions rejected. Triple host/user/
domain fields are literal case-preserving IA5 text, never canonicalized as
POSIX account identities. Empty fields remain wildcards; `-` and `*` remain
literal fields. Cycles, missing references and capacity overruns reject the
complete result. Nested closures are flattened, exact triples deduplicated and
ordered lexicographically; NSS set membership does not depend on this order.

**Wire and lifetime.** The [source receipts](pkg/protocol/testdata/query_profiles/sssd_netgroup_sources.json)
freeze 35 client/parser/ABI files across seven commits/all eight profiles.
The active request is `SETNETGRENT` (`0x61`) with a terminated group name.
The reply is count/reserved followed by type-1 triples, each containing three
terminated strings. The count includes the upstream group-found marker:
empty-but-existing is count 1 with no records; absence is count 0.
The official getters consume the complete client-local snapshot and preserve
position across `ERANGE`; end/reset frees/replaces that local buffer. No
server-side cursor, generation borrow or backend survives publication.
`GETNETGRENT`/`ENDNETGRENT` symbols are not invented wire APIs. After publication,
client-local iteration cannot be revoked or re-fenced by the server; resetting
starts a new authoritative read. Failure returns header `EAGAIN` without data
and closes the failed session, preserving `TRYAGAIN` rather than false
NOTFOUND/EOF on every frozen build. Typed server outcomes remain available.

**Evidence.** The independent stock-client C oracle checks exact unordered
triple sets, NULL versus literal fields, tiny-buffer retries without advance,
reset, independent concurrent snapshots, root/non-root callers, empty/missing
groups and disabled/denied/outage/corruption/large-result controls. Model, shared
semantic, configuration, runtime and protected machine-LDAP tests cover graph,
source, resource and retirement failures, including zero identity-cache writes
and released machine-session leases. Re-evaluation fixed missing schema proof,
combined-cursor budget under-accounting, parent/child-domain authority leakage
and an oracle's insertion-order assumption. Remaining families below are still
explicitly unsupported.

Final qualification passes the unchanged full `make check`, including both
fixed-seed count-two race passes and the random count-three pass, all eight
SSSD/core-and-netgroup client tuples, and all eight native winbind regression
tuples. Triple-parser fuzzing completed 705,668 executions in 30 seconds.
Windows amd64 and Linux arm64 daemon cross-builds pass; these are compile checks,
not runtime/platform qualification. Live AD and host NSS integration remain
unqualified.

### 7.9 LQ06.2 services, hosts and networks

**LQ06.2 DONE (offline/synthetic qualification).** This unit covers all three
databases, not only services. Other LQ06
families remain unsupported; live AD and host NSS integration are unqualified.

**Provider contract.** Each of `identity_queries.services`, `.hosts` and
`.networks` defaults disabled and requires explicit `schema: rfc2307-ad` and
`base_dn`. The selected base and returned entries must belong to the exact
configured DNS naming context, excluding child-domain authority. The profile
uses the published AD [ipService](https://learn.microsoft.com/en-us/windows/win32/adschema/c-ipservice),
[ipHost](https://learn.microsoft.com/en-us/windows/win32/adschema/c-iphost) and
[ipNetwork](https://learn.microsoft.com/en-us/windows/win32/adschema/c-ipnetwork)
classes and standard RFC2307 field OIDs. AD's `cn` is single-valued; aliases
come explicitly from the multi-valued
[msSFU30Aliases](https://learn.microsoft.com/en-us/windows/win32/adschema/a-mssfu30aliases)
attribute, OID `1.2.840.113556.1.6.18.1.323`, not guessed extra `cn` values or
`dNSHostName`/DNS-cache entries. The classes/attributes must be provisioned,
readable and schema-certified before even an empty answer. This is not generic
OpenLDAP or automatic computer-account/DNS discovery.

AD `ipHost` is an auxiliary class, including
[statically linked auxiliary classes](https://learn.microsoft.com/en-us/windows/win32/ad/statically-linked-auxiliary-classes).
Hosts are therefore explicitly published by populated `ipHostNumber` within
the chosen base, not by requiring `ipHost` in each instance's `objectClass`.
Structural computer/device objects with those explicit fields are supported;
ordinary computer accounts without published addresses are not inferred hosts.

Services project one record per `ipServiceProtocol`, with a strict 16-bit decimal
`ipServicePort`. Hosts project every literal IPv4/IPv6 `ipHostNumber`; zone IDs,
CIDR strings and missing addresses fail. Networks project IPv4 decimal
`ipNetworkNumber` only. Abbreviated network byte components follow `inet_network`
numeric semantics: `127` denotes `n_net == 127`, not host-address expansion to
127.0.0.0. Hex/octal, leading-zero, CIDR, IPv6 network and mask/route inference are
excluded. Canonical names/aliases and protocols compare case-insensitively;
returned names retain source case and protocols are lower-case. Duplicate aliases,
name/protocol or port/protocol inverses, and conflicting host/network addresses
fail closed. Complete public DTOs are detached, revalidated and canonically
ordered at the shared service boundary. Qualified names select a DNS/explicit
NetBIOS scope; unconfigured scopes cannot establish unqualified absence or
uniqueness. Cross-domain collisions are ambiguous, not merged or first-picked.

**Common read owner.** Netgroups and the three new databases reuse
`directoryquery` for protected machine-session ownership, RootDSE/schema OID
proof, base coverage, exact-domain/GUID/USN checks and strict bounded paging.
Two equal consecutive complete scans within four attempts certify each census.
Source failures, ACL invisibility, referrals, missing schema, malformed/ranged
attributes and instability are not absence. Operators must provision full
subtree/attribute visibility; LDAP cannot prove silently hidden ACL data absent.
Limits are 4,096 records, 512 KiB accounted inventory, 4,096-byte DNs, 1,024-byte names/aliases,
128 entries/page and the 128 KiB final packet cap. No POSIX cache reads/writes,
DNS resolution, protocol-specific object cache or persistent negative cache is
introduced. Source errors include the class and use existing DC LDAP metrics.

**Actual wire.** [Frozen receipts](pkg/protocol/testdata/query_profiles/sssd_database_sources.json)
pin 63 parser/client/ABI files across seven commits/all eight profiles.
Services send name-NUL/protocol-NUL, or a network-order uint16 port padded to
eight bytes followed by protocol-NUL. Replies hold native count/reserved, then
a native word carrying the network-order uint16 port, alias count and terminated
name/protocol/alias strings. A NULL protocol selects exactly one deterministic
canonical-name/protocol-ordered match; a multi-record lookup is rejected by the
stock parser. Both host name entry points send `GETHOSTBYNAME2`; reverse requests
carry native family/length plus exactly 4 or 16 address bytes. Host replies hold
alias/address counts and textual addresses; the client selects the family.
Networks use name or family/length/four-byte IPv4 number, with alias count,
canonical name, textual number and aliases in the reply. AF_UNSPEC becomes IPv4
in the stock network client; IPv6 network requests are refused locally.

All three use real wire SET/GET/END enumeration, independent of the passwd/group
enumeration opt-in. GET requests a native uint32 count; replies contain complete
records, never truncated fields. Each family has its own detached, 30-second
lease and cursor, reset/end/failure/disconnect/expiry/retirement cleanup, shared
lease/byte gauges and generation fencing. A separate protected source checkpoint
pins controller/identity/topology and RootDSE `highestCommittedUSN` before/after
the census and each page. Any DC-wide USN change conservatively requires reset;
no client lease/backend is retained and unrelated identity-cache writes do not
invalidate these snapshots. Existing empty databases/EOF return success with
zero count. Failures return data-less EAGAIN and close the failed connection,
preserving TRYAGAIN rather than false absence/EOF.

The host enumeration entry point is IPv4-only. A valid IPv6-only record advances
the stock cursor and reports TRYAGAIN/NO_DATA, while ERANGE does not advance;
subsequent calls continue to later entries and stable EOF. IPv6 name/reverse
lookups work independently. Server-side suppression of those records would not
match the upstream responder. Older frozen clients also keep some enumeration
buffers process-global rather than thread-local; qualification covers independent
processes, not invented per-thread cursor guarantees.

**Runtime and capacity.** Independent source flags wire configuration, protected
machine-read eligibility, shared providers, SSSD capabilities, endpoint status
and restart-only policy. Public NSS socket policy applies, not sensitive-family
UID allowlists. Native endpoints remain unchanged. Each enabled database adds
2 MiB to the baseline 2 MiB reservation; all three need 8 MiB. Identity
enumeration adds another 2 MiB and netgroups another 2 MiB (12 MiB for all options).
These are accounted admission limits, not exact RSS claims.

**Re-evaluation and evidence.** Independent production handler tests caught
database installation accidentally depending on netgroup execution. Exact wire
tests caught qualifier rejection before shared routing; these were fixed.
Separate checkpoints avoid coupling database cursors to POSIX cache freshness.
Metadata tests cover nil scope and missing-versus-invalid mappings.
Re-evaluation also corrected the AD auxiliary-host selector and bounded network
token/DN parsing and protocol expansion before allocation. The stock C
oracle verifies aliases, port/protocol and address-family distinctions, NULL
protocol, IPv6-only lookup/enumeration behavior, exact multi-batch sets, repeated
ERANGE, reset, concurrent processes, absence/EOF and explicit failure controls
on all eight clients, including i386. Real sealed machine-LDAP and actual daemon
socket tests verify source/checkpoint ownership and runtime integration.

The final unchanged full `make check` passes formatting, offline module checks,
static analysis, resource/build checks, maintained tests/vet, both fixed-seed
count-two races and random count-three races without reducing timeouts or counts.
All eight frozen SSSD client tuples pass core, netgroup and database oracles;
all eight native tuples pass regression qualification, including real i386
clients. A 30-second two-worker network-number fuzz run passes 881,670 executions.
Cross-owner statement coverage is 91.3% for `nssdb`, 89.3% for `directoryquery`,
91.2% for netgroups, 87.6% for shared identity queries and 86.6% for SSSD queries.
Windows amd64 and Linux arm64 cross-builds pass; these establish compilation
only, not additional protocol/platform qualification. Live AD, host integration
and further extensions remain open; the following sections qualify LQ06.3-LQ06.6.

### 7.10 LQ06.3 read-only SSSD automount queries

**LQ06.3 DONE (offline/synthetic qualification).**
This is the separate `/var/lib/sss/pipes/autofs` protocol, not NSS commands on
the NSS socket. Endpoint kind `sssd-autofs` requires an explicit enabled
`identity_queries.automount` provider, schema (`rfc2307bis`, `nis` or `sun`),
exact-domain OU `base_dn` and `master_map`. It uses the same frozen eight
SSSD profile IDs; Linux amd64 is the qualified server ABI. No host socket
takeover, NSS/PAM edit or autofs service activation is performed.

**Source and semantic ownership.** [QueryReader](pkg/automount/query.go) reuses
the protected machine reader, strict paging and complete stable hierarchy
decoder already used by automount synchronization. A separate policy/factory
does not enable `automount_sync`, its worker, compiler, systemd controller,
removal decisions, unit publication or credential-file access. Queries never
call those paths. The shared reader admits one active census per provider;
overlapping reads return typed busy/EAGAIN rather than creating unbounded
parallel directory scans. All selected maps and entries must be in the exact configured
DNS naming context, including returned entries; child-domain suffix ancestry
is not authority. Schema names describe provisioned AD hierarchies, not generic
OpenLDAP compatibility or schema installation. The selected master map must
exist even when the requested map is empty or absent. Orphan/nested/mixed
schema records, duplicate GUIDs/DNs/keys, missing metadata, referrals, incomplete
paging and unstable scans fail closed. Full source/attribute ACL visibility
is an operator prerequisite; LDAP cannot prove silently hidden data absent.

The read-only [map model](pkg/automountmap/model.go) detaches and canonically
orders maps and entries. Map names/keys are case-sensitive; DNS/explicit
NetBIOS qualifiers route map names through the shared domain selector.
Unconfigured scopes cannot certify absence/uniqueness; cross-domain duplicate
map names are ambiguous. Repeated `/-` master entries remain distinct during
enumeration; an exact lookup of a repeated key fails ambiguity, not first-pick.
Key lookup is exact: wildcard fallback, substitutions, includes, direct/indirect
interpretation and mount semantics belong to autofs, not the query adapter.
Raw values preserve their original text after bounded encoding/control,
nonempty and quote/escape validation. This is not a mount authorization decision
or the synchronization compiler's narrower filesystem/options policy. The reused
source decoder retains its existing ASCII information-value rule and RFC2307bis
ASCII map/key rule; other source map/key profiles accept valid UTF-8.

**Wire and indexed leases.** [Independent source receipts](pkg/protocol/testdata/query_profiles/sssd_autofs_sources.json)
pin 42 files across seven upstream commits plus eight actual stock libraries.
The common 16-byte bounded little-endian framing negotiates version 1. Only
GET_VERSION and these autofs commands are exposed:

| Command | Request | Successful response |
|---|---|---|
| `0xD1` SETAUTOMNTENT | map name plus NUL | uint32 found (1), uint32 reserved (0); existing empty map is found |
| `0xD2` GETAUTOMNTENT | uint32 name byte length excluding NUL, name/NUL, uint32 client index, uint32 positive requested count | uint32 count followed by complete records: inclusive uint32 record length, uint32 key length including NUL, key/NUL, uint32 value length including NUL, value/NUL |
| `0xD3` GETAUTOMNTBYNAME | length excluding NUL and terminated map name, then the same length/string form for key | inclusive uint32 result length, uint32 value length including NUL, value/NUL |
| `0xD4` ENDAUTOMNTENT | empty | empty |

Lengths, terminators, UTF-8, trailing bytes and counts are strictly checked.
Authoritative absence/EOF is success with the upstream eight-byte zero body,
not an errno header. The stock getter requests 512 entries, buffers locally,
and owns its index. The adapter honors explicit indexes and retries rather than
inventing an advancing server cursor. Packet-bounded batches stop only at whole
records. Indexes at or beyond the complete set return stable EOF.

Each connection owns at most eight named 30-second detached leases, with 512 KiB
combined accounted lease storage, existing shared lease/byte gauges and no
retained generation/client borrow. SET resets the named lease, GET can create
one implicitly at index zero, and END releases all named leases; disconnect, failure,
retirement, expiry and shutdown release their owned data. Source checkpoints
pin protected controller/identity/topology and RootDSE `highestCommittedUSN`
before/after censuses and each remote page. A directory write conservatively
requires reset, while unrelated identity-cache writes do not. Published
client-local buffers cannot be revoked. Exact lookups read a fresh complete
source view and do not reset another context's iterator.
An index above zero without its named lease fails EAGAIN and requires SET/reset.
In particular, reconnecting after disconnect/timeout or END must not combine
an old client cursor with a newly read directory census. The upstream server's
shared map cache is not emulated by silently resuming across lost leases.

Unlike default-plugin NSS, stock autofs preserves errno. Return data-less
EINVAL (22), EIO (5) for unavailable/corrupt/ambiguous sources, EAGAIN (11) for
busy/stale generations, EACCES (13), EMSGSIZE (90), ETIMEDOUT (110), ECANCELED
(125) or ENOTSUP (95), then close a failed session. Never emit EHOSTDOWN:
legacy `_sss_auto_protocol_version(0)` maps it to ENOENT. Independent stock
errno controls caught an initial overbroad NSS-style EAGAIN mapping; preserving
the actual autofs errors fixed that finding.

**Runtime, budgets and observability.** Autofs has its own public query-access
family and socket mode/ownership policy, not an SSH/sudo/InfoPipe allowlist or
NSS-family authorization alias. Operators explicitly authorize publication by
choosing the enabled source and endpoint; use socket permissions for local
restrictions and never place secrets in public mount records. Configuration and
source policy changes require restart. Nonsecret planning/status, exact
capabilities, protected-machine eligibility and admission agree. A connection
reserves 16 MiB for bounded source/decode/response scratch and detached leases;
NSS/identity option reservations do not attach to this separate socket.
Limits are 4,096 source/projected objects (maps plus entries), 2 MiB accounted
raw census, 512 KiB bounded LDAP page reply/public projection/combined leases,
128 objects/page, 255-byte map names, 4,096-byte keys, 64 KiB values and 128 KiB
final packets. Accounted reservations are not exact RSS measurements.
Autofs has a finite request-metrics label with latency/error/timeout/cancellation
counters; source operations use existing protected LDAP/DC metrics and listener
serve/admission counters. Ordinary absence/EOF is not a request failure.

**Re-evaluation and evidence.** Real TLS/GSS-sealed source tests cover complete
multi-page snapshots, independent query policy and no identity-cache writes.
Actual daemon sockets verify capabilities/status and no synchronization worker.
Negative tests cover authority, source/metadata/paging/text errors, exact object,
byte/map-slot/admission limits, detached indexed retries, interleaving/reset,
expiry, disconnect, source/generation retirement and cleanup. Re-evaluation
also repaired missing autofs peer-policy registration, raw census versus DTO
budget confusion, omitted finite-label metrics, cancellation precedence and
typed-nil machine-borrow error conversion.
Indexed continuation without a surviving lease is explicitly rejected, rather
than mixing old client indexes with fresh snapshots after reconnect or END.

The independent matrix passes all eight genuine stock autofs libraries,
including ELF32 Debian: 48 healthy runs, 80 independent errno controls,
greater-than-512-entry walks, concurrent processes and contexts, missing/empty
maps/keys, failures, bounds and stale/existing-context controls. An additional
32 root/unprivileged stock runs verify lost-continuation failure after reconnect
or cross-context END, no new source read and successful fresh SET recovery. All eight
existing SSSD and eight native query tuples pass regressions. Two-worker
raw-value fuzzing passes 274,409 executions in 30 seconds. Live AD provisioning,
host autofs integration and additional server ABIs remain unqualified.

The final unchanged full `make check` passes formatting, offline module/static/
resource/build checks, maintained tests/vet, both fixed-seed count-two races and
random count-three races, without weaker counts or timeouts. Cross-owner offline
statement coverage is 96.3% for the map model, 88.3% for autofs and 86.2% for
shared identity queries. Final Windows amd64/Linux arm64 cross-builds pass
compilation checks only; they do not broaden runtime/protocol qualification.

### 7.11 LQ06.4 SSSD SSH public-key queries

**LQ06.4 DONE (offline/synthetic qualification).** Endpoint kind `sssd-ssh`
implements the separate SSSD SSH version-0 socket for all eight frozen client
profiles on a Linux amd64 server. It is neither NSS nor an authentication
service. No host socket takeover, SSH/NSS/PAM edit or service activation occurs.

**Provisioning and authority.** `identity_queries.ssh.users` and `.hosts`
default off, each requiring explicit `openssh-lpk-ad` schema and exact-domain
`base_dn`. At least one provider must be enabled before enabling an endpoint.
Existing `identity_queries.access.ssh.allowed_uids` is mandatory, default-deny
including root, and enforced using kernel peer credentials before adapter or
source work. Permissions, machine LDAP credentials and another family's
allowlist do not authorize SSH. All policy changes require restart.

This is a custom provisioned LPK-on-AD profile, never schema installation.
The [original LPK schema](https://github.com/AndriiGrytsenko/openssh-ldap-publickey/blob/0ce019746334f61685f0138efa5256f72a8a143e/misc/openssh-lpk-openldap.schema)
defines `sshPublicKey` OID `1.3.6.1.4.1.24552.500.1.1.1.13` and
`ldapPublicKey` OID `1.3.6.1.4.1.24552.500.1.1.2.0`. Both are certified in
the protected AD schema before reading records; an operator must provision
appropriate attribute attachment and visibility. Actual records are selected
by their AD structural class, not assumed auxiliary-class publication:
[user](https://learn.microsoft.com/en-us/windows/win32/adschema/c-user)
(`1.2.840.113556.1.5.9`) or
[computer](https://learn.microsoft.com/en-us/windows/win32/adschema/c-computer)
(`1.2.840.113556.1.3.30`). AD computers inherit user; the user projection
explicitly excludes them. Keyless accounts remain real objects, not absence.
Names are verified
[`sAMAccountName`](https://learn.microsoft.com/en-us/windows/win32/adschema/a-samaccountname)
(`1.2.840.113556.1.4.221`) or
[`dNSHostName`](https://learn.microsoft.com/en-us/windows/win32/adschema/a-dnshostname)
(`1.2.840.113556.1.4.619`), with host-only `msSFU30Aliases`
(`1.2.840.113556.1.6.18.1.323`). No private, password or certificate attributes
are requested, nor arbitrary attribute/filter configuration exposed.

**Owners, query mapping and caches.** [sshkeys](pkg/sshkeys/reader.go) reuses
`directoryquery` protected-machine, schema-certified, strictly paged complete
censuses. Two matching inventories within four scans are mandatory; returned
DNs must belong to the exact configured naming context, not merely share a DN
suffix. Metadata, identity, duplicate, range, referral, missing-base, paging
and source failures are not absence. Full source/attribute ACL visibility is
an operator prerequisite; LDAP cannot prove silently hidden data absent.
[Shared SSH semantics](pkg/identityquery/ssh.go) own provider availability,
domain selection, complete projection validation and detached results.
Protected controller/machine/topology/committed-USN checkpoints fence each
read and publication, as do context cancellation and generation retirement.
The handler borrows/closes the machine source per request. Keys never enter
POSIX/DNS caches, persistence, ID allocation, credential handling or host files.
There is no persistent key cache or retained enumeration/client lease.

DNS/explicit NetBIOS qualifiers and the explicit domain selector must agree.
Unqualified names require every selected domain to certify coverage;
duplicates are ambiguous. Users match canonical account names, returning
`account@configuredDNS`; hosts match explicit canonical names/aliases and
return the published hostname. No UPN-prefix alias, user/host substitution,
DNS answer or caller-supplied alias is learned. A supplied host alias must
already match the same published record; a qualified alias must agree with a
single selected domain. Unknown aliases fail EINVAL without writes.
Host names/aliases are bounded literal DNS names or unscoped IP addresses,
not wildcard, negated, hashed or comma-separated known-hosts patterns.

The [public model](pkg/sshkeys/model.go) uses existing `x/crypto/ssh` parsers.
Each LDAP value must contain exactly one valid public-key record. Comments
are discarded, but authorized-key options are rejected rather than stripped:
removing `command=`/`from=` restrictions would broaden authorization.
Private/malformed/mismatched text, invalid raw blobs, invalid/duplicate
multivalues and name/alias collisions reject the complete inventory. Raw blobs
are revalidated, detached, deduplicated by rejection and deterministically
ordered at the shared boundary. Recognized stored SSH certificates retain
their complete blob; no X.509-derived keys, certificate trust/login decision,
account-state policy or authentication is implemented. sshd/PAM must enforce
account eligibility and accepted algorithms/certificates.

**Exact wire and failures.** [Source receipts](pkg/protocol/testdata/query_profiles/sssd_ssh_sources.json)
pin 94 upstream file receipts across seven commits, 19 packaged executable receipts
(including three obsolete proxy stubs) and 209 linked-library receipts.
Only GET_VERSION, `0xE1` SSH_GET_USER_PUBKEYS and `0xE2`
SSH_GET_HOST_PUBKEYS are exposed over bounded 16-byte little-endian framing.
Version negotiation returns zero. Requests contain uint32 flags
(`ALIAS=1`, `DOMAIN=2`), inclusive uint32 name length/name/NUL, optional
inclusive alias length/alias/NUL, and optional inclusive domain
length/domain/NUL. Domain length zero selects the default/all configured
scope. Every length, terminator, UTF-8/control character, flag and tail is
validated before a generation borrow. User ALIAS is deliberately rejected
with EINVAL rather than silently discarded as upstream does; stock
authorizedkeys never supplies it. Alias support is read-only and host-only.

Success is uint32 key count, uint32 reserved zero; per key: uint32 flags zero,
inclusive canonical-name length/name/NUL, uint32 raw-key length, raw SSH
public blob. Repeated canonical names are intentional. A known keyless object
returns count zero; authoritative absence returns ENOENT (2). Failures return
no keys/partial body: EINVAL (22), EIO (5) for unavailable/corrupt/ambiguous
sources, EACCES (13), EAGAIN (11) for busy/stale generations, EMSGSIZE (90),
ENOTSUP (95), ETIMEDOUT (110) or ECANCELED (125), then close failed sessions.
Legacy stock knownhostsproxy masks lookup failures as exit-zero empty output;
modern knownhosts normalizes selected ENOENT/connection failures. Do not
interpret tool success/empty output as host authorization or assume
downstream SSH/DNS fallback is prevented. The adapter preserves actual wire
errors and records failures; it does not fabricate success to emulate clients.

**Budgets and runtime.** Each connection reserves 8 MiB for complete source,
decode, detached projection and framing scratch; no NSS/automount enumeration
reservation attaches to SSH. Limits: 4,096 raw/projected records, 512 KiB
per raw census/page and combined detached projection, 128 objects/page,
64 keys/64 aliases per record, 1,024-byte names, 24 KiB key text, 16 KiB raw
public blobs, 128 KiB final packet. Oversized complete replies fail without
truncation. These are accounted working-set bounds, not measured RSS.
Effective planning, runtime source flags, admission and capabilities agree.
The finite `ssh` metrics label records latency/error/timeout/cancellation;
kernel-peer denials are separate, and ordinary authoritative absence is not
a request failure. Key material is not logged.

**Evidence and boundary.** Tests exercise actual TLS and mutually confidential
GSS-sealed machine reads across multiple pages without identity-cache writes,
real daemon sockets with denied/explicitly admitted kernel UIDs and zero denied
source work, source/DTO/crypto corruption, independent provider switches,
qualifier/type collisions, keyless versus absent identities, exact admission/
projection limits, source/generation fences and parser fuzzing. Genuine stock
authorizedkeys and host tools pass all eight tuples, including ELF32 Debian;
obsolete proxy stubs are not treated as host-query evidence. Five legacy
proxies and three modern knownhosts replacements are exercised. Stock
non-ENOENT errno diagnostics are checked independently of tool exit status.
The final matrix performs 37 genuine queries per profile (296 total), including
successful 64-key user/host projections and barrier-proven simultaneous stock
user/host processes. The matrix also passes with race-instrumented container
responders. Source errors and provider disablement are not inferred solely
from matching encoder/decoder behavior.
Existing eight-tuple NSS, native and autofs matrices pass regressions.
Two-worker wire and public-key fuzzing pass 830,941 executions over two
30-second runs. Cross-owner statement coverage is 94.7% for the public-key
model/source, 86.7% for SSH and 86.9% for shared identity queries.
Re-evaluation corrected protected-session validation before auxiliary schema
reads, exact combined-domain projection accounting, Unicode folding consistency
with lookup semantics, pre-source host-alias validation and strict separation
of user/computer key sources. Actual daemon tests prove default-deny and
explicit caller admission; failed sockets return data-less errors, close
and increment request errors.
The final unchanged `make check` passes formatting, offline module/static
checks, resources/build, maintained tests/vet, both fixed-seed count-two race
passes and random count-three races, without weakened selectors or timeouts.
Final Windows amd64/Linux arm64 cross-builds pass compilation checks only.
Live AD provisioning, actual sshd/SSH client integration and additional
server ABIs remain unqualified. The following sections record the separate
LQ06.5-LQ06.9 family qualifications and their limits.

### 7.12 LQ06.5 read-only SSSD sudo rule queries

**LQ06.5 DONE (offline/synthetic qualification).** The separate `sssd-sudo`
version-1 endpoint exposes GET_VERSION, SUDO_GET_SUDORULES (`0xC1`) and
SUDO_GET_DEFAULTS (`0xC2`) for all eight frozen client tuples on Linux amd64.
It returns candidate policy records, not an allow/deny, authentication, account
eligibility or session decision. No host sudoers/NSS/PAM change occurs.

**Authority and owners.** `identity_queries.sudo` defaults off and requires
explicit `schema: sudo-ldap-ad` and exact-domain `base_dn`. This is a provisioned
AD profile of the original sudo schema, not schema installation or generic
OpenLDAP support. The [public source](pkg/sudorules/reader.go) certifies
`sudoRole` OID `1.3.6.1.4.1.15953.9.2.1`, standard `cn` and the ten original
sudo attribute OIDs against the protected AD schema. The allowlist is exactly
`cn`, `sudoUser`, `sudoHost`, `sudoCommand`, `sudoRunAs`, `sudoOption`,
`sudoRunAsUser`, `sudoRunAsGroup`, `sudoNotBefore`, `sudoNotAfter`, `sudoOrder`.
Only these plus class/GUID/USN metadata are requested. No arbitrary filters,
attributes, credential data, description or raw identity-cache dump is exposed.

The existing `directoryquery` owner requires protected machine reads, exact
naming-context ownership, strict complete paging and two matching inventories
within four scans. Missing bases, denied/hidden required attributes, invalid
metadata, duplicate/ranged/unexpected fields, referrals and source changes
fail the complete query. Full object/attribute ACL visibility remains an
operator prerequisite: LDAP cannot certify silently hidden records absent.
The generation handler borrows/closes its protected machine source per query.
Controller/machine/topology/committed-USN checkpoints fence source publication.

[Shared semantics](pkg/identityquery/sudo.go) resolve the invoking name through
the existing POSIX identity owner, including canonical name, reverse UID and
cross-domain numeric uniqueness/freshness checks. The packet UID must equal the
resolved UID, but is not the caller authorization identity. Configured DNS and
NetBIOS qualifiers select the domain; unqualified queries require every selected
domain's provider/checkpoint. Only the resolved identity's rule source is read.
Identity fences, cancellation and retirement also guard final records and
authoritative absence. Invoking identities retain the existing validated
identity-cache freshness contract; this is not an always-fresh account-state
authorization engine. Rule inventories have no persistent cache, stale-success
fallback, cursor, mutation or write into POSIX/DNS caches.

**Projection and candidate policy.** The [detached model](pkg/sudorules/model.go)
rejects malformed/duplicate names, attributes and values, unknown fields,
missing ordinary user/host/command fields and scoped `defaults`. Defaults
require options and are returned only by the separate defaults command after
invoking identity validation. Rules sort by descending unsigned-32-bit
`sudoOrder` (missing means zero), with folded-name tie-breaking. Original
selector, command, option and runas text/value order is preserved.

Ordinary candidates include matching canonical/qualified literals, `#UID`,
`ALL`, and conservatively all group/non-Unix-group/netgroup/wildcard/negated
forms. No membership or wildcard authorization is invented. The pinned
sudo consumer rechecks the complete original `sudoUser` list before privilege
conversion and retains host/command/runas/options evaluation. Its ordered
evaluation is not replaced by a new negation algebra. Unlike upstream SSSD's
matched-user UID rewrite, adbind preserves raw selectors; real NSS/consumer
name configuration therefore matters for qualified-name policy matching.
Candidate preservation tests are not a stock sudo policy-engine execution.

Generalized times accept hour/minute/second precision, Z/offset zones and the
supported zero fractional forms. Invalid calendars/zones/fractions and reversed
bounds fail. Multiple not-before values coalesce to the earliest and not-after
to the latest, normalized to one UTC full-seconds value for sudo's first-value
consumer. Inclusive active-time filtering applies to ordinary rules and
defaults. Unit tests exercise offsets/multivalues; stock libraries verify
time-filtered results and exact value preservation, not policy-engine decisions.

**Wire, admission and failures.** Version 1 must be negotiated per connection;
an unsupported request receives server version 1 but cannot enable queries.
Both operations contain native 32-bit `uid_t` followed by one bounded UTF-8
username/NUL, including qualifiers in that name. The deprecated library domain
argument is ignored, not another packet field. Success is uint32 error zero,
one empty deprecated-domain string, uint32 rule count; each rule contains an
attribute count, then name/NUL, value count and terminated values per attribute.
A known user with no candidates succeeds with the exact nine-byte empty body;
a missing invoking identity is ENOENT.

Unlike SSH/NSS, operation failures are **four-byte body errno with header status
zero**, without domain/count/partial records: EINVAL22, EIO5, EACCES13, EAGAIN11,
EMSGSIZE90, ENOTSUP95, ETIMEDOUT110 or ECANCELED125. Foreign command families and
malformed version requests use common header errors. Failed sessions close
after reply; authoritative missing users are not metrics failures. Stock
libraries expose transport return and application error separately; source-
dependent header-error normalization is tested independently, not concealed.

Mandatory `identity_queries.access.sudo.allowed_uids` uses kernel peers before
parsing/provider work and denies every unlisted UID, including root. Another
family's list, packet UID, filesystem access or machine credentials grants no
implicit access. Endpoint/source/access changes require restart. Each connection
reserves 8 MiB under the existing aggregate/per-endpoint admission owner,
independent of NSS enumeration: 4,096 raw/projected records, 512 KiB complete
census/page and detached projection, 128 records/page, 1,024-byte names, 16 KiB
values, 256 values/attribute and a 128 KiB complete packet. Whole-response
preflight rejects overflow instead of truncating. These are accounted bounds,
not measured RSS. Effective policy, runtime status/capabilities and finite
`sudo` request metrics are wired; denials remain separate and rule text is not
logged.

**Evidence.** [Source receipts](pkg/protocol/testdata/query_profiles/sssd_sudo_sources.json)
pin 91 SSSD files across seven commits and the consumer/OpenLDAP/AD schemas
from released sudo v1.9.17p2, commit
`d1b48c651cec19fe37d1f0d3299d2283fb0f88e4`. Acquisition verifies Git-blob/SHA256
receipts; portable tests validate the frozen receipt/catalog agreement without
refetching. The [original-library harness](pkg/sssdsudo/clients_test.go) checks
immutable images and original module/loader/libc/header hashes, using an
independently authored public-ABI C caller, including genuine ELF32 Debian.
All eight tuples pass 576 socket queries (616 oracle invocations), including
independent header/body errno controls, defaults, identity/UID errors,
outage/corruption/retirement, original ordered mixed selectors, exact 131,072-byte
success with 256 values, one-byte overflow refusal and barrier-proven concurrent
clients. Nested responders pass race instrumentation.

Reproduce after restoring the owned frozen inventory and sudo artifact directory:

```sh
ADBIND_SSSD_SUDO_CLIENT_INVENTORY=/absolute/owned/inventory.json \
ADBIND_SSSD_SUDO_CLIENT_DIRECTORY=/absolute/owned/sudo-clients \
ADBIND_SSSD_SUDO_RACE=1 \
  go test -race -count=1 -timeout=15m ./pkg/sssdsudo \
  -run '^(TestStockSSSDSudoMatrix|TestSSSDSudoSourceReceipt)$' -v
```

Ordinary tests skip external stock restoration without the inventory, retaining
receipt, model/source, shared semantics, framing, failure and runtime controls.
Actual daemon sockets prove default-deny, explicit admission and non-bypass
by SSH policy with zero denied identity/source work. Actual TLS/GSS-sealed
machine reads cover 260 rules over two complete three-page inventories without
identity-cache writes. Exact source/admission/packet bounds, cross-domain
ownership/collisions and successful/absent final-fence retirement are covered.
Five shuffled focused race repetitions and 989,036 fuzz executions qualify the
new boundary; existing eight-profile NSS/native/autofs/SSH matrices remain
green. Offline cross-owner statement coverage is 97.3% model/source, 81.1%
adapter and 86.9% shared identity queries. Re-evaluation reproduced and repaired
retirement during the final identity fence for both successful and absent
results, and completed equivalent configured qualifier candidates.
The final unchanged full `make check` passes, including formatter/offline tidy,
pinned SA checks, resources/build, maintained tests/vet, both fixed-seed
count-two race passes and random count-three races at unchanged timeouts.
Windows amd64 and Linux arm64 command cross-builds pass compilation checks.
Live AD provisioning, stock sudo authorization-engine/host integration and
additional server ABIs remain unqualified. The following sections record
LQ06.6-LQ06.9 qualification separately.

### 7.13 LQ06.6 selected read-only SSSD InfoPipe

**LQ06.6 DONE (offline/synthetic qualification).** The selected core identity
API is independently opt-in on Linux amd64 for all eight frozen profiles.
It owns `org.freedesktop.sssd.infopipe` on the fixed system-bus socket
`/run/dbus/system_bus_socket`; it is not an SSSD NSS frame or a Unix endpoint
kind. No bus activation, host policy installation or replacement of another
InfoPipe owner is performed. A conflicting owner fails startup without queuing.

**Exact public contract.** Below root `/org/freedesktop/sssd/infopipe`:

| Object/interface suffix | Methods or read-only properties |
|---|---|
| Root / `org.freedesktop.sssd.infopipe` | `ListDomains() -> ao`, `FindDomainByName(s) -> o` |
| `Users` / `.Users`; `Groups` / `.Groups` | `FindByName(s) -> o`, `FindByID(u) -> o` |
| `Users/<domain>/<UID>` / `.Users.User` | `name`, `uidNumber`, `gidNumber`, `gecos`, `homeDirectory`, `loginShell`, `groups`, `domain`, `domainname` |
| `Groups/<domain>/<GID>` / `.Groups.Group` | `name`, `gidNumber`, `users` |
| `Domains/<domain>` / `.Domains` | `name` |

The standard Properties.Get/GetAll and Introspectable.Introspect expose only
that allowlist; Properties.Set refuses writes. Introspection advertises actual
signatures/types, not upstream's full administration API. Unknown/private fields
and unsupported methods fail explicitly before provider work. There is no
list/filter/certificate/cache/backend/control API, raw `extraAttributes`, nested
group inventory, account/login decision or backend-health property. `uniqueID`
is deliberately unavailable: upstream means UUID, not SID, and the typed owner
does not certify that field. Empty unsupported properties are never invented.

Paths use upstream bytewise SBus escaping: ASCII alphanumerics are unchanged;
other bytes become lowercase `_hh`, including underscore. Numeric components
are canonical positive uint32 POSIX IDs, excluding the sentinel. Domain aliases
resolve to configured canonical DNS names; returned identity names are qualified
`name@DNS`. Configured-domain discovery describes scope, not online controller
health. Malformed signatures/paths use InvalidArgs, missing identities use
`sbus.Error.NotFound`, and unknown object-domain selectors use `sbus.Error.Errno`.
Other failures use fixed public D-Bus errors, never raw provider diagnostics.

**Authority and consistency.** [The adapter](pkg/sssdifp/service.go) borrows
the existing [typed query owner](pkg/identityquery/service.go); no new LDAP
schema, arbitrary attribute reader, persistent cache or separate authentication
owner is introduced. Existing protected machine reads, validated identity-cache
freshness, configured-domain ownership, reverse ID/name checks and cross-domain
numeric uniqueness remain authoritative. This is not an always-live AD account
eligibility check. Compound properties share one atomic source fence and whole
projection retry. Cancellation, revision changes and generation retirement
refuse both successful records and authoritative absence.

User `groups` contains primary then deduplicated supplementary groups; group
`users` contains only the owner's explicit validated user links, not users
inferred merely from primary GID. Metadata-only group reads avoid resolving
unrequested members. Bounded membership reads reject excessive raw lists before
member resolution, as well as excessive distinct/projected results. Existing
unbounded NSS helper behavior is unchanged.

**Caller and resource boundaries.** The transport authenticates to the bus
using EXTERNAL. Every method, including introspection and unsupported Peer calls,
resolves its bus-assigned unique sender through GetConnectionUnixUser and applies
only `identity_queries.access.infopipe.allowed_uids`. No sender UID is accepted
from arguments; root, socket access, LDAP credentials and other-family policies
grant no implicit permission. Bus ownership/send policy remains an operator
prerequisite, not a substitute for this default-deny application policy.

Admission occurs before godbus creates handler goroutines. Each admitted call
reserves 2 MiB under both local and shared Unix-query worker/byte budgets through
complete reply encoding and synchronous writing. The adapter owns that reply
and suppresses godbus's normal post-Call send, which would otherwise release
admission too early. Cancellation closes the owned wire before waiting on the
library's output locks, so stalled writes cannot defeat shutdown deadlines. A
bounded rejection writer keeps bus credential replies live; saturation returns
LimitsExceeded or retires the connection if even that bounded queue fills.
There is no unbounded provider queue. Client connections belong to the bus;
per-InfoPipe `max_connections` is rejected rather than implying enforcement.
Each binary frame is bounded to 128 KiB before decoder allocation, including
header/alignment accounting in either byte order. Unix FD negotiation is
disabled. Complete public projections have a 64-KiB accounted budget, 16-KiB
text values, at most 4,096 membership paths, 128 domains, 1,024-byte selectors
and 4,096-byte canonical paths. These are accounted limits, not measured RSS.
Overflow fails the whole response, never truncates. Request, I/O and complete
shutdown deadlines are bounded.

The runtime owns readiness, name-loss/bus-disconnection shutdown, shared
admission/drain, nonsecret policy/status and finite `infopipe` metrics. Errors
and access denials are counted; authoritative absence is not a request failure.
Logs omit names, identity properties and private backend diagnostics. InfoPipe-only
operation needs a healthy directory/query generation but creates no unrelated
authentication, NSS, SSH, sudo or automount endpoint.

**Evidence and reproduction.** [Source receipts](pkg/protocol/testdata/query_profiles/sssd_ifp_sources.json)
pin 147 original files across seven commits, including upstream XML, SBus paths,
errors and simpleifp ABI. The [independent client harness](pkg/sssdifp/clients_test.go)
verifies frozen image and original-library/client/dependency hashes. Three
tuples exercise an independent C caller against genuine simpleifp libraries,
including ELF32 Debian; the other five use their original GDBus clients.
Each tuple passes 67 explicit Go-origin calls plus 34/27 original-client CLI
invocations respectively, with real EXTERNAL sender denial and concurrent
success/error controls. Those CLI counts are not total D-Bus message counts.
All eight pass normally and with the candidate service race-instrumented.
The original `sss_sifp_fetch_user_by_uid` convenience helper incorrectly sends
uint64 against the XML's uint32 ABI; it remains an InvalidArgs negative control,
not a reason to weaken the server signature or claim that helper works.

```sh
TMPDIR=/absolute/owned/go-work \
ADBIND_SSSD_IFP_CLIENT_INVENTORY=/absolute/owned/infopipe-inventory.json \
ADBIND_SSSD_IFP_ORIGINAL_INVENTORY=/absolute/owned/original-inventory.json \
ADBIND_SSSD_IFP_RACE=1 \
  go test ./pkg/sssdifp -run '^TestStockInfoPipeMatrix$' -count=1 -v
go test ./pkg/sssdifp -run '^TestInfoPipe(SourceReceipt|OriginalXMLPublicProperties)$' -count=1
```

Real isolated-bus and daemon tests cover default deny, independent InfoPipe-only
readiness, actual NSS/InfoPipe shared-budget exclusion, unknown/private methods,
exact projection/frame limits, malformed paths/signatures, source outage,
deadline/cancellation, missing owner/callback, final-fence revision/retirement
of records and absence, name collision, spoofed versus authentic name loss and
idempotent shutdown. A real isolated relay reproduces the original premature
reply-admission release and proves its repair; a stalled large reply retains its
reservation and shutdown interrupts it without waiting for the longer I/O
deadline. Five shuffled focused race repetitions pass. Framing/path
fuzzing passes 1,139,105 executions. Focused statement coverage is 82.6% adapter
and 86.4% shared identity owner. Existing eight-profile NSS/native/autofs/SSH/sudo
matrices pass. The unchanged full `make check` passes both fixed-seed count-two
and random count-three race gates at existing timeouts; Windows amd64/Linux
arm64 cross-builds are compilation checks only. Live AD, installed system-bus
policy/host deployment and other server ABIs remain unqualified.

### 7.14 LQ06.7 provisioned subordinate ID ranges

**Implemented boundary:** default-off `identity_queries.subids`, schema
`ipa-subid-ad` and explicit exact-domain `base_dn`, on an existing `sssd-nss`
endpoint only. It adds `GET_SUBID_RANGES` to capabilities/status, not a new
socket, authentication path, cache, allocator or host subuid/subgid publisher.
The public NSS socket policy applies; sensitive-family allowlists are unrelated.
Configuration requires restart. Ubuntu 22.04's frozen native packages lack
libsubid and its SSSD plugin, so this family is explicitly rejected for that
tuple; its other commands remain supported.

**Source decision:** operator-provisioned separate AD records use FreeIPA
4.12.2's `ipaSubordinateId` auxiliary class and attribute OIDs, verified at
`c7da7e0dc979c2ecd834a0727114f53cdf878297`. This is a custom AD adaptation,
not a built-in AD schema or a FreeIPA backend:

| Class/attribute | Original OID | Required AD representation |
|---|---|---|
| ipaSubordinateId | 2.16.840.1.113730.3.8.24.4 | Query-visible auxiliary class |
| ipaOwner | 2.16.840.1.113730.3.8.23.13 | Single DS-DN: syntax 2.5.5.1, oMSyntax 127, oMObjectClass `2b0c0287731c00854a` |
| ipaSubUidNumber | 2.16.840.1.113730.3.8.23.7 | Single LargeInteger: syntax 2.5.5.16, oMSyntax 65 |
| ipaSubUidCount | 2.16.840.1.113730.3.8.23.8 | Single LargeInteger |
| ipaSubGidNumber | 2.16.840.1.113730.3.8.23.10 | Single LargeInteger |
| ipaSubGidCount | 2.16.840.1.113730.3.8.23.11 | Single LargeInteger |

The class's structural host record must permit those auxiliary attributes.
No `ipaUniqueID` UUID semantics, nonexistent ceiling attributes or guessed IPA
owner DNs are invented. The optional typed schema extension in `directoryquery`
certifies storage metadata as well as OIDs, without changing other profiles'
schema contracts. AD's Integer syntax cannot preserve high-bit starts;
Microsoft's [LDAP representation table](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/7cda533e-d7a4-4aec-a517-91d02ff4a1aa)
defines the required LargeInteger and DS-DN representations.

`subidranges` detaches and validates one complete UID/GID pair per owner.
User-approved policy allows independent starts/counts rather than imposing
FreeIPA allocator defaults (equal starts and 65536 counts). Both starts/counts
are positive canonical decimal uint32, with exclusive end at most 4294967295;
root, the all-ones sentinel and ILP32 containment overflow are excluded.
Equivalent LDAP owner DNs are unique, including multivalued-RDN equivalence.
Sorted per-namespace interval checks reject overlap, permit adjacency and
allow equal UID/GID numeric intervals across separate namespaces.

The handler reuses the protected Domain machine session and shared complete
reader. Exact-base coverage, fixed projection/OID/type checks, strict paging,
GUID/USN identities and two matching inventories within four scans precede
publication. Source bounds remain 4096 records/512 KiB accounted raw inventory,
128 entries/page and 4096-byte DNs; byte bounds usually dominate record count.
Detached combined inventories are also capped at 4096 records/512 KiB.
The NSS connection adds 6 MiB census working set to its 2 MiB base reservation,
additive with other optional families, using existing global/local admission.

The identity owner resolves/reverse-validates a canonical **user** and matches
its actual DN, never deriving ranges from ordinary IDs/SIDs or matching CN
alone. Every configured subID source is checked for collisions, including
sources outside the request's name qualifier. Source checkpoints and the final
identity/generation/context fences cover success **and absence**; a changed
identity revision retries the whole read at most once. There is no stale
allocation fallback. This does not prove referential integrity of every
unselected owner: syntax/domain are checked, and only a resolved user's exact
DN is eligible for an answer. Operators own ACL completeness, DN reuse/
rename/deletion/revocation and conflicts with ordinary IDs, host files and
other directories/allocators outside the served sources.

**Frozen wire/client contract:** command `0x130`, protocol version 1, one
nonempty NUL-terminated UTF-8 owner name (at most 256 bytes), no type/flags/
numeric argument. Successful little-endian uint32 body is
`[1,1,uidStart,uidCount,gidStart,gidCount]` (40-byte frame). Missing user or
missing allocation is `[0,0]` (24-byte frame), not ENOENT. Errors have a
16-byte header and no body, preserving typed errno; limits/outage/schema/
denial/instability/cancellation never become zero pairs. Native libsubid
structs contain architecture-sized unsigned longs and are never serialized.
Most stock plugin errors map to ERROR_CONN; EAGAIN maps to ERROR; zero pairs
map to UNKNOWN_USER. Public libsubid returns -1 for non-success without
per-query `sss files` fallback. Stock containment checks are forward-only;
reverse owner lookup is an unimplemented plugin stub, not a new protocol.

**Qualification:** compact [source receipts](pkg/protocol/testdata/query_profiles/sssd_subid_sources.json)
and [released-client receipts](pkg/protocol/testdata/query_profiles/sssd_subid_clients.json)
pin the independent original contracts, genuine library/plugin ABI pairs and
Ubuntu 22.04's explicit absence. The seven remaining frozen tuples include a
genuine ELF32 Debian 12 pair, distinct from the older mixed idmap fixture.
Protected TLS/GSS-sealed synthetic LDAP tests cross page boundaries without
identity-cache writes; real daemon tests prove opt-in/default-disabled
isolation, accurate capabilities, public NSS policy and shared-byte-budget
exclusion. Negative controls include invalid unselected records, overlap/
overflow/domain/type/storage errors, incomplete/denied/unstable sources and
late context/revision/generation fences. Live AD schema provisioning, global
allocation correctness, installed host clients and other server ABIs remain
unqualified. Section 7.16 records the later bounded Level B phase exit.

The seven genuine client pairs pass normal and nested race-instrumented
responder matrices, with signed-package/digest-backed receipts and ELF32 ABI
assertions. Re-run with restored frozen artifacts via
`ADBIND_SSSD_SUBID_INVENTORY=/absolute/path/client-inventory.json` and
`go test -v ./pkg/sssdquery -run '^TestStockSSSDSubIDMatrix$' -count=1`;
set `ADBIND_SSSD_SUBID_RACE=1` for instrumented nested responders.
Five focused shuffled race repetitions pass, followed by three repeated shared
reader/owner re-evaluations. Re-evaluation repaired canonical equivalent-source
DN rejection and proves that an identity revision change re-reads allocations
rather than reusing the first result. Request/range/DN fuzzing passes 715748
executions. Focused statement coverage is 95.6% `subidranges`, 86.8% shared
identity owner and 87.2% NSS adapter. Existing eight-profile NSS/native/autofs/
SSH/sudo/InfoPipe matrices pass. The unchanged full `make check` passes both
fixed-seed count-two and random count-three race gates at existing timeouts;
Windows amd64/Linux arm64 command/owner builds are compilation evidence only.

### 7.15 LQ06.8 exact certificate-to-user associations

**Objective and policy:** default-off `identity_queries.certificates` enables
`GETNAMEBYCERT`/`GETLISTBYCERT` on ordinary SSSD NSS endpoints only. The
user-selected `ad-usercertificate-exact` policy requires an explicit exact-domain
AD base. Public DER bytes are compared byte-for-byte against provisioned
`userCertificate` values, not LDAP equality-rule interpretation, subject/SAN
guessing, `altSecurityIdentities`, IPA views or a general certmap rule engine.
No trust/signature/time/EKU/revocation/private-key/proof-of-possession or login
decision is performed; structurally valid expired self-signed CA certificates
are intentionally eligible to identify a stored association.

**Structure:** `certmapping` owns bounded, detached DER/owner records and the
fixed protected LDAP profile. `identityquery.CertificateUsers` owns canonical
user/reverse-ID/actual-DN validation and final source/identity/generation/context
fences, including absence and whole-read identity-revision retry. The NSS
adapter owns strict canonical base64 parsing, first-matching-domain single-name
selection, original errno and unpadded list encoding. Existing configuration,
production Domain source ownership, endpoint status/capabilities and shared
admission remain the only activation/lifecycle path. No separate socket,
authentication handler, mapped-certificate cache, host configuration or
certificate/schema mutation is introduced.

**Source boundary:** native AD `user` (`1.2.840.113556.1.5.9`),
`sAMAccountName` (`1.2.840.113556.1.4.221`) and multivalued `userCertificate`
(`2.5.4.36`) are fixed, not configuration-provided attribute names.
[MS-ADA3 section 2.349](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-ada3/f9e923d6-c512-4beb-b963-afd695cea8ac)
explicitly specifies `attributeSyntax=2.5.5.10`, `oMSyntax=4`,
`isSingleValued=FALSE`; all three are certified. No Replica-Link
`oMObjectClass` is invented from the ambiguous legacy syntax hyperlink:
syntax OID alone does not distinguish OctetString from oMSyntax 127.
The normative page's advertised source commit is recorded with its fetched
HTML digest; unavailable raw source is not claimed as independently verified.
The source requests `userCertificate;binary` under RFC4523's transfer-option convention;
the base attribute remains the schema identity. Only explicitly declared
binary-transfer attributes may use that suffix. Bare and binary returned
spellings are supported individually, never both together; ranged/private/
arbitrary options fail closed. A user-only scope rejects computers even though
they inherit `user`, and rejects foreign-domain/corrupt unselected entries.
Source records carry actual DNs, not guessed CN-derived identities.

The shared protected machine reader proves exact-base coverage, schema, strict
paging/GUID/USN identity and two matching complete inventories within four scans.
Raw inventories are capped at 4096 records/512 KiB, 128 records/page and
4096-byte DNs. Detached combined records are also capped at 4096/512 KiB, with
16 certificates per owner and 256 matched users. Model names are at most 1024
UTF-8 bytes. Duplicate equivalent owner DNs, same-domain SAM owners and repeated
DER values for one owner are corruption; identical DER on different users is
valid list data. Unselected valid owners are not exhaustively dereferenced;
only matching canonical/reverse-validated users with equal actual DNs can be
published. Operators own ACL completeness and association lifecycle.

**Selection:** preserve configured domain order. The single-name command uses
the first matching domain and rejects multiple matching users **in that domain**;
it does not impose global uniqueness. The list command includes all associated
qualified users. Upstream's certificate cache plugin sets `search_all_domains`
for both commands before single selection; a later serious search error fails
the request. Its separate provider/cache outage fallback is not implemented:
this service requires complete current sources for every configured domain,
including later domains and selected-domain single replies. Source failure,
invalid mappings, bounds and final fences
never become successful absence. Per-connection admission adds 6 MiB working
set to the 2 MiB NSS base, additive with other optional families. Policy/source/
endpoint changes require restart; public NSS socket ownership/mode, not
sensitive-family UID allowlists, controls visibility.

**Frozen wire:** protocol 1 commands `0x116`/`0x117`; request is exactly one
NUL-terminated canonical padded base64 DER string. Original clients accept at
most 10240 encoded characters inclusively: 7680 DER bytes, 10241-byte body,
10257-byte frame. Strict DER/base64 representation rejects trailing DER,
whitespace/noncanonical padding and malformed data before borrowing a generation.
This intentionally tightens malformed-input acceptance, not authentication.
Successful body is `[count,reserved=0,{type=UID,nameNUL}...]` using little-endian
uint32 words, **without alignment padding** between entries. Single success has
count one; covered absence is `[0,0]` under a successful header. Selected-domain
ambiguity uses empty-body wire `EEXIST=17`. Original idmap APIs normalize that
and most other server errors to public `ENOENT`; only retryable `EAGAIN`
survives. Local overlength/invalid arguments produce `EINVAL` before connecting.
Wire/error/provider evidence is therefore checked independently of public errno.

The four original idmap APIs are `sss_nss_getnamebycert`,
`sss_nss_getlistbycert` and their `_timeout` variants (milliseconds). Outputs
are caller-initialized; free a single name, each list name, the list and the
separate type array with `free`. An internal `sss_nss_free_list` is not a
public exported ABI. Native enum/type words remain four bytes on ELF32.
Qualification does not feed hazardous malformed-success bodies into old
original parsers with incomplete count/string validation.

**Qualification:** compact [source receipts](pkg/protocol/testdata/query_profiles/sssd_certificate_sources.json)
and [released-client receipts](pkg/protocol/testdata/query_profiles/sssd_certificate_clients.json)
freeze the original four APIs, layouts, domain traversal and native modules.
All eight inherited idmap tuples, including Ubuntu 22.04, pass normal and
nested-race responder matrices. The inherited Debian i386 tuple remains
explicitly mixed ELF32 NSS/ELF64 idmap; a **separate genuine released ELF32
idmap qualifier** also passes and is never substituted for that original tuple.
Each of nine qualifiers captures 108 complete request/reply exchanges per mode.
Original public headers/function-pointer assertions, allocator ownership,
real root/unprivileged peers, concurrent clients, exact inclusive length,
first-domain/cross-domain/ambiguity behavior, no-match/error normalization and
disabled/failure recovery are measured, not inferred from a Go-only client.

Re-run with restored artifacts:

```sh
ADBIND_SSSD_CERTIFICATE_INVENTORY=/absolute/path/qualification-inventory.json \
  go test ./pkg/sssdquery \
  -run '^(TestSSSDCertificate(ClientReceipt|SourceReceipt)|TestStockSSSDCertificateMatrix)$' \
  -count=1 -timeout=20m
```

Add `ADBIND_SSSD_CERTIFICATE_RACE=1` and outer `go test -race` for independently
verified nested responder race instrumentation. Protected TLS/GSS-sealed
synthetic LDAP tests cross 130 entries/four pages without identity-cache writes.
Real runtime tests prove public NSS results, exact status/capabilities and
cross-endpoint shared-byte exclusion; defaults reject before provider borrowing.
Exact DER/encoded/owner/count/byte bounds, wrong storage despite the same
syntax OID, inherited computer class, corrupt unselected records, late fences,
whole-source revision retry and configured-domain priority have regressions.
Live AD ACL completeness, installed host clients, upstream provider/cache
outage fallback, other server ABIs and authentication remain unqualified.

Repeated focused/shared-owner shuffled races pass, as do 1363512 DER/request
fuzz executions. Final statement coverage is 95.9% `certmapping`, 87.2%
`identityquery` and 87.9% `sssdquery`. Existing eight-profile NSS/native/autofs/
SSH/sudo/InfoPipe matrices and all seven genuine subID client/plugin pairs pass.
Re-evaluation consolidated certificate and subID daemon assertions into the
existing public-NSS fixture after an initial whole-package deadline, preserving
both families' disabled isolation, exact replies and additive shared admission
without another daemon startup. The final unchanged `make check` passes
format/tidy/pinned Staticcheck, resources/build, maintained short tests/vet,
both fixed-seed count-two and random count-three race gates at existing
timeouts (random daemon 112.930s; automount 230.282s).
Windows amd64/Linux arm64 command/owner builds are compilation evidence only.
LQ06.8 is DONE offline/synthetically; the following section records LQ06.9 and
the bounded Level B phase exit.

### 7.16 LQ06.9 explicit WINS and NetBIOS queries

**Objective and authority.** Serve native `WINS_BYNAME`/`WINS_BYIP` from a real,
explicitly configured NetBIOS network provider, never from DNS cache or an
invented AD identity. The user-approved policy is default-off, single-server
unicast forward queries with explicitly CIDR-authorized direct reverse targets;
no broadcast/DNS fallback. `pkg/wins` owns immutable configuration, packet
validation and connected UDP lifetime. `pkg/winbindquery` owns the native
projection and typed-error translation; the existing endpoint owner retains
admission, socket ownership, request cancellation, metrics and shutdown.

`identity_queries.wins` contains `enabled`, one literal IPv4 `server:port` and
1-16 unique canonical IPv4 `allowed_reverse_networks`. Complete source fields
validate even when disabled; no source fields are required for empty disabled
policy. Source/authority/endpoint changes are restart-only, and snapshots detach
the target slice. Only explicit native winbind endpoints advertise/serve these
commands; legacy, NSS, automount and machine-directory readers are not activated.
Nonsecret plan/status expose `query_wins`, endpoint `wins` and capabilities.
Unlike identity commands, these independent network reads never borrow an AD
generation: unavailable AD must not break WINS or become ready because of WINS.

**Source contract.** Forward queries encode a 1-15-byte printable ASCII base
name, uppercased/space-padded, suffix `0x20`, NB type `0x20`, class IN and recursive
flag. Outer whitespace and literal wildcard `*` are rejected; there is no
OEM/Unicode conversion, implicit truncation, scope or suffix override. Punctuation
including `#xx` remains literal. Queries use only the configured server, preserve
packet address order, remove zeros/duplicates and accept at most 16 distinct
unicast IPv4 addresses. No local-interface proximity sort is attempted.

Reverse input is numeric unicast IPv4, checked against the configured prefixes
before networking. The destination is **that target at UDP/137**, not the forward
WINS server. Requests use a wildcard `*`/suffix `0x00`, NBSTAT type `0x21`,
class IN, without recursion or broadcast. At most 64 complete 18-byte name
records are accepted; retain nongroup suffix-`0x20` names with source spelling,
order and duplicates. Complete nonempty tables require only `1+18*N` bytes,
as the original WINS_BYIP path does not read statistics. Zero through 46
additional statistics bytes are bounded but not interpreted; larger tails and
zero-entry/partial tables fail. No selected names is a valid success.

One connected `udp4` exchange uses a cryptographic random transaction ID and a
hard two-second deadline clipped to caller lifetime; cancellation closes the
socket. Replies are limited to 8192 bytes and must match transaction, question
when echoed, answer name/type/class and exact physical message length.
Truncation, reserved flags, unexpected sections/counts, malformed compression,
record bounds and invalid selected values fail closed. Negative name responses
require authoritative name-error status; refusal, other source failures,
malformation, capacity and context errors do not become absence.
There is no retransmit, failover, discovery, DNS/PTR/LMHOSTS substitution or
cache. IPv6, unspecified, multicast and limited-broadcast addresses are refused;
operators own routing and must not configure directed-broadcast destinations.
CIDRs are explicit authority, not inferred subnet topology; `/0` is permitted
only as deliberately broad operator policy.

**Native contract.** The eight frozen tuples retain interface 31/32/33 command
numbers and their 2128/2136-byte requests. Success is a 4008-byte response,
result `OK=2`, text in the 256-byte `winsresp` field at offset 8, **no extra
payload**. Complete text is at most 255 bytes plus NUL:

```text
forward: IP[ SPACE IP ...]\tInputName\n
reverse: input-IP\tNAME[ SPACE NAME ...]\n
reverse with no selected names: input-IP\n
```

Request spelling is echoed forward. Overflow is an ordinary failure, never
truncation or an unsafe old-daemon overflow oracle. Flags/domain/extra selectors
outside this contract are rejected before source access. A bounded native
connection retains its existing 2 MiB reservation (4 MiB with enumeration);
small packet/result scratch needs no additional directory census reservation.
Source operations remain inside shared cross-endpoint worker/byte admission.

All four original global/context `wbcResolveWinsByName`/`wbcResolveWinsByIP`
APIs return the entire string, allocate independently and require
`wbcFreeMemory`; stock `wbinfo -N/-I` adds its own LF. Original clients normalize
daemon `ERROR=0` to `WBC_ERR_DOMAIN_NOT_FOUND`, even for denied/unavailable/
malformed/too-large requests; broken local transport becomes
`WBC_ERR_WINBIND_NOT_AVAILABLE`. Internal typed errors and request metrics retain
the distinction. None of these unauthenticated name results establishes
identity, login eligibility, trust or certificate authority.

**Qualification and re-evaluation.** The source receipt
`pkg/protocol/testdata/query_profiles/winbind_wins_sources.json` pins six original
Samba commits; `winbind_wins_clients.json` records all eight exact frozen client
tuples and compact normal/nested-race receipts. All four public APIs, original
headers and allocator ownership, concurrency, disabled/no-AD behavior, recovery,
lossy public errors and inclusive 255-byte bounds in both directions pass.
The separately identified genuine ELF32 API caller loads ELF32 libwbclient;
the corresponding stock `wbinfo` is ELF64 and is not claimed as a 32-bit CLI.
Older unsafe reverse formatting is not an overflow oracle.

```sh
ADBIND_WINS_CLIENT_INVENTORY="$PWD/pkg/protocol/testdata/query_profiles/winbind_wins_clients.json" \
  go test ./pkg/winbindquery \
  -run '^(TestWINSOriginalClientReceipts|TestStockWINSClientMatrix)$' -count=1 -v
```

Add `ADBIND_WINS_CLIENT_RACE=1` and outer `-race` for verified nested responder
instrumentation. Original-client matrices use controlled typed resolvers;
separate real UDP tests prove exact wire questions, one exchange/no fallback,
source refusal/outage/malformed replies, wrong-peer rejection, caller deadlines
and cancellation. Actual daemon/native-to-UDP tests prove no-AD operation,
truthful capabilities/readiness and shared connection-budget rejection.
Re-evaluation repaired strict CIDR sequence validation and detached reverse
authority in configuration snapshots; repeated shuffled races and 989732
packet/native fuzz executions pass. The two native WINS projection/error
functions have 100% statement coverage; full owner coverage is 87.7% `wins`
and 82.2% `winbindquery`.

Final unchanged `make check` passes format/offline tidy/pinned Staticcheck,
resources/build, maintained short tests/vet, both fixed-seed count-two race
gates and random count-three races at existing timeouts (random daemon
113.592s; automount 228.866s). All six existing eight-profile client-family
matrices, seven genuine subID pairs and nine certificate qualifiers pass
again, as do all eight WINS clients normally and with verified nested races
after final production changes. Windows amd64/Linux arm64 command/owner
cross-builds pass as compilation evidence only.

LQ06.9 and the **selected, default-off Level B subset** are DONE
offline/synthetically. This does not qualify every upstream extension, live
WINS/AD, installed host clients, host integration, other server ABIs or
authentication. LQ07's other transports and LQ08's broader deployment
qualification remain open.

### 7.17 LQ07.1 NSCD deferred pending complete host NSS aggregation

**Status: DEFERRED by explicit user decision; no NSCD endpoint is implemented
or accepted by configuration.** Investigation established an important authority
difference: NSCD fronts the entire libc NSS stack, unlike an individual SSSD
or LDAP NSS module. A socket `found=0` reply is authoritative and prevents
normal local-file fallback. Mapping a complete AD-only miss to that reply can
therefore hide local accounts, groups or other host NSS records. Using
`found=-1` on every directory miss instead causes the original libc to disable
NSCD for that database in the process; it is not transparent aggregation.

The user rejected shipping directory-only authority or miss-triggered database
disablement and chose to defer until complete host NSS aggregation is designed.
Do not register a nominal codec, accept an enablement flag, claim compatibility
from isolated directory successes or install an NSS backend called `nscd`.
No host socket, NSS configuration or service was changed. The exploratory code
and original-source/client evidence are preserved outside the maintained tree,
not shipped as an incomplete provider.

Reopening requires an explicit complete host-provider model and NSS ordering/
collision/absence policy, recursion-free bootstrap, cache and invalidation
ownership, and local-account/rollback tests with original clients. Original
package build options are also part of each tuple: the frozen Leap 16 and
Fedora 44 libcs disable NSCD client support; no-contact NSS fallback is not
successful socket compatibility. Other libc/ABI profiles need their own proof.
LQ07.2 query-only nslcd proceeds independently; Level C remains incomplete.

### 7.18 LQ07.2 query-only nslcd

**Implementation:** separate default-off `kind: nslcd`, shared generation borrow,
public peer family, owned listener/admission/status, no legacy authentication
handler in query-only operation. `pkg/protocol/nslcd.go` freezes only the five
native nss-pam-ldapd vendor tuples: Ubuntu 22.04 `0.9.12-2`, Ubuntu 24.04
`0.9.12-4build1`, Debian 12 amd64/i386 `0.9.12-4`, Debian 13 `0.9.13-1`.
Rocky/Leap/Fedora modules and other server ABIs are unqualified; runtime is
Linux amd64 only. This is not PADL direct-LDAP libnss-ldap.

**Why this transport:** original libc's LDAP NSS backend allows local-file
fallback after complete directory absence, unlike NSCD's global authority.
No host aggregation, NSS recursion, provider registration, PAM configuration,
socket takeover or host credential mutation is introduced. The compiled client
socket path and NSS source name (`ldap`) require explicit operator coordination;
the synthetic harness uses private container mounts, never host NSS state.
LQ07.1 remains deferred and LQ07.3/LQ08 open.

**Frozen contract:** upstream nss-pam-ldapd 0.9.13 commit
`5f4aacc4a96b452c11e7a1a5625e86d29cb38b1e`; inspected query framing, NSS readers
and exports are byte-identical to 0.9.12. Request is big-endian 32-bit version 2,
action and typed arguments; strings have byte lengths and no NUL terminator.
There is one request per connection, no host-native structs, total-frame size
or generic errno reply. Response echoes version/action, then BEGIN-marked
records and END=2. Provider/permission/mapping/limit/unsupported failures close
without a successful header/END. Unknown/private actions are rejected after
only eight header bytes, before reading a possible secret body. Public
get*ent distinguishes truncated/error streams (`UNAVAIL`) from END (`NOTFOUND`);
ERANGE retries remain client-local.

**Selected operations:** passwd name/UID/all; group name/GID/member/all;
independently provisioned services name/number/all, hosts name/address/all,
IPv4 networks name/address/all; flattened netgroup byname. Complete source
validation and canonical/nested identity decisions are reused, not copied.
Group-by-member returns full group-shaped records with empty member arrays,
not raw GIDs. Shared validated POSIX primary plus supplementary memberships are
included; only the client knows its caller-supplied primary/skipgroup and array
capacity. Removing the directory primary server-side loses it when a caller
supplies another primary: original-client regression covers that distinction.
This deliberately reuses shared token/POSIX semantics, not a new memberUid LDAP
search. Host byname
has no address-family argument: all addresses belong in one record and libc
filters them, with IPv4-only host enumeration. Networks have one IPv4 address;
service wire port 443 is `00 00 01 bb`, whereas public libc ports use `htons`.
Netgroup has BEGIN/name, typed triples, inner END=3, then outer END=2; empty
strings are wildcard fields, not literal `-`/`*`.

CONFIG, shadow, every PAM/password/control operation, netgroup-all and
unmapped aliases/ethers/protocols/RPC stay unsupported, even for root. A public
socket policy is not authority to disclose protected source fields. New
optional flags do not activate SSH/sudo/subID/certificate or mount providers.

**Bounds and lifecycle:** global enumeration opt-in separately gates every
nslcd `*_ALL`; unlike SSSD per-database enumeration, enabling a source alone
does not enable its all-record stream. Complete inventories/checkpoints are
preflighted and detached leases released before publication; no resident-cache
scan, truncated success or partial stream followed by invented EOF. Shared
4096-record/512 KiB snapshot accounting, 1024-byte strings, 512 KiB record stream
plus 12 framing bytes. Reservation is 2 MiB baseline/4 MiB enumeration plus
2 MiB per selected netgroup/database (12 MiB all options), held through complete
write. One fixed framing deadline, request deadline through complete reply,
full-disconnect/parent cancellation and half-close-safe Unix monitoring.
Request metrics use the existing `nss` family; normal absence is not a serve
error. Capabilities/status/config planning report only selected operations.
Semantic absence is retained as a successful callback read so the generation
borrow still executes its final publication/cancellation fence; only that
successful borrow can publish END. A generation-borrow miss is unavailable,
not directory absence. This closes the negative-read race as well as the
positive-read case, without retaining a backend for network output.
An all-record operation has no point-lookup absence: a checkpoint disappearing
between snapshot creation and paging is unavailable, never successful EOF.

**Qualification:** all five actual vendor modules/public libc callers pass
fresh normal (30.113 s) and independently built/buildinfo-verified nested-race
(37.203 s) matrices, including `gcc -m32`/ELF32. All 17 actions, complete
enumeration/ERANGE, root/ordinary/concurrent callers, AF/port/network values,
empty/literal netgroups and positive-backend/negative-files fallback traps
are exercised. Zero-byte preflight failure controls cover source outage,
denial, corruption, capacity and final-borrow failure. Re-evaluation caught
directory-primary subtraction, unnecessary unrelated member resolution and
negative reads bypassing the final generation-borrow fence, plus late missing
enumeration checkpoints becoming EOF; all were reproduced and repaired.
Twenty original-client alternate-primary
regressions pass across the two modes. Final-borrow failure on 240 missing
requests and 40 late checkpoint disappearances emit zero bytes; 40 genuinely
complete empty ALL requests still produce exact header+END and files fallback.
The selected five source/package/module/
ABI pins and vendor patch receipts are frozen in `nslcd_sources.json` and
`nslcd_clients.json`, not an inferred eight-profile compatibility claim.
Repeated shuffled owner/runtime races and 1,282,645 final framing/semantic fuzz
executions pass; owner statement coverage is 90.8%. Windows amd64/Linux arm64
command builds are compile-only evidence. No live AD/host qualification.

**Exit gate:** the complete unchanged `make check` passes, including both
fixed-seed count-two races and random count-three races. The six existing
eight-profile query-family matrices, seven genuine subID pairs and nine
certificate qualifiers also pass.
Full-gate re-evaluation exposed two existing test-fixture defects, repaired
with explicit user approval: canceled client cleanup could precede a remote
DC consuming its queued Bind, making the upstream-work baseline premature;
and unreserved child endpoints could be reused while the synthetic KDC/LDAP
peer allocated ports, producing `EADDRINUSE`. The former has a deterministic
delayed-peer regression and waits for remote loser drain before counting;
the latter holds LDAP/observation reservations through peer construction and
releases them immediately before child launch. Both tests pass twenty shuffled
race repetitions. No production LDAP/cache behavior, thresholds, deadlines,
counts or gate selectors were relaxed.
The selected LQ07.2 subset is complete offline/synthetically; NSCD remains
explicitly deferred. Userdb is tracked separately in section 7.19;
Level C completion and LQ08 remain open.

### 7.19 LQ07.3 public systemd userdb

**Status: DONE for the selected offline/synthetic subset.**

**Objective and boundary:** expose existing directory POSIX identities through
an independently selected, default-off `kind: userdb` Varlink provider.
The owned `io.adbind.UserDatabase` service is not
`io.systemd.Multiplexer`/`io.systemd.NameServiceSwitch`, a host NSS implementation,
an authentication/password service or a mutation API. An optional bounded
`io.adbind.*` service must match the socket basename; operator-provisioned
parents and ordinary socket ownership/activation safeguards still apply.
Discovery registration, host namespace/range collision avoidance and live
integration remain operator responsibilities. No NSS/multiplexer recursion.

**Structure and decisions:** `pkg/protocol/userdb.go` owns exact profiles and
strict bounded NUL-delimited JSON framing; `pkg/userdbquery` owns public
projection, selectors, complete preflight, Varlink outcomes and lifecycle.
Configuration, the distinct public caller family, runtime dispatch and status
are wired explicitly. The source contract is pinned to systemd v258 commit
`781d9d0789379d1ea1f2ecefb804d41e9c8b6c38`; actual vendor-client/profile
receipts are separate from an inference based on that upstream version.
Literal `name@dns-domain` preserves existing canonical names and avoids
invented short-name aliases or a different matching policy through `realm`.
Name and numeric selectors intersect; a single matching but conflicting
selector is `ConflictingRecordFound`, not absence. Public-only records use
`incomplete: false`; no existing privileged record is being redacted.
Core `org.varlink.service` metadata and interface-description methods return
only the maintained userdb/core IDLs, with no backend borrow or administrative
interfaces. The provider basename is a service, not an interface.
Native-consumer reassessment caught successful decoding that silently changes
POSIX fields: omitted GECOS defaults to the username, colon-bearing GECOS is
silently mangled to spaces (commas remain unchanged), while empty/invalid
home/shell paths are ignored and replaced with defaults. Emit empty `realName`
explicitly and reject unrepresentable GECOS/home/shell before publication. Preserve
valid bare/relative shells and trailing slash values rather than imposing
stricter path policy.
Original worker probes also disambiguate nullable IDL selectors: numeric
`null` means omission only in the frozen Fedora 259 profile; older workers
reject it. All frozen profiles reject name `null`. Do not extrapolate those
semantics from the nullable IDL alone.

`identityquery.Memberships` derives user-only, group-only, exact-pair and all
relations from the same authoritative flattened group-record membership.
It neither guesses reverse membership from one user's token nor synthesizes
an edge solely from a POSIX primary GID. Explicitly listed primary members and
the existing directory nested/AD-primary membership policy remain intact.
User-only/all queries require complete group inventory and durable checkpoints;
group-selected queries use complete point group records. Detached enumeration
leases are closed before publication. The complete intermediate group census,
not only its eventual encoded stream, has a shared byte bound.

**Wire and outcomes:** user/group records and memberships have the
`io.systemd.UserDatabase` method/parameter names. Persistent connections retain
buffered sequential/pipelined frames. Multi-result calls require `more`;
intermediate replies use `continues: true`, and the final actual item omits it.
One-way calls never reply. Unfiltered enumeration is independently opt-in;
filtered membership queries do not require that flag.
The maintained errors distinguish absence (`NoRecordFound`), conflicting
selectors/mappings (`ConflictingRecordFound`), unavailable sources or invalid
projections (`ServiceNotAvailable`), wrong provider (`BadService`), unsupported
enumeration and standard invalid parameter/expected-more/method/interface
errors. Unsupported optional filters identify the exact rejected field so
original clients can retry without it. No source diagnostics appear on wire.

**Bounds and publication:** 8 KiB request including NUL, 1024-byte strings,
512 KiB complete reply, shared 4096-record/512 KiB inventories/membership pairs,
8 MiB connection reservation before framing through final output. JSON
escaping is accounted before materializing a large group response. Duplicate
fields, invalid UTF-8 and unpaired UTF-16 escapes cannot silently rename an
identity. Complete streams are preflighted; failure emits one terminal error,
never partial records or invented EOF. Negative reads still execute the final
generation-borrow fence. Framing idle and per-request-through-write deadlines,
full-peer/parent cancellation and half-close-safe monitoring are reused.
Capabilities/status identify the actual service and enabled operations;
ordinary absence is not an `nss` serve error.

**Frozen original clients:**

| Profile | systemd package |
| --- | --- |
| Ubuntu 24.04 amd64 | `255.4-1ubuntu8.17` |
| Debian 12 amd64/i386 | `252.39-1~deb12u2` |
| Debian 13 amd64 | `257.13-1~deb13u1` |
| Leap 16 amd64 | `257.13-160000.4.1` |
| Fedora 44 amd64 | `259.9-1.fc44` |

Six vendor tuples, including genuine ELF32, pass rebuilt normal and
independently verified nested-race matrices (18.11/24.54 seconds).
Each executes 979 original-client calls (643 `userdbctl`, 336 `varlinkctl`;
541 root, 438 ordinary), with 1072 requests/1219 replies. They check literal
namespace, selector intersection/null, membership/primary policy, exact
classic passwd/GECOS/path fidelity, opt-in streaming, errors/fallback isolation,
oneway, persistence and maintained core introspection/IDL validation.
Debian 252 supplies original `userdbctl` but no native `varlinkctl`;
its direct core controls are explicitly supplemental. Ubuntu 22.04/Rocky 9
disable userdb in their actual source builds and are not qualified tuples.
The frozen Ubuntu 255 client can exit zero on a streaming error; outcome/error
text is checked rather than mistaking that exit status for success.

Final framing/semantic fuzzing passes 65550 executions over thirty seconds
per target; new responder coverage is 88.9%. Ten shuffled owner/actual-runtime
races cover shared cross-family admission and real Unix disconnect, half-close,
deadline, cancellation and blocked-write behavior. Existing original-client
matrices pass for native NSS, SSSD NSS/autofs/SSH/sudo/InfoPipe, nslcd, seven
genuine subID pairs and nine certificate qualifiers. Windows amd64/Linux arm64
builds are compile-only evidence.

With explicit approval, full-gate fixture investigation also removed shared
loopback port-handoff races: Linux process fixtures use isolated `127/8`
addresses, retaining reservations through peer setup and releasing only at
child launch. Competing default-loopback owners are explicit negative controls;
no host network configuration is changed. Protected fixtures wait for both
directory authority and the actual LDAP listener, not authority alone.
Four independently owned subprocess suites run in parallel without changing
their assertions, repetitions or deadlines. Twenty shuffled fixture cohorts
pass (172.286 seconds); a full three-repetition daemon race cohort passes in
97.950 seconds in the final full gate against its unchanged 120-second limit.
Earlier real-timer and
protected automount-page failures did not reproduce in twenty repetitions;
failure snapshots/unwrapped causes now make recurrence diagnosable without
changing production behavior or relaxing their timing/data thresholds.

The complete unchanged `make check` passes after final reassessment repairs,
including pinned quality/build checks, short suites, vet, both fixed-seed
two-repetition races and random three-repetition races. These results close
only the selected LQ07.3 subset: no live AD, host discovery/NSS migration,
authentication or release certification is claimed. NSCD remains explicitly
deferred; Level C is incomplete and LQ08 remains open.

### 7.20 LQ08.1 offline capacity and reliability

**Objective and boundary:** reproducible synthetic capacity measurements and
cross-adapter overload/lifecycle assertions, not live AD, host NSS or release
certification. This closes the offline measurement unit, not all of LQ08.

**Structure and decisions:** `cmd/adbind/linux_query_capacity_test.go` drives
the actual Linux generation manager, shared admission owner and disposable Unix
endpoints for native winbind/SSSD NSS/nslcd/userdb. Its bounded wire drivers
validate exact canonical names, member counts, complete enumeration and source
generation, rather than using typed-service latency as transport evidence.
`linux_cache_capacity_test.go` separately runs the shipped daemon with existing
synthetic KDC/LDAP peers: warm reads make exactly zero upstream calls, cold
misses cycle sixteen bounded keys against four storage entries, and supported
negative-cache-policy reloads must expose the new source version after client
reconnection. OS/AD/client-cache coldness is not inferred from these cases.
Five extension owners provide 22 component cases: autofs/SSH/sudo public
handlers over memory connections, WINS public response projection, and
authenticated InfoPipe over a private D-Bus daemon. These are deliberately not
presented as five more full Unix/stock-client measurements.

**Reproduction:** on Linux with the existing fixture dependencies, run
`make query-bench QUERY_BENCH_OUTPUT=/absolute/path/query-bench.txt`.
No new dependency, protocol, production benchmark command or host modification
is required. The output records revision/worktree state, toolchain, OS/ABI,
kernel, CGO mode, CPU model, four logical Go CPUs (including the Go child
daemon), serialized package jobs, three 100ms repetitions and race-off mode.
There are **46 scenarios / 138 measurements**. Ordinary correctness tests also
run in the unchanged maintained gate; race timings are not mixed into throughput.
For selected reliability repetition:

```sh
env -u TMPDIR -u GOROOT GOTOOLCHAIN=go1.26.9 go test \
  -race -short -shuffle=on -count=10 -timeout=120s \
  ./cmd/adbind ./pkg/netutil \
  -run '^(TestLinuxQueryCapacity|TestQueryConnection)'
```

**Measured snapshot:** Linux amd64/v1, Go 1.26.9, kernel
`6.12.111+deb13-amd64`, QEMU Virtual CPU 2.5+, `-cpu=4`, synthetic source.
Ranges below are minimum..maximum **mean ms/op across three repetitions**,
not percentile ranges or hardware-independent SLAs.

| Actual runtime transport | Warm | Reconnect | Generation refresh | 256-member group | 128-user complete enumeration |
| --- | ---: | ---: | ---: | ---: | ---: |
| Native winbind | 0.066..0.068 | 0.326..0.336 | 33.82..37.23 | 2.42..2.45 | 2.33..3.03 |
| SSSD NSS | 0.054..0.071 | 0.179..0.215 | 34.62..36.16 | 2.16..2.41 | 1.66..2.23 |
| nslcd | 0.232..0.282 | 0.233..0.279 | 35.39..37.59 | 2.50..3.30 | 2.23..2.30 |
| userdb | 0.077..0.150 | 0.217..0.245 | 37.84..40.45 | 2.04..2.52 | 3.05..3.59 |

Warm means a reused published generation and, where supported, connection;
nslcd necessarily reconnects for every operation. Refresh includes actual
synthetic generation preparation/publication, not just a lookup afterward.
Four concurrent mixed-family clients measure 0.050..0.055 aggregate ms/op
(about 18,200..20,000 operations/second); this is not per-client latency.
Protected LDAP cache warm/miss/reload-plus-reconnect means are
0.265..0.301 / 0.777..1.060 / 112.72..117.75 ms/op respectively.
Representative near-limit component means are autofs 2.99..3.35 ms
(512-entry snapshot, 128 returned), SSH 0.844..1.312 ms (64 large structural
key blobs), sudo 0.371..0.501 ms (eight 16000-byte command values), InfoPipe
21.69..25.24 ms (896 member paths / 65477 accounted bytes), and WINS
0.0031..0.0036 ms (255-byte text). WINS's one-byte overflow must fail, not truncate.

Core output includes allocations, response bytes, backend calls and p50/p95/p99
power-of-two upper-nanosecond buckets; each bound is at most twice the actual
order statistic. Largest observed p99 buckets are 1.049 ms for warm/mixed,
1.049 ms for reconnect, 8.389 ms for group/enumeration and 67.109 ms for refresh.
Every 64 operations it samples whole-process RSS/heap/FDs/goroutines; output also
includes drained resources and whole-process workload-plus-drain CPU ns/op.
Sampled ranges were 83.2..91.5 MB RSS, 50.9..57.9 MB heap, 23..26 FDs and
12..16 goroutines, draining to 23 FDs / 12 goroutines. These include the Go
client, observer and cached shipped-daemon build bytes, are not adapter-exclusive
footprints or unsampled true peaks. Cache benchmark allocations belong to the
parent client/synthetic peer, not the child daemon; InfoPipe projection bytes
are not D-Bus wire bytes. Synthetic linear backend scans contribute to large
projection cost; source-call counts, not invented production LDAP scaling,
are reported.
Timings include instrumented Go client construction/validation, not stock-client
throughput. Enumeration response-byte accounting includes start/page/EOF/end
control replies as well as records.

**Assertions and reassessment:** separate tests isolate global connection,
worker and byte limits. Four families hold exactly four framing workers and
20 MiB; each additional family is rejected before provider work with zero
queue, then recovers. Blocked-source disconnect, request deadline, refresh
and shutdown cannot publish positives or turn unavailability into absence.
Repeated mixed lookup/group/enumeration returns descriptors/goroutines to its
baseline and releases all admission/snapshot leases. A separately validated
384-user, near-512-KiB non-reading userdb stream cannot starve the other three
families; disconnect, refresh-plus-disconnect and shutdown drain its owners.
Reply validation rejects duplicate/omitted names, partial group payloads and
unterminated oversized JSON without unbounded delimiter reads. Client timeout
is a test failure, not acceptable cancellation evidence.

Measurements exposed a real 50ms disconnect-monitor stop delay, particularly
visible on one-request nslcd connections. Linux monitoring now owns a bounded
nonblocking close-on-exec eventfd per Unix connection to wake poll on cancellation;
stop joins the callback/monitor before closing that descriptor, is idempotent,
and retains the original half-close semantics and bounded poll-error fallback.
The new twenty-stop regression fails against the old monitor at 898ms and
passes with wakeup. One extra descriptor per admitted Unix connection is an
explicit resource cost, not an unbounded background queue.

**Validation:** final ten shuffled capacity/monitor race cohorts pass
(daemon 69.225 seconds). The native winbind and SSSD NSS original-client
matrices pass; nslcd and userdb original-client matrices pass with independently
verified nested-race fixtures. Prior receipts are preserved separately.
Linux arm64 and Windows amd64 maintained commands cross-build. The complete
unchanged `make check` passes, including pinned quality/build checks, short
suites, vet, both fixed-seed count-two races and random count-three races.
The final daemon count-three cohort takes 113.396 seconds against its unchanged
120-second package deadline; automount takes 229.502 against 300 seconds.
No counts, seeds, selectors, assertions, limits or deadlines were relaxed.

LQ08.2's container subset is described below; booted-host qualification remains
open. LQ08.3's CI/release integration is described in section 7.22.
No NSCD, live directory, host cache, authentication or production-certification
claim is added; Level C remains incomplete.

### 7.21 LQ08.2 container deployment rehearsals

**Objective and boundary:** qualify discovery, NSS ordering, client cache
bypass, authorized pathname handoff, process restart and rollback in disposable
containers. This is the explicitly selected container subset, **not completion
of booted service-manager qualification**. No host NSS files/services, real AD,
PAM, foreign cache contents or privileged query interfaces are changed.

**Structure:** `cmd/adbind/linux_query_deployment_test.go` owns immutable-image
orchestration, artifact/ABI verification and receipt validation;
`linux_query_deployment_container_test.go` runs real Linux engines against
synthetic shared identity sources and stock SSSD's proxy-files provider.
`internal/querytest/testdata/nss_deployment_client.c` uses public vendor
`getpwnam_r`/`getgrnam_r`, including an ordinary-UID persistent client.
`query_deployment_images.json` pins eight original-client images. Restored
nslcd/userdb inventories must match their existing frozen client contracts.
Their extracted modules/tools and every listed userdb library are mounted
read-only and hash-checked. ELF32 callers are actually compiled with `-m32`.

**Isolation and ownership decisions:** all mutation requires the marked
container supervisor to be PID 1; candidate children require that supervisor
as parent. Docker uses no network, no host-writable mounts, no privileged mode,
no-new-privileges, 128 PIDs, 512 MiB and two CPUs. Capabilities are dropped,
then only SETUID/SETGID/CHOWN/KILL/DAC_OVERRIDE/FOWNER are enabled for original
SSSD's service-account files and bounded cross-UID child supervision.
Only the disposable root layer and private `/run`, `/tmp`, executable `/work`
tmpfs are writable. Owned containers and processes have bounded cleanup.
Missing dependencies, wrong hashes/ABIs, absent required cases, unexpected
cleanup or a promised race-mode mismatch fail qualification.

**Executed cases:**

- All eight frozen profiles: original SSSD's actual public NSS readiness;
  refusal to take over its live socket without changing that inode;
  original Alice mmap cache primed and proved by a **fresh** process returning
  the old record with zero candidate source calls after authorized listener
  relocation; a fresh bypass process reaches the candidate instead.
  A persistent process is also observed before/after setting bypass; receipts
  distinguish successful bypass from original-client restart requirements.
- All eight: SSSD NSS and native winbind public passwd/group projections,
  exact IDs/members, files-first collisions without source work, provider-first
  selection, deliberately broken `[NOTFOUND=return]` ordering, authoritative
  miss/fallback, source outage/recovery, configured continuation, fail-closed
  ordering, stopped-provider failure and engine restart/resource drainage.
- All eight: two separately spawned candidate processes reach a ready
  generation, serve actual source work, drain on SIGTERM and exit; the original
  socket disappears and public NSS cannot return stale success between them.
  A PID-bound readiness marker prevents socket existence being mistaken for
  generation readiness.
- Five obtained nslcd tuples repeat the public NSS routing/failure/lifecycle
  controls using their exact `libnss_ldap.so.2`. Three unprovisioned vendor
  tuples remain excluded.
- Six obtained systemd tuples use genuine `userdbctl` **without `--service`**
  to discover the owned provider, verify canonical user/group records and
  source work, observe no-provider/source-unavailable failure, and rediscover
  after restart. NSS, drop-ins and the multiplexer are disabled explicitly;
  this does not qualify `libnss_systemd` or a booted multiplexer.
- Original SSSD is restored and genuinely serves its original identity again.
  Container passwd/group/nsswitch bytes and permission bits are restored
  exactly, including an initially absent nsswitch file.

**Operational findings:** original SSSD may leave a stale socket after clean
exit; adbind deliberately refuses it. Authorized handoff parks only the
recorded original inode after stopping its owner, and rollback restores it
only when the candidate path is absent. The live-provider relocation is solely
a stale-cache negative control, never an operator migration recipe. Vendor
client images require the service account/directory provisioning normally
performed by package scripts; the rehearsal makes that explicit.
Local bootstrap accounts must stay resolvable until original SSSD's **public
query**, not just its socket, is ready.

Native winbind ERROR and frozen Rocky/Fedora SSSD unavailable responses can
appear as NSS NOTFOUND. `[UNAVAIL=return]` alone therefore cannot prevent a
local collision masking directory outage. The rehearsal asserts the frozen
mapping, demonstrates the unsafe fallback, and proves `[!SUCCESS=return]`
blocks it. This also blocks local fallback after authoritative absence;
operators must choose namespace/order policy, not infer backend health from
one successful `getent`.

**Evidence and reproduction:** `make query-deployment` emits eight receipts
with image/candidate/C-source/client hashes, extension hashes, caller ELF ABI,
actual toolchain/race mode, original SSSD version, persistent bypass outcome,
exact required checks and `BootedManager: false`. An aggregate is complete only
when every frozen profile passes; filtered/debug runs cannot qualify the matrix.
Normal and independently attested nested-race executions are separate evidence.
See the deployment guide for required restored inventories and safe handoff.

**Final validation:** the reproducible normal target passes in 20.310 seconds;
three independently attested nested-race cohorts pass in 64.691, 63.095 and
62.829 seconds. Every cohort persists eight complete profile receipts and 91
required check groups; all observed persistent-process bypasses reach the
candidate. No owned rehearsal containers remain. Linux arm64 daemon test
compilation and Windows amd64 maintained-command cross-builds pass.
The complete unchanged `make check` passes quality/resources/build/short tests,
vet, both fixed-seed count-two races and random count-three races. The final
daemon cohort takes 112.898 seconds against 120 seconds; automount takes
231.292 against 300 seconds. No assertions, seeds, counts or deadlines changed.

**Still open:** execution of the packaged units under a booted service manager,
actual dependency ordering/automatic failure restart, full host NSS aggregation,
NSCD and live AD/production migration. LQ08.3 integration is in section 7.22. Container
process lifecycle and static unit analysis are not substitutes for these gates.

### 7.22 LQ08.3 CI/release integration and correctness gates

**Objective:** preserve the exact offline support boundary through routine
quality checks, reproducible fixture CI and real release artifacts without
converting container evidence into host/live certification.

**Structure and decisions:**

- `release-package -query-support` projects frozen profile metadata, validates
  source SHA256 bindings and the runtime registries, and emits canonical
  `LINUX_QUERY_SUPPORT.json`. Eight core tuples, five nslcd modules and six
  userdb tools retain exact caller ABI/version/hash metadata. Limits come from
  maintained protocol constants. Absolute evidence paths, raw traces and
  extracted package trees are not published.
- The readonly `make query-support` gate, executable collection and complete
  delivery verification regenerate and compare the catalog. Invalid schemas,
  stale references, omitted/duplicate profiles, changed limits, unsupported
  platforms and booted/live overclaims fail. Exact operator whitelists ship
  this JSON and the query design document in all platform archives, covered by
  manifests/checksums and the existing complete-delivery provenance plan.
  Shipping an arm64 archive does not extend native query support.
- A manually dispatched workflow uses the `linux-query-fixtures` environment
  and dedicated Linux amd64 runner, readonly permissions, pinned actions,
  serialized/noncancelling execution and mandatory restored inventories.
  Administrators must configure actual reviewers/protected deployment refs;
  the repository cannot establish those external protections. No PR trigger,
  mutable-image pull, missing-fixture skip or continue-on-error is accepted.
- The job runs capacity separately, then one normal and three actual nested-
  race deployment matrices into a fresh private directory. Exact-script tests
  execute the YAML shell locally; mutation tests reject weaker workflow
  contracts. Ordinary unprivileged PR checks remain independent.
- Pinned golangci-lint v2.15.0 joins formatting, tidy, standalone Staticcheck,
  vet and unchanged tests/races for all maintained Linux/Windows source and
  tests. Ten explicit high-signal analyzers, explained local suppressions and
  no baseline/file exclusions implement the agreed scope. The broader default
  backlog and deliberate analyzer choices remain recorded in REFACTORING.md.

**Executed fixture evidence:** the exact workflow shell passes locally in
284.10 seconds, producing 138 benchmark samples (46 scenarios, count three).
Normal deployment takes 22.26 seconds; actual race matrices take 70.47, 62.89
and 62.88 seconds. Each persisted aggregate is complete with eight profiles,
91 required check groups, matching real race flags and `BootedManager: false`.
No owned containers remain. The deployment guide records exact reproduction.

**Release and quality verification:** a fresh tracked-source staging tree builds
all six real Go 1.26.9 executables and the complete Linux amd64/arm64 and Windows
amd64 delivery. Actual-artifact tests verify command/version/architecture,
reproducible archives, catalog/design payloads, missing/corrupt delivery refusal
and the exact publication shell. The Linux amd64 commands run `--version` and
the daemon validates the packaged example; other platforms are inspected/
cross-built, not claimed natively executed.
Selected Linux and Windows golangci-lint checks report zero issues.
The complete strengthened `make check` passes with unchanged fixed seeds,
count-two/count-three repetitions and deadlines: final daemon random races
114.724 seconds / 120 seconds, automount 230.515 / 300 seconds. Reachable
govulncheck finds no affected symbols or imported packages; one required-module
advisory is not reached by this code. This is not a general security audit.

**Boundaries:** this implements and locally qualifies CI/release integration,
not hosted workflow execution, external environment approval, artifact upload,
hosted OIDC issuance, release promotion, booted service management, live AD or
new server/client platform certification. NSCD remains deferred.

## 8. LLM-executable implementation roadmap

Execute one phase at a time. Before editing, read the listed owners and
prerequisite evidence. End every phase with production behavior tests, negative
controls, documentation and a detailed commit; do not mark subsequent phases
done because abstractions compile. Re-evaluate the exact exit criteria and fix
in-scope failures before committing. Use `LQ` IDs to avoid renumbering the
completed refactoring roadmap.

### LQ00: Freeze upstream/client/ABI profiles

**Status: DONE for the initial frozen tuples in [section 7.1](#71-frozen-lq00-evidence).**
Unsupported/vendor/optional tuples remain explicitly unqualified.

**Prerequisite:** none. **Touch:** protocol fixtures/tests and this spec only.

Build the source-derived command/layout/version/socket/error matrix for the
selected enterprise/LTS and current distro packages. Resolve every upstream
verification item in section 5; produce the C layout probes and synthetic
reference-daemon/client fixtures. Separate native compatibility from replay.
Identify cases impossible to distinguish on one pathname.

Start with actual packages on supported Ubuntu LTS, Debian stable/LTS,
RHEL-compatible enterprise and SUSE enterprise images, then add a current
Fedora-style rolling client baseline. Select named distro releases before
implementation; record installed package revisions rather than deriving them
from the distro name. Do not omit an older interface merely because its client
is still shipped in an otherwise supported LTS. Unsupported/EOL distributions
are classified explicitly, not silently treated as the nearest new profile.

**Exit:** each initial profile has exact request/reply byte layouts, enum values,
client call sequence and errno/NSS mapping with primary-source provenance;
unsupported combinations are explicitly rejected. No live AD or host takeover.

### LQ01: Extract the shared semantic query boundary

**Status: DONE; structure, policy and evidence in
[section 7.2](#72-implemented-lq01-boundary).**

**Prerequisite:** LQ00. **Touch:** handlers, Domain, strict mapping helpers;
create the small `identityquery` owner if extraction warrants it.

Characterize existing public queries first, then route existing winbind handlers
through typed context-aware operations. Preserve legacy replay tests behind
their explicit mode. Implement qualified-name selection, cross-domain numeric
uniqueness, complete membership outcomes and typed absence/failure semantics.
Harden metadata/SID helper paths before making them common authority; do not
delegate fresh error-loss behavior to adapters.
Keep the legacy authentication path separate and behavior-tested; this query
extraction must not accidentally remove existing configured PAM behavior or
enable it on new query-only endpoints.

**Exit:** old supported commands preserve intended semantics; new direct tests
cover every logical operation/outcome, mixed-domain collisions, cancellation and
cache corruption. No SSSD wire code or new listener is required in this phase.

### LQ02: Add explicit multi-endpoint lifecycle

**Status: DONE for the lifecycle boundary in [section 7.3](#73-implemented-lq02-lifecycle-boundary).**
New profile endpoints stay disabled until their codec phase.

**Prerequisite:** LQ01. **Touch:** config, Linux startup/server, systemd units,
limits/diagnostics and deployment docs.

Add the new endpoint schema with legacy translation and collision validation.
Implement owned safe bind/cleanup, peer metadata, named activation, aggregate
budgets, startup rollback and joined drain. Keep new endpoints disabled.
Do not reuse the historical takeover/permission-repair path for SSSD/other
sockets. Add non-mutating effective-plan output.

**Exit:** isolated multi-socket fixtures cover collisions, symlinks, active
foreign daemon refusal, permission failure, partial startup, descriptor
mismatch, replaced-inode cleanup, worker admission, shutdown and restart-only
configuration. Existing one-listener and Windows startup tests still pass.

### LQ03: Implement source-derived native winbind profiles

**Status: DONE; see [implemented contracts and qualification limits](#74-lq03-native-profile-implementation).**

**Prerequisite:** LQ00-LQ02. **Touch:** winbind codec/registry and adapter tests.

Add explicit interface/ABI codecs and command-to-query mapping. Serve public
version/info, passwd/group, supplementary groups, SID/name/typed-ID/batch mapping
and real domain/DC metadata according to their individual contracts.
Zero padding; isolate replay overrides/tails. Implement unsupported handling
for every remaining known command and safe failure for unknown commands.
Do not reinterpret machine-account authentication as metadata success.

Work in bounded commits: LQ03.1 profile registry/framing; LQ03.2 passwd/group/
initgroups; LQ03.3 SID/name/typed-ID/batch queries; LQ03.4 domain/DC discovery and
the complete unsupported-command table. Add one profile/ABI at a time to each
unit's independent-client matrix rather than implementing all layouts at once.

**Exit:** official NSS/libwbclient/`wbinfo` synthetic integration for every listed
profile; packet fragmentation/fuzz and malformed/ambiguous profile refusal;
no native credential or mutating command accepted through the public adapter.
A profile's status lists enumeration separately until LQ05 completes.

### LQ04: Implement SSSD NSS core and idmap queries

**Status: DONE; see [implemented contracts and qualification limits](#75-lq04-sssd-nssidmap-implementation).**

**Prerequisite:** LQ00-LQ02; may follow LQ03 to keep serial execution simple.
**Touch:** new SSSD codec/responder and query-boundary extension tests.

Implement version negotiation, framed requests, passwd/group name/ID lookup,
initgroups and identity idmap operations in the verified command table.
Implement allowlisted original-attribute/name parsing only with defined types,
domain semantics and privacy tests; reject unsupported flags/operations.
Do not serialize winbind structs into SSSD packets. Test socket-only clients
with the official fast-cache opt-out and stock clients in an isolated image.

Work units: LQ04.1 framing/version/error handling; LQ04.2 passwd/group/initgroups;
LQ04.3 typed SID/idmap and public original-attribute projections. Cache-control
extensions are enabled only after their separate peer-policy tests, not as a
side effect of registering an `_EX` opcode.

**Exit:** supported libnss_sss/libsss idmap entrypoints agree with the reference
client/server on success, absence, timeout, denied/unsupported and buffer retry.
No accidental dependency on SSSD sysdb/backend processes or mmap files.

### LQ05: Complete enumeration, membership and cache coherence

**Status: DONE (offline/synthetic); see [implemented contracts, re-evaluation and qualification limits](#76-lq05-enumeration-and-coherence-implementation).**

**Prerequisite:** LQ03 and LQ04. **Touch:** shared enumeration/snapshot leases,
Domain inventory completeness, adapters and cache invalidation.

Implement bounded per-session reset/page/end semantics using complete validated
snapshots, not sparse AD name lists or whichever objects remain cached.
Complete native batch SID/ID mappings and membership-specific primary/nested/
alias rules. Fence derived/negative results by source and generation; no new
per-protocol object database. Test expired/evicted/partial inventories.

**Exit:** concurrent official-client enumerations and tiny-buffer retries finish
without repeats/omissions or offset bleed; disabled/too-large/error is not EOF.
Refresh/delete/domain-collision races cannot produce wrong identities.
All cursors/bytes drain on reset/disconnect/retirement/timeout/shutdown.

### LQ06: Add optional query-only SSSD/NSS extensions

**Prerequisite:** LQ05. **Touch:** optional schema/provider owners and only the
specific extension responder being implemented.

**Status:** caller authorization prerequisite implemented in
[section 7.7](#77-lq06-caller-authorization-prerequisite); netgroups implemented
in [section 7.8](#78-lq061-netgroup-implementation); NSS databases implemented in
[section 7.9](#79-lq062-services-hosts-and-networks). LQ06.1 and LQ06.2 are DONE
offline/synthetically; LQ06.3 is also DONE offline/synthetically
(see [section 7.10](#710-lq063-read-only-sssd-automount-queries)).
LQ06.4 is also DONE offline/synthetically
(see [section 7.11](#711-lq064-sssd-ssh-public-key-queries)).
LQ06.5 is also DONE offline/synthetically
(see [section 7.12](#712-lq065-read-only-sssd-sudo-rule-queries)).
LQ06.6 is also DONE offline/synthetically
(see [section 7.13](#713-lq066-selected-read-only-sssd-infopipe)).
LQ06.7 and LQ06.8 are DONE offline/synthetically
(see [section 7.14](#714-lq067-provisioned-subordinate-id-ranges) and
[section 7.15](#715-lq068-exact-certificate-to-user-associations)).
LQ06.9 is DONE offline/synthetically
(see [section 7.16](#716-lq069-explicit-wins-and-netbios-queries)).
The selected Level B phase exit is met within the recorded synthetic scope.

Netgroups, services, host/network, automount, SSH, sudo, selected core InfoPipe,
subordinate UID/GID ranges and exact certificate associations are implemented
as described above. Optional winbind WINS/name-service queries use an explicit
real network provider with restricted reverse targets and no DNS/broadcast fallback.
Use subcommits per family.
Each declares source schema, search base, projection, case/nesting rules,
security boundary, complete snapshot/negative semantics and capacity policy.
No provider configured means explicitly unsupported, not invented entries.

Execute these as separate bounded work units, not one broad responder rewrite:

| Unit | Deliverable | Required negative controls |
|---|---|---|
| LQ06.1 **DONE (offline/synthetic)** | Netgroup triples/nesting and actual client-local stateful iteration | Cycles, missing referenced groups, empty versus wildcard fields, duplicate triples, nesting/byte limits |
| LQ06.2 **DONE (offline/synthetic)** | NSS services/hosts/networks for client-supported commands | Name/address/family/protocol distinctions, aliases, IPv4/IPv6 lengths, authoritative absence versus resolver outage |
| LQ06.3 **DONE (offline/synthetic)** | SSSD automount map/key lookups and iteration | Missing map/key, complete snapshot, invalid mount text, stale generation; zero host mount/unit mutation |
| LQ06.4 **DONE (offline/synthetic)** | SSSD SSH public-key query | Invalid/multivalued keys, qualifier routing, public projection, denied source; never read or return private keys |
| LQ06.5 **DONE (offline/synthetic)** | Read-only SSSD sudo rule queries | Invoking-user/UID contract, wildcard/netgroup/time semantics, per-peer access, stale/partial/outage failures; no fabricated allow/deny decision |
| LQ06.6 **DONE (offline/synthetic)** | Explicitly selected core read-only InfoPipe methods/properties; no list/filter methods | D-Bus policy/peer checks, unknown object/property/method, denied fields, resource limits; no backend/control method passthrough |
| LQ06.7 **DONE (offline/synthetic)** | SSSD subordinate UID/GID range query | Explicit provisioned ranges, overlap/overflow, wrong domain/type, absence versus source failure; no allocation or host subuid/subgid file mutation |
| LQ06.8 **DONE (offline/synthetic)** | SSSD certificate-to-name/list query | Qualified identity matching, exact provider mapping policy, malformed/ambiguous certificate, no-match versus failure; no certificate-authentication success claim |
| LQ06.9 **DONE (offline/synthetic)** | Optional winbind WINS/name-service queries | Verified NetBIOS name/type/address semantics and real configured provider; DNS cache success is not a WINS answer |

LQ06.2 may be split further by NSS database. Do not enable a family before its
upstream client/source profile and actual directory schema are recorded.

**Exit:** a per-family reference-client matrix and denial/outage/corruption/
large-result tests. Automount lookup does not publish mounts; sudo/SSH do not
inherit broad machine-credential LDAP read permission as public data policy.
Families awaiting schema/authorization decisions stay disabled and unqualified;
Level B cannot be declared complete while any required family remains deferred.

### LQ07: Add other Linux identity transport adapters

**Status:** LQ07.1 NSCD is explicitly deferred pending complete host NSS
aggregation (see [section 7.17](#717-lq071-nscd-deferred-pending-complete-host-nss-aggregation)).
LQ07.2 nslcd's selected query-only subset is implemented independently (see
[section 7.18](#718-lq072-query-only-nslcd)); LQ07.3 userdb's selected public
subset is complete offline/synthetically (see
[section 7.19](#719-lq073-public-systemd-userdb)).

**Prerequisite:** LQ05 and a separately frozen source profile for each adapter.
**Touch:** optional NSCD, nslcd and userdb codecs/listeners, shared query reuse.

Implement socket-only NSCD without its shared-memory/admin API, query-only
nslcd NSS operations without PAM/shadow secrets, and userdb Varlink user/group/
membership queries with correct streaming/error semantics. Keep each a
separate opt-in endpoint. Do not implement a glibc NSS module in Go or assume
musl loads glibc modules. Expose configured provider coverage honestly.

Execute LQ07.1 NSCD, LQ07.2 nslcd and LQ07.3 userdb independently; each needs its
own framing, fallback, peer-policy and official-client fixtures. Shared
identity behavior is reused, not copied into these three adapters.

**Exit:** real respective clients work against disposable socket paths/hosts,
do not recurse through the host's NSS, and share identical identity decisions.
Unsupported shared-memory, privileged/admin or extended methods fail according
to that client's verified fallback behavior. Level C remains partial until all
selected transport profiles are qualified.

### LQ08: Qualify deployment, capacity and release integration

**Prerequisite:** LQ05 for Level A; LQ06/LQ07 for their respective claims.
**Touch:** tests, CI, configuration/operator docs and the maintained capability
matrix; release packaging only if a required operator artifact changes.

Run the unchanged maintained gate plus isolated distro/libc/ABI reference-client
jobs, warm/cold/refresh/large-group/enumeration measurements and repeated
multi-endpoint lifecycle tests. Rehearse authorized socket migration/rollback,
client-cache bypass, service ordering and restart, with the original provider
recoverable. Package updated operator docs with the existing exact artifact
validation contract. Record real evidence, not planned CI configuration as pass.

**Exit:** publish supported tuples and limits, reproducible sanitized fixtures,
global/per-adapter capacity measurements, no silent NSS fallback hiding errors,
and explicit remaining authentication/live/platform boundaries.
No blanket "drop-in SSSD/winbind replacement" or production-certification claim.

Execute LQ08 as bounded units: **LQ08.1 offline capacity/reliability is
implemented** (section 7.20); **LQ08.2 container deployment rehearsals are
implemented** (section 7.21), with booted service-manager/full-host qualification
explicitly incomplete; **LQ08.3 CI/release integration is implemented and
locally qualified** (section 7.22), with hosted execution/promotion unclaimed.
Neither capacity fixtures nor container lifecycle substitute for booted-host
or release exit criteria.

## 9. Source evidence and remaining qualification work

Source inspection establishes the design inputs, **not** binary conformance or
a successful host integration. Freeze package revisions/patches again at
implementation time. Release-header links in section 5.1 use exact commits;
they deliberately correct the existing local broad Samba version comment.
Additional Samba framing/path/client-trust definitions can be inspected at the
[pinned source tree](https://github.com/samba-team/samba/tree/21f8b3398bb8ec50109452ea7c8c1b15f98197cd/nsswitch):
`winbind_struct_protocol.h`, `winbind_client.h`, `wb_common.c` and the NSS/
libwbclient call sites. Public versus privileged connection behavior must be
traced separately for each qualified client build.

SSSD source baseline: commit
`3dbcfe3458798e056e22b74a63562c288e7de0eb`, inspected 2026-10-15:

- [Command/header definitions](https://github.com/SSSD/sssd/blob/3dbcfe3458798e056e22b74a63562c288e7de0eb/src/sss_client/sss_cli.h):
  active and disabled commands, responder versions, header size.
- [Common client framing/version/socket paths](https://github.com/SSSD/sssd/blob/3dbcfe3458798e056e22b74a63562c288e7de0eb/src/sss_client/common.c)
  and [common responder commands](https://github.com/SSSD/sssd/blob/3dbcfe3458798e056e22b74a63562c288e7de0eb/src/responder/common/responder_cmd.c):
  length/status words, version exchange and dispatch.
- [Passwd client](https://github.com/SSSD/sssd/blob/3dbcfe3458798e056e22b74a63562c288e7de0eb/src/sss_client/nss_passwd.c)
  and [group/initgroups client](https://github.com/SSSD/sssd/blob/3dbcfe3458798e056e22b74a63562c288e7de0eb/src/sss_client/nss_group.c):
  body decoding, count/absence semantics, buffer retries and socket fallback.
- [Memory-cache client](https://github.com/SSSD/sssd/blob/3dbcfe3458798e056e22b74a63562c288e7de0eb/src/sss_client/nss_mc_common.c):
  separate mmap validation/lifetime/bypass behavior.
- [NSS protocol parsing](https://github.com/SSSD/sssd/blob/3dbcfe3458798e056e22b74a63562c288e7de0eb/src/responder/nss/nss_protocol.c),
  [NSS command evaluation](https://github.com/SSSD/sssd/blob/3dbcfe3458798e056e22b74a63562c288e7de0eb/src/responder/nss/nss_cmd.c)
  and [public idmap/helper API](https://github.com/SSSD/sssd/blob/3dbcfe3458798e056e22b74a63562c288e7de0eb/src/sss_client/idmap/sss_nss_idmap.h):
  typed mapping, original-attribute queries and extension flags.

Additional primary references, with exact implementation profiles to be pinned
before their optional phases:

- [SSSD IPC overview](https://sssd.io/contrib/ipc.html) and
  [mmap design](https://sssd.io/contrib/mmap_cache.html); explanatory documents
  are not substitutes for the pinned client/server implementations.
- [glibc NSCD client definitions](https://sourceware.org/git/?p=glibc.git;a=blob;f=nscd/nscd-client.h;hb=HEAD):
  request version/types and per-database reply shapes.
- [nslcd protocol definitions](https://github.com/arthurdejong/nss-pam-ldapd/blob/master/nslcd.h):
  version/actions, typed primitives, byte order and end markers.
- [systemd user/group API](https://systemd.io/USER_GROUP_API/) and
  [JSON user records](https://systemd.io/USER_RECORD/):
  provider sockets, namespace collision responsibilities and public projections.
- [musl compatibility overview](https://www.musl-libc.org/faq.html):
  libc compatibility is a separate qualification axis, not an inference from
  statically building adbind.

**Still required before enabling new profiles:** compiled ABI offset probes;
exact distro socket prefixes/ownership and client entrypoint checks;
per-release SSSD extension/build availability; cache-flag peer authorization;
all optional provider schemas/ACLs; NSCD shared-cache fallback; nslcd full
query layouts; InfoPipe introspection and userdb IDL/error fixtures.
These are assigned phase exit work, not assumed completed evidence.
