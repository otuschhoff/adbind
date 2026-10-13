# Automount sync design

Status: AM00 policy/planning, AM01 schema/snapshot reader, AM02 Sun semantic
compiler, AM03 unit renderer/read-only collision inspection and AM04 durable
ownership/publication and AM05 systemd lifecycle libraries implemented;
AM06-AM07 remain unimplemented.
Enabled runtime remains explicitly gated.
Enabled configuration can be validated offline, but runtime activation is
explicitly gated until worker integration is implemented.
No directory reads or publication run automatically yet.

## 1. Objective and decisions

Add an independently enabled Linux feature that reads automount maps beneath a
configured Active Directory OU, compiles their mount information into native
systemd `.mount` / `.automount` pairs, and reconciles the owned configuration.
Systemd, not adbind, mounts on access, handles mount jobs, expires idle mounts,
and unmounts during shutdown.

The operator selects one automount hierarchy per host configuration. Different
hosts can select different OUs containing identically named maps, without
cross-hierarchy discovery or fallback.

Decisions confirmed for this design:

- Disabled by default; existing Linux and Windows behavior remains unchanged.
- Enabling sync requires adbind to run as root. No privileged helper, broad
  polkit grant, or automatic privilege escalation is introduced.
- Version 1 supports explicit, statically representable Sun-format entries.
  Unsupported autofs constructs are rejected, never approximated silently.
- Read all map objects in the selected subtree, but generate units only for
  maps referenced by its selected master map. An unreferenced map has no
  implicit mount root and must not be assigned one from its name.

Additional implementation contracts:

- Publication is deterministic and idempotent. An unchanged desired state
  causes zero unit writes, zero enablement changes, and zero daemon-reloads.
- A failed, incomplete, ambiguous, or unsupported directory snapshot never
  deletes working configuration.
- Directory changes do not forcibly disrupt active mounts. Changes requiring
  replacement/removal of an active pair remain pending until it is inactive.
- Generated units persist through daemon restarts and host reboots. Stopping
  adbind is not a request to stop mounts.

### Non-goals

No autofs daemon, kernel autofs request handler, executable map evaluation,
per-user lookup service, AD schema installation, directory writes, fstab
rewriting, mount-helper implementation, or filesystem credential provisioning.
No wildcard expansion by enumerating AD users or server exports. No automatic
remount/restart of an active filesystem to apply changed options.

## 2. Existing code and integration boundaries

Relevant existing surfaces:

| Surface | Existing responsibility | Required extension |
|---|---|---|
| [pkg/config](pkg/config) | YAML validation, effective Linux settings, snapshots, reload compatibility | Optional automount policy; strict validation and restart classification |
| [cmd/adbind/main.go](cmd/adbind/main.go) | Legacy/shared Linux runtime selection and offline `--check-config` | Select shared runtime when sync is enabled; include non-secret effective policy |
| [cmd/adbind/linux_runtime.go](cmd/adbind/linux_runtime.go) | Shared Linux engine, status, ownership and bounded shutdown | Supervise one sync worker, independently of winbind and LDAP proxy listeners |
| [cmd/adbind/reconfigure.go](cmd/adbind/reconfigure.go), [pkg/reconfigure](pkg/reconfigure) | Protected credential/domain generations | Borrow current machine LDAP generation; cancel obsolete snapshot work |
| [pkg/ldapclient/proxy_read.go](pkg/ldapclient/proxy_read.go), [pkg/ldaptransport](pkg/ldaptransport), [pkg/ldaputil](pkg/ldaputil) | Protected, bounded machine-directory operations | Reuse transport/authentication and cancellation, not a new LDAP login stack |
| [pkg/hostconfig](pkg/hostconfig) | Owned-file journals, conflict detection and restoration | Reuse patterns or narrowly extract suitable primitives |
| [pkg/stats](pkg/stats), [pkg/logging](pkg/logging) | Operational observations | Bounded sync health, errors and counters |
| [cmd/adctl](cmd/adctl) | Administrative operations | Explicit offline planning and owned-unit cleanup |
| [deploy/adbind.service](deploy/adbind.service), [deploy/adbind-shared.service](deploy/adbind-shared.service) | Root legacy and unprivileged shared service examples | Document explicit root-only automount deployment and writable paths |
| [internal/releasepkg](internal/releasepkg) | Allowlisted release contents | Include approved public documentation/deployment examples |

Do not treat `hostconfig.Manager` as directly reusable without changes: its
current journal is bounded to eight files and its open/close lifecycle restores
host configuration. Thousands of persistent units require different ownership
semantics. Do not relax those existing safeguards globally.

The current `ProxyReadContext` requires an initialized protected machine
session. Sync must be usable with the LDAP proxy listener disabled: factor or
adapt the shared machine-read boundary rather than enabling a listener as an
implementation shortcut. Do not route snapshots through identity/query caches
whose paging, authorization, or stale-data behavior differs from this contract.

## 3. Configuration and activation

YAML accepted for policy/planning since AM00 (enabled runtime is still gated):

```yaml
automount_sync:
  enabled: true
  base_dn: OU=Linux,OU=Automount,DC=example,DC=com
  schema: rfc2307bis
  master_map: auto.master
  refresh_interval: 5m
  idle_timeout: 5m
  mount_timeout: 90s
  allowed_mount_roots:
    - /home
    - /srv
    - /mnt
  allowed_fstypes:
    - nfs
    - nfs4
    - cifs
```

| Field | Contract |
|---|---|
| `enabled` | Default `false`. Omission and an otherwise empty disabled block do not select the shared engine or cause side effects. |
| `base_dn` | Required when enabled; an explicit parsed LDAP DN identifying the selected OU, at most 4096 bytes. No default to the domain root, discovery of similarly named OUs, or fallback to another hierarchy. |
| `schema` | `rfc2307bis` (default), `nis`, or `sun`. Exactly one explicit profile; no per-entry guessing. |
| `master_map` | Default `auto.master`; a nonempty name of at most 255 bytes, resolved uniquely inside this subtree using the profile's map-name attribute. |
| `refresh_interval` | Default `5m`, accepted range `30s` through `24h`; bounded jitter of at most 10%. |
| `idle_timeout` | Default `5m`; `0` disables idle expiration; otherwise `1s` through `24h`. Per-master-map `--timeout` overrides it. |
| `mount_timeout` | Default `90s`; `1s` through `1h`; bounds systemd mount/unmount helper jobs, not filesystem I/O or LDAP queries. |
| `allowed_mount_roots` | Required when enabled; 1-64 unique canonical absolute paths of at most 4096 bytes each. Targets must be strict descendants, not the roots themselves. `/` is forbidden. |
| `allowed_fstypes` | Default `nfs,nfs4,cifs`; nonempty subset of the implemented types in section 5. No arbitrary helper names. |

Unknown fields, invalid durations, malformed DNs, unsupported schemas and
invalid root/type lists are configuration errors, including when supplied in
a disabled block. Required enabled-only fields may be omitted while disabled.
Automount configuration is Linux-only; an enabled policy on Windows or a
non-systemd platform is an explicit error.

All automount policy changes require restart in version 1, including enabling,
disabling and switching the OU. SIGHUP must reject them without changing the
running policy. Existing supported credential/trust reloads still work and
trigger a fresh sync using the new protected generation.

AM00 keeps omitted/disabled policies out of effective Linux JSON to preserve
the existing output shape; enabled plans include all effective policy fields
and root/systemd requirements. YAML duration strings use Go duration syntax;
bare `0` is also accepted for idle timeout. JSON durations use nanoseconds,
consistent with existing effective settings. Automount policy calculation
and offline planning do not touch LDAP, credentials, systemd or unit/state
directories.

`--check-config` stays credential-free and side-effect-free: print effective
policy and requirements, but do not access LDAP, systemd, unit directories,
keytabs, or require UID 0. Actual startup validates effective UID 0, root-owned
configuration/state, system-manager D-Bus access, the required systemd
capabilities and write access before starting the worker. Missing local
prerequisites fail enabled startup; a directory outage produces degraded
automount health rather than disabling otherwise working identity services.

### Disabling versus removing

Setting `enabled: false` stops reconciliation on the next restart. It does
**not** delete, disable, or stop previously generated units. Their persistent
boot enablement continues. This is a deliberate non-destructive distinction,
not a claim that disabling sync disables mounts.

Explicit cleanup is a separate root administrative operation (section 8).
It must be run before changing service identity back to an unprivileged user.

## 4. Directory model and standards

### 4.1 Schema profiles

LDAP object schema and map-value grammar are separate concerns. RFC 2307
defines generic NIS map objects; the commonly named RFC 2307bis automount
schema comes from an Internet-Draft/schema convention, not a final automount
RFC. Sun-style deployments use different naming attributes. Documentation must
not call all three layouts identical or claim unrestricted autofs compatibility.

| Profile | Map class / name | Entry class / key | Value |
|---|---|---|---|
| `rfc2307bis` | `automountMap` / `automountMapName` | `automount` / `automountKey` | `automountInformation` |
| `nis` | `nisMap` / `nisMapName` | `nisObject` / `cn` | `nisMapEntry`; entry `nisMapName` must identify its containing map |
| `sun` | `automountMap` / `ou` | `automount` / `cn` | `automountInformation` |

Version 1 requires entries to be immediate children of their map object.
Map objects may be at any depth below the configured OU. Flat NIS membership
layouts and custom AD schema aliases are rejected explicitly, not interpreted
as empty maps. AD must already have the selected schema and data provisioned.

Rules:

- Match LDAP attribute descriptions and object classes case-insensitively.
  Preserve the case and bytes of map names, keys, source paths and options.
  Do not lowercase Linux paths because AD DN matching is case-insensitive.
- Use all attribute values to validate cardinality; do not select an arbitrary
  first value. Each required semantic field must have one unambiguous value.
  Reject multiple values even if a legacy schema permits them.
- Read attributes, not a `CN=`/`OU=` substring extracted from the DN. Parse DNs
  with the LDAP library, including escaped commas, plus signs and multivalued
  RDNs. Compare ancestry by RDNs, not string suffixes.
- Map names must be unique in the selected subtree; duplicate keys are errors
  within a map. Multiple distinct master objects with key `/-` are allowed,
  since multiple direct maps are valid; their resulting paths must be unique.
  LDAP result order never establishes first-match precedence.
- Reject orphan entries, entries matching an incompatible profile, mixed
  semantic object classes, nested map membership and unresolved references.
  Unrelated non-automount objects in the OU are ignored.
- Normal LDAP responses are already decoded attribute values: do not apply
  LDIF base64 decoding or LDIF folding rules a second time.
- Information fields use the profiles' IA5 syntax; RFC2307bis names and keys
  also require IA5. Sun/NIS `cn` keys and `ou`/`nisMapName` map names accept
  valid UTF-8. Control characters are rejected except tabs within map values.
  Logical map-name and key matching is exact/case-preserving, independently
  of LDAP attribute equality matching; DN membership uses LDAP-aware equality.
  Map-value grammar and reference resolution remain AM02 responsibilities.

### 4.2 Complete bounded reads

1. Resolve and validate the configured OU by a base-object query.
2. On a protected machine LDAP session, search the whole subtree for the map
   and entry classes of all recognized profiles; request only identifying,
   mapping and change-detection attributes. This detects incompatible objects
   instead of mistaking an incorrect schema choice for an empty tree.
3. Page explicitly, using `ldap.page_size` capped at 1,000 (500 when omitted).
   Keep each complete scan on one DC/session; never continue a paging cookie
   after failover. Abort/restart the entire scan on connection/generation loss.
4. Require successful completion of every page and an empty final cookie.
   Timeout, cancellation, missing/repeated paging controls, referral,
   size/admin/time limit errors and truncated attributes invalidate the scan.
   Do not chase referrals or dereference aliases outside the selected OU.
5. Obtain two consecutive complete scans on the same DC whose canonical
   semantic content agrees. Retry a changing scan at most twice within the
   cycle budget, then retain the prior generation and report instability.
6. Validate the full snapshot before computing additions, changes or removals.

Initial hard resource limits: 10,000 map/entry objects, 32 MiB decoded snapshot
data, 64 KiB per map value, 10,000 mount pairs, 120 seconds per sync cycle, and
at most one sync cycle at a time. Exceeding a limit fails the candidate; it
never produces a truncated desired state. Bound intermediate parser/rendered
data as well as LDAP network responses.

LDAP paging is not a transaction. Repeated matching scans reduce tearing but
do not promise atomic AD snapshots or eliminate replication lag. Require
full read/list permissions on this subtree and document that ACL-hidden
objects cannot always be distinguished from deletions. A restricted account
successfully returning fewer objects is not proof of directory completeness.

Missing OU/master map is an error. An existing empty master is a valid empty
desired state, but any removal (including emptying the hierarchy) requires the
same removal set in two successful scheduled cycles before publication.
Errors reset this confirmation; an on-demand retry cannot bypass it.

### 4.3 Map references and hierarchy isolation

The master entry key is an indirect absolute base path or `/-` for a direct
map. Its value is `[map-type[,format]:]map [options]`, without repeating the
key. Accept a bare in-tree map name or `ldap:DN` / `ldap,sun:DN` referencing a
map object in the selected subtree. DN values with spaces require proper
map-level quoting.

Reject LDAP URLs with an authority, external DNs, file/program/NIS/SSS map
sources, map includes, non-Sun formats and recursive master references.
There is no NSS or host-local map fallback. All references are resolved against
the already collected snapshot; map data cannot select an LDAP server,
credentials, search root or network connection.

Read and validate every recognized map and entry, including unreferenced
maps. Report those as `unreferenced` and generate no units for them. A malformed
or unsupported unreferenced entry still invalidates the snapshot; use another
OU for a hierarchy that requires different compatibility rules.

## 5. Parsing and compilation

Use a real bounded Sun-map lexer/parser, not `strings.Fields`, shell parsing,
regular-expression splitting, or concatenation into a command. Distinguish
master values from mount-entry values:

```text
master:       map-reference [master-options]
mount entry:  [-mount-options] location
```

Support quoted whitespace, escaped delimiters, literal escaped metacharacters,
comma-separated option lists, and key substitution (`&`) in locations for
explicit keys. Preserve token provenance and escape state so escaped `&` is
not substituted. Reject malformed quoting, dangling escapes, NUL, CR/LF and
invalid attribute encoding with the source DN and a bounded diagnostic.
LDAP entry values contain one logical record; file comments/continuations are
not a second record-reading mechanism.

### Supported semantics

| Input | Output / behavior |
|---|---|
| Master `/srv` -> `auto.projects`, key `team` | `Where=/srv/team` |
| Master `/-` -> `auto.direct`, key `/mnt/archive` | `Where=/mnt/archive`; never construct a literal `/-` directory |
| No `fstype` | `Type=nfs` |
| `-fstype=nfs4,ro server:/export` | `Type=nfs4`, `What=server:/export`, `Options=ro` |
| NFS host/export, including bracketed IPv6 | Preserve one source; no replica probing or local-NFS-to-bind optimization |
| `-fstype=cifs ://server/share` | `Type=cifs`, `What=//server/share`; strip the autofs-only location prefix |
| `-fstype=ext4 :/dev/...` | Static local mount if `ext4` is explicitly allowed |
| `-fstype=none,bind :/source` | Static bind mount if `none` is explicitly allowed; retain `bind` |
| `&` in location | Substitute the exact explicit key, not the assembled target path |
| Master `--timeout=N` | Nonnegative seconds -> `TimeoutIdleSec`; reject malformed/out-of-range values |

Implemented filesystem types for version 1: `nfs`, `nfs4`, `cifs`, `ext4`,
`xfs`, `btrfs`, `iso9660`, and `none` for a single bind mount. The default local
allowlist admits only the first three. `fstype=auto`, tmpfs, overlay, FUSE,
recursive bind and other helpers are not initially supported. Recognizing a
valid construct and rejecting it as unsupported is not a parse error.

Master mount options precede entry options using the documented Linux autofs
append behavior; entry options are later. Preserve their order, including
last-wins pairs such as `ro,rw`; do not alphabetically sort/deduplicate options.
Extract `fstype` and map timeout rather than forwarding them as mount options.
Support master mount-option lists with or without their customary leading
dash, and distinguish `--timeout` from mount options.

Validate option names/values structurally and against the supported semantic
categories. Ordinary filesystem options pass to `Options=` without shell
evaluation. Reject autofs-only options without an explicit translation:
`strict`, weight selection, `browse`/`nobrowse`, `ghost`, `nobind`, `-D`, etc.
Reject `x-systemd.*`, `x-mount.*`, `user`/`users`, `auto`/`noauto`, and `nofail`
rather than assuming fstab-generator behavior inside native unit files.
Do not accept embedded passwords (including alternate-password aliases and
legacy username/password combinations). CIFS `credentials=` or `cred=` may reference only an
existing root-controlled 0600 file beneath `/etc/adbind/mount-credentials`;
adbind neither reads its contents into the model nor creates the file.
Helper selection, loop-device setup, background NFS retries and permissive
`sloppy` handling are also unsupported: they introduce unimplemented lifecycle
or silent-ignore behavior. Ordinary foreground filesystem options remain
ordered and are not alphabetically sorted or deduplicated.
Kerberos-secured NFS/CIFS needs separately provisioned kernel/helper support;
the LDAP machine TGT is not automatically a filesystem credential.

### Explicitly unsupported constructs

Wildcard keys, variable/environment/user substitutions, executable maps,
`-hosts`, replicated/weighted/multiple locations, multimount offsets, map
includes, AMD maps and nested automount targets invalidate the candidate.
Never select the first replica, expand a wildcard to currently known users,
or discard multimount offsets. Finite indirect keys are single directory
components; reject `/`, `.` and `..` within an indirect key.

Systemd creates a visible automount directory for every compiled key. This
differs from autofs on-demand key discovery and `nobrowse`; document the
visibility difference even when no explicit browse option occurs.

### Path and collision validation

Require canonical absolute target paths; reject traversal, redundant
components, repeated separators and noncanonical spellings rather than
silently changing their meaning. Reject `/` and targets outside local allowed
roots. Never cover adbind configuration/state, systemd unit directories or
other critical host paths. Reject any ancestor/descendant pair of generated
automount targets, as nested automounts pin their parents.

Existing local ancestors and target directories must be root-owned, must not
be symlinks, and must not be writable by non-root users. Inspect without following symlinks or triggering
existing automounts; use system-manager/mount-table metadata before filesystem
checks. Never create or traverse a target during directory compilation.
Systemd creates missing mountpoint directories during activation.

Reject collisions with any unowned mount/automount unit, mask, drop-in,
fstab declaration, autofs mount, or existing mount at the target. Check the
systemd load path and effective `FragmentPath`/`DropInPaths`, not just one
directory. Check existing ancestor/descendant automount conflicts too.
An explicitly allowed parent filesystem (for example `/home`) is not itself
a nested automount conflict. Two distinct inputs producing the same target
or escaped unit name are always an error, even with identical mount options.

## 6. Native unit contract

Use path-derived unit names exactly matching `systemd-escape --path`, with
the appropriate suffix. No `adbind-` prefix, aliases or template units.
Use the existing go-systemd dependency where it provides the correct helper;
verify behavior against systemd for hyphens, spaces, backslashes, UTF-8 bytes,
leading dots and name-length limits.

Unit-name escaping, unit-value escaping and Sun-map escaping are separate
layers. Correctly encode literal backslashes/whitespace and double literal
`%` where systemd performs specifier expansion. Reject unrepresentable values.
AD strings must never inject new sections, directives or systemd specifiers.
Keep generated descriptions constant; store source provenance privately.

For `/srv/team`, the expected pair is:

```ini
# srv-team.mount
# Managed by adbind automount sync. Do not edit.
[Unit]
Description=AD-managed filesystem

[Mount]
What=files.example.com:/exports/team
Where=/srv/team
Type=nfs4
Options=rw,hard
TimeoutSec=90s
DirectoryMode=0755
```

```ini
# srv-team.automount
# Managed by adbind automount sync. Do not edit.
[Unit]
Description=AD-managed automount

[Automount]
Where=/srv/team
TimeoutIdleSec=300s
DirectoryMode=0755

[Install]
WantedBy=multi-user.target
```

Enable and start only `.automount` units. Do not enable/start `.mount` units
as part of sync, add a dependency from an automount to `adbind.service`, or
couple mount lifetime to the LDAP connection. Keep normal systemd default
dependencies; native network mount types receive network ordering from
systemd. Do not put `After=network-online.target` on `.automount` units, which
can cause ordering cycles.

Files live persistently in `/etc/systemd/system`, with only owned symlinks
in `multi-user.target.wants`. Root owns generated files (0644); no credentials
may appear in them. Private source metadata, hashes, prior/pending bytes and
the journal live in `/var/lib/adbind/automount-sync` (0700; files 0600).
A fixed host-wide exclusive lock in this private state directory prevents
two adbind instances or cleanup operations from competing for system units.
The state location is not derived from the OU or configurable per instance.

Do not use a boot-time LDAP generator: boot must not depend on AD availability.
Persistent units are the last-known-good boot configuration. In version 1,
they remain usable indefinitely during an outage; status must expose their
age. This is a mount-configuration availability policy, not offline user
authentication or an assurance of immediate AD revocation.

## 7. Reconciliation and failure behavior

### 7.1 Data structures and ownership

Keep these conceptual layers distinct:

```text
LDAP records -> validated schema objects -> Sun-map AST
  -> resolved mount specifications -> rendered desired generation
  -> owned-file/systemd reconciliation -> observed sync status
```

Each mount specification records map/entry DN, exact key, target, source,
filesystem type, ordered options and timeouts. A generation has an immutable
policy identity (domain/base DN/schema/master/local restrictions), a
deterministic content hash and a sorted file/enablement plan. Volatile AD
timestamps and observation times must not change rendered bytes.

The manifest records each exact owned path, expected bytes/hash, symlink
target, device/inode receipts, generation and publication state. A comment header
is not ownership.
Do not adopt existing files, including byte-identical unowned files. An
external edit or ownership mismatch is a conflict; never overwrite it or
delete by glob/prefix. A missing/corrupt manifest requires explicit recovery,
not automatic adoption of files bearing an adbind comment.

### 7.2 Sync state machine

1. Recover any pending journal under the host lock. Inspect ownership before
   reads/writes that could change systemd configuration.
2. Borrow a protected directory generation; read, validate and compile.
   Discard work if its policy/credential generation became obsolete.
3. Compare exact desired content and owned links. If unchanged, update health
   only. Check activation health separately without restarting healthy units.
4. Validate ownership, source restrictions and unit conflicts. Stage complete
   files on the destination filesystem and run bounded `systemd-analyze
   verify` before exposing them. The verifier must not contact AD or mount
   anything.
5. Apply removal confirmation from section 4.2. If an affected existing
   `.mount` is active, activating, deactivating, or has a queued job, defer the
   **whole candidate generation**, including otherwise independent additions.
   This deliberately favors a simple consistent generation over partial sync.
6. Quiesce only affected old `.automount` units using systemd stop jobs, and
   await completion. Recheck their mount state/jobs before changing files.
   An access racing quiescence may have started a mount: abort publication,
   restore the prior triggers where safe, and report `pending_active`.
7. Persist/fsync a prepared journal containing old and new bytes/link targets.
   Install/replace/remove only exact owned files and enablement symlinks,
   using same-directory atomic renames and directory fsync. Publish all
   `.mount` definitions before activating their `.automount` partners.
8. After the complete file/link batch, request one system-manager `Reload`
   (equivalent to `systemctl daemon-reload`) and await completion. Reload is
   required for additions, edits and removals, not for status-only changes.
9. Verify effective unit origins/properties; start new/replaced automount
   units and await bounded job results. Confirm expected load/active state
   and that sync itself did not start their mount partners.
10. Commit the manifest generation only after successful reload/activation.
    Record desired/applied hashes and clear pending state.

Use go-systemd's D-Bus client for bounded `Reload`, unit properties and
start/stop jobs. Reconnect after a system-manager bus restart, retaining the
journal. Job submission is not success; subscribe without losing completion
events and examine the final job result. No shell command construction.
The verifier, if invoked as a process, uses fixed executable/argv and a context.

Ordinary sync never calls `mount(2)`, `umount(2)`, mount/umount helpers,
`daemon-reexec`, remount, or restart/stop of an active `.mount`. Idle timeout
and shutdown remain systemd's responsibility. Failed mount jobs are exposed
as mount health, not repaired by repeatedly rewriting/restarting automounts.

An affected mount with idle expiration disabled, continuous traffic or an
external dependency can block a change indefinitely. Report the specific
pending targets. An administrator can drain access and use systemctl to stop
them in a maintenance window; there is no force option in sync.

### 7.3 Failure and crash recovery

| Failure | Required result |
|---|---|
| LDAP outage, partial scan, invalid entry, unsupported syntax | No publication or reload; last-known-good remains; explicit degraded reason |
| Empty/missing root from a failed query | Never interpreted as deletion |
| Removal observed once | Pending confirmation; no removal |
| Busy/active affected mount | Candidate pending; old pair retained unchanged |
| Local file/drop-in/fstab conflict | Candidate blocked; no takeover; identify conflict without secret contents |
| Disk/write/rename failure | Restore exact owned prior bytes/links using journal; report both primary and recovery errors |
| Reload failure | No new activation; restore prior files, attempt recovery reload, retain journal if recovery fails |
| Partial automount activation | Stop only newly introduced inactive-mount triggers where safe; recover prior generation or retain explicit recovery-required state |
| Crash at any publication boundary | Next startup resumes/rolls back from durable journal; never infer success from files alone |
| Normal daemon shutdown | Cancel/drain sync; preserve committed units and boot links; no mount cleanup |

Multi-file publication and systemd jobs are **not** one atomic transaction.
Per-file atomic writes plus a journal provide recoverability, not global
atomicity against arbitrary concurrent administrative reloads/access.
Recheck effective state at boundaries and expose any partial/recovery state.
If a newly activated target is mounted before rollback, do not forcibly stop
it to claim successful rollback: retain the required files/journal and block
further publication until safe recovery.

Switching `base_dn` on restart does not abandon old ownership. Retain the old
generation until the new hierarchy yields a complete validated candidate,
then reconcile the old/new sets with the same removal and active-mount rules.
Report the old applied source identity separately from the desired identity.

## 8. Lifecycle, administration and deployment

Start one cancellable worker within the shared Linux engine. An initial sync
starts promptly; later polls are serialized with bounded jitter/backoff.
Coalesce credential reload and explicit retry events; never run overlapping
cycles. Sync failure does not restart listeners or block password requests.
Shutdown uses the existing engine's bounded drain; persist recovery state
before returning if a systemd operation has an uncertain outcome.

Expose through existing Linux status/observability:

- `enabled`, state (`disabled`, `initializing`, `ready`, `stale`,
  `pending_confirmation`, `pending_active`, `conflict`, `recovery_required`);
- desired and applied source identity/hash, last attempt/success, age and
  next retry; successful scanning is distinct from successful publication;
- map/entry/unreferenced-map/unit counts, changed/pending counts;
- bounded error codes and sanitized DN/key diagnostics;
- reload attempts/failures, publication failures and sync durations;
- aggregate automount and mount health, without claiming mounted filesystems
  are a prerequisite for healthy on-demand configuration.

Do not use DNs, keys, mount paths or server names as unbounded metric labels.
Do not log credentials, complete raw entries, or full option strings.
Operational status must distinguish an LDAP outage from a mount-server outage.
Automount health contributes a degraded component to overall health without
marking working identity listeners unavailable.

Proposed root administrative commands:

- `adctl automount plan --config PATH`: perform protected live reads and local
  read-only conflict checks, output structured additions/changes/removals,
  unsupported entries and pending-active targets; no state/unit writes,
  systemd reload or start/stop. Unlike `--check-config`, this accesses AD.
- `adctl automount cleanup --config PATH`: while the daemon is stopped, acquire
  the same lock and operate from the ownership manifest, without LDAP.
  Preflight the entire owned set; refuse if any mount is active or any file
  conflicts. Quiesce triggers, recheck inactivity, then remove exact owned
  units/links with journaled reload. Preserve mountpoint directories and
  administrator-owned credentials. Retain a recovery record on failure.

Cleanup never stops active mount units, force-unmounts or recursively deletes
state/target directories. Operators must first stop the daemon, prevent new
access, and drain/stop active mounts using systemd.

### Service requirements

The current shared example uses `User=adbind`, and both existing service
examples restrict writable paths. Merely enabling YAML is insufficient.
Deployment must explicitly select UID/GID 0, provision the private sync state,
and allow writes to `/etc/systemd/system` and that state directory in the
service's mount namespace. This is broad systemd configuration authority:
document it as an opt-in trust change and protect the AD OU's write ACLs
accordingly. The LDAP account needs only subtree read access.

Do not remove hardening wholesale or add `CAP_SYS_ADMIN`: PID 1 performs the
mounts in the host namespace. Validate D-Bus access under the actual sandbox.
`PrivateTmp`/`ProtectHome` and local path validation must not accidentally
describe different mount sources in the daemon and PID 1 namespaces; reject
sources hidden/remapped by the service sandbox unless explicitly qualified.
Root-owned CIFS credential files must be visible to PID 1's mount helpers.

Root/shared credential ownership and join metadata must still satisfy the
existing private-input rules. Never change the default unprivileged shared
service silently. Ship a documented opt-in service/drop-in example and
installation steps; packaging must not install, enable or modify the host.

## 9. Proposed implementation structure

Use one focused new package, `pkg/automount`, with pure components portable
for tests and Linux-tagged publishing/systemd code:

```text
policy.go          effective feature policy and bounds
schema.go          profile-aware LDAP object decoding
reader.go          complete bounded protected-directory snapshots
parser.go          Sun-map lexer, AST and precise diagnostics
compile.go         references, paths, options and collision model
render.go          deterministic systemd serialization
ownership_linux.go persistent manifest, journal, host lock and file publisher
systemd_linux.go   small D-Bus adapter and job completion
sync_linux.go      serialized controller and recovery state machine
```

These are responsibility boundaries, not a requirement to create empty
files or one interface per file. Keep interfaces only at real test seams:
protected paged reads, system-manager operations and durable publication.
Prefer typed results and explicit errors over generic maps or fallbacks.
Do not create a second lifecycle engine, configuration loader, credential
manager, LDAP cache or metrics framework.

## 10. LLM-executable implementation phases

Each phase is a bounded change with prerequisites and an acceptance gate.
Before editing, inspect the listed integration surfaces and existing tests.
Implement only that phase and tightly coupled fixes. End with changed files,
commands/results, remaining gaps and the next eligible phase. Do not label a
phase complete from code inspection alone or manufacture live test evidence.

### AM00 - Policy and runtime contract

Dependencies: none.

- Add optional policy, defaults, validation, snapshots and effective JSON.
- Wire strict YAML field recognition, Linux-only behavior, shared-engine
  selection and restart-required comparisons across existing config surfaces.
- Keep omitted/disabled policy byte-for-byte equivalent in effective legacy
  behavior; credential-free check-config must remain credential-free.
- Add an example block clearly marked by implementation availability.

Gate: table-driven validation/default/reload tests; omitted and disabled legacy
selection tests; enabled sync with either listener disabled; Windows rejects
enabled sync without changing Windows defaults.

Implemented surfaces: [pkg/config/automount.go](pkg/config/automount.go),
the shared configuration/profile/reload paths, Linux effective settings and
credential-free command planning. Tests cover strict disabled and enabled
policies, duration boundaries and zero, schema/DN/root/type validation,
snapshot isolation, byte-identical legacy planning, independent listeners,
Windows refusal/default preservation and every policy field's restart boundary.
`runtime_available: false` and `runtime_gate` explicitly identify the missing
sync implementation for enabled plans. Runtime loading and legacy/shared
generation preparation refuse enabled activation instead of ignoring the policy.
Local UID/systemd/write-access checks, LDAP reads and the sync worker belong
to later phases; they are not claimed as AM00 functionality.

AM00 qualification: Linux configuration/reload/command regression suites and
their shuffled race runs pass, as do directly dependent domain/controller/
installation/package tests, focused vet and all command builds.
[pkg/config/automount.go](pkg/config/automount.go) has 100% statement coverage
in the configuration suite. Windows amd64 command and affected test binaries
cross-compile; native Windows execution is not claimed. The shipped Linux
example passes executable offline planning without an automount JSON field.
Re-evaluation regression tests preserve legacy YAML merge behavior outside
the new policy and verify restart refusal without replacing the active
generation, including forced reloads. AM00 gates are complete; AM01 is the
subsequently implemented reader phase.

### AM01 - LDAP schema and complete snapshot reader

Dependencies: AM00.

- Implement all three profiles, DN-aware membership and bounded cardinality.
- Reuse protected generation/session facilities with no listener dependency.
- Implement paging, stable double scans, scope isolation and removal evidence.
- Add synthetic fixtures for two sibling OU hierarchies with identical names.

Gate: tests for >1,000 entries, mid-page errors, missing/repeated cookies,
referrals, DC failover, cancellation, limit exhaustion, hidden/incomplete
attributes, mixed schemas, escaped DNs and missing versus empty master.
No failed/partial scan produces a desired deletion set.

Implemented in [pkg/automount](pkg/automount): owned typed snapshots for all
profiles, DN-aware membership, complete validation including unreferenced
objects, deterministic semantic hashes, explicit paged searches on one leased
protected machine session, two consecutive matching scans (at most four
scans per cycle), bounded resources and source-aware diagnostics. Object GUIDs
must be nonzero and unique; uSNChanged is validated but does not perturb
semantic hashes. Cookie history retains hashes rather than unbounded cookie
copies. Decoding checks cancellation; server diagnostics are suppressed while
error classification is retained. No map values appear in diagnostics.

Removal evidence accepts the future compiler's exact removed-unit identifiers,
not an LDAP deletion heuristic. Only distinct scheduled successful cycles can
confirm an unchanged removal set. Failures, manual observations, duplicate/
foreign/stale snapshots and source changes invalidate evidence. Future
compilation/publication failures must call `ResetRemovalEvidence`.
The bound allows 20,000 unit identifiers (both units for each of 10,000 mount
pairs), rather than incorrectly limiting removals to 10,000 individual units.
Keep one reader across scheduled cycles within a protected generation; create a
new reader on generation/source replacement. The caller must classify each
successful manual cycle with `ConfirmRemovals(..., false)` or explicitly reset
evidence, including dry-run/manual paths that do not compile a removal diff.

Protected reads reuse the existing domain machine pool, routing/health,
connection leases and generation retirement. One machine-read page may use
32 MiB of aggregate bounded results, while the LDAP proxy retains its 1 MiB
result budget and both paths retain per-frame protocol bounds. Pool eligibility
is independent of LDAP listener enablement; runtime scheduling/generation
integration remains AM06.

Qualification uses synthetic schema/session fixtures and a loopback real-ticket
mutual-GSS machine fixture, not a production directory. Tests cover >1000
entries, complete TLS and GSS-sealed pages exceeding 1 MiB, cancellation and
connection reuse, schema/scope/limit failures, bounded instability, hierarchy
isolation, missing versus empty masters and removal evidence. Live AD schema/
ACL/replication and systemd publication qualification remain AM07.

AM01 qualification: affected library/daemon regressions and shuffled race tests,
directly dependent controller/listener/installation tests, focused vet and all
Linux command builds pass. All commands and affected portable tests cross-compile
for Windows amd64; native Windows execution is not claimed. Re-evaluation adds
regressions for cookie-history bounds, untrusted diagnostics, cancellation,
closed/retired leases, anonymous-session refusal, omitted versus explicit LDAP
page-size fingerprints, duplicate/manual/publication-invalidated observations
and full mount-pair removal limits. AM01 gates are complete; AM02 is implemented
below.

### AM02 - Sun parser and semantic compiler

Dependencies: AM00 and AM01.

- Implement tokenization, source-aware AST, master references, direct/indirect
  expansion, ordered options, explicit-key substitution and path policy.
- Recognize unsupported constructs and return actionable categorized errors.
- Add complete golden snapshots for each schema and the same semantic output.

Gate: positive/negative tables for every row/rule in sections 4-5; fuzz lexer,
DN/reference decoding and option handling for crashes, unbounded allocation
and injection. Verify all unreferenced objects are validated but not emitted.
One invalid object blocks the whole generation, not just its own unit.

Implemented in [pkg/automount/parser.go](pkg/automount/parser.go) and
[pkg/automount/compiler.go](pkg/automount/compiler.go). Tokens retain source
byte ranges, quote origin and escape flags. Master/mount ASTs retain source
DNs; option values are typed independently of comma separators so quoted and
escaped delimiters survive. Exact-key location substitution preserves escaped
ampersands and literals. Categorized, bounded diagnostics never echo map values
or passwords.

The compiler freezes configuration, revalidates snapshot structure/content,
resolves names and LDAP DNs solely in that snapshot, applies master/entry options
in order, validates filesystem sources and produces owned typed mount intents.
Complete golden outputs agree for all three schemas. Unused maps are validated
and reported without generating intents; unused changes do not change the
mount-intent hash. Missing references, recursive masters, unsupported constructs,
policy failures and any invalid entry return no partial compilation.

Targets obey strict local-root containment and canonical spelling. Critical
trees `/etc`, `/usr`, `/bin`, `/sbin`, `/lib`, `/lib64`, `/boot`, `/dev`, `/proc`,
`/sys`, `/run`, `/root`, `/var/run`, `/var/lib/systemd`, `/var/lib/dbus`,
`/var/lib/adbind` and `/var/log/adbind` are protected, as are known configured
credential/trust/log/listener resources. `NewCompiler` also accepts up to 64
additional protected resources; runtime integration must supply the active
configuration path and alternate instance-state paths. No target directory is
created, opened or traversed by compilation. Actual target-ancestor metadata,
mount/fstab/autofs conflicts and systemd load-path/escaped-name checks remain
AM03-AM04 pre-publication gates, not claims of this pure semantic phase.

CIFS credential verification is a metadata-only injected boundary with a
Linux O_PATH/no-follow default. Root ownership, exact 0600 mode, regular-file
type, one link and root-controlled directory ancestry are required; untriggered
autofs ancestry is rejected before traversal. Contents are never opened.
Tests use synthetic metadata and verifiers; production credential-file and live
mount qualification are not claimed.

Resource gates separately bound parsing and mount-intent data at 32 MiB,
record values at 64 KiB, tokens at 1024 and options at 128 per record. Expansion
is limited to 10,000 mount pairs; substitution growth and cancellation are
checked. The two-unit removal evidence bound now follows the mount-pair bound.
Callers must still reset AM01 removal evidence after compilation failure.

AM02 qualification: complete cross-schema semantic goldens, positive/negative
grammar/source/option/reference/path tables, exact mount-pair limits, independent
AST/expansion byte budgets, cancellation, unused-map rejection and credential
alias/metadata tests pass. Re-evaluation fixes quoted-comma handling, empty-map
policy bypasses, CIFS `cred`/alternate-password aliases, protected runtime
resources, source offsets after quote/escape removal and untranslated autofs
pseudo/short options. Three fuzz targets cover lexer/options, snapshot/DN
references and mount semantics; repeated timed campaigns pass with no crashes
or partial unsafe outputs.

Affected library/daemon/controller regressions and shuffled race runs pass,
including twice-repeated final automount/configuration races. Focused vet and
all Linux command builds pass. Windows amd64 command/test cross-compilation
and Linux arm64 daemon/controller builds pass; native Windows, live AD,
production credential-file and systemd execution are not claimed. AM02 gates
are complete. AM03 deterministic unit rendering is implemented below.

### AM03 - Deterministic unit rendering

Dependencies: AM02.

- Render unit pairs and boot-link intents without touching the host.
- Implement exact path/value escaping and stable hashes.
- Validate load-path collisions via a read-only testable systemd boundary.

Gate: golden units, reordered LDAP input yielding identical hashes,
last-wins options preserved, `%`/backslash/space/UTF-8 cases, direct versus
indirect filenames and nested-target rejection. In an isolated Linux test,
compare names with `systemd-escape` and run `systemd-analyze verify`.
Do not treat a mock parser as evidence of actual systemd compatibility.

AM03 implementation: the frozen compiler's `Render` accepts only its unchanged
validated compilation (including provenance/source identity). It produces
sorted 0644 mount/automount file intents, automount-only `multi-user.target.wants`
links, separate private provenance, per-file hashes and a stable generation
hash independent of LDAP order, schema and unused-map freshness. Nothing is
written or activated. A sealed bounded generation prevents callers from
substituting unvalidated units before collision inspection.

Native scalar directives do not apply shell/C unescaping: literal internal
backslashes, whitespace, quotes and UTF-8 are preserved, while literal `%`
is doubled separately. Leading/trailing scalar whitespace, terminal
backslashes, source lengths of 4096 bytes or more, names over 255 bytes
including suffix and sub-microsecond timeouts are rejected explicitly.
Options remain ordered and duplicate/last-wins pairs survive. Double quotes
and backslashes in typed option values are rejected; comma-valued SELinux
contexts (`context`, `fscontext`, `defcontext`, `rootcontext`) on supported
local filesystems are natively quoted. Commas in other values, including CIFS
credential filenames, are rejected rather than introducing new helper options.
Expanded intents/private provenance and rendered generations are bounded by
32 MiB; each unit is bounded by 512 KiB.

Read-only collision checking takes a testable manager view and explicit
previously published file hashes/link targets from the future authenticated
private manifest. The Linux D-Bus adapter uses only `Properties.Get/GetAll`
and `ListUnits`, never `LoadUnit` or manager mutations, and imposes a 120-second
deadline including dial/authentication. It connects only to the local Unix
system bus at `/run/dbus/system_bus_socket`, using EXTERNAL authentication,
not remote/environment-selected buses or cookie authentication. All manager
load paths plus the persistent directory are checked.
Unowned exact units, masks, aliases, exact/prefix/type-wide drop-ins and boot
links conflict; loaded effective `FragmentPath`/`DropInPaths` cannot bypass
filesystem inspection. Ancestor/descendant automounts and descendant mount
units conflict; an ordinary parent filesystem does not. Previously owned
files require exact prior bytes, regular 0644 single-link metadata and no
symlink traversal. Directory traversal inspects pinned O_PATH metadata before
opening for reads, rejects autofs, and retains close errors. Inventory is
bounded to 64 manager paths, 32,768 loaded units, 100,000 filesystem entries
and a 32-MiB aggregate inspection budget. Missing optional load directories
are distinct from failed/incomplete inspection.

Qualification covers complete cross-schema unit/link goldens, reordered LDAP,
unused-map hash stability, exact 10,000-pair output, escaping/name/source/time
limits, last-wins options, malformed/helper-injecting values, tampered public
models, cancellation, private metadata bounds, ownership/drift and the
collision/failure matrix. Isolated native Linux tests compare filenames with
`systemd-escape` and run `systemd-analyze verify` using only a temporary unit
load path and inert target fixtures (no host generators, manager or mounts).
Private `dbus-daemon` wire tests verify real variant/property decoding,
read-only call selection and fail-closed responses. Rendering fuzz seeds/runs,
affected regressions/races, vet and command/cross-platform builds qualify this
library phase, not live AD, privileged production publication or reboot.

AM03 is preflight, not ownership authentication, publication or active-state
reconciliation. AM04 below validates/recovers the manifest and host lock, checks
target ancestors and fstab/mount-table conflicts and revalidates credentials/
ownership before durable writes. AM05 supplies lifecycle mutations; AM06
schedules reads. Every downstream failure must reset reader removal evidence.
AM03 gates are complete; AM04 durable ownership/publication is implemented below.

### AM04 - Durable ownership and publication

Dependencies: AM03.

- Implement the host lock, private manifest, staged batch plan, journal,
  exact ownership checks and bounded recover/rollback.
- Do not reuse hostconfig's restore-on-close semantics.
- Cover file and enablement-link changes as one recoverable generation.

Gate: fault injection at every journal/write/fsync/rename/delete boundary;
restart recovery, disk-full behavior, symlink attacks, external edits, corrupt
manifests, two-instance contention and loss of ownership. All file tests use
temporary roots; no development-machine system unit directory is modified.

AM04 implementation: `OpenPublisher` requires root, fixed production paths and
an explicit `PublicationGuard` for AM05 inactive/job/removal policy. The fixed
0600 host lock is nonblocking and held until `Close`; every operation audits
its inode and pinned root-controlled state/unit/wants directories. `Close`
releases handles only. A newly created 0700 state directory receives an empty
versioned manifest; existing missing/corrupt state is never bootstrapped or
adopted. Private 0600 manifest/journal documents use bounded strict decoding,
checksums, exact unit/link data, immutable policy/source identity and sorted
device/inode receipts. Limits are 64 MiB per manifest and 128 MiB + 4 KiB per
journal; generated content/private provenance remains bounded to 32 MiB.

`Plan` authenticates owned bytes, modes, link targets and inodes; inspects
mountinfo/fstab, safe target ancestors and all AM03 collision surfaces; and
rechecks CIFS credentials metadata without reading credentials. Already-owned
mounted targets cover their local directory; inspection checks local ancestors
without entering that covered root or triggering autofs. The mandatory guard
must defer affected changes until safely inactive; target directories are
never created by publication.

`Stage` durably records the prepared old/new generation before creating a
private same-filesystem staging directory. It records the directory's inode,
stages complete native files and boot links, then verifies through fixed
`/usr/bin/systemd-analyze` argv, isolated inert target fixtures, disabled
generators/man lookup, bounded diagnostics and a 120-second deadline.
Verification completes before durable prospective inode receipts are marked
verified. An unverified restart cannot publish; it requires rollback.

`Apply` rechecks the guard, credentials and collisions, durably marks exposure,
then removes retired boot links, installs mount definitions, automount
definitions and boot links, and retires old automount/mount definitions.
`RENAME_NOREPLACE` refuses raced additions even with identical bytes;
`RENAME_EXCHANGE` retains and checks original inodes for exact rollback.
Replacements/removals retain prior artifacts in private staging, with file and
directory fsync at persistence boundaries. Drift never licenses deletion.
Publish failures retain primary and rollback errors; recovery uses a detached
but 120-second-bounded context. Namespace changes are recoverable, not globally
atomic against unrelated systemd reloads.

`Commit` is a separate acknowledgement that AM05 reload/activation succeeded;
only then is the new manifest committed and staging/journal cleaned. Rollback
restores exact prior inodes and retains the journal until `FinishRollback`
acknowledges AM05 recovery reload/restored triggers. `Recover` cleans forward
only when the new manifest is already durably committed; otherwise callers
roll back pending/partially exposed transactions before retrying. Foreign
edits or lost evidence retain explicit recovery-required state. Identical
policy/source/provenance/content performs no durable writes; identity-only changes update
private state without replacing unit files or boot links.

AM04 qualification covers before/after persistence-boundary ENOSPC injection
for bootstrap, native verifier fixtures, replacement and remove/add generations,
restart recovery, secondary EIO
rollback failures, independent-process lock contention, symlink/staging/lock
swaps, corrupt and late-edited private state, late drop-ins and byte-identical
foreign additions. Actual isolated native verification is tested with systemd
257. Lifecycle jobs/reloads/activation are supplied by AM05 below; automatic
reads and scheduling remain AM06;
these tests do not qualify live mounts or a minimum systemd release.

Full automount and affected configuration/domain/controller/daemon/command
regressions pass, with repeated shuffled races, focused vet, bounded fuzzing of
private-state/inventory decoding and all compiler/renderer boundaries, Linux
and Windows command builds/test compilation, and Linux arm64 builds.
AM04 gates are complete; AM05 lifecycle reconciliation is implemented below.

### AM05 - Systemd reconciliation and lifecycle policy

Dependencies: AM04.

- Implement D-Bus reload/properties/start-stop job handling and recovery.
- Apply inactive-only replacement, whole-generation deferral and confirmed
  removals. Separate desired, published and observed states.
- Preserve units on normal worker/daemon close.

Gate: fake-manager assertions prove zero reloads/writes on no-op, one reload
per successful changed batch, activation of automounts only, and no active
mount stop/remount requests. Exercise access races, reload timeout, bus loss,
partial starts and recovery failure without false success.

AM05 implementation: root-only `OpenReconciler` owns the fixed AM04 publisher
and injects its lifecycle/removal guard. `Reconcile` takes an unchanged sealed
generation, the matching latest reader snapshot and the scheduled/manual flag.
Removal identifiers are the exact compiled old/new unit diff and pass through
AM01 `ConfirmRemovals`; only distinct scheduled successful observations can
confirm. Pending confirmation preserves evidence; all downstream failures
reset it. Snapshot/source mismatches cannot authorize removal.

The reconciler checks the entire affected mount/job set before staging and
quiescence. Busy mounts or queued mount/automount jobs defer all changes,
including independent additions. Staging/verification and durable prepared
journaling precede any stop request. Only affected exact-owned automount
triggers are stopped; their origins and inode receipts are checked, final job
results awaited, and mount/job state rechecked before file publication.
Access races retain pending/recovery state rather than force unmount.

Successful changed publication requests one reload, verifies retired units
are unloaded/inactive, verifies desired effective fragments, drop-ins, targets,
directory modes and timeouts, then activates automounts only and verifies final
state before manifest commit. Inactive mount What/Type/Options are checked
exactly; active mount properties may derive from normalized kernel mountinfo
and are not mistaken for fragment drift. Healthy identical generations perform
zero durable writes/reloads/start-stop requests. Identity-only changes do not
reload/restart units. Independently unhealthy inactive triggers can be repaired
without rewriting; failed mounts are observed health, not repaired by cycling
their automounts. Desired and published content/source/policy identities,
observed health, pending targets and recovery-required evidence stay separate.

`OpenLifecycleManager` uses go-systemd over fixed local system-bus connections
with EXTERNAL authentication. The manager's unique bus owner is pinned;
owner changes fail operations rather than reuse old job IDs. Checked
sender-restricted job matches and
subscription precede job submission; buffered channels plus go-systemd's
registration lock preserve completions arriving before the method reply.
`fail` mode cannot replace unrelated queued jobs. Only final `done` succeeds;
timeouts, failed/skipped jobs, malformed properties and bus loss fail closed.
Connections and operations have 120-second limits; no shell manager commands,
mount helper invocation, reexec or mount start/stop/remount requests exist.

On failures/cancellation, a fresh manager connection observes actual jobs and
mounts before bounded cancellation-detached recovery. Partially started owned
triggers are stopped only with inactive partners; an accessed/busy new mount
retains the required files/journal. Rollback restores old inodes, performs any
required recovery reload and restores old triggers before `FinishRollback`.
Already committed manifest uncertainty is resolved forward, never blindly
rolled back. Normal `Close` releases handles without removing units or jobs.

AM05 qualification uses isolated fake-manager/filesystem and actual private
D-Bus wire tests: healthy/mounted no-ops, identity-only changes, inactive health
repair, whole-generation busy deferral, scheduled/manual confirmation,
replacement/removal, early job completions, all unsuccessful job results,
reload timeout, lost replies/disconnects, partial starts, access races,
foreign ownership/drift, final-state failures, canceled reconciliation and
failed/retried restart recovery. Unrelated bus senders cannot forge completion.
No development-machine manager jobs or mounts are invoked. Shared-engine
scheduling and commands remain AM06; live platform certification remains AM07.

Full automount/AM04 persistence-fault regressions and affected configuration,
domain, controller, internal and daemon/command suites pass. Qualification
includes repeated shuffled lifecycle/read-only wire races, focused vet,
bounded effective-property fuzzing, Linux/Windows builds and Windows test
compilation, and Linux arm64 builds. AM05 gates are complete; AM06 shared-engine
integration, status and administrative commands are next.

### AM06 - Shared engine, status and administrative commands

Dependencies: AM05.

- Wire startup prerequisites, worker scheduling, generation borrowing, reload
  cancellation and bounded shutdown into the Linux shared engine.
- Add status/metrics, read-only live plan and explicit manifest-based cleanup.
- Test default and optional listener combinations without privilege changes.

Gate: integration tests show credential rotation discards obsolete scans,
outages preserve units and do not block identity requests, restart to another
OU preserves old state until validation, disable preserves units, and cleanup
refuses busy/unowned resources. Plan/check-config have the documented distinct
side-effect and credential-access contracts.

Implementation status: AM06 is implemented. The shared engine owns one
serialized worker with protected generation/session pins, retirement
cancellation and reload-gate publication fencing. Recovery precedes directory
work; scheduled polling uses bounded jitter/backoff, and manual retries do not
confirm removals. Startup requires explicit root authority, the host mount
namespace, native verification and the local manager; default privileges are
unchanged. Existing JSON observation includes bounded aggregate automount
status independently of identity readiness. Root live planning performs only
AD reads and strict local inspection, without persistent owners, subscriptions,
unit loading or writes. Cleanup uses the fixed lock and private manifest,
preflights complete ownership/inactivity and both interrupted generations,
then performs recoverable automount-only quiescence and exact removal/reload.
Shutdown, disable, directory outages and invalid replacement sources preserve
units. Native namespace-remapped service installations and live AD/systemd
certification remain explicit AM07 gates.

Qualification: full automount persistence/fault and affected configuration,
generation, domain, statistics, internal and command suites pass. Repeated
shuffled races cover retirement/publication fencing, real isolated publication
through outages and source restarts, read-only D-Bus planning, journal cleanup
and listener combinations. Native, Windows amd64 and Linux arm64 command
builds, focused vet and whitespace checks pass. Automount package statement
coverage is 82.6%; native live AD execution remains an AM07 qualification gate.

### AM07 - Deployment and live qualification

Dependencies: AM06.

- Update [README.md](README.md), [DEPLOYMENT_GUIDE.md](DEPLOYMENT_GUIDE.md),
  [config.yaml.example](config.yaml.example), service examples and Linux
  package allowlists/tests. Describe schema provisioning, subtree ACLs,
  root-only activation, helper requirements, stale state, migration and cleanup.
- Publish a compatibility matrix for the actually tested systemd/Linux/AD
  targets; test the oldest claimed systemd version, not only latest manuals.
- Run live tests only in an explicitly authorized disposable VM with systemd
  as PID 1, a synthetic AD OU and controlled filesystem exports.

Gate:

1. Before access, `.automount` is active and `.mount` is inactive; access mounts
   the exact export and options; idle expiry unmounts without adbind mount calls.
2. With adbind stopped, on-demand mounting and idle expiry continue.
3. Reboot without reachable AD activates last-known-good automounts.
4. Add/change/delete maps, including an active changed mount and whole-tree
   emptying; measure confirmation, pending and final applied states.
5. Select hierarchy A then B with duplicate map names; neither read references
   nor units escape the selected hierarchy.
6. Validate NFS, NFSv4, CIFS and every additional filesystem type actually
   claimed as supported, including local sources under the service sandbox.
7. Inject malformed objects, denied reads, page loss, external unit overrides,
   LDAP outage, disk failure and process termination during publication.
8. Verify opt-out behavior, clean explicit removal, and no change to existing
   Linux identity/proxy or Windows runtime behavior.

### Validation commands and completion rule

Use the toolchain and runners in [Makefile](Makefile). Run focused package and
command tests per phase; add race tests for the controller/ownership paths.
At integration completion, run existing build/vet and applicable full test
gates, including Windows compile checks for shared configuration changes.
Do not add a test framework or dependencies without a demonstrated need.

Mock tests, compilation and systemd syntax checks are separate from real mount
lifecycle qualification. The feature is complete only when all AM gates pass
and the published compatibility matrix is backed by live target evidence.

## 11. References

- [RFC 2307](https://www.rfc-editor.org/rfc/rfc2307): `nisMap`, `nisObject`,
  `nisMapName` and `nisMapEntry`.
- [389 Directory Server automount schema notes](https://www.port389.org/docs/389ds/howto/howto-automount.html):
  explicit RFC 2307bis-style attributes and the distinct `ou`/`cn` layout.
- [autofs(5)](https://man7.org/linux/man-pages/man5/autofs.5.html): Sun map
  options, locations, substitutions, replicas and multimount semantics.
- [auto.master(5)](https://man7.org/linux/man-pages/man5/auto.master.5.html):
  master references, direct/indirect keys and source formats.
- [mount.cifs(8)](https://man7.org/linux/man-pages/man8/mount.cifs.8.html):
  credential-file aliases, alternate passwords and filesystem authentication.
- [systemd.mount(5)](https://www.freedesktop.org/software/systemd/man/latest/systemd.mount.html):
  native mount options, dependencies and distinction from fstab options.
- [systemd.automount(5)](https://www.freedesktop.org/software/systemd/man/latest/systemd.automount.html):
  paired units, idle timeout, privilege and nesting constraints.
- [systemd.unit(5)](https://www.freedesktop.org/software/systemd/man/latest/systemd.unit.html),
  [systemd-escape(1)](https://www.freedesktop.org/software/systemd/man/latest/systemd-escape.html):
  unit load paths, escaping and dependency semantics.
