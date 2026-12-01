# Deployment Guide

## POSIX identity provisioning and migration

Unix identity mapping requires explicit AD `uidNumber` and `gidNumber`; there
is no synthetic RID mapping or automatic allocation. The supported protocol
range is **1–4294967294**, excluding root ID 0 and the all-ones unset sentinel.
Use complete unsigned decimal values with one value per attribute. Leading
decimal zeros are accepted but do not create a different ID. UID values must
be unique among user identities and GID values among groups in the configured
domain. Users may share a primary `gidNumber`; this does not make them the
same user. Full passwd records also need an unambiguous `sAMAccountName`.
SID conversions require a valid canonical/binary `objectSid`.

Before upgrading, inventory and correct missing, malformed and duplicate
attributes, including collisions with local Unix accounts/groups. Accounts
previously receiving the fabricated ID 10000 must receive deliberately
provisioned IDs. Inventory filesystem ownership and application ACLs and
plan any ownership migration explicitly; adbind never rewrites them. Refresh
the directory cache using supported administrative controls and invalidate
external NSS/application caches after provisioning changes. Persistent cache
survives restart; restarting alone is not evidence that IDs have updated.
Verify forward and reverse lookups on the target host.
The uint32 wire range is not a guarantee that a particular AD schema, OS,
filesystem or application supports its entire range; honor narrower consumer
limits and qualify IDs above 65535 before deployment.

Missing mappings are omitted from Unix enumeration; malformed or ambiguous
eligible mappings fail without a partial successful payload. Supplementary
membership omits non-POSIX and distribution groups, but rejects invalid or
duplicate explicit security-group GIDs. AD name-only discovery and credential
verification do not require Unix eligibility. Fresh cache uniqueness is
limited to observed domain-scoped records, not unseen or ACL-hidden entries;
LDAP reverse checks and paged scans are not transactions or forest-wide
allocation guarantees. Administrators remain responsible for provisioning
uniqueness. See [the canonical decisions](REFACTORING.md#phase-2--correct-identity-mapping-f1).

## Automount sync (AM00-AM06)

[REFACTORING.md](REFACTORING.md#as-built-structure-and-decisions) summarizes the
Linux automount design and implementation boundaries. **AM00 policy/planning,
the AM01 directory reader, AM02 Sun semantic compiler, AM03 renderer/inspection,
AM04 durable publisher
and AM05 systemd lifecycle reconciler, plus AM06 shared-engine scheduling,
status and administrative commands are implemented**. Enabled synchronization
requires explicitly provisioned root authority, the host mount namespace,
`systemd-analyze` and local system-manager access. Startup checks prerequisites
before acquiring runtime resources. No silent privilege elevation, service-file
change or `CAP_SYS_ADMIN` grant is made. Namespace-remapped service sandboxes
are refused until separately qualified; live deployment certification is AM07.

The commented `automount_sync` block in [config.yaml.example](config.yaml.example)
shows the optional policy. To validate an enabled policy without credentials,
elevation, LDAP or systemd access, run:

```bash
adbind --config /absolute/path/to/config.yaml --check-config
```

This prints `status: policy-validated`, `runtime_available: true`, an empty
`runtime_gate`, and `settings.automount_sync`, including root/systemd and fixed
unit/state-directory requirements.
Durations are JSON nanoseconds, matching existing effective settings; YAML
accepts Go duration strings and bare zero for disabling idle expiration.
Exit success means the **policy** is valid, not that synchronization is available.
Runtime startup still validates private credentials and host prerequisites.

Enabled planning also reports `page_size`: omitted or zero `ldap.page_size`
uses 500 for automount; explicit positive values are capped at 1000. Existing
non-automount LDAP paging defaults remain unchanged.
LDAP page-size changes retain their existing reloadability; changes within the
`automount_sync` block remain restart-only.

Provision the selected schema before deployment and grant the machine account
read/list access to the complete configured OU subtree, including objectGUID,
uSNChanged and all selected map/entry attributes. Two matching paged scans
are not an AD transaction: ACL-hidden objects and replication lag cannot be
reliably distinguished from removals. Missing/ambiguous fields, incompatible
profiles, referrals, incomplete paging and resource limits reject the whole
snapshot. No reader error supplies an empty desired state. The reader pins one
protected machine lease without enabling the LDAP listener or using proxy
identity/query caches. Removal confirmation is tied to two distinct scheduled
successful reads; manual reads and failures reset evidence.

The compiler resolves only maps present in the validated snapshot; it never
reads local maps or selects a new LDAP server. Every entry, including unused
maps, must satisfy the supported static Sun grammar. Indirect keys produce
one directory beneath the master base; direct maps use their absolute keys.
Generated targets must be strict descendants of allowed roots, canonical,
noncritical, unique and nonnested. Systemd will expose a directory for each
explicit key, unlike autofs on-demand key discovery; `nobrowse` is unsupported.

Mount options retain master-then-entry order and last-wins pairs. Map timeout
and filesystem type are extracted, not passed as filesystem options. Unknown
autofs/fstab/lifecycle constructs, helper selection, loop-device setup,
background NFS retries, recursive bind and embedded passwords are rejected.
`credentials=` and its CIFS alias `cred=` require a root-owned, exactly 0600,
single-link regular file beneath `/etc/adbind/mount-credentials`; real
root-controlled nonsymlink ancestors are required. Linux checks metadata with
O_PATH and rejects autofs ancestors without triggering them; credential
contents are never read into the model. Publication must revalidate metadata.

The compiler's `Render` method accepts its unchanged validated output and
returns sorted persistent file and automount-only boot-link intents, per-file
and generation hashes, and separate private provenance. Rendering performs no
filesystem, credential, LDAP or manager access. Native scalar directives keep
literal internal whitespace, quotes, UTF-8 and backslashes; literal `%` is
doubled for systemd specifiers. Leading/trailing scalar whitespace and terminal
backslashes are rejected rather than silently changed. Names must fit systemd's
255-byte limit including the `.automount` suffix; mount sources must be shorter
than 4096 bytes. Timeouts must be exactly representable at microsecond precision.
Mount-option values containing quotes or backslashes, or helper-specific comma
ambiguities, are rejected. Comma-valued SELinux contexts on supported local
filesystems use native double-quote serialization; CIFS comma-valued options
(including credential filenames) are not supported.

`CollisionChecker` takes an explicit read-only manager boundary and exact
previously published ownership claims from the private manifest.
`ReadSystemd` uses only D-Bus property reads and loaded-unit enumeration; it
does not load or activate absent units. Inspection checks every manager load
path plus the persistent unit directory, effective fragments/drop-ins, masks,
exact/prefix/type-wide drop-ins, nested automounts, descendant mount units and
boot-link conflicts. Identical desired bytes or comment headers never establish
ownership. Owned files must retain their exact prior bytes and mode and must
not be symlinks or hard-linked. Unit-directory inspection uses pinned no-follow
metadata before reading and rejects autofs without traversing it.
The production adapter connects to the local `/run/dbus/system_bus_socket`
with EXTERNAL authentication; its 120-second deadline includes connection
and authentication. Alternative inspection peers use the injected boundary,
not environment-based remote-bus selection.

This is preflight inspection, not a lifecycle guarantee. AM04's `OpenPublisher`
requires root and an explicit lifecycle/removal guard; there is no permissive
default. It holds a fixed host lock and uses `/var/lib/adbind/automount-sync`
(0700; manifest, pending journal and lock 0600). Unit definitions remain 0644
in `/etc/systemd/system`, with automount-only links in `multi-user.target.wants`.
The private checksummed manifest includes policy/source identity, bytes and
device/inode receipts: replacing a file with identical bytes does not preserve
ownership. Missing/corrupt state, symlinks, hard links, external edits and lost
directory/lock identities block publication rather than adopt or overwrite.

`Plan` checks target ancestors, mountinfo/fstab, load-path conflicts and
credentials metadata. `Stage` journals the whole generation and creates private
destination-filesystem staging; the default bounded native verifier uses only
isolated inert targets, never host generators or mount jobs. `Apply` rechecks
the guard, credentials and collisions before reversible atomic installation.
Mountpoint directories are not created by adbind. Already-owned mounted targets
hide their local directory: inspection does not descend into the covered root;
the guard must defer affected changes until inactive. Healthy identical plans
write nothing; source/policy-only changes update private identity without
replacing unit inodes.

`Commit` is an explicit acknowledgement that AM05 reload/activation succeeded,
not a side effect of publishing files. Pending journals remain after rollback
until `FinishRollback` acknowledges any recovery reload/restored triggers.
`Recover` rolls forward cleanup only for an already committed manifest;
otherwise the caller must safely roll back pending or partial publication.
Recovery conflicts retain evidence and block new generations. `Close` only
releases the lock/handles and never removes or restores persistent units.
Manifest and journal limits are 64 MiB and 128 MiB + 4 KiB respectively.
Native verification is qualified with systemd 257, not a promise of older
version compatibility or live lifecycle qualification.

AM05's `OpenReconciler` holds the publisher lock and supplies the guard.
`Reconcile` accepts an unchanged sealed generation and, when a reader is
configured, its matching latest complete snapshot and scheduled/manual flag.
Removal diffs use the reader's two separate scheduled observations; pending
confirmation preserves evidence, while downstream failures reset it.
Affected active/activating/deactivating mounts or queued mount/automount jobs
defer the entire candidate, including independent additions. There is no force
option, mount stop/remount or helper invocation.

Verified staging journals precede old-trigger quiescence. Only affected owned
automounts are stopped, with final job results and mount/job rechecks before
publication. A successful changed batch requests one reload, verifies retired
definitions and effective desired origins/targets/options/timeouts, starts
automounts only, verifies final state, then acknowledges publication commit.
Mounted What/Type/Options can reflect normalized kernel mountinfo: those are
not compared with inactive configuration text. Healthy no-ops perform zero
durable writes, reloads or start/stop requests. Inactive healthy-mount triggers
may be repaired without rewriting/reloading; mount failures remain observed
health instead of inducing repeated trigger repair.

The go-systemd adapter uses fixed local EXTERNAL-authenticated bus connections,
checked sender-restricted completion matches and subscription before job
submission, a pinned unique manager owner (restart/job-ID reuse fails closed),
buffered lossless completion registration, `fail` job mode and
120-second limits. Only final `done` results succeed. Lost replies/disconnects
cause a fresh connection and observation before rollback. New/changed triggers
are quiesced only with inactive mount partners; busy mounts/jobs retain the
journal and `RecoveryRequired`. Safe rollback reloads/restores the old triggers
before journal acknowledgement. Cancellation permits bounded detached recovery,
not forced unmount. Desired/published content/source/policy hashes, observed
health and pending targets are separate in `ReconcileResult`; private effective
configuration is never a public health/log payload.

Do not treat a rendered plan or file publication as active mounts. Compiler,
renderer, collision or publication failures must reset reader removal evidence.
NFS/CIFS Kerberos support remains an independently provisioned kernel/helper
requirement; the LDAP machine TGT is not a filesystem credential.

AM06 starts one serialized, cancellable worker promptly, with +/-10% bounded
jitter and exponential failure backoff from one second to the refresh interval.
Credential-generation notifications and explicit retries are coalesced; only
scheduled reads count toward removal confirmation. Pending removals/active
targets wait for the regular poll interval. Credential retirement cancels scans;
publication shares the reload gate without holding identity admission locks.
Recovery is attempted before directory work, including after interrupted
publication. Outages never replace units with an empty plan. Disabled startup
and normal shutdown preserve persistent units and boot links.

The existing runtime status and JSON `/metrics` observation includes an
`automount` component only when enabled: state, generation, desired/applied
content/source/policy hashes, attempt/success/retry timestamps, success age,
map/entry/unreferenced/unit/change/pending counts, publication/reload counts and
durations, aggregate mount/automount health and bounded error codes. Private
options, credentials and provenance are not exported. Automount degradation
does not change identity-listener readiness.

```bash
sudo adctl automount plan --config /absolute/path/to/config.yaml
# Stop the automount-enabled daemon before explicit removal:
sudo adctl automount cleanup --config /absolute/path/to/config.yaml
```

`plan` requires enabled policy and performs live protected machine-keytab LDAP
reads. With no persistent cache/discovery/listener owners, it compiles a complete
candidate and inspects strict private ownership plus local conflicts/active jobs.
Structured JSON lists additions, changes, removals and pending targets; removals
remain subject to scheduled confirmation. It never creates directories, locks,
state or units, cleans journals, subscribes, loads units, reloads or submits jobs.
It is an advisory snapshot, not a reservation; pending journals refuse planning.
Unlike `--check-config`, it needs credentials, root, AD and systemd access.

`cleanup` parses configuration offline and does not resolve join metadata,
read keytab/credential contents or contact LDAP. The fixed ownership lock
refuses a running automount worker. Whole-set inode/bytes/origin and inactive
mount/job preflight precedes trigger quiescence; an interrupted journal is first
recovered after checking both generations for busy mounts/jobs. Exact owned
removal is journaled, followed by manager reload and retirement verification.
Conflicts preserve evidence; target directories and credentials are never
removed. Repeated successful cleanup is a no-op. Live disposable-VM,
sandbox/platform and reboot qualification remain AM07.

Enabled policy requires an explicit OU DN and 1-64 unique canonical absolute
mount roots (not `/`). Root paths are limited to 4096 bytes. Schema is explicitly
`rfc2307bis`, `nis` or `sun`; master map defaults to `auto.master` and is limited
to 255 bytes. Defaults and duration ranges are in the design specification.
Filesystem types are a nonempty unique subset of `nfs`, `nfs4`, `cifs`, `ext4`,
`xfs`, `btrfs`, `iso9660` and `none`; the default subset is `nfs,nfs4,cifs`.
These are compiler policy choices, not a claim that mounting is implemented.
Enabled sync uses machine-keytab credentials, not LDAP simple-bind credentials.
It is independent of winbind and LDAP/DNS/Kerberos listener enablement.

Unknown fields, nulls, aliases/merges, invalid durations/DNs and invalid
root/type lists are rejected even when the block is disabled. Required
enabled-only fields may be omitted in a disabled block. Omitted and disabled
policy retain existing runtime selection, defaults and effective planning JSON.
Windows rejects enabled sync and retains its previous defaults when disabled.
Every automount policy change requires restart; ordinary supported same-account
LDAP/Kerberos changes remain reloadable when automount policy is unchanged.
The eventual feature will preserve owned units when sync is disabled or adbind
stops; removing them will require a separate explicit cleanup operation.

Windows credential backends (W18): `kerberos.credential_backend: keytab` is
optional and preserves the existing default. `sspi` remains planning-only;
foreground startup, service enable and reload reject it before reading credentials.
Windows domain membership still does not replace the required approved keytab.
Backend/account changes require restart or transactional re-enable; same-account
keytab rotation can still replace a validated generation. New installation
manifests pin backend/account ownership, and pre-W18 executables reject those
manifests; use matched daemon/controller versions rather than an in-place downgrade.

W19 has a dormant, offline-tested native SSPI transport adapter, not a deployable
SSPI service. `credential_backend: sspi` still fails explicitly before credentials
or network acquisition. Do not replace the virtual service account with LocalSystem,
export machine secrets, weaken LDAP policies or treat cross-build/mock results as
native certification. Activation requires fresh consenting target-host evidence
for actual machine authority, enforced channel binding and encrypted payloads,
rotation/recovery and native resource/time limits. Existing keytab deployment,
foreground operation and password-confirmation behavior are unchanged.

## Windows native qualification commands (W19)

The qualification matrix includes Server 2019/2022/2025 and Windows 11 amd64.
The consenting read-only preflight on `labd1-node01` identified Server 2019
Datacenter build 17763.9245, domain membership and reachable DC TCP ports
88/389/636. This is prerequisite evidence, not proof of TLS trust, channel
binding, native machine credentials or sealing. Earlier kernel-version-only
lab records do not establish a Windows 10 product edition.

**Available now:** native ABI/buffer/identity-refusal tests and the portable
SSPI/LDAP/credential-scope regression tests, executed as ordinary processes.
They do not require administrator privileges or contact live AD; elevation
does not turn ordinary-process tests into actual virtual-account tests.
A separate [test-only SCM harness](pkg/sspimachine/qualification_windows_test.go)
now creates its own isolated virtual-account service when explicitly selected
and consented. Do not register the executable manually as a service or attempt
`credential_backend: sspi` production service enable. Production SSPI remains
unavailable.

Build a separate, credential-free test bundle from the approved source revision
on the Linux build host; do not add test binaries to production release ZIPs:

```bash
out="$HOME/adbind-w19-native-tests"
mkdir -p "$out"
```

Run each build separately and stop if it fails:

```bash
env -u GOROOT GOOS=windows GOARCH=amd64 GOTOOLCHAIN=go1.26.11 GOFLAGS=-p=1 \
  go test -c -trimpath -o "$out/sspimachine.test.exe" ./pkg/sspimachine
env -u GOROOT GOOS=windows GOARCH=amd64 GOTOOLCHAIN=go1.26.11 GOFLAGS=-p=1 \
  go test -c -trimpath -o "$out/ldaptransport.test.exe" ./pkg/ldaptransport
env -u GOROOT GOOS=windows GOARCH=amd64 GOTOOLCHAIN=go1.26.11 GOFLAGS=-p=1 \
  go test -c -trimpath -o "$out/credentialbackend.test.exe" ./pkg/credentialbackend
```

After all three builds pass, archive them and communicate the archive SHA-256
through a trusted channel:

```bash
python3 -m zipfile -c "$out.zip" "$out/sspimachine.test.exe" \
  "$out/ldaptransport.test.exe" "$out/credentialbackend.test.exe"
sha256sum "$out.zip"
```

Transfer the verified bundle
manually; the preflight authorization does not authorize remote file uploads,
service creation or test execution.

The following commands may be run in an elevated PowerShell terminal after
approving the local native/offline tests. Replace the source path and trusted
archive hash. They create a new administrator/SYSTEM-only staging directory,
verify the archive before extraction and retain individual test transcripts.
The local Go 1.25.6 installation is not used: the executables contain the build
host's pinned Go 1.26.11 runtime.

```powershell
$ErrorActionPreference = 'Stop'
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run this staging procedure in an elevated PowerShell terminal.'
}
$archive = 'C:\Users\user01\Downloads\adbind-w19-native-tests.zip'
$expectedHash = '<trusted-archive-sha256>'
if ($expectedHash -notmatch '^[0-9a-fA-F]{64}$') {
    throw 'Set the SHA-256 obtained from the trusted build host.'
}
$stage = 'C:\ProgramData\adbind-w19-native-tests'
if (Test-Path -LiteralPath $stage) {
    throw 'Staging path already exists; preserve previous evidence and choose a new path.'
}
New-Item -ItemType Directory -Path $stage | Out-Null
$acl = New-Object Security.AccessControl.DirectorySecurity
$acl.SetSecurityDescriptorSddlForm('O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)')
Set-Acl -LiteralPath $stage -AclObject $acl
$stagedArchive = Join-Path $stage 'native-tests.zip'
Copy-Item -LiteralPath $archive -Destination $stagedArchive
if ((Get-FileHash -LiteralPath $stagedArchive -Algorithm SHA256).Hash -ne $expectedHash) {
    throw 'Archive checksum mismatch; do not extract or execute.'
}
Expand-Archive -LiteralPath $stagedArchive -DestinationPath $stage
foreach ($name in @('sspimachine', 'ldaptransport', 'credentialbackend')) {
    $exe = Join-Path $stage "$name.test.exe"
    $log = Join-Path $stage "$name.log"
    & $exe '-test.v' '-test.count=3' '-test.shuffle=on' '-test.timeout=120s' *> $log
    $result = $LASTEXITCODE
    Get-Content -LiteralPath $log
    if ($result -ne 0) { throw "$name failed (exit $result); retain $log." }
}
Write-Host "Native/offline tests passed; evidence retained in $stage."
```

Do not delete evidence until it has been collected and reviewed. Successful
ordinary-process execution proves only these native/offline checks, not the
W19 exit gate. Positive virtual-account acquisition and protected live AD
traffic require the dedicated SCM harness and separate scoped authorization
for a temporary service and its exact cleanup. Machine-password/TGT rotation,
fault injection, reboots and policy changes remain separately authorized work.
No command above installs a service, resets an account, exports a secret,
changes firewall/DC policy or opens the production SSPI gate.

### Consenting live SSPI SCM qualification

The user separately authorized the W19 harness, upload and manual elevated
execution on `labd1-node01`, against `labd1dc01.eu.example.com` and
`labd1-sdc19.eu.example.com`. That consent permits only uniquely named
`adbind-w19-*` temporary virtual-account services and read-only native Kerberos
LDAP tests. It does not cover other hosts/DCs, production instances, password
rotation, ticket purges, reboot, fault injection, or host/firewall/DC-policy
changes. The protocol probes below corrupt only their task-owned bindings or
decrypt task-owned response copies; they do not alter DC policy or inject
network outages.

Build a fresh `sspimachine.test.exe` from the approved source with the command
above, obtain its SHA-256 separately from the verified archive, and use a new
protected tools staging directory. Do not reuse the earlier offline executable:
it does not contain the live SCM harness. After the archive hash verification,
protected staging and extraction shown above, run:

```powershell
$stage = 'C:\ProgramData\adbind-w19-scm-tools'
$exe = Join-Path $stage 'sspimachine.test.exe'
$expectedExeHash = '<trusted-qualification-executable-sha256>'
if ($expectedExeHash -notmatch '^[0-9a-fA-F]{64}$' -or
    (Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash -ne $expectedExeHash) {
    throw 'Set and verify the executable SHA-256 from the trusted build host.'
}
$log = Join-Path $stage 'scm-qualification.log'
& $exe '-test.run=^TestW19NativeMachineQualification$' '-test.v' `
    '-test.count=1' '-test.timeout=240s' `
    '-w19-consent=temporary-service-and-read-only-ad' `
    '-w19-domain=eu.example.com' `
    '-w19-dcs=labd1dc01.eu.example.com' `
    "-w19-exe-sha256=$expectedExeHash" *> $log
$result = $LASTEXITCODE
Get-Content -LiteralPath $log
if ($result -ne 0) { throw "Live SCM qualification failed (exit $result); retain $log." }
```

The command selects the reviewed current-DC strict scope. To characterize the
legacy endpoint under the separately approved scope, use
`-w19-dcs=labd1dc01.eu.example.com,labd1-sdc19.eu.example.com` and retain its
complete results. The reviewed legacy trial passed all positive transport,
identity, sealing and replay/tamper checks, but accepted missing/wrong channel
bindings; that two-DC campaign correctly failed. This is not a reason to remove
negative probes, downgrade protection or claim a strict legacy PASS. Current-DC
strict qualification passed all 13 required cases, with handles settled at 280,
maximum case 66.332ms and maximum native API group 3.938ms.

The harness validates consent/elevation/domain/DCs and the exact executable
hash before creating a fresh manual-start virtual-account service. Its copied
executable has administrator/SYSTEM ownership and service read/execute-only
access; only the separate evidence directory grants service write access.
It does not adopt or reconfigure existing instances or register Event Log
providers. Successful cleanup confirms deletion of the exact task-owned
service and removes its copied executable; protected `report.json` evidence
is retained under the unique `C:\ProgramData\adbind-w19-*\data` path logged by
the test.

For each approved DC, the campaign records 13 cases: three fresh contexts for
each of StartTLS, LDAPS and GSS-only sealing, plus missing/wrong channel-binding
refusals for each TLS variant. Each positive context verifies the actual
computer principal, enabled AD object SID/GUID and exact DC; GSS-only contexts
must perform at least three native encrypted writes/reads. Replay and tamper
probes must produce native cryptographic refusal, not expiry or a local
validation error. Negative TLS cases require a real LDAP result 49 after
successful positive controls. If the DC accepts missing/wrong bindings, the
checkpoint fails; it never changes policy or silently removes that criterion.
If controls fail, the corresponding negative requests are withheld while
other planned positive evidence is collected.

Cold initialization is recorded separately: three complete positive-only
warmup cycles cover every DC/transport, verify cleanup and identical authority,
and require the last two cycle endpoints to stay within +16 handles of the
first cycle endpoint. The campaign then uses one fixed post-warmup baseline;
it never advances that baseline after individual cases. The first native trial
observed cold process handles increasing from 115 to a settled 278, so a
pre-initialization baseline cannot measure steady-state native cleanup.
The warmup is not permitted to mask ongoing growth or failed protected reads.

Recorded limits are ten seconds per case, five seconds per native API group,
and at most 16 additional process handles relative to that fixed post-warmup
baseline across the campaign. These finite-run measurements are not
soak/rotation proof or a preemptible Windows API guarantee. The service has a
90-second cooperative campaign deadline, its test process a 120-second
timeout, and the controller a 150-second watchdog. Cleanup attempts graceful
stop before any last-resort termination; only a retained process handle whose
image and actual token match this task's executable and virtual SID may be
terminated. Forced termination always fails qualification. If ownership or
cleanup cannot be verified, the test reports recovery required and preserves
the isolated executable instead of touching another process/instance.

Return the complete transcript and retained JSON, including failures, for
review. No live PASS is inferred from successful cross-compilation, the
earlier offline PASS, or a partially successful campaign. Other target OSes,
rotation/recovery, two-hour soak/100 restarts, and production integration
remain separate W19/W21 gates.

## Windows dedicated-account planning and qualification (W20)

W20 is **in progress**, not qualified for production. Windows `adctl join`
supports non-mutating `--dry-run` planning and local `join status` inspection;
live requests fail before
prompting for credentials or contacting AD. Windows OS domain join/rejoin and
host-account reset remain unsupported. Linux join is unchanged.

```powershell
adctl.exe join --dry-run --json --domain ad.example.com `
  --server dc01.ad.example.com --account 'ADBIND-PROXY01$' `
  --ou 'CN=Computers,DC=ad,DC=example,DC=com' `
  --user provisioner@ad.example.com `
  --keytab 'C:\Provisioning\adbind-inputs\machine.keytab' `
  --ownership-record 'C:\Provisioning\adbind-inputs\ownership.json'
```

For convenient planning on a host with a suitable DNS domain:

```powershell
adctl.exe join --dry-run --json --user provisioner
# Omit --user to prompt for a username in an interactive terminal.
```

Missing inputs are resolved as follows:

| Option | Windows default |
|---|---|
| `--domain` | Physical host DNS domain; prompt if absent or unsuitable. No usable host domain is guessed. |
| `--server` | An in-domain port-389 DC from `_ldap._tcp.dc._msdcs.<domain>` SRV records, respecting priority and resolver-weighted ordering. Discovery is bounded to 10 seconds or a shorter `--timeout`; failure requires an explicit server. |
| `--account` | `_<SHORTNAME>$`, distinct from the Windows host account. No truncation: hosts with a 15-character shortname require an explicit dedicated `--account`. |
| `--ou` | `CN=Computers` beneath the domain's `DC=...` naming context. This does not grant permission to create accounts there. |
| `--user` | Interactive username prompt. Unqualified names receive `@<UPPERCASE-REALM>`; existing UPNs and `DOMAIN\user` are preserved. |
| `--keytab` | `%ProgramData%\adbind-provisioning\secrets\adbind.keytab`. |
| `--ownership-record` | `ownership.json` beside the keytab. With only an explicit ownership path, a new operation defaults to `adbind.keytab` beside it. |

Explicit options override discovery. Noninteractive callers must provide any
domain/username that would otherwise prompt; redirected stdin is not consumed.
Prompts use stderr, leaving JSON stdout clean. Host API errors are reported,
not silently replaced with a guessed domain.

Dry-run consumes no password, creates no files or directories, performs no
LDAP/KDC authentication or AD object lookups, and reports `permission: unverified`.
It may perform read-only DNS SRV discovery when `--server` is absent.
The default provisioning directory is separate from managed service credentials;
join never replaces installed service inputs directly. Use separate explicit
private paths for multiple dedicated accounts/services. Later service enable is
the separately validated installation step.
The keytab and ownership record must share a private local-drive directory.
Adoption and rotation additionally require exact SID/GUID and
`--acknowledge-account-change`. Resume accepts an operation ID and resolved
domain/DC/authority/ownership path, without inventing new-operation account/OU/keytab
options. Supply the recorded owning `--server` explicitly: discovery may choose
a different DC, which must fail the exact recorded-plan check, not silently
redirect recovery. None of these live modes is enabled by supplying an
acknowledgement; the production gate precedes defaults, discovery and prompts.

### Local ownership and recovery inspection

Run in an elevated console with an existing private provisioning directory:

```powershell
# Validate only the published ownership record and its current keytab.
adctl.exe join status --json `
  --ownership-record 'C:\Provisioning\adbind-inputs\ownership.json'

# Inspect the latest journal and retained candidate for one exact operation.
adctl.exe join status --json `
  --ownership-record 'C:\Provisioning\adbind-inputs\ownership.json' `
  --operation-id '<32-lowercase-hex-operation-id>' --timeout 10s
```

Status always emits schema-versioned JSON. The default timeout is 10 seconds,
with a permitted range of 1-30 seconds. Omitting `--ownership-record` selects
`%ProgramData%\adbind-provisioning\secrets\ownership.json`, without domain/DC
discovery or username prompts. It requires the already-existing anchored
Administrators/SYSTEM-only directory and lifecycle lock, refuses an active
operation, and never creates a directory, lock, journal or ownership record.
Unsafe ACLs, reparse points, hardlinks and conflicting paths fail closed.
Inspection reads bounded credential artifacts only for hash/principal/KVNO/AES
validation, clears its byte buffers, and never exports their contents.

Without `--operation-id`, `scope: published_ownership` describes only the last
published ownership/keytab pair. It does **not** scan for later failed operations
or imply that retained candidates are usable. Supply the operation ID reported
by a failed attempt to inspect its recovery journal, including ambiguous
creation before an object identity was confirmed.

`status: published_local` and `valid_aes_local` mean local evidence only.
Historical published operations can report `superseded_local` and
`newer_published_generation` when their retained candidate is valid and a newer
owned generation accounts for the current keytab. Published generation/operation
fields identify that replacement; a hash mismatch without such proof is an error.
An interrupted mutation/publication reports `recovery_required` with a nonzero
exit, even if its candidate is valid. Missing, unreadable, mismatched or malformed
required artifacts report errors, never a success-shaped empty result.

Every status reports `read_only: true`, `remote_state: not_checked`,
`replication: not_checked`, `live_join: unqualified` and `service_action: none`.
Recorded object GUID/SID/USN/KVNO are journal values, not fresh directory state.
This command cannot determine whether an AD account is disabled/deleted/expired,
validate AD replication, rotate credentials, resume production provisioning,
or install/restart/check readiness of a service. Use `adctl service status` for
the separate installed-service view.

### Secure input behind the live qualification gate

The live CLI orchestration is wired but **still unavailable in production**:
the qualification gate runs before validation, authority input or mutation.
When separately qualified, its validation path requires local elevation and
the currently supported joined-domain host proof before the secure console
prompt. Acknowledgements do not bypass that gate.

The shared authority reader used by the native harness accepts only interactive
terminal input with echo disabled; redirected stdin and plaintext-line fallback
are refused without consuming input. There is no password argument, environment
variable or password-file option. Leading/trailing password whitespace is
preserved; empty input and inputs exceeding 4096 bytes are refused. Prompt/read
failures are sanitized, and returned password buffers are cleared on every
completion path. Go/runtime/native copies cannot be promised immediate erasure.
Cancellation is checked before prompting and after input; no background console
reader is abandoned. Console input itself must finish or be interrupted by the
operator before the command can continue; the AD lifecycle deadline begins
after input, not while waiting for it.

The wired result path preserves schema-versioned failure/recovery output when
operation identity is available and still returns nonzero. Gate/validation/input
failures do not fabricate operation results. These interfaces and offline tests
do not authorize live mutation or qualify minimum delegation.

The final operator checkpoint also passed native Server 2019 validation: sixteen
selected input/status/CLI/publication test functions each passed ten repetitions
without failures/skips, followed by local-only production-CLI inspection of the
retained published and superseded fixtures. This confirms the local operator
surfaces only; no AD authentication or service lifecycle work was performed.

The test-only `TestW20ManualLifecycle` is restricted to manually elevated
execution on the consenting Server 2019 lab `labd1-node01`, the current DC
`labd1dc01.eu.example.com`, and freshly absent `ADBW20T01$`/`ADBW20T02$` in
`CN=Computers,DC=eu,DC=example,DC=com`. Existing accounts are never implicitly
adopted. Enter the explicit delegated authority's password in the test's secure
terminal prompt; never put a password in arguments, environment, config,
transcripts or chat. Local elevation does not grant AD authority. Provisioning
uses verified StartTLS with explicit authority; candidate validation independently
uses selected-DC AES TGT and mutually authenticated GSS-sealed machine LDAP.
No Windows host-secret export, implicit service installation, SPN management or
policy changes.

Authority must have the separately delegated container/account rights for new
computer creation, the relevant new-object attributes, password reset and
enabling the owned new account, plus reading identity/version attributes.
Domain Admin membership is not a prerequisite.

Operations have a default 60-second/max-five-minute deadline and a separate
30-second compensation budget. Non-secret immutable stage journals and private
candidate/backup keys are retained under an anchored Administrators/SYSTEM-only
directory. Publication preserves prior inputs until positive validation and
requires the expected generation/hash. It never installs/restarts a service:
subsequent `service enable` is a separate operation validating service-SID access.
Replication readiness is explicitly **selected DC only**, not a claim that all
DCs already accept the new password. Rotation cannot roll back a changed AD
password using an old local keytab.

The approved initial LDAP adapter intentionally refuses automatic rollback
deletion: verified read-only rootDSE on the selected DC does not advertise
standard assertion control `1.3.6.1.1.12`, and a read-then-delete would not prove
the required unchanged-object condition at the mutation boundary. Such failures
return nonzero `recovery_required`, retain evidence, and require separately
acknowledged administrator cleanup of the exact owned disposable object.
Resume can validate and publish a proven retained candidate; it cannot create
an object, reset a password or guess lost keys. An authenticated USN advance is
accepted only when bounded same-object replication metadata accounts for the
current USN and proves that only server-maintained `lastLogonTimestamp` changed.
Other remote version/identity changes remain failures.
Missing/ambiguous evidence requires administrator reconciliation, not blind retry.

Isolated Server 2019/current-DC qualification has passed exact retained-candidate
resume, duplicate refusal, owned rotation/adoption, and publication-refusal
recovery without another password write. Separately authorized testing under the
actual `NT SERVICE\adbind-w20-t01` account also passed protected directory GUID/SID
proof, loopback-only listeners, restart/logging and source preservation. The
temporary service and managed roots were removed and their absence verified.
Elevated native private publication, hardlink rejection and genuine partial
publication/recovery tests each passed ten times, with no skips.

These runs used an authority with broader AD administrative privileges; they
**do not qualify minimum delegation**. Production join remains gated.

### Minimum-delegation requirements for administrator review

This is a review plan, **not authorization or executable instructions to change
AD permissions**. The current lab consent does not authorize new ACLs, policy
changes, a new authority account or a new container. Agree and authorize those
separately before modifying the fixed-scope qualification harness.

Use a dedicated non-administrative provisioning identity and an empty isolated
qualification OU, for example
`OU=ADBind-W20-Qualification,DC=eu,DC=example,DC=com`. It must contain no Windows
host or production service accounts. Keep local elevation separate from AD
authority: the administrator runs the tool locally, while the console prompt
supplies the explicitly delegated AD identity.

**Do not grant creation rights across `CN=Computers` to claim name-limited
delegation.** A normal computer-class Create Child ACE is scoped to the container
and object class, not to the two permitted account names. An isolated OU bounds
that permission; the harness additionally enforces its approved names/DC/host.
An administrator precreating objects is not a substitute for testing delegated
new-account creation.

| Permission | Bounded scope and purpose |
| --- | --- |
| Create Child, computer class only | The dedicated qualification OU itself; no permission to create users, groups, OUs or objects elsewhere. |
| List/read the OU and computer identity properties | Confirm the approved container, duplicate-name absence, owning object and recorded version. Ordinary read-only domain/rootDSE/host-account discovery must also work. |
| Write the provisioned account's named attributes | Only descendant disposable computer objects: `sAMAccountName`, `userPrincipalName`, `description`, `msDS-SupportedEncryptionTypes`, and `userAccountControl`. The initial Add also sets `cn` and the computer object class; do not turn this into a general rename/class-change grant. |
| Reset Password extended right | Only descendant disposable computer objects, for the verified-TLS `unicodePwd` replacement. This is Microsoft's [User-Force-Change-Password](https://learn.microsoft.com/en-us/windows/win32/adschema/r-user-force-change-password) right, GUID `00299570-246d-11d0-a768-00aa006e0529`. Do not substitute All Extended Rights. |
| Read identity/version/ownership metadata | Include `objectClass`, `objectGUID`, `objectSid`, `sAMAccountName`, `userAccountControl`, `uSNChanged`, `msDS-KeyVersionNumber`, `msDS-SupportedEncryptionTypes`, `description`, and [msDS-ReplAttributeMetaData](https://learn.microsoft.com/en-us/windows/win32/adschema/a-msds-replattributemetadata). This is non-secret per-attribute replication metadata, not permission to replicate directory secrets. |

Do not delegate password reset or attribute writes to the Windows host, other
containers or unrelated accounts. Do not grant Domain/Enterprise Admin,
GenericAll, Write DACL/Owner, group-membership management, directory-replication
secret access, SPN/DNS-hostname management, or domain password/lockout-policy
changes for this workflow. Explicit administrator cleanup can remain separate:
the provisioning identity does not need Delete Child/Delete Tree or automatic
rollback rights.

Have the administrator resolve attribute/class GUIDs against the actual schema,
review existing and inherited ACEs (including creator-owner rights), and record
effective scope and the authority's lack of broader privileges. Do not assume
that adding narrow ACEs removes already inherited broad access. Do not rely on
or increase machine-account quota as proof of bounded delegation.

After scope approval, qualify fresh creation, enabling, AES derivation,
independent machine LDAP, rotation and recovery using that identity, without
elevated AD credentials. Confirm that writes outside the test OU and changes to
the host account are denied; any attempted negative write test needs its own
explicit authorization and nonproduction target. Retain non-secret results and
effective-permission evidence, never passwords/keytabs. The current disposable
names already exist in `CN=Computers`: review their exact GUID/SID and approve
cleanup separately before reuse. Do not move/take over existing objects or
silently expand the current harness's container scope.

The initial native adapter requires a domain-joined host so that its existing
Windows computer SID/GUID can be confirmed and excluded. This restriction is
not a new requirement for the existing keytab daemon/deployment path. Unjoined/
cross-domain provisioning, broader native failure-boundary qualification,
operator cleanup/recovery qualification, complete production CLI integration
and the remaining W20 exit gates are still pending. A finite isolated test
must not be presented as completed W20 or release qualification.

## Windows proxy service and foreground (W16)

Windows supports the DNS/Kerberos/LDAP proxy profile, not winbind sockets or
Linux resolver/Kerberos/SSH file ownership. Linux instructions follow below.
Use the versioned Windows amd64 ZIP and [windows.yaml.example](windows.yaml.example);
[config.yaml.example](config.yaml.example) remains a Linux example. W17 release
certification is separate from building/installing an implementation package.

### Clean service installation

1. Verify the downloaded ZIP's published SHA-256 checksum/provenance before
   extracting to a new directory. Inspect `manifest.json` and `SHA256SUMS`;
   never combine unknown files from an earlier installation. The two command
   SBOMs describe the exact linked dependencies. Packages are not implicitly
   Authenticode-signed.
2. Run both `.\adbind.exe --version` and `.\adctl.exe --version`; versions must
   match the package manifest. Provider messages are embedded in each executable,
   so no workstation DLL/resource files are required.
3. Copy the public Windows example to a provisioning config and set the actual
   AD DNS domain. Provision an approved usable AES machine keytab separately.
   Domain membership does not provide/export one; neither command resets AD
   credentials or modifies domain policy.
4. From an **elevated** PowerShell terminal:

```powershell
.\adctl.exe service enable --config "C:\Provisioning\proxy.yaml" `
  --binary "$PWD\adbind.exe" --keytab "C:\Provisioning\machine.keytab" `
  --require-ready
.\adctl.exe service status --require-ready --json
.\adctl.exe service show --json
.\adctl.exe service log --lines 100 --priority warning..debug
```

Secure provisioning secret inputs for SYSTEM/Administrators and the provisioning
account only. Enable snapshots bounded inputs and verifies a TGT plus protected
LDAP under `NT SERVICE\adbind`; it never copies a password from a config.
The protected installation/state/input ACLs are created transactionally. Do not
install with `sc.exe create`, copy binaries into owned roots by hand, run as
LocalSystem, or repair rejected ACLs by opening access to Users/Everyone.

Listeners default independently to loopback DNS 53, Kerberos 88 and LDAP 389.
Change `listeners.*.port` for conflicts; bind failures are explicit degraded
status and bounded retry, not process success/readiness. Non-loopback listeners
require explicit client CIDRs and LDAP client protection. Loopback LDAP may
be unbound/plaintext; upstream LDAP still requires verified TLS or actual
GSSAPI confidentiality. Omitted local TLS identity is generated privately.
For AD without usable TLS trust, deliberately select `ldap.protection: gss_seal`
and `ldap.use_tls: false`; password binds still independently require verified TLS.
Add an AD CA bundle when host/enterprise trust cannot validate DC certificates.
No global CA-store or firewall change is implied by enable.

### Standalone foreground execution

Use a distinct instance name and private state/log directories. No elevation is
required for current-user private fixtures and available listener ports. An
unregistered standalone process must disable Event Log and enable a private file
sink; startup never registers a provider or silently falls back between sinks.
Here is one protected root example (use a **new**, task-owned directory):

```powershell
$root = "$env:LOCALAPPDATA\adbind-foreground"
$sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
New-Item -ItemType Directory $root -ErrorAction Stop | Out-Null
icacls.exe $root /inheritance:r /grant:r `
  "*$($sid):(OI)(CI)F" "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F"
if ($LASTEXITCODE -ne 0) { throw "Private ACL provisioning failed" }
Copy-Item "C:\Provisioning\approved-machine.keytab" "$root\machine.keytab"
@"
runtime: {profile: windows_proxy}
domain: {dns_domain: ad.example.test}
kerberos: {keytab: '$root\machine.keytab'}
ldap: {use_tls: true, protection: tls}
listeners:
  dns: {port: 1053}
  kerberos: {port: 1088}
  ldap: {port: 1389}
logging:
  eventlog: {enabled: false}
  file: {enabled: true, path: '$root\logs\events.jsonl'}
"@ | Set-Content -Encoding UTF8 "$root\proxy.yaml"
.\adbind.exe --config "$root\proxy.yaml" --state-dir "$root\state" `
  --name adbind-manual --verify-credentials
```

Ctrl+C performs bounded drain; a duplicate state/control instance is refused.
Initial verification may be omitted to permit degraded offline startup, not to
disable upstream trust. The process uses the current user's identity, not the
installed service's virtual-account permissions; do not reuse managed state
directories or weaken their ACLs to make manual execution work.

Configured foreground CA bundles, TLS certificates and private keys must also
be private local inputs. Read opens are anchored from the drive root, reject
reparse ancestors and hard links, and hold validated input handles during each
bounded source pass. Public host/enterprise trust-store discovery remains
separate; do not weaken global CA permissions.

Foreground polls configuration/input fingerprints every two seconds. Only
same-account keytab credentials, outgoing LDAP trust/security and LDAP/auth/cache
policies can replace a generation. A replacement must successfully validate TGT
and protected machine LDAP within the bounded preparation deadline. Missing,
unsafe, malformed, changing or unverified inputs retain the active generation.
Publication disconnects old LDAP sessions and cancels/drains old operations;
clients must reconnect. A busy retirement budget rejects further publication.
Restart-only changes are explicitly rejected, not partially applied.
Changing listener certificate/key or syslog TLS file contents at an unchanged
pathname also requires restart; a path-only comparison is not sufficient.

### Elevation, restart and risk acknowledgments

| Control | Requirement |
| --- | --- |
| Enable/update, disable, restart | Enabled administrator token; bounded lifecycle deadline |
| Show/status/local log reads | Owned inspection and applicable SCM/file/Event Log read permission; no mutation |
| Foreground start/Ctrl+C | Current-user private inputs/state and available ports; no implicit SCM/host changes |
| Listener, logging, domain/discovery, base DN, limits, host policy | Restart; foreground rejects live replacement |
| Managed credential/trust/policy/binary changes | Transactional `service enable`; never edit manifest-owned inputs |
| Foreground credential/trust/LDAP policies | Validated generation replacement; old LDAP sessions reconnect |
| `ldap_proxy.auth.mode: race` | `--acknowledge-auth-race-risk` for enable/foreground; more DC password submissions and lockout risk |
| Password cache enabled | `--acknowledge-password-cache-risk`; bounded recoverable bytes/verifier retention and stale offline acceptance |
| Firewall management | Separate explicit opt-in/elevation; not included in foreground startup or default enable |

The cache is off by default. Freshness, absolute offline acceptance, verifier
retention and recoverable-password lifetime are distinct: retention does not
extend positive acceptance, cache hits do not slide ages, and a verifier alone
cannot authorize a new live LDAP query. See the configuration/specification
before changing durations. Syslog defaults to TCP
`syslog.<ad-dns-domain>:514` when enabled; it is output-only, not a historical
query server.

### Migration, update and rollback

Keep the previous trusted package, approved source config/keytab and a verified
source backup outside the managed roots. Disable never deletes credentials,
manifest, certificates or diagnostic history. Moving from foreground to SCM
requires stopping the foreground instance and applying service enable from
the new package; do not copy its writable state/secret files into owned roots.

For upgrade or rollback, run the desired version's `adctl service enable`
with its `adbind.exe` and approved source inputs for the **same** instance name.
Enable verifies candidate ownership/inputs before publication and restores the
previous service/resources on failed validation. `--require-ready` additionally
requires every configured endpoint/DC role/sink, not merely an SCM Running state.
Keep compatibility with the existing ownership-manifest/control schema; an
unsupported schema/version is a blocking error, not a reason to delete roots.
Do not treat one successful lab install as the W17 OS/reboot/upgrade/soak gate.

## Linux LDAP cache proxy and host join

The [consolidated implementation notes](REFACTORING.md#as-built-structure-and-decisions)
describe the Linux LDAP cache proxy and host-join boundaries. Winbind remains
enabled by default and the LDAP cache proxy is independently optional. L01
provides configuration and L02 activates the shared engine:
`winbind.enabled` defaults true and `listeners.ldap.enabled` defaults false.
There is no separate `linux_proxy` profile. Existing Linux winbind/NSS/PAM
deployment remains unchanged when the new configuration blocks are omitted.

Validate the [Linux example](linux-proxy.yaml.example) without
credentials, network discovery, listeners or file creation:

```bash
adbind --config /absolute/path/to/linux-proxy.yaml --check-config
```

The single JSON report distinguishes effective policy from runtime availability.
Success requires publishing the complete newline-terminated JSON report;
failed, zero-progress and short output writes return an error without retrying
the report. A pre-canceled command stops before reading the configuration.
New `winbind`, `identity_queries`, `listeners`, `ldap_proxy` and `logging` blocks select the shared
Linux engine, including explicitly disabled/default-valued blocks. An explicit
`--state-directory` also selects it for legacy YAML.
`--check-config` does not verify keytab usability, TLS trust or AD readiness.

### Identity query endpoints (LQ02-LQ05)

The [query protocol design](LINUX_QUERY_PROTOCOL_DESIGN.md#73-implemented-lq02-lifecycle-boundary)
has an owned multi-endpoint lifecycle and source-derived native winbind and
SSSD NSS/idmap queries. New endpoints are opt-in and qualified synthetically only on Linux amd64
for the exact eight IDs in the [frozen catalog](pkg/protocol/testdata/query_profiles/catalog.json).
New declarations and their enumeration default disabled:

```yaml
identity_queries:
  endpoints:
    - name: native-winbind
      enabled: false # Explicitly enable only the exact installed client tuple.
      kind: winbind
      path: /run/adbind-shared/query/native-winbind
      profile: debian12-amd64
      mode: "0666"
    - name: sss-nss
      enabled: false
      kind: sssd-nss
      path: /run/adbind-shared/query/sss-nss
      profile: debian12-amd64
      mode: "0666"
      limits:
        max_connections: 16
        max_workers: 8
  enumeration:
    enabled: false
```

Both profiles select an exact frozen client tuple, not just an upstream version.
Set `identity_queries.enumeration.enabled: true` to opt into bounded passwd/group
enumeration on the new endpoints. This is restart-only and does not change the
legacy codec. Each connection has independent passwd/group positions. Starts use
complete authoritative paged directory searches, not resident cache entries or
name indexes; directory unavailability, partial results and oversized inventories
are errors, never EOF. Snapshots are limited to 4,096 records and 512 KiB each,
including encoded-record accounting, and expire after 30 seconds absolute.
Reset/end/disconnect/shutdown release them; source changes or generation
retirement invalidate them and require reset. Stock clients retain complete
reply records across caller-buffer `ERANGE` retries.
Enumeration failure is deliberately not encoded as normal EOF: native winbind
closes the failed session without its EOF-shaped ERROR response; SSSD sends
header `EAGAIN` with no records, then closes the session. This preserves an
incomplete-enumeration result even in frozen SSSD default-plugin builds that
normalize other errno or socket failures to `NOTFOUND`. Disabled, denied,
unavailable, timed-out and over-budget enumeration follow this rule. Server
accounting retains the typed failure; successful exhaustion is not an error
counter increment. Reset on a new connection before restarting an interrupted
walk; no cursor or partial result survives the failed session.

No SSSD PAM/private/backend socket
or fake privileged winbind pipe is supported. `--check-config` reports effective
endpoints under `settings.identity_queries`, including codec gates and inherited
limits. An enabled unavailable profile makes `runtime_available` false; actual
startup fails before creating runtime state, rather than using the wrong parser.
Planning never binds, repairs directories, consumes activation descriptors or
reads credentials. Invalid policy is an error, not a partial successful plan.

`winbind.enabled` still independently defaults true. Its `socket_path` and
`protocol_version` translate to one `winbind-legacy` / `adbind-existing` endpoint;
the profile is reserved, not assignable to explicit new endpoints. Duplicate
names/paths, including collisions with legacy, are rejected even for disabled
declarations. At most sixteen explicit endpoints are accepted. All endpoint
topology, profiles, permissions, ownership, activation and limits are
restart-only, including changes to disabled declarations.

#### Query-only nslcd NSS endpoint (LQ07.2)

```yaml
winbind:
  enabled: false # Select this explicitly for query-only operation.
identity_queries:
  endpoints:
    - name: nslcd
      enabled: false
      kind: nslcd
      path: /run/adbind-shared/query/nslcd
      profile: debian12-amd64
      mode: "0666"
  enumeration:
    enabled: false
```

This is the **nss-pam-ldapd `libnss-ldapd`** module, whose NSS source name is
`ldap`; it is not PADL's older direct-LDAP `libnss-ldap`. Exact selected native
tuples are Ubuntu 22.04/24.04 amd64, Debian 12/13 amd64 and Debian 12 i386.
The latter is a real ELF32 module/caller, not an ELF64 program in a multilib
image. Rocky/Leap/Fedora nslcd modules and other server ABIs are unqualified.
The server remains qualified only on Linux amd64.

Original modules use their compiled socket pathname, commonly
`/var/run/nslcd/socket`; the example is an isolated adbind-owned endpoint, not
an automatic host integration. Coordinate any pathname mapping, original
daemon coexistence, NSS ordering and rollback explicitly. adbind neither
installs a module nor edits NSS/PAM files, replaces another daemon/socket, or
registers a host provider. Live host/AD qualification remains LQ08 work.
Retain local-file fallback: an individual NSS backend's complete absence
allows libc to continue to `files`, unlike an authoritative NSCD miss.
Administrator overrides such as `[NOTFOUND=return]`/`[UNAVAIL=return]` can defeat
fallback and are not supplied by adbind.

Passwd, group and supplementary-group queries use the same generation-owned
canonical POSIX mappings and nested memberships as the other identity adapters.
Passwords are `"*"` placeholders. Netgroups use the existing `netgroups`
policy; services/hosts/IPv4 networks use the existing individually enabled
RFC2307-AD policies below. No extra directory cache or LDAP connection owner is
created. These are public queries under verified peer/socket policy, not a
sensitive-family UID allowlist.

For nslcd, `enumeration.enabled` separately gates **all** `*_ALL` operations,
including enabled services/hosts/networks. This differs from SSSD's per-database
SET/GET/END controls. The complete source is preflighted before any success
header/record is written, bounded to 4,096 records/512 KiB snapshot accounting
and a 512 KiB record stream plus 12 bytes of framing. Strings are bounded to
1,024 bytes. Snapshot leases are released before network output. The client
retains the single response stream across get*ent/ERANGE calls; there is no
server cursor or second request on that connection. Source failures, expiry,
limits and unsupported operations close without a successful END, preserving
`UNAVAIL` rather than ordinary enumeration EOF.

Hosts return mixed IPv4/IPv6 addresses in one record; original clients filter
the requested family locally, with IPv4-only host enumeration. Networks are
IPv4 numeric NSS networks, not routes/CIDRs. Service wire ports are numeric
network-byte-order 32-bit values; public libc `servent.s_port` uses `htons`.
Flattened netgroups preserve empty-field wildcards and literal `-`/`*`.
Netgroup-all, aliases/ethers/protocols/RPC, CONFIG, shadow, PAM, password changes
and controls remain unsupported, including for root; no secret body is read.
Do not point PAM at this endpoint.

Admission is shared with all other endpoints. Baseline reservation is 2 MiB,
or 4 MiB with enumeration; each enabled optional database/netgroup adds 2 MiB
(12 MiB with all five options). Framing has the fixed read deadline; request
deadline covers lookup and the complete write, with disconnect/shutdown
cancellation. Status reports actual capabilities and metrics use `nss`.
See [source contracts and evidence](LINUX_QUERY_PROTOCOL_DESIGN.md#718-lq072-query-only-nslcd).
NSCD remains [explicitly deferred](LINUX_QUERY_PROTOCOL_DESIGN.md#717-lq071-nscd-deferred-pending-complete-host-nss-aggregation).

#### Public systemd userdb provider (LQ07.3)

```yaml
identity_queries:
  enumeration: {enabled: false}
  endpoints:
    - name: userdb
      enabled: true
      kind: userdb
      profile: fedora44-amd64
      service: io.adbind.UserDatabase
      path: /run/systemd/userdb/io.adbind.UserDatabase
      mode: "0666"
```

Provision the parent directory separately. Adbind owns only its provider socket,
not `io.systemd.Multiplexer`, `io.systemd.NameServiceSwitch` or another provider.
An explicit service must be a bounded `io.adbind.*` name matching the socket
basename; omission selects `io.adbind.UserDatabase`. Disposable paths with that
basename work for isolated qualification. Existing paths are not taken over.
Registration with a host's userdb discovery is an operator-controlled change,
not performed automatically by the daemon or qualified by synthetic tests.

This public Varlink endpoint implements `io.systemd.UserDatabase` user/group
records and membership queries. Names are literal canonical `name@dns-domain`,
not short local names or invented aliases; `realm` is not added. Numeric
selectors use the same explicit POSIX mappings as other adapters. When both
name and ID are supplied they must identify the same record.
Reserve noncolliding names and UID/GID ranges in the deployment: adbind's
cross-domain checks do not establish ownership against independent local
providers. The implementation never calls host NSS or the multiplexer.

Records contain only public POSIX fields, managing service, and canonical group
members; `incomplete: false` describes inherently public-only records. Root and
ordinary callers get the same projection, without secret, privileged, password,
authentication or mutation interfaces. Memberships reuse authoritative shared
flattened group records, including explicit primary-group members and the
existing directory nested/AD-primary policy; a POSIX primary GID alone does
not invent a membership edge. User-only, group-only and exact-pair queries work
without global enumeration. Unfiltered user/group/membership enumeration
requires the explicit enumeration flag and a complete certified inventory.
Core Varlink `GetInfo`/`GetInterfaceDescription` expose only the maintained
userdb and core service interfaces, without borrowing directory authority.
Empty GECOS is emitted explicitly; omission would make native clients substitute
the username. Colon-bearing GECOS is rejected because native decoders replace
colons with spaces; commas are preserved. Empty home/shell, nonabsolute or
colon-bearing home paths and non-normalized paths are rejected before any
positive stream: permissive native decoders otherwise silently substitute
defaults. Valid bare/relative
shells and trailing slashes retain the source value.

Messages are NUL-delimited bounded JSON over a persistent Unix stream.
Multi-result calls require `more: true`; each intermediate reply continues,
and the final actual item terminates the stream. No empty success terminator,
partial success on preflight failure, or unavailable-to-absence conversion.
Unknown optional filters receive `InvalidParameter` so original clients can
retry without those filters. Errors distinguish `NoRecordFound`,
`ConflictingRecordFound`, `BadService`, `EnumerationNotSupported` and
`ServiceNotAvailable`. One-way calls produce no reply.

Every connection reserves 8 MiB from the shared admission pool before reading,
including membership census/projection scratch even with enumeration disabled.
Requests are limited to 8 KiB including NUL; a complete reply stream is limited
to 512 KiB, with shared 4096-record/512 KiB census bounds. Framing deadlines,
request deadlines through final write, full disconnect/shutdown cancellation
and half-close-safe monitoring apply. Status includes the effective provider
service and actual capabilities; request metrics use `nss`.
See [implementation and qualification](LINUX_QUERY_PROTOCOL_DESIGN.md#719-lq073-public-systemd-userdb).

#### Offline capacity evidence (LQ08.1)

Run `make query-bench QUERY_BENCH_OUTPUT=/absolute/path/query-bench.txt` on a
Linux development host with the existing isolated-fixture dependencies.
It records its machine/toolchain/mode and runs three repetitions of 46
synthetic scenarios. Four public identity families use real disposable Unix
endpoints; extension component and shipped protected-cache measurements are
identified separately. No host provider registration or service migration is
performed. Warm/reconnect/refresh are distinct; neither cache misses nor a
fresh client imply cold OS/AD caches.

Reported latency, allocations, source work, sampled process resources and
post-drain measurements are evidence for that workload/machine, not recommended
production sizing or a universal SLA. Admission remains fail-fast and globally
bounded. Linux Unix peer monitoring additionally owns one eventfd per admitted
connection; account for both socket and wakeup descriptors when setting the
service's OS file-descriptor limit.
See [datasets, measurements, commands and remaining host/release work](LINUX_QUERY_PROTOCOL_DESIGN.md#720-lq081-offline-capacity-and-reliability).

#### Container deployment rehearsals (LQ08.2)

On a Linux development host, restore the eight immutable images in
`internal/querytest/testdata/query_deployment_images.json` and the original
nslcd/userdb package-extraction trees described by their frozen receipts in
`pkg/protocol/testdata/query_profiles/`. No download or package installation
is performed by this target. It requires noninteractive `/usr/bin/sudo`
access to `/usr/bin/docker` and the local Docker socket at
`/var/run/docker.sock`, original image compilers, and the existing isolated
runtime-fixture tools. Mount sources must be clean absolute paths without
commas, double quotes, or line breaks.

```sh
export ADBIND_NSLCD_CLIENT_INVENTORY=/absolute/path/nslcd/inventory.json
export ADBIND_USERDB_CLIENT_INVENTORY=/absolute/path/userdb/inventory.json
make query-deployment QUERY_DEPLOYMENT_OUTPUT=/absolute/path/deployment-normal.json
ADBIND_QUERY_REHEARSAL_RACE=1 make query-deployment \
  QUERY_DEPLOYMENT_OUTPUT=/absolute/path/deployment-race.json
```

Each restored inventory must match its existing pinned client tuples, except
for its local evidence directory. Output creation refuses an existing path;
use separate output paths to retain evidence.
Only the optional target runs containers; the unchanged maintained gate does
not opt into deployment mutation. Eight successful receipts are required for
`Complete: true`. A filtered test is debug evidence, not full qualification.

The target has no network or host-writable mounts. It mutates only disposable
container passwd/group/nsswitch files, synthetic service accounts and sockets.
Actual vendor libc clients, ordinary UID 65534, original SSSD and candidate
processes exercise ordering, outages, mmap bypass, migration, restart and
rollback. Five nslcd clients additionally exercise `ldap` NSS; six native
userdbctl tools exercise default provider discovery without selecting a service.
The remaining vendor extension tuples stay excluded. Receipts explicitly set
`BootedManager: false`; **this does not execute the packaged systemd units,
qualify automatic service restart, NSS-systemd/multiplexer integration or prove
a production host migration**.

**Operator handoff requirements, not automatic takeover:**

1. Preserve exact host NSS configuration/permissions and identify the original
   provider, socket owner, dependent services and local recovery accounts.
   Keep local bootstrap accounts resolvable; a listening socket does not prove
   directory/service readiness. Obtain a separately authorized rollback plan.
2. Observe a directory result actually reaching adbind, not only `getent`
   success. Test local collisions, authoritative misses and source outage.
   Native winbind and frozen Rocky/Fedora SSSD clients can map backend failure
   to NSS NOTFOUND; `[UNAVAIL=return]` is insufficient. `[!SUCCESS=return]`
   blocks those failures **and authoritative-miss fallback**. Select ordering
   and namespace policy deliberately; do not blindly replace host nsswitch.
3. For SSSD socket checks use `SSS_NSS_USE_MEMCACHE=NO` **before launching**
   a fresh caller. Compare normal warm output against bypass and actual
   candidate query/source counters. Restart long-lived clients as required;
   changing an existing process's environment is not a universal invalidation
   contract. This bypass neither flushes sysdb nor authorizes mmap/cache edits.
   The test also proves NSCD is absent from its namespace; a host must account
   for its own complete NSS/cache chain separately.
4. Stop the original provider and verify its processes/listeners are inactive.
   Provision trusted, non-group-writable candidate parent directories.
   A clean original shutdown can leave a stale socket; adbind still refuses
   ownership. Only a separately authorized operator may preserve/move the
   verified original pathname after checking its inode/type/ownership. Never
   unlink an arbitrary socket to make startup succeed. The test's simultaneous
   original/candidate cache control is **not** the safe handoff sequence.
5. Start adbind and require ready generation plus real public lookups, complete
   groups and source work. Test actual process outage/restart and the chosen
   fallback policy. Re-check local recovery identities and dependent services.
6. To roll back, stop/drain adbind, verify its owned socket disappeared, restore
   the original provider's authorized pathname/configuration and local
   bootstrap ordering, restart it and verify public identity/source recovery.
   Restore the preserved host NSS bytes and permissions and revalidate users,
   groups and service behavior. Do not overwrite a newly occupied socket.

Booted service-manager ordering, full host rehearsal and live AD qualification
remain required and uncompleted. See
[implemented controls and boundaries](LINUX_QUERY_PROTOCOL_DESIGN.md#721-lq082-container-deployment-rehearsals).

#### CI/release query qualification (LQ08.3)

[LINUX_QUERY_SUPPORT.json](LINUX_QUERY_SUPPORT.json) is generated from the eight
frozen reference profiles and the five nslcd/six userdb original-client
inventories. It publishes exact versions, caller ABI, binary/reference hashes,
extension availability and transport limits, not local evidence paths or raw
captures. `server: linux/amd64`, query-only scope, deferred NSCD and false
booted-host/live-AD qualification are mandatory. The design document and JSON
ship in all three validated platform archives; an arm64 archive is not native
query-client qualification.
The tuple's `nss_error_mode` records its frozen SSSD NSS build mode, not a
cross-provider fallback guarantee; retain the explicit native winbind/SSSD
NOTFOUND and fail-closed ordering controls described above.

```sh
go run ./cmd/release-package -query-support > LINUX_QUERY_SUPPORT.json
make query-support
```

Regenerate only after deliberately updating and qualifying frozen references.
The readonly gate compares exact canonical output. Packaging and complete
delivery validation also check source freshness, not merely JSON syntax.

The manual [qualification workflow](.github/workflows/query-qualification.yml)
requires administrator provisioning outside this repository:

1. Configure environment **`linux-query-fixtures`** with required reviewers,
   prevention of self-review, and deployment branches restricted to approved
   protected refs. Merely naming an environment in YAML does not establish an
   approval policy. Review the dispatched ref before approving execution.
2. Register a dedicated, trusted, preferably ephemeral Linux amd64 runner with
   labels **`self-hosted, linux, x64, adbind-query-fixtures`** and GitHub Actions
   Runner v2.327.1 or later for the Node.js 24 actions. Do not expose this
   Docker-capable runner to pull requests or unrelated workloads. Restore the
   eight exact immutable image IDs and both extraction trees described above;
   the workflow neither pulls replacement images nor treats missing fixtures
   as success.
3. Set environment variables `ADBIND_NSLCD_CLIENT_INVENTORY` and
   `ADBIND_USERDB_CLIENT_INVENTORY` as GitHub environment **configuration
   variables**, containing absolute runner-local inventory paths, not secrets.
   Allow noninteractive `sudo -n docker`. No AD credentials are required.
4. Dispatch explicitly. The readonly job serializes fixture use without
   cancellation, verifies runner/inventories/catalog, then measures capacity
   serially and executes one normal plus three independently instrumented race
   matrices. It uploads only a fresh private evidence directory on success,
   with capacity, provenance and four complete receipt aggregates. Failed or
   absent evidence does not become a qualifying artifact.

To execute the exact workflow shell locally against restored fixtures:

```sh
# Also export the two inventory paths shown in the container section.
export ADBIND_QUERY_WORKFLOW_TEST=1
export RUNNER_TEMP=/absolute/private/evidence-parent
export GITHUB_RUN_ID=local-query-check GITHUB_RUN_ATTEMPT=1
export GITHUB_OUTPUT="$RUNNER_TEMP/workflow-output.txt"
env -u TMPDIR -u GOROOT GOTOOLCHAIN=go1.26.11 go test ./internal/releasepkg \
  -run '^TestProductionQueryWorkflowCommands$' -v -count=1 -timeout=20m
```

The parent must exist; use a fresh run ID/attempt. Output-directory and receipt
creation refuse overwrites. This local rehearsal verifies the actual YAML
commands, not GitHub approval enforcement, artifact transport, OIDC provenance
or remote execution. No hosted workflow run or release promotion is implied.
Booted service-manager/full-host and live AD qualification remain open.

#### Sensitive extension caller policy (LQ06 prerequisite)

SSH public-key, sudo rule and selected InfoPipe queries use independent explicit
local UID allowlists:

```yaml
identity_queries:
  access:
    ssh:
      allowed_uids: [1001] # Example dedicated SSH helper UID; select your own.
    sudo:
      allowed_uids: [0] # Root is allowed only when explicitly listed.
    infopipe:
      allowed_uids: []
```

Omitting a family, omitting its list or supplying `[]` denies every caller,
including root. Socket ownership, filesystem access, machine LDAP read
credentials and another family's allowlist grant no implicit query permission.
Each list accepts at most 64 distinct integer UIDs, from 0 through 4294967294;
names, wildcards, negative/sentinel UIDs, duplicates, nulls and quoted numeric
strings are rejected. Changes require a restart. Policy-only output reports
these lists under `settings.query_access`; it does not read credentials or
contact a directory.

These declarations neither enable an endpoint nor select a directory schema,
search base or provider. The independently enabled SSH responder is described
below, as are the independently enabled sudo and core InfoPipe responders.
InfoPipe has its own configuration, not a Unix query endpoint kind.
The Unix listener gate uses kernel peer credentials before
calling an adapter, counts access denials separately and never trusts an
invoking-user UID supplied inside a request. InfoPipe instead resolves each
authenticated unique D-Bus sender through the bus and applies its own family
policy; the Unix gate is not used as D-Bus authorization.

Existing public native winbind and SSSD NSS identity queries remain public to
callers admitted by the socket. Optional ordinary NSS databases require their
own explicitly configured, qualified providers; these allowlists do not enable
them or make LDAP data generally public. Netgroups have the separate opt-in below.

#### Provisioned subordinate UID/GID ranges (LQ06.7)

```yaml
winbind: {enabled: false}
identity_queries:
  subids:
    enabled: true
    schema: ipa-subid-ad
    base_dn: 'OU=SubIDs,DC=example,DC=test'
  endpoints:
    - name: nss
      enabled: true
      kind: sssd-nss
      profile: debian12-amd64
      path: /run/adbind/nss
      mode: "0666"
```

This is a read-only, default-off NSS command, not a new socket or an allocator.
It uses the public NSS socket's mode/ownership policy, not SSH/sudo/InfoPipe
allowlists. A connection reserves 8 MiB (2 MiB base plus 6 MiB census scratch),
additive with other enabled NSS families and charged to shared admission.
Policy/source/endpoint changes require restart. Plan/status report the source
policy, `subids` flag and `GET_SUBID_RANGES` capability; request metrics use `nss`.

The operator must provision a custom AD schema and readable complete allocation
subtree; this is **not standard AD schema or live FreeIPA support**. The fixed
profile uses `ipaSubordinateId` and the original FreeIPA OIDs for single-valued
`ipaOwner`, `ipaSubUidNumber`, `ipaSubUidCount`, `ipaSubGidNumber` and
`ipaSubGidCount`. All four numeric attributes must be AD **LargeInteger**
(`attributeSyntax: 2.5.5.16`, `oMSyntax: 65`), not signed 32-bit Integer:
legitimate upstream allocations begin above 2147483647. `ipaOwner` must be an
AD DS-DN attribute (`2.5.5.1`, `127`, DS-DN oMObjectClass), not a username/SID.
The reader certifies OIDs, numeric/DN syntax and single-valued storage before
reading records. Use a structural record class permitting the auxiliary
`ipaSubordinateId` class; the class must be query-visible on each record.
See the [exact OIDs and wire contract](LINUX_QUERY_PROTOCOL_DESIGN.md#714-lq067-provisioned-subordinate-id-ranges).
Adbind never installs schema or creates/modifies allocation records.

Each owner may have one record containing **both** ranges. Starts/counts are
independently provisioned positive uint32 values; counts need not be 65536 and
UID/GID intervals need not match. Exclusive `start+count` must be at most
4294967295, excluding root and the all-ones ID and preventing ILP32 containment
overflow. Duplicate equivalent owner DNs, partial/multivalued/noncanonical
numeric fields, same-namespace overlaps and foreign-domain owner/record DNs
fail the whole query, including corrupt unselected records. UID/GID namespaces
are separate; equal numeric intervals across the two namespaces are valid.
Owners are resolved through the existing canonical/reverse-validated **user**
query, then matched to their actual DN; no UID/GID/SID-derived allocation or
guessed IPA DN is used. A missing user and a user without allocations both
produce the upstream zero-pair reply, but only after complete source and
identity fences. Outage, denied/schema/partial/unstable source, limits,
cancellation and generation retirement never become successful absence.

The machine reader owns protected, strictly paged complete scans, requiring
two consecutive matching inventories within four attempts. Limits are 4096
records or 512 KiB accounted LDAP census (whichever comes first), 128 records
per page, 4096-byte DNs, 512 KiB detached combined records and 256-byte request
owner names. Every configured subID source participates in collision checks,
even for a qualified owner; this does not scan unrelated directories or hosts.
There is no allocation cache or host `/etc/subuid`/`/etc/subgid` mutation.
Operators remain responsible for global allocation authority, conflicts with
ordinary/local IDs, other hosts/directories, subtree read completeness and
revocation/rename/deletion/DN-reuse reconciliation. Unselected owner DNs are
validated for syntax/domain, not exhaustively dereferenced as live users;
only a resolved, reverse-validated user's actual DN can receive an answer.

Stock `subid: sss` uses genuine `libsubid_sss.so` through shadow's `libsubid`,
not a glibc NSS module; it connects to the stock NSS socket pathname.
The example path alone does not redirect installed clients. Provision an
isolated namespace/path migration explicitly; never take over a live socket.
The frozen Ubuntu 22.04 packages have no native plugin/library pair, so enabling
subIDs on that tuple is rejected without affecting its other query features.
The other seven frozen tuples include genuine i386 qualification. Original
plugins conflate most server errors with connection errors; public libsubid
returns -1 for non-success and does **not** fall back per-query with
`subid: sss files`. Forward range/containment queries are supported; stock reverse
owner lookup is unimplemented. Offline client/synthetic protected-source
qualification is not live AD schema, host integration or allocation certification.

#### Exact certificate-to-user associations (LQ06.8)

```yaml
winbind: {enabled: false}
identity_queries:
  certificates:
    enabled: true
    schema: ad-usercertificate-exact
    base_dn: 'OU=CertificateUsers,DC=example,DC=test'
  endpoints:
    - name: nss
      enabled: true
      kind: sssd-nss
      profile: debian12-amd64
      path: /run/adbind/nss
      mode: "0666"
```

This default-off family uses the ordinary **public NSS socket** policy, not the
SSH/sudo/InfoPipe allowlists. Enabling it makes names associated with public
certificate bytes visible to admitted callers. Source/endpoint/policy changes
require restart. Plan/status expose `query_certificates`, the endpoint's
`certificates` flag and `GETNAMEBYCERT`/`GETLISTBYCERT` capabilities; request
metrics use `nss`. A certificate-enabled NSS connection reserves 8 MiB (2 MiB
base plus 6 MiB working set), additive with other enabled optional NSS families.

The mapping policy is **exact stored DER bytes**, not subject/SAN matching,
`altSecurityIdentities`, IPA views, arbitrary certmap rules or an inferred
association from a name in the certificate. The configured AD subtree must
contain query-visible user objects with readable `sAMAccountName` and native,
multivalued `userCertificate` (OID `2.5.4.36`). The protected machine reader
requests `userCertificate;binary`, accepts only the declared transfer option,
certifies the fixed schema and requires two equal complete inventories within
four scans. Native `userCertificate` storage must be syntax `2.5.5.10`,
`oMSyntax: 4`, `isSingleValued: FALSE`; the shared syntax OID is not sufficient
to certify an unrelated Replica-Link representation. Computers, malformed or
duplicate owner/certificate fields,
foreign-domain entries and corrupt unselected records fail the whole query.
Do not point this user-only source at a subtree containing certificate-bearing
computers. Adbind does not provision schema, write certificates or maintain a
mapped-certificate cache.

A match must resolve to a canonical, reverse-validated **user** with the same
actual DN. Lists include all matching users; the single-name command selects
the first matching configured domain, not a globally unique user, and rejects
multiple matches within that selected domain. Source/identity/generation/context
fences also cover absence. Both commands require every configured domain's
complete current source, even after an earlier match; upstream SSSD's separate
provider/cache outage fallback is not emulated. Missing complete mappings are
distinct from
outage, denied/schema/partial/unstable source, resource limits and cancellation.
There is no stale or guessed fallback.

Limits are 7680 DER bytes (10240 canonical padded base64 characters), 16
certificates per owner, 256 matching users, 4096 records/512 KiB accounted raw
census, 128 entries/page, 4096-byte DNs and 512 KiB detached combined records.
Byte bounds normally dominate record count. Base64 must be exactly one
NUL-terminated string; whitespace, missing padding where required and trailing
DER are rejected. Operators own complete read ACLs, source scope and association
revocation/rename/deletion/DN reuse. These read-only associations **do not**
validate signatures, trust, issuer, validity period, EKU, revocation,
proof-of-possession or login eligibility; even an expired self-signed CA
certificate can identify a stored association. No private key is read.

Original `libsss_nss_idmap` APIs normalize most server errors, including the
single-domain wire `EEXIST` ambiguity, to public `ENOENT`; `EAGAIN` survives.
Do not interpret a public `ENOENT` alone as proof of authoritative absence.
The example path does not redirect installed stock clients or take over a live
SSSD socket. See the [wire/source/client contract](LINUX_QUERY_PROTOCOL_DESIGN.md#715-lq068-exact-certificate-to-user-associations).
Synthetic/offline qualification does not establish live AD ACL completeness,
certificate authentication or host integration.

#### Explicit WINS and NetBIOS queries (LQ06.9)

```yaml
winbind: {enabled: false}
identity_queries:
  wins:
    enabled: true
    server: '192.0.2.10:137'
    allowed_reverse_networks: ['192.0.2.0/24']
  endpoints:
    - name: wins
      enabled: true
      kind: winbind
      profile: debian12-amd64
      path: /run/adbind/wins
      mode: "0660"
```

This default-off provider enables only `WINS_BYNAME`/`WINS_BYIP` on explicitly
configured native winbind endpoints. It does not enable the legacy winbind
listener, NSS host/network databases, LDAP readers, enumeration or host socket
takeover. Configure intended local readers through ordinary Unix socket
ownership/mode. Any admitted caller can trigger network queries within this
authority; use narrow reverse CIDRs and appropriate network/firewall policy.
Source, target authority and endpoint changes require restart. A disabled
policy may be empty; if either source field is supplied, the complete source
must still validate.

`server` must be one literal IPv4 address and nonzero UDP port, not a hostname.
The 1-16 unique reverse CIDRs must be canonical masked IPv4 prefixes. There is
no implicit default target authority; an explicitly supplied `/0` is broad
operator authorization, not a recommended setting. Unspecified, multicast,
limited-broadcast and IPv6 addresses are rejected. Forward queries go only
to the configured server; reverse queries go **directly to the permitted
numeric target at UDP/137**, not to that server. Operators own actual network
addressing/routing and should not configure directed-broadcast destinations.
No DNS/PTR, LMHOSTS, broadcast discovery/fallback, retry, server failover or
cache is used.

Forward names are 1-15 printable ASCII bytes without outer whitespace or the
wildcard `*`. They are uppercased and space-padded on the wire with NetBIOS
suffix `0x20`; there is no truncation, charset conversion, scope or `#xx` suffix
override. The result preserves received request spelling:
`IP[ SPACE IP ...]\tInputName\n`. Zero addresses are omitted and duplicates
removed; remaining addresses preserve packet order, without Samba's local
interface proximity sorting. Reverse node-status queries use wildcard `*`
suffix `0x00` and retain nongroup suffix-`0x20` names, including source spelling,
order and duplicates: `input-IP\tNAME[ SPACE NAME ...]\n`. A valid nonempty
table with no selected names succeeds as `input-IP\n`; a malformed or
zero-entry table is not an empty success.

Each lookup uses one connected UDP socket and a random transaction ID, with a
hard two-second deadline shortened by the caller deadline. Neither mechanism
authenticates the remote peer. Limits are 8192 reply bytes, 16 distinct forward
addresses, 64 node-status records and **255 bytes of complete native result
text plus NUL**; oversized results fail rather than truncate. A native
connection retains the existing shared 2 MiB reservation (4 MiB if identity
enumeration is enabled), including network work. Shutdown, disconnect and
request deadlines retain existing endpoint cancellation/admission behavior.

Plan/status expose `query_wins`, each native endpoint's `wins` flag and enabled
capabilities; query metrics use `winbind`. WINS is independent of AD generation
readiness: it can work while `directory_ready` is false, without making
ordinary identity/domain commands ready. Disabled providers remain unsupported.
Typed absence, denial, outage, malformed reply, resource and context failures
remain distinct internally, but original `libwbclient` normalizes daemon
negative replies to `WBC_ERR_DOMAIN_NOT_FOUND`; unavailable local transport is
`WBC_ERR_WINBIND_NOT_AVAILABLE`. A public domain-not-found result alone does
not prove authoritative absence. The returned string includes its LF;
`wbinfo` adds another LF. API callers release output with `wbcFreeMemory`.

These unauthenticated names are **not identity, login, certificate or trust
authority**. All eight frozen client tuples are qualified against controlled
resolvers, with separately tested real UDP/runtime behavior. This is not live
WINS/AD, host integration, another server ABI or authentication qualification.
See the [wire/source/client decisions](LINUX_QUERY_PROTOCOL_DESIGN.md#716-lq069-explicit-wins-and-netbios-queries).

#### Core read-only SSSD InfoPipe (LQ06.6)

```yaml
winbind: {enabled: false}
listeners:
  dns: {enabled: false}
  kerberos: {enabled: false}
identity_queries:
  infopipe:
    enabled: true
    profile: debian12-amd64
    limits:
      max_workers: 8
      max_bytes: 16777216
      request_timeout: 3s
  access:
    infopipe:
      allowed_uids: [1001] # Replace with the intended local reader UID.
```

This opt-in uses the existing configured-domain/POSIX identity query generation
without enabling NSS, legacy authentication, SSH, sudo or automount endpoints.
It requires the same correctly provisioned identity mappings and protected
machine-directory reads as other identity queries. It introduces no separate
LDAP schema, raw attribute source or persistent identity cache. Existing cache
freshness is retained; the API is not an always-live AD eligibility decision.
Configuration and caller-policy changes require restart. `--check-config`
reports nonsecret `settings.infopipe` and `settings.query_access.infopipe`.
Only Linux amd64 is runtime-qualified; an exact frozen profile is mandatory.

Before enabling, arrange system-bus policy permitting adbind's actual service
account to own `org.freedesktop.sssd.infopipe` and intended reader accounts to
send it method calls. Review distribution policy, mandatory-access controls
and any existing SSSD InfoPipe ownership. Do not run competing responders.
adbind connects only to `/run/dbus/system_bus_socket`, requests the name without
queuing/replacement, and fails startup if unavailable or already owned. It does
not install/reload bus policy, activate a system service, replace SSSD, honor a
`DBUS_SYSTEM_BUS_ADDRESS` override, or change NSS/PAM/host configuration.
Bus policy is an additional gate, not authorization to bypass the UID allowlist.
Live installed system-bus policy/deployment is not part of the offline matrix.

The root is `/org/freedesktop/sssd/infopipe`. Supported operations are
ListDomains/FindDomainByName, Users/Groups.FindByName and FindByID with a uint32
ID, Properties.Get/GetAll, and accurate introspection. User properties are
`name`, `uidNumber`, `gidNumber`, `gecos`, `homeDirectory`, `loginShell`, `groups`,
`domain`, `domainname`; group properties are `name`, `gidNumber`, `users`;
domain objects expose only `name`. Their interface is
`org.freedesktop.sssd.infopipe.Domains`, not `.Domains.Domain`.
Returned names are canonical `name@DNS`; paths use upstream `_hh` escaping and
canonical decimal IDs. Configured domain discovery is not backend online status.

User groups include primary and supplementary membership; group users include
only explicit validated user links, not every account sharing primary GID.
There are no list/filter/certificate/cache/backend/control methods, raw
`extraAttributes`, UUID/`uniqueID`, nested-group or login/account properties.
Unsupported methods/fields and writes fail explicitly, not as empty values.
Every method, including introspection, requires its own admitted bus-derived UID.
Root is denied unless listed. Other-family lists, machine credentials and a
UID supplied as a method argument do not authorize the sender.

Missing identities use `sbus.Error.NotFound`; unknown domain objects/selectors
use `sbus.Error.Errno`. Invalid signatures use InvalidArgs. Denial, outage,
ambiguous mappings, cancellation, stale/retired sources and limits remain
explicit failures, not absent/partial data. Compound properties share complete
source fences and final generation checks; private provider diagnostics are
not returned. The original simpleifp `sss_sifp_fetch_user_by_uid` helper sends
uint64 despite upstream XML specifying uint32: that helper fails InvalidArgs.
Use a correctly typed D-Bus call rather than relying on that upstream defect.

Each call reserves 2 MiB under local and shared Unix-query worker/byte quotas.
The reservation covers complete reply serialization/writing, not just directory
work; shutdown closes the owned transport to interrupt stalled bus writes.
Frames are capped at 128 KiB before decoder allocation; complete projections at
64 KiB accounted bytes, values at 16 KiB, membership lists at 4,096 and domains
at 128. Overflow refuses the whole response. Client connections belong to the
bus, so `infopipe.limits.max_connections` is rejected; worker/byte/time limits
are the applicable controls. These are accounted limits, not measured RSS.
Status reports bus/name connectivity, caller denials and local admission;
global observation includes shared admission and finite `infopipe` metrics.
Unexpected name loss/disconnection retires readiness and stops the runtime
rather than silently losing the enabled API. No identities/property text are
logged. See [API decisions and qualification](LINUX_QUERY_PROTOCOL_DESIGN.md#713-lq066-selected-read-only-sssd-infopipe).

#### RFC2307 netgroups (LQ06.1)

```yaml
identity_queries:
  netgroups:
    enabled: false
    schema: rfc2307
    base_dn: OU=Netgroups,DC=example,DC=test
```

Enable this provider only with an independently enabled, exact-profile
`sssd-nss` endpoint. It exposes public netgroup queries to callers admitted by
that NSS socket; it does not use the SSH/sudo/InfoPipe allowlists or enable
passwd/group enumeration. Provider/schema/base changes require a restart.
Planning/status report the source policy, per-endpoint `netgroups` flag and
`SETNETGRENT` capability. A netgroup-only endpoint needs at least 4 MiB of
admission bytes; enabling passwd/group enumeration as well needs at least
6 MiB. Explicit and inherited limits below the required reservation fail
planning/startup.

This is a provisioned **RFC2307-on-AD** source, not an automatic mapping of AD
SFU attributes. Provision `nisNetgroup` with unique ASCII `cn` and optional
`nisNetgroupTriple`/`memberNisNetgroup` values under the selected base. The
machine account needs complete read visibility of that subtree and those
attributes, AD GUID/USN metadata and the RootDSE/schema definitions. The reader
verifies the standard RFC2307 schema OIDs before allowing even an empty answer.
LDAP ACL invisibility is not an absence proof; do not select a partially visible
subtree or user-bound source.

Reads use one protected machine session and consecutive complete stable scans,
not resident identity-cache hints. Nesting is flattened and exact duplicate
triples removed; names/references match case-insensitively, while triple fields
retain their case and literal text. Empty fields are wildcards, not the literal
`-` or `*`. Cycles, missing references, malformed/ranged attributes, incomplete
paging, source changes and oversized answers fail rather than return partial
memberships or false absence. Limits are 4,096 definitions/output triples,
32 nesting levels, 1,024 bytes per name/field and 512 KiB accounted inventory;
the whole encoded answer must also fit one 128 KiB SSSD packet.

The official client requests the whole snapshot with `SETNETGRENT`; getter,
tiny-buffer retry and end/reset state is client-local. There is no server page
to resume after a source failure. An empty existing group differs from an absent
group. A failed start returns `EAGAIN` and closes the session so frozen clients
report `TRYAGAIN`, not normal empty/EOF. After a successful start, subsequent
source changes cannot revoke the snapshot already held by the client; reset
starts a fresh read. No mounts, host NSS/PAM configuration, credential records
or per-protocol persistent caches are written.

All eight frozen NSS clients, including i386, are qualified synthetically against
the Linux amd64 server. This does not qualify a live AD schema/deployment or
complete the other LQ06 extension families.

#### Directory services, hosts and networks (LQ06.2)

```yaml
identity_queries:
  services:
    enabled: false
    schema: rfc2307-ad
    base_dn: OU=Services,DC=example,DC=test
  hosts:
    enabled: false
    schema: rfc2307-ad
    base_dn: OU=Hosts,DC=example,DC=test
  networks:
    enabled: false
    schema: rfc2307-ad
    base_dn: OU=Networks,DC=example,DC=test
```

Each database is independently opt-in on an exact-profile `sssd-nss` endpoint.
Enabling it includes that database's own SET/GET/END enumeration; it does not
enable passwd/group enumeration or another database. Source/schema/base changes
require restart. Planning/status show the non-secret source policies and each
endpoint's effective flags/capabilities. These are public NSS projections under
the socket's policy, not SSH/sudo/InfoPipe allowlist-controlled data.

The explicitly provisioned AD profile uses `ipService` with `cn`,
`ipServicePort` and `ipServiceProtocol`; `ipHost` with `cn` and literal
`ipHostNumber`; and `ipNetwork` with `cn` and IPv4 `ipNetworkNumber`.
AD's `ipHost` is auxiliary: publish hosts by populating `ipHostNumber` in the
selected subtree, including structural computer/device instances; absence of
`ipHost` from an instance's `objectClass` does not hide its published addresses.
Aliases come from the published AD `msSFU30Aliases` attribute, not multiple
`cn` values (AD's `cn` is single-valued). Give the protected machine account
complete read visibility of each exact-domain subtree, projected fields,
GUID/USN metadata, RootDSE `schemaNamingContext`/`highestCommittedUSN` and schema
definitions. Unknown/unreadable schemas cannot establish empty databases.
Do not select partially ACL-visible sources or assume arbitrary computer
accounts/DNS entries satisfy this profile.

Name/alias/protocol comparisons are case-insensitive. Service protocol omission
selects one deterministic canonical-name/protocol-ordered record. Port/protocol,
name/alias and reverse-address conflicts fail rather than first-pick ambiguous
sources. Host addresses may be IPv4 or IPv6, without zone IDs/CIDR. Networks
are IPv4 NSS network numbers, not prefixes/routes: decimal `127` means numeric
network 127, not expansion to 127.0.0.0; hex/octal/leading-zero and IPv6 network
values are rejected. Host enumeration is IPv4-only in stock NSS: an IPv6-only
record advances and yields TRYAGAIN/NO_DATA; later calls continue. IPv6 name and
reverse lookups work. See [exact protocol decisions](LINUX_QUERY_PROTOCOL_DESIGN.md#79-lq062-services-hosts-and-networks).

Each lookup/reset reads two complete stable protected censuses within four
attempts, bounded to 4,096 records/512 KiB, with 1,024-byte names/aliases and
128-entry pages. Responses must fit the 128 KiB packet cap. Each database
cursor expires after 30 seconds and owns no backend/generation borrow. Pages
recheck protected controller/identity/topology and DC-wide committed USN:
even an unrelated directory write conservatively requires reset. Source outage,
retirement, corruption, expiry and capacity failures return data-less EAGAIN/
TRYAGAIN and close the session, never successful absence/EOF. Reset/end,
disconnect and shutdown release all cursor data. A record too large for a packet
fails as a whole. Client-local buffered results already published cannot be revoked.

Each enabled database adds 2 MiB to the baseline 2 MiB connection reservation:
one database needs 4 MiB, all three 8 MiB, plus 2 MiB for identity enumeration
and 2 MiB for netgroups if enabled (12 MiB total). Explicit/inherited budgets
below the effective reservation fail before startup. No DNS-cache substitution,
identity-cache population, mounts, host NSS/PAM changes or persistent protocol
cache writes occur. Frozen stock-client/synthetic qualification does not
certify live AD provisioning, production host integration or other server ABIs.

#### Read-only SSSD SSH public-key socket (LQ06.4)

```yaml
winbind:
  enabled: false
identity_queries:
  access:
    ssh:
      allowed_uids: [1001] # Dedicated local helper UID; root is not implicit.
  ssh:
    users:
      enabled: true
      schema: openssh-lpk-ad
      base_dn: "OU=SSH Users,DC=example,DC=test"
    hosts:
      enabled: true
      schema: openssh-lpk-ad
      base_dn: "OU=SSH Hosts,DC=example,DC=test"
  endpoints:
    - name: ssh
      enabled: true
      kind: sssd-ssh
      path: /run/adbind/ssh
      profile: debian12-amd64
      mode: "0666"
```

Both source families default off and can be enabled independently. An enabled
SSH endpoint requires at least one enabled provider. An omitted/empty SSH UID
allowlist denies every peer, even root, before parsing or directory work;
filesystem access and machine credentials are not authorization. Source,
endpoint and allowlist changes require restart. Plan/status expose nonsecret
source policies, enabled families, exact capabilities and access denials.
Only Linux amd64 serving the eight frozen SSSD client tuples is qualified.

`openssh-lpk-ad` means an explicitly provisioned AD extension, not a standard
AD attribute, schema installation or generic OpenLDAP support. Provision the
LPK `ldapPublicKey` class and `sshPublicKey` attribute with their verified OIDs
and appropriate attachment/ACLs. Users are noncomputer AD `user` records named
by `sAMAccountName`; hosts are AD `computer` records named by `dNSHostName`,
with optional explicit `msSFU30Aliases`. No UPN-prefix alias, DNS lookup/cache,
user/host substitution or caller-learned alias is invented. DNS/NetBIOS
qualifiers and the explicit client domain select the configured query domain;
conflicts and unknown domains fail, and ambiguous unqualified names never
first-pick a domain. Host aliases must already identify the same published
host; requests never store aliases or update a known-hosts file.

Grant the machine reader complete subtree/attribute visibility, including
keyless records and source metadata. Two matching strictly paged protected
inventories and source/generation fences are required before publishing keys
or authoritative absence. Referrals, missing schema/base/metadata, hidden
coverage that LDAP reports as an error, partial/ranged/duplicate data, outages
and stale generations fail explicitly, not as successful empty results.
LDAP cannot prove silently ACL-hidden objects/attributes absent; complete
visibility remains an operator prerequisite.

Store one complete OpenSSH public-key text record per `sshPublicKey` value.
Multiple distinct keys and comments are supported. Empty supplied values,
invalid/mismatched keys, private-key encodings, duplicate decoded keys and
authorized-key options (`from=`, `command=`, `restrict`, etc.) reject the entire
inventory; restrictions must never be silently stripped. The responder returns
only validated raw public blobs, without comments/options. Recognized stored
SSH certificate blobs retain their complete certificate; no X.509/certificate
derivation, trust evaluation or authentication is performed. Account status,
login eligibility, algorithm/certificate acceptance and sshd/PAM authorization
remain downstream responsibilities.

The separate version-0 SSH protocol exposes only GET_VERSION, user keys
(`0xE1`) and host keys (`0xE2`). A known keyless identity succeeds with zero
keys; a name absent from a complete inventory returns ENOENT. Source failures
preserve data-less errno, close failed sessions and increment finite `ssh`
request/LDAP/listener counters without logging key material. Legacy stock
`sss_ssh_knownhostsproxy` masks lookup errors as successful empty output; modern
`sss_ssh_knownhosts` also normalizes selected absence/connection failures.
Do not treat tool exit status or empty output as host authorization, nor assume
this read-only responder prevents downstream SSH/DNS fallback.

Each connection reserves 8 MiB independently of NSS/automount options. Limits
are 4,096 census/projected records, 512 KiB raw census/page/projection,
128 records per LDAP page, 64 keys and 64 aliases per record, 1,024-byte names,
24 KiB input key text, 16 KiB raw public blobs and 128 KiB final packets.
Oversized complete replies fail without truncation; these are admission
accounting bounds, not exact RSS measurements. Keys are not written to the
POSIX/DNS cache, persistence, credentials or host files.

Stock tools normally connect to `/var/lib/sss/pipes/ssh`. The example's
`/run/adbind/ssh` is deliberate: selecting another pathname does not redirect
stock clients. A deployment must explicitly arrange compatible isolated
socket routing and resolve an existing SSSD owner; adbind does not take over
host SSSD sockets or edit sshd/client/NSS/PAM configuration. Validate actual
sshd/client behavior on a disposable host before deployment. Offline/synthetic
qualification is not live AD/SSH host integration. See
[design, protocol and evidence](LINUX_QUERY_PROTOCOL_DESIGN.md#711-lq064-sssd-ssh-public-key-queries).

#### Read-only SSSD sudo rule socket (LQ06.5)

Sudo queries require an independent provider, endpoint and caller policy:

```yaml
identity_queries:
  access:
    sudo:
      allowed_uids: [0] # Explicit root admission; choose approved helper UIDs.
  sudo:
    enabled: true
    schema: sudo-ldap-ad
    base_dn: "OU=Sudo,DC=example,DC=test"
  endpoints:
    - name: sudo
      enabled: false # Enable only after provisioning/qualifying this exact tuple.
      kind: sssd-sudo
      path: /run/adbind-shared/query/sss-sudo
      profile: debian12-amd64
      mode: "0600"
```

The source and endpoint default off. Omitted/empty sudo UID lists deny all peers,
including root, before request parsing or identity/source work. SSH/InfoPipe
lists, socket permissions and machine LDAP credentials do not grant sudo query
access. The packet UID identifies the invoking directory user, not the kernel
caller; it must match the canonical reverse-validated POSIX identity. Sources,
endpoints and access policy are restart-only. `--check-config` exposes nonsecret
`settings.query_sudo`, endpoint capability flags and admission policy.

An operator must provision the original `sudoRole` class and sudo attributes on
AD with the exact certified OIDs and complete machine-read object/attribute ACLs.
No schema installation or arbitrary LDAP filters/attributes are supported.
The selected base must belong to the exact configured DNS naming context.
Hidden records cannot be distinguished from absence by LDAP; do not deploy
with incomplete source visibility. Missing bases, incompatible schema, denied
attributes, referrals, partial paging, malformed/duplicate/ranged records and
unstable inventories fail the complete query.

Only `cn` and the original public sudo user/host/command/runas/options/time/order
attributes are projected. Ordinary rules require user, host and command;
unscoped `cn=defaults` requires options. Duplicate values, unknown fields,
scoped defaults, invalid unsigned-32-bit order and malformed/reversed times
reject the source. Rules return descending order; selector/value order and
restrictions are retained. Time multivalues normalize to earliest not-before
and latest not-after UTC boundaries and are filtered inclusively at query time.

User/UID literals and `ALL` select ordinary candidates; groups, non-Unix groups,
netgroups, wildcard and negated forms are conservatively retained for the real
sudo consumer. adbind does not decide group membership or grant/deny commands.
Unlike upstream SSSD's matched-user UID rewrite, original selectors remain, so
qualified-name policy matching depends on actual NSS/consumer configuration.
Identity lookup retains its existing validated cache/freshness contract; it is
not an independent always-fresh account-state eligibility check. Rules have no
persistent cache, stale-success fallback or writes into identity/DNS caches.

Only version-1 rules/defaults queries are supported. A known invoking user with
no candidates returns successful empty data; a missing user returns ENOENT.
Operation errors are four-byte body errno with header status zero, not the
NSS/SSH header-error convention. Stock clients expose transport return and
application error separately; callers must check both. Invalid UID consistency,
denial, outage, corruption, stale/retired sources, timeout and oversized results
never become successful empty or partial policies. The finite `sudo` request
metrics and separate kernel-peer denial counts expose failures without rule text.

Each connection reserves 8 MiB of aggregate/per-endpoint admission, independent
of NSS enumeration: 4,096 records, 512 KiB complete census/projection, 128
records/page, 1,024-byte names, 16 KiB values, 256 values/attribute and 128 KiB
complete packet. Overflow fails without truncation; these are accounted limits,
not a measured RSS guarantee.

The private path above does not redirect stock sudo: its module uses the
compiled-in SSSD sudo path and may require trusted root-owned socket ancestry.
Use explicit operator migration/ownership or named activation in an isolated
qualified host; do not replace a running SSSD socket. No sudoers, NSS/PAM,
service or credential configuration is changed by enabling this responder.
All eight frozen genuine libraries, including ELF32 Debian, pass offline query
qualification. Actual daemon peer gates and TLS/GSS-sealed source reads are
tested, but live AD and stock sudo authorization-engine/host integration remain
unqualified. See [contracts and reproducible evidence](LINUX_QUERY_PROTOCOL_DESIGN.md#712-lq065-read-only-sssd-sudo-rule-queries).

#### Read-only SSSD automount socket (LQ06.3)

```yaml
identity_queries:
  automount:
    enabled: true
    schema: nis
    base_dn: OU=PublicMaps,DC=example,DC=test
    master_map: auto.master
  endpoints:
    - name: autofs
      enabled: true
      kind: sssd-autofs
      profile: debian12-amd64
      path: /run/adbind/autofs
      mode: "0666"
      limits:
        max_bytes: 16777216
```

This separate endpoint speaks the real SSSD autofs version-1 protocol. It does
not enable `automount_sync`, host mount/unit publication, systemd control,
credential-file reads, autofs service activation or NSS/PAM edits. No NSS or
authentication command is accepted on it. The enabled provider requires explicit
schema, exact-domain OU and master map; source/endpoint changes require restart.
Supported provisioned AD hierarchy profiles are `nis`, `rfc2307bis` and `sun`,
using the existing protected snapshot decoder. No schema is installed.
The master map must exist to certify source coverage; an existing empty map,
missing map/key and unavailable source remain distinct.

Select a dedicated, fully machine-readable public subtree. All maps/entries,
projected attributes, GUID/USN metadata and RootDSE `highestCommittedUSN` must
be visible. Hidden ACL data cannot be proven absent. Child domains are not
included by DN ancestry. Map/key comparisons are case-sensitive; map names
can select configured DNS/NetBIOS domains, and cross-domain duplicate map names
are ambiguous. Values preserve bounded raw Sun text after encoding/control and
quote/escape checks, not the synchronization compiler's mount policy. The
source decoder requires ASCII information values and RFC2307bis ASCII map/keys.
Wildcards, includes, substitutions and mounting are client-owned. Repeated
`/-` master records enumerate distinctly; exact duplicate-key lookup is ambiguous.
Never publish embedded secrets or assume read-only answers cannot affect mounts
performed by an authorized downstream autofs consumer.

Autofs uses its own public caller-policy family: socket mode/ownership can
restrict callers, but SSH/sudo/InfoPipe allowlists do not authorize or constrain
this endpoint. Plan/status expose the independent source policy, effective flag
and only the five implemented capabilities. Request latency/error/timeout/
cancellation metrics use the finite `autofs` label.

The connection reservation is 16 MiB, independent of NSS-family options.
Limits are 4,096 maps-plus-entries, 2 MiB accounted raw census, 512 KiB bounded
LDAP page replies/public projection/combined leases, 128 objects per LDAP page,
255-byte map names, 4,096-byte keys, 64 KiB values and 128 KiB final packets.
Eight named 30-second detached leases are allowed per connection, without
retained machine-client borrows. SET resets a named lease, GET honors the
client's explicit index and can start implicitly at index zero, and END releases all leases.
Disconnected/failed/expired/retired sessions release owned data. Pages check
controller/identity/topology and committed-USN fences; even an unrelated AD
write conservatively requires reset. Client-local buffered entries cannot be
revoked. A nonzero index without its surviving named lease
returns EAGAIN and requires SET/reset, including after reconnect or END;
old client indexes cannot silently resume against a fresh census. Failures
preserve autofs errno and close the failed session, never returning successful
absence/EOF. EHOSTDOWN is deliberately avoided because older autofs
clients translate it to ENOENT. See [exact wire, errors and evidence](LINUX_QUERY_PROTOCOL_DESIGN.md#710-lq063-read-only-sssd-automount-queries).

Stock `libsss_autofs.so` normally connects to `/var/lib/sss/pipes/autofs`;
the isolated example path does not redirect it. Provision the selected namespace
and protected socket ancestors explicitly, never replace a running daemon's
socket. Frozen eight-client/synthetic tests, including real i386, do not qualify
live AD schema/ACL provisioning or production host autofs integration.

Native and SSSD queries require the provisioned protected machine/Domain generation;
the policy-only plan does not verify keytab usability or directory readiness.
For query-only operation, set `winbind.enabled: false` and explicitly enable
the desired endpoint(s); omit legacy `socket_path`, `protocol_version` and
`domain.local_sid`. NSS fallback home-directory and NetBIOS domain metadata
settings still apply to read-only queries. Profiles are exact IDs, not automatic
interface/packet-length detection. Other server architectures remain gated even
if the binary cross-compiles. Clients normally use compiled conventional socket
paths: this example's isolated path does not redirect host NSS or libwbclient.
Provision and select client/socket namespaces explicitly; do not replace an
active Samba socket, install new host socket units or migrate host NSS/PAM as
part of enabling a codec.

SSSD NSS supports passwd/group name and numeric lookup, initgroups, typed
SID/name/UID/GID mappings and the release's public original-attribute calls.
Canonical returned names and members are `account@selected.dns.domain`;
input accepts the shared DNS/explicit NetBIOS qualifiers. Original attributes
are **only** single-valued UTF-8 `originalDN` and canonical `objectSIDString`,
validated against the selected account/domain and the same generation fence.
This is not a raw LDAP attribute dump or arbitrary SSSD configuration emulation.
Numeric UID/GID overlap is ambiguous for untyped mapping, never invented `BOTH`.

Stock SSSD clients use the build-selected NSS pipe (all frozen tuples use
`/var/lib/sss/pipes/nss`); the isolated sample path above does not redirect them.
Set `SSS_NSS_USE_MEMCACHE=NO` in each client process for socket-only queries.
This client-side opt-out is not a wire flag, directory refresh or server-cache
bypass. No sysdb/backend daemon, mmap writer or foreign-cache invalidation is
used. Extended `_timeout` POSIX calls accept **flags=0 only** for root and
non-root peers admitted by the socket; `NO_CACHE`, `INVALIDATE_CACHE`, their
combination and unknown flags cannot borrow a provider or mutate any cache.

Absence is a successful zero-count packet, not header `ENOENT`. Point-query errors
remain explicit errno headers, but frozen upstream libraries normalize some
errors: every frozen idmap helper maps unavailable/denied/timeout headers to
`ENOENT`, preserving `EAGAIN`; Rocky/Fedora NSS builds additionally map
unavailable headers to NSS `NOTFOUND`/errno 0, and their extended POSIX helpers
report `EIO`. Other NSS builds preserve errno. Do not diagnose directory absence
from those lossy library results alone; correlate endpoint readiness and server
failure counters. The extended grouplist helper also prepends its caller GID
without deduplicating the server membership; callers may see a duplicate
primary GID. These measured upstream behaviors are not changed server bytes.

Native public queries include passwd/group/initgroups, SID/name/typed-ID/batches
and real domain/DC metadata. Discovery supports observed LDAP/DS and DNS-name
facts, not forced rediscovery, GC/KDC/time/writable requirements, active DC
NETLOGON ping, authentication or allocation. Missing
facts, unavailable GUID/site selectors and unsupported commands return explicit
failure, never successful empty data or fabricated machine-account health.
Native token queries include the user, Windows primary group and nested groups;
Unix initgroups also preserves the explicit POSIX primary GID. Native and SSSD
group records flatten nested users and include primary-only users, using bounded
authoritative membership searches rather than assuming a cached `member` list
is complete. Partial/ranged, unresolved or over-budget membership fails explicitly.
`GETSIDALIASES` proves domain-local security-group membership for an arbitrary
SID set in the selected AD domain, including foreign principals represented by
FSPs. Host SAM/BUILTIN alias authorities remain unavailable; user token membership
is never substituted for an alias-set proof. These changes do not alter legacy
membership/replay behavior.
The frozen stock libraries omit the translated-SID domain-count output, and
some `wbinfo --lookup-sids` builds have unsafe upstream rendering bugs; see
[independent client qualification and limits](LINUX_QUERY_PROTOCOL_DESIGN.md#74-lq03-native-profile-implementation).

New sockets require pre-provisioned real root/runtime-owned, non-writable
directory ancestry (trusted sticky temporary ancestors are permitted). They do
not create parents, change directory ownership/permissions, remove stale sockets
or evict other daemons. Paths must be canonical absolute Unix paths, at most 107
bytes. Quoted modes default to `"0666"` and may restrict read/write access without
execute/special bits. Optional numeric `uid`/`gid` (0..2147483647) must be
assignable by the service identity; permission failures abort and roll back.
These socket-ownership fields are distinct from provisioned account UID/GID
mapping. Self-binding finalizes permissions before listening.

For an enabled named endpoint, `activation_name` requires a
matching systemd `FileDescriptorName=` and Unix stream address; omitted activation
names use owned self-binding. Missing, duplicate, unmatched, non-listening or
wrong-type/address descriptors fail startup. Unit-owned sockets are closed, never
unlinked or chmod/chowned. The shipped legacy socket unit names its descriptor
`winbind-legacy`; absent-section legacy startup retains the original one-FD API.
With an explicit `identity_queries` section, activation uses strict names.
SSSD and host-service integration remain separate future qualification.

All query endpoints share `service_limits` connection/worker/byte caps;
per-endpoint `limits` inherit omitted values and cannot exceed aggregate caps or
timeouts. There is no application work queue. The existing codec reserves 6 MiB
per admitted connection; each native/SSSD adapter reserves 2 MiB, or 4 MiB with
enumeration enabled to cover both snapshots and bounded inventory/encoding
scratch. Aggregate and
per-endpoint byte budgets must fit the selected working set.
Configuration planning rejects an enabled native/SSSD endpoint whose effective byte cap
cannot admit its 2 MiB/4 MiB reservation, including inherited aggregate caps;
`settings.identity_queries[].enumeration` reports the effective policy.
Independent DNS/Kerberos/LDAP proxy budgets are not merged by this change.
The observer adds bounded per-endpoint status/admission and shared query totals;
bound/activated state is not provider readiness. Native/SSSD profile/capabilities
and the effective enumeration policy are reported separately. The observer's
`enumeration` object reports active leases and accounted snapshot bytes without
account labels; query-only listeners do not set
the legacy `winbind_bound` flag. Local native version/info/ping and SSSD version can succeed before a
protected generation is ready while identity reads explicitly fail unavailable.
Kernel peer credentials are
context metadata, not packet identity or raw diagnostic output. Raw recording
remains off by default, and no staged codec is activated by debug/record flags.
Shutdown cancels contexts, interrupts I/O and joins workers; a drain timeout is
an error. Owned cleanup verifies the original inode and leaves replacements
untouched with an explicit diagnostic.

### Shared runtime ownership and operation (L02)

Provision the service identity and approved inputs explicitly; the daemon never
creates an AD account, resets credentials, installs trust/firewall policy or
modifies host configuration unless `host_integration` is explicitly enabled.
Use [adbind-shared.service](deploy/adbind-shared.service) as an optional example,
not alongside the legacy unit on the same endpoints. It expects an existing
`adbind` Unix user/group, `/etc/adbind-shared/config.yaml` and an approved
`/var/lib/adbind-credentials/machine.keytab`, with matching root-controlled
`/etc/adbind-shared/machine.identity.json`. It self-binds `/run/adbind-shared/pipe` for
winbind; NSS/PAM clients must be explicitly configured to use that socket.
When disabling winbind, remove `socket_path` and other NSS/protocol options.
Existing socket activation is also supported for exactly one matching Unix
stream listener; the daemon does not unlink a unit-owned socket.

State defaults to `/var/lib/adbind`; the example unit uses a separate
`/var/lib/adbind-shared` directory. State and secret directories must be real,
runtime-owned 0700 directories, with private 0600 files and a single exclusive
instance lock. Ancestors must be root/runtime-owned and not group/world writable
(trusted sticky `/tmp` is permitted for private foreground fixtures). Configuration
may be root/runtime-owned 0600 or 0640, readable by the runtime identity; public
CA/certificate files may be 0644. Keytabs and TLS private keys must be owned by
the actual runtime identity and private, not made world/group readable.
Symlinked, hardlinked or oversized inputs are rejected. For the unprivileged example, provision a separate approved keytab copy instead
of loosening the system machine keytab. Keep its credential directory
runtime-owned 0700. Set `kerberos.join_identity_file` to the matching non-secret
identity in **root-controlled** ancestry, outside that writable credential
directory. An explicit missing/unsafe/conflicting identity fails closed; it
cannot revert to hostname selection. The root-owned configuration directory
can be 0755, configuration root:adbind 0640 and metadata root:root 0644; it
contains no private keys. Without an explicit path, the existing adjacent
`<keytab>.identity.json` default is retained, requiring controlled ancestry.
Private state must not be shared between instances.

Default loopback DNS/53 and Kerberos/88 retain UDP+TCP; LDAP is opt-in and
TCP-only (389 by default, 1389 in the example). DNS and Kerberos cache proxies
are independently enabled by default, including when their settings are omitted:

```yaml
listeners:
  dns:
    enabled: true
  kerberos:
    enabled: true
```

Set either `enabled` to `false` to disable that localhost proxy, or both to
`false` to disable both. This does not disable winbind or enable LDAP.
Restart the daemon after changing these switches. If managed host resolver or
Kerberos integration points to localhost, disable the corresponding
`host_integration.resolver` or `host_integration.kerberos` setting before
disabling its proxy; incompatible host-integration settings are refused.

The example unit grants only
`CAP_NET_BIND_SERVICE`; remove both capability directives if every enabled
listener uses a high port. An ordinary foreground user needs no capability for
high ports. Set DNS and Kerberos ports to 1053 and 1088, then run:

```bash
adbind --config /absolute/private/config.yaml \
  --state-directory /absolute/private/instance --observe-addr 127.0.0.1:9090
```

Use distinct ports, sockets and state for parallel instances. Port conflicts
retry independently; disabled endpoints allocate no listener/TLS identity/retry
worker. A listening boundary is not a protected directory: `/livez` is process
liveness, `/readyz` returns 503 until all enabled endpoints, protected directory
owners, DC roles and local logging are ready. `/metrics` includes non-secret
effective Linux policy, listener/DC/cache/auth/log health, generation/reload
status and cleanup overruns. An unreachable DC starts degraded/unavailable and
does not falsely announce readiness.

SIGHUP requests verified replacement for same-account keytab/trust/LDAP policy
changes; ordinary polling also detects eligible changes. Failed preparation
retains the active generation. Successful publication retires old LDAP sessions,
then drains their backend/cache owners. Domain/base-DN, account, winbind enablement,
listeners, limits, logging/identity inputs and ownership changes require restart.
Race/password-cache policies require the explicit corresponding
`--acknowledge-auth-race-risk` / `--acknowledge-password-cache-risk` flags at
startup and reload; carry them in a unit's `ExecStart` only after approval.
They do not change legacy PAM's single-password-attempt policy.

SIGINT/SIGTERM stop admission and drain under one `service_limits.shutdown_timeout`
budget (10s by default). Drain failures exit nonzero; an in-process timed-out
drain retains the lock until owned resources finish. The optional unit's 15s
stop timeout must remain longer than the configured daemon budget. Journal/stdout
and bounded file/TCP/TLS syslog use the native logger. Host resolver/Kerberos
integration additionally requires both transports on default loopback ports.

These are offline-qualified lifecycle features, not native systemd installation,
reboot, live AD or LDAP/cache/auth/join parity certification. See L03-L12 gates;
no service/account/host mutation is authorized by this example.

### Persistence diagnostics and recovery

The JSON `/metrics` response includes `persistence.enabled` (whether the global
store is configured, **not** whether it is healthy) and `persistence.failures`.
Each nonzero row has fixed `area`, `operation`, `error_code`, and cumulative
`failures` fields. Areas are DNS SRV/host/wire, LDAP object/index, Domain index,
store maintenance, or unknown; errors are `closed`, `corrupt`, `unavailable`,
or `other`. Counts are process-lifetime totals, including failed admission,
validation, and scan callbacks; they are not a current readiness probe.
Compare successive snapshots to detect new failures. Counters neither reset
on recovery/reload nor automatically change `/readyz`.

Persistence warnings do not require debug mode. They use the existing structured
logger (`persistence.<area>`, operation outcome, fixed error code) and are limited
to one warning per area/operation per minute; suppressed warnings still increment
counters. Neither surface contains record keys, database paths, host/DC/domain/
account/DN names, credentials, payloads, or raw errors. Periodic entry counts
include DNS wire records and LDAP schema v2; a failed count is `unknown`, absent
optional storage is `disabled`, and healthy empty storage is `0`.

DNS durability is best-effort. Valid memory/live answers remain available during
write/delete/hydration failure, but restart durability is not assured. A wire
cache's failed write or invalidation disables its disk fallback for that instance;
memory/live results continue normally. Recreating a cache/restarting is not proof
that an unsuccessfully invalidated disk entry was removed.

LDAP live-search results do not depend on successful optional cache admission.
Authoritative cached identity/list scans fail explicitly on store errors, invalid
CBOR, record/key mismatch, or invalid freshness metadata; partial scan results
are discarded. Expired records/attributes and unsupported legacy versions remain
ordinary misses, not usable identities. Cache inventory remains TTL/capacity/
domain scoped, not a complete AD inventory. Refresh writes, tombstone resolution,
deletion, and checkpoints remain strict: failure cannot advance the checkpoint.
Failed list-refresh timestamp reads request refresh conservatively, and failed
timestamp writes do not establish durable freshness.

On new failures, inspect daemon/store ownership, filesystem permissions, disk
space, and the closed-store lifecycle first. `other` is deliberately nonspecific;
use the affected operation's returned error in a private diagnostic context,
not a public metric label. After repairing availability, normal operations can
succeed again; historical counters remain. For corrupt/stale persistent state,
stop the daemon, make a private backup, move only `adbind-cbor-v1.db` out of the configured
persistence directory, and restart with reachable bootstrap DNS and AD to rebuild.
Do not restore old identity snapshots to regain offline authorization. Rebuild
also removes cached discovery and ticket-display metadata. See the README's
cache migration section; no privileged or live-AD mutation is authorized here.

### Linux protected LDAP boundary and TLS identity (L03)

Enabling `listeners.ldap` wires the shared read-only LDAPv3 boundary: simple Bind,
Search, StartTLS, RFC 2696 paging, Unbind and Abandon. Rebind clears previous
authority immediately, even when the new password fails. Authenticated searches
use the winning user's protected session and AD rights, never machine fallback.
Unsupported writes, SASL mechanisms, critical controls and extensions fail
explicitly. Ranged membership completion and paging stay pinned to the same
DC/session; partial, malformed, referred or out-of-scope data is refused.

`trusted_local: true` gives every local process that can reach the listener
the configured machine read authority only when both local and peer addresses
are loopback. Machine queries/filter predicates remain restricted to configured
DN subtrees and allowed identity/membership attributes; credential, LAPS, gMSA,
recovery and security-descriptor data is denied. Use StartTLS with explicitly
trusted proxy identity before password Bind: loopback plaintext alone does not
encrypt passwords. Non-loopback listeners require a supplied server identity,
explicit allowed client CIDRs and user authentication, and cannot enable
trusted-local anonymous machine reads.

Verified TLS remains the default for every upstream channel. To opt only the
enabled proxy's machine channels into actual mutual GSSAPI confidentiality:

```yaml
ldap:
  use_tls: true
  protection: tls
  server: ldap://dc.ad.example.test:389
ldap_proxy:
  machine_protection: gss_seal
```

Omit `machine_protection` or select `tls` for the default. Never disable global
TLS: winbind, password Bind, join/SPN administration and diagnostic channels
remain certificate-verified TLS. Combined winbind/proxy mode uses independent
machine domains with the same immutable roots/revocation generation; LDAP-only
mode owns the sealed machine domain directly. No plaintext, NTLM, signing-only,
TLS-plus-seal or TLS-failure fallback is accepted. An explicit `ldaps://`
endpoint is rejected with this opt-in rather than silently changing its scheme
or port. An explicit `ldap://` custom port is retained for both sealed machine
traffic and independent StartTLS channels. Same-account machine protection
changes use verified generation replacement; failed preparation retains the
working owner and successful publication retires old sessions.

Absent a supplied pair, enabled LDAP provisions a persistent private self-signed
P-256/SHA-256 serverAuth identity with 90-day validity and a 14-day renewal warning.
Ordinary restart/export never renews it; expired identity is refused. Supplied
certificate/key pairs must be complete, valid and private/controlled as above.
Clients must explicitly approve the public certificate/fingerprint; no global
trust is installed.

Run certificate management **as the instance's runtime identity after stopping
that instance**. These commands are offline: they do not read the machine keytab,
contact AD, start listeners or install trust. A running instance's ownership
lock refuses both export and renewal. For the example unit's paths:

```bash
adbind --config /etc/adbind-shared/config.yaml \
  --state-directory /var/lib/adbind-shared --print-ldap-certificate
adbind --config /etc/adbind-shared/config.yaml \
  --state-directory /var/lib/adbind-shared --renew-ldap-certificate
```

Stdout contains only public certificate PEM; stderr contains its SHA-256 pin,
expiry and renewal status. Export without an existing identity fails instead of
generating one. Explicit renewal atomically replaces only a generated identity
and prints its new public certificate. Approve/update every client's trust/pin
before restarting traffic; the old pin will no longer match. Supplied identities
must be renewed/replaced by their operator, not by the generated-identity command.
Do not distribute the combined private identity file from the state directory.

Actual Linux executable fixtures verify encrypted machine records, independent
TLS winbind/user channels, protocol restrictions, paging/ranges, failed-rebind
authority loss, TLS/seal replacement and bounded cleanup. They are synthetic
loopback peers, not live AD certification or native systemd/reboot evidence.

### Linux directory cache qualification (L04)

The shipped daemon uses the shared memory-only query cache. Positive results
expire at a fixed 300-second age by default; authoritative negative results
expire after five seconds. Hits do not renew either age. Membership revocation
can therefore lag by the positive TTL. Use `ldap_proxy.cache_enabled: false`
when callers require fresh upstream authorization: this disables storage and
query coalescing, not only cache hits. Expired membership is not accepted during
an outage. User sessions never borrow machine snapshots or another session's
cached results.

The executable regression exercises complete exact/base-object/direct
membership reuse, unfetched projections, types-only/limit isolation, negative
expiry, errors/partial responses, paging/volatile bypass, separate machine/user
and user-session namespaces, outage expiry and fresh disabled-cache ownership
after SIGHUP. Shared controlled-clock tests cover the exact default TTL
boundaries, observed update/delete/flush fences, canceled fills and incomplete
range refusal.

`TestLinuxLiveDirectoryReadOnly` is an opt-in test, not part of unattended
qualification. It requires `ADBIND_LIVE_AD_DOMAIN`, `ADBIND_LIVE_KEYTAB` and an
absolute `ADBIND_LIVE_DAEMON` path to an already built daemon. An optional
`ADBIND_LIVE_LDAP_CA_FILE` supplies trust; omission uses verified system trust.
Authorize that host/keytab before running it as the keytab's approved runtime
identity. It uses private temporary state and loopback high ports, reads the
selected machine object in `CN=Computers`, verifies SID/GUID presence, and
requires observable exact/object cache hits for TLS and machine GSS sealing.
Startup topology fences produce explicit unavailable responses; bounded
read-only retries must still establish a complete stable hit batch.
It submits no user password, changes no AD object, installs no service and
changes no NSS/PAM/resolver/SSH settings.

The authorized run on `labd1-al04.eu.example.com`, Debian GNU/Linux 13.7
amd64, with the existing root-owned host keytab passed both transports.
This establishes read-only daemon/cache evidence on that target, not user
password-policy, join/rejoin, native arm64/musl, systemd, reboot or soak
qualification. Those release gates remain outstanding.

### Linux query cache bounds and coalescing (L05)

The default query cache charges at most 10,000 entries and 64 MiB logical
result/index bytes, with a 1 MiB record limit. These are not process RSS bounds.
The legacy persistent machine-object cache is a separate allocation. Explicit
`cache_limits.ldap_max_entries`, `ldap_max_bytes` and `ldap_max_record_bytes`
apply to the shared proxy query owner. Oversized complete replies are returned
without caching; eviction/admission counters are available under
`runtime.ldap.query_cache`.

The actual-daemon fixture supplies 128 connection slots, 256 worker credits
and 512 MiB admission so 100 identical eligible cold callers all wait on one
logical producer. It verifies 100 complete results, one upstream query/one
fill and 100 subsequent exact hits. The `Shared` counter counts every flight
participant, including the producer's original caller: 100 in this fixture.
Closing one waiter preserves a survivor; closing the last joins the canceled
producer without a fill. SIGTERM also cancels a blocked flight and drains its
protected channel within the configured shutdown bound.

Executable tests check charged limits after every insertion, entry/byte
eviction, intact oversized replies without storage, no descriptor accumulation
over repeated bounded-cache cycles, and disabled-cache independent producers.
Disabling caching does not remove upstream session admission: independent
concurrent reads may receive an explicit busy refusal rather than being
coalesced or silently retried. Shared tests retain exact accounting boundaries,
preferred/hedged machine read selection, attempt/deadline limits, cancellation
joining and cold-producer admission refusal.

This is deterministic native amd64 executable evidence, not live AD
100-caller/resource-soak or certification of another libc/architecture.

### Linux password policy qualification (L06)

LDAP password Bind defaults to `single_dc`: one submission to one proven
writable DC, with no password retry or hedging. `ldap_proxy.auth.mode: race`
requires `--acknowledge-auth-race-risk` and uses the shared unique writable
electorate, default three and configurable one through eight. DC aliases do
not create votes/submissions; RODCs and unproven foreign routes are excluded.
User passwords always use verified TLS, even when machine reads use GSS
sealing. PAM/winbind authentication is not opted into LDAP race policy.

Canceling a request cannot undo a submitted password. Racing can amplify
lockout counters and accept stale replica credentials. First validated success
may precede loser drain, but admission credits remain held until cleanup joins;
cleanup overruns are logged without payloads. The default Bind budget is ten
seconds, configurable one through thirty, with bounded dial/TLS and
global/account/caller admission.

The shipped executable now verifies default and explicitly acknowledged race
configuration with its one writable synthetic DC, successful user-only Search,
exactly one password submission, wrong/locked/disabled verdict classification,
operational-failure distinction, failed-rebind authority loss, disconnect
cleanup, RODC exclusion, UPN/DN rate-limit equivalence and TLS failure before
password submission while sealed machine readiness remains available.
Shared protected three-DC wire/electorate tests retain the multi-DC majority,
alias-deduplication, deadline, positive-result timing and loser-credit evidence.
These deterministic fixtures are not live AD lockout qualification.

### Linux optional credential cache qualification (L07)

Directory caching and password caching are separate. Password caching is off
by default. Explicit `ldap_proxy.auth.password_cache.enabled: true` additionally
requires `--acknowledge-password-cache-risk`. The shared cache uses an
identity-bound HMAC verifier under a randomly generated per-owner key and
constant-time matching; it stores nothing in persistent state.

Default ages are 60 seconds of online freshness, one hour of absolute outage
acceptance and eight hours of verifier retention. Recoverable password bytes
are separately erased after at most five minutes. Hits renew none of these
ages. Retaining a verifier is not permission to authenticate after the absolute
acceptance deadline. Outage acceptance is stale evidence, not a fresh AD Bind;
protection/protocol failures and definitive account rejection cannot become
outage success.

A cached Bind establishes no upstream user session. It can reuse same-identity
query snapshots, or perform a bounded protected user-only session upgrade
while eligible recoverable password bytes exist. Admission still applies.
An expired/unavailable upgrade requires a live rebind or fails explicitly;
machine privileges are never substituted.

Actual-daemon tests prove live-only seeding, a fresh cached Bind without
submission/session, same-identity query reuse, one protected upgrade on miss,
explicit upgrade rejection without machine reads, wrong-password rejection,
fixed configured freshness, empty caches after same-state restart and
credential retirement on SIGHUP disable. State is also checked for fixture
password plaintext. Shared controlled-clock tests verify exact default
60s/1h/8h/5min boundaries, HMAC key separation/erasure, record charging and
no credential/verifier persistence. These results are offline qualification,
not authorization to test live stale passwords or lockout policy.

Linux host join defaults to `<SHORTNAME>$@<REALM>`, without the Windows
dedicated-account underscore prefix. The short-name base has a 15-character
limit; the appended `$` is not counted. The controller prompts on a terminal
with `Computer name (max 15 chars, without $): ` for an overlong hostname and
reprompts on invalid or empty input. Accepted bases contain only ASCII letters,
digits, hyphens and underscores; overrides must not include DNS labels or `$`.
Case is normalized, without silent truncation, hashing or an underscore prefix.
Provide `--computer-name` or an explicitly supplied valid shortening rule for
noninteractive name selection. Rule files use ordered `match:replacement`
entries, are bounded regular files, and cannot be symlinks or FIFOs. The first
matching valid replacement wins; no matching valid rule still requires the
terminal prompt. Invalid overrides, unreadable/malformed rules, EOF and
non-terminal input fail explicitly before requesting secrets or mutating AD.

Admin passwords remain terminal-only, non-echoed and byte-preserving; spaces
are not trimmed. Input honors cancellation and restores terminal state. A
noninteractive name override does not authorize reading passwords from a pipe
or command-line argument.

The actual short hostname/FQDN continues to determine host SPNs and DNS
identity even when a shorter account base is chosen. The chosen
account must remain consistent across AD, the keytab, daemon startup and SPN
commands, without changing the actual DNS hostname. See the
[consolidated design and remaining gates](REFACTORING.md#f6--p1-offline-checks-do-not-close-release-qualification)
before treating a Linux proxy deployment as qualified. L08 naming/input is
implemented and covered by native PTY, CLI, shared-library and shipped-binary
tests. The additional L09 implementation is described below; live mutating
joins and recovery/operations release gates are not yet qualified.

### Linux join ownership and selected identity (L09)

Mutating host join requires root and root-controlled real destination ancestry.
Use a verified `ldap://` StartTLS or `ldaps://` controller endpoint; credentials,
query strings and DN paths are not permitted in `--server`. `--tls-ca` supplies
additional verified administrative/machine trust. The administrative password
is submitted once over verified TLS, never via a machine-sealing exception.
The selected controller must have protected, unambiguous writable NTDS metadata;
an RODC or unknown writable identity is refused before computer mutation.

New objects default to `CN=Computers`. Relative CN/OU containers are resolved
inside the verified domain naming context, full foreign DNs are refused, and
names/filters are escaped. A new-object operation marker must survive readback.
Existing same-name objects require current-keytab machine authentication and
a protected SID/GUID/DN/DNS ownership match before modification. Computer or
SPN ambiguity, foreign objects, unproven identity and foreign SPN assignments
are errors, not permission to adopt/reset them. Writes address the immutable
AD object GUID rather than an interchangeable DN. Existing SPNs are preserved
by adding only missing host values; unrelated workstation flags are retained.

All generated account/service aliases use the same AD machine AES salt:
uppercase realm plus `host` plus the lowercase actual physical FQDN. Readback
must provide a positive 32-bit KVNO; missing values are not assumed to be 1.
Unrelated keytab principals are retained. A candidate must obtain a real
machine-account TGT and match the protected AD identity before active keytab/
Kerberos configuration publication. Existing runtime file ownership is
preserved; private keytabs are never made group/world readable.

Successful join writes non-secret root-owned
`<keytab-path>.identity.json` alongside the keytab. Its domain, selected
principal, physical FQDN, object DN/SID/GUID and KVNO bind normal Linux daemon
startup/reload and SPN commands to the selected account. Omit
`kerberos.principal`, or configure the exact selected principal; explicit
domain/principal conflicts fail. The daemon also checks the protected
SID/GUID/DNS/KVNO before accepting that machine session. Keep the metadata in
root-controlled directories readable by the intended runtime, and provision
the private keytab for that runtime separately. A copied/overridden keytab
must retain its matching root-controlled metadata. Missing metadata keeps
valid legacy explicit/default principal behavior.

SPN add/delete require the same protected machine-key ownership proof and
verified administrative TLS, using the configuration's CA policy. Keytab
updates are prepared before AD mutation, refuse unrelated colliding service
keys and preserve unrelated principals. SPN listing is scoped to service keys
belonging to the selected machine account, not every principal in a merged
keytab. Cross-realm/malformed SPNs are refused.

L09 tests cover flag mapping, uniqueness/ownership refusal, escaping,
delegation errors, writable-DC proof, TLS-before-secret enforcement, uniform
AES/KVNO, keytab/SPN preservation, native root-controlled configuration handoff
and runtime-owner preservation. A separately authorized real-AD read-only
ownership check passed on the existing host keytab. It does not establish
new-account/reset/SPN mutation qualification. AD password reset and local
publication are not a single transaction; the L10 safeguards below address
local recovery, not AD replication convergence or release certification.

### Linux join/SPN recovery and cancellation (L10)

Join and SPN add/delete require root-controlled real artifact directories and
root for controlled recovery publication. Root does not substitute for AD
delegation. Destination parents must already exist and cannot be group/world
writable, even with a sticky bit. A private controlled directory below a
trusted sticky ancestor is allowed; a shared `/tmp` destination is not.
Output names using the
`.adjoin-` prefix or `.identity.json`, `.join-pending.json` and
`.adbind-join.lock` suffixes are reserved. Private non-linked lock files next to
each destination serialize competing joins/SPN updates, including joins using
different keytabs but the same Kerberos configuration.

Before any account mutation, preflight validates destinations/owners and
stages recoverable AES keys and Kerberos configuration in an operation-owned
`.adjoin-recovery-<random-id>` directory beside the keytab. Its mode is 0700;
all candidates, original backups and `journal.json` are 0600. The journal
records exact paths, original hashes/modes/UID/GID, selected account/DC, object
identity, operation stages and confirmed KVNO. Neither administrative nor
machine passwords are escrowed. Before actual KVNO readback, the staged
keytab's version is explicitly provisional: `kvno_confirmed: false` and journal
KVNO 0. Its AES key material is recoverable, but a staged version is not proof
of the actual AD version and is never published as authoritative.

Every AD write has a durable intent followed by a confirmed stage only after
its reply. A missing/failed reply is ambiguous, not proof that AD stayed
unchanged. File data is synced before atomic rename; parent directories are
synced afterward. Candidate TGT and protected identity must pass before active
keytab, Kerberos configuration and selected identity publication. Original
files are retained during publication, external file/owner changes refuse
overwrite, and SPN changes require exact object/readback confirmation.

Before the first mutation, `<keytab>.join-pending.json` prevents normal daemon
startup/reload and subsequent join/SPN commands from adopting incomplete
artifacts, even if ownership metadata is absent. Success removes and syncs
that marker only after all publications finish, then removes private candidate
copies/backups. Pre-mutation failures clean unused candidates. Any uncertain
or confirmed AD mutation retains the private recovery directory and reports
nonzero `recovery_required`, its last durable stage and exact journal path.
No old-file restoration is claimed to reverse an AD password change.

If recovery is required:

1. Do not blindly rerun join, delete the pending marker, reset the account,
   start the daemon or copy old keys back over new keys.
2. Inspect the **non-secret** `journal.json` as root. `history` distinguishes
   attempted from confirmed stages; `originals` maps backup names to exact
   destinations and their previous ownership. Keep `candidate.keytab`,
   `candidate.krb5.conf`, any `candidate.identity.json`, and `original-*`
   private. Never print/upload keytab bytes or put passwords in commands/logs.
3. With separately authorized AD authority, verify the recorded SID/GUID/DN
   and actual KVNO on the recorded writable DC. If KVNO is unconfirmed, have
   the recovery operator re-version the retained candidate AES entries to
   actual authoritative readback; do not assume version 1.
4. Verify a machine TGT and protected identity with the candidate before
   completing any remaining publications. Preserve runtime UID/GID and 0600
   keytab mode; keep non-secret identity root-controlled. Restore originals
   only when AD identity/credential state positively proves that appropriate.
5. Remove/sync the pending marker only after confirming coherent verified
   active artifacts. Retain redacted stage evidence, then remove the exact
   private operation directory when its credentials are no longer needed.

These are operator recovery steps, not a Linux `--resume` or automatic rollback
command. The pending marker intentionally fails closed until that recovery is
completed. Cancellation cannot undo submitted AD writes.

The library applies a two-minute maximum operation budget and honors shorter
caller deadlines. Administrative TLS/Bind, bounded LDAP searches/writes,
shared nonrecursive DNS discovery and operation-owned Kerberos verification
honor cancellation. TGT attempts use the same selected DC and the shared
context-managed Kerberos transport; retry sleeps cancel and clients/workers
drain. The controller carries SIGINT/SIGTERM cancellation through join and
SPN input/library calls. SPN prompts use the same byte-preserving non-echoing
terminal reader as join. TLS or administrative Bind failure never causes a
password retry, sealing/plaintext fallback or reflective password diagnostic.

### Actual joined-identity qualification (L11)

After separately approved successful joins, the opt-in
`TestLinuxLiveJoinedIdentityReadOnly` exercises the actual daemon and
`adctl spn list`. It does not join/reset AD, change host policy or install a
service. Run it once on a real short-name host after a default join and once
on a real overlong-name host after the alternative-name join. An override on
a short-name host is explicitly refused as overlong-host evidence.

Set these **non-secret** test inputs only for approved fixtures:

- `ADBIND_LIVE_JOINED_IDENTITY=default` or `alternative`.
- `ADBIND_LIVE_AD_DOMAIN`, absolute `ADBIND_LIVE_KEYTAB` with its actual
  root-controlled successful-join metadata, absolute `ADBIND_LIVE_DAEMON`
  and `ADBIND_LIVE_ADCTL`; optional absolute `ADBIND_LIVE_LDAP_CA_FILE` and
  `ADBIND_LIVE_JOIN_IDENTITY_FILE` for a service's controlled external binding.
- `ADBIND_LIVE_USER_DN` and `ADBIND_LIVE_GROUP_DN` naming an authorized user
  and group with an existing direct `member`/`memberOf` relationship.

Run the narrowly selected test with the pinned toolchain and a runtime that
can read the private keytab and controlled metadata:
`go test ./cmd/adbind -run '^TestLinuxLiveJoinedIdentityReadOnly$' -count=1 -v`.
For a root runtime, compile the test executable as the build user, then run
only that named test under the approved identity; never run a broad test suite
with production credentials. Never supply passwords in environment variables,
argv or logs, and do not construct replacement metadata to make a gate pass.
Omit `ADBIND_LIVE_LDAP_CA_FILE` to use verified system trust; the generated
configuration must omit `tls_ca_file`, not emit an explicitly empty value.

The test omits `kerberos.principal`, checks selected SID/GUID/account through
verified local StartTLS and the protected upstream, proves complete identical
cache hits for machine/user/group reads, checks physical-host SPN keys using
the shipped controller, and repeats after a daemon restart, separately for
TLS and machine-only sealing. It uses private temporary config/state and
loopback high ports with winbind/DNS/Kerberos listeners disabled. Retain join
commands/results, revision/toolchain/OS/runtime/DC versions and redacted test
output together; this read-only test alone does not establish that the required
joins, password policies, service lifecycle or platform matrix were qualified.

The actual short-host default gate has passed on Debian 13.7 amd64 after a
separately approved owned reset and active-keytab/identity publication at KVNO 2:
protected machine/user/group reads, complete cache repeats, physical-host SPN
listing and two daemon starts for both TLS and machine-only sealing. No user
password Bind or membership mutation was included. This is not new-account,
overlong-host, service/reboot, outage/soak or full native-platform evidence.
See the specification's certification record for retained evidence and remaining
boundaries. Synthetic configuration tests must use offline planning or isolated
credential paths; never remove genuine host identity metadata to run the suite.

### Clean Linux packages and join-to-service handoff (L12)

`RELEASE_VERSION=vX.Y.Z make release-linux` builds amd64 and arm64 ELF commands
and separate binary-bound CycloneDX SBOMs with the pinned toolchain, then emits
`dist/adbind-vX.Y.Z-linux-<arch>.zip`. It does not install/start anything.
The static Go binaries have no libc build dependency; this is not proof of
native arm64, musl/non-systemd or live AD compatibility.

The packager verifies actual ELF/Go architecture, command identity and linked
version, requires exactly two commands/two matching SBOMs, and reads only
allowlisted bounded regular public documents, the Linux example and hardened
unit. It rejects extra staging files, links, credentials in examples and wrong
versions/targets. ZIP metadata is reproducible, executable modes are 0755,
public files 0644, and manifest/checksums cover every payload. Only the fixed
deployment keytab placeholder is permitted in the Linux example; Windows
examples retain their stricter empty-credential policy. Verify externally
trusted archive checksums/provenance before extraction/execution.

For a complete candidate, `make release` also builds the Windows ZIP and legacy
raw Linux amd64 files and finalizes the exact six-payload external checksum
manifest. Both Linux ZIPs and the Windows ZIP are direct candidate-CI provenance
subjects and are uploaded in separate platform groups; the amd64 group retains
the raw commands/module inventory. See the [complete delivery contract](README.md#complete-candidate-delivery).
A single platform download intentionally lacks the other groups and must not
be reported as a complete release. With all outputs and the matching canonical
checkout, `go run ./cmd/release-package -verify-delivery -version vX.Y.Z`
checks the complete set without writing files. Repackaging reproducibility
assumes identical binaries, public source documents and pinned Go toolchain;
module-inventory invocation timestamps are not claimed reproducible.

Operator handoff, requiring separate installation/host-policy consent:

1. Complete the approved actual host join as root in private controlled
   destinations. Retain its machine keytab and adjacent successful identity
   metadata together; resolve any recovery-required state before continuing.
   A valid alternative account keeps the physical hostname/FQDN/SPNs.
2. Approve an existing dedicated `adbind` service user/group; provision
   `/var/lib/adbind-credentials` as adbind:adbind 0700 and a private
   `machine.keytab` copy as adbind:adbind 0600. Provision the corresponding
   non-secret identity copy under root-controlled `/etc/adbind-shared` as
   root:root 0644. Never move root-controlled metadata into a runtime-writable
   ancestry or make the keytab group/world-readable.
3. Configure `kerberos.keytab` and `kerberos.join_identity_file` as in the
   example, without `kerberos.principal`. Check configuration offline first,
   then start an approved isolated high-port foreground instance to verify
   actual protected identity/readiness before service promotion. Configure
   client trust using the explicitly exported public LDAP certificate.
4. Install the unit only with scoped consent. Its explicit user and
   `CAP_NET_BIND_SERVICE` cover default low ports; remove capability directives
   when every enabled port is high. Winbind remains default-on; a proxy-only
   config must explicitly disable it and remove socket/NSS-specific settings.
   Auth-race/password-cache opt-ins require the same explicit acknowledged
   ExecStart flags as foreground operation.
5. Administer SPNs using the controlled original join keytab
   (`adctl spn add/list/del --config PATH --keytab ORIGINAL_PATH` as applicable),
   not a runtime-writable service-copy directory. The config's explicit
   identity must match that original. Approved service-copy publication is a
   separate operator action: stop the affected runtime, verify originals and
   candidates, preserve owners/modes and publish the keytab/metadata together.
   A new account/SID/GUID requires restart, not same-account reload.
6. For eligible same-account key/trust replacement, prepare and verify before
   reload. A failed candidate preserves the active generation with a reload
   error. Retain protected live success/refusal evidence and restore only a
   coherent still-valid pair; old local keys do not reverse an AD reset.

The unit does not authorize join/reset, resolver/NSS/PAM/SSH changes, firewall
changes, CA installation, outages or reboot. Native service start/restart,
reboot, trust/keytab rollback, outage/recovery and bounded resource soak remain
separate mandatory qualification gates. Record revision/toolchain,
distribution/kernel/architecture, runtime UID/GID, AD/DC versions, effective
policy, commands, duration, readiness and worker/descriptor baselines/results,
plus exact approved cleanup; never retain credential/keytab contents.

## Linux systemd journal logging

## Quick Start

### For Manual Testing (Development)

```bash
# Build the binary
cd /home/dev01/proj2/adbind
go build -o adbind ./cmd/adbind

# Run manually - logs go to terminal + journal
sudo ./adbind --config config.yaml

# With debug flags
sudo ./adbind --config config.yaml --debug-krb5 --debug-gssapi-auth

# Output will show:
# [INFO] 2026/02/15 17:39:05 logger.go:126: Starting adbind version v0.1.0+dev
```

### For Production (Systemd Service)

#### Step 1: Install Service File

```bash
sudo cp /tmp/adbind.service /etc/systemd/system/adbind.service
sudo systemctl daemon-reload
```

#### Step 2: Configure Service (optional)

Edit `/etc/systemd/system/adbind.service` if needed:
- Change `ExecStart` path if binary location differs
- Adjust `--config` path to your config file location
- Add `--debug-*` flags if needed in development

#### Step 3: Enable and Start Service

```bash
# Enable on boot
sudo systemctl enable adbind.service

# Start the service
sudo systemctl start adbind.service

# Check status
sudo systemctl status adbind.service
```

#### Step 4: Verify Logging

```bash
# View logs in real-time
sudo journalctl -u adbind -f

# View last 50 lines
sudo journalctl -u adbind -n 50

# Search for specific events
sudo journalctl -u adbind | grep "GSSAPI"
```

## Verification Checklist

### Validated Reload and Host Integration

LDAP settings except `base_dn`, Kerberos settings, keytab/CA contents and desired topology are reconciled without restarting. Invalid replacements retain the active generation. Explicitly retry after correcting inputs:

```bash
sudo systemctl kill --signal=HUP --kill-who=main adbind.service
sudo journalctl -u adbind -n 50
```

Do not assume `systemctl reload` is configured: the service needs a matching `ExecReload`. Domain/discovery, naming context, socket/protocol, service/cache limits, DNS policy and host-integration policy require restart. CLI overrides still apply. See [R6 policy](README.md#runtime-reload-and-host-ownership-r6).

All host integration defaults off. Preview with `adbind --config config.yaml --host-config-dry-run`; this does not prove actual listeners, AD connectivity or service activation. Preview requires an explicit domain and parses policy offline, without reading keytabs/join identity or activating logger, profiler, cache flush or listeners. It only reads an administrator resolver baseline when that plan is enabled. Conflicting certificate-management flags are rejected, and a failed/short output write is a command failure, not a complete plan. See [preview and result-publication semantics](README.md#runtime-reload-and-host-ownership-r6).

Unix `adctl spn add/list/del` result-output errors preserve their causes. If an
operation completed but reporting failed, inspect local/directory state before
retrying; an output failure does not roll back already completed AD/keytab
changes, and the command never replays the mutation to repair stdout.

Before opting in, provision top-level Kerberos/SSH include declarations and verify effective precedence on a disposable host. Existing unowned include files are rejected; parent files are never edited. SSH requires `sshd` and `systemctl reload ssh.service`. Use platform-managed resolver settings for NetworkManager/systemd-resolved, symlinks or bind-mounted resolver files rather than enabling direct file ownership.

The configured private state directory holds an exclusive lock and durable original-content journal. Preserve it across restarts. Shutdown restores exact administrator originals; startup recovers interrupted transactions. An external edit produces a conflict, preserves the edit and retains recovery metadata. Stop the daemon and resolve the conflicting file/journal deliberately; do not remove the journal as a workaround. Back up this directory privately with deployment configuration. Filesystem rollback is not an atomic multi-file view for external readers.

R6 offline failure and crash fixtures passed; privileged platform activation, crash recovery on the deployment filesystem and live AD reload during traffic still require designated-host qualification. No host configuration was modified to run the offline gate.

- [ ] Binary compiles: `go build -o adbind ./cmd/adbind`
- [ ] Manual execution works: `sudo timeout 5s ./adbind --config config.yaml`
- [ ] Logs appear with [INFO] prefix in terminal
- [ ] Service file exists: `/tmp/adbind.service`
- [ ] Documentation files present:
  - [ ] `LOGGING.md`
  - [ ] `LOGGING_QUICK_REFERENCE.md`

## Testing Logging Features

### Test 1: Manual Mode with Stdout Capture

```bash
sudo ./adbind --config config.yaml 2>&1 | head -20
```

**Expected Output:**
```
[INFO] 2026/02/15 17:39:05 logger.go:126: Loading configuration from: config.yaml
[INFO] 2026/02/15 17:39:05 logger.go:126: Starting adbind version v0.1.0+dev
[INFO] 2026/02/15 17:39:05 logger.go:126: Domain: eu.example.com
```

### Test 2: Journal Access

```bash
# If running manually, check if also written to journal:
sudo journalctl -n 10 -u adbind 2>/dev/null || echo "Journal integration working"

# If running as service:
sudo journalctl -u adbind -n 10
```

### Test 3: Debug Logging

```bash
sudo timeout 5s ./adbind --config config.yaml --debug-dns-lookups 2>&1 | grep DEBUG
```

**Expected:** Debug messages appear when debug flags enabled

### Test 4: Service Integration

```bash
# Install and start service
sudo cp /tmp/adbind.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl start adbind

# Check logs only in journal (no stdout)
sudo journalctl -u adbind -f

# Stop service
sudo systemctl stop adbind
```

## Common Operations

### View Latest Logs

```bash
# Last 50 lines
sudo journalctl -u adbind -n 50

# Follow in real-time (Ctrl+C to exit)
sudo journalctl -u adbind -f

# Last 5 minutes
sudo journalctl -u adbind --since "5 minutes ago"
```

### Filter by Severity

```bash
# Only errors and warnings
sudo journalctl -u adbind -p err

# Only warnings
sudo journalctl -u adbind -p warning

# Info and above
sudo journalctl -u adbind -p info
```

### Search for Specific Events

```bash
# Authentication events
sudo journalctl -u adbind | grep -i auth

# Kerberos events
sudo journalctl -u adbind | grep -i krb

# LDAP events
sudo journalctl -u adbind | grep -i ldap

# Errors
sudo journalctl -u adbind | grep ERROR
```

### Export Logs

```bash
# Save to file
sudo journalctl -u adbind > adbind-logs.txt

# JSON format
sudo journalctl -u adbind -o json > adbind-logs.json

# With timestamps
sudo journalctl -u adbind -o short-full > adbind-logs-dated.txt
```

## Service Management

### View Service Status

```bash
sudo systemctl status adbind
```

### View Service Logs

```bash
# Last 20 lines
sudo journalctl -u adbind -n 20

# Follow live
sudo journalctl -u adbind -f

# Since service started
sudo journalctl -u adbind -b
```

### Restart Service

```bash
# Soft restart
sudo systemctl restart adbind

# Hard restart (kill + start)
sudo systemctl stop adbind && sleep 1 && sudo systemctl start adbind
```

### Check if Running

```bash
sudo systemctl is-active adbind  # Returns "active" or "inactive"
```

### Enable/Disable on Boot

```bash
# Enable (start on boot)
sudo systemctl enable adbind

# Disable (don't start on boot)
sudo systemctl disable adbind
```

## Troubleshooting

### Service won't start

```bash
# Check service status
sudo systemctl status adbind

# View detailed logs
sudo journalctl -u adbind -n 50

# View error logs
sudo journalctl -u adbind -p err
```

### No logs in journal (manual mode)

- Verify journal socket exists: `ls -la /run/systemd/journal/socket`
- Check permissions: `sudo journalctl -u adbind`
- Logs go to stdout if journal unavailable - this is expected

### Too much output

```bash
# Filter to just info level
sudo journalctl -u adbind -p info

# Only errors
sudo journalctl -u adbind -p err

# Remove debug by disabling --debug-* flags
```

### Find the Config File Location

```bash
# Check service file
cat /etc/systemd/system/adbind.service | grep ExecStart

# Default location: /etc/adbind/config.yaml
```

## Systemd Service File Reference

Location: `/etc/systemd/system/adbind.service`

Key settings:
- `Type=simple` - Standard daemon (restart manually or via systemctl)
- `ExecStart` - Binary path and flags
- `Restart=on-failure` - Auto-restart if crash
- `RestartSec=10` - Wait 10 seconds before restart
- `StandardOutput=journal` - Send stdout to journal
- `StandardError=journal` - Send stderr to journal

To edit:
```bash
sudo systemctl edit adbind
# or
sudo nano /etc/systemd/system/adbind.service
sudo systemctl daemon-reload
sudo systemctl restart adbind
```

## Log Rotation

Systemd journal automatically manages log rotation. Configuration:
- `/etc/systemd/journald.conf`
- Logs stored in `/var/log/journal/` (persistent) or `/run/log/journal/` (temporary)

View journal usage:
```bash
sudo journalctl --disk-usage

# Vacuum old logs (older than 4 weeks)
sudo journalctl --vacuum-time=4weeks

# Limit to size
sudo journalctl --vacuum-size=100M
```

## Integration with Log Aggregation

### Forward to syslog

Add to service file:
```
StandardError=journal
StandardOutput=journal
```

Then configure journal to forward to syslog via:
```bash
sudo nano /etc/systemd/journald.conf
# Set: ForwardToSyslog=yes
sudo systemctl restart systemd-journald
```

### For ELK Stack / Splunk

Export JSON format:
```bash
sudo journalctl -u adbind -o json | while read line; do
    echo "$line" | jq . > /tmp/elk-ingest.json
done
```

## Performance Considerations

- Journal writes are asynchronous - minimal performance impact
- Debug logging can be disabled in production
- Service restart doesn't lose recent logs (stored in journal)
- Journal storage is configurable (see `/etc/systemd/journald.conf`)

## Next Steps

1. ✓ Systemd journal logging implemented
2. → Test with actual client requests
3. → Monitor logs during normal operation
4. → Tune debug flags based on needs
5. → Configure log rotation if needed
6. → Set up log aggregation/monitoring
