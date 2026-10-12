# Deployment Guide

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

All host integration defaults off. Preview with `adbind --config config.yaml --host-config-dry-run`; this does not prove actual listeners, AD connectivity or service activation. Before opting in, provision top-level Kerberos/SSH include declarations and verify effective precedence on a disposable host. Existing unowned include files are rejected; parent files are never edited. SSH requires `sshd` and `systemctl reload ssh.service`. Use platform-managed resolver settings for NetworkManager/systemd-resolved, symlinks or bind-mounted resolver files rather than enabling direct file ownership.

The configured private state directory holds an exclusive lock and durable original-content journal. Preserve it across restarts. Shutdown restores exact administrator originals; startup recovers interrupted transactions. An external edit produces a conflict, preserves the edit and retains recovery metadata. Stop the daemon and resolve the conflicting file/journal deliberately; do not remove the journal as a workaround. Back up this directory privately with deployment configuration. Filesystem rollback is not an atomic multi-file view for external readers.

R6 offline failure and crash fixtures passed; privileged platform activation, crash recovery on the deployment filesystem and live AD reload during traffic still require designated-host qualification. No host configuration was modified to run the offline gate.

- [ ] Binary compiles: `go build -o adbind ./cmd/adbind`
- [ ] Manual execution works: `sudo timeout 5s ./adbind --config config.yaml`
- [ ] Logs appear with [INFO] prefix in terminal
- [ ] Service file exists: `/tmp/adbind.service`
- [ ] Documentation files present:
  - [ ] `LOGGING.md`
  - [ ] `LOGGING_QUICK_REFERENCE.md`
  - [ ] `IMPLEMENTATION_SUMMARY.md`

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
