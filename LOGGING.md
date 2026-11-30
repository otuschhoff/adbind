# Logging for adbind

## Windows runtime and packaged operator controls (W16)

Normal foreground and SCM execution share the structured logger and independent
sink queues. Foreground also writes console diagnostics; a standalone instance
does not register an Event Log source. Configure Event Log off and a private
file sink on when no owned provider has been installed. Event Log startup errors
are explicit, not an implicit file/syslog fallback. See
[deployment](DEPLOYMENT_GUIDE.md#windows-proxy-service-and-foreground-w16).

`adctl service log` inspects an owned installation and selects Event Log before
file history by default; specify `--source file` for configured file archives.
Syslog is output-only. Follow is cancellable; all filters apply before the line
limit and clock jumps do not reorder source records. `adctl service status --json`
includes actual sink/cache/auth health and non-secret effective runtime policies.

Foreground configuration reload rejection/publication emits component
`configuration` events. A failed replacement preserves active policies; an
accepted replacement disconnects/drains old LDAP sessions. Managed service
inputs use immutable manifests, so updates must go through `service enable`.
Logging configuration and local TLS identity remain restart-only. Cache ages,
rate limits, verified upstream LDAP, and local sink bounds are never relaxed by
a reload failure.

## Bounded structured logging (W11)

W11 adds a shared version-1 event schema: UTC timestamp, numeric severity and
stable event ID, service instance, configuration generation, component,
correlation ID, endpoint/DC identifier, outcome, duration in nanoseconds, safe
error code, and diagnostic message. IDs 1000-1003 are reserved for legacy
messages, listener transitions, loss summaries, and sink failures.

The existing `Info[f]`, `Warn[f]`, `Error[f]`, and `Debug[f]` methods remain.
Windows console logging, explicit structured logging, and all managed ordinary
file mirrors use `pkg/logging.Dispatcher`. Linux console/journal-only logging
keeps its legacy presentation; typed `Emit` events retain their JSON schema.
Initialize the global logger before its first use; reinitialization
is an explicit error. Failed initialization can be retried.

### Directory cache and initial-scan diagnostics

Protected directory lookups that fail a cache-generation fence emit one warning
per shared producer with pool-change and invalid-authority booleans, old/new
directory revision numbers and the selected policy generation. Managed event
metadata supplies the configuration generation. No credentials, entries, DNs,
query filters, authority hashes or wire payloads are included. The warning does
not authorize a stale result or automatically replay the failed lookup.

Domain scanner owners emit `Initial ... scan completed` after their first trust
domain, DC lookup or domain-info scan returns. Completion is not a successful
scan or a readiness/authorization guarantee. Later scans and directory writes
may still invalidate reads. These observations distinguish asynchronous startup
metadata work from listener/LDAP readiness; executable tests can await the
initial work before testing a stable directory snapshot.

### Legacy console/journal output

Linux console/journal-only logging retains its synchronous behavior, timestamps,
severity and text presentation. Under systemd it selects journal only; otherwise
an available journal selects console plus journal, and no journal selects console
only. `DisableConsole` still disables console, not journal. Explicit structured
options and managed sinks keep their existing independent dispatcher queues.

Legacy `Emit` now returns destination-labeled errors preserving each underlying
cause (`errors.Is`/`errors.As`), including short/zero writes and failed stderr
diagnostics. Delivery to one destination does not hide failure of another.
The void `Info[f]`/`Warn[f]`/`Error[f]`/`Debug[f]` APIs remain source-compatible:
inspect `Logger.Health()` to observe their output failures. The shared encoder
and debug filtering still apply before output; typed events remain JSON.

Legacy health now lists the actual enabled `console` and/or `journal` sinks,
instead of one fabricated healthy `legacy` sink. A `stderr` entry appears only
after an emergency diagnostic is attempted; a silent logger has no sinks.
For each attempted destination, complete writes increment `Written`; failed or
short writes increment `Failures` and `Dropped`, set a safe `LastErrorCode` and
mark it `degraded`. The next successful write restores `healthy` and clears the
code, retaining cumulative counters. These are last-observed results, not
connectivity probes or durability guarantees. A successful stderr diagnostic
does not recover the failed primary destination, and a recovered primary does
not declare an untried stderr sink recovered. Health snapshots are detached
copies and do not wait for a blocked output syscall.

After both primary destinations have been attempted, a transition to failure
emits one bounded-length stderr diagnostic containing only event ID, sink name and
safe error code, never the event text, file path or raw sink error. Continued
failure of that destination suppresses repeated emergency diagnostics and
increments `EmergencyDropped`; a successful primary write re-arms reporting
for its next outage. Stderr failure is returned and recorded, never recursively
logged. As before, stderr carries a diagnostic, not a copy of the lost event.
There is no retry, replay or synthetic loss-summary event on the legacy path;
`LossReported` and queue counts remain zero.

This bounds diagnostic size/frequency and retained state, **not syscall latency**.
Legacy primary and emergency writes remain synchronous and may block in the OS;
they do not acquire the dispatcher's watchdog, queues or shutdown guarantees.
`CloseContext` still does not close process-owned stdout/stderr/journal handles.
Select structured logging for independent sink workers, bounded admission and
drain behavior. These legacy changes do not alter structured health/loss policy.

Never pass passwords, keytab material, tickets, SASL tokens, packet payloads, or
credential-bearing command lines to logging methods, even at debug level.
There are no arbitrary field maps, raw errors, or byte attachments in the event
model. The shared encoder additionally redacts whole credential-sensitive
diagnostics (including labeled secrets and credential-bearing URLs) across all
text fields. This conservative defense can hide otherwise harmless diagnostic
text; use the typed component/outcome/error-code fields for meaningful safe
details. It cannot identify an unlabeled opaque secret: safe call sites remain
mandatory. Historical logs are not sanitized retroactively.

### Queue, latency, health, and shutdown

Each structured sink has one worker and an independent queue, bounded by **1,024 queued
events and 4 MiB of serialized data** by default. One additional in-flight
event is permitted per worker. Events, including the terminating newline, are
limited to **64 KiB after JSON serialization**; explicit truncation metadata
records the original message size. Higher-priority events displace lower-priority
queued events, preferring debug/info eviction before warnings/errors. Admission
never waits for a sink; saturation increments loss counters and can return
`ErrQueueFull`. Legacy void logging methods expose loss through health.

The default write budget is two seconds, with failure backoff from 100 ms to
60 seconds. A watchdog marks a stalled sink degraded. Context-aware sinks
must honor the budget. A regular-file kernel call cannot always be forcibly
interrupted safely: it retains only its single worker/handle until returning,
not an expanding collection of timeout goroutines. Authentication callers and
other sinks continue, and `CloseContext` returns within the process's drain
budget. Late writes are not counted as successful budget-compliant delivery.

`Logger.Health()`/`Dispatcher.Snapshot()` report queued bytes/events, written and
dropped events, failures, reported loss, safe error code, and state for every
structured sink. Structured recovery emits a loss summary before normal events.
A separate 16-event
emergency queue has one worker and a drop counter; the default logger reports
only safe sink identifiers/error codes to stderr, never recursively into a
failed sink. A blocked emergency channel cannot block event producers.

`CloseContext(ctx)` drains within the supplied process budget; `Close()` defaults
to two seconds, configurable with `Options.ShutdownTimeout` (maximum 30 seconds).
Check its returned error. Queue delivery is best-effort, not a durable audit
guarantee. There is no disk spool.

### Private rotating JSON-lines files

`Options.MirrorFilePath` / Linux `--log-file` now use bounded JSON-lines, not an
unbounded plaintext append file. Defaults are **10 MiB per active/uncompressed
file, seven closed archives, and gzip compression**. The directory must be
dedicated and private: Unix owner-only permissions, or the existing protected
Windows SYSTEM/Administrators/owner ACL policy. Symlinks/reparse points,
hard-linked files, unsafe permissions, and competing writers are rejected.
Use a new private directory/path when migrating old plaintext mirrors.
Oversized or incompatible existing files fail initialization explicitly.

Rotation closes and syncs the active handle before renaming. Compression runs
serially on the file worker with one fixed scratch path. Its size is bounded by
the configured input cap plus 1 MiB of gzip overhead; copy memory is 32 KiB.
Publication uses a rename only after successful compression, sync, and handle
close. The source handle also closes before source removal, including Windows.
Pending uncompressed archives count toward retention; oldest archives are
removed first, making room before publishing another.

Startup discards an incomplete scratch file, validates published gzip archives,
recovers pending compression, removes a source only after validating its
published gzip, and trims an interrupted final JSON event. Non-JSON legacy
tails and corrupt/oversized archives are explicit errors. All owned descriptors
and the OS-enforced single-owner lock close on shutdown.

`--log-file-auto-suffix` retains timestamped active filenames. All runs of that
unsuffixed path share one lock, archive namespace, and scratch path; previous
timestamped active files become bounded archives. Restarting cannot bypass
retention by creating an unlimited set of timestamped files.

`config.EffectiveLogging.NewLogger(options)` explicitly constructs a configured
sink owners and wires configuration queue/file limits. Instance/generation,
write/drain budgets, and emergency diagnostics can be provided by its owner.
W12 implements explicitly selected Event Log and TCP/TLS syslog sinks; invalid
or unprovisioned selections fail initialization rather than being ignored.
W14 wires these owners into managed Windows proxy/SCM startup.
General foreground integration and `adctl service log` remain gated for their
later phases; platform-check still activates no configured sinks.

## Windows Event Log and TCP/TLS syslog (W12)

These sinks can be used through library APIs or W14 managed SCM bootstrap. Configure an explicit
owner with `config.EffectiveLogging.NewLogger(options)`, or use
`logging.Options.EventLog` / `Syslog`. The configured owner requires Event Log
or bounded files as a local diagnostic channel. Collector unavailability does
not prevent startup; a missing or invalid Event Log registration does.
Construction failure closes already opened sink owners.

### Registered Windows Event Log source

The default classic registered source is **adbind** in **Application**.
`InstallEventLogSource(source, absoluteMessageFile)` and
`RemoveEventLogSource(source)` are explicit elevated provisioning helpers.
They are never called automatically by sink initialization or event writes.
Only the bounded `adbind` / `adbind-...` namespace is accepted. The registrar
refuses unrelated/unowned registrations, validates embedded message resources
through data-only loading, permits idempotent owned updates, and reports
rollback failures. The executable/resource path must be canonical, local, and
free of reparse points. W14 `adctl service enable` wires these helpers into
owned transactional installation/rollback, validates resources even when
Event Log is disabled, and never changes shared Application retention.

Stable IDs **1000-1003** use one structured JSON insertion string. Severity
0-3 maps to native Error, 4 to Warning, and 5-7 to Information; JSON preserves
the exact severity and all common metadata. Event Log records have a stricter
**24 KiB JSON limit**, with shared truncation metadata, to remain safely below
the native UTF-16/event-size ceiling. This does not lower the file/syslog cap.
Report failures retire the source handle; subsequent queued writes reopen it
under the dispatcher backoff policy.

`InspectEventLogSource(source)` exposes the source/channel, resource path,
schema version, IDs, native types, effective Application capacity, retention
seconds, and overwrite policy. Registration does not change shared Application
capacity or retention; **host policy controls Event Log history**. Removing a
source does not remove historical events, but future rendering needs its message
resources to remain available.

The checked-in `provider_windows_{amd64,arm64,386}.syso` message tables link
transitively into Windows commands. Regenerate with
`go run ./cmd/eventlog-resource`; verify with
`go run ./cmd/eventlog-resource -check` or `make resources`. The deterministic
pure-Go generator needs no Windows SDK/resource compiler; `make check` includes
resource freshness and generator tests.

### Direct syslog transport

With `logging.syslog.enabled: true`, omission of `address` selects
**syslog.&lt;validated-primary-AD-DNS-domain&gt;:514** for `transport: tcp`,
or port **6514** for explicitly selected `transport: tls`. Explicit bounded
unicast host:port destinations take precedence, including IPv6 literals in
brackets. This is the daemon's primary AD DNS domain, never a user's domain,
NetBIOS name or DNS search suffix. There is no UDP, broadcast or plaintext
fallback.

Messages use **RFC 5424**, daemon facility, shared severity, a UTC timestamp
with at most six fractional digits, app name `adbind`, process ID, and
`event-<id>` MSGID. The UTF-8 BOM and full versioned JSON are in MSG; JSON keeps
the original nanosecond timestamp. **RFC 6587 octet counting** measures encoded
bytes, not characters or lines; embedded newlines cannot break framing.
The complete RFC 5424 message is capped at 64 KiB, with explicit shared
truncation metadata; its length prefix is additional framing.

TLS enforces hostname/IP verification, TLS 1.2 or newer, and no renegotiation
or downgrade. The configured owner reuses upstream LDAP's host CA loader,
including Windows LocalMachine trust, plus optional `tls_ca_file`. Additional
CA trust does not replace host trust. Optional mTLS requires both
`tls_certificate` and `tls_private_key`; the latter must be an owned private
regular input, not a reparse/symlink leaf. Inputs are capped at 1 MiB, chains
at 16 certificates, and the leaf must be currently valid, non-CA and usable for
client authentication. Temporary private-key input bytes are erased after
parsing; the TLS key remains in memory for connection use.

Example logging fragment for a future configured Windows runtime:

```yaml
logging:
  eventlog:
    enabled: true
  syslog:
    enabled: true
    transport: tls
    # address: collector.example.test:6514
    # tls_ca_file: 'C:\ProgramData\adbind\collector-ca.pem'
    # tls_certificate: 'C:\ProgramData\adbind\client.pem'
    # tls_private_key: 'C:\ProgramData\adbind\private\client.key'
```

Plain TCP emits a local structured `plaintext_syslog` warning: **TCP/514 has
neither encryption nor collector authentication**. Select verified TLS for
sensitive deployments. Credentials are forbidden in either transport.

Each worker lazily owns one persistent connection. A single two-second maximum
budget (or shorter caller/dispatcher budget) covers DNS A/AAAA resolution,
connect, TLS handshake and write. Cancellation interrupts blocked socket I/O;
failed/short writes retire the connection. Reconnection occurs for pending
events through bounded dispatcher backoff, not background idle probes. Failed
events are counted as lost, never replayed onto a possibly partial stream.
Recovery sends a loss summary before a normal event.

Health additionally exposes destination, transport, plaintext selection and
connected state. Runtime failure notices use the same bounded priority queues
of another healthy local sink, excluding the failed sink, plus the existing
bounded emergency channel. Local sink failure and collector failure cannot
block authentication or each other's workers. TCP write success is not a
collector acknowledgement: delivery remains **best-effort**, with no durable
spool or collector-history query. W15 log inspection uses local sources only.

## Overview

W13's shared lifecycle/control owner exposes `Logger.Health()` alongside
listener/DC readiness through authenticated local status. Pass the prepared
logger in `windowsservice.Options.Logger`, or transfer it through
`NewProxyEngine`; lifecycle/control failures then use that owner's typed safe
diagnostics. Shutdown closes upstream/proxy work before bounded logging drain.
Failed drain is explicit and retains instance ownership conservatively.
SCM Running does not imply healthy logging. W14 managed SCM bootstrap binds
legacy package diagnostics to the configured owner, disables console output,
stamps the actual lifecycle instance and installation generation, and releases
that binding only after upstream/proxy work stops. W15 exposes these health
counters through owned service inspection and queries local structured history.
General foreground/reload bootstrap remains gated.

## Local history inspection (W15)

`adctl.exe service log` queries the selected installed instance without changing
SCM, source registration, file ACLs or retention. `--source auto` prefers configured
Event Log, otherwise configured files; it never combines copies from both sinks.
Explicit `--source eventlog|file` requires that sink to be configured. Inspection
still verifies protected installation ownership/input digests and authenticates
a running daemon's control PID/generation; missing or disconnected sources and
access denial are errors.

Every source decodes the same bounded structured event and applies the same
inclusive time, severity threshold/range, component, stable event ID and message
regexp filters **before** choosing the matching tail. `-n 100` is the default;
`-n 0 -f` skips retained history. The selected tail follows oldest-to-newest source
record order (archive/offset or Event Log record ID), preserving causal order even
if event timestamps jump backward. RFC3339
timestamps accept explicit zones; relative positive durations such as `"10m ago"`
are resolved once per query. JSON timestamps are UTC. Invalid/reversed ranges,
unknown severity, invalid regex, corrupt archives and over-limit data are errors,
not successful empty results.

File queries include the unsuffixed family's active/timestamped files and retained
gzip archives. Readers open only regular single-link objects, refuse unsafe
symlinks/reparse traversal, permit active writer/rotation sharing, and never take
the writer lock or repair/create a directory. Follow reconciles archive publication,
compression and process restart rather than emitting migrated copies again.
Windows follows Event Log with a native strict bookmark subscription and reports
missing history explicitly rather than resuming silently at the newest record.
No shared Application channel retention policy is changed.

Reader limits are independent of writer retention: events are at most 64 KiB,
the selected tail at most 8 MiB of encoded payload, and follow stages at most
another 8 MiB for one file member. This is a 16 MiB payload bound plus bounded
metadata/buffers and Go allocation overhead, not a process-RSS promise. `--lines`
accepts 0 through 8,388,608, but the byte cap is always enforced independently;
an excessive matching tail/burst fails explicitly. Up to 1,002 logical family
members (2,004 plain/gzip representations) are accepted; each plaintext member
and decompressed gzip stream is capped at 1 GiB, compressed input at 1 GiB + 1 MiB.
Queries never extend file retention or create a disk spool.

Scanning uses 64 KiB buffers, directory batches of 128, up to three stable-snapshot
attempts separated by 25ms, and a 250ms follow poll. Each previous/next/candidate
cursor set contains at most 1,002 bounded entries (identity/offset/32-byte digest),
not retained event bodies. Changed files may be rescanned and unmatched migration
may require a second streaming scan. At most three file handles or five native
Event Log handles are owned; rendered native XML is at most 512 KiB UTF-16.
Each active Event Log query pins one OS thread because Windows query handles are
thread-affine. Thread/handle ownership ends with the query; no per-event goroutines
or background readers accumulate.

Short output quotes message newlines/control characters so one event occupies one
line; JSON outputs the existing event schema, not a new wrapper or raw payload.
There is no pager (`--no-pager` is accepted explicitly). Ctrl+C stops follow.
TCP/TLS syslog is a delivery sink, **not a historical query API**: use the configured
collector's own tools for remote history. The CLI names that collector when no
local history can be selected. SCM still requires a working local diagnostic sink.

### Credential-Safe Diagnostics

Socket debug summaries and `--record-socket DIR` omit all request/response payloads, including unknown commands. `--debug-ldap` records only timestamp, direction, and byte count; it does not decode BER or dump plaintext, SASL tokens, or encrypted packet bytes. LDAP library packet debug is disabled on authentication paths.

The daemon keeps one recording registry across reloads. The 32-file limit applies per directory and recorder prefix; an open file still occupies a slot if it is deleted externally. Standalone application callers must supply a shared registry to opt into file recording.

Socket recordings use the explicit dedicated directory. LDAP metadata goes to `$TMPDIR/adbind-ldap-<effective-uid>` (normally `/tmp/adbind-ldap-<effective-uid>`). Directories must be owned by the daemon user, non-symlinks, and private (`0700`); created files are `0600` with exclusive random names. Each recorder prefix retains at most 32 files of at most 1 MiB. New recordings evict the oldest closed file, never an active file in this process; admission fails if all slots are active. A full or unwritable recording is disabled, not redirected to stdout, and capture descriptors close with the LDAP connection. Use a dedicated directory per daemon process.

These recording limits are separate from the bounded ordinary file policy above.
Journal retention still follows host policy. Historical raw recordings are not
sanitized retroactively and must be treated as credential-bearing artifacts.
See [README.md](README.md#security-migration-r1) before upgrading a plaintext-auth deployment.

adbind now supports native systemd journal logging with intelligent detection of execution context:

- **Manual execution** (shell): Logs to both `stdout/stderr` AND systemd journal
- **Systemd service**: Logs ONLY to systemd journal (no stdout clutter)
- **Severity levels**: Maps to systemd journal priorities (DEBUG, INFO, WARN, ERROR, etc.)

## Implementation Details

### Logger Package

The logging package (`pkg/logging/logger.go`) provides:

1. **Automatic Context Detection**
   - Checks `INVOCATION_ID` environment variable (set by systemd)
   - Checks `JOURNAL_STREAM` for journal access
   - Falls back to stdout-only if journal is unavailable

2. **Dual Output (Manual Mode)**
   - Outputs formatted logs to stdout
   - Simultaneously writes to systemd journal with severity levels
   - Includes file location and line numbers for debugging

3. **Journal-Only Output (Systemd Mode)**
   - When running as a systemd service, logs only to journal
   - No output to stdout/stderr (cleaner logs, no duplication)
   - Full structured logging with severity levels

### Severity Levels

The logger recognizes standard systemd severity levels:

```
DEBUG   (7) - Detailed diagnostic information
INFO    (6) - General informational messages
WARN    (4) - Warning messages
ERROR   (3) - Error messages
CRIT    (2) - Critical conditions
ALERT   (1) - Alert conditions
EMERG   (0) - Emergency conditions
```

Currently implemented:
- `logger.Info(msg)` / `logger.Infof(format, args...)` - Info level
- `logger.Warn(msg)` / `logger.Warnf(format, args...)` - Warn level
- `logger.Error(msg)` / `logger.Errorf(format, args...)` - Error level
- `logger.Debug(msg)` / `logger.Debugf(format, args...)` - Debug level (when debug flags enabled)

### Initialization

The non-Windows entry point initializes the logger in `cmd/adbind/main_nonwindows.go`:

```go
logger, err := logging.NewLoggerWithOptions(logging.Options{Debug: debugEnabled})
if err != nil {
    return fmt.Errorf("initialize logging: %w", err)
}
defer logger.DrainStartup()
```

The daemon reports initialization failures explicitly and does not continue with
an unconfigured requested file sink. Runtime components borrow the configured
logger. The runtime keeps it open until listeners, active work and retiring
generations have drained. A command-owned startup logger handles diagnostics
before the runtime logger is available; there is no process-wide default.

## Usage

### Manual Execution

```bash
# Shows logs in terminal AND writes to journal
sudo ./adbind --config config.yaml

# With debug flags
sudo ./adbind --config config.yaml --debug-krb5 --debug-gssapi-auth --debug-dns-lookups
```

Output appears in terminal with timestamps and file locations.

**Viewing logs in journal:**

```bash
# View all recent logs (including adbind)
sudo journalctl -n 50

# View logs by executable path
sudo journalctl /home/dev01/proj2/adbind/adbind -f

# View logs by process name (if identifiable)
sudo journalctl SYSLOG_IDENTIFIER=adbind -f

# Search for adbind entries
sudo journalctl | grep adbind
```

Note: You cannot use `journalctl -u adbind` when running manually, as that requires adbind to be a systemd unit. The logs are still written to journal - use the commands above to view them.

### Systemd Service

Install the service file:

```bash
sudo cp adbind.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable adbind.service
sudo systemctl start adbind.service
```

View logs via systemd journal:

```bash
# View latest logs
sudo journalctl -u adbind -f

# View last 50 lines
sudo journalctl -u adbind -n 50

# Filter by priority (e.g., only warnings and errors)
sudo journalctl -u adbind -p warning

# View logs since boot
sudo journalctl -u adbind -b

# View logs with JSON output
sudo journalctl -u adbind -o json
```

## Implementation Details

### Entry Points

All log statements throughout the codebase have been migrated from Go's standard `log` package:

**Before:**
```go
log.Printf("Some message: %v", value)
```

**After:**
```go
logger.Infof("Some message: %v", value)
```

### Affected Packages

The logging package is used in:
- `pkg/handlers/` - Request handling and background scanners
- `pkg/krb5/` - Kerberos authentication
- `pkg/dns/` - DNS resolution
- `pkg/ldap/` - LDAP client operations
- `pkg/ldapclient/` - AD client
- `pkg/server/` - Socket server
- `cmd/adbind/` - Main entry point

### Dependencies

Uses `github.com/coreos/go-systemd/v22` for journal access:

```go
import "github.com/coreos/go-systemd/v22/journal"
```

The `journal.Send()` function writes directly to systemd journal socket with structured data and priority levels.

## Example Output

### Manual Mode (Stdout + Journal)

```
[INFO] 2026/02/15 17:37:43 logger.go:126: Loading configuration from: config.yaml
[INFO] 2026/02/15 17:37:43 logger.go:126: Starting adbind version v0.1.0+dev
[INFO] 2026/02/15 17:37:43 logger.go:126: Domain: eu.example.com
[INFO] 2026/02/15 17:37:43 logger.go:126: Successfully authenticated to AD LDAP with GSSAPI
```

### Systemd Mode (Journal Only)

```bash
$ journalctl -u adbind -n 5
Feb 15 17:37:43 hostname adbind[1234]: Loading configuration from: config.yaml
Feb 15 17:37:43 hostname adbind[1234]: Starting adbind version v0.1.0+dev
Feb 15 17:37:43 hostname adbind[1234]: Domain: eu.example.com
Feb 15 17:37:43 hostname adbind[1234]: Successfully authenticated to AD LDAP with GSSAPI
```

## Troubleshooting

### Journal logs not visible with `journalctl -u adbind`

When running adbind manually (not as a systemd service), the logs ARE written to journal but `journalctl -u adbind` won't find them because adbind is not managed by systemd as a unit.

**Solution:** Use one of these commands instead:

```bash
# View logs by executable path
sudo journalctl /home/dev01/proj2/adbind/adbind -f

# View all recent journal entries and grep for adbind
sudo journalctl -n 100 | grep adbind

# View logs from last 5 minutes
sudo journalctl --since "5 minutes ago" | grep adbind
```

When adbind IS running as a systemd service (via `/etc/systemd/system/adbind.service`), then `journalctl -u adbind` will work as expected.

### Journal writes failing in manual mode

If you see "journal.Send failed" in output, it means:
- Journal socket `/run/systemd/journal/socket` is not accessible
- Or you don't have permission to write to journal

The logger will gracefully degrade to stdout-only mode.

#### Non-root user cannot write to journal

When running adbind as a non-root user, logs may only appear on stdout but not in the journal. This is a **permissions issue**, not a code issue.

**Solution:** Add your user to the `systemd-journal` group:

```bash
# Add current user to systemd-journal group (requires sudo)
sudo usermod -a -G systemd-journal $(whoami)

# Activate the group membership in current shell
newgrp systemd-journal

# Verify membership (should show systemd-journal in group list)
id

# Test: run adbind as non-root
./adbind --config config.yaml &

# In another terminal, verify logs appear in journal
journalctl -n 20 | grep adbind
```

After this one-time setup, your user can write to the system journal without sudo. The group membership persists across shell sessions.

### Debug logging not appearing

Debug logs only appear when debug flags are enabled:
- `--debug-krb5`
- `--debug-gssapi-auth`
- `--debug-dns-lookups`
- `--debug-dns-cache`
- etc.

### Missing journal integration

If `INVOCATION_ID` and `JOURNAL_STREAM` are not set, adbind assumes manual execution and enables stdout output. This is by design - no changes needed.

## Configuration

The logging behavior is automatically detected based on the execution environment. No configuration file settings are required. The logger respects all existing debug flags from the command line.

## Future Enhancements

Possible improvements:
- Structured JSON logging for better parsing by log aggregation services
- Configurable log levels per module
- Rate limiting for high-volume debug output
- Integration with syslog for remote logging
