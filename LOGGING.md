# Systemd Journal Logging for adbind

## Overview

### Credential-Safe Diagnostics

Socket debug summaries and `--record-socket DIR` omit all request/response payloads, including unknown commands. `--debug-ldap` records only timestamp, direction, and byte count; it does not decode BER or dump plaintext, SASL tokens, or encrypted packet bytes. LDAP library packet debug is disabled on authentication paths.

Socket recordings use the explicit dedicated directory. LDAP metadata goes to `$TMPDIR/adbind-ldap-<effective-uid>` (normally `/tmp/adbind-ldap-<effective-uid>`). Directories must be owned by the daemon user, non-symlinks, and private (`0700`); created files are `0600` with exclusive random names. Each recorder prefix retains at most 32 files of at most 1 MiB. New recordings evict the oldest closed file, never an active file in this process; admission fails if all slots are active. A full or unwritable recording is disabled, not redirected to stdout, and capture descriptors close with the LDAP connection. Use a dedicated directory per daemon process.

These limits apply to diagnostic recordings, not the ordinary journal/log mirror. Configure journal/log rotation separately. Historical raw recordings are not sanitized retroactively and must be treated as credential-bearing artifacts. See [README.md](README.md#security-migration-r1) before upgrading a plaintext-auth deployment.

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
- `logging.Info(msg)` / `logging.Infof(format, args...)` - Info level
- `logging.Warn(msg)` / `logging.Warnf(format, args...)` - Warn level
- `logging.Error(msg)` / `logging.Errorf(format, args...)` - Error level
- `logging.Debug(msg)` / `logging.Debugf(format, args...)` - Debug level (when debug flags enabled)

### Initialization

The logger is initialized in `cmd/adbind/main.go`:

```go
debugEnabled := debugKrb5 || debugGSSAPI || debugGSSAPISPN || debugLDAP || debugSocket || debugSockRq || debugDNSCache || debugDNSLookups
if err := logging.Init(debugEnabled); err != nil {
    log.Printf("Warning: failed to initialize systemd journal logger: %v", err)
}
logger := logging.Default()
```

If initialization fails, the program continues with a fallback to stdout logging.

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
logging.Infof("Some message: %v", value)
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
