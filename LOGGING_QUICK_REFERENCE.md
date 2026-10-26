# Quick Reference: Using the Logging Package

## Windows operator commands

```powershell
.\adctl.exe service status --json
.\adctl.exe service log --lines 100 --priority warning..debug
.\adctl.exe service log --source file --follow --component configuration
```

These read an owned installation, not arbitrary paths or the remote syslog
collector. Filters precede the line limit; Ctrl+C cancels follow. Service
enable/restart/disable require elevation. Standalone foreground execution uses
the same bounded logger plus console output, but needs file logging with Event
Log disabled when no owned provider is registered. Configure private inputs and
directories as described in [Windows deployment](DEPLOYMENT_GUIDE.md#windows-proxy-service-and-foreground-w16).

## Import

```go
import "github.com/otuschhoff/adbind/pkg/logging"
```

## Initialization (in main.go)

```go
// Initialize at startup
debugEnabled := debugFlag1 || debugFlag2 || ...
if err := logging.Init(debugEnabled); err != nil {
    log.Printf("Warning: logger init failed: %v", err)
}
```

## Basic Usage

The void logging methods report output failures through `logging.Default().Health()`.
For a returned error use `Logger.Emit(event)` and check the result. Linux legacy
console/journal output remains synchronous; its health now identifies actual
destinations, records failed/short writes and observes recovery. Emergency stderr
messages contain only safe codes and are limited to failure transitions.
See [delivery and health semantics](LOGGING.md#legacy-consolejournal-output);
do not assume legacy writes have the structured dispatcher's queue/time budgets.

### Info Logging

```go
// Simple message
logging.Info("Server started successfully")

// Formatted message
logging.Infof("Connected to server %s on port %d", host, port)
```

### Warning Logging

```go
logging.Warn("Connection timeout detected")
logging.Warnf("Retrying connection (attempt %d of %d)", attempt, maxRetries)
```

### Error Logging

```go
logging.Error("Failed to initialize subsystem")
logging.Errorf("Authentication failed: %v", err)
```

### Debug Logging

Debug only appears when debug flags enabled:

```go
logging.Debug("Entering function handleRequest")
logging.Debugf("Request details: method=%s path=%s", method, path)
```

## Usage in Packages

### Option 1: Using Default Logger (Recommended for Most Code)

```go
package handlers

import "github.com/otuschhoff/adbind/pkg/logging"

func (h *Handler) ProcessRequest() {
    logging.Infof("Processing request for domain: %s", domain)
    
    if err := h.authenticate(); err != nil {
        logging.Errorf("Authentication failed: %v", err)
        return
    }
    
    logging.Info("Request processed successfully")
}
```

### Option 2: Get Logger Instance (For Custom Configuration)

```go
package mypackage

import "github.com/otuschhoff/adbind/pkg/logging"

func MyFunction() {
    logger := logging.Default()
    logger.Infof("Custom logging: %v", data)
}
```

## Automatic Behavior

### Manual Execution

```bash
$ sudo ./adbind --config config.yaml
[INFO] 2026/02/15 17:39:05 logger.go:126: Loading configuration...
```

Output goes to:
- **Terminal/Stdout** - Visible on screen
- **Systemd Journal** - Stored in `/var/log/journal/`

### Systemd Service

When run via systemd (with `INVOCATION_ID` set):
- Logs only to journal
- No stdout output
- View via: `journalctl -u adbind -f`

## Examples by Component

### Background Scanner

```go
func (h *Handler) backgroundDCLookupScanner() {
    logging.Infof("Starting DC lookup scanner (interval: %d minutes)", 
        h.config.Domain.DCRescanMins)
    
    for {
        select {
        case <-ticker.C:
            logging.Info("Refreshing DC cache...")
            h.scanDomainDCs()
        }
    }
}
```

### Kerberos Auth

```go
func (auth *Authenticator) AcquireTicket(realm, principal string) error {
    logging.Debugf("Acquiring ticket for %s@%s", principal, realm)
    
    if err := auth.requestTGT(); err != nil {
        logging.Errorf("TGT request failed: %v", err)
        return err
    }
    
    logging.Infof("Successfully acquired TGT for %s", principal)
    return nil
}
```

### LDAP Client

```go
func (c *ADClient) Connect() error {
    logging.Infof("Connecting to LDAP server: %s", c.config.Server)
    
    conn, err := ldapv3.DialURL(c.config.Server)
    if err != nil {
        logging.Errorf("LDAP connection failed: %v", err)
        return err
    }
    
    logging.Info("LDAP connection established")
    return nil
}
```

## Journalctl Cheat Sheet

```bash
# Follow logs in real-time
sudo journalctl -u adbind -f

# Last 20 lines
sudo journalctl -u adbind -n 20

# Since last boot
sudo journalctl -u adbind -b

# Specific time range
sudo journalctl -u adbind --since "2 hours ago"

# Only warnings and errors
sudo journalctl -u adbind -p warning

# JSON output (for parsing)
sudo journalctl -u adbind -o json

# Plain text with full timestamps
sudo journalctl -u adbind -o short-full

# Follow with timestamps every line
sudo journalctl -u adbind -f -o short-mono
```

## Severity Levels Reference

| Function | Systemd Level | Priority | Usage |
|----------|---------------|----------|-------|
| `logging.Debug()` | DEBUG | 7 | Detailed diagnostic info (with --debug flags) |
| `logging.Info()` | INFO | 6 | General information, state changes |
| `logging.Warn()` | WARN | 4 | Warning conditions, potential issues |
| `logging.Error()` | ERROR | 3 | Error conditions, failures |

## When to Use Each Level

### Info
- Application started/stopped
- Configuration loaded
- Connection established
- Major operation completed
- State changes

```go
logging.Infof("Starting background scanner for domain: %s", domain)
```

### Warn
- Retryable errors
- Degraded operation
- Recoverable problems
- Unexpected but handled conditions

```go
logging.Warnf("DC unreachable (%s), retrying with fallback: %s", dc, fallback)
```

### Error
- Unrecoverable errors
- Failed operations
- Critical issues

```go
logging.Errorf("Failed to authenticate to LDAP: %v", err)
```

### Debug
- Loop iterations
- Variable states
- Function entry/exit
- Detailed diagnostic info

```go
logging.Debugf("Processing user %d of %d: %s", i, total, username)
```

## Migration from log.Printf

Old code:
```go
import "log"

log.Printf("Starting service: %s", name)
```

New code:
```go
import "github.com/otuschhoff/adbind/pkg/logging"

logging.Infof("Starting service: %s", name)
```

## Best Practices

1. **Use appropriate levels** - Don't log everything as INFO
2. **Include context** - Include IDs, domains, hostnames for debugging
3. **Use Infof for data** - Use `Infof()` when including variables
4. **Keep messages concise** - Avoid redundant prefixes (logger adds them)
5. **Handle errors properly** - Always log errors with `Errorf()` when issues occur
6. **Debug for development** - Use DEBUG level for verbose output during development

## Debugging Tips

### Enable all debug output
```bash
sudo ./adbind --config config.yaml \
  --debug-krb5 \
  --debug-gssapi-auth \
  --debug-dns-lookups \
  --debug-dns-cache \
  --debug-ldap
```

### Filter journal output
```bash
# Only this service's logs
sudo journalctl -u adbind -f

# All logs with keyword "GSSAPI"
sudo journalctl -g "GSSAPI" -f

# All logs with keyword in last hour
sudo journalctl -g "error" --since "1 hour ago"
```

### Combine with grep for specific issues
```bash
# Find all authentication failures
sudo journalctl -u adbind | grep -i "auth.*fail"

# Find all DNS lookups
sudo journalctl -u adbind | grep "DNS"

# Count log lines by level
sudo journalctl -u adbind | grep -o "^\[.*\]" | sort | uniq -c
```

## Common Issues & Solutions

### "journal.Send failed"
- Journal socket not accessible
- Permission denied (try sudo)
- Journal service not running
- **Solution**: Logger gracefully falls back to stdout

### Missing debug output
- Debug flags not enabled
- **Solution**: Add `--debug-krb5` or relevant `--debug-*` flag

### Too much output
- Reduce debug flags to only what you need
- Filter with journalctl: `journalctl -u adbind -p info` (skip debug)

### Can't find logs
- Check if running as service: `systemctl status adbind`
- Check journal: `sudo journalctl -u adbind -n 50`
- Check stdout if running manually
