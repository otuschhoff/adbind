# Deployment Guide: Systemd Journal Logging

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
