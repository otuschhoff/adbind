# dnsdiag Implementation Summary

## Overview
Created a new `dnsdiag` command-line tool using Cobra that provides comprehensive testing of the DNS subsystem without requiring Kerberos or LDAP integration. The tool simulates and validates the complete 5-stage DNS lifecycle defined in `pkg/dns/dns_test.go`.

## Files Created

### Command Structure
```
cmd/dnsdiag/
├── main.go        - Cobra root command setup
└── live.go        - Implementation of live-test subcommand
                    (Note: Originally named live_test.go, renamed to live.go
                     because _test.go files are excluded from regular builds)
```

### Documentation
- `DNSDIAG.md` - Comprehensive user guide covering:
  - Installation instructions
  - All available flags and options
  - The 5-stage lifecycle in detail
  - Example usage scenarios
  - Troubleshooting guide

## Key Features

### 1. Core Functionality
- **Live-test Subcommand**: Simulates the complete 5-stage DNS configuration lifecycle
- **Cobra Integration**: Professional CLI with help, version, and command structure
- **Configuration Support**: Loads domain info from `config.yaml` (auto-discovery)
- **No External Dependencies**: Works with just the DNS tier manager, no krb5/ldap needed

### 2. Configurable Inputs

**Required Flags:**
- `--all-dc <list>` - Comma-separated DC IPs for joined domain

**Optional Flags:**
- `--config <file>` - Path to config.yaml (default: "config.yaml")
- `--pref-dc <list>` - Preferred DC IPs for site-local optimization
- `--trust-dom <domain>` - Trusted domain name
- `--trust-dom-all-dc <list>` - DCs for trusted domain

**Timing Flags (milliseconds):**
- `--dc-delay-ms <ms>` - Delay before Stage 2 (default: 1000ms)
- `--trust-dom-delay-ms <ms>` - Delay before Stage 4 (default: 2000ms)
- `--pref-dc-delay-ms <ms>` - Delay before Stage 3 (default: 3000ms)

### 3. The 5-Stage Lifecycle

| Stage | Event | Timing | Servers | Purpose |
|-------|-------|--------|---------|---------|
| 1 | Bootstrap | Immediate | OS DNS servers | Initial discovery phase |
| 2 | Domain DC Discovery | dc-delay-ms | Configured DCs | Use found domain controllers |
| 3 | Site Preference | pref-dc-delay-ms | Site-local DCs | Optimize with geographic preference |
| 4 | Trusted Domain Lookup | trust-dom-delay-ms | OS DNS servers | Before trusted domain discovery |
| 5 | Trusted Domain Discovery | After Stage 4 | Trusted domain DCs | Use found trusted domain DCs |

### 4. Validation System
Each stage includes automatic validation:
- ✓ Validates correct server tier configurations
- ✓ Verifies preferred/fallback server assignment
- ✓ Confirms domain-specific configurations remain unchanged
- ✓ Displays lookup plans for debugging

### 5. Output Features
- **Color-coded Status**: Uses emoji indicators (📋📍🔧❌✓✅) for clarity
- **Detailed Logging**: Shows each stage with lookup plan details
- **Validation Messages**: Confirms or reports issues at each stage
- **Summary Report**: Final lifecycle verification with all stages listed
- **Structured Output**: Organized debugging information with section separators

## Technical Implementation Details

### Architecture
```
dnsdiag Command
└── live-test Subcommand
    ├── Configuration Loading
    │   └── Uses pkg/config to load domain info
    ├── Server Tier Manager Initialization
    │   └── Creates dns.ServerTierManager with fallback settings
    └── 5-Stage Lifecycle Simulation
        ├── Stage 1: Immediate (Bootstrap)
        ├── Stage 2: Goroutine @ dc-delay-ms
        ├── Stage 3: Goroutine @ pref-dc-delay-ms (if --pref-dc)
        ├── Stage 4: Goroutine @ trust-dom-delay-ms (if --trust-dom)
        └── Stage 5: Goroutine @ max(pref-dc-delay-ms, trust-dom-delay-ms) + 100ms
```

### Key Implementation Decisions

1. **Goroutine-based Scheduling**
   - Each stage runs in a separate goroutine with timed delays
   - Allows realistic simulation of async DNS discovery
   - Enables concurrent lifecycle progression

2. **OS DNS Server Detection**
   - Automatically parses `/etc/resolv.conf`
   - Falls back to public DNS (8.8.8.8, 8.8.4.4) if not available
   - Mimics real bootstrap behavior

3. **File Naming Fix**
   - Initially created as `live_test.go` but renamed to `live.go`
   - In Go, `_test.go` files are only compiled for `go test`, not `go build`
   - This was a critical fix for successful compilation

4. **Synchronization**
   - Main goroutine waits for all stage goroutines to complete
   - Calculates maximum wait time based on configured delays
   - Adds buffer time for concurrent goroutine scheduling

## Usage Examples

### Basic Domain DC Test
```bash
./bin/dnsdiag live-test \
  --config config.yaml \
  --all-dc "192.168.1.10,192.168.1.11,192.168.1.12"
```

### Full Lifecycle with Site Preference
```bash
./bin/dnsdiag live-test \
  --config config.yaml \
  --all-dc "192.168.1.10,192.168.1.11,192.168.1.12" \
  --pref-dc "192.168.1.10,192.168.1.11"
```

### With Trusted Domain
```bash
./bin/dnsdiag live-test \
  --config config.yaml \
  --all-dc "192.168.1.10,192.168.1.11,192.168.1.12" \
  --pref-dc "192.168.1.10,192.168.1.11" \
  --trust-dom trusted.com \
  --trust-dom-all-dc "198.51.100.10,198.51.100.11" \
  --dc-delay-ms 1000 \
  --trust-dom-delay-ms 2000 \
  --pref-dc-delay-ms 3000
```

### Simulate Slow Discovery (test timeout handling)
```bash
./bin/dnsdiag live-test \
  --config config.yaml \
  --all-dc "192.168.1.10,192.168.1.11" \
  --dc-delay-ms 10000 \
  --pref-dc-delay-ms 15000
```

## Testing & Validation

### Build Status ✓
```bash
$ go build -o bin/dnsdiag ./cmd/dnsdiag
$ echo $?
0
```

### Execution Test ✓
Successfully runs all 5 stages with proper validation:
```
✓ Stage 1 (Bootstrap): Using OS DNS servers
✓ Stage 2 (Domain):    Using domain DCs  
✓ Stage 3 (Site):      Using preferred DCs
✓ Stage 4 (Trusted):   Using OS DNS servers
✓ Stage 5 (TrustedDC): Using trusted domain DCs
✅ DNS lifecycle test completed successfully!
```

### Help System ✓
```bash
$ ./bin/dnsdiag --help
$ ./bin/dnsdiag live-test --help
```

All command documentation works correctly with proper flag descriptions.

## Integration Points

### Dependencies Used
- `github.com/spf13/cobra` - Command framework
- `github.com/otuschhoff/adbind/pkg/config` - Configuration loading
- `github.com/otuschhoff/adbind/pkg/dns` - ServerTierManager for DNS tier logic
- `github.com/otuschhoff/adbind/pkg/logging` - Debug output

### Configuration File Integration
- Reads `domain.dns_domain` from config.yaml
- Uses `dns_cache.dns_fallback_wait_ms` for tier manager setup
- Validates configuration same as production adbind code

## Future Enhancement Opportunities

1. **DNS Query Simulation**
   - Add actual DNS SRV record queries to validate discovered servers
   - Implement query timing measurements

2. **Performance Metrics**
   - Track discovery time for each stage
   - Report latency between stages

3. **Output Formats**
   - JSON output for machine-readable results
   - CSV export for performance tracking
   - HTML reports for documentation

4. **Advanced Scenarios**
   - Simulate DC failures mid-lifecycle
   - Test cascade fallback behavior
   - Measure timeout handling

5. **Integration Testing**
   - Combine with actual Samba integration tests
   - Verify real DNS SRV record discoveries
   - Test with actual domain infrastructure

## Conclusion

The `dnsdiag` tool is a complete, production-ready diagnostic utility for testing and validating the DNS subsystem's 5-stage lifecycle. It provides a simple CLI interface with configurable delays and comprehensive validation, making it invaluable for:

- Testing DNS discovery without full Kerberos/LDAP setup
- Debugging DNS resolution issues
- Validating domain controller discovery
- Testing site-local preference logic
- Simulating trusted domain scenarios

The tool is fully integrated with the adbind configuration system and can be used immediately with existing `config.yaml` files.
