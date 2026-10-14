# dnsdiag - DNS Subsystem Diagnostic Tool

`dnsdiag` is a diagnostic utility for testing the DNS subsystem without involving Kerberos or LDAP. It simulates the complete 5-stage DNS lifecycle used in the adbind system.

## Installation

The `dnsdiag` binary is built as part of the adbind project:

```bash
cd adbind
go build -o bin/dnsdiag ./cmd/dnsdiag
```

## Usage

### Basic Usage

```bash
./bin/dnsdiag live-test \
  --config config.yaml \
  --all-dc "192.168.1.10,192.168.1.11,192.168.1.12"
```

### Full Example with All Options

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

## Available Commands

### live-test

Simulates the 5-stage DNS configuration lifecycle without requiring actual LDAP or Kerberos operations.

## Flags

### Configuration
- `-c, --config <file>` - Path to config.yaml file (default: "config.yaml")

### Domain Controllers
- `--all-dc <list>` **[REQUIRED]** - Comma-separated list of domain controller IPs for the joined domain
  - Example: `192.168.1.10,192.168.1.11,192.168.1.12`

- `--pref-dc <list>` (Optional) - Comma-separated list of preferred domain controller IPs
  - Used to simulate site-local preference (Stage 3)
  - Example: `192.168.1.10,192.168.1.11`

### Trusted Domain (Optional)
- `--trust-dom <domain>` - Trusted domain name to test
  - Example: `trusted.com`
  - Requires `--trust-dom-all-dc` to be specified

- `--trust-dom-all-dc <list>` - Comma-separated list of domain controllers for the trusted domain
  - Example: `198.51.100.10,198.51.100.11`

### Timing (in milliseconds)
- `--dc-delay-ms <ms>` - Delay before setting domain DCs (default: 1000)
  - Simulates time taken for Stage 2 (Domain DC Discovery)

- `--trust-dom-delay-ms <ms>` - Delay before setting trusted domain DCs (default: 2000)
  - Simulates time taken before Stage 4 (Trusted Domain Lookup)

- `--pref-dc-delay-ms <ms>` - Delay before setting preferred DCs (default: 3000)
  - Simulates time taken for Stage 3 (Site Detection & Preference)

## The 5-Stage Lifecycle

### Stage 1: Bootstrap Phase
- **When:** Immediately at startup
- **DNS Servers:** OS-configured DNS servers (Unix: `/etc/resolv.conf`)
- **Purpose:** Initial bootstrap phase before discovering domain controllers
- **Lookup Plan:** No preferred servers, fallback to OS servers

Unix bootstrap input is capped at 1 MiB and retains the scanner's 64 KiB line
bound. Open/read/size/scan/close failure rejects the entire list and emits one
stage-only warning, without file contents or raw error details. Valid empty
input is not a warning. A configured valid bootstrap fallback is used only
when there are neither usable OS servers nor topology domain servers; no
fallback is invented. Windows continues to use native adapter discovery.

### Stage 2: Domain DC Discovery
- **When:** After `--dc-delay-ms` milliseconds
- **DNS Servers:** Configured domain controllers via `--all-dc`
- **Purpose:** Once domain controllers are discovered, use them for DNS lookups
- **Lookup Plan:** All configured DCs as preferred, OS servers as fallback

### Stage 3: Site Detection & Preference
- **When:** After `--pref-dc-delay-ms` milliseconds (if `--pref-dc` specified)
- **DNS Servers:** Preferred site-local DCs via `--pref-dc`
- **Purpose:** Optimize lookups using geographically close domain controllers
- **Lookup Plan:** Site-local DCs as preferred, all domain DCs as fallback

### Stage 4: Trusted Domain Lookup (before discovery)
- **When:** After `--trust-dom-delay-ms` milliseconds (if `--trust-dom` specified)
- **DNS Servers:** OS-configured DNS servers
- **Purpose:** Before discovering trusted domain controllers
- **Lookup Plan:** No preferred servers for trusted domain, fallback to OS servers

### Stage 5: Trusted Domain Discovery
- **When:** After Stage 4 completes (trust domain DCs are configured)
- **DNS Servers:** Configured trusted domain controllers via `--trust-dom-all-dc`
- **Purpose:** After discovering trusted domain controllers, use them for lookups
- **Lookup Plan:** Trusted domain DCs as preferred for that domain

## Example Output

```
📋 Configuration loaded
   Joined Domain: example.com
   Domain DCs: [192.168.1.10 192.168.1.11 192.168.1.12]
   Preferred DCs: [192.168.1.10 192.168.1.11]
   Trusted Domain: trusted.com
   Trusted Domain DCs: [198.51.100.10 198.51.100.11]
   Delays (ms): DC=1000, TrusedDom=2000, PrefDC=3000

🔧 OS DNS servers set: [192.0.2.10]

======================================================================
Stage 1: Bootstrap Phase (OS DNS servers)
======================================================================
📍 Bootstrap Lookup Plan:
   Preferred: (none)
   Fallback:  [192.0.2.10]
✓ Stage 1 validated: Using OS DNS servers as fallback

======================================================================
Stage 2: Domain DC Discovery (configured DCs)
======================================================================
📍 Domain DCs Lookup Plan:
   Preferred: [192.168.1.10 192.168.1.11 192.168.1.12]
   Fallback:  [192.0.2.10]
✓ Stage 2 validated: All domain DCs configured as preferred

... (Stages 3, 4, 5 follow) ...

=== LIFECYCLE SUMMARY ===
✓ Stage 1 (Bootstrap): Using 1 OS DNS servers
✓ Stage 2 (Domain):    Using 3 domain DCs
✓ Stage 3 (Site):      Using 2 preferred DCs, 3 domain DCs as fallback
✓ Stage 4 (Trusted):   Trusted domain lookup uses 1 OS DNS servers
✓ Stage 5 (TrustedDC): Trusted domain now uses 2 DCs

✅ DNS lifecycle test completed successfully!
```

## Use Cases

### 1. Test Basic Domain Controller Discovery
```bash
./bin/dnsdiag live-test \
  --config config.yaml \
  --all-dc "dc1.example.com,dc2.example.com,dc3.example.com"
```

### 2. Test Site-Local Preference
```bash
./bin/dnsdiag live-test \
  --config config.yaml \
  --all-dc "dc1.example.com,dc2.example.com,dc3.example.com,dc4.example.com,dc5.example.com" \
  --pref-dc "dc1.example.com,dc2.example.com"
```

### 3. Test Trusted Domain Lookup
```bash
./bin/dnsdiag live-test \
  --config config.yaml \
  --all-dc "dc1.example.com,dc2.example.com,dc3.example.com" \
  --trust-dom forest.example.com \
  --trust-dom-all-dc "dc1.forest.example.com,dc2.forest.example.com"
```

### 4. Simulate Slow Discovery (test timeouts)
```bash
./bin/dnsdiag live-test \
  --config config.yaml \
  --all-dc "192.168.1.10,192.168.1.11" \
  --dc-delay-ms 5000 \
  --pref-dc-delay-ms 10000
```

## Configuration File

The `dnsdiag` tool uses the same configuration file as `adbind`:

```yaml
domain:
  dns_domain: example.com

ldap:
  bind_dn: CN=svc_bind,CN=Users,DC=example,DC=com
  bind_password: changeme
  use_tls: true  # Secure shared configuration default; explicit false is rejected

dns_cache:
  negative_ttl_mins: 60
  dns_fallback_wait_ms: 20
```

The primary configuration used is the `dns_domain` and DNS cache settings. LDAP credentials are not needed for `dnsdiag live-test`.

## Validation Rules

Each stage includes automatic validation to ensure correct behavior:

- **Stage 1:** Verifies OS servers are used as fallback (no preferred servers)
- **Stage 2:** Verifies all configured domain DCs are set as preferred
- **Stage 3:** Verifies site-local DCs are preferred with domain DCs as fallback
- **Stage 4:** Verifies trusted domain uses OS servers (before discovery)
- **Stage 5:** Verifies trusted domain DCs are configured and joined domain unchanged

All validations must pass for the lifecycle test to be successful.

## Tips and Best Practices

1. **Start with minimal configuration:**
   - Use IP addresses instead of hostnames for simplicity
   - Test with just `--all-dc` first, then add other options gradually

2. **Adjust delays for your testing scenario:**
   - Use smaller values (100-500ms) for quick testing
   - Use larger values (2000-5000ms) to simulate realistic discovery times

3. **Verify DNS servers are reachable:**
   - The tool doesn't perform actual DNS queries, but real deployment requires reachable servers
   - Each IP in `--all-dc` and `--trust-dom-all-dc` should be a valid DC

4. **Monitor the output carefully:**
   - ✓ marks indicate successful stage completion
   - ❌ marks indicate validation failures
   - Check the lookup plans to verify correct server prioritization

## Troubleshooting

### "Config file not found"
Make sure you specify the correct path with `-c` or place `config.yaml` in the current directory.

### "dns_domain is not specified"
The config file must have a valid `domain.dns_domain` setting or it will be auto-detected.

### "--all-dc is required"
Domain controller list is mandatory. Provide at least one DC IP or hostname.

### Validation failures
Review the lookup plans in the output to see which stage is not behaving as expected, then check:
- Did you specify all required flags?
- Are the delays long enough for all goroutines to complete?
- Are the domain names and IP addresses correctly formatted?

## Related Commands

- `adbind` - Main Active Directory binding service
- `krbdiag` - Kerberos diagnostics utility
