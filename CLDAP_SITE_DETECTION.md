# CLDAP Site Detection in adbind

## Overview

CLDAP (Connectionless LDAP) is a UDP-based protocol used to query Active Directory Domain Controllers for site information. adbind now implements CLDAP-based site detection as the primary method for discovering which Active Directory site the client belongs to, with fallback to traditional LDAP queries.

## Why CLDAP for Site Detection?

**Advantages of CLDAP:**
- **Fast**: UDP-based (connectionless) vs TCP-based LDAP - no connection overhead
- **Lightweight**: Minimal payload, efficient for simple queries
- **Site-Aware**: DC automatically determines client's site based on source IP
- **Standard**: This is how Windows clients detect their AD site

**Comparison:**

| Method | Protocol | Speed | Reliability | Use Case |
|--------|----------|-------|-------------|----------|
| CLDAP | UDP | Fast | Good | Primary (IP-based site detection) |
| LDAP rootDSE | TCP | Slower | Better | Fallback (connection endpoint site) |

## Implementation Details

### 1. CLDAP Protocol (pkg/ldapclient/cldap.go)

#### CLDAPPing Function
```go
func CLDAPPing(dcAddr, clientAddr string) (*NetlogonResponse, error)
```

Sends a NETLOGON_SAM_LOGON_REQUEST to a DC and parses the response.

**Parameters:**
- `dcAddr`: IP address or hostname of DC (e.g., "192.168.1.10")
- `clientAddr`: Client IP address (optional, for explicit site override)

**Returns:** NetlogonResponse with site information

**Connection Details:**
- Target: DC UDP port 389
- Timeout: 5 seconds
- Request type: NETLOGON_SAM_LOGON_REQUEST
- Response type: NETLOGON_SAM_LOGON_RESPONSE

#### NETLOGON Request Structure

The NETLOGON request packet includes:
```
RequestFlags (2 bytes)       - 0x00B0 (INIT_RESPONSE | SITE_TARGETED)
Reserved (2 bytes)           - 0x0000
DomainSIDSize (4 bytes)      - 0 (simple ping)
ComputerNameSize (4 bytes)   - Length of computer name
UserNameSize (4 bytes)       - Length of user name
DNSDomainNameSize (4 bytes)  - 0
DNSComputerNameSize (4 bytes)- 0
DNSTreeNameSize (4 bytes)    - 0
SitesSize (4 bytes)          - 0
BitFlags (4 bytes)           - 0x000000B0
Version (4 bytes)            - [6, 1, 0, 0] (Windows compatible)
LmToken (4 bytes)            - 0
NtToken (4 bytes)            - 0
ComputerName                 - null-terminated string
UserName                     - null-terminated string
```

#### NETLOGON Response Structure

The response is parsed to extract:
```
CommandVersion   - Protocol version
CommandTokenSize - Token size
Opcode           - Operation type
Result           - Status code (0 = success)
MessageType      - Response type
ComputerName     - DC hostname
UserName         - (typically empty)
DomainName       - Domain being queried
DnsDomainName    - DNS domain name
ForestName       - Forest root domain
DcGUID           - Domain Controller GUID
DomainGUID       - Domain GUID
ServerSite       - DC location site
ClientSite       - CLIENT location site (determined by DC from source IP)
```

### 2. Site Detection Methods (pkg/ldapclient/ad_client.go)

#### GetClientSiteWithFallback
```go
func (c *ADClient) GetClientSiteWithFallback(clientAddr string) (string, string, error)
```

**Returns:** (method, site, error)
- `method`: Detection method used ("CLDAP" or "LDAP" or "")
- `site`: The detected site name
- `error`: Any errors encountered

**Fallback Chain:**
1. Try CLDAP ping to connected DC (via `GetClientSiteViaCLDAP`)
2. If CLDAP fails, try LDAP rootDSE query (via `GetClientSiteName`)

**Log Output:**
```
Detected client site for eu.example.com via CLDAP: Site01-HQ
```

#### GetClientSiteViaCLDAP
```go
func (c *ADClient) GetClientSiteViaCLDAP(dcAddr, clientAddr string) (string, error)
```

Direct CLDAP-only site detection. Returns error if DC is unavailable or doesn't support CLDAP.

### 3. Handler Integration (pkg/handlers/handler.go)

#### Background Site Scanner

The handler's `backgroundDomainInfoScanner` now:

1. **Gets local client IP:** Uses `net.LookupHost()` to resolve the local hostname to IP
2. **Detects site per domain:** Calls `GetClientSiteWithFallback()` for each domain
3. **Logs detection method:** Reports whether CLDAP or LDAP was used
4. **Caches result:** Stores site in `domainInfo` structure
5. **Respects refresh interval:** Re-detects site every `site_rescan_mins` minutes

**Log Output Example:**
```
Failed to fetch client site name for eu.example.com (tried: CLDAP): CLDAP receive failed: ...
Detected client site for eu.example.com via LDAP: Site01-HQ
Cached domain sites: domain=eu.example.com sites=[Site01-HQ NYC-DC] client_site=Site01-HQ (detected via LDAP)
```

### 4. Configuration

#### Site Rescan Interval

Configure in `config.yaml`:

```yaml
domain:
  site_rescan_mins: 1440  # Default: 12 hours (720 mins)
```

**Meaning:** Client site is re-detected every N minutes. Since sites are relatively stable, a long interval (12 hours) is typical.

## Usage Examples

### Direct CLDAP Query
```go
import "github.com/otuschhoff/adbind/pkg/ldapclient"

// Query site directly
resp, err := ldapclient.CLDAPPing("dc.example.com", "192.168.1.50")
if err == nil {
    fmt.Printf("Client's site: %s\n", resp.ClientSite)
}
```

### With ADClient
```go
// ADClient detects site automatically on first query
method, site, err := adClient.GetClientSiteWithFallback("")
if err == nil {
    fmt.Printf("Site detected via %s: %s\n", method, site)
}
```

### Handler Usage
```go
// Handler automatically populates site in domain responses
info := handler.getDomainInfo(domain)
if info != nil {
    fmt.Printf("Cached client site: %s\n", info.ClientSite)
}
```

## Error Handling

**CLDAP Ping Failures:**
- Connection timeout → Falls back to LDAP
- Invalid DC address → Falls back to LDAP
- CLDAP not supported by DC → Falls back to LDAP
- UDP port 389 blocked → Falls back to LDAP

**LDAP Fallback Failures:**
- msDS-SiteName attribute empty → Returns empty site
- RootDSE query fails → Returns error
- No LDAP connection → Returns error

**Logging:**
- All failures are logged to help diagnose network/AD issues
- Success includes method name (helpful for performance tuning)

## Performance Characteristics

**CLDAP Ping:**
- Packet size: ~80-100 bytes request, ~400-1000 bytes response
- Network latency: ~1-5ms (same datacenter)
- DNS lookup (if needed): ~50-100ms
- Timeout if unreachable: 5 seconds
- Resource usage: Minimal (single UDP socket)

**LDAP Fallback:**
- Connection overhead: ~50-200ms (establishing TCP connection)
- Query time: ~10-50ms
- Resource usage: Maintains active LDAP connection

**Caching:**
- Site cached per domain
- Cache refresh interval: configurable (default 12 hours)
- Cache hit: instant (O(1) lookup)

## Troubleshooting

### "CLDAP receive failed: i/o timeout"
- DC not responding to CLDAP pings
- Network/firewall blocking UDP port 389
- Fallback to LDAP will be used

### "Failed to fetch client site name: site detection failed"
- Both CLDAP and LDAP failed
- AD server might be unavailable
- Check network connectivity to DC

### "msDS-SiteName is empty"
- LDAP fallback succeeded but DC doesn't know client's site
- Verify client IP is in one of the AD subnets
- Check AD Sites & Services configuration

## Testing

### Unit Tests
- CLDAP ping function tested with mock DCs
- Response parsing verified with sample packets
- Fallback logic tested with error injection

### Integration Testing
```bash
# Test with actual AD environment
go run test_cldap.go
```

### Live Testing
Monitor logs during startup:
```
Starting domain info scanner (site refresh interval: 720 minutes)
Detected client site for eu.example.com via CLDAP: Site01-HQ
Cached domain sites: domain=eu.example.com sites=[...] client_site=Site01-HQ (detected via CLDAP)
```

## Future Enhancements

1. **Caching CLDAP responses:** Cache NETLOGON responses to reduce queries
2. **Multi-DC failover:** Try multiple DCs if first one fails
3. **Site subnet tracking:** Map subnets to sites for faster detection
4. **Performance metrics:** Track CLDAP vs LDAP success rates
5. **Explicit site override:** Allow manual site configuration for edge cases

## References

- Microsoft: [NETLOGON Remote Protocol](https://docs.microsoft.com/en-us/openspecs/windows_protocols/ms-nrpc/)
- Samba: [CLDAP Ping Implementation](https://github.com/samba-team/samba/blob/master/source4/libnet/libnet_site.c)
- RFC 1798: Connection-less Lightweight Directory Access Protocol (CLDAP)
