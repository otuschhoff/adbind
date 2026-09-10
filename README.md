# adbind

A Go implementation of a winbind-like service for Active Directory integration on Linux systems.

See [REFACTORING.md](REFACTORING.md) for the current resilience assessment, measured quality baseline, and single active implementation roadmap.

## Objective

**adbind** enables Linux systems to authenticate against Active Directory using LDAP, implementing the winbindd protocol to provide seamless integration with standard Linux NSS (Name Service Switch) and PAM (Pluggable Authentication Modules) libraries.

### Key Features

- **Winbindd Protocol Compatibility**: Implements the winbindd request/response protocol
- **Unix Socket Server**: Listens on `/var/run/samba/winbindd/pipe` (configurable)
- **AD LDAP Integration**: Direct LDAP queries to Active Directory for authentication and directory lookups
- **GSSAPI/Kerberos Authentication**: Full SASL GSSAPI support with keytab-based authentication
- **Auto-Discovery**: Automatic DC and KDC discovery via DNS SRV records
- **NSS Support**: Works with `libnss_winbind` for user/group name resolution
- **PAM Support**: Integrates with `libpam_winbind` for authentication
- **Pure Go**: Built without CGO dependencies for easy deployment

### Supported Operations

- `WINBINDD_GETPWNAM` / `WINBINDD_GETPWUID` - User information lookup
- `WINBINDD_GETGRNAM` / `WINBINDD_GETGRGID` - Group information lookup
- `WINBINDD_PAM_AUTH` - User authentication
- `WINBINDD_LIST_USERS` / `WINBINDD_LIST_GROUPS` - Directory enumeration
- `WINBINDD_PING` - Health check
- `WINBINDD_INFO` - Server information
- `WINBINDD_DOMAIN_NAME` - Domain identification
- `WINBINDD_INTERFACE_VERSION` - Protocol version negotiation

## Usage

### Requirements

- Go 1.26.0 or later (Go 1.26.3 selected by the module toolchain)
- Access to an Active Directory LDAP server
- LDAP service account with read permissions
- [xc](https://github.com/joerdav/xc) task runner (optional, for build tasks)

### Configuration

Create a configuration file (default: `./config.yaml` or specify with `-config` flag):

```yaml
# Minimal configuration - only domain and credentials required
domain:
  dns_domain: example.com  # Your AD domain

ldap:
  bind_dn: CN=svc_bind,CN=Users,DC=example,DC=com
  bind_password: your_password_here
```

**Advanced configuration with overrides:**

```yaml
# Domain settings
domain:
  dns_domain: example.com   # Required: AD DNS domain
  name: EXAMPLE             # Optional: NetBIOS name (auto-generated if not set)
  enable_cldap: false        # Optional: enable CLDAP site detection (default: false)

# LDAP configuration
ldap:
  server: ldap://dc.example.com:389  # Optional: auto-discovered via DNS SRV
  bind_dn: CN=svc_bind,CN=Users,DC=example,DC=com
  bind_password: your_password_here
  base_dn: DC=example,DC=com         # Optional: auto-generated from dns_domain
  use_tls: false

# Socket path (optional)
socket_path: /var/run/samba/winbindd/pipe

# Protocol version (optional)
# Supported: 31, 32, 33
protocol_version: 33
```

**Configuration Options:**

**Required:**
- `domain.dns_domain` - AD DNS domain name (e.g., `example.com`)

**Authentication (choose one):**
- Simple bind (default):
  - `ldap.bind_dn` - Distinguished name for LDAP bind authentication
  - `ldap.bind_password` - Password for LDAP bind
- Kerberos/GSSAPI:
  - `kerberos.keytab` - Path to MIT krb5 keytab file
  - `kerberos.principal` - Client principal name (e.g., `host/server.example.com@EXAMPLE.COM`)
  - `kerberos.service_spn` - Optional override for LDAP service SPN (e.g., `ldap/dc.example.com@EXAMPLE.COM`)

**Optional (auto-discovered):**
- `domain.name` - NetBIOS domain name (defaults to uppercase first part of dns_domain)
- `ldap.server` - LDAP server URL (auto-discovered via DNS SRV records for `_ldap._tcp.dc._msdcs.DOMAIN`)
- `ldap.base_dn` - Base DN for searches (auto-generated from dns_domain, e.g., `DC=example,DC=com`)

**Optional (other):**
- `socket_path` - Unix domain socket path (default: `/var/run/samba/winbindd/pipe`)
- `ldap.use_tls` - Enable TLS/SSL for LDAP connection (default: false)
- `protocol_version` - Winbind protocol version (31-33, default: 33)
- `domain.enable_cldap` - Enable CLDAP site detection (default: false, uses subnet scan when disabled)

### Kerberos/GSSAPI Authentication

**adbind** supports Kerberos GSSAPI authentication as an alternative to simple bind. This is more secure and aligns with enterprise AD best practices.

**Configuration example:**

```yaml
domain:
  dns_domain: example.com

# Kerberos authentication (replaces bind_dn/bind_password)
kerberos:
  keytab: /etc/adbind/adbind.keytab
  principal: host/server.example.com@EXAMPLE.COM

ldap:
  use_tls: true  # Recommended with Kerberos
```

**Setup steps:**

1. **Create service principal in AD:**
   ```powershell
   # On AD domain controller
   setspn -A host/server.example.com@EXAMPLE.COM adbind-service
   ```

2. **Generate keytab:**
   ```powershell
   # Export keytab for the service account
   ktpass -out adbind.keytab -princ host/server.example.com@EXAMPLE.COM `
          -mapUser adbind-service -pass * -ptype KRB5_NT_PRINCIPAL
   ```

3. **Deploy keytab:**
   ```bash
   sudo cp adbind.keytab /etc/adbind/
   sudo chmod 600 /etc/adbind/adbind.keytab
   sudo chown root:root /etc/adbind/adbind.keytab
   ```

4. **Configure adbind** with Kerberos settings (see example above)

**Auto-discovery:**
- KDCs are automatically discovered via DNS SRV records (`_kerberos._tcp.dc._msdcs.DOMAIN`)
- No manual krb5.conf configuration required

**GSSAPI Implementation:**
Full SASL GSSAPI authentication is implemented using the enhanced go-ldap fork, providing production-ready Kerberos authentication with:
- Complete RFC 4752 SASL GSSAPI mechanism support
- AP-REQ/AP-REP token exchange
- GSS-API token wrapping and verification
- SASL security layer negotiation

### Running the Service

**Standalone:**

```bash
# Run with default config (./config.yaml)
./bin/adbind

# Run with custom config
./bin/adbind -config /etc/adbind/config.yaml

# Show version
./bin/adbind -version

# Debug Kerberos authentication
./bin/adbind --debug-krb5 --debug-gssapi-auth

# Debug LDAP request/response traffic
./bin/adbind --debug-ldap
```

**Debug Flags:**

When troubleshooting Kerberos/GSSAPI authentication, use these flags for detailed logging:

- `--debug-krb5` - Enable detailed Kerberos dialog and packet logging (AS-REQ/AS-REP, TGS-REQ/TGS-REP)
- `--debug-gssapi-auth` - Enable detailed GSSAPI auth logging (LDAP server, SPN selection, ticket details)
- `--debug-gssapi-spn-candidates` - Log GSSAPI SPN candidates
- `--debug-ldap` - Enable LDAP request/response packet logging to show traffic to/from the LDAP server

Example with debug logging:
```bash
./bin/adbind -config /etc/adbind/config.yaml --debug-krb5 --debug-gssapi-auth --debug-ldap 2>&1 | tee debug.log
```

**As systemd service:**

**Recommended: systemd socket activation (root-owned socket, unprivileged service):**

1. Create a socket unit at `/etc/systemd/system/adbind.socket`:
```ini
[Unit]
Description=adbind socket

[Socket]
ListenStream=/var/run/samba/winbindd/pipe
SocketMode=0777
SocketUser=root
SocketGroup=root

[Install]
WantedBy=sockets.target
```

2. Create a service unit at `/etc/systemd/system/adbind.service`:
```ini
[Unit]
Description=adbind - Active Directory authentication service
After=network.target
Requires=adbind.socket

[Service]
Type=simple
ExecStart=/usr/local/bin/adbind -config /etc/adbind/config.yaml
Restart=always
RestartSec=5
User=adbind
Group=adbind

[Install]
WantedBy=multi-user.target
```

3. Enable and start:
```bash
sudo systemctl daemon-reload
sudo systemctl enable --now adbind.socket
sudo systemctl enable --now adbind.service
```

**Running without systemd socket activation:**

When not using systemd socket activation, adbind uses passwordless sudo to manage socket directory ownership.
Configure passwordless sudo for the mkdir, chmod, and chown commands to allow adbind to create the socket directory with proper ownership (root:root 0755).

When adbind creates the socket itself (non-systemd), it removes the socket on clean shutdown and refuses to start if the socket path already exists.

1. Copy binary to system location:
```bash
sudo cp bin/adbind /usr/local/bin/
```

2. Create config directory and file:
```bash
sudo mkdir -p /etc/adbind
sudo cp config.yaml.example /etc/adbind/config.yaml
sudo chmod 600 /etc/adbind/config.yaml
sudo nano /etc/adbind/config.yaml
```

3. Create systemd service file at `/etc/systemd/system/adbind.service`:
```ini
[Unit]
Description=adbind - Active Directory authentication service
After=network.target

[Service]
Type=simple
ExecStart=/usr/local/bin/adbind -config /etc/adbind/config.yaml
Restart=always
RestartSec=5
User=root

[Install]
WantedBy=multi-user.target
```

4. Enable and start:
```bash
sudo systemctl daemon-reload
sudo systemctl enable adbind
sudo systemctl start adbind
sudo systemctl status adbind
```

5. View logs:
```bash
sudo journalctl -u adbind -f
```

### NSS Configuration

Configure `/etc/nsswitch.conf` to use winbind for name resolution:

```
passwd:         files winbind
group:          files winbind
shadow:         files winbind
```

### PAM Configuration

Configure PAM for authentication. Edit `/etc/pam.d/common-auth` (Debian/Ubuntu) or `/etc/pam.d/system-auth` (Red Hat/CentOS):

```
auth    sufficient      pam_winbind.so
auth    required        pam_unix.so use_first_pass
```

### Testing

**User lookup:**
```bash
# By username
getent passwd username
getent passwd DOMAIN\\username

# By UID
getent passwd 10000
```

**Group lookup:**
```bash
# By group name
getent group groupname

# By GID
getent group 10001
```

**Authentication:**
```bash
# Test login
su - username
```

### Strace Decoder Helper

Decode wbinfo strace logs and print a field-by-field packet breakdown.

```bash
go run ./cmd/strace-decode --file test/strace/wbinfo-u/winbind-reference.strace
```

Sample output:
```
wbinfo invocation: wbinfo -u
packets: 12

packet 1: write fd=3 len=2136 line=2
  request: cmd=18 (WINBINDD_LIST_USERS)
  @   0 Length       uint32         len=4    value=2136
  @   4 Cmd          uint32         len=4    value=18 (WINBINDD_LIST_USERS)
  @  24 Domain       fstring[256]   len=256  value="LABD"
  @1048 Data         byte[1024]     len=1024 value=0000000000000000
```

### Security Considerations

1. **Protect credentials** - Secure the configuration file:
   ```bash
   sudo chmod 600 /etc/adbind/config.yaml
   sudo chown root:root /etc/adbind/config.yaml
   ```

2. **Use TLS** - Enable `use_tls: true` for production LDAP connections

3. **Minimal permissions** - Use a dedicated service account with read-only AD access

4. **Socket permissions** - The Unix socket is created with 0777 permissions for NSS/PAM compatibility

### Troubleshooting

**Socket permission denied:**
```bash
sudo mkdir -p /var/run/samba/winbindd
sudo chmod 775 /var/run/samba/winbindd
```

**LDAP connection fails:**
- Verify LDAP server is reachable: `telnet dc.example.com 389`
- Check bind credentials in config
- Ensure firewall allows LDAP traffic (port 389 or 636 for LDAPS)

**Users not found:**
- Verify base DN is correct
- Check users have POSIX attributes (uidNumber, gidNumber) if using RFC2307
- Review logs: `sudo journalctl -u adbind -f`

**Service won't start:**
- Check logs: `sudo systemctl status adbind`
- Verify config syntax: `./bin/adbind -config /etc/adbind/config.yaml`
- Ensure socket directory exists

## Implementation

### Architecture

```
┌─────────────────────────────────────────────┐
│  libnss_winbind / libpam_winbind            │
└───────────────────┬─────────────────────────┘
                    │ Unix Socket
                    │ /var/run/samba/winbindd/pipe
┌───────────────────▼─────────────────────────┐
│  adbind Server                              │
│  ┌─────────────────────────────────────┐   │
│  │ Socket Server                       │   │
│  │ - Accept connections                │   │
│  │ - Parse winbind requests            │   │
│  └──────────────┬──────────────────────┘   │
│                 │                           │
│  ┌──────────────▼──────────────────────┐   │
│  │ Request Handler                     │   │
│  │ - Route commands                    │   │
│  │ - Process requests                  │   │
│  └──────────────┬──────────────────────┘   │
│                 │                           │
│  ┌──────────────▼──────────────────────┐   │
│  │ LDAP Client                         │   │
│  │ - Connect to AD                     │   │
│  │ - Query users/groups                │   │
│  │ - Authenticate                      │   │
│  └──────────────┬──────────────────────┘   │
└─────────────────┼───────────────────────────┘
                  │ LDAP Protocol
┌─────────────────▼───────────────────────────┐
│  Active Directory Domain Controller         │
└─────────────────────────────────────────────┘
```

### Project Structure

```
adbind/
├── cmd/
│   └── adbind/
│       └── main.go           # Main entry point
├── pkg/
│   ├── config/
│   │   └── config.go         # Configuration management
│   ├── handlers/
│   │   └── handler.go        # Winbind request handlers
│   ├── ldapclient/
│   │   └── ad_client.go      # LDAP/AD client
│   ├── protocol/
│   │   └── winbind.go        # Winbind protocol structures
│   └── server/
│       └── socket_server.go  # Unix socket server
├── config.yaml.example       # Sample configuration
├── go.mod                    # Go module definition
└── README.md                 # This file (includes Tasks for xc)
```

### Components

**Protocol Layer** (`pkg/protocol/winbind.go`):
- Defines winbindd protocol structures and constants
- Implements request/response parsing and serialization
- Handles protocol version negotiation (interface version 33)

**Unix Socket Server** (`pkg/server/socket_server.go`):
- Creates and manages Unix domain socket
- Accepts client connections from NSS/PAM libraries
- Handles concurrent requests via goroutines
- Implements proper request/response framing

**Request Handlers** (`pkg/handlers/handler.go`):
- Routes winbindd commands to appropriate handlers
- Translates between winbind protocol and LDAP queries
- Marshals LDAP results into winbind response format
- Implements all supported operations

**LDAP Client** (`pkg/ldapclient/ad_client.go`):
- Establishes LDAP connection to Active Directory
- Executes user/group queries
- Performs authentication via LDAP bind
- Maps AD attributes to POSIX attributes
- Handles SID to UID/GID conversion

**Configuration** (`pkg/config/config.go`):
- Loads and validates YAML configuration
- Provides structured config access
- Sets sensible defaults

### Technical Details

- **Pure Go**: Built with `CGO_ENABLED=0` for static binaries without C dependencies
- **Concurrency**: Each Unix socket connection handled in separate goroutine
- **Protocol**: Binary protocol compatible with Samba's winbindd
- **LDAP Library**: Uses `github.com/go-ldap/ldap/v3` (replaced with `github.com/otuschhoff/ldap/v3` for enhanced GSSAPI support) for AD queries
- **UID/GID Mapping**: Generates from AD RID when POSIX attributes unavailable

### Limitations

- Simplified winbind implementation (not feature-complete with Samba winbind)
- Basic SID to UID/GID mapping (fixed range algorithm)
- No offline caching
- Single LDAP connection per instance (no connection pooling)
- Subset of winbindd protocol commands implemented

### Future Enhancements

- Complete winbindd protocol implementation
- Advanced SID mapping with persistent ID allocation
- LDAP connection pooling
- Result caching layer
- Kerberos authentication support
- Unit and integration tests

# Tasks

## build
Build the adbind binary without CGO.

```bash
mkdir -p bin
VERSION="v0.1.0+$(date +%Y%m%d-%H%M%S).$(git rev-parse --short HEAD)"
CGO_ENABLED=0 go build -ldflags "-X main.version=$VERSION" -o bin/adbind cmd/adbind/main.go
```

## build-strace-decode
Build the strace decoder helper without CGO.

```bash
mkdir -p bin
VERSION="v0.1.0+$(date +%Y%m%d-%H%M%S).$(git rev-parse --short HEAD)"
CGO_ENABLED=0 go build -ldflags "-X main.version=$VERSION" -o bin/strace-decode cmd/strace-decode/main.go
```

## build-krbdiag
Build the Kerberos diagnostic helper without CGO.

```bash
mkdir -p bin
VERSION="v0.1.0+$(date +%Y%m%d-%H%M%S).$(git rev-parse --short HEAD)"
CGO_ENABLED=0 go build -ldflags "-X main.version=$VERSION" -o bin/krbdiag cmd/krbdiag/main.go
```

## build-dnsdiag
Build the DNS subsystem diagnostic helper without CGO.

```bash
mkdir -p bin
VERSION="v0.1.0+$(date +%Y%m%d-%H%M%S).$(git rev-parse --short HEAD)"
CGO_ENABLED=0 go build -ldflags "-X main.version=$VERSION" -o bin/dnsdiag ./cmd/dnsdiag
```

## build-adctl
Build the AD control helper without CGO.

```bash
mkdir -p bin
VERSION="v0.1.0+$(date +%Y%m%d-%H%M%S).$(git rev-parse --short HEAD)"
CGO_ENABLED=0 go build -ldflags "-X main.version=$VERSION" -o bin/adctl ./cmd/adctl
```

## clean
Remove build artifacts.

```bash
rm -rf bin/
rm -rf build/
```

## deps
Download and verify dependencies.

```bash
go mod download
go mod tidy
go mod verify
```

## test
Run all tests.

```bash
CGO_ENABLED=0 go test -v ./...
```

## run
Build and run adbind with default config.

Requires: build

```bash
./bin/adbind -config config.yaml
```

## install
Install binary and example config to system locations.

Requires: build

```bash
sudo install -m 755 bin/adbind /usr/local/bin/adbind
sudo mkdir -p /etc/adbind
sudo install -m 600 config.yaml.example /etc/adbind/config.yaml.example
echo "Installed to /usr/local/bin/adbind"
echo "Example config: /etc/adbind/config.yaml.example"
```

## fmt
Format Go source code.

```bash
go fmt ./...
```

## vet
Run go vet for static analysis.

```bash
CGO_ENABLED=0 go vet ./...
```

## lint
Run formatting and static analysis.

Requires: fmt, vet

```bash
echo "Linting complete"
```

# Additional Information

## License

This is a reference implementation. Review and adjust for your specific security and compliance requirements.

## Contributing

Contributions welcome! Areas for improvement:
- Additional winbindd commands
- Advanced SID mapping
- Connection pooling
- Caching layer
- Test coverage
