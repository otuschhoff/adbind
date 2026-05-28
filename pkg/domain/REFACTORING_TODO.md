# pkg/domain refactoring TODO

## Goal
Make `pkg/domain` the single orchestration layer for per-domain lifecycle and lookups, absorbing the *coordination* currently spread across:
- `pkg/dcrouter` (discovery + DC role availability + ordering)
- `pkg/dns` (resolver/service + "domain is DNS-usable")
- `pkg/krb5` (proxy/service + "domain is KRB-usable")

The domain object should:
- initialize the domain in correct steps,
- expose state/target transitions (e.g. `online`, `dns-online`, `krb-online`, `ldap-online`),
- provide event hooks for those transitions,
- provide cache-first getters for domain metadata + AD objects.

Non-goals (for this refactor phase)
- Rewriting all of `pkg/dcrouter`, `pkg/dns`, `pkg/krb5` internals immediately.
- Implementing a full graph DB / sync engine.

---

## Current snapshot (what exists today)
- `pkg/domain.Domain` connects to LDAP DCs from `dcrouter` and polls USN; can rebuild SAM→DN index from persisted LDAP cache and has basic `GetUser`/`GetGroup`.
- Startup orchestration still lives in `cmd/adbind/main.go` (DNS service + KRB proxy + dcrouter discovery + sshconfig triggers).
- `ldapclient.ADClient` still owns many “get info” APIs (sites/subnets/SID mapping/SID lookup).

---

## Next Session TODO

1. Implement authentication flow end-to-end
- Finalize auth path wiring and error handling in request handlers.
- Add targeted tests for successful auth, invalid credentials, and backend failures.

2. Implement missing `wbinfo` test cases
- Audit current `wbinfo` command coverage and list missing parity scenarios.
- Add integration and handler tests for uncovered commands and edge cases.

3. Implement `wbinfo -P`
- Add protocol/handler implementation for `wbinfo -P` behavior.
- Ensure output and exit code parity with Samba expectations.

4. Improve call-stats presentation and units
- Reformat call stats output into aligned table-style columns.
- Rename `calls_sec` to `calls_hr`.
- Display `calls_hr` as integer only (`%d`).

5. Add LDAP server pool with internal cache
- Introduce LDAP server manager cache similar to DNS/KRB server selection.
- Reuse cached server state for selection, health tracking, and failover decisions.

6. Add `--log-ldap-stats` flag
- Add CLI/config flag to enable periodic LDAP per-server stats logging.
- Log average bind time, average query time, error counters/rates, and total queries per LDAP server.

---

## Target architecture

### 1) Domain lifecycle as an explicit state machine
Introduce a small state model in `pkg/domain`.

Suggested internal states (monotonic, per domain):
- `Created`
- `DCRouterReady` (router available, callbacks registered)
- `DNSReady` (domain resolver config applied / resolver usable for this domain)
- `Discovered` (dcrouter discovery attempted at least once)
- `LDAPOnline` (at least one LDAP-capable DC connected)
- `KRBOnline` (at least one KRB-capable DC reachable/known)
- `Online` (policy-defined: e.g. `LDAPOnline && (DNSReady || KRBOnline)`)
- `Stopped`

Add “targets” (desired outcomes) that can be awaited:
- `TargetDNSOnline`
- `TargetKRBOnline`
- `TargetLDAPOnline`
- `TargetOnline`

Deliverables
- `type State string` + `type Target string`.
- `func (d *Domain) State() State`.
- `func (d *Domain) WaitFor(ctx, target) error`.

### 2) Event hooks
Provide hook registration that fires once per transition.

Deliverables
- `func (d *Domain) OnState(state State, fn func(StateSnapshot)) (unsubscribe func())`
- `func (d *Domain) OnTarget(target Target, fn func(TargetSnapshot)) (unsubscribe func())`

Constraints
- Callbacks must not block domain loops; invoke in goroutines or buffered worker.
- Must be safe to add/remove hooks at runtime.

### 3) Make `Domain.Start()` own orchestration ordering
Move coordination currently in `cmd/adbind/main.go` into `pkg/domain` *in small steps*.

Proposed `Start()` sequence (best-effort where possible):
1. Normalize config (`dnsDomain`, baseDN, kerberos fields, TLS).
2. Ensure dcrouter “service” ready (router exists + handlers registered).
3. Start/ensure DNS readiness for this domain (see DNS section below).
4. Run `dcrouter.DiscoverDomain(dnsDomain)` (async allowed, but emit state when attempted/completed).
5. Start KRB readiness checks / proxy integration (see KRB section below).
6. Connect LDAP DCs with role LDAP as they appear.
7. Start cache index rebuild and USN poller only after `LDAPOnline`.

Deliverables
- Split `Start()` into small private steps: `startDCRouter()`, `startDNS()`, `startDiscovery()`, `startKRB()`, `startLDAPPool()`, `startCacheRefresh()`.
- Each step updates state and/or target.

---

## Mapping existing packages into domain

### A) dcrouter integration
Domain should be the *consumer* of dcrouter and the main façade for “which DCs do we have”.

Deliverables
- `func (d *Domain) Router() *dcrouter.Router` (optional; consider keeping router private and expose getters only).
- Cache-first getters that read from router snapshots:
  - `GetLdapDCs() ([]AdDC, error)`
  - `GetKrbDCs() ([]AdDC, error)`
  - `GetDnsDCs() ([]AdDC, error)`
  - `GetAllDCs() ([]AdDC, error)`

Notes
- Return stable ordering (site-preferred then deterministic fallback).
- Include metadata needed by callers: fqdn, ips, roles, local-site boolean.

### B) dns integration
Domain owns the notion of “dns-online” and exposes it via state/targets.

Deliverables
- `func (d *Domain) DNSOnline() bool` (fast).
- `func (d *Domain) EnsureDNS(ctx) error` / or internal `startDNS()`.

Implementation options (incremental)
1. Phase 1: keep existing `dns.InitializeGlobalResolver` and resolver service in main; domain only observes dcrouter + records “dns-online” via callback wiring.
2. Phase 2: move “resolver service start + resolv.conf sync” behind domain hooks for the primary domain.

### C) krb5 integration
Domain owns the notion of “krb-online”.

Deliverables
- `func (d *Domain) KRBOnline() bool`.
- `GetKrbDCs()` should be meaningful even before proxy is enabled.

Implementation options (incremental)
1. Phase 1: domain uses dcrouter knowledge of KRB role and marks `KRBOnline` if KRB DC list is non-empty.
2. Phase 2: domain owns proxy start/stop and `krb5.SyncLocalKrb5ConfForProxy` policy.

---

## Cache-first getters and object assembly

### Guiding rule
Every getter should:
1. Check a cache first (memory → persisted),
2. If missing/stale, query via DCs (LDAP/KRB/DNS depending on info type),
3. Store the result back into cache,
4. Return a typed object.

### What getters should exist
Domain metadata
- `GetDomainGUID() (GUID, error)`
- `GetDomainSID() (SID, error)`
- `GetForestName() (string, error)`

Topology
- `GetSites() ([]AdSite, error)`
- `GetSubnets() ([]AdSubnet, error)`
- `GetClientSite(ip net.IP) (AdSite, error)` (optional; might remain in site subsystem)

Directory objects (initial set)
- `GetUser(sam string) (*AdUser, error)`
- `GetGroup(sam string) (*AdGroup, error)`
- `GetOU(dn LdapDN) (*AdOU, error)`
- `ListTrustedDomains() ([]AdTrustedDomain, error)`

Membership / identity mapping
- `GetUserGroups(sam string) ([]uint32, error)` (existing behavior)
- `LookupSID(s SID) (AdName, error)`
- `LookupName(n AdName) (SID, error)`
- `SIDToUID(SID) (uint32, error)`
- `SIDToGID(SID) (uint32, error)`
- `UIDToSID(uid uint32) (SID, error)`
- `GIDToSID(gid uint32) (SID, error)`

Caching details to decide
- TTL per object type.
- Negative caching semantics (e.g. “no such user”).
- Invalidation signals from USN poller / watched DN refresh.

---

## Define AD object types (new package types)
Create typed representations that are returned by getters.

Suggested types (start minimal; add fields as needed by callers)
- `type AdUser struct { SAM string; DN LdapDN; SID SID; UID uint32; GID uint32; DisplayName string; Home string; Shell string; UAC UserAccountControl; WhenChanged AdDateTime; NTSD *NTSecurityDescriptor }`
- `type AdGroup struct { SAM string; DN LdapDN; SID SID; GID uint32; Members []LdapDN; WhenChanged AdDateTime }`
- `type AdSubnet struct { Site string; CIDR string }` (or parsed `net.IPNet`)
- `type AdSite struct { Name string; DN LdapDN; Subnets []AdSubnet }`
- `type AdTrustedDomain struct { Netbios string; DNS string; SID SID; TrustType string; Inbound bool; Outbound bool; Forest bool; Online bool }`
- `type AdOU struct { Name string; DN LdapDN; WhenChanged AdDateTime }`
- `type AdDC struct { FQDN string; IPs []netip.Addr; Roles DCRole; LocalSite bool }`

Placement
- Either in `pkg/domain/types.go` or a dedicated `pkg/domain/adtypes` subpackage if the namespace gets large.

---

## Define well-known attribute types
Add strongly-typed wrappers for commonly used AD fields.

Deliverables (start as thin wrappers around strings/bytes)
- `type SID string`
- `type LdapDN string`
- `type GUID string` (string form `xxxxxxxx-xxxx-...`)
- `type UserAccountControl uint32`
- `type SAMAccountType int64`
- `type InstanceType uint32`
- `type AdDateTime time.Time` (with parsing helpers for generalizedTime and Windows FILETIME if needed)
- `type NTSecurityDescriptor []byte` (or struct with lazy parse)

Plus parsing helpers
- `ParseSID([]byte|string) (SID, error)`
- `ParseGUID([]byte) (GUID, error)`
- `ParseGeneralizedTime(string) (AdDateTime, error)`

---

## Implementation plan (incremental, minimal risk)

### Phase 1 — façade + state/hook plumbing
- Add state + target + hook mechanism.
- Ensure `Domain.Start()` emits meaningful transitions.
- Add router snapshot getters (`GetLdapDCs`, `GetKrbDCs`, `GetDnsDCs`).

### Phase 2 — cache-first metadata getters
- Implement `GetDomainGUID`, `GetDomainSID`, `GetSites`, `GetSubnets` via:
  - cache read (persisted and/or ldapcache), then
  - ADClient query on `pickClient()`.
- Add typed wrappers for `SID`, `GUID`, `LdapDN`.

### Phase 3 — AD object model + cache integration
- Define `AdUser`, `AdGroup`, etc.
- Update existing `GetUser/GetGroup` to return typed objects (or add `GetAdUser/GetAdGroup` while keeping compatibility methods during migration).

### Phase 4 — move DNS/KRB orchestration inwards
- Move the “when KRB DCs exist then configure ssh/krb5.conf/dns resolv.conf” policy behind domain events for the primary domain.
- Keep external binaries thin (`cmd/adbind/main.go` mostly wiring + shutdown).

### Phase 5 — remove old direct call paths
- Replace remaining “global” flows that call `dcrouter.DiscoverDomain` directly (outside domain) with `Domain.Start()/Ensure*` equivalents.

---

## Open questions to resolve up front
- Definition of `Online`: is it `LDAPOnline` only, or does it require `DNSReady` and/or `KRBOnline`?
- How to handle multi-domain (trusted domains) in the domain manager: one `Domain` per DNS domain vs. a `DomainManager` that owns multiple.
- Cache authority: should `ldapcache` remain the canonical AD object cache, or should domain own a higher-level cache keyed by typed IDs (SAM/SID/DN)?

---

# Advanced Integration Features

## Feature 1: GSS-Proxy Replacement (Internal GSSAPI Proxy)

### Overview
Replace dependency on external `gssproxy` daemon with internal GSSAPI credential proxy service. Allow unprivileged processes (apache, nginx, etc.) to authenticate users via Kerberos without direct access to host keytab or credential cache.

### Architecture
- New package `pkg/gssproxy` implementing GSS-Proxy protocol (verto/JSON-RPC over Unix socket)
- Listen on `/var/lib/adbind/gssproxy.sock` or configurable path
- Support key GSS-API operations:
  - `gss_accept_sec_context` (verify incoming Kerberos tickets)
  - `gss_init_sec_context` (initiate client authentication)
  - `gss_display_name`, `gss_inquire_cred`
- Backend: delegate to `pkg/krb5.Client` for actual GSSAPI operations
- Access control: check client PID/UID via `SO_PEERCRED`, enforce allow-list of services

### Deliverables
- `pkg/gssproxy/server.go` (Unix socket listener, protocol handler)
- `pkg/gssproxy/protocol.go` (GSS-Proxy JSON-RPC marshaling/unmarshaling)
- `pkg/gssproxy/gssapi.go` (map GSS-Proxy requests to krb5.Client operations)
- `pkg/gssproxy/acl.go` (client authorization by UID/GID/service name)
- `cmd/adbind/main.go` integration: start GSS-Proxy service via `Domain.StartGSSProxy()` hook when `KRBOnline` reached
- Config: `services.gssproxy.enabled`, `services.gssproxy.socket`, `services.gssproxy.allowed_services`

### Dependencies
- Requires `KRBOnline` state (host keytab + krb5.conf available)
- Uses `pkg/krb5.Client` for credential operations
- May require elevated privileges to read host keytab

### Implementation Notes
- GSS-Proxy wire protocol: see `gssproxy/gssproxy-protocol.h` from FreeIPA project
- Consider minimal implementation covering only Apache/NGINX use cases initially
- Alternative: expose simplified REST API alongside GSS-Proxy for modern HTTP services

---

## Feature 2: SSSD Socket Compatibility Layer

### Overview
Provide drop-in compatibility with SSSD's Unix socket protocol for environments migrating from SSSD to adbind. Allow nslcd/PAM modules configured for SSSD to talk to adbind without modification.

### Architecture
- New package `pkg/sssdcompat` implementing SSSD responder protocol
- Listen on `/var/lib/sss/pipes/nss` (or configurable path)
- Translate SSSD protocol requests to `Domain` lookups:
  - `SSS_NSS_GETPWNAM` → `Domain.GetUserBySAM`
  - `SSS_NSS_GETGRNAM` → `Domain.GetGroupBySAM`
  - `SSS_NSS_INITGROUPS` → `Domain.GetUserGroups`
  - `SSS_NSS_GETPWUID`, `SSS_NSS_GETGRGID` → SID mapping layer
- Protocol: length-prefixed binary packets (see `sss_client/sss_cli.h`)
- Support both NSS and PAM socket endpoints

### Deliverables
- `pkg/sssdcompat/nss_server.go` (NSS socket listener)
- `pkg/sssdcompat/pam_server.go` (PAM socket listener, if needed)
- `pkg/sssdcompat/protocol.go` (SSSD wire format parser/serializer)
- `pkg/sssdcompat/translator.go` (map SSSD requests to Domain methods)
- Config: `services.sssd_compat.enabled`, `services.sssd_compat.nss_socket`, `services.sssd_compat.pam_socket`

### Dependencies
- Requires `LDAPOnline` (for user/group lookups)
- Uses `Domain.GetUser*`, `Domain.GetGroup*`, `Domain.LookupSID`
- May conflict with actual SSSD if both running; add startup check

### Implementation Notes
- SSSD protocol documented in `sssd/src/sss_client/sss_cli.h`
- Common request types: 0x01 (GETPWNAM), 0x02 (GETPWUID), 0x11 (GETGRNAM), 0x14 (INITGROUPS)
- Response format: status code + data length + packed struct
- Test with existing NSS modules (libnss_sss.so) if possible

---

## Feature 3: Mail Relay with Queue

### Overview
Lightweight forward-only SMTP relay service for applications to send email via Exchange/Office 365. Auto-discover SMTP server from AD, queue messages during outages, simple config.

### Architecture
- New package `pkg/mailrelay` implementing:
  - SMTP listener (port 25 or 587 on localhost)
  - Forward all mail to Exchange server discovered from AD
  - Persistent queue (SQLite or disk spool) for retry during DC outage
- AD integration:
  - Query domain for `mail` attribute on computer object or `msExchSmtpRelayServer` on site
  - Discover Exchange servers via DNS `_autodiscover._tcp.{domain}`
  - Use STARTTLS + Kerberos auth (via `pkg/krb5`) to upstream SMTP
- Queue management:
  - SQLite table: `(id, from, rcpt_to, data, enqueued_at, retry_count, last_error)`
  - Background worker: attempt delivery every 5 minutes, exponential backoff, max 72 hours

### Deliverables
- `pkg/mailrelay/server.go` (listen on localhost:25/587, accept SMTP commands)
- `pkg/mailrelay/queue.go` (SQLite queue with ACID guarantees)
- `pkg/mailrelay/forwarder.go` (connect to Exchange, authenticate via GSSAPI, relay message)
- `pkg/mailrelay/discovery.go` (query AD for SMTP relay config, DNS autodiscover)
- Config: `services.mail_relay.enabled`, `services.mail_relay.listen_addr`, `services.mail_relay.queue_db`, `services.mail_relay.upstream_server` (optional override)

### Dependencies
- Requires `LDAPOnline` (for AD autodiscover queries)
- Requires `KRBOnline` (for Kerberos auth to Exchange)
- Uses `pkg/krb5.Client` for SMTP AUTH GSSAPI

### Implementation Notes
- Only support basic SMTP commands (EHLO, MAIL FROM, RCPT TO, DATA, STARTTLS, AUTH GSSAPI)
- Reject non-localhost senders (bind to 127.0.0.1 only)
- Consider using `github.com/emersion/go-smtp` library
- Logging: record all sent/failed messages for audit

---

## Feature 4: Sudo Policy Manager

### Overview
Enforce sudo policies defined in Active Directory using `sudoers` LDAP schema. Read sudo rules from AD, generate local policy, optionally integrate with system sudo via NSS or plugin.

### Architecture
- New package `pkg/sudomanager` implementing:
  - LDAP query for `sudoRole` objects in AD (see RFC 2307bis + sudo schema)
  - Match sudo rules to local users/groups/hosts
  - Generate `/etc/sudoers.d/adbind-generated` file with filtered rules
  - Watch for AD changes (via USN polling or event hooks), regenerate on change
- Sudo schema in AD:
  - Object class: `sudoRole`
  - Key attributes: `sudoUser`, `sudoHost`, `sudoCommand`, `sudoOption`, `sudoOrder`
- Policy evaluation:
  - Filter rules by `sudoHost` matching local hostname or netgroup
  - Translate AD user/group references to local SAM names or UIDs
  - Respect `sudoOrder` for rule precedence

### Deliverables
- `pkg/sudomanager/query.go` (LDAP search for sudoRole objects)
- `pkg/sudomanager/policy.go` (parse sudoRole attributes, build rule set)
- `pkg/sudomanager/generator.go` (emit sudoers file format)
- `pkg/sudomanager/watcher.go` (poll for changes, trigger regeneration)
- `cmd/adbind/main.go` integration: start sudo manager via `Domain.StartSudoManager()` when `LDAPOnline`
- Config: `services.sudo.enabled`, `services.sudo.search_base` (default: `cn=sudoers,{domain_base}`), `services.sudo.output_file`

### Dependencies
- Requires `LDAPOnline` (for sudoRole queries)
- Uses `Domain.GetAdUser`, `Domain.GetAdGroup` for principal resolution
- Requires write access to `/etc/sudoers.d/` (elevated privileges)

### Implementation Notes
- Sudo LDAP schema: see `sudo.schema` from sudo package
- Alternative to file generation: implement `sudo_logsrvd` plugin (JSON-based audit/policy API)
- Consider caching parsed rules in memory to avoid file I/O on every sudo invocation
- Test with `visudo -c` to validate generated sudoers syntax

---

## Feature 5: NTP Client (Domain Time Sync)

### Overview
Synchronize system clock with Active Directory domain controllers acting as NTP servers. Discover NTP-capable DCs, prefer PDC emulator for time source (per AD best practice).

### Architecture
- New package `pkg/ntpclient` implementing:
  - NTP client (RFC 5905): send NTP requests, parse responses, adjust clock
  - DC discovery: prefer PDC emulator (query `domaincontrollerFunctionality` + `primaryKDC` role), fallback to any DC
  - Periodic sync: query NTP every 15 minutes, adjust if drift > threshold
  - Use `adjtimex(2)` or exec `chronyc`/`ntpdate` for actual clock adjustment
- Integration with `dcrouter`:
  - Subscribe to `DCAvailabilityChanged` event
  - Prefer PDC from `Domain.GetPDCEmulator()` getter
  - Fallback to any DC in `Domain.GetNTPDCs()`

### Deliverables
- `pkg/ntpclient/client.go` (NTP protocol implementation, send/receive packets)
- `pkg/ntpclient/adjuster.go` (system clock adjustment via adjtimex or external tool)
- `pkg/ntpclient/service.go` (periodic sync loop, DC selection logic)
- `pkg/dcrouter/router.go` addition: `GetPDCEmulator()` method (query `pdc` CLDAP attribute or LDAP `primaryGlobalCatalog`)
- Config: `services.ntp.enabled`, `services.ntp.sync_interval`, `services.ntp.drift_threshold`

### Dependencies
- Requires `DCRouterReady` (for DC list)
- Optionally uses `LDAPOnline` to query PDC emulator role
- May require elevated privileges to adjust system clock

### Implementation Notes
- NTP packet format: 48 bytes, mode 3 (client), version 4
- PDC emulator identification: LDAP query for `(operatingSystemServicePack=*)` + `(userAccountControl:1.2.840.113556.1.4.803:=532480)` (SERVER_TRUST_ACCOUNT + TRUSTED_FOR_DELEGATION)
- Alternative: exec `w32tm /resync /rediscover` on Windows, or use existing `chronyd`/`systemd-timesyncd` as NTP consumer
- Consider read-only mode: discover NTP servers and write to `/etc/chrony.conf` but let chronyd handle actual sync

---

## Feature 6: Host Alignment Checker

### Overview
Validate that the local host's configuration matches expected policies defined in Active Directory. Check services, firewall rules, installed packages, configuration files against baseline defined in AD GPO or custom schema.

### Architecture
- New package `pkg/hostalignment` implementing:
  - Polling service: check alignment every N minutes
  - Alignment rules stored in AD:
    - GPO preferences (registry values, files, services)
    - Custom LDAP objects (e.g., `hostPolicy` with attributes for expected state)
  - Local checks:
    - Service status (`systemctl is-active <service>`)
    - Package installation (`dpkg -l`, `rpm -q`)
    - File existence/content hash
    - Firewall rules (`iptables -L`, `nft list ruleset`)
  - Report misalignment:
    - Log to `adbind` logger
    - Optional: send to SIEM via syslog or webhook
    - Optional: auto-remediate (restart service, install package, etc.)

### Deliverables
- `pkg/hostalignment/checker.go` (orchestrate checks, compare expected vs actual)
- `pkg/hostalignment/policy.go` (LDAP query for host policies, parse GPO XML if needed)
- `pkg/hostalignment/rules.go` (define rule types: service, package, file, firewall)
- `pkg/hostalignment/remediation.go` (optional: apply fixes for misaligned state)
- `pkg/hostalignment/reporter.go` (log/export alignment report)
- Config: `services.host_alignment.enabled`, `services.host_alignment.check_interval`, `services.host_alignment.remediate`, `services.host_alignment.policy_dn`

### Dependencies
- Requires `LDAPOnline` (for policy queries)
- Uses `Domain.GetComputerObject()` to find host's AD object and linked policies
- May require elevated privileges to check/modify system state

### Implementation Notes
- GPO parsing: extract from sysvol XML (computerconfiguration/preferences/services.xml, etc.) or query LDAP for `gPLink`/`gPOptions`
- Alternative: use custom LDAP schema (e.g., `hostPolicy` object with `expectedService`, `expectedPackage` multi-valued attributes)
- Consider integration with existing config management (Ansible, Puppet) for remediation
- Test mode: report-only without remediation for initial rollout

---

## Feature 7: TLS Auto-Enrollment (Certificate Management)

### Overview
Automatically enroll host certificates from Active Directory Certificate Services (AD CS), renew before expiry, update trust store with domain root/intermediate CAs. Enable TLS for adbind services (LDAPS, HTTPS proxy, etc.).

### Architecture
- New package `pkg/certmanager` implementing:
  - Certificate enrollment:
    - Discover AD CS server via LDAP (`pKIEnrollmentService`) or DNS (`_ldap._tcp.{domain}`)
    - Generate CSR (private key + X.509 request)
    - Submit to AD CS via DCOM/RPC (MS-WCCE) or HTTP (MS-ICPR)
    - Retrieve issued certificate
  - Certificate storage:
    - Private key: `/var/lib/adbind/certs/host.key` (PEM, mode 0600)
    - Certificate: `/var/lib/adbind/certs/host.crt` (PEM)
    - CA bundle: `/var/lib/adbind/certs/ca-bundle.crt` (all domain root + intermediate CAs)
  - Renewal:
    - Check expiry daily, renew if < 30 days remaining
    - Emit `CertificateRenewed` event for services to reload
  - Trust store sync:
    - Query AD for `rootCACertificate` and `cACertificate` attributes on `certificationAuthority` objects
    - Update system trust store (`/etc/ssl/certs`, `update-ca-certificates`)

### Deliverables
- `pkg/certmanager/enrollment.go` (CSR generation, submission to AD CS)
- `pkg/certmanager/discovery.go` (find AD CS server via LDAP/DNS)
- `pkg/certmanager/storage.go` (persist certs/keys, secure permissions)
- `pkg/certmanager/renewal.go` (expiry check, renewal loop)
- `pkg/certmanager/truststore.go` (query AD CA objects, update local trust store)
- `pkg/certmanager/protocol.go` (MS-WCCE or MS-ICPR wire protocol)
- Config: `services.cert_manager.enabled`, `services.cert_manager.template_name` (e.g., `Computer`), `services.cert_manager.ca_server`, `services.cert_manager.renewal_days`

### Dependencies
- Requires `LDAPOnline` (for AD CS discovery)
- Requires `KRBOnline` (for Kerberos auth to AD CS)
- May require elevated privileges to update system trust store
- Uses `crypto/x509`, `crypto/rsa` for CSR generation

### Implementation Notes
- AD CS protocols: MS-WCCE (RPC/DCOM), MS-ICPR (HTTP SOAP)
- Simpler alternative: use `certreq.exe` on Windows, `certmonger` on Linux, or `step-ca` client
- Certificate templates: query AD for `certificateTemplates` in `cn=Public Key Services,cn=Services,cn=Configuration,{domain}`
- Auto-renewal: trigger reload of LDAP TLS context, KRB5 proxy, etc. via event hook
- Consider supporting ACME protocol as alternative to AD CS for modern environments

---

## Feature 8: Systemd Mount Manager (AD-Defined Mounts)

### Overview
Automatically create and manage systemd mount units from Active Directory mount path objects. Support CIFS/NFS shares defined in AD, dynamically mount/unmount based on DC availability and user access.

### Architecture
- New package `pkg/mountmanager` implementing:
  - LDAP query for mount path objects:
    - Schema: `volume` (AD Sites and Services), `msDS-MountPoint` (custom), or `automountMap` (RFC 2307)
    - Attributes: `uNCName` (CIFS path), `nfsPath`, `mountOptions`, `mountPoint`
  - Systemd mount unit generation:
    - Create `.mount` unit file in `/etc/systemd/system/`
    - Set `What=`, `Where=`, `Options=`, `Type=` (cifs/nfs)
    - Add `Requires=adbind.service`, `After=network-online.target`
  - Mount lifecycle:
    - Activate mount when DC online + user logged in (optional)
    - Deactivate mount when DC unavailable
    - Cleanup: remove stale mount units on shutdown
  - Credential management:
    - Use Kerberos for CIFS mounts (`sec=krb5`)
    - Use host principal for NFS v4 Kerberos

### Deliverables
- `pkg/mountmanager/query.go` (LDAP search for mount objects)
- `pkg/mountmanager/generator.go` (create systemd .mount unit files)
- `pkg/mountmanager/service.go` (watch AD changes, manage mount lifecycle)
- `pkg/mountmanager/credentials.go` (integrate Kerberos for authenticated mounts)
- `cmd/adbind/main.go` integration: start mount manager via `Domain.StartMountManager()` when `LDAPOnline && KRBOnline`
- Config: `services.mount_manager.enabled`, `services.mount_manager.search_base`, `services.mount_manager.mount_prefix` (default: `/mnt/ad`)

### Dependencies
- Requires `LDAPOnline` (for mount path queries)
- Requires `KRBOnline` (for Kerberos-authenticated CIFS/NFS)
- Requires elevated privileges to create systemd units and perform mounts
- Uses `systemctl daemon-reload`, `systemctl start <mount>` via `exec.Command`

### Implementation Notes
- Systemd mount unit naming: path-to-mountpoint escaping (e.g., `/mnt/ad/share` → `mnt-ad-share.mount`)
- CIFS Kerberos: require `cifs-utils` package, set `sec=krb5`, use `KRB5CCNAME` env var
- NFS v4 Kerberos: require `nfs-common`, configure `/etc/idmapd.conf` with domain realm
- AD schema: prefer `volume` objects (standard AD Sites schema) or define custom `msDS-MountPoint` class
- Consider caching mount list to avoid re-querying AD on every service restart

---

## Feature 9: SSH Fallback Server (Legacy OS Compatibility)

### Overview
Internal SSH server for remote access to hosts running legacy operating systems (RHEL 4-6, AIX, Solaris) that cannot run modern SSH. Provide secure access via Kerberos auth, proxy to local shell, audit all sessions.

### Architecture
- New package `pkg/sshfallback` implementing:
  - SSH server listening on localhost:2222 or configurable port
  - Authentication:
    - GSSAPI-with-MIC (Kerberos) only
    - Verify user principal against AD, check group membership
  - Session handling:
    - Allocate PTY, spawn user shell (`/bin/bash`, `/bin/sh`)
    - Proxy I/O between SSH channel and PTY
    - Set environment: `USER`, `HOME`, `SHELL`, `KRB5CCNAME`
  - Auditing:
    - Log all session start/end events
    - Optional: record session transcript to disk or syslog
  - Access control:
    - Restrict to specific AD groups (e.g., `Domain Admins`, `SSH Access`)
    - Reject root login by default

### Deliverables
- `pkg/sshfallback/server.go` (SSH server, accept connections, verify GSSAPI)
- `pkg/sshfallback/session.go` (PTY allocation, shell spawn, I/O proxy)
- `pkg/sshfallback/audit.go` (log session events, optional transcript recording)
- `pkg/sshfallback/authz.go` (check AD group membership for access control)
- Config: `services.ssh_fallback.enabled`, `services.ssh_fallback.listen_addr`, `services.ssh_fallback.allowed_groups`, `services.ssh_fallback.record_sessions`

### Dependencies
- Requires `KRBOnline` (for GSSAPI auth)
- Requires `LDAPOnline` (for group membership checks)
- Uses `pkg/krb5.Client` for GSS-API operations
- Uses `golang.org/x/crypto/ssh` library
- Requires elevated privileges to allocate PTY and spawn shell as target user

### Implementation Notes
- SSH GSSAPI: use `gssapi-with-mic` auth method, verify AP-REQ ticket
- PTY allocation: use `os/exec.Cmd` with `Setpgid`, `Setsid`, or `github.com/creack/pty`
- Session recording: write to `/var/log/adbind/ssh-sessions/{username}-{timestamp}.log`
- Security: restrict to localhost by default (bind 127.0.0.1:2222), or firewall to management network
- Alternative: use OpenSSH with `ForceCommand=/usr/bin/adbind-shell-wrapper` instead of internal SSH server

---

## Feature 10: HTTP Reverse Proxy (TLS Termination + Auth)

### Overview
Optional lightweight HTTP reverse proxy for local services (web apps, APIs) requiring TLS termination and Active Directory authentication. Proxy authenticated requests to backend on localhost.

### Architecture
- New package `pkg/httpproxy` implementing:
  - HTTPS listener on configurable port (default: 8443)
  - TLS config:
    - Use certificates from `pkg/certmanager` (auto-enrolled from AD CS)
    - Support SNI for multiple virtual hosts
  - Authentication:
    - HTTP Negotiate (SPNEGO/Kerberos) via `Authorization: Negotiate` header
    - Validate ticket via `pkg/krb5.Client`
    - Set headers for backend: `X-Remote-User`, `X-Remote-Groups`
  - Proxying:
    - Forward to backend defined in config (e.g., `http://127.0.0.1:8080`)
    - Preserve original request path, headers, body
    - Stream response back to client
  - Access control:
    - Optional: restrict by AD group membership
    - Optional: enforce client cert (mutual TLS)

### Deliverables
- `pkg/httpproxy/server.go` (HTTPS listener, TLS config)
- `pkg/httpproxy/auth.go` (SPNEGO handler, verify Kerberos ticket)
- `pkg/httpproxy/proxy.go` (reverse proxy to backend, set auth headers)
- `pkg/httpproxy/acl.go` (group-based access control)
- Config: `services.http_proxy.enabled`, `services.http_proxy.listen_addr`, `services.http_proxy.backend_url`, `services.http_proxy.allowed_groups`, `services.http_proxy.require_client_cert`

### Dependencies
- Requires `KRBOnline` (for SPNEGO auth)
- Requires `CertificateAvailable` (from `pkg/certmanager` for TLS)
- Uses `pkg/krb5.Client` for GSS-API operations
- Uses `net/http/httputil.ReverseProxy` from stdlib

### Implementation Notes
- SPNEGO: parse `Authorization: Negotiate <base64>` header, decode as GSSAPI token, verify via `gss_accept_sec_context`
- Backend headers: set `X-Remote-User: user@DOMAIN`, `X-Remote-Groups: group1,group2,group3`
- TLS config: load cert/key from `pkg/certmanager`, set `MinVersion: TLS1.2`, prefer modern ciphers
- Alternative: use external reverse proxy (nginx, tracer, Caddy) with `auth_request` to adbind endpoint
- Consider exposing REST API for backend to query user attributes: `GET /api/user/{username}`

---

## Integration Notes for All Features

### Common Patterns
- State dependencies: most services require `LDAPOnline` or `KRBOnline`, hook into Domain lifecycle
- Configuration: add top-level `services.{feature}.enabled` flag in `config.yaml`, default to disabled
- Logging: use `pkg/logging` with structured fields (service, event_type, user, error)
- Elevated privileges: many features need root (mounts, clock, trust store, sudo); consider privilege separation (run privileged operations via helper binary with limited sudo access)
- AD queries: prefer cache-first getters from `Domain` over direct ADClient calls
- Event hooks: emit meaningful events (`ServiceStarted`, `ServiceFailed`, `PolicyChanged`) for observability

### Testing Strategy
- Unit tests: mock AD responses, test protocol parsing/generation
- Integration tests: use `testutil.StartTestAD` (if available), test against real AD in CI
- Manual testing: provide docker-compose stack with Samba AD + adbind + test backends

### Phasing
- Recommend incremental rollout: implement 1-2 features per release, gather feedback
- Priority order (suggested):
  1. NTP client (least risky, high value for time-sensitive Kerberos)
  2. TLS auto-enrollment (enables secure config for other services)
  3. GSS-Proxy replacement (reduces external dependencies)
  4. Sudo policy manager (high security value)
  5. SSSD compat (eases migration from SSSD)
  6. HTTP reverse proxy (enables modern web app auth)
  7. Mail relay (niche but useful for legacy apps)
  8. Mount manager (complex, requires careful testing)
  9. SSH fallback (niche, consider external SSH + wrapper instead)
  10. Host alignment checker (operational tool, lower priority)

---

## Winbind Compatibility Gap Audit

This is the immediate work list for reaching full winbind parity. The goal is to close protocol gaps, then validate behavior against a reference Samba winbind instance.

### Current handler status
Implemented and wired in `pkg/handlers/handler_requests.go`:
- `WINBINDD_NULL` / `WINBINDD_PING`
- `WINBINDD_INTERFACE_VERSION_OP` / `WINBINDD_INTERFACE_VERSION_QUERY`
- `WINBINDD_INFO`
- `WINBINDD_DOMAIN_NAME`
- `WINBINDD_DOMAIN_INFO`
- `WINBINDD_GETDCNAME`
- `WINBINDD_DSGETDCNAME`
- `WINBINDD_NETBIOS_NAME`
- `WINBINDD_GETPWNAM`
- `WINBINDD_GETPWUID`
- `WINBINDD_GETGRNAM`
- `WINBINDD_GETGRGID`
- `WINBINDD_PAM_AUTH`
- `WINBINDD_LIST_USERS`
- `WINBINDD_LIST_GROUPS`
- `WINBINDD_GETGROUPS`
- `WINBINDD_GETUSERSIDS`
- `WINBINDD_LOOKUPSID`
- `WINBINDD_LOOKUPNAME`
- `WINBINDD_SID_TO_UID`
- `WINBINDD_SID_TO_GID`
- `WINBINDD_UID_TO_SID`
- `WINBINDD_GID_TO_SID`
- `WINBINDD_ALLOCATE_UID` (currently returns explicit unsupported)
- `WINBINDD_CHECK_MACHACC`
- `WINBINDD_GETGRENT` (currently returns explicit unsupported)
- `WINBINDD_GETPWENT` (currently returns explicit unsupported)
- `WINBINDD_LIST_TRUSTDOM`
- `WINBINDD_GETPWSID`

### Immediate gaps to close
1. `WINBINDD_SETGRENT` is present in `pkg/protocol` but has no handler branch.
2. `WINBINDD_GETGRENT` and `WINBINDD_GETPWENT` are present but stubbed out with hard failures.
3. `WINBINDD_ALLOCATE_GID` is not independently handled; the protocol constants need review because the current allocate opcodes appear collapsed.
4. `WINBINDD_CHECK_MACHACC` is a placeholder success path and should verify machine account/trust state.
5. `WINBINDD_DSGETDCNAME` and `WINBINDD_LIST_TRUSTDOM` still rely on cache-first fallback behavior that should be validated against Samba semantics.

### Behavior parity work
- Match Samba response codes for not-found, offline, and permission-denied cases.
- Preserve exact response layouts for `DOMAIN_INFO`, `GETPWSID`, `LOOKUPSID`, `LOOKUPNAME`, `SID_TO_UID`, `SID_TO_GID`, `UID_TO_SID`, and `GID_TO_SID`.
- Ensure trusted-domain ordering and online/offline status matches Samba expectations.
- Verify `wbinfo -u`, `wbinfo -g`, `wbinfo --user-groups`, `wbinfo --sid-to-name`, `wbinfo --name-to-sid`, `wbinfo --uid-to-sid`, `wbinfo --gid-to-sid`, and `wbinfo -t` against a Samba reference.

### Test coverage to add
- Unit tests for every handler branch in `pkg/handlers/handler_requests.go`.
- Protocol serialization tests for every response shape in `pkg/protocol`.
- Integration tests for socket-level `WINBINDD_NULL`, `DOMAIN_NAME`, `DOMAIN_INFO`, and identity translation flows.
- Golden parity tests that diff adbind output against Samba winbind for a fixed test domain.

### Suggested execution order
1. Fix the opcode/handler table first.
2. Replace stubs for enumeration and machine-account checks.
3. Add golden tests for the highest-value `wbinfo` flows.
4. Tighten offline/cache behavior and trusted-domain handling.
5. Expand parity to the remaining enumeration and admin commands.
