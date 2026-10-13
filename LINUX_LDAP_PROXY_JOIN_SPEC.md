# Linux LDAP Cache Proxy and Host Join Specification

Status: L01-L10 implementation and offline executable validation complete.
Live Linux proxy/join parity certification remains gated by L03-L12.

## 1. Objective and compatibility

Make the shared LDAP cache proxy features usable end-to-end on Linux, in both
foreground and systemd operation, and qualify every existing Linux `adctl join`
option through a working machine keytab and protected daemon directory access.
The default host computer account is `<SHORTNAME>$`, with a prompt for an
alternative when the hostname-derived short name exceeds 15 characters.

This specification extends, rather than replaces, the resilience roadmap in
[REFACTORING.md](REFACTORING.md). The shared proxy behavior documented in
[README.md](README.md#inbound-ldap-boundary-w06-library-api) and
[WINDOWS_DAEMON_SPEC.md](WINDOWS_DAEMON_SPEC.md) is the reuse baseline. Windows
SCM, SSPI, virtual accounts, ACLs and dedicated `_<SHORTNAME>$` provisioning are
not Linux host-join requirements.

Current foundations and gaps:

| Surface | Existing foundation | Required Linux outcome |
| --- | --- | --- |
| Runtime | [Linux entry point](cmd/adbind/main.go), existing winbind/DNS/Kerberos services | Winbind on by default, independently opt-in LDAP proxy, with no change to omitted-profile behavior |
| Listeners | [Shared listener supervisor](pkg/proxylisteners/) | Real Linux DNS/Kerberos/LDAP owners, independent retry and bounded drain |
| LDAP | [Protocol boundary and backend](pkg/ldapproxy/) | Protected machine and user sessions supplied by the normal executable |
| Cache | [LDAP object store](pkg/ldapcache/) and shared proxy snapshots | Authorization-scoped proxy caching, distinct from the legacy persistent machine cache |
| Join | [Linux CLI](cmd/adctl/join.go) and [join library](pkg/join/join.go) | Consistent naming, safe artifact handling and verified join-to-proxy operation |
| SPNs | [Linux commands](cmd/adctl/spn.go) | Continued operation against the selected account, including alternative names |

Shared-library tests, a listening socket, a cross-build or a successful join
message alone do not prove these outcomes. Each release gate requires evidence
from the shipped Linux executables.

## 2. Runtime, configuration and lifecycle

1. Keep `runtime.profile: linux_winbind` as the Linux default. Winbind is enabled
   by default; `winbind.enabled: false` explicitly disables its socket and
   NSS/PAM handlers. Existing configuration, host integration and single-DC PAM
   password authentication remain unchanged when winbind is enabled.
2. LDAP cache proxy listening is disabled by default and enabled independently
   with `listeners.ldap.enabled: true`. Support winbind alone, winbind plus LDAP,
   LDAP without winbind, and neither. Do not introduce a separate `linux_proxy`
   profile or require operators to disable winbind to use LDAP. Reject
   `windows_proxy` and SSPI on Linux with actionable errors.
3. Reuse shared `listeners`, `ldap_proxy`, `service_limits`, `cache_limits`,
   domain, trust and keytab configuration. Validate all settings before opening
   listeners. Never ignore optional settings or start two owners for the same
   DNS/Kerberos endpoint. Socket/protocol and NSS-specific policy must be
   rejected when winbind is disabled rather than silently dropped.
4. Default enabled endpoints remain loopback DNS/53 UDP+TCP and Kerberos/88
   UDP+TCP. `listeners.dns.enabled` and `listeners.kerberos.enabled` each default
   to true and independently enable or disable the localhost cache proxies,
   without changing winbind or LDAP enablement. Opted-in LDAP defaults to loopback
   LDAP/389 TCP. Support per-listener disable, custom addresses,
   ports and applicable transports, IPv4 and IPv6, without changing upstream
   DC ports. UDP LDAP/CLDAP and Global Catalog listeners are not added.
5. An occupied endpoint leaves that endpoint retrying while usable endpoints
   continue. DNS TCP and UDP availability are independent. Release of an
   occupied port must recover without restart. Disabled endpoints allocate no
   socket, TLS certificate or retry worker.
6. Use the shared protected domain/backend owners; an LDAP boundary without a
   backend must never be reported as directory-ready. Outbound discovery must
   not recurse through any local DNS/Kerberos/LDAP endpoint, including aliases
   and custom ports.
7. Foreground and systemd use the same engine and readiness calculation.
   Process state and `ready`, `degraded`, `unavailable` are separate. Startup
   during DC outage may be degraded, but invalid credentials/configuration
   never produce false ready status. When winbind is enabled, its socket and protected
   directory access participate in readiness as well as enabled proxy endpoints.
8. SIGINT/SIGTERM cancel retries and upstream work, stop admission, close client
   sessions and drain within the configured shutdown budget (default 10s).
   Report drain failures. Prevent duplicate ownership of an instance/state
   directory, using a separate directory and ports for test instances.
9. Use private absolute instance paths, normally under `/var/lib/adbind`, and
   root-controlled configuration under `/etc/adbind`. Directories containing
   keys or private state are 0700; generated private files are 0600. Validate
   ownership, symlinks and access by the actual runtime identity. Do not make a
   keytab world-readable to accommodate a service user.
10. Package a systemd proxy unit/example with an explicit service identity and
    only required filesystem/low-port permissions. Foreground custom ports
    must work without root. Installation/start must not silently join AD,
    reset credentials, change firewall rules, install CA trust, change host DNS
    or enable host integration.
11. Retain Linux journal/stdout behavior and applicable bounded file/TCP/TLS
    syslog features. Reject Windows Event Log configuration. Expose non-secret
    effective policy, listener/DC readiness, cache/auth counters, reload errors
    and cleanup overruns through the existing Linux observability facilities.

### Reload and explicit risk acknowledgment

Prepare and positively validate eligible same-account keytab, trust and LDAP
policy replacements before publication. Failed preparation preserves the
current generation and reports an error. Publication cancels/disconnects old
LDAP sessions and drains borrowers before disposing their backend/cache owners.
Old operations cannot refill a new generation's cache.

Profile, winbind enablement, listener, domain/base-DN, limits, instance ownership and machine-account
changes require restart. In particular, changing an account after an alternative
join name is selected is not a same-account keytab rotation.

Reuse `--acknowledge-auth-race-risk` and
`--acknowledge-password-cache-risk` for opted-in LDAP proxy startup when those respective
policies are enabled. Systemd must carry the same explicit acknowledgment.
Reload cannot introduce an unacknowledged policy. These flags neither weaken
TLS validation nor change Linux PAM authentication.

## 3. LDAP protocol, transport and authorization parity

Wire all supported shared proxy features, not just cached anonymous Search:

- LDAPv3 simple Bind, Search, Unbind, Abandon, StartTLS and RFC 2696 paging,
  preserving message IDs, response order, connection identity, requested
  projections, types-only and size/time limits.
- Correct cancellation and serialization for concurrent Search, pending Bind,
  rebind, StartTLS, disconnect and shutdown. A rebind immediately clears old
  authority and scoped cache; failed Bind never restores machine privileges.
- Explicit protocol errors for writes, unsupported SASL, controls, extensions,
  alias dereferencing and extensible filters. Advertise only implemented
  root-DSE capabilities; never ignore a critical control.
- Trusted-local machine reads only when both bound and peer addresses are
  loopback and `trusted_local` is enabled. This is explicit opted-in LDAP proxy policy,
  not an implicit change to legacy Linux authentication. Document that every
  local process able to connect shares this read authority, and that plaintext
  loopback simple Bind does not encrypt passwords.
- Restrict machine queries and filter predicates to configured DN subtrees and
  allowed identity/membership attributes. Apply shared `*`, empty selection,
  `1.1` and `+` rules; deny credential, LAPS, gMSA, recovery and security
  descriptor data. Possession of a DN/filter grants no extra access.
- Non-loopback/wildcard listeners require TLS, explicit client CIDRs and user
  authentication. They cannot provide trusted-local anonymous machine reads.
- Live user Bind retains only the winning authenticated user session. Subsequent
  searches use that user's AD rights, never a machine session. Anonymous Bind,
  empty-password Bind and root-DSE discovery are not password confirmation.
- Complete AD ranged attributes on the same DC; preserve explicit range slices.
  Pin paging cookies to the originating client/session/DC and expire/clean them
  using the shared bounds. Fail closed on partial ranges, referrals, scope
  escapes, duplicate/unrequested attributes and malformed upstream BER.

### TLS identity and outgoing protection

Support supplied certificate/key pairs and the shared persistent self-signed
ECDSA P-256/SHA-256 serverAuth identity (90-day validity). No supplied pair means
generation in the private instance directory; an incomplete/invalid supplied
pair is an error, not a request for generation. Warn 14 days before expiry,
refuse expired TLS identity, expose the public certificate/fingerprint for
explicit client trust, and require explicit renewal with documented pin updates.
Never install global trust or recommend disabling certificate verification.
Linux L03 supplies stopped-instance `adbind --print-ldap-certificate` and
`--renew-ldap-certificate`; export never generates or rotates missing identity,
renewal prints the new public certificate, and running-instance locks refuse
both operations. Supplied pairs remain operator-renewed.

Every outgoing LDAP path uses verified StartTLS or LDAPS by default, including
machine authentication, root DSE, probes, discovery, paging, password Bind,
join and SPN administration. Use Linux system trust plus an optional validated
PEM CA bundle, SAN/expiry/serverAuth checks and the existing revocation policy.
Preserve configured LDAPS ports and a minimum TLS version of 1.2. Trust failures
must occur before a password or protected directory request is sent.

For full shared proxy transport parity, qualify explicit `gss_seal` for
**the opted-in LDAP proxy's machine connections only**, using the shared
Kerberos confidentiality transport. L03 implements
`ldap_proxy.machine_protection: gss_seal`, requiring enabled LDAP while retaining
global `ldap.use_tls: true` / `ldap.protection: tls`; this was not supported in L01.
An explicit server must be `ldap://`, with its custom port preserved. Isolate this
proxy-specific protection configuration from
the legacy winbind TLS policy, including when both features are enabled.
Require actual mutual authentication, integrity,
sequence checks and encrypted LDAP payloads; successful SASL authentication
alone is insufficient. Never disable TLS globally to opt a separate machine
proxy channel into sealing. Keep winbind TLS validation unchanged. Reject
`tls_gss_seal`; password Bind and administrative/diagnostic connections always
require TLS. No plaintext, NTLM or TLS-failure fallback is allowed.

## 4. Directory cache and bounded upstream reads

Preserve the shared implementation's observable behavior:

1. Default positive TTL is 300s, authoritative negative TTL 5s, with fixed ages
   rather than sliding hits. Errors, access denials, incomplete paging/ranges,
   timeouts and cancellations are not cacheable.
2. Keys include domain/backend generation, authorization/session context,
   policy generation, base/scope, exact bounded filter, canonical projection,
   types-only and relevant limits/controls. Never share machine results with
   bound users or one user's results with another session.
3. Cache exact complete queries first. Allow only proven complete base-object
   projection and direct `member`/`memberOf` reuse. Unfetched attributes and
   partial relationship sets cannot establish absence. Do not infer nested,
   primary-group or token membership from direct `memberOf`, or add an offline
   arbitrary-filter evaluator.
4. Paging, root-DSE/DC-local metadata and volatile/computed predicates or
   projections bypass the general result cache. Never cache/replay opaque
   cookies across clients or DCs.
5. Cache disable bypasses both storage and query coalescing. Otherwise,
   concurrent eligible identical misses share one logical producer within the
   same authorization namespace. Canceling one waiter preserves others;
   canceling the last waiter cancels and joins the producer.
6. Invalidate/fence fills on observed updates, deletes, flush, changed/missing
   projections, authentication changes, pool/topology changes and generation
   replacement. TTL bounds freshness when notifications are unavailable.
   Expired membership must not authorize during an outage.
7. Default proxy cache bounds remain 10,000 charged entries, 64 MiB logical
   bytes and 1 MiB per record, including result/index costs. Snapshots,
   especially user results, remain memory-only. Report the legacy persistent
   machine cache as a separate allocation, not a combined 64 MiB guarantee.
8. Reuse machine read health/site ordering: one preferred DC, at most one
   second attempt after 100ms or retryable failure, two-second attempt budgets
   within the request deadline. Only complete results win; cancel/join losers.
   Authenticated user operations do not create extra password submissions.

Retain all shared frame/filter/depth/node, outstanding-request, paging, range,
connection/worker/byte and deadline bounds. Logical cache/admission budgets are
not total process RSS. Document membership revocation delay up to TTL and
provide cache bypass for callers requiring fresh authorization.

## 5. Password Bind, racing and optional credential caching

Default `single_dc` makes one password submission to one eligible writable DC,
without password retry/hedging. Explicit `race` preserves the shared bounded
electorate (default three, configurable 1-8), proven writable unique DC
identities, first validated success, definitive-negative/majority rules and
operational-failure distinction. Do not count aliases as additional DCs or
send passwords to referrals. Resolve authoritative-domain usernames/DNs using
protected bounded reads; reject unproven foreign-domain routing.

Retain the shared ten-second default Bind budget (configurable 1-30s),
two-second dial/TLS ceilings, global/account/caller admission and rate limits.
Success may return before losers drain, but their credits remain reserved until
cleanup completes. Log cleanup overruns without payloads. Cancellation cannot
undo submitted passwords; document lockout amplification and stale-replica
acceptance. PAM/winbind authentication is not opted into this race policy.

Optional password caching remains disabled by default and separate from the
directory cache. Reuse the identity-bound, per-owner random-key HMAC verifier,
constant-time comparison, bounded memory-only store and best-effort erasure.
Preserve default 60s online freshness, 1h absolute outage acceptance, 8h verifier
retention and at most 5min recoverable-password retention. Hits never extend
ages; verifier retention alone never permits authentication after acceptance
expires. Never persist passwords, verifier keys or verifier material.

Only successful protected live Bind seeds the store. Wrong passwords and
definitive account-policy failures do not become successes or renew acceptance.
Cached Bind proves no upstream session: allow only the shared same-identity
cached-query behavior, with a bounded protected user-session upgrade while
eligible recoverable bytes exist. Never borrow machine rights on query misses.
After retention expires or upgrade fails, fail explicitly as appropriate.
Document stale offline acceptance separately from fresh AD authentication.

## 6. Linux `adctl join` contract

### Default name and interactive fallback

- Derive the default short name from the local hostname's first DNS label,
  retaining the existing case-insensitive hostname behavior. Canonical AD
  `sAMAccountName` is uppercase `<SHORTNAME>$`; the Kerberos client principal is
  `<SHORTNAME>$@<UPPERCASE-DNS-REALM>`. Never prepend `_` or use a Windows
  dedicated-account default.
- The NetBIOS base permits 1-15 ASCII characters; the automatically appended
  `$` does **not** consume the 15-character allowance. Thus
  `ABCDEFGHIJKLMNO$` is valid and `ABCDEFGHIJKLMNOP$` requires an alternative.
  Validate AD/NetBIOS-safe name syntax as well as length before credentials or
  network/AD mutation. Reject account suffix input rather than append `$$`.
- A valid hostname-derived name requires no name prompt. An overlong name
  prints the candidate and 15-character limit, then prompts on an interactive
  terminal: `Computer name (max 15 chars, without $): `. Validate and reprompt
  for invalid/empty/overlong input. EOF, cancellation or hostname-read failure
  is an explicit error, not a silent default.
- Preserve `--computer-name` as an explicit base-name override. Preserve
  `--computer-name-short-rules`: only an explicitly supplied file may propose
  a shortened name, using the existing ordered first-valid-match semantics.
  Report the selected result; unreadable/malformed rules fail. If no rule
  produces a valid name, prompt interactively. Never truncate, hash or shorten
  silently. An invalid explicit override fails with actionable diagnostics.
- Without a terminal, an overlong derived name fails before password input or
  AD mutation and instructs the caller to supply `--computer-name` or valid
  explicit shortening rules. Never block automation waiting for a prompt.
- An alternative changes the account base, not the machine's real DNS hostname.
  Preserve the actual validated host FQDN in `dNSHostName` and host/FQDN SPNs;
  do not invent DNS records by substituting the shorter account name.

### Existing options and join-to-runtime identity

Qualify `--domain`, `--user`, `--server`, `--tls-ca`, `--ou`,
`--computer-name`, `--computer-name-short-rules`, `--keytab`, `--krb5-conf`
and `--verbose`, including their defaults and failure paths:

1. Retain explicit-domain precedence and hostname/reverse-DNS discovery.
   Discover domain metadata and DCs without looping through local proxies.
   Default new-object container is `CN=Computers`; validate and escape names,
   DNs and search filters. Require one unambiguous computer object.
2. Prompt for missing administrative username and a non-echoed password only
   in an interactive terminal. Preserve password bytes, including whitespace;
   never put secrets in argv, logs, JSON, examples or persistent state.
3. Create the computer or update an explicitly intended existing host account.
   A same-name foreign object is not blanket permission to reset credentials;
   confirm ownership/target identity before destructive changes. Preserve
   unrelated attributes and SPNs and surface insufficient delegation.
4. Generate the machine password securely, set it only over verified TLS,
   establish workstation-trust/AES attributes, read the actual KVNO and derive
   keys with AD-correct salt. Do not assume KVNO 1 when readback is missing.
   Preserve unrelated keytab entries when merging the selected account/SPNs.
5. Retain `/etc/krb5.keytab` and `/etc/krb5.conf` defaults and explicit path
   overrides. Validate safe paths/permissions and stage durable atomic files.
   Verify an actual machine-account TGT and protected LDAP identity using
   candidate credentials before reporting success.
6. AD password reset and local artifact publication are not one atomic
   transaction. Record/report completed stages and exact recovery paths on
   failure, including AD-updated/local-write-failed and verification failure.
   Preserve recoverable candidate credentials in private storage when needed;
   never claim rollback restored old credentials after an AD password change.
7. Persist the selected non-secret account/principal binding in root-controlled
   join ownership/configuration metadata and make normal daemon bootstrap and
   SPN commands consume it. Explicit conflicting configuration fails.
   A shortened name must not cause the daemon to revert to the overlong
   hostname-derived principal. Existing installations without metadata keep
   their valid explicit/default principal behavior.
8. Continue `adctl spn add/list/del` against that selected account, keeping
   keytab and directory SPNs consistent and preserving unrelated entries.
   Join never starts/enables the daemon or modifies NSS/PAM/resolver/SSH
   settings without separate explicit host-integration actions.
9. Propagate command cancellation and bounded discovery/LDAP/Kerberos deadlines
   through the join library. Exit zero only after verified completion; partial
   mutation and recovery-required states must be nonzero and actionable.

Windows dry-run/status/adoption/rotation commands are not implicitly added to
Linux by this spec. Qualify Linux's existing host join/rejoin and related SPN
features, without claiming automatic machine-password rotation or AD replication
convergence.

## 7. Acceptance and release gates

Use the pinned toolchain and existing [Makefile](Makefile) checks. Start with
targeted package/CLI tests, then run the repository build, vet, short tests and
race/shuffle gates for the release candidate. Tests must cover actual Linux
bootstrap/configuration, not only exported library constructors.

| Gate | Required evidence |
| --- | --- |
| L01: compatibility/configuration | Winbind defaults on and LDAP proxy defaults off; all four independent enablement combinations validated; omitted configuration preserves NSS/PAM and single-DC authentication; every supported option maps to a validated plan, never silent runtime fallback; Windows profile/SSPI rejected |
| L02: listener lifecycle | Foreground and systemd, IPv4/IPv6, default/custom ports, disabled listeners, independent occupied-port recovery, duplicate refusal, outage startup, SIGTERM/reload and bounded drain |
| L03: LDAP boundary/transport | Real Bind/Search/StartTLS/Unbind/Abandon/paging; trusted-local/nonlocal enforcement; supplied/generated certificates; expired/untrusted/wrong-SAN refusal before secrets; live TLS and explicit machine sign-and-seal |
| L04: cache correctness | Exact/object/direct-membership hits; user/session/generation isolation; TTL boundaries; negative limits; invalidation fences; paging/volatile bypass; disabled cache; partial/error refusal |
| L05: cache bounds/coalescing | Entry/byte/record eviction and admission; 100 identical cold requests with explicit sufficient admission yield one logical producer; waiter cancellation and shutdown leak checks |
| L06: password policies | Default one submission; race count/unique DCs/RODC exclusion/verdicts; cancellation/cleanup credit ownership; wrong password, locked/disabled user, TLS failure and alias rate-limit tests |
| L07: credential cache | Disabled default; required acknowledgment; exact 60s/1h/8h/5min boundary tests with controlled clock; no sliding ages, restart persistence, machine privilege upgrade or expired offline acceptance |
| L08: join naming | Host short label and FQDN, case normalization, 15-character pass/16-character prompt, valid/invalid override, repeated invalid/empty input, EOF/non-TTY, hostname failure and ordered rule-file outcomes |
| L09: join operations | All flags/defaults; new account and owned rejoin; OU/escaping/duplicate/foreign-object refusal; TLS CA/server override; real AES/KVNO/TGT/protected identity; keytab merge and SPN add/list/del |
| L10: join recovery | Fault injection before/after AD password reset and each local write/verification; private recoverable artifacts; canceled/deadline-limited operation; no false success or secret leakage |
| L11: end-to-end identity | Join with default name, then with an overlong host and alternative; restart daemon and SPN commands; verify actual AD SID/GUID, selected principal, protected user/group reads and cached repeat hits |
| L12: packaging/operations | Clean Linux artifact/example/unit/docs, actual runtime file access, restart/reboot, trust/keytab reload rollback, outage/recovery and resource soak with no accumulating workers/descriptors |

L01 is the configuration/compatibility phase; L02 supplies shared runtime
activation and offline executable lifecycle qualification. L03 supplies the
protected boundary, isolated machine transport and explicit certificate lifecycle
with real encrypted loopback executable fixtures. A valid plan is not a ready
directory, and synthetic peers are not AD. Live L03, L04-L12 and native systemd/
live platform certification remain
**unqualified**. Record the revision, toolchain,
distribution/version, architecture, runtime identity, AD/DC versions, policy,
commands and measured result for each. Qualify native Linux amd64 and arm64
on a declared glibc/systemd target and an additional musl or non-systemd
foreground target; do not infer one target's pass from another's cross-build.

Offline fixtures establish determinism, not AD compatibility. Live gates
require separately authorized Linux hosts, trusted DC certificates and
disposable OU/accounts/users/groups. Join/reset/SPN mutations, password-race
lockout tests, outage injection, service installation and reboot each require
scoped consent; prefer isolated fixtures until that consent exists. Record exact
cleanup and retain redacted evidence, never credential/keytab contents.

Release is blocked by any unsupported or skipped required feature. A partial
TLS-only or listener-only checkpoint may be documented as such, but must not
be labeled full Linux proxy/join parity.

## 8. Implementation sequence and deployment documentation

1. **L01:** implement independent Linux winbind/LDAP configuration, shared
   policy validation and credential-free planning with an explicit runtime gate.
2. **L02:** activate the shared engine and all supported enablement combinations;
   preserve the legacy runtime and establish lifecycle tests.
3. **L03-L07:** connect protected machine/user backends, caching and optional
   authentication policies; qualify Linux transport and memory/resource bounds.
4. **L08-L10:** unify CLI/library name validation and prompt behavior, durable
   identity handoff, safe candidate publication and partial-failure recovery.
5. **L11-L12:** qualify shipped executables and publish a Linux proxy example,
   systemd unit, join-to-proxy walkthrough and redacted certification record.

Reuse shared libraries and policies rather than fork a Linux LDAP/cache/auth
implementation or import Windows service assumptions. Update the
[deployment guide](DEPLOYMENT_GUIDE.md), [README](README.md), Linux example and
release packaging as implementation lands. Document exact supported commands,
alternative-name principal selection, client certificate trust, custom-port
configuration, risk acknowledgments, cache revocation delay, state ownership,
recovery and remaining unqualified gates. Proposed commands/settings must be
marked proposed until wired and tested.

### L01 configuration contract and handoff

The user explicitly selected configuration-only implementation on 2026-10-12
and corrected the defaults to winbind on, independently opt-in LDAP off.
No service, account, credential or host configuration is changed by L01.

- Use the existing Linux profile, or omit `runtime.profile`. `winbind.enabled`
  defaults true. `listeners.ldap.enabled` defaults false even when a listener
  block, cache policy, certificates or authentication policy is supplied.
- Shared effective policy covers listener address/port/transports/CIDRs/TLS,
  LDAP bases/attributes/cache/authentication/rate/credential-cache bounds,
  service/cache limits, directory TLS and Kerberos routing. Native local logging
  remains journal/stdout; optional bounded file/TCP/TLS syslog are plans.
  Windows Event Log settings, including explicitly disabled ones, are rejected.
- Linux new-option plans require an explicit valid DNS domain and absolute
  credential/certificate/log paths; credential/CA/certificate files need not
  exist for planning. Verified TLS is mandatory in L01; machine sealing remains
  a separate L03 qualification.
- `adbind --config PATH --check-config` validates offline and prints one
  schema-versioned non-secret JSON policy object. It reads only the supplied
  bounded regular YAML file, not keytabs, CA bundles or certificates, and does
  not discover a missing domain, acquire credentials, open sockets or logs,
  flush caches, or alter host integration. Runtime flags cannot be combined
  with this check; success means policy validity, not credentials/readiness.
- The report has `schema_version: 1`, `status: policy-validated`,
  `runtime_available`, `runtime_gate`, `settings`, `service_limits` and
  `cache_limits`. `settings.winbind_enabled` and `settings.proxy.ldap.enabled`
  show the independent effective flags. Duration values are JSON nanoseconds;
  common domain/DNS/service/cache structures retain their existing Go field
  names. `runtime_available: true` for an
  unchanged legacy configuration means that its runtime is implemented, not
  that a keytab, DC or service has been verified.
- L01 originally gated every new optional block. L02 supersedes that gate with
  shared runtime activation, including explicit default/disabled settings.
  Legacy fixed-port bootstrap and reload still refuse these plans; the shipped
  entry point routes them to the shared owner rather than silently ignoring policy.
- Linux metadata and snapshot copies do not alias mutable policy. Shared
  Windows defaults/APIs remain compatible; Linux settings are not accepted
  by the Windows runtime. Existing PAM and winbind authentication retain their
  one-password-attempt behavior.

See [linux-proxy.yaml.example](linux-proxy.yaml.example) for the combined
configuration and [deployment guide](DEPLOYMENT_GUIDE.md#shared-runtime-ownership-and-operation-l02)
for ownership and activation. The historical L01 evidence below remains
configuration-only; L02 does not certify live LDAP/cache/auth/join parity.

### L01 completion evidence - 2026-10-12

L01 passed native Linux/amd64 offline qualification with Go 1.26.9:

- `make check`: provider-resource integrity, command build, all package/command/
  internal short tests, vet, both fixed-seed repeated race suites and the
  three-run randomized race/shuffle suite passed.
- Focused tests covered all four winbind/LDAP combinations, default behavior,
  complete effective settings and bounds, safe metadata, strict YAML, snapshot
  isolation, unsupported profiles/backends/protection, and explicit L02 refusal
  from executable startup, legacy domain/infrastructure/generation and reload.
- Existing domain and PAM handler single-attempt authentication regressions
  passed; no authentication, NSS/PAM or join implementation was changed.
- A freshly built Linux executable validated both public Linux examples,
  emitted the expected default/combined policy reports and exited 1 with the
  explicit L02 gate on attempted optional runtime startup.
- Windows/amd64 commands and configuration test executable cross-compiled.
  Linux/arm64 commands cross-built. These are compile-portability checks, not
  native Windows/arm64 certification.
- Direct re-evaluation found and resolved disabled-listener default handling,
  complete non-secret routing output and rejection of embedded URL credentials.
  Final editor diagnostics and whitespace checks were clean; no L01 findings
  remained.

The qualified boundary is configuration/compatibility only. No live AD,
systemd installation, host/account mutation, proxy activation or L02-L12
qualification was performed.

### L02 completion evidence - 2026-10-12

Offline lifecycle implementation was validated on Debian GNU/Linux 13.7,
Linux/amd64, Go 1.26.9, runtime UID 1000. No privileged port, host configuration,
native service installation or live AD account was needed for these fixtures.

- Shared engine activation covers winbind-only, combined, LDAP-only and neither.
  Omitted optional blocks retain the legacy path; explicit `--state-directory`
  selects shared ownership even for legacy YAML. Default policy remains DNS/53
  and Kerberos/88 UDP+TCP, winbind enabled, LDAP/389 TCP disabled until opted in.
- The actual built `adbind` executable was run in all four combinations on
  private instance paths and custom high ports. Observer liveness was 200,
  readiness 503 during DC outage, and LDAP anonymously bound at the protocol
  boundary without falsely advertising a protected backend. Duplicate instance
  startup refused ownership. SIGINT/SIGTERM completed cleanly under the 1s
  configured fixture budget (2s scheduling tolerance); self-owned sockets were
  removed.
- Actual daemon subprocesses inherited a systemd-style fd3 Unix listener with
  the correct PID. Valid activation ran through the same engine and preserved
  the unit-owned socket. Wrong descriptor count/type/path and disabled-winbind
  activation were rejected. This is socket-activation evidence, not a claim
  that native systemd installation/start/reboot was exercised.
- Native shared-listener tests exchanged valid DNS and Kerberos messages over
  UDP and TCP on both IPv4 and IPv6 loopback. Occupied DNS TCP/UDP endpoints
  recovered independently with controlled retry clocks; Kerberos and the
  unaffected DNS transport stayed usable. Disabled endpoints scheduled no
  retries or TLS identity work, and shutdown removed local upstream exclusions.
- Private source/ownership tests covered configuration/keytab/certificate
  permissions, redirected/hardlinked inputs, bounded reads, approved principal
  selection, same-account keytab fingerprints, restart-only listener identities,
  duplicate locks and existing socket refusal. SIGHUP rejected static changes
  and unacknowledged race policy without replacing the working/pending owner.
  Both risk acknowledgments were required by the actual startup executable.
- Generation tests covered failed preparation preservation, successful fixture
  publication and LDAP session retirement, blocked destructor deadlines,
  ownership retained after shutdown overrun, cleanup-error propagation and
  non-secret observation. Protected metadata seeding stays private; custom
  LDAP ports survive matching-controller reconnects and stopped generations
  cannot report healthy routes.
- `make check` passed build, resource integrity, all short tests, vet, both
  repeated fixed-seed race suites and randomized three-run race/shuffle.
  Additional focused repeated race tests passed. Windows/amd64 and Linux/arm64
  commands cross-built; these do not certify native execution on those targets.
- The optional [shared unit](deploy/adbind-shared.service) passed
  `systemd-analyze verify` with only its not-yet-installed executable substituted
  by `/usr/bin/true` in a task-owned syntax fixture. No unit was installed or
  started. The original unit expects the explicitly provisioned deployment
  binary and approved runtime identity/inputs.

Direct re-evaluation resolved initial identity-fingerprint mismatch, worker
joining, bounded/redacted reload diagnostics, default-transport host guards,
SSH restore/reload preservation, and account-change rejection for explicit-state
legacy YAML. L02 has no outstanding offline implementation findings.
Live protected LDAP/cache/auth parity, join naming/operations, native service
installation, reboot and resource soak remain L03-L12 qualification work.

### L03 offline completion evidence

The implementation runs through the shipped Linux entry point on Debian
GNU/Linux 13.7, amd64, runtime UID 1000 and Go 1.26.9. No privileged host,
live account, service installation or insecure authentication bypass is used.

- `ldap_proxy.machine_protection` is Linux-only and defaults to `tls`.
  Explicit `gss_seal` requires enabled LDAP and preserves global TLS policy.
  Config tests reject plaintext, NTLM, combined TLS/seal, disabled proxy,
  global TLS disablement, LDAPS-to-seal rewriting and use of the Linux selector
  on Windows. Exact custom upstream ports remain unchanged.
- Actual daemon subprocesses use a synthetic loopback KDC issuing real encrypted
  AS/TGS tickets and an LDAP peer performing AP-REQ/AP-REP mutual authentication,
  SASL layer negotiation and RFC 4121 encrypted record verification. TLS and
  GSS-seal run with winbind both enabled and disabled. Combined sealing
  positively demonstrates an independent TLS machine owner for winbind.
- The executable boundary exercises machine Search, verified StartTLS, live
  synthetic-user password Bind, user-only results, failed-rebind authority
  loss, real upstream paging cookies and complete ranged memberships.
  Forbidden subtree/filter/credential queries, critical unknown controls and
  writes are refused. BER Abandon/Unbind closes without late response.
  TLS-to-seal and seal-to-TLS SIGHUP replacements publish new ready generations;
  all machine/user channels drain at clean shutdown.
- Shared boundary suites run natively on Linux and cover IPv6/nonlocal policy,
  pending Bind/Search cancellation and serialization, malformed/unsupported
  protocol, selector rules, explicit range slices, same-session/DC paging,
  stale/partial/referral/duplicate/scope refusal and shutdown/admission bounds.
  Existing transport tests verify expiry, wrong SAN/untrusted chains and
  no password submission/fallback after TLS failure, plus sealed record
  integrity, direction, sequence, replay and confidentiality enforcement.
- Actual CLI renewal/export prints only public PEM and fingerprint diagnostics
  without a keytab or daemon startup. Direct ownership tests verify missing
  identity does not generate state, ordinary export does not rewrite identity,
  explicit renewal changes pins, running-instance lock refusal, private
  permissions, atomic temporary-file cleanup, supplied-pair validation and
  operator-only renewal, redirected/non-private input refusal, and expired
  identity refusal followed by explicit recovery.
- Immutable protection-copy tests preserve roots, revocation and the trust
  fingerprint while retaining verified TLS on independent user channels.
  Direct re-evaluation removed shared bootstrap-option mutation and made proxy
  readiness consult current leased domain sessions, not stale initial clients.
  Dual-domain candidate failures and shutdown retain explicit cleanup ownership.
- Targeted native suites and repeated race/shuffle executable/certificate tests
  passed. The full `make check` gate covers resources, command builds, all short
  tests, vet, both fixed-seed repeated race suites and three randomized repeats.
  Windows/amd64 and Linux/arm64 commands cross-built; the Windows transport test
  executable also compiled. The updated example emitted a valid offline plan.

These results qualify offline implementation, not live AD or the native target
matrix. The **live L03 release gate remains unqualified**, as do L04-L12 and
systemd installation/reboot/soak gates. No join, password reset, SPN mutation,
host policy change or service installation was performed. Live promotion needs
separately scoped consenting hosts/DCs and retained non-secret evidence.

### L04 cache correctness implementation and bounded live evidence

The Linux daemon reuses the shared cache/backend implementation rather than a
Linux-specific cache. New executable tests verify exact results, proven complete
base-object projections, direct `member`/`memberOf` reuse, unfetched-attribute
misses, types-only and limit isolation, fixed positive/negative expiry,
partial/error refusal, paging/volatile bypass, machine/user and independent
same-user session namespaces. Expired reads fail during an upstream outage.
SIGHUP cache disable publishes a fresh owner with no cached entries, fills or
coalesced requests; clean SIGTERM drains the protected machine channels.

Existing shared controlled-clock/integration suites retain the precise default
300s/5s boundaries, observed projection changes/deletes, legacy update/delete/
flush invalidation, stale producer fences, incomplete range refusal and no
primary/nested membership inference. Directory snapshots and indexes, including
user results, remain memory-only. The executable fixture explicitly configures
shorter TTLs to exercise actual runtime expiry without weakening the default
boundary tests.

Separately authorized read-only live evidence was collected on 2026-10-12:

- Host: `labd1-al04.eu.example.com`; Debian GNU/Linux 13.7; native amd64;
  Go 1.26.9; approved root runtime reads `/etc/krb5.keytab` without changing its
  root:root 0600 ownership/permissions.
- Domain: `eu.example.com`; authorized container `CN=Computers`; machine
  principal `LABD1-AL04$@EU.EXAMPLE.COM`. DC discovery uses domain SRV records
  and the shared site/health routing. The final run selected
  `labd1-sdc19.eu.example.com` for its configured LDAP/KDC endpoint.
  AD/DC OS versions were not established by this read-only fixture.
- Shared live constructor tests passed protected TLS/GSS-seal bounded reads
  and real paging, mutual sealed sessions and an independent verified TLS
  password transport without submitting any password.
- `TestLinuxLiveDirectoryReadOnly` passed through the actual built daemon for
  both TLS and GSS sealing: verified local StartTLS, selected machine SID/GUID
  read, complete exact/object cache hits with no additional fills, and bounded
  SIGTERM. State/configuration/certificates were private temporary artifacts;
  listeners were loopback high ports and winbind was explicitly disabled.
- The bounded proxy correctly refuses domain-wide searches containing
  referrals. The live owner lookup instead uses a single-level search in the
  authorized computer container. Startup topology changes explicitly fence
  reads with unavailable responses; the fixture logs bounded read-only retries
  and requires a complete stable cache-hit batch, rather than counting a
  retry/fresh fill as a hit.
- Retained non-secret session logs: `linux-live-transport.log`,
  `linux-live-daemon.log`, `l04-targeted.log` and `l04-check.log`. Targeted
  shipped cache/boundary tests passed three race/shuffle repeats. `make check`
  passed resource integrity, command builds, all short tests, vet, both
  two-run fixed-seed race suites and three randomized race/shuffle runs.
  The live fixture is opt-in via
  `ADBIND_LIVE_AD_DOMAIN`, `ADBIND_LIVE_KEYTAB`, `ADBIND_LIVE_DAEMON` and optional
  `ADBIND_LIVE_LDAP_CA_FILE`; only these narrowly selected tests were run with
  the approved privileged identity.

No password Bind, join/reset/SPN mutation, host policy change, service
installation, outage injection or reboot was performed against live AD.
This evidence narrows L03/L04's outstanding qualifications; it does not certify
the full live/native matrix, user/session AD behavior, direct live group
membership/invalidation, joins or L05-L12. Full specification completion remains
blocked pending those independent implementation and qualification gates.

### L05 bounded query ownership executable evidence

The shipped Linux daemon now has explicit regression evidence for:

- Exactly 100 admitted identical cold requests within one machine namespace:
  100 simultaneous waiters, one flight/one logical read/one upstream query,
  one fill, 100 complete replies, then 100 exact hits. Explicit admission is
  128 connections, 256 workers and 512 MiB; default admission is not enlarged
  to hide limits. `Shared` includes all flight participants, so it records 100.
- One canceled waiter leaves its survivor alive. Last-waiter cancellation
  empties flights/waiters and joins without a fill. SIGTERM cancels an active
  blocked flight, returns no false successful result and drains protected
  channels within the existing two-second signal shutdown assertion.
- Charged entry and byte caps are checked after every insert across four
  20-query cycles. Eviction must occur, live entries remain bounded, and
  descriptors do not accumulate. Oversized complete 2048-byte attribute
  replies remain intact while a configured 1024-byte record budget rejects
  storage twice with an observable counter.
- Disabled caching forwards all 100 sequential identical reads and starts two
  independent blocked logical producers without storage, flights or sharing.
  Upstream session admission remains bounded and may explicitly return busy;
  cache disable is not an unbounded concurrency promise.

Existing shared tests retain the exact 1024/1025 charged-record threshold,
combined result/index entry and byte accounting, cold-leader admission refusal,
100ms preferred/second-attempt behavior, two-second attempt ceilings, complete
winner selection and cancel/join credit ownership. Cache bytes are logical
allocations, not RSS, and the persistent legacy machine cache remains separate.

Three native race/shuffle repeats of the full executable bounds/coalescing/
cancellation suite passed, including active-flight shutdown. `make check`
passed resources, builds, short tests, vet, both fixed-seed two-run race suites
and three randomized repeats. Non-secret logs are `l05-targeted.log` and
`l05-check.log` in the task's session evidence directory.

This phase retains shared implementation rather than adding Linux-specific
cache logic. Live AD coalescing/soak and the full native target matrix remain
unqualified; no host integration or live outage was performed.

### L06 password-policy executable evidence

The Linux daemon uses the shared protected password authenticator/electorate.
New actual-executable tests cover omitted `single_dc` and explicitly
acknowledged `race` with one proven writable synthetic DC, winning user-only
Search, exactly one submission and no retry, wrong password, disabled/locked
account safe reason counters, operational failures, failed-rebind loss of
authority, pending-Bind disconnect and cleanup credit release. RODC metadata
excludes a controller before any password, and UPN/DN spellings of the same
resolved SID cannot bypass account admission.

With explicit machine GSS sealing, replacing trust with a different valid CA
still leaves machine readiness available but user TLS fails before any password
submission; no machine fallback or plaintext transport is accepted. Default
credential caching remains empty. The loopback fixture emits synthetic AD
diagnostic subcodes solely for safe reason classification.

Shared native tests retain real verified-TLS three-DC wire Bind/Search and
failed rebind, all electorate sizes, unique DC/alias voting, first validated
positive timing, minority/majority/definitive negatives, operational failures,
ten-second default wire budget independent of Search limits, late-verdict
fences, global/account/caller rate bounds and loser cleanup credit retention.
The shipped one-DC race fixture does not claim a shipped multi-DC or live AD
lockout experiment.

Three targeted native race/shuffle repeats and the complete Go 1.26.9
`make check` resource/build/short/vet/repeated-race/shuffle suite passed.
Evidence logs are `l06-targeted.log` and `l06-check.log`. No live user password,
lockout, disabled-account mutation or password racing was performed; those
qualification scopes and the native matrix remain outstanding.

### L07 credential-cache executable evidence

Actual shipped-daemon regressions opt into password caching with its required
acknowledgment. A protected live Bind seeds one record; a subsequent fresh
same-identity cached Bind submits no password and claims no user session.
Same-identity cached query replay needs no upgrade. A query miss performs
exactly one bounded protected user-only password/session upgrade and returns
only user-visible results. An explicit locked-account rejection on upgrade
invalidates the record, returns its verdict and makes zero machine/upstream
query attempts.

Wrong passwords cannot become cached success, and failed rebind removes that
connection's authority. Configured short freshness expiry forces a live Bind
despite an intervening hit. Restart with the same private state directory
restores neither credential nor query records and requires a new protected live
Bind. State files contain no fixture password plaintext, and SIGHUP disable
publishes a new credential owner with zero records.

Shared controlled-clock suites retain exact default 60s freshness, 1h absolute
acceptance, 8h verifier retention and 5min recoverable-password expiry. They
check non-sliding ages, best-effort byte/key erasure, independently random
identity-bound HMAC keys, constant-time matching, exact record byte thresholds,
no retained-verifier authentication after acceptance expiry, verifier-only
rebind requirements and no machine-rights upgrade. Admission, trust/protocol
vetoes, definitive account rejection and observed/reload/flush invalidation
remain enforced.

Three targeted native executable race/shuffle repeats and the complete pinned
Go 1.26.9 `make check` resource/build/short/vet/repeated-race/shuffle suite
passed. Full gate results are retained in `l07-check.log`; targeted results in
`l07-targeted.log`.
Live AD outage/stale-password/lockout qualification and the full native matrix
remain outstanding. No live user password was submitted.

### L08 join naming and terminal-input evidence

The shared join library and actual controller command use the same
1-15-character ASCII account-base validator. Default selection uses the first
physical hostname label; explicit bases refuse DNS labels, `$`, unsupported
characters and overlong input. Hostname lookup/syntax failures are explicit.
The actual FQDN and short/FQDN host SPNs remain independent of an account
override. Machine account/principal case and the appended `$` are consistent.

Command tests cover the exact alternative-name prompt, 15/16 boundaries,
invalid/empty reprompts, cancellation, EOF, non-terminal refusal and ordered
first-valid shortening rules. Rule inputs are bounded to 64 KiB and reject
malformed, unreadable, symlinked and non-regular files, including nonblocking
FIFO refusal. Native Linux PTY tests verify password echo suppression,
whitespace-byte preservation, restoration, no input read-ahead and cancellation
within 250 ms. Actual compiled-controller tests verify actionable pre-secret
noninteractive refusal without invoking join.

L08 targeted tests passed three pinned race/shuffle repeats. The full validation
first exposed a prior cache-test descriptor-baseline race: TCP Dial can finish
before the daemon accepts the connection. The baseline now follows a completed
warm request, and every bounded eviction cycle is checked without relaxing the
descriptor threshold. Five targeted race-enabled repeats passed.
The final complete pinned Go 1.26.9 resource/build/short/vet/repeated-race/shuffle
`make check` gate passed.
Evidence is retained in `l08-targeted.log`, `l08-cache-measurement.log` and
`l08-check-final.log`; the earlier failing run remains in `l08-check.log`.
Linux arm64 and Windows amd64 controller cross-builds passed; these do not
establish native qualification. No live join/reset/SPN mutation was performed.
L09-L12 ownership, durable handoff, verified publication, recovery and live/native
release gates remain outstanding.

### L09 join operations and identity evidence

The real controller maps the preserved join flags to the shared operation.
Administrative Bind uses the bounded shared verified-TLS transport, with
password-byte preservation and no TLS-to-sealing fallback. Endpoint parsing
rejects embedded credentials, unsupported schemes/ports, queries and DN paths.
Protected domain metadata must match the requested naming context and prove a
unique writable NTDS controller; RODC/unknown/ambiguous metadata is refused.

Computer lookup is bounded to two results/five seconds and uses the shared
AD domain-scope control. Same-name non-computers, duplicates, referrals and
missing/invalid SID/GUID/workstation identity fail before mutation. New objects
require their operation marker on readback. Owned rejoin authenticates current
machine keys in an operation-owned protected session and compares actual
SID/GUID/DN/DNS identity before resetting. GUID-addressed writes prevent
same-DN replacement adoption. Foreign SPNs are refused; only missing host SPNs
are added, preserving unrelated values and workstation flags.

Every machine/service alias uses one AD physical-host AES salt, with actual
positive 32-bit KVNO readback. Tests include KVNO 263 and reject missing,
zero, negative, malformed and overflowing values. Unrelated keytab entries
remain intact. Candidate TGT and protected identity verification precede
active publication, and verification clients are destroyed after each attempt.
Private staged files preserve existing runtime ownership on publication.

Successful join publishes root-controlled non-secret identity metadata beside
the keytab. Normal Linux configuration/bootstrap/reload and SPN commands
consume its selected principal, reject explicit conflicts, and retain legacy
behavior only when metadata is absent. Protected machine-session construction
checks SID/GUID/account/DNS/KVNO against that binding and cannot use anonymous
authority. SPN changes prepare private keytab candidates before mutation,
refuse unrelated-key collisions and cross-realm/malformed names; listing is
scoped to keys belonging to the selected machine.

Three targeted pinned race/shuffle runs passed across the join, controller,
config, domain, LDAP client, keytab and file-security packages. Administrative
TLS/writable-metadata wire tests also passed three race/shuffle repeats.
Native root tests passed root-controlled metadata parsing, normal-config
handoff/conflict/refusal and private runtime-owner preservation. Evidence is
retained in `l09-targeted-final.log`, `l09-admin-flags.log`,
`l09-native-artifact-owner.log` `l09-native-metadata.log` and `l09-native-config.log`.
An initial unrelated 1 ms shutdown-test timing failure was retained in
`l09-targeted-first.log`; the same-seed repeated run passed without removing or
relaxing tests.

Authorized existing-keytab TLS ownership qualification passed on native Debian
13.7 amd64, using the discovered AD controller and actual machine-account
SID/GUID/FQDN. Evidence is in `l09-live-ownership-final.log`; the initial
discovery-prerequisite test failure is retained in `l09-live-ownership.log`.
This was strictly read-only: no account/password/SPN mutation occurred.
Linux arm64 controller and Windows amd64 daemon cross-builds passed, not
native qualification. Live new/owned join, reset, newly derived AD AES/TGT,
SPN mutation and the full native matrix remain unqualified pending secure
administrative input and completed L10 recovery safeguards.

Final re-evaluation added explicit missing-entry SPN ownership refusal.
The focused join race/shuffle suite passed three repeats, followed by the
complete pinned `make check` (resource integrity, builds, short tests, vet,
both fixed-seed repeated race suites and randomized race/shuffle count 3).
Evidence is in `l09-check-reviewed.log`; the preceding complete gate is in
`l09-check-final.log`. An earlier intentionally stopped review run in
`l09-check.log` is not passing evidence. No implementation findings remain
within L09's scope; L10 recovery/cancellation and outstanding live/native
qualification are not claimed complete.

### L10 recovery implementation and qualification boundary

The actual Linux join/SPN operation now preflights and exclusively locks every
destination, including a shared Kerberos configuration. Private durable
operation directories retain candidate AES keys before any account write,
original backups/hashes/owners, exact identity/DC and attempted/confirmed
stage history. No administrative or machine password is persisted. The
pre-readback staged keytab version is explicitly provisional, with journal
KVNO 0 and `kvno_confirmed: false`; actual positive KVNO is required for
verification/publication. Failure or cancellation after an attempted mutation
retains recoverable keys and exact paths without claiming rollback.

File data and directory entries are synced around atomic publication. Active
artifacts cannot overwrite outside-owner/content changes. A root-controlled
pending marker fences normal daemon config/bootstrap/reload and further
join/SPN commands, including legacy installations without identity metadata,
until verified multi-artifact publication is complete. Successful completion
removes/syncs that marker and disposes private candidate/backups; unused
pre-mutation artifacts are cleaned. SPN add/delete use the same durable
ownership and verify exact-object directory readback before local publication.

Join has a two-minute ceiling and honors shorter caller deadlines through
nonrecursive DNS, administrative TLS/Bind, bounded LDAP work, machine
verification and cancellable TGT retries. TGT verification reuses the shared
operation-owned Kerberos service pinned to the write DC rather than raw
uncancellable dependency networking. Administrative/SPN cancellation closes
and joins owned LDAP connections; the real controller uses its signal context
and the shared no-echo terminal reader for SPN credentials.

L10's administrative password-reset wire regression exposed an L09 integration
defect: the shared bounded proxy response shape rejected Add/Modify results.
The shared transport now has a verified-TLS administrative mode permitting
only these additional result shapes, retaining frame/depth/node/result limits
without widening proxy protocol/write authority. This tightly coupled repair
is part of L10, not a duplicate/amendment of L09.

Offline fault tests cover before/after password intent/reply, candidate
verification, every active write and confirmation, pending-marker cleanup,
unknown KVNO recovery, concurrency, outside-file conflict and cancellation.
Native root exercises the actual shared join operation through real verified
TLS administrative Add/Modify wire fixtures, with every mutation/publication
failure retained privately. Those fixtures substitute Kerberos/AD identity
verification and do **not** qualify live AD reset or new AES keys.
Bounded administrative Bind and real KDC-socket cancellation/drain tests,
normal config pending refusal and controller SPN-context tests are included.
Live AD mutation, actual default/overlong-host identity, native service/reboot
and the full platform matrix remain unqualified.

Final re-evaluation rejected group/world-writable direct destination parents,
including sticky directories; private directories beneath trusted sticky
ancestors remain supported. Focused join race/shuffle count 3 and the complete
pinned `make check` passed after this refinement. Native-root complete-workflow
fault tests also passed three race/shuffle repeats after the refinement.
Retained non-secret evidence: `l10-parent-final.log`, `l10-check-final.log`,
`l10-native-reviewed.log`, `l10-native-config.log` and
`l10-targeted-reviewed.log`. Read-only real-AD ownership passed using the
updated nonrecursive dialer (`l10-live-ownership.log`); no AD mutation was
performed. Linux arm64 controller and Windows amd64 daemon cross-builds passed,
not native certification. Initial failures in `l10-initial.log` and
`l10-targeted.log` are retained as investigation evidence, not passing gates.

### L11 executable identity integration and blocked live qualification

Native-root shipped-daemon restart testing exposed an L09 handoff gap: the
Linux immutable file source used credential-free offline parsing and therefore
discarded joined-account metadata before keytab selection. Runtime parsing now
reads the controlled binding/pending fence without network discovery, separately
from offline planning, and fingerprints the resolved binding. Startup/reload
cannot revert a selected account to the physical hostname. This tightly coupled
repair belongs to L11's end-to-end integration; earlier commits are unchanged.

The native-root actual-daemon test verifies selected metadata, protected
SID/GUID/account/DNS/KVNO checks, cache repeats across two restarts and
pending-publication startup refusal with real encrypted synthetic KDC/TLS
peers. Three race/shuffle repeats passed (`l11-native-passed.log`).
These peers are not AD and do not establish live default/overlong joins.
Initial handoff/fixture failures are retained in `l11-native-final.log` and
`l11-native-reviewed.log`, not passing evidence.

The opt-in read-only `TestLinuxLiveJoinedIdentityReadOnly` requires successful
actual join artifacts, shipped daemon/controller, approved direct user/group
fixtures and an explicit default/alternative mode. It omits an explicit
principal, checks actual SID/GUID/account, complete identical cache hits,
direct member/memberOf, physical-host SPN listing and two starts for both TLS
and machine-only sealing. It refuses a short-host account override as
overlong-host qualification. No mutation/service action is hidden in this test.

**At the L11 implementation commit, live qualification remained blocked:** secure local administrative input was still
missing for authorized join/reset/SPN operations; direct user/group fixtures
and a real overlong physical host/DNS scope are not yet provided. The current
production short-name host cannot substitute for the overlong-host gate.

Pinned Go 1.26.9 targeted three-run race/shuffle tests and the complete
`make check` passed after the integration repair (`l11-targeted.log`,
`l11-check.log`). The full gate includes resources, builds, short tests, vet,
both fixed-seed repeated race suites and randomized race/shuffle count 3.
No actual default/alternative join or new user/group live query was performed;
the opt-in live qualifier is compiled/tested for prerequisites, not certified
as a completed live run.

### L12 clean packaging and native file-access evidence

`make release-linux` now emits clean amd64/arm64 ZIPs with actual ELF/Go target,
command and linked-version checks; canonical binary-hash-bound SBOMs;
allowlisted bounded regular docs/example/hardened unit; reproducible ZIP
metadata, 0755 commands, 0644 public files, explicit manifest and checksums.
It reuses the shared Windows artifact/inventory/archive machinery without
changing Windows default target or credential-example restrictions. Linux's
only keytab example exception is its exact fixed deployment placeholder.
Checkout extras, links, credentials, extra staging entries, wrong command/
architecture/version and invalid policy examples are refused.

Re-evaluation found a deployment-layout conflict between runtime-owned 0700
credential directories and root-controlled adjacent identity ancestry. With
explicit user approval, optional absolute Linux-only
`kerberos.join_identity_file` supplies a separately controlled non-secret
anchor for a private service copy. Missing/unsafe/conflicting explicit anchors
fail closed, default adjacent metadata remains supported, SPN commands consume
the same binding, and runtime fingerprints include all ownership metadata.
Changed SID/GUID/DN/FQDN requires restart; same-account KVNO rotation remains
eligible for positively validated reload. No extra service capability or
weakened keytab/metadata permission is introduced.

Dedicated native-root tests execute the shipped daemon as UID/GID 65534,
with runtime-owned 0700 credentials/state and 0600 keys, root-controlled
external metadata/config/CA, no principal override and high-port listeners.
Protected synthetic AD/KDC readiness/identity reads pass across two starts;
missing explicit metadata fails closed. Three race/shuffle repeats passed
alongside L11's root restart/pending fence (`l12-native-identity.log`).
No account, production keytab, service or host policy was changed.

#### Redacted certification record and whole-spec release audit

| Evidence class | Result and boundary |
| --- | --- |
| Revision/toolchain | All L01-L12 implementation commits retained; actual default-identity qualification used production binaries from L12 `2eb1fad`, pinned Go 1.26.9 |
| Native host | Debian GNU/Linux 13.7 amd64 `labd1-al04`; foreground root/UID 65534 temporary instances only |
| Existing live AD | Separately approved default-name owned reset/published KVNO 2 on `eu.example.com` / `LABD1-AL04$`; fresh-key protected ownership, TLS/sealing machine/user/group cache reads and two starts per mode passed |
| AD/DC version | Not established by read-only qualification; remains required certification input |
| L01-L10 implementation | Committed, with full pinned offline gates and documented boundaries; actual owned default reset passed, but new-account/SPN mutation and live fault/cancellation gates remain unqualified |
| L11 implementation | Actual default-name reset, executable identity handoff, direct authorized user/group membership/cache reads, physical-host SPN listing and restarts passed; real overlong-host alternative remains blocked |
| L12 packaging/runtime ownership | Real amd64/arm64 artifact checks and native amd64 unprivileged protected foreground file-access tests; cross-builds are not native arm64 certification |
| Native arm64 glibc/systemd | Unavailable/unqualified |
| Native musl or non-systemd target | Unavailable/unqualified |
| Service/reboot/rollback/outage/soak | No scoped permission/infrastructure for actual service installation, reboot, outage or required resource soak; unqualified |
| Password/race/cache live fixtures | Direct read-only user `user01` / group `res_unix_it` authorized and passed; password Bind/locked/disabled/race/stale-password experiments remain unauthorized/unqualified |
| Join/reset/SPN live credentials | User performed the approved default reset once as `ot`, with password only in the local non-echoing prompt; new-account/SPN mutation not performed |
| Cleanup/secrets | Approved active keytab/adjacent identity published; staged Kerberos config only in private `/root` qualification directory; active Kerberos config/services/host policy unchanged by qualification commands; no password/keytab bytes retained in logs |

**The complete specification is not certified and release remains blocked.**
Offline completion claims do not satisfy any still-missing live/native gate.
Next qualification must retain exact commands/effective policy, actual
host/DC versions, runtime permissions, readiness, restart/reboot, resource
baselines/soak measurements and approved cleanup for each required target.

Final L12 re-evaluation also fingerprints controlled ownership metadata in the
legacy Linux file source, not just the shared optional runtime. Focused shared
package race/shuffle count 3 and the complete pinned `make check` passed
(`l12-reviewed-targeted.log`, `l12-check-final.log`). Fresh Linux artifacts built
successfully (`l12-release-reviewed.log`); actual production artifact target,
command, linked-version, SBOM, reproducibility and native version/config-plan
checks passed (`l12-production-amd64-final.log`,
`l12-production-arm64-final.log`). Windows production packaging and inventory
regressions passed (`l12-windows-package.log`,
`l12-windows-package-check.log`); Windows command/package cross-compilation
passed, not native certification.

Additional native-root race/shuffle count 3 tests prove metadata-only SID
replacement reports restart-required without publishing/discarding the current
generation, and runtime-owned/missing explicit metadata is refused
(`l12-native-identity-final.log`). Required actual AD/new-key joins,
long-host/user/group, services/reboot/soak and missing native targets remain
unqualified. An interactive local terminal has now been offered for `ot`;
this is an input prerequisite, not evidence that any command or mutation ran.

### Actual default-identity qualification follow-up

After the implementation commits, the operator separately approved publication
of the active `/etc/krb5.keytab` and adjacent root-controlled identity, without
changing `/etc/krb5.conf`, services or host policy. The operator executed once,
using only the local non-echoing password prompt:

```sh
sudo mkdir -m 0700 /root/adbind-live-l11-default &&
sudo /home/dev01/proj2/adbind/dist/linux-amd64/adctl join \
  --domain eu.example.com --user ot \
  --server ldap://labd1-sdc19.eu.example.com:389 \
  --keytab /etc/krb5.keytab \
  --krb5-conf /root/adbind-live-l11-default/krb5.conf
```

Published metadata and independent fresh-key protected AD readback confirmed
the default `LABD1-AL04$@EU.EXAMPLE.COM`, unchanged physical FQDN/SID/GUID,
and actual KVNO 2. The keytab is root:root 0600; adjacent non-secret identity
is root:root 0644; private staging directory is root:root 0700. No pending
join fence remains. This is an owned rejoin/reset, not new-account evidence.

On Debian 13.7 amd64, kernel `6.12.111+deb13-amd64`, the actual shipped daemon
then passed fresh-key TLS and isolated machine-sealing cache reads. Separately
authorized read-only fixtures `user01` and `res_unix_it` passed the actual L11
qualifier: no principal override, matching machine SID/GUID/account, direct
`member`/`memberOf`, complete identical cache repeats, physical-host SPN listing,
and two daemon starts for each protection mode. The selected read DC was
`labd2-pdc19.eu.example.com`. No user password Bind or directory membership
mutation was performed. Bounded explicit unavailable responses during topology
reconciliation were logged and retried; they were not recorded as successful
reads or cache evidence.

The first live fixture run exposed an explicitly empty optional CA setting.
The generator now omits absent `tls_ca_file`, preserving verified system trust;
schema regressions cover both system trust and an explicit custom CA. Production
schema rejection of empty CA settings remains unchanged. A subsequent full
suite exposed synthetic plans accidentally consuming the genuine production
identity. Pure planning assertions now use credential-free offline parsing;
the production-loader/routing fixtures use isolated synthetic keytab paths.
Exact default keytab/principal assertions and runtime metadata/fail-closed tests
remain. No installed credential, identity or production validation was changed
to make these tests pass.

Non-secret evidence remains in the session evidence directory: default
identity/permissions, `l11-live-default-ownership.log`,
`l11-live-default-daemon.log`, `l11-authorized-fixtures.log`,
`l11-live-default-joined-identity-reviewed.log`,
`linux-qualification-isolation.log` and the full pinned
`linux-qualification-check-reviewed.log`. Initial failing runs are retained
separately and are not passing qualification evidence.

This narrows the earlier historical qualification boundaries; it does not
qualify actual overlong-host input, new-account/SPN mutations, live user-password
policies, fault/cancellation/recovery, services/reboot/outage/soak or the missing
native platforms. The entire specification remains incomplete and uncertified.
