# Changelog

Notable application and AD SDK changes are recorded here. Application tags use
`vX.Y.Z`; the nested Go SDK module uses `ad/vX.Y.Z`. Versions below 1.0 remain
pre-v1; review migration notes when updating a minor version.

## Unreleased

## 0.23.97 - 2026-12-25

Tags: `v0.23.97` (application), `pki/v0.2.18` (PKI module; AD SDK remains `ad/v0.65.34`).

CLI development defaults advance to `v0.23.97+dev`; release builds inject `v0.23.97`.

- **Identity query, SSSD responder & PKI spec-conformity hardening (`pkg/identityquery`, `pkg/sssdquery`, `pki`)**:
  - `pkg/identityquery`: Guarded zero-value `&Enumeration{}` (`e.owner == nil`)
    in `Enumeration.page` and zero-value `&Service{}` (`len(s.scopes) == 0`) in
    `execute`; added per-record `ctx.Err()` checks in `encodeEnumerationRecords`;
    precomputed immutable `Service.allScopes` for zero-allocation `parseName`
    and `all()` lookups; removed redundant `strings.Clone` and `strings.Contains`
    scans; rejected all `unicode.IsControl` runes across domain/alias/account
    names; and named MS-SAMR `SID_NAME_USE` constants in `NativeSIDNameType`.
  - `pkg/sssdquery`: Extracted shared preallocated `encodeRecordPage`,
    preallocated `membershipResponse` and `databaseLookupReply` buffers,
    guarded nil user/group entries in `appendUser`/`appendGroup`, and enforced
    consistent `called` + `ctx.Err()` borrow checks across `handleLookup` and
    `databaseLookup`.
  - `pki`: Closed the MS-WCCE §3.2.1.4.2.1.4.1 `SAN=` ESC6 bypass in
    `hasRequestAttributeSAN`; enforced RFC 2986 §4.1 (PKCS#10 v1), RFC 2985
    §5.4.2 (single-valued `extensionRequest`), RFC 5280 §4.2 (no duplicate CSR
    extension OIDs), RFC 5280 §4.2.1.6 (strict printable IA5 raw SAN `dNSName`
    bytes), dual-CN RDN rejection, and RFC 7468 §7 PEM CSR block validation;
    added `ValidatorConfig.AllowedRequesterDomains` and MS-CSRA §3.1.4.1.1
    `ResubmitRequest` disposition checks; split concrete validator adapters into
    `validator_adapters.go` with `singleflight` RootDSE coalescing and custom
    `Resolver` CNAME support (`ResolveCNAMEChainWithResolver`); guarded nil RPC
    responses and truncated DCOM `pResults` across WCCE/CSRA/ICPR/OCSPA; and
    fixed `math.MinInt64` and `time.Duration` overflow edge cases in
    `DecodeADInterval` and `FormatCompactDuration`.

## 0.23.96 - 2026-12-25

Tags: `v0.23.96` (application; AD SDK remains `ad/v0.65.34`, PKI module remains `pki/v0.2.17`).

CLI development defaults advance to `v0.23.96+dev`; release builds inject `v0.23.96`.

- **Domain proxy & SSSD InfoPipe/NSS responder hardening (`pkg/domain`, `pkg/sssdifp`, `pkg/sssdquery`)**:
  - `pkg/domain`: Added pre-flight `ctx.Err()` check before router admission
    and direct `if machine` dispatch (eliminating closure indirection) in
    `ProxyReadSession.search`; guarded zero-value `Domain` (`domainState == nil`)
    and nil `router` / `client` / `ProxyBindSelectionError` receivers across
    `proxy_read.go` and `proxy_credentials.go`; switched
    `ProxyReadCacheGeneration` and `ProxyCredentialGeneration` to stream
    directly into `sha256.New()` via `io.WriteString` and stack buffers; and
    preallocated `sessions` with a `limit <= 0` guard in `borrowReadSessions`.
  - `pkg/sssdifp`: Replaced per-character `hex.EncodeToString` /
    `hex.DecodeString` allocations in `escape` and `unescape` with direct
    nibble encoding/decoding and pre-sized builders (removing `encoding/hex`);
    replaced `1<<32-1` with `math.MaxUint32`; promoted read-only property lists
    for `fieldsFor`; guarded nil `boundedConn` and negative auth read counts in
    `transport.go`; and added pre-flight `ctx.Err()` plus deferred `recover()`
    on the `rejectLoop` goroutine in `Start`.
  - `pkg/sssdquery`: Guarded empty `accounts` in `certificateResponseAccounts`
    against index-out-of-range panics; added `called` borrow-execution and
    post-borrow `ctx.Err()` checks to `enumerate` and `netgroup`; preallocated
    the enumeration reply buffer in `enumerate` and the 6-word subID buffer in
    `subID`; validated `body[:end]` before `string(...)` in `parseTerminated`;
    replaced `make([]byte, 6)` with a stack array in `parseServiceSelector`;
    replaced `new(encoder)` with stack `encoder` in `subID` and `certificate`;
    and promoted named wire-length constants in `databases.go`.

## 0.23.95 - 2026-12-25

Tags: `v0.23.95` (application), `ad/v0.65.34` (AD SDK; PKI module remains `pki/v0.2.17`).

CLI development defaults advance to `v0.23.95+dev`; release builds inject `v0.23.95`.

- **StartTLS, host-trust, domain proxy, automount & join hardening (`ad/internal/ldaptransport`, `pkg/ldaptransport`, `pkg/domain`, `pkg/automount`, `pkg/join`)**:
  - `ad/internal/ldaptransport` & `pkg/ldaptransport`: Replaced dynamic
    `ber.NewSequence` allocation in `negotiateStartTLS` with a precomputed
    31-byte `startTLSRequestBER` wire frame (removing the `asn1-ber` import
    from `starttls.go`); enforced `length > limit` uniformly for short-form
    BER lengths in `elementLengthLimit`; guarded nil `conn` / `reader` /
    invalid limits in `negotiateStartTLS` and `readLDAPEnvelope`; skipped
    dangling symlinks in default (non-explicit) Unix CA directories with an
    optional diagnostic warning while keeping `SSL_CERT_DIR` strict; removed
    unused `ldapEnvelopeNoCtrl` and the 1-line `standardLDAPResultReason`
    wrapper; promoted `maxSerializedCertBytes` / `maxMachineStoreSnapshotBytes`
    in `trust_windows.go`; and reused a shared `defaultTransportDialer` when
    `LoopGuard == nil` in `pkg/ldaptransport`.
  - `pkg/domain`: Added `recover()` panic isolation to concurrent
    `probeProxyBindCandidate` workers and the background DN-verification
    ticker (`runDNIndexVerificationBatchSafe`); guarded nil receivers and nil
    contexts across `ProxyUserSession`, `ProxyBindCandidate`,
    `ProxyReadSession`, `MachineReadSession`, `ProxyReadCacheGeneration`,
    `ResolveProxyBindIdentity`, `ProxyBindCandidates`, and
    `QueryDirectoryCheckpoint`; rewrote `ProxyReadCacheGeneration` to stream
    directly into `sha256.New()` using stack `uint64` buffers; replaced
    `strings.Split` with zero-allocation `strings.Cut` and rejected all
    control characters (`unicode.IsControl`) in `proxyIdentityQuery`; removed
    the 1-line `isRetryableLDAPError` wrapper; and promoted named constants
    for timeouts, limits, SID/GUID bounds, and LDAP filters/attributes.
  - `pkg/automount` & `pkg/join`: Checked and returned `digest` errors in
    `Publisher.verifyInspectionState`; guarded nil/canceled contexts and nil
    inputs across `CheckRuntimeAuthority`, `openInspectionPublisher`,
    `livePlanPaths`, `runJoinOperation`, `operationDirectory.{Add,Modify}`,
    and `closeDirectoryOnExit`; eliminated the `[]byte(ref)` copy in
    `resolveReference`; and promoted named path, manifest, and recovery
    constants.

## 0.23.94 - 2026-12-25

Tags: `v0.23.94` (application), `ad/v0.65.33` (AD SDK; PKI module remains `pki/v0.2.17`).

CLI development defaults advance to `v0.23.94+dev`; release builds inject `v0.23.94`.

- **Zero-allocation BER/LDAP framing, sealed-write reuse & transport hardening (`ad/internal/berwire`, `ad/internal/ldaptransport`, `ad/internal/ldapread`, `ad/ldap`)**:
  - `ad/internal/berwire`: Replaced the heap-growing `[][]byte` depth stack in
    `BoundedWithLimit` with a stack-allocated `[maxBERDepth][]byte` array and
    promoted named BER bitmask constants (`berTagNumberMask`,
    `berConstructedBit`).
  - `ad/internal/ldaptransport`: Replaced `ber.DecodePacketErr` in
    `boundedResponseShape` with zero-allocation raw-BER validation and
    package-level error sentinels (eliminating the duplicate `*ber.Packet` tree
    allocation on every LDAP search response frame), moved `*ber.Packet`
    helpers into `mutation.go`, and added race-free `boundedLDAPConn.Close()`
    plus drained-frame nil release (`c.frame = nil` / `c.pending = nil`) so
    idle pooled sessions never pin multi-MiB frames; replaced per-frame BER
    header heap slices in `readLDAPEnvelope` with a 6-byte stack array; reused
    a mutex-serialized `writeBuf` in `sealedConn.Write` (clearing tokens and
    buffers across `negotiateSealedBind`, `Write`, and `Close`); pre-built
    immutable `Trust.tlsRoots` once per snapshot and guarded nil/zero-value
    `Trust`, control/space characters in `TLSConfig(host)`, nil `WithOptions`
    contexts, `(nil, nil)` dialer returns, nil socket wrappers, nil
    `MutationTracker` receivers, and negative frame/node limits; unified SPN
    validation into `validateLDAPSPN` (fixing `index <= 0`), enforced RFC 4511
    §4.8 `TagSequence`/application tag checks in `MutationTracker.write`,
    shared `defaultNetDialer`, removed thin `dial`/`dialProxy` wrappers, and
    promoted named protocol constants.
  - `ad/internal/ldapread` & `ad/ldap`: Combined profile byte and value
    counting into single-pass `entryBytesAndValues`, guarded nil `ctx`/`conn`
    in `searchBounded`, rejected stray `ModifyDN` fields on `Add`/`Modify`/
    `Delete` mutations, guarded nil `client.mutation`/`client.session` in
    `executeMutation`, and avoided unnecessary `strings.ToLower` allocations in
    `prepareAdd`.

## 0.23.93 - 2026-12-24

Tags: `v0.23.93` (application), `ad/v0.65.32` (AD SDK; PKI module remains `pki/v0.2.17`).

CLI development defaults advance to `v0.23.93+dev`; release builds inject `v0.23.93`.

- **Core LDAP, AD client, directory graph & winbind server hardening (`ad/ldap`, `ad/adclient`, `ad/directory`, `pkg/server`)**:
  - `ad/ldap`: Added borrowed-slice `Entry.rawSingleValue` so `Text`, `Texts`,
    `Int64`, `Uint32`, `GUID`, and `SID` skip transient `[]byte`/`[][]byte`
    clones while `Bytes` and `AllBytes` still return caller-owned copies;
    replaced `strings.ToLower` in `SplitAttributeOption` with `EqualFold`
    prefix matching and inlined `splitAttrOption`; added `DN.CanonicalString`
    (used by `DN.SplitDomainTail` and `WalkMemberOf`) and guarded nil `*DN` in
    `DN.String` / `DN.RDNs` plus nil `*Client` receivers across `Search`,
    `Close`, `Mutate`, and `ReadProfile`; split `prepareMutationWithMode` so
    `MutationRequest.Snapshot` validates without allocating discarded wire
    requests; removed the duplicate pre-`begin` timeout wrapper in `Mutate`;
    and promoted named BER and mutation-limit constants.
  - `ad/adclient`: Isolated panics in `FanOut` workers (preserving per-endpoint
    unlock) and `WaitForReplication` probes (`safeReplicationProbe`); wrapped
    interactive password acquisition in `runPasswordAttempt` with immediate
    `defer clear(secret)` and panic-safe `safePasswordPrompt`; switched
    `ControllerPin.connectionID` to lock-free `atomic.Uint64` with
    `CompareAndSwap` enforcement; added a zero-allocation fast path in
    `RaceClient.reconcile` when no sessions are allocated; guarded nil
    receivers across `Client`, `RaceClient`, `SearchView`, `ControllerPin`,
    `EndpointLocker`, and `Session`; capped `FanOut` workers at
    `maxFanOutWorkers` (`64`), re-checked `ctx.Err()` on `LockContext`
    acquisition, switched `canonicalEndpointKey` to `net.JoinHostPort`, removed
    the duplicate pre-`begin` timeout in `Mutate`, replaced
    `nilOperationContext()` with `errNilOperationContext`, and promoted
    `protectionTLS` / `protectionGSSSeal` constants.
  - `ad/directory`: Guarded typed-nil `Querier` inputs in `WalkMemberOf` via
    `isNilInterface`, memoized parsed DNs per walk using `DN.CanonicalString`,
    and compacted the BFS queue in `walkState.run`.
  - `pkg/server`: Added nil `conn` validation and panic recovery to
    `Server.QueryAdapter().Serve`.

## 0.23.92 - 2026-12-24

Tags: `v0.23.92` (application), `ad/v0.65.31` (AD SDK; PKI module remains `pki/v0.2.17`).

CLI development defaults advance to `v0.23.92+dev`; release builds inject `v0.23.92`.

- **GPO & SMB2/3 SYSVOL hardening, session pooling, multi-DC failover & CI gate sync (`ad/gpo/smb`, `ad/gpo`, `ad/kerberos`, `internal/qualitygate`, `pkg/domain`)**:
  - `ad/gpo/smb`: Enforced `smb300Dialect` (`0x0300`) when `RequireEncryption`
    is enabled to reject silent SMB 2.x plaintext downgrades; passed explicit
    `\\<host>\<share>` UNC paths to `Mount` for Windows
    `SmbServerNameHardeningLevel` compatibility; added a `15s` default SMB
    handshake budget, `conn.SetDeadline` bounds during teardown, post-mount
    socket deadline reset, and immediate socket close when in-flight drain
    times out; drained active operations across `Store.Close` without escaping
    bound method closures (`beginShareOp`/`endShareOp`); validated `Host`,
    `Share`, `SPN`, and SMB paths (rejecting control characters, non-IPv6
    `:port` suffixes, and NTFS/SMB wildcards `*?<>"|` with a zero-allocation
    canonical backslash fast path); rejected directories and floored
    `bytes.Buffer.Grow` at `bytes.MinRead` in `Store.ReadFile`; bounded
    non-progress `"."`/`".."` batches in `Store.ReadDirLimit`; attempted
    `WriteFile` before `MkdirAll` on `fs.ErrNotExist` to save 2 SMB2 `Stat`
    round-trips on existing directories; added reference-counted idle-expiring
    SYSVOL session pooling, `Client.Close()`, multi-DC candidate failover with
    stale `resolvedHost` eviction + RootDSE refresh, heap pointer handoffs for
    376 B `SYSVOLDetails` and in-place 568 B `Policy` writes, and cached-path
    `ctx.Err()` / unconfigured-topology guards.
  - `ad/gpo`: Guarded nil `FileInfo` and directories, added `fs.ValidPath`
    normalization, and preallocated `bytes.Buffer` in `fsFileStore.ReadFile`;
    switched GPP XML structural pre-scanning from `Token()` to `RawToken()`;
    eliminated full-string `strings.ToLower` allocations in `ParseGPLink` and
    `scopeFromRelativePath`; removed `detailsField` and its 6 selector
    closures; promoted read-only `gpoLDAPAttributes` and pre-flight `ctx.Err()`
    checks across `ldap.go`; and validated `gpoDN` up front in
    `UnlinkFromContainer`.
  - `ad/kerberos`: Guarded nil and zero-value `Credentials` / `SPNEGOContext`
    receivers and uninitialized `*krbclient.Client` inputs across `Acquire`,
    `Close`, `begin`, and `NewSPNEGOContextFromClient`.
  - `internal/qualitygate` & `pkg/domain`: Synced the approved `.golangci.yml`
    blocking-policy fixture (`53` analyzers, `gocognit: 20`) and stripped
    monotonic clock readings in `TestCompleteEnumeration/attribute-expiry` to
    prevent Windows wall-clock comparison flakes.

## 0.23.91 - 2026-12-24

Tags: `v0.23.91` (application), `ad/v0.65.30` (AD SDK; PKI module remains `pki/v0.2.17`).

CLI development defaults advance to `v0.23.91+dev`; release builds inject `v0.23.91`.

- **DNS wire hardening, zero-alloc name/frame handling & CI linter expansion (`ad/internal/dnswire`, `.golangci.yml`, `Makefile`, `ad/...`, `pkg/...`, `internal/...`)**:
  - `ad/internal/dnswire`: Recovered dialer/hook panics in `ExchangeWithPeer`;
    guarded nil `*dnsmessage.Message`, nil `query` callbacks, `(nil, nil)`
    callback returns, typed-nil `SOAResource`/`CNAMEResource` bodies, and nil
    `ctx`/`AttemptCounts` across `Answers`, `WalkAliases`, `AnswerTTL`, and
    context/observation helpers; added pre-flight and pre-TCP-fallback context
    checks plus a `defaultExchangeTimeout` (`5s`) socket deadline fallback;
    packed single-question frames with an inline 2-byte TCP header reservation
    via `packQuestionFrame` (`dnsmessage.NewBuilder`) and reused a shared
    `defaultDialer`; replaced `.String()` / `strings.ToLower` / `"."+zone`
    allocations with inline `dnsmessage.Name` byte-slice comparisons; and
    shared exported `Max*` limit constants with `topology`.
  - `.golangci.yml` & `Makefile`: Raised `gocognit.min-complexity` to `20`
    (keeping `nestif: 4`); enabled 16 additional blocking linters (`asasalint`,
    `fatcontext`, `makezero`, `nosprintfhostport`, `reassign`, `wastedassign`,
    `intrange`, `mirror`, `perfsprint`, `usestdlibvars`, `exptostd`,
    `sloglint`, `loggercheck`, `asciicheck`, `bidichk`, and
    `gocheckcompilerdirectives`) plus `gocritic` performance checks
    (`rangeValCopy` at `256` bytes, `appendCombine`, `equalFold`, `indexAlloc`,
    `preferStringWriter`, `preferWriteByte`, `sliceClear`); wired `pki-format`
    into `make format`; and added `pki` `govulncheck` coverage to `make security`.
  - Repository-wide lint fixes: Eliminated ≥256-byte per-iteration struct
    copies across DNS, GPO, query-endpoint, WINS, and cache loops; switched
    `ldap://` endpoint formatting to `net.JoinHostPort` in `pkg/dcrouter`,
    `pkg/domain`, and `pkg/ldapclient`; preallocated slices without leading
    zero elements in `ad/gpo`, `internal/ldaptest`, and `internal/stracedecode`;
    replaced allocating byte/string conversions and loop SDDL concatenation;
    and documented dynamic BFS queue and store-key canonicalization invariants.

## 0.23.90 - 2026-12-23

Tags: `v0.23.90` (application), `ad/v0.65.29` (AD SDK; PKI module remains `pki/v0.2.17`).

CLI development defaults advance to `v0.23.90+dev`; release builds inject `v0.23.90`.

- **LDAP proxy, LDAP client, DNS wire & shared-work hardening (`pkg/ldapproxy`, `pkg/ldapclient`, `ad/internal/dnswire`, `ad/internal/flight`)**:
  - `pkg/ldapproxy`: Recovered panics in bind candidate goroutines
    (`safeAttemptBind`), `readSession.Close()` (`closeReadSessionSafe`),
    `time.AfterFunc` page expiration (`expirePage`), and direct
    `Server.ServeConnection` calls; ordered `defer clear(password)` ahead of
    `release()` and `close(done)` in `finishBindRace`; guarded nil `raw`/`work`
    and nil `*Backend` receivers; eliminated BER header slice allocations in
    `readFrame` and transient cache/flight key allocations in `exactCacheKey`
    and `cachedRead`; and replaced magic LDAP result/BER tag literals with
    named constants.
  - `ad/internal/dnswire`: Pooled 64 KiB UDP receive buffers via `udpRecvPool`
    (zeroed on return and cloned to right-sized slices) and guarded negative
    `Read` counts in `exchangeUDP`; recovered attempt panics in `Race` via
    `safeRaceAttempt`, fast-returned on empty targets, bounded `jobs`/`results`
    channels to `min(len(targets), concurrent)`, and validated non-nil
    callbacks; guarded negative `limit` and nil `Budget`/`TTLHints`/`ctx`
    across `Budget`, `ContextError`, `ExchangeWithPeer`, `QueryPolicy`, and
    control helpers; and replaced allocating domain-suffix checks with
    zero-allocation `matchesDomainFold`.
  - `ad/internal/flight`: Evicted completed work from `group.pending[key]`
    atomically with closing `current.done` so post-completion arrivals never
    latch onto finished or timed-out calls, and guarded nil `Group`, `ctx`, and
    callback inputs across `Snapshot`, `Do`, and `Close`.
  - `pkg/ldapclient`: Guarded `s.connection != nil` in
    `ProxyUserSession.Close`, guarded `ctx == nil` in
    `ADClient.machineReadContext`, and promoted `maxMachineReadBytes`.

## 0.23.89 - 2026-12-23

Tags: `v0.23.89` (application), `ad/v0.65.28` (AD SDK), `pki/v0.2.17` (PKI module).

CLI development defaults advance to `v0.23.89+dev`; release builds inject `v0.23.89`.

- **Kerberos wire transport, Netlogon CLDAP, DC router & PKI hardening (`ad/internal/kdc`, `ad/discovery/netlogon`, `internal/kdcforward`, `internal/dcroute`, `pkg/dcrouter`, `pki`)**:
  - `ad/internal/kdc` and `internal/kdcforward`: Added `*net.TCPConn` vectored
    writes (`net.Buffers`) in `WriteFrame`; guarded nil dialed connections,
    negative/out-of-bounds UDP reads, 0-byte UDP datagrams, unsupported
    transport names, and oversized UDP/TCP payloads; skipped doomed UDP
    attempts in `auto` mode when `len(payload) > 65535`; checked outer DER/BER
    `[APPLICATION n]` tags (`0x6a`/`0x6c`/`0x7e`) before `gokrb5` unmarshaling
    and heap-allocated `*messages.KRBError` at most once per exchange; added
    channel-/goroutine-free single-candidate fast paths, bounded race channels,
    and verified KKDCP `TargetDomain` against the inner Kerberos request realm.
  - `internal/dcroute` and `pkg/dcrouter`: Added `o.mu.RLock()` read-hit fast
    path in `Owner.GetDomainRouter`, zero-allocation longest-suffix domain
    resolution in `Owner.routerForDNSQuery`, and read-locked `netip.Addr` host
    resolution in `Router.HostForRoleAddr` on the per-DNS-packet hot path;
    isolated panics in synchronous `onDcRemove`, `OnTopology`, and `OnHealth`
    callbacks via `Router.safeCall`; added nil/zero-value `Router` guards;
    bounded concurrent DNS capability probes via lifecycle-managed
    `Router.RunAsync` workers; and deduplicated `RoleName`.
  - `ad/discovery/netlogon`: Guarded nil context, nil dialed `net.Conn`, and
    invalid `Read` lengths; pooled 4 KiB UDP receive buffers (`cldapRecvPool`)
    with zero-on-return cleanup; precomputed `cldapSearchRequestDER` with
    minimal two's-complement BER integer encoding; replaced 9 per-reply
    `map[int]bool` allocations with stack-allocated `offsetSet` bitsets; and
    passed explicit endpoint IPs directly in `NewProbe`.
  - `pki`: Switched `CSRASession.listColumnsCached` to `singleflight.DoChan`
    with a detached session-bounded context, panic recovery, per-waiter context
    cancellation, and `slices.Clone` isolation; added nil `submit` validation
    and panic-safe `defer` wiping of `keyPEM` in `EnrollWithFallback`; and
    reused a shared `discardLogger`.

## 0.23.88 - 2026-12-23

Tags: `v0.23.88` (application), `ad/v0.65.27` (AD SDK; PKI module remains `pki/v0.2.16`).

CLI development defaults advance to `v0.23.88+dev`; release builds inject `v0.23.88`.

- **AD SDK internal & race/flood hardening (`ad/internal/{conn,dnscache,dnsclient,kdc,ldapread,ldaptransport,route}`, `ad/readrace`, `ad/multidc`)**:
  - `ad/internal/kdc`: Recovered panics and deferred admitted attempt
    completion in `candidateRace.attempt` (without completing denied attempts),
    pooled 64 KiB UDP receive buffers via `udpRecvPool` (zeroed on return and
    cloned to right-sized slices), added nil guards to `ReadFrame`,
    `WriteFrame`, `forwardPeer`, `Race`, and `ProxyRoundTrip`, fast-failed
    empty candidate slices, and separated empty-payload vs oversized-frame
    errors in `WriteFrame`.
  - `ad/internal/dnsclient` and `ad/internal/dnscache`: Evicted corrupted or
    invalid entries in `Cache.GetWithExpiry`, single-sampled `cache.now()` for
    consistent timestamps, guarded nil `Cache`/`message`/`valid`/receiver/ctx
    inputs across `dnsclient.Cache`, `dnscache.Receipt`, `Dependencies`, and
    `Transaction`.
  - `ad/internal/conn`, `ad/internal/route`, `ad/internal/ldaptransport`, and
    `ad/internal/ldapread`: Added nil guards to `CloseOnCancel`, `Router`
    methods, `dialBounded`, and `Paging`, and single-sampled `r.nowLocked()` in
    `Router.BeginAttempt`.
  - `ad/readrace` and `ad/multidc`: Prevented `collect` from passing `nil` to
    `retryable` when a winning result arrives simultaneously with context
    expiry, recovered panics per `discardValue` call so remaining losers still
    drain, and guarded `ctx == nil || target == nil` in `multidc.Flood`.

## 0.23.87 - 2026-12-23

Tags: `v0.23.87` (application), `ad/v0.65.26` (AD SDK; PKI module remains `pki/v0.2.16`).

CLI development defaults advance to `v0.23.87+dev`; release builds inject `v0.23.87`.

- **Hot-path channel allocation removal & runtime hardening (`ad/adclient`, `ad/discovery/addns`, `ad/kerberos`, `ad/ldap`, `pkg/reconfigure`, `pkg/sidmapper`, `pkg/servicelog`, `pkg/windowsservice`)**:
  - `ad/adclient`, `ad/discovery/addns`, `ad/kerberos`, `ad/ldap`,
    `pkg/reconfigure`: Guarded `changed` channel rotation by `closed` so
    steady-state LDAP, discovery, Kerberos, and reconfigure operations incur
    zero per-operation `chan struct{}` heap allocations while preserving
    `Close()` drain wakeups.
  - `pkg/sidmapper`: Escaped `class` and `attribute` with `ldap.EscapeFilter`
    in `byID`, `ValidateSID`, and `fromSID`, and eliminated the duplicate
    third LDAP search in `fromSID` via shared `validateReverseID`.
  - `pkg/windowsservice`: Recovered panics in `drainLateStart`,
    `shutdownEngine` (via `closeEngineSafe`), and `ProxyEngine.Close`; added
    non-blocking close fast paths and zero-value guards on `ProxyEngine.Close`
    and `ProxyEngine.Snapshot`; extracted phase constants and
    `maxProxyEngineDomains`.
  - `pkg/servicelog`: Formatted `maxGrepPatternBytes` in `compile` instead of
    hardcoding `4096`.

## 0.23.86 - 2026-12-22

Tags: `v0.23.86` (application; AD SDK remains `ad/v0.65.25`, PKI module remains `pki/v0.2.16`).

CLI development defaults advance to `v0.23.86+dev`; release builds inject `v0.23.86`.

- **Internal runtime hardening (`internal/kdcforward`, `internal/shutdown`, `internal/adpkivalidator`)**:
  - `internal/kdcforward`: Deferred a completion guard in `Options.attempt` so
    admitted router attempt slots never leak if `forward` or `Classify` panics;
    added nil/typed-nil guards in `ReadFrame` and `WriteFrame` and separated
    empty-payload vs oversized-frame errors in `WriteFrame`.
  - `internal/shutdown`: Guarded zero-value `Drain` (`d.done == nil`) in `Wait`
    and recovered `stop()` panics via `runStopSafe` so `d.done` always closes
    without deadlocking waiters.
  - `internal/adpkivalidator`: Guarded `d.open == nil` in `Daemon.RunOnce` and
    `Daemon.Run`, guarded `stopWatch != nil`, and closed sessions with a bounded
    `context.WithoutCancel(ctx)` timeout via `closeValidatorSession` so graceful
    teardown runs even after lifecycle cancellation.

## 0.23.85 - 2026-12-22

Tags: `v0.23.85` (application), `ad/v0.65.25` (AD SDK), `pki/v0.2.16` (PKI module).

CLI development defaults advance to `v0.23.85+dev`; release builds inject `v0.23.85`.

- **PKI validator hardening & Windows CI flake fix (`pki`, `ad/adclient`)**:
  - `pki`: Made `decodeComputerSPNEntry` fail closed (`Enabled: false` unless
    `userAccountControl` is present, parses cleanly, and lacks
    `UACAccountDisable`); enforced `maxCSRFileBytes` (256 KiB) in both
    `ValidatePendingRequest` and `decodeRawRequestDER`; used
    `evaluateRequestSafe` for single-item batches and guarded `item.evaluated`
    before applying approvals; added nil/context guards in `ProcessOnce` and
    `DefaultDNSVerifier.VerifyHostDNS`; released `ADComputerDirectory.mu`
    across `ReadRootDSE` network I/O; switched `cycleCache.dns` to a comparable
    `dnsCacheKey` struct.
  - `ad/adclient`: Hardened `listenSyntheticTCPOnlyKDC` to alternate UDP-first
    and TCP-first while holding failed sockets open across the burst so
    Windows's ephemeral allocator advances past 100-port Hyper-V/WinNAT
    exclusion blocks.

## 0.23.84 - 2026-12-22

Tags: `v0.23.84` (application), `ad/v0.65.24` (AD SDK; PKI module remains `pki/v0.2.15`).

CLI development defaults advance to `v0.23.84+dev`; release builds inject `v0.23.84`.

- **Query responder hardening & CI race/lifecycle fixes (`ad/internal/credential`, `internal/nsssession`, `pkg/ldapcache`, `pkg/sssdquery`, `pkg/winbindquery`, `pkg/userdbquery`, `pkg/sssdautofs`, `pkg/sssdssh`, `pkg/sssdsudo`, `pkg/sssdifp`)**:
  - `ad/internal/credential`: Restored last-waiter join (`<-creation.done`) in
    `Cache.leaveCreation` so `ad/kerberos` lifecycle shutdown always joins
    shared authentication workers before returning.
  - `pkg/ldapcache`: Moved `c.records == nil` guards under `c.mu` in `Stats`,
    `Get`, `Put`, and `Reuse`, and switched `Clear` to `clear(c.records)` to
    eliminate the `Stats` vs `Clear` data race seen in `pkg/ldapproxy` CI.
  - `internal/nsssession`: Deferred `cancel()`, `request.Clear()`, metrics
    observation, and panic recovery in `Protocol.respond`, and normalized
    zero `Limits` via `limits.WithDefaults()` in `Serve`.
  - `pkg/sssdquery`, `pkg/winbindquery`, `pkg/userdbquery`, `pkg/sssdautofs`,
    `pkg/sssdssh`, `pkg/sssdsudo`, `pkg/sssdifp`: Guarded `r.borrow == nil` in
    all `Serve` methods, recovered downstream panics (with per-request cleanup
    and metrics observation in `sssdssh`), preallocated `encodeRecordsReply` and
    switched `errorReply` to `errors.AsType[*wireError]` in `userdbquery`,
    cleaned up `s.local`/owned `s.work` on `sssdifp.Start` failure, and guarded
    zero-value `sssdifp.Service.Close`.

## 0.23.83 - 2026-12-22

Tags: `v0.23.83` (application; AD SDK remains `ad/v0.65.23`, PKI module remains `pki/v0.2.15`).

CLI development defaults advance to `v0.23.83+dev`; release builds inject `v0.23.83`.

- **Proxy and query responder hardening (`pkg/krb5`, `pkg/dns`, `pkg/nslcdquery`, `pkg/wins`)**:
  - `pkg/krb5`: Validated snapshot KDC routes with `netip.ParseAddrPort`
    (rejecting non-numeric/zero ports, unspecified/multicast addresses, and
    duplicate normalized realms), validated transport in `topology.forwardRequest`,
    guarded UDP response length bounds, skipped 0-byte UDP datagrams, pooled
    small UDP request buffers (zeroed on return), and folded `serveOneTCPRequest`
    into `handleTCPRequest`.
  - `pkg/dns`: Skipped 0-byte UDP datagrams before worker admission in
    `ResolverService.serveUDP`.
  - `pkg/nslcdquery`: Guarded `r.borrow == nil` in `Serve`, recovered downstream
    provider panics so `RequestCounters` records failures, fixed `encoder.text` /
    `encoder.texts` / `encoder.count` / `encoder.word` so earlier errors are not
    overwritten, fast-failed oversized bodies in `encodeReply`, switched
    `writeReply` to `errors.AsType[net.Error]`, and removed minor slice
    allocations in `ConnectionReservation` and `OptionsCapabilities`.
  - `pkg/wins`: Checked `client == nil` before encoding in `LookupName`,
    switched `networkFailure` to `errors.AsType[net.Error]`, and preallocated
    the 64-byte DNS message builder buffer in `request`.

## 0.23.82 - 2026-12-22

Tags: `v0.23.82` (application; AD SDK remains `ad/v0.65.23`, PKI module remains `pki/v0.2.15`).

CLI development defaults advance to `v0.23.82+dev`; release builds inject `v0.23.82`.

- **Core runtime hardening & CI contract fix (`pkg/dns`, `pkg/server`, `pkg/domain`, `pkg/proxylisteners`, `pkg/persist`, `pkg/ldaptransport`, `pkg/proxygeneration`, `pkg/stats`, `pkg/identityquery`, `pkg/automount`, `pkg/ldapquery`)**:
  - `pkg/dns`: Restored the `negativeTTL` parameter name on `NewMemoryCache`
    and `NewMemoryHostCache` so `TestDNSCompatibleExportedSurface` matches the
    frozen exported DNS surface digest.
  - `pkg/server`: Recovered handler panics in `handleRequestContext` as
    `WinbindResultError` responses, prevented `DeferredHandler.SetHandler(nil)`
    from closing `ready` early, and deduplicated `errHandlerNotReady` /
    `winbindErrorResponse`.
  - `pkg/domain`: Isolated LDAP connect attempts in `connectLDAPAttempt` with
    panic recovery so un-installed clients and router attempts are always
    cleaned up, and hoisted `endpointSignature(dc)` outside `d.mu.Lock()`.
  - `pkg/proxylisteners`: Returned `Readiness: "unavailable"` on nil/unstarted
    `Service.Snapshot()` and logged `next_retry=none` when `NextRetry` is zero.
  - `pkg/persist`: Checked `isExpired(expiry)` before CBOR marshaling in
    `SetCBORWithExpiry` and used the stack key buffer in `SetCBOR` /
    `SetCBORWithExpiry`.
  - `pkg/ldaptransport` and `pkg/proxygeneration`: Guarded nil and typed-nil
    `net.Conn` / `*net.TCPAddr` in `CheckRemote`, deferred `current.Close()` in
    `candidate.Close`, and used a stack array for `ProxyHealth` roles.
  - `pkg/stats` and `pkg/identityquery`: Replaced stop-the-world
    `runtime.ReadMemStats` in `Process()` with non-STW `runtime/metrics.Read`,
    guarded nil `snapshot` in `ObserverHandler`, wrote static JSON probes for
    `/livez`/`/readyz`, converted `RequestCounters` to lock-free per-service
    atomics, and rewrote `validGUID` as a zero-allocation 36-byte check.
  - `pkg/automount` and `pkg/ldapquery`: Guarded zero-value `Worker` methods,
    added a non-blocking `Close` fast path and panic recovery around
    `deps.Changes()`, and unwrapped `scopedSearcher` in `QueryExecutor.WithContext`
    to prevent wrapper nesting.

## 0.23.81 - 2026-12-22

Tags: `v0.23.81` (application; AD SDK remains `ad/v0.65.23`, PKI module remains `pki/v0.2.15`).

CLI development defaults advance to `v0.23.81+dev`; release builds inject `v0.23.81`.

- **Core runtime hardening (`pkg/netutil`, `pkg/persist`, `pkg/dns`, `pkg/handlers`, `pkg/logging`, `pkg/ldapcache`, `pkg/listeners`, `pkg/ldapproxy`, `pkg/reconfigure`)**:
  - `pkg/netutil`: Removed completed flights from `Flights.pending` on worker
    exit so new callers cannot join finished flights and receive stale results;
    hardened `Work` with zero-value guards, panic-safe connection close in
    `Remove`/`Stop`, synchronous idle `Stop`, default non-positive
    `ShutdownTimeout` handling, and a non-blocking `WaitContext` fast path.
  - `pkg/persist`: Rejected stale revision rollbacks (`revision < c.revision`)
    and oversized keys in `storeReadCache.put`/`putMissing`, and deferred
    `bytes.Clone` until after revision/closed checks.
  - `pkg/dns`: Unified `MemoryCache` and `MemoryHostCache` onto a bounded
    generic `ttlCache` (default cap 4,096 with expired-first and oldest-expiry
    eviction, zero-value safe) and deep-cloned `*net.SRV` records on `Set`/`Get`.
  - `pkg/handlers`: Bounded `listReplyCache` payloads to 8 MiB and replaced
    slice reuse with `bytes.Clone` so peak backing arrays are not pinned.
  - `pkg/logging`: Recovered panics in `Sink.Close()`, compacted `sinkWorker`
    queues in-place on dequeue, guarded zero-value `Dispatcher` methods, added
    a non-blocking `Close` fast path, and replaced magic `"logging"` strings.
  - `pkg/ldapcache`: Precomputed `byDN` canonical DN maps on `queryRecord` so
    `Put` conflict checks and `Reuse` run in O(1) without re-parsing DNs under
    lock; avoided `rawValues` allocations in `snapshotBytes`; guarded zero-value
    `QueryCache` methods.
  - `pkg/listeners`: Added zero-allocation `*net.TCPAddr`/`*net.UDPAddr` fast
    paths and IPv6 zone normalization in `Endpoint.Allows`, isolated panics in
    `opts.Event` and `opts.Jitter`, and canceled derived contexts cleanly on
    exit without spawning a goroutine when all endpoints are disabled.
  - `pkg/ldapproxy` and `pkg/reconfigure`: Made `credentialStore` hot-path
    lookups O(1) via lazy per-record expiry, avoided `hash.Sum(nil)` allocation
    in `verifier`, added nil guards in `observeDirectory` and
    `newCredentialStore`, extracted named constants, guarded zero-value
    `reconfigure.Manager.Reload`, and added a non-blocking fast path in
    `discardCandidate`.

## 0.23.80 - 2026-12-22

Tags: `v0.23.80` (application), `ad/v0.65.23` (AD SDK; PKI module remains `pki/v0.2.15`).

CLI development defaults advance to `v0.23.80+dev`; release builds inject `v0.23.80`.

- **GPO parsing, SYSVOL admission, and Kerberos credential cache hardening (`ad/gpo`, `ad/gpo/smb`, `ad/internal/flight`, `ad/internal/credential`, `pkg/krb5`)**:
  - `ad/gpo`: Bounded GPP XML parsing to 4 MiB, 16,384 elements, and 65,536
    attributes with a lexical attribute preflight before `encoding/xml`
    allocates start-tag slices; added `ParseRegistryPOLStrict` (used by
    `ParseFile`) to reject malformed/truncated records and preserve semicolons
    and `]` inside NUL-terminated names while keeping legacy `ParseRegistryPOL`
    compatibility; capped SYSVOL walks at 8,192 entries, propagated context
    cancellation/deadline errors, and added `BoundedDirectoryReader` support.
  - `ad/gpo/smb` and `ad/internal/flight`: Bounded client-wide SMB SYSVOL
    concurrency with separate session and work semaphores, request coalescing
    via `flight.Group`, and a 64-flight cap returning `ErrSYSVOLCapacity`.
  - `ad/internal/credential`: Converted clock panics to errors, prevented mutex
    deadlocks on worker panic, surfaced `workerErr` across acquisitions,
    `Use`, `Retain`, `MarshalInitialTGT`, and `Close`, fixed the
    `MarshalInitialTGT` race with credential erasure, stopped `leaveCreation`
    from blocking canceled callers, fixed legacy `GetOrCreate` capacity leaks,
    guarded all `Lease` methods against nil/zero values, and reduced hot-path
    allocations and lock contention.
  - `pkg/krb5`: Hardened `MemoryClientCache` and `ClientLease` with nil and
    zero-value receiver guards, panic-safe client destruction and creation
    recovery without mutex self-deadlock, O(1) `BorrowExisting` lookup via
    `byClient`, lazy per-key expiry checks, zero-allocation struct `flightKey`,
    coalesced waiter retry on short initiator timeouts without spinning on
    default timeouts, thread-safe `ReserveSPN`, idempotent `Close` and
    post-close `Clear`, and legacy `GetOrCreate` capacity reclamation.

## 0.23.79 - 2026-12-22

Tags: `v0.23.79` (application), `ad/v0.65.22` (AD SDK; PKI module remains `pki/v0.2.15`).

CLI development defaults advance to `v0.23.79+dev`; release builds inject `v0.23.79`.

- **AD SDK DNS and GPO hardening (`ad/addns`, `ad/dns`, `ad/gpo`)**:
  - `ad/addns`: Added nil-receiver guards to `(*Client)` and
    `(*ResolutionError)` methods, defaulted `Close(nil)` to
    `context.Background()`, replaced the O(N) `active` map scan in `begin` with
    an O(1) `activeData` counter, preallocated slices in `lookupPolicy`,
    `topologyResult`, `Snapshot`, and `(*lookupEvidence).details`, switched
    `diagnosticReceipt` to `errors.AsType[*ResolutionError]`, and added
    `TestNilClientAndResolutionErrorSafe`.
  - `ad/dns`: Added nil-receiver guards to `(*Client)` and `(*Failure)` methods,
    defaulted `Close(nil)` to `context.Background()`, pre-wrapped
    `options.Summary` once in `New` to avoid per-lookup closure allocations,
    switched `hostAddresses` to map-based deduplication above 8 records,
    removed per-call slice allocations in `hostPolicyFailure` and
    `HostPolicies.Validate`, switched `errors.As` to `errors.AsType[net.Error]`,
    and added `TestNilClientAndFailureSafe`.
  - `ad/gpo`: Fixed UTF-16LE/BE GPP XML parsing in `ParseFile` by passing
    transcoded UTF-8 bytes (stripping any `<?xml ...?>` encoding declaration)
    to `xml.Unmarshal`, streamed UTF-16 decoding directly into `strings.Builder`
    with surrogate-pair handling, enforced `MaxSYSVOLFileBytes` across direct
    `Parse*XML` and `ParseRegistryPOL` callers, replaced closure-allocating XML
    dispatch with `applyKnownXML`, guarded `FSStore` against nil `fs.FS`/`ctx`,
    rejected control characters in `PolicyPath`, and added
    `TestUTF16GPPXMLAndSYSVOLGuards`.

## 0.23.78 - 2026-12-22

Tags: `v0.23.78` (application), `ad/v0.65.21` (AD SDK; PKI module remains `pki/v0.2.15`).

CLI development defaults advance to `v0.23.78+dev`; release builds inject `v0.23.78`.

- **AD SDK discovery hardening (`ad/discovery`)**:
  - Guarded `ctx == nil` and `lookup == nil` in `ResolveHosts` before spawning
    workers, and short-circuited empty batches, already-cancelled contexts, and
    single-host lookups inline without worker-pool overhead.
  - Added nil-receiver guards to `(*Locator).Locate`, `Close`, `BeginAttempt`,
    `FinishAttempt`, `Snapshot`, and `Inventory`, plus nil-context guards to
    `Locate` and `Close`.
  - Replaced string-concatenated SRV dedup keys with comparable `srvExactKey`
    structs, replaced per-call singleflight key formatting with constant
    `locateFlightKey`, preallocated inventory/snapshot/address slices and maps,
    switched `cloneEndpoint` to `slices.Clone`, removed pass-through wrappers
    `validLabel`/`validName`, and replaced magic `65535` literals with
    `math.MaxUint16`.
  - Added regression tests covering single-host fast path, nil context/lookup
    in `ResolveHosts`, and nil `*Locator` method safety.

## 0.23.77 - 2026-12-22

Tags: `v0.23.77` (application), `ad/v0.65.20` (AD SDK; PKI module remains `pki/v0.2.15`).

CLI development defaults advance to `v0.23.77+dev`; release builds inject `v0.23.77`.

- **AD SDK DFS and DNS record hardening (`ad/dfs`, `ad/dnsrecord`)**:
  - Bounded `dfs.DecodeTargetList` to 1 MiB, streamed UTF-16LE XML decoding
    directly into `strings.Builder` (with surrogate pair handling) and UTF-16LE
    encoding directly from marshaled XML bytes, lazily allocated target
    deduplication maps, rejected control characters in `Target.State` and
    `Target.PriorityClass`, and deduplicated namespace LDAP filter/version
    constants.
  - Refactored `dnsrecord.Encode` and `dnsrecord.EncodeCountName` to append
    RDATA and wire labels directly into a single output buffer using iterative
    `strings.Cut`, and added an upfront `math.MaxUint16` check in
    `appendTXTRDATA` before allocating.
  - Added regression tests covering oversized DFS target lists, control
    characters in target attributes, non-BMP UTF-16LE round-trips, and
    oversized TXT record rejection.

## 0.23.76 - 2026-12-22

Tags: `v0.23.76` (application), `ad/v0.65.19` (AD SDK; PKI module remains `pki/v0.2.15`).

CLI development defaults advance to `v0.23.76+dev`; release builds inject `v0.23.76`.

- **AD SDK security descriptor hardening (`ad/secdesc`)**:
  - Refactored `encodeACL`, `appendACE`, `appendStandardACEBody`,
    `appendObjectACEBody`, and `appendSID` to encode ACEs directly into the ACL
    output buffer, eliminating per-ACE heap allocations and removing the
    single-use `alignUp` helper.
  - Replaced `strings.Split` in `ParseSID` with iterative `strings.Cut` and a
    stack subauthority buffer, and added `stripGUIDBraces` so `ParseGUID` and
    `WellKnownSchemaGUIDName` reject mismatched single-sided braces.
  - Updated `evalACEForTrustee` to mark `uncertain = true` for any unknown ACE
    type even when `RawBody` is empty, updated `BuildDACL` to select ACL
    revision 4 when `isObjectACEType(ace.Type)` is true, replaced multi-alloc
    normalization in `parseAccessRightToken` with a stack buffer, preallocated
    `FormatAccessMask`, `FormatACEFlags`, and `RemoveACEsByIndex`, and
    deduplicated the `SchemaGUIDMember`/`SchemaGUIDMembershipSet` wire literals.
  - Added regression tests covering mismatched GUID braces, empty-body unknown
    ACE uncertainty, and `BuildDACL` revision 4 selection.

## 0.23.75 - 2026-12-22

Tags: `v0.23.75` (application), `ad/v0.65.18` (AD SDK), `pki/v0.2.15` (PKI module).

CLI development defaults advance to `v0.23.75+dev`; release builds inject `v0.23.75`.

- **AD SDK syntax and schema hardening (`ad/syntax`, `ad/schema`)**:
  - Replaced the per-call 64-entry map allocation in `DecodeCountryCode` with a
    zero-allocation `switch`, preallocated slices in `DecodeFlags` and
    `DecodeLogonHours` using `math/bits`, and shared `groupTypeFlags` /
    `systemFlagsTable` helpers between `flags.go` and `extended.go`.
  - Clamped `math.MinInt64` before negation in `FormatHumanAge`, trimmed
    whitespace on `attr` and lazily computed `FormatRawBytes` in
    `FormatAttribute`, called `LookupSAMAccountType` directly in
    `formatSAMAccountType`, added a defensive bound guard in
    `(*byteEntropyPool).intn`, and updated `DecodeBinaryFileTime` docs.
  - Rejected Unicode format/bidi characters (`unicode.Cf`) in
    `schema.ValidGroupName` to match `ValidSAMAccountName`, with regression
    tests for `FormatHumanAge`, `FormatAttribute`, and `ValidGroupName`.
- **CodeQL security alerts remediation (all 19 alerts resolved)**:
  - Removed principal hashing into `snapshot.digest` for `SourcePassword` and
    `SourcePKINIT` in `ad/kerberos/source.go` and renamed `obtainPasswordAttempt`
    to `obtainInteractiveAttempt` in `ad/adclient/session_builder.go`
    (`go/weak-sensitive-data-hashing`).
  - Replaced `make([]byte, header+length)` / `make(map[...], len+2)` with
    `slices.Concat` and `maps.Clone` in `ad/internal/ldaptransport/seal.go`,
    `pkg/windowsservice/protocol.go`, and `internal/releasepkg/package.go`
    (`go/allocation-size-overflow`).
  - Switched `msDS-KeyVersionNumber` parsing to `strconv.ParseUint(..., 10, 32)`
    in `pkg/join/computer_account.go`, added `kvno <= math.MaxInt32` guards in
    `pkg/krb5/provisioning.go`, rewrote `parseAttrInt32` in `pki/templates.go`
    without `nolint:gosec`, and added an explicit `2048..8192` RSA key-size
    guard in `pki/enroll.go` (`go/incorrect-integer-conversion`,
    `go/weak-crypto-key`).
  - Renamed `pkiConfig.passwordEnv` to `pkiConfig.credEnvVar` in
    `internal/adctl` and removed unused `Username`/`Password` fields from
    `dcerpc.StringBinding` while rejecting embedded credentials in
    `ParseBindingURL` and `ParseStringBinding` in
    `pki/internal/dcerpc/binding.go` (`go/clear-text-logging`).
- **Windows CI reliability (`pkg/domain`)**:
  - Moved fixture/service initialization ahead of the `attribute-expiry`
    deadline and raised the window to `1500ms` in
    `TestEnumerationSnapshotRejectsDeletedEvictedExpiredAndReplacedSources` to
    prevent slow Windows runners from expiring the attribute before the initial
    checkpoint is captured.

## 0.23.74 - 2026-12-22

Tags: `v0.23.74` (application), `ad/v0.65.17` (AD SDK; PKI module remains `pki/v0.2.14`).

CLI development defaults advance to `v0.23.74+dev`; release builds inject `v0.23.74`.

- **AD SDK TLS hardening (`ad/adtls`)**:
  - Updated `ServerTLSConfig` to validate `serverCert.PrivateKey` through
    `extractValidSigner`, rejecting non-`crypto.Signer` and typed-nil private
    keys upfront.
  - Replaced string-based OID comparisons in `cert.go` with
    `asn1.ObjectIdentifier.Equal`, pre-converted PEM boundary markers once per
    `ParseCABundlePEM` call, and lazily allocated the deduplication map in
    `ExtractCertificatePrincipals`.
  - Added `cert == nil` and empty/nil-leaf guards in `minChainSignatureStrength`
    and `chainCAsValidAndPermitted`, inlined single-use `publicKeyStrengthBits`,
    preallocated the `reasons` slice in `AssessTLSStrength`, and switched
    `isExpiredLeafError` and `isUnknownAuthorityError` to `errors.AsType`.
  - Added regression tests covering typed-nil `ServerTLSConfig` private keys and
    nil `PeerCertificates` entries in `AssessTLSStrength`.

## 0.23.73 - 2026-12-22

Tags: `v0.23.73` (application), `ad/v0.65.16` (AD SDK; PKI module remains `pki/v0.2.14`).

CLI development defaults advance to `v0.23.73+dev`; release builds inject `v0.23.73`.

- **AD SDK hardening (`ad/adcli`, `ad/hostinfo`, `ad/observe`)**:
  - Added nil-receiver guards to `(*DNSFailureSummary).Error`/`Unwrap`,
    `(*reasonedError).Error`/`Unwrap`/`ObserveReason`, and nil-context guards
    to `observe.WithScope`, `Completed`, `SecurityContextCompleted`, and
    `exchange`, and switched `SummarizeDNSFailure` and `classifyTransportError`
    to `errors.AsType`.
  - Added regular-file validation before reading `/etc/resolv.conf` in
    `hostinfo.platformDomain` on Unix, and used a stack UTF-16 buffer for the
    common `GetComputerNameExW` case on Windows.
  - Guarded `observe.Hooks` `slog.Logger.Log` calls with `Logger.Enabled` to
    avoid hot-path argument boxing when debug logging is disabled, returned
    shared noop finish callbacks when tracing is off, and replaced variadic
    `boolCount` with non-allocating `countTrue3`.
- **CI lint fix (`internal/adbench`)**:
  - Rewrote `changeJSONField` in `internal/adbench/analyze_test.go` iteratively
    using `range path` and `slices.Backward` to eliminate `gosec G602` false
    positives without `nolint` directives.

## 0.23.72 - 2026-12-21

Tag: `v0.23.72` (application; AD SDK remains `ad/v0.65.15`, PKI module remains `pki/v0.2.14`).

CLI development defaults advance to `v0.23.72+dev`; release builds inject `v0.23.72`.

- **Strace decoder and replay tool hardening (`internal/stracedecode`)**:
  - Added top-level panic recovery with a named return in `Main()` so recovered
    panics exit with code `1`, and added nil context, command, connection, and
    writer guards across `decoderContext`, `ExecuteContext`, `reportOutput`,
    `compareStrace`, `liveTestWithDial`, `replayExchange`, and `parseStrace`.
  - Replaced per-call slice literals with fixed-size stack arrays in
    `printReplayRequestAttribute`, `printReplayMatch`, and `sensitiveCommand`,
    used a stack header buffer in `readWinbindResponse`, avoided per-line
    `string`-to-`[]byte` copies via `io.WriteString` in `reportOutput.print`,
    preallocated `decodeStraceString`, and extracted named protocol-version and
    decode-buffer constants.
- **CI lint and Windows test flake fixes (`internal/adbench`, `ad/adclient`)**:
  - Replaced unused `//nolint:gosec` directives in `changeJSONField`
    (`internal/adbench/analyze_test.go`) with an explicit `len(path)` switch.
  - Bound UDP before TCP in `listenSyntheticTCPOnlyKDC`
    (`ad/adclient/exchange_test.go`) to avoid Windows Hyper-V/WinNAT UDP
    excluded port collisions.

## 0.23.71 - 2026-12-21

Tag: `v0.23.71` (application; AD SDK remains `ad/v0.65.15`, PKI module remains `pki/v0.2.14`).

CLI development defaults advance to `v0.23.71+dev`; release builds inject `v0.23.71`.

- **Benchmark, evidence analysis, and release packaging hardening (`internal/adbench`, `internal/releasepkg`)**:
  - Clamped `histogram.observe` bucket indexing, added top-level panic recovery
    with named return in `adbench.Main()`, and added nil/empty guards in `run`,
    `runWorker`, `analyzeEvidence`, `verifyExampleNode`, and
    `verifyExampleMapping`.
  - Added short-write verification (`io.ErrShortWrite`) to `zipPayload` and
    `publishOutput` in `internal/releasepkg`.
  - Replaced per-call slice literals with fixed-size stack arrays, switched
    `finishEvidence` sorting to `slices.Sort`, preallocated maps and slices
    across evidence analysis and release packaging, deduplicated optional
    `LICENSE` loading via `addOptionalLicense`, and extracted named benchmark,
    evidence, and archive constants.

## 0.23.70 - 2026-12-21

Tag: `v0.23.70` (application; AD SDK remains `ad/v0.65.15`, PKI module remains `pki/v0.2.14`).

CLI development defaults advance to `v0.23.70+dev`; release builds inject `v0.23.70`.

- **Core internal utility hardening (`internal/shutdown`, `internal/windomain`, `internal/fileguard`, `internal/ownedopen`, `internal/serviceport`)**:
  - Wrapped `shutdown.Drain.Wait`'s cleanup goroutine with `defer close(d.done)`
    and deferred `recover()` so a panicking cleanup never hangs waiters, and
    added nil guards for `d`, `ctx`, `stop`, and `cleanup`.
  - Added nil guards in `windomain` (`JoinInformation.Joined`, `DecodeName`,
    `Close`, `ReadPrimaryDomain`), cached `netapi32.dll` / `DsRole*` lazy procs
    at package scope, and replaced Win32 join/role magic numbers with named
    constants.
  - Added explicit `len(clean) < 3` guards, removed per-component slice and
    rune allocations in `fileguard`'s Windows `deviceName` check, preallocated
    the `managed` DACL map, extracted `maxPrivateDACLACEs` and
    `groupOtherWriteMask`, and replaced `serviceport`'s runtime-initialized
    port string globals with compile-time constants.

## 0.23.69 - 2026-12-21

Tag: `v0.23.69` (application; AD SDK remains `ad/v0.65.15`, PKI module remains `pki/v0.2.14`).

CLI development defaults advance to `v0.23.69+dev`; release builds inject `v0.23.69`.

- **DC routing and DNS wire cache hardening (`internal/dcroute`, `internal/dnsowner`)**:
  - Added panic recovery with error logging in `Router.async` so panicking
    lifecycle callbacks cannot crash the daemon or leak worker counts, and
    added nil guards across `Router.Close`, `Router.discover`,
    `resolveHostsParallel`, `Cache` lifecycle methods, `race`, `Cache.Put`,
    `ResponseError` (including empty `Questions`), `Resolver.ResolveDNS`,
    `lookupWireTiers`, and `LookupHost`.
  - Replaced per-call slice literals with fixed-size stack arrays, switched
    sorting to `slices.Sort`/`slices.SortFunc`/`slices.SortStableFunc`,
    replaced `strings.SplitN` with `strings.Cut` and `make+copy` with
    `slices.Clone` in `dnsowner.Tiers`, preallocated slices/maps/builders,
    unified `upsert`/`upsertLocalSite` into `upsertHost`, and extracted named
    rank, cache-version, and IPv6 PTR length constants.

## 0.23.68 - 2026-12-21

Tag: `v0.23.68` (application; AD SDK remains `ad/v0.65.15`, PKI module remains `pki/v0.2.14`).

CLI development defaults advance to `v0.23.68+dev`; release builds inject `v0.23.68`.

- **Deduplicate Kerberos defaults, ccache resolution, and enctype constants (`internal/adpkivalidator`, `internal/adctl`, `internal/krbdiag`, `pkg/join`)**:
  - Replaced hand-rolled `/tmp/krb5cc_%d`, `FILE:` prefix, `/etc/krb5.conf`,
    and `gss_seal` constants in `internal/adpkivalidator/auth.go` and
    `internal/adctl/pki_auth.go` with `ad/kerberos.ResolveFileCCache` /
    `ResolveFileCCacheFlag`, `gokrb5/v9/credentials.CCacheSchemeFile`,
    `gokrb5/v9/config.DefaultPaths()`, and `ad/adcli.ClientConfig`'s default
    protection.
  - Replaced local AES enctype ID constants (`18`/`17`) in
    `internal/krbdiag/kdc.go` and `pkg/join/keytab_artifacts.go` with
    `gokrb5/v9/iana/etypeid.AES256_CTS_HMAC_SHA1_96` and
    `AES128_CTS_HMAC_SHA1_96`.

## 0.23.67 - 2026-12-21

Tag: `v0.23.67` (application; AD SDK remains `ad/v0.65.15`, PKI module remains `pki/v0.2.14`).

CLI development defaults advance to `v0.23.67+dev`; release builds inject `v0.23.67`.

- **AD PKI validator daemon hardening (`internal/adpkivalidator`)**:
  - Added top-level panic recovery with a named return in `Main()` so recovered
    panics exit with code `1`, and added nil context/receiver/callback guards
    across `runRootCmd`, `Config.ApplyDefaults`/`Validate`/`DenyInvalidEnabled`,
    `liveSession.ProcessOnce`/`Close`, `Daemon.LastProgress`/`RunOnce`/`Run`,
    `sinkSlogHandler.Handle`, `runDaemonPlatform`, and `startPlatformEventWatcher`.
  - Enforced regular-file checks, deferred buffer clearing, and single-document
    YAML validation in `LoadConfig` / `ParseConfig`, switched `loginWithCCache`
    to context-aware `credentials.LoadCCacheContext`, and made Windows service
    stop polling context-cancellable (`stopWindowsService`).
  - Hoisted `journalFields` outside the per-log journald closure, preallocated
    `labels` in `domainDNToDNS`, replaced per-call slice literals with stack
    arrays in `watch_windows.go`, and extracted named ccache and ASCII constants.
- **CI test flake fixes (`ad/adclient`, `internal/adbind`)**:
  - Fixed Windows ephemeral UDP port collision in
    `TestADExchangeHookReachesComposedDNSAndKerberosOwners` by reserving
    matching TCP and UDP sockets and returning `KRB_ERR_RESPONSE_TOO_BIG` on UDP
    so TCP fallback is deterministic.
  - Increased `service_limits.shutdown_timeout` to `5s` in
    `TestLinuxProtectedLDAPExecutable` so draining active TLS user connections
    and reloaded generation scanners under `-race` does not exceed the budget.

## 0.23.66 - 2026-12-21

Tag: `v0.23.66` (application; AD SDK remains `ad/v0.65.15`, PKI module remains `pki/v0.2.14`).

CLI development defaults advance to `v0.23.66+dev`; release builds inject `v0.23.66`.

- **Diagnostic tools hardening (`internal/dnsdiag`, `internal/krbdiag`, `internal/diagoutput`, `internal/diagsignal`)**:
  - Added nil context, writer, request, ticket, SRV record, and callback guards
    across `diagsignal.Run`, `diagoutput` (`PrintError`, `write`,
    `contextError`), `dnsdiag` (`newLiveTestCmd`, `lookupSRVWithSDK`,
    `cancellation`), and `krbdiag` (`newCCacheCommand`,
    `diagnosticContextError`, `prepareDiagnosticLDAPTLS`,
    `newDiagnosticKerberos`, `readDiagnosticEnvelope`,
    `closeDiagnosticEnvelope`, `bindDiagnosticGSS`, `newDiagnosticProgress`,
    `finishDiagnosticCommand`, `formatTGSReport`, `discoverKDCWithLookup`,
    `discoverDCWithLookup`).
  - Switched KDC/DC SRV endpoint formatting to `net.JoinHostPort` for IPv6
    safety and derived SDK DNS client close timeouts from
    `context.WithoutCancel(ctx)`.
  - Avoided full TCP payload copies in `diagnosticKDCTCP` via `net.Buffers`
    (`WriteTo`), kept the 4 KiB UDP receive buffer on the stack via
    `bytes.Clone`, preallocated `spnCandidates`, replaced per-call option slice
    literals with stack arrays, deduplicated `krb5.conf` formatting via
    `formatKrb5Conf`, and extracted named delay, size, and enctype constants.

## 0.23.65 - 2026-12-21

Tag: `v0.23.65` (application; AD SDK remains `ad/v0.65.15`, PKI module remains `pki/v0.2.14`).

CLI development defaults advance to `v0.23.65+dev`; release builds inject `v0.23.65`.

- **Control CLI and PKI administration hardening (`internal/adctl`)**:
  - Fixed `Main` panic recovery to use a named return so recovered panics
    return exit code `1` instead of `0`.
  - Replaced direct `cmd.Context()` dereferences with nil-safe `cmdContext(cmd)`
    across join, SPN, automount, Windows service, and PKI commands, added nil
    guards in `openADClient`, `withADClient`, `waitForPendingIssuance`,
    `waitJoinInput`, and `renderPKITable`, and added bounded
    `context.WithoutCancel` session cleanup (`closePKISession`) across WCCE,
    ICPR, CSRA, OCSPA, and top-level PKI enrollment.
  - Enforced regular-file checks in `readBoundedFile`, short-write verification
    (`io.ErrShortWrite`) in `savePendingState`, deferred secret clearing in
    `loadPKIEnrollFileConfig`, and `--wait` duration validation in `wcce enroll`.
  - Deduplicated admin password prompting (`promptAdminPassword`) and domain
    normalization, replaced per-call slice literals with fixed-size stack
    arrays, and extracted named terminal, automount, and Windows service
    constants.

## 0.23.64 - 2026-12-21

Tag: `v0.23.64` (application; AD SDK remains `ad/v0.65.15`, PKI module remains `pki/v0.2.14`).

CLI development defaults advance to `v0.23.64+dev`; release builds inject `v0.23.64`.

- **Daemon runtime and CLI entry-point hardening (`internal/adbind`)**:
  - Fixed `Main` panic recovery on Linux and Windows to use a named return so
    recovered panics return exit code `1` instead of `0`.
  - Moved the InfoPipe platform-availability gate outside the identity-query
    loop in `validateLinuxEndpointAvailability` so it is enforced even when no
    identity query endpoints are configured, and added short-write checking and
    deferred secret clearing in `certificate_nonwindows.go`.
  - Added nil guards across `Snapshot`, `applyWindowsCommandDefaults`,
    `runQualification`, `linuxProxyMachineConfig`, `linuxProxyMachineReady`,
    `runtimeTopology`, `renderHostPlan`, `reloadDomainReady`, `queryResponder`,
    `checkLinuxProxyConfig`, `previewHostConfig`, `writeHostConfigPlan`, and
    `cmd.Context()` checks, and propagated `cmd.Context()` into `runLegacy`.
  - Replaced per-scrape `map[dcrouter.DCRole]bool` readiness tracking with a
    zero-allocation `dcrouter.DCRole` bitmask, switched topology/endpoint
    collections to preallocated slices and `slices.Sort`/`slices.SortFunc`,
    used `strings.Builder` for runtime-gate formatting, and consolidated shared
    profiler setup and named constants.

## 0.23.63 - 2026-12-21

Tag: `v0.23.63` (application; AD SDK remains `ad/v0.65.15`, PKI module remains `pki/v0.2.14`).

CLI development defaults advance to `v0.23.63+dev`; release builds inject `v0.23.63`.

- **Configuration loading, defaults, and validation hardening (`pkg/config`)**:
  - Added nil-receiver guards to `Config.Profile`, `Config.LDAPTrust`,
    `Config.AutomountPageSize`, and `Config.EffectiveQueryAccess`.
  - Consolidated named configuration, logging, password-cache, automount, and
    port-bound constants across `config.go`, `logging.go`, `proxy_logging.go`,
    `password_cache.go`, `automount.go`, and `linux.go`, and captured
    `time.Now()` once per certificate chain validation in
    `syslogClientCertificate`.
  - Replaced per-call slice literals with fixed-size stack arrays in
    `cache_limits.go`, `automount.go`, `query_access.go`, and `yaml_shape.go`
    and preallocated the deduplication map in `validateAutomountMaps`.

## 0.23.62 - 2026-12-21

Tag: `v0.23.62` (application; AD SDK remains `ad/v0.65.15`, PKI module remains `pki/v0.2.14`).

CLI development defaults advance to `v0.23.62+dev`; release builds inject `v0.23.62`.

- **Active Directory host join and SPN management hardening (`pkg/join`)**:
  - Fixed a nil `d.resolver` / `LoopGuard()` dereference in
    `joinDirectoryDialer.DialContext` and added nil `ctx`, receiver, request,
    and keytab guards across `runJoinOperation`, `DialContext`, `closeOnCancel`,
    `administrativeBindFailure`, `RecoveryFailure`, `operationDirectory.Search`,
    `exactMetadataSearcher.Search`, `beginJoinTransaction`, and
    `collectMachineSPNPrincipals`.
  - Cleared derived keytab secret bytes on return in `buildMergedKeytab` and
    added short-write verification (`io.ErrShortWrite`) in `writeFileAtomically`.
  - Eliminated unnecessary allocations in `ValidateComputerName`,
    `validateHostname`, `HostComputerName`, `sameSPNOwner` (`bytes.Equal`),
    `finalizeComputerAccount`, `mergeOwnedSPNs`, `uniqueKeytabPrincipals`,
    `joinArtifactPaths` (`slices.Sort`), and `backupArtifact`
    (`hex.EncodeToString`), and consolidated shared OID, timeout, UAC, enctype,
    and DNS/SPN bound constants.

## 0.23.61 - 2026-12-21

Tag: `v0.23.61` (application; AD SDK remains `ad/v0.65.15`, PKI module remains `pki/v0.2.14`).

CLI development defaults advance to `v0.23.61+dev`; release builds inject `v0.23.61`.

- **Windows installation and service management hardening (`pkg/windowsinstall`)**:
  - Added nil `ctx`, receiver, config, and plan guards across
    `validateCredentialManifest`, `firewallPlan`, `nonSecretConfig`,
    `inspectService`, `mutateService`, `Plan.Close`, `RollbackError.Error`/`Unwrap`,
    `Transaction.Run`, `enableNative`, and `manageNative`.
  - Replaced `io.Copy(handle, bytes.NewReader(file.body))` in
    `nativeInstall.publish` with `writeStagedFile` enforcing short-write checks
    (`io.ErrShortWrite`).
  - Replaced per-call listener slice literals with a stack array, switched
    firewall/ACL sorting to `slices.Sort`/`slices.SortFunc`, preallocated
    `rules`/`undos`/`seen`/`quoted` collections, and extracted named firewall,
    schema, timeout, size, transaction, and manifest constants.

## 0.23.60 - 2026-12-21

Tag: `v0.23.60` (application; AD SDK remains `ad/v0.65.15`, PKI module remains `pki/v0.2.14`).

CLI development defaults advance to `v0.23.60+dev`; release builds inject `v0.23.60`.

- **Windows platform and dedicated-account join hardening (`pkg/windowsplatform`, `pkg/windowsjoin`)**:
  - Added nil-receiver and empty-handle guards on `ManagedDirectory` (`Handle`,
    `Close`, `openFile`) and `StateLock.Close`, eliminated slice/rune
    allocations in `deviceName` and `takeAllowTrustee`, and extracted named
    Windows SID, ACL, and service-name constants in `pkg/windowsplatform`.
  - Added nil `ctx`/receiver guards across `resolveOptions`, `defaultServer`,
    `discoverServer`, `ldapRemote.bounded`, and `Failure.Error`/`Unwrap` in
    `pkg/windowsjoin`.
  - Replaced manual GUID byte-swapping and heap allocations in
    `parseObjectGUIDAndSID` with a stack zero-GUID check and
    `ldapattr.FormatGUID`, switched `validSID`, `buildAccountPlan`, and
    `readJoinLine` to zero-slice-allocation parsing/stack buffers, preallocated
    validation maps, and extracted named discovery, replication-metadata,
    proof-bound, password-length, and UAC constants.

## 0.23.59 - 2026-12-21

Tag: `v0.23.59` (application; AD SDK remains `ad/v0.65.15`, PKI module remains `pki/v0.2.14`).

CLI development defaults advance to `v0.23.59+dev`; release builds inject `v0.23.59`.

- **SSPI machine transport and Windows service lifecycle hardening (`pkg/sspimachine`, `pkg/windowsservice`)**:
  - Added nil `ctx`, receiver, connection, and native session guards across
    `pkg/sspimachine` (`New`, `acquire`, `Dial`, `verifyDirectory`, `Client`,
    `ownedConnection`, `closeLDAP`, and `nativeSession`).
  - Eliminated unnecessary heap allocations in `sspimachine` using stack-backed
    buffers for SASL layer selection, zero-GUID checks, and UTF-16 `nativeString`
    decoding, preallocated attribute-uniqueness maps, and extracted named
    channel-binding, DNS/service, AES/SASL, and UAC constants.
  - Added panic recovery to `GenerationEngine.watch` and `startEngine`, guarded
    nil `ctx`, `logger`, and engine receivers across `pkg/windowsservice`,
    consolidated single-allocation frame writes in `writeFrame`, preallocated
    status/snapshot slices and maps, and extracted named timeout, schema, and
    capacity constants.

## 0.23.58 - 2026-12-21

Tag: `v0.23.58` (application; AD SDK remains `ad/v0.65.15`, PKI module remains `pki/v0.2.14`).

CLI development defaults advance to `v0.23.58+dev`; release builds inject `v0.23.58`.

- **Credential backend, host config, keytab, and service log hardening (`pkg/credentialbackend`, `pkg/hostconfig`, `pkg/keytabutil`, `pkg/servicelog`)**:
  - Replaced `fmt.Sprintf` + `[]byte` allocations in `credentialbackend.Identity.Scope`
    with a stack-backed byte buffer and `hex.EncodeToString`.
  - Added nil `ctx`/`Manager` guards and short-write verification in
    `pkg/hostconfig`, replaced `strings.SplitN` with `strings.Cut` in
    `validateInclude`, preallocated `seen`/`domains` collections with
    `slices.Sort`, and extracted named mode/limit/timeout constants.
  - Added a nil `kt` guard and replaced per-entry slice/`fmt.Sprintf`
    allocations with a comparable struct key in
    `keytabutil.MachineEntryIndexes`, and shared `maxJoinMetadataBytes` and
    SID/GUID constants across join identity/pending markers.
  - Eliminated double `logging.EncodeEvent` calls and per-line `hash.Sum(nil)`
    allocations in `servicelog.scanRecords` via `decodeWithSize` and
    `hash.Sum(c.digest[:0])`, replaced `priority`'s per-call map with a
    `switch`, switched `family` sorting to `slices.SortFunc`, and extracted
    named file-scan/retry/tail constants.

## 0.23.57 - 2026-12-21

Tag: `v0.23.57` (application; AD SDK remains `ad/v0.65.15`, PKI module remains `pki/v0.2.14`).

CLI development defaults advance to `v0.23.57+dev`; release builds inject `v0.23.57`.

- **SSH config, SSH keys, subordinate ID ranges, sudo rules, and WINS hardening (`pkg/sshconfig`, `pkg/sshkeys`, `pkg/subidranges`, `pkg/sudorules`, `pkg/wins`)**:
  - Replaced per-call maps in `pkg/sshconfig` with ordered package-level
    directive tables (`sshdDirectives`, `sshClientDirectives`) for deterministic
    OpenSSH rendering without map allocations.
  - Eliminated per-record `append([]string{...})` allocations in
    `pkg/sshkeys`, reused a single scratch slice for UID/GID overlap checks in
    `pkg/subidranges`, replaced per-call attribute/layout slices with immutable
    package-level arrays in `pkg/sudorules`, and preallocated validation maps
    and slices across all packages.
  - Added a nil-connection guard for custom dialers in `pkg/wins`, avoided
    `[]byte(name)` in `ValidateName`, computed `query.Name.String()` once in
    `readResponseRecord`, and extracted named host, overhead, sudo time, and
    NBNS wire flag/mask constants.

## 0.23.56 - 2026-12-21

Tag: `v0.23.56` (application; AD SDK remains `ad/v0.65.15`, PKI module remains `pki/v0.2.14`).

CLI development defaults advance to `v0.23.56+dev`; release builds inject `v0.23.56`.

- **Directory query, automount map, certificate mapping, netgroup, and NSS DB hardening (`pkg/automountmap`, `pkg/certmapping`, `pkg/directoryquery`, `pkg/netgroup`, `pkg/nssdb`)**:
  - Guarded `ctx == nil || s.session == nil` in `directoryquery` search context,
    replaced per-entry zero-GUID slice and schema-check map allocations with
    stack arrays, built root DNs with `strings.Builder`, preallocated census
    maps, and replaced raw `[32]byte` with `[sha256.Size]byte`.
  - Eliminated per-entry wrapper slices, redundant `ValidateEntry` calls, and
    string-concatenation triple sorting in `pkg/netgroup`, avoided `[]byte(s)`
    and `strings.Split` in `ValidName`/`validField`/`ParseTriple`, and extracted
    DFS visit-state and accounting overhead constants.
  - Removed per-record `append([]string{...})` allocations in `pkg/nssdb`,
    preallocated validation maps and reader slices, switched `ParseNetwork` to
    `strings.SplitSeq` into a stack `[4]byte`, and extracted accounting overhead
    constants across `pkg/automountmap`, `pkg/certmapping`, `pkg/netgroup`, and
    `pkg/nssdb`.

## 0.23.55 - 2026-12-21

Tag: `v0.23.55` (application; AD SDK remains `ad/v0.65.15`, PKI module remains `pki/v0.2.14`).

CLI development defaults advance to `v0.23.55+dev`; release builds inject `v0.23.55`.

- **Responder short-write parity and LDAP package hardening (`internal/nsssession`, `pkg/nslcdquery`, `pkg/sssdautofs`, `pkg/sssdssh`, `pkg/sssdsudo`, `pkg/userdbquery`, `pkg/ldapattr`, `pkg/ldapcert`, `pkg/ldappolicy`, `pkg/ldapquery`, `pkg/ldaputil`)**:
  - Fixed `writeAll` across native query responders to return `io.ErrShortWrite`
    immediately on a short `Write` with `err == nil`, matching `io.Writer`
    semantics and restoring `TestNativeResponderTransportParity`.
  - Added nil guards across `ldapattr.MappingError`, `ldapcert.validateLocalNames`,
    `ldapquery.QueryExecutor`/`DefaultEntryConverter`, and
    `ldaputil.SearchBounded`/`searchWithTimeout`.
  - Eliminated unnecessary heap allocations in `ldapattr.ExtractSID` (stack
    array), `ldappolicy.DNAttributeType`/`SensitiveAttribute` (`strings.SplitSeq`,
    `strings.Cut` + `switch`), `ldapcert.modernSignature`/`generateMaterial`
    (`switch`, direct `file.Write`), and `ldaputil.ExtractHostFromURL`
    (`strings.Cut`).
  - Captured `time.Now()` once per handshake in `ldapcert.Material.TLSConfig`,
    inlined `QueryExecutor.dc()`, dropped the unused return value from
    `preparePaging`, and extracted named SID, TLS, paging, and bounded-search
    constants.

## 0.23.54 - 2026-12-21

Tag: `v0.23.54` (application; AD SDK remains `ad/v0.65.15`, PKI module remains `pki/v0.2.14`).

CLI development defaults advance to `v0.23.54+dev`; release builds inject `v0.23.54`.

- **Directory SID, domain metadata, trust, and site query hardening (`pkg/sidmapper`, `pkg/sidlookup`, `pkg/domainsid`, `pkg/domaininfo`, `pkg/trustdomain`, `pkg/site`)**:
  - Added nil-receiver and nil-searcher guards across `sidmapper.Mapper`,
    `sidlookup.Lookup`/`DefaultEntryConverter`, `domainsid.DomainSID`,
    `domaininfo.DomainInfo`, `trustdomain.TrustDomain`, and
    `site.SubnetDetector`/`Query`/`ExtractSiteNames`.
  - Built alias SID LDAP filters directly with `strings.Builder`, hoisted
    `sidmapper.NewMapper` out of the `collectPOSIXGroupIDs` loop with
    preallocated GID slices, and extracted named account-type and trust
    direction/state/type constants.
  - Eliminated intermediate `[]*Info` and `[]map[string]string` allocations in
    `site.Query.ListSites`/`ListSiteSubnets`, deduplicated configuration
    partition searches, and replaced `strings.SplitN` + `strings.ToLower` in
    `ParseSiteNameFromDN` with zero-alloc `strings.Cut` + `strings.EqualFold`.

## 0.23.53 - 2026-12-21

Tag: `v0.23.53` (application; AD SDK remains `ad/v0.65.15`, PKI module remains `pki/v0.2.14`).

CLI development defaults advance to `v0.23.53+dev`; release builds inject `v0.23.53`.

- **Query access and protocol codec hardening (`pkg/queryaccess`, `pkg/protocol`)**:
  - Reused `Family` constants in `queryaccess.Policy.ForEndpoint`.
  - Added nil-receiver and nil-reader guards across `NSLCDRequest.Clear`,
    `UserDBRequest.Clear`, `WinbinddResponse.Serialize`/`EncodeHeader`, and all
    profile `ReadRequest` methods, and enforced registered profile validation
    plus unconditional partial-buffer clearing in `UserDBProfile.ReadRequest`.
  - Eliminated per-request heap allocations in `*ProfileByID`,
    `nslcdActionName`, `NativeWinbindProfile.ReadRequest`, and `readNSLCDText`
    using immutable package-level arrays and stack-backed buffers, preallocated
    Varlink JSON object maps, inlined `commandStat`, and replaced raw wire
    offsets/sizes/surrogate literals with named constants.

## 0.23.52 - 2026-12-21

Tag: `v0.23.52` (application; AD SDK remains `ad/v0.65.15`, PKI module remains `pki/v0.2.14`).

CLI development defaults advance to `v0.23.52+dev`; release builds inject `v0.23.52`.

- **Proxy listener, wiring, and socket server hardening (`internal/proxywiring`, `pkg/proxylisteners`, `pkg/server`)**:
  - Guarded `manager != nil` in `proxywiring.Forwarders`.
  - Deferred LDAP backend shutdown until after `supervisor.Close()` drains active
    connections in `proxylisteners.Service.Close`, preallocated endpoint/prefix
    slices, and guarded `ldapServer == nil` in `bindLDAPEndpoint`.
  - Added nil guards across `DeferredHandler`, `QueryEndpoints`, `Server`,
    `validateQuerySocketOwner`, `adoptActivatedListener`, and diagnostic summary
    helpers in `pkg/server`.
  - Opened `/proc` once per scan in `findSocketHolders`, replaced `winbindNameRe`
    regex with a prefix check, simplified `buildNullRequest` to a single
    allocation without `binary.Write`, replaced `formatFlags` per-call map
    allocations with an ordered table, and consolidated systemd activation
    constants/cleanup and socket mode constants.

## 0.23.51 - 2026-12-21

Tag: `v0.23.51` (application; AD SDK remains `ad/v0.65.15`, PKI module remains `pki/v0.2.14`).

CLI development defaults advance to `v0.23.51+dev`; release builds inject `v0.23.51`.

- **KDC forwarder, NSS session loop, and proxy generation hardening (`internal/kdcforward`, `internal/nsssession`, `pkg/proxygeneration`)**:
  - Fixed `Options.safeAttempt` panic recovery in `internal/kdcforward` so recovered
    panics propagate as errors rather than returning a zero outcome, separated
    read/write byte counts before `defer clear(buffer[:readN])` in `exchange`,
    added nil guards in `Race` and `ProxyRoundTrip`, and extracted named HTTP
    KDC proxy size and content-type constants.
  - Added nil `ctx`/`conn`/`protocol` guards and replaced
    `io.Copy(conn, bytes.NewReader(reply))` with zero-alloc `writeAll` in
    `internal/nsssession`.
  - Added nil `cfg`/`current`/`GetServerTierManager()` guards, preallocated
    upstream address slices, and hoisted Kerberos port/realm resolution out of
    the per-request closure in `pkg/proxygeneration`.

## 0.23.50 - 2026-12-21

Tag: `v0.23.50` (application; AD SDK remains `ad/v0.65.15`, PKI module remains `pki/v0.2.14`).

CLI development defaults advance to `v0.23.50+dev`; release builds inject `v0.23.50`.

- **SSSD autofs/SSH/sudo and native winbind responder hardening (`pkg/sssdautofs`, `pkg/sssdssh`, `pkg/sssdsudo`, `pkg/winbindquery`)**:
  - Added nil `Responder`/`borrow` guards across all four responders, replaced
    per-word `word(...)` slice allocations with zero-alloc
    `binary.LittleEndian.AppendUint32`, reused a shared immutable
    `emptyAutofsReplyBody` on `NotFound`/`EnumerationEnd`, replaced
    `io.Copy(conn, bytes.NewReader(reply))` with direct `writeAll(conn, reply)`,
    and extracted named wire-ABI errno, flag, and word-size constants.

## 0.23.49 - 2026-12-21

Tag: `v0.23.49` (application; AD SDK remains `ad/v0.65.15`, PKI module remains `pki/v0.2.14`).

CLI development defaults advance to `v0.23.49+dev`; release builds inject `v0.23.49`.

- **SSSD InfoPipe and NSS query responder hardening (`pkg/sssdifp`, `pkg/sssdquery`)**:
  - Added nil `Service`, `msg`, `request`, and borrowed `identityquery.Service`
    guards plus panic recovery in `rejectLoop`, skipped the SASL `BEGIN\r\n`
    check on post-auth writes in `boundedConn.Write`, avoided duplicate
    `ifaceFor(obj)` calls in `propertyCall`, and extracted named D-Bus
    constants in `pkg/sssdifp`.
  - Added nil `Responder`/`borrow` guards, reused a shared immutable zero-count
    absence buffer (`emptySSSDCountBody`) on `NotFound`/`EnumerationEnd`
    replies, reused `maxBodySize`, and extracted wire-size constants in
    `pkg/sssdquery`.

## 0.23.48 - 2026-12-21

Tag: `v0.23.48` (application; AD SDK remains `ad/v0.65.15`, PKI module remains `pki/v0.2.14`).

CLI development defaults advance to `v0.23.48+dev`; release builds inject `v0.23.48`.

- **nslcd and userdb query responder hardening (`pkg/nslcdquery`, `pkg/userdbquery`)**:
  - Added nil `Responder`, `borrow`, `UserInfo`, and `GroupInfo` guards across
    both query responders, replaced `io.Copy(conn, bytes.NewReader(reply))`
    with direct `writeAll(conn, reply)` writes, and extracted wire/buffer
    constants (`nslcdWordBytes`, `varlinkReaderBufferBytes`, `invalidUserDBID`).
  - Preallocated `encodeReply` output buffers and added zero-alloc
    `appendString` in `pkg/nslcdquery`; pooled per-connection `*bufio.Reader`
    instances via `sync.Pool`, preallocated `record.Members`, replaced
    `absence()` allocations with sentinel `errRecordNotOwned`, and switched
    selector sorting to `slices.Sort` in `pkg/userdbquery`.

## 0.23.47 - 2026-12-21

Tag: `v0.23.47` (application; AD SDK remains `ad/v0.65.15`, PKI module remains `pki/v0.2.14`).

CLI development defaults advance to `v0.23.47+dev`; release builds inject `v0.23.47`.

- **Automount worker and systemd lifecycle hardening (`pkg/automount`)**:
  - Added panic recovery around worker synchronization cycles (`runCycleSafe`)
    and backend teardown (`closeWorkerBackend`), guarded `Worker` methods
    (`Snapshot`, `Retry`, `Close`) against nil receivers, clamped retry waits
    to a positive minimum, and extracted timing/jitter constants.
  - Added nil context, receiver, trust, bus-connection, and `len(m.buses) < 2`
    guards across `ReadLiveGeneration`, `SystemdLifecycleManager`, and
    `planManager`, switched SRV priority sorting to `cmp.Compare`, and
    extracted shared D-Bus/SRV constants.

## 0.23.46 - 2026-12-21

Tag: `v0.23.46` (application; AD SDK remains `ad/v0.65.15`, PKI module remains `pki/v0.2.14`).

CLI development defaults advance to `v0.23.46+dev`; release builds inject `v0.23.46`.

- **Logging dispatcher, syslog sink, and stats hardening (`pkg/logging`, `pkg/stats`)**:
  - Added panic recovery around `Dispatcher` emergency callbacks and sink
    `Write` calls, guarded `Dispatcher` and `SyslogSink` against nil receivers
    and nil contexts, reset `sinkWorker.queue` to `[:0]` when empty to reuse
    the backing array, preallocated `health.Sinks`, extracted syslog/shutdown
    constants, and modernized archive sorting to `slices.SortFunc`/`slices.Sort`.
  - Extracted a shared zero-alloc `latencyBucket` helper and
    `requestServiceCount` sentinel in `pkg/stats`, added nil `Collector`/logger
    guards and panic recovery to `StartPeriodicDCStatsLoggerWithInterval`, and
    modernized DC stats sorting to `slices.SortFunc`.

## 0.23.45 - 2026-12-21

Tag: `v0.23.45` (application; AD SDK remains `ad/v0.65.15`, PKI module remains `pki/v0.2.14`).

CLI development defaults advance to `v0.23.45+dev`; release builds inject `v0.23.45`.

- **Identity query service and enumeration hardening (`pkg/identityquery`)**:
  - Added nil-receiver guards across `Service` (`EnumerationUsage`, `Retire`,
    `QualifiedName`, `execute`), `Enumeration` (`AccountedBytes`, `page`),
    `EnumerationSession` (all cursor lifecycle/paging methods), and `Error`.
  - Replaced hardcoded `[3]enumerationCursor` with `[databaseKindCount]`,
    preallocated `openSession` backend/fence slices and `readSudoCandidates`
    names, removed temporary alias slices in `registerAliases` and sudo
    candidate collection, reused `checkAutomountPublication` in
    `EnumerateAutomount`, extracted `invalidSudoUID`, and modernized
    enumeration sorting to `slices.SortFunc`.

## 0.23.44 - 2026-12-21

Tag: `v0.23.44` (application; AD SDK remains `ad/v0.65.15`, PKI module remains `pki/v0.2.14`).

CLI development defaults advance to `v0.23.44+dev`; release builds inject `v0.23.44`.

- **LDAP client and proxy bind hardening (`pkg/ldapclient`)**:
  - Added nil-receiver, nil-context, nil-connection, and nil-logger guards
    across `NewADClientContext`, `SetDomainSitePreference*`, `selectADServer`,
    `AuthenticateUser*`, `authBindConn.Close`, `ProxyUserSession`,
    `BindProxyUser`, `persistentSearcher.SearchContext`, `CLDAPPing*`, and
    `packetCapture.Log`.
  - Preallocated filtered cache entries and switched attribute cloning to
    `slices.Clone` in `persistentSearcher`, replaced hardcoded `389` with
    `serviceport.LDAP`, and extracted `proxyBindTimeout`.

## 0.23.43 - 2026-12-21

Tag: `v0.23.43` (application; AD SDK remains `ad/v0.65.15`, PKI module remains `pki/v0.2.14`).

CLI development defaults advance to `v0.23.43+dev`; release builds inject `v0.23.43`.

- **Domain scanner, LDAP pool, and retirement hardening (`pkg/domain`)**:
  - Added panic recovery to background scanner and polling goroutines
    (`StartDomainDCScanner`, `StartTrustDomainScanner`, `runDomainInfoScanner`,
    and `pollUSNLoop`, plus an `interval <= 0` guard) and wrapped
    `closeRetiredLDAPClient` with deferred `recover()` and retirement drain
    cleanup so a panicking `Close()` cannot deadlock shutdown.
  - Added nil-safe logging helpers on `Domain`, guarded `connectLDAPDCContext`
    against nil contexts and `UpsertDomainDCs`/`UpsertDomainInfo` against nil
    maps, extracted named pool/scanner/checkpoint constants (`serviceport.LDAP`,
    `maxRetiredLDAPClients`, `defaultSiteRefreshInterval`,
    `refreshCheckpointVersion`, `refreshDCTimeout`), and modernized slice copies
    to `slices.Clone`.

## 0.23.42 - 2026-12-21

Tag: `v0.23.42` (application; AD SDK remains `ad/v0.65.15`, PKI module remains `pki/v0.2.14`).

CLI development defaults advance to `v0.23.42+dev`; release builds inject `v0.23.42`.

- **Winbind request handler hardening (`pkg/handlers`)**:
  - Fixed a nil `adClient` dereference in `lookupSAMAccountNameByDN`, switched
    `logCallDuration` to `atomic.Bool` to eliminate concurrent toggle races,
    and added nil `Handler`, `handlerState`, `logger`, and `listReplyCache`
    guards plus slice bounds checks on parsed principal parts.
  - Added panic recovery to the background `runCallStatsLogger` goroutine,
    replaced repeated per-call `errors.New` allocations with sentinel errors
    (`errExcludedUserNotFound`, `errExcludedGroupNotFound`,
    `errNoBackendInitialized`), switched list cache copies to `bytes.Clone`,
    and extracted named protocol/stats/timeout constants.

## 0.23.41 - 2026-12-21

Tag: `v0.23.41` (application; AD SDK remains `ad/v0.65.15`, PKI module remains `pki/v0.2.14`).

CLI development defaults advance to `v0.23.41+dev`; release builds inject `v0.23.41`.

- **Kerberos proxy and client/ticket cache hardening (`pkg/krb5`)**:
  - Added nil-receiver, nil-context, nil-owner, nil-lease, and nil-logger guards
    across `ProxyService`, `Owner`, `TicketMetadataCache`, `ClientLease`,
    `MemoryClientCache`, and `service_ticket`.
  - Added panic recovery to `serveUDP` and `serveTCP` (propagating terminal
    errors), logged recovered panic values in `handleUDPRequest` and
    `handleTCPConnection`, pooled per-connection `*bufio.Reader` instances via
    `sync.Pool`, hoisted `time.Now()` out of ticket expiry loops, switched to
    `bytes.Clone`/`slices.Clone`/`clear`, and extracted named limit/protocol
    constants.

## 0.23.40 - 2026-12-21

Tag: `v0.23.40` (application; AD SDK remains `ad/v0.65.15`, PKI module remains `pki/v0.2.14`).

CLI development defaults advance to `v0.23.40+dev`; release builds inject `v0.23.40`.

- **DNS resolver service and cache hardening (`pkg/dns`)**:
  - Added nil-receiver, nil-context, nil-config, and nil-logger guards across
    `ResolverService`, `CachingResolver`, `ServerTierManager`, `MemoryCache`,
    `MemoryHostCache`, and `Persistent*Cache`.
  - Added panic recovery to `serveUDP` and `serveTCP` (propagating terminal
    errors), logged recovered panic values in `handleUDPPacket` and
    `handleTCPConnection`, pooled per-connection `*bufio.Reader` instances via
    `sync.Pool`, cloned cached slices via `slices.Clone`, hoisted `time.Now()`
    out of cache hydration loops, and extracted wire/timeout constants.

## 0.23.39 - 2026-12-21

Tag: `v0.23.39` (application; AD SDK remains `ad/v0.65.15`, PKI module remains `pki/v0.2.14`).

CLI development defaults advance to `v0.23.39+dev`; release builds inject `v0.23.39`.

- **Reconfiguration lifecycle hardening (`pkg/reconfigure`)**:
  - Added panic recovery around `Candidate.Close` in `dispose` and
    `Candidate.Commit` in `publishReloadLocked` (with deferred mutex unlock) so
    panicking teardown/commit callbacks cannot deadlock `Close()`,
    `discardCandidate()`, or subsequent generation acquisitions.
  - Added nil-receiver and nil-argument guards across `Manager`, `fileSource`,
    `BorrowAutomount`, and `WithIdentityQueries`, reused `markReloadRetiredLocked`
    in `Close`, reused a single `time.Timer` in `lockWithContext`, guaranteed
    zeroing of serialized config buffers via `defer clear(body)`, and extracted
    named reload/timeout/size constants.

## 0.23.38 - 2026-12-21

Tag: `v0.23.38` (application; AD SDK remains `ad/v0.65.15`, PKI module remains `pki/v0.2.14`).

CLI development defaults advance to `v0.23.38+dev`; release builds inject `v0.23.38`.

- **Persistent CBOR store hardening and scan optimization (`pkg/persist`)**:
  - Guarded `HealthTracker.ReportFailure` against a nil logger, guarded `Open`,
    `Update`, `IterateCBORPrefixContext`, and `Transaction` methods against nil
    options, contexts, callbacks, and receivers, and added panic recovery to
    `Store.pruneLoop`.
  - Reused `bucketKVBytes` across all bucket lookups, hoisted `[]byte(prefix)`
    and `time.Now().UTC()` out of scan loops (`CountPrefix`, `EnforceLimits`,
    `findExpired`), added an early exit in `evictOldest` when already within
    limits, switched to `slices.SortFunc` and direct `[]byte` deletes, and
    extracted named storage/CBOR constants.

## 0.23.37 - 2026-12-21

Tag: `v0.23.37` (application; AD SDK remains `ad/v0.65.15`, PKI module remains `pki/v0.2.14`).

CLI development defaults advance to `v0.23.37+dev`; release builds inject `v0.23.37`.

- **LDAP cache hardening and query-reuse optimization (`pkg/ldapcache`)**:
  - Added nil guards across `State` (`ConfigurePolicy`, `SetDebug`, `debugf`),
    `QueryCache` (`Revision`, `Clear`, `Stats`, `Put`, `Get`, `Reuse`),
    `CloneResult`, `CanonicalDNKey`, `indexSnapshotEntries`, and nil `ctx` /
    callback checks on cache load and scan entrypoints.
  - Hoisted `ldap.ParseDN` out of inner snapshot loops in `QueryCache.Reuse`
    and `conflictsWithSnapshot`/`snapshotsConflict`, preallocated slices in
    `CloneResult`, hoisted `DomainForDN` in `recordIndexes`, computed
    `keyForDN` once per DN in `DeleteRecords`, and extracted named policy,
    schema, and byte-accounting constants.

## 0.23.36 - 2026-12-21

Tag: `v0.23.36` (application; AD SDK remains `ad/v0.65.15`, PKI module remains `pki/v0.2.14`).

CLI development defaults advance to `v0.23.36+dev`; release builds inject `v0.23.36`.

- **Domain controller router hardening (`pkg/dcrouter`)**:
  - Added nil-receiver, nil-context, nil-router, nil-store, and nil-logger
    guards across `Owner`, `RouterDNSProvider`, `newRouter`, `site_state`,
    `persist`, and `dns_probe`.
  - Added panic recovery to detached `probeDNSCapability` goroutines and
    parallel LDAP/Kerberos discovery goroutines in `DiscoverDomainContext`, and
    propagated caller contexts into `router.CheckRole`.
  - Threaded `*netutil.LoopGuard` into direct DNS capability probes, cloned the
    slice returned by `GetSiteDNSServers`, fixed swapped error messages in
    `RestoreStateFromPersist`, logged `SetCBOR` write failures, standardized
    domain normalization on `domainname.Normalize`, removed dead constants, and
    extracted SRV/timeout constants.

## 0.23.35 - 2026-12-21

Tag: `v0.23.35` (application; AD SDK remains `ad/v0.65.15`, PKI module remains `pki/v0.2.14`).

CLI development defaults advance to `v0.23.35+dev`; release builds inject `v0.23.35`.

- **Network utility and LDAP transport hardening (`pkg/netutil`, `pkg/ldaptransport`)**:
  - Added nil-receiver, nil-connection, nil-context, and underflow guards across
    `Work`, `Flights`, `CloseOnCancel`, `WriteDeadlineConn`, `ListenerDrain`,
    and `QueryConnectionContext`, plus panic recovery in `CloseOnCancel` and
    the Linux disconnect monitor goroutine.
  - Replaced the per-poll `[]unix.PollFd` slice allocation in
    `pollQueryDisconnect` with a stack-allocated `[2]unix.PollFd` array, moved
    `net.InterfaceAddrs()` outside `LoopGuard`'s `RLock` at most once per dial,
    extracted named default constants, and inlined single-caller `readInput`.
  - Added `(Transport).DialMachine` so machine binds enforce `LoopGuard`
    consistently with the other `Dial*` methods, guarded `Dial*` against nil
    contexts and `NewTrust`/`NewTrustFromPEM` against nil loggers, and
    extracted default dial/write timeout constants.

## 0.23.34 - 2026-12-21

Tag: `v0.23.34` (application; AD SDK remains `ad/v0.65.15`, PKI module remains `pki/v0.2.14`).

CLI development defaults advance to `v0.23.34+dev`; release builds inject `v0.23.34`.

- **Listener supervisor and LDAP proxy hardening (`pkg/listeners`, `pkg/ldapproxy`)**:
  - Extracted listener supervisor limits, retry/backoff/jitter timings, state
    names, and readiness labels into named constants; added `ctx == nil` and
    nil-receiver guards across `Start`, `Snapshot`, `Close`, and `Wait`; and
    added panic recovery in `(*Supervisor).run` so endpoint goroutine panics
    transition the endpoint to `failed` instead of terminating the daemon.
  - Extracted LDAP proxy policy limits and certificate renewal warning window
    into named constants, avoided duplicate `newAuthenticator` creation in
    `PrepareWithBackend` when an explicit backend is supplied, and added nil
    receiver / logger / context guards across `PrepareWithBackend`,
    `warnRenewal`, `Retire`, `ServeConnection`, `StartEndpointWithHandler`,
    `Done`, and `Close`.
  - Added panic recovery in the LDAP proxy accept loop, logged recovered panics
    in `serveAdmittedConn`, and warned immediately instead of spawning a
    negative-duration timer goroutine when the renewal warning window has
    already passed.

## 0.23.33 - 2026-12-21

Tag: `v0.23.33` (application; AD SDK remains `ad/v0.65.15`, PKI module remains `pki/v0.2.14`).

CLI development defaults advance to `v0.23.33+dev`; release builds inject `v0.23.33`.

- **Proxy listener and socket server hardening (`pkg/proxylisteners`, `pkg/server`)**:
  - Serialized `proxylisteners.Service` backend teardown with `sync.Once`,
    added panic recovery to the background waiter goroutine, and added nil
    guards across `Snapshot`, `Wait`, `Close`, `LDAPMetrics`, `logListenerEvent`,
    and `Start`.
  - Pooled per-connection `*bufio.Reader` instances in `pkg/server` via
    `sync.Pool`, stack-allocated `winbindReplyVectors`, logged recovered panic
    values in connection handlers, and added panic recovery to
    `QueryEndpoints.Run` accept goroutines.

## 0.23.32 - 2026-12-21

Tag: `v0.23.32` (application; AD SDK remains `ad/v0.65.15`, PKI module remains `pki/v0.2.14`).

CLI development defaults advance to `v0.23.32+dev`; release builds inject `v0.23.32`.

- **SPN management hardening and deduplication (`pkg/join`)**:
  - Guarded `ListSPNs`, `AddSPN`, and `DeleteSPN` against nil contexts and
    preserved caller context values during `openMachineSPNClient` teardown via
    `context.WithoutCancel`.
  - Cached the parsed keytab on `joinedHostConfig` to eliminate repeated disk
    reads, hoisted `selectMachineEntryIndexes` out of the per-entry loop in
    `prepareSPNKeytab`, and reused `discoverSPNLDAPEndpoint` in
    `connectSPNDirectory`.
  - Extracted shared LDAP/SPN constants and modernized sorting to
    `slices.Sort` / `slices.Compact`.

## 0.23.31 / PKI 0.2.14 - 2026-12-20

Tags: `v0.23.31` (application) and `pki/v0.2.14` (PKI module; AD SDK remains `ad/v0.65.15`).

CLI development defaults advance to `v0.23.31+dev`; release builds inject `v0.23.31`.
Consumers can pin `github.com/otuschhoff/adbind/pki v0.2.14`.

- **PKI internal transport hardening (`pki/internal/{xcep,spn,smb2}`)**:
  - Enforced TLS 1.2+ floor in `xcep.WithTLSConfig`, clamped non-positive
    `xcep.WithTimeout`, and added nil-receiver/nil-context guards in `xcep`.
  - Guarded `spn.InitSPNEGO` and `ResolveCNAMEChain` against nil clients and
    nil/canceled contexts, and bounded `/etc/resolv.conf` reads to 64 KiB.
  - Added nil-option/nil-receiver guards in `smb2.NewDialer` and `NamedPipe`,
    and synchronized `smb2.Initiator` mutable state with `sync.Mutex`.

## 0.23.30 / PKI 0.2.13 - 2026-12-20

Tags: `v0.23.30` (application) and `pki/v0.2.13` (PKI module; AD SDK remains `ad/v0.65.15`).

CLI development defaults advance to `v0.23.30+dev`; release builds inject `v0.23.30`.
Consumers can pin `github.com/otuschhoff/adbind/pki v0.2.13`.

- **CSRA, OCSPA, and enrollment-service discovery hardening (`pki`)**:
  - Added nil-receiver / uninitialized-session guards and nil-context safety
    across `CSRASession`, `OCSPASession`, and `FetchADTemplates`.
  - Coalesced concurrent `CSRASession` column discovery via `singleflight.Group`,
    capped `EnumView` row preallocation and CSRA filter byte length, added
    per-page `ctx.Err()` checks, and unified UTF-16LE filter encoding on
    `encodeUTF16LE`.
  - Updated `SelectEnrollmentService` to filter host matches by explicit CA name
    when both host and CA are supplied, and added unit tests covering nil guards,
    host+CA disambiguation, and filter bounds.

## 0.23.29 / PKI 0.2.12 - 2026-12-20

Tags: `v0.23.29` (application) and `pki/v0.2.12` (PKI module; AD SDK remains `ad/v0.65.15`).

CLI development defaults advance to `v0.23.29+dev`; release builds inject `v0.23.29`.
Consumers can pin `github.com/otuschhoff/adbind/pki v0.2.12`.

- **PKI session hardening and private key hygiene (`pki`)**:
  - Guarded `dcomActivation.close`, `ICPRSession`, `WCCESession`, `openDCOM`,
    `OpenICPR`, and `GetXCEPPolicies` against nil contexts, nil/uninitialized
    receivers, and non-positive timeouts.
  - Rejected SMB2 named-pipe `OpenICPR` when `opts.Kerberos == nil` (for
    example `UseSSPI: true` without an EPM endpoint) and enforced
    `maxCSRFileBytes` bounds before `uint32` wire-length conversion.
  - Wiped (`clear(keyPEM)`) and returned `nil` on `EnrollWithFallback` submit
    errors, extracted `KeyTypeAuto`/`KeyTypeECDSA`/`KeyTypeRSA` constants, and
    added unit tests covering nil guards, SMB2/SSPI rejection, and key wiping.

## 0.23.28 - 2026-12-20

Tag: `v0.23.28` (application; AD SDK remains `ad/v0.65.15`, PKI module remains `pki/v0.2.11`).

CLI development defaults advance to `v0.23.28+dev`; release builds inject `v0.23.28`.

- **`adctl` hardening, strict enroll config validation, and `adcli` reuse (`internal/adctl`)**:
  - Added top-level panic recovery in `adctl.Main`, nil-context guards across
    `spn` and `pki enroll` commands, and bounded `context.WithoutCancel` session
    teardown on enrollment cancellation.
  - Enforced `KnownFields(true)` when decoding `adctl pki enroll --config` YAML,
    bounded staged key reads, made `.pending.json` persistence atomic via temp
    file + rename, bounded `--reload-cmd` with a 30s timeout and Windows
    `cmd /C` support, and validated positive `--poll-interval` / `--wait-timeout`.
  - Replaced manual `adclient.ADOptions` assembly in `pki_auth.go` with
    `adcli.ClientConfig.Build` and deduplicated domain normalization.

## 0.23.27 - 2026-12-20

Tag: `v0.23.27` (application; AD SDK remains `ad/v0.65.15`, PKI module remains `pki/v0.2.11`).

CLI development defaults advance to `v0.23.27+dev`; release builds inject `v0.23.27`.

- **Daemon CLI panic/context hardening and cleanups (`internal/adbind`)**:
  - Switched `Main()` on Linux and Windows to `ExecuteContext(context.Background())`
    with top-level panic recovery and nil-context guards in foreground and
    qualification paths.
  - Added proactive `kernel32.dll` / `SetConsoleCtrlHandler` proc loading,
    eliminated double config loading on Windows foreground startup, closed
    `qualificationEngine.done` via `sync.Once`, and switched shutdown drains to
    `context.WithoutCancel`.
  - Grouped `runLinuxRuntime` arguments into `linuxRuntimeInvocation`,
    deduplicated profiler timeout constants, and cleaned up magic strings/numbers.

## 0.23.26 - 2026-12-20

Tag: `v0.23.26` (application; AD SDK remains `ad/v0.65.15`, PKI module remains `pki/v0.2.11`).

CLI development defaults advance to `v0.23.26+dev`; release builds inject `v0.23.26`.

- **Thin daemon entrypoint (`cmd/adbind`, `internal/adbind`)**:
  - Extracted `cmd/adbind` implementation and tests into `internal/adbind`
    behind a single cross-platform `cmd/adbind/main.go` entrypoint that retains
    `main.version` ldflags injection, completing the thin-entrypoint layout
    across all 8 `cmd/` binaries.

## 0.23.25 - 2026-12-20

Tag: `v0.23.25` (application; AD SDK remains `ad/v0.65.15`, PKI module remains `pki/v0.2.11`).

CLI development defaults advance to `v0.23.25+dev`; release builds inject `v0.23.25`.

- **Thin CLI entrypoints (`cmd/adctl`, `cmd/adpki-validator`, `cmd/adbench`, `internal/`)**:
  - Extracted implementation and tests from `cmd/adctl`, `cmd/adpki-validator`,
    and `cmd/adbench` into `internal/adctl`, `internal/adpkivalidator`, and
    `internal/adbench` behind thin `cmd/*/main.go` entrypoints, preserving
    `main.version` ldflags injection for `cmd/adctl`.
  - Updated `internal/adbench/analyze_test.go` to reference
    `docs/R8_QUALIFICATION.md`.

## 0.23.24 / PKI 0.2.11 - 2026-12-20

Tags: `v0.23.24` (application) and `pki/v0.2.11` (PKI module; AD SDK remains `ad/v0.65.15`).

CLI development defaults advance to `v0.23.24+dev`; release builds inject `v0.23.24`.
Consumers can pin `github.com/otuschhoff/adbind/pki v0.2.11`.

- **Internalization and DCE/RPC test coverage (`internal/testutil`, `internal/stracedecode`, `pki/internal/dcerpc`)**:
  - Moved test helper package `pkg/testutil` into `internal/testutil`.
  - Extracted `cmd/strace-decode` implementation and tests into
    `internal/stracedecode` behind a thin `cmd/strace-decode/main.go` entrypoint.
  - Added unit tests in `pki/internal/dcerpc/binding_header_test.go` for
    protocol sequences, string bindings, syntax IDs, NDR header and verification
    trailer round-tripping, and option helpers.

## 0.23.23 / PKI 0.2.10 - 2026-12-20

Tags: `v0.23.23` (application) and `pki/v0.2.10` (PKI module; AD SDK remains `ad/v0.65.15`).

CLI development defaults advance to `v0.23.23+dev`; release builds inject `v0.23.23`.
Consumers can pin `github.com/otuschhoff/adbind/pki v0.2.10`.

- **Repository layout cleanup and dead generated code removal (`pki`, `docs`, tests)**:
  - Pruned 19 unreachable generated files (~24,500 LOC) under
    `pki/internal/msrpc/dcom/oaut/*`, `pki/internal/msrpc/erref/ntstatus`,
    `pki/internal/msrpc/epm`, and `pki/internal/msrpc/icpr`.
  - Moved non-release design, protocol, and qualification docs (`DNSDIAG.md`,
    `DSGETDCNAME_PROTOCOL.md`, `GO_LIBRARY_DESIGN.md`, `PROTOCOL_COMMANDS.md`,
    `R6_DOCKER_QUALIFICATION.md`, `R8_QUALIFICATION.md`) into `docs/` and
    updated internal Markdown links.
  - Split the 4 largest test files (`pkg/handlers/handler_test.go`,
    `internal/krbdiag/krbdiag_test.go`, `cmd/strace-decode/main_test.go`, and
    `ad/dns/client_test.go`) into focused feature test files.

## 0.23.22 / PKI 0.2.9 - 2026-12-20

Tags: `v0.23.22` (application) and `pki/v0.2.9` (PKI module; AD SDK remains `ad/v0.65.15`).

CLI development defaults advance to `v0.23.22+dev`; release builds inject `v0.23.22`.
Consumers can pin `github.com/otuschhoff/adbind/pki v0.2.9`.

- **Reuse stdlib, `adbind/ad`, and standard Go libraries (`pki`, `cmd/adpki-validator`)**:
  - Replaced raw `secur32.dll` Win32 syscalls in `pki/internal/dcerpc` with
    `github.com/alexbrainman/sspi` while retaining the pooled/zeroed handshake
    token buffer and input token bounds check.
  - Replaced custom inflight request deduplication in `pki.Validator` with
    `golang.org/x/sync/singleflight`.
  - Replaced custom `fanoutHandler` with Go 1.26 stdlib `slog.NewMultiHandler`,
    manual TLS CA bundle loading with `ad/adtls.LoadCABundle` + `PrepareTrust`,
    and manual AD client/ccache wiring with `ad/adcli.ClientConfig` and
    `ad/kerberos.ResolveFileCCacheFlag`.

## 0.23.21 / PKI 0.2.8 - 2026-12-20

Tags: `v0.23.21` (application) and `pki/v0.2.8` (PKI module; AD SDK remains `ad/v0.65.15`).

CLI development defaults advance to `v0.23.21+dev`; release builds inject `v0.23.21`.
Consumers can pin `github.com/otuschhoff/adbind/pki v0.2.8`.

- **Hardening, concurrency, and log-injection fixes (`cmd/adpki-validator`, `pki`)**:
  - Fixed Windows Event Log watcher lost wake-up race by resetting `signalEvent`
    before `EvtNext` draining, bounded per-wake drain batches with stop-event
    checks, made `stop()` idempotent, and added proactive `wevtapi.dll` /
    `secur32.dll` `LazyProc.Find()` checks to prevent runtime panics.
  - Prevented systemd watchdog false-positives during clean idle waits, added
    panic recovery to the watchdog goroutine, and added bounded `StopPending`
    checkpointing during Windows Service shutdown.
  - Escaped control characters and structured delimiters in `formatRecordText`
    to prevent log injection, pooled 64 KiB SSPI handshake buffers with zeroing,
    and added bounded concurrent CSR evaluation with inflight AD/DNS coalescing
    in `pki.Validator`.

## 0.23.20 - 2026-12-20

Tag: `v0.23.20` (application; AD SDK remains `ad/v0.65.15`, PKI module remains `pki/v0.2.7`).

CLI development defaults advance to `v0.23.20+dev`; release builds inject `v0.23.20`.

- **Event-driven wake-up for `adpki-validator` (`cmd/adpki-validator`)**:
  - Added native Windows Event Log push wake-up (`wevtapi.dll` `EvtSubscribe`
    pull-mode subscription on `Security` Event ID `4886` by default) to trigger
    immediate pending-request validation while reducing idle polling to
    `poll.fallback_interval` (default `60s`), with graceful fallback to
    `poll.interval` in `poll.event_watch.enabled: auto` mode.
  - Added `SIGUSR1` on-demand wake-up support on Linux/Unix, coalesced wake
    signaling (`Daemon.Wake`) that preserves error-backoff delays, and unit
    tests covering event-driven wake-up and configuration validation.

## 0.23.19 / PKI 0.2.7 - 2026-12-20

Tags: `v0.23.19` (application) and `pki/v0.2.7` (PKI module; AD SDK remains `ad/v0.65.15`).

CLI development defaults advance to `v0.23.19+dev`; release builds inject `v0.23.19`.
Consumers can pin `github.com/otuschhoff/adbind/pki v0.2.7`.

- **Windows SSPI for PKI DCE/RPC, `adpki-validator` auto-discovery/auto-config, and CI flake fix (`pki`, `cmd/adpki-validator`, `pkg/proxylisteners`)**:
  - Added native Windows SSPI authentication (`dcerpc.WithSSPI()`,
    `pki.Options.UseSSPI`) for AD CS DCOM/RPC connections, enabling Windows
    service/gMSA logon authentication without a keytab or `krb5.conf`.
  - Added automatic credential discovery (`ad.source: auto|sspi|keytab|ccache`
    and `--cred-source`, preferring SSPI first on Windows and
    `$KRB5CCNAME`/default keytabs/ccache on Linux), optional `--config` when
    `--template` is supplied, and automatic expansion of omitted or
    `<joinedDomain>` / `auto` `policy.allowed_domains` from host/RootDSE
    discovery.
  - Bound `TestRealClockBindRecovery` in `pkg/proxylisteners/service_test.go`
    outside Linux/Windows ephemeral port ranges so parallel tests calling
    `127.0.0.1:0` cannot steal the port during the 6-second real-clock retry
    window.

## 0.23.18 / PKI 0.2.6 - 2026-12-20

Tags: `v0.23.18` (application) and `pki/v0.2.6` (PKI module; AD SDK remains `ad/v0.65.15`).

CLI development defaults advance to `v0.23.18+dev`; release builds inject `v0.23.18`.
Consumers can pin `github.com/otuschhoff/adbind/pki v0.2.6`.

- **Native Linux/Windows service & logging for `adpki-validator` and PKI validator hardening (`cmd/adpki-validator`, `pki`, `cmd/adctl`, `deploy`)**:
  - Added native systemd lifecycle (`sd_notify` `READY=1`/`STOPPING=1` and
    liveness-gated `WATCHDOG=1`, plus `deploy/adpki-validator.service`) and
    native Windows Service management (`adpki-validator service
    install|uninstall|start|stop` with SCM and Event Log source registration).
  - Added composable `slog` multi-sink logging for `adpki-validator` supporting
    systemd journald (`logging.journal`), Windows Event Log
    (`logging.eventlog`), console (`text`/`json`), and optional async RFC 5424
    TCP/TLS syslog forwarding (`logging.syslog`).
  - Hardened `adpki-validator` with per-cycle timeouts, panic recovery in the
    daemon loop and Windows service worker, and TOCTOU-free bounded config
    reads.
  - Hardened `pki.Validator` so transient DNS lookup failures leave pending
    requests queued for retry instead of denying them, cached RootDSE
    `defaultNamingContext` on `ADComputerDirectory`, cached CSRA column
    metadata per session, added per-cycle computer/DNS caching, and eliminated
    intermediate slice allocations in UTF-16LE filter and base64 CSR decoding.

## 0.23.17 / PKI 0.2.5 - 2026-12-20

Tags: `v0.23.17` (application) and `pki/v0.2.5` (PKI module; AD SDK remains `ad/v0.65.15`).

CLI development defaults advance to `v0.23.17+dev`; release builds inject `v0.23.17`.
Consumers can pin `github.com/otuschhoff/adbind/pki v0.2.5`.

- **SPN-aware PKI enrollment, SPN-to-SAN validator daemon, and AD+keytab `adctl spn list` (`cmd/adctl`, `cmd/adpki-validator`, `pkg/join`, `pki`, `Makefile`)**:
  - Added top-level `adctl pki enroll` with preferred-method selection
    (`--method wcce|icpr`) and automatic fallback across protocols, automatic
    fresh Active Directory computer SPN SAN discovery (`--no-ad-spns` to
    disable), custom aliases via `--alias` and/or `--config` YAML file, and
    `--if-needed` / `--wait` / `--reload-cmd` auto-enrollment support.
  - Added SPN-to-SAN CSR validation and approval engine in `pki`
    (`pki/spn_san.go`, `pki/csr_validate.go`, `pki/validator.go`, `pki/csra.go`)
    and the standalone `cmd/adpki-validator` daemon (with Linux/Windows service
    support and `adpki-validator.yaml.example`).
  - Enhanced `adctl spn list` and `pkg/join.ListSPNs` to inspect both the Active
    Directory computer object (via machine-keytab LDAP authentication) and the
    local keytab with drift comparison, plus `--ad-only`, `--keytab-only`, and
    `--server` flags.
  - Enforced `umask 0022` in `Makefile` test targets so `t.TempDir()` satisfies
    `ownedopen` / `fileguard` strict ancestor permissions under `umask 0002`
    shells.

## 0.23.16 / AD SDK 0.65.15 - 2026-12-17

Tags: `v0.23.16` (application) and `ad/v0.65.15` (AD SDK; PKI module remains `pki/v0.2.4`).

CLI development defaults advance to `v0.23.16+dev`; release builds inject `v0.23.16`.
Consumers can pin `github.com/otuschhoff/adbind/ad v0.65.15`.

- **Default `adclient` protection to `gss_seal` and clarify TLS trust errors (`ad/adclient`, `ad/ldap`, `ad/adcli`)**:
  - Changed the default `Options.Protection` in `adclient.New` (including
    `adclient.NewAD` and `adclient.NewKeytab`) from `"tls"` to `"gss_seal"`,
    so Kerberos-authenticated callers do not need to load a TLS `Trust` pool
    unless they explicitly select `"tls"` or `ExternalBind`.
  - Added `ErrTrustRequired` in `ad/ldap` and re-exported it in `ad/adclient`
    with an actionable error message (`LDAP TLS protection requires Trust (load
    CA roots with NewTrust / NewTrustFromPEM, or use Protection "gss_seal")`).
  - Added `ClientConfig.Protection` to `ad/adcli` (defaulting to `"gss_seal"`
    when `LDAPCA` is empty and `"tls"` when `LDAPCA` is provided, and rejecting
    `"gss_seal"` combined with `LDAPCA`).

## 0.23.15 / AD SDK 0.65.14 - 2026-12-17

Tags: `v0.23.15` (application) and `ad/v0.65.14` (AD SDK; PKI module remains `pki/v0.2.4`).

CLI development defaults advance to `v0.23.15+dev`; release builds inject `v0.23.15`.
Consumers can pin `github.com/otuschhoff/adbind/ad v0.65.14`.

- **CI contract & Windows persistence test-speed fixes (`ad/addns`, `internal/librarycontract`, `integration/library-consumers/ad-dns`, `pkg/persist`)**:
  - Restored `QualificationPolicy` constant declaration order in
    `ad/addns/qualification.go` to preserve the frozen `addns` exported API
    digest checked by `TestDNSCompatibleExportedSurface`.
  - Explicitly set `QualificationPolicy: addns.QualificationNamespaceAndRecursion`
    in recursion-probing contract and consumer tests (`dns_summary_test.go`,
    `ad-dns/main.go`, `ad-dns/qualification.go`).
  - Batched `TestPagedIterationRestartAndCorruption` setup writes in
    `pkg/persist/store_test.go` into a single transaction and reduced callback
    writes to page boundaries so Windows NTFS runs finish well within the 120s
    test timeout.

## 0.23.14 / AD SDK 0.65.13 - 2026-12-17

Tags: `v0.23.14` (application) and `ad/v0.65.13` (AD SDK).

CLI development defaults advance to `v0.23.14+dev`; release builds inject `v0.23.14`.
Consumers can pin `github.com/otuschhoff/adbind/ad v0.65.13`.

- **Default `addns.QualificationPolicy` to `QualificationOptimistic` and split topology name validation errors (`ad/addns`)**:
  - Changed the zero-value `Options.QualificationPolicy` default in `addns.New` from `QualificationNamespaceAndRecursion` to `QualificationOptimistic` so consumers can construct `adclient.NewAD` with only `Domain` and no `RecursionProbeZone` (retaining `RecursionProbeZone` as required only for `QualificationNamespaceAndRecursion` or `Diagnostics.Enabled`).
  - Split `topology.validateNames` into specific errors for invalid `Domain`, numeric `Domain`, invalid `Site`, and invalid/missing `RecursionProbeZone`.

## 0.23.13 / AD SDK 0.65.12 / PKI 0.2.4 - 2026-12-17

Tags: `v0.23.13` (application), `ad/v0.65.12` (AD SDK), and `pki/v0.2.4` (PKI module).

CLI development defaults advance to `v0.23.13+dev`; release builds inject `v0.23.13`.
Consumers can pin `github.com/otuschhoff/adbind/ad v0.65.12` and
`github.com/otuschhoff/adbind/pki v0.2.4`.

- **Require Go 1.26.12 and upgrade dependencies (`go.mod`, `ad`, `pki`, `integration/library-consumers`)**:
  - Updated `go` directive to `1.26.12` across root, `ad`, `pki`, and all
    `integration/library-consumers/*` manifests, and updated
    `TestSDKIndependentModuleAndPlatformGraphs` in `internal/librarycontract`.
  - Upgraded `github.com/otuschhoff/gokrb5/v9` (`v9.6.0` -> `v9.7.12`),
    `golang.org/x/crypto` (`v0.61.0` -> `v0.62.0`),
    `github.com/geoffgarside/ber` (`v1.1.0` -> `v1.2.0`),
    `github.com/otuschhoff/tblx` (`v0.4.0` -> `v0.7.0`), and
    `github.com/otuschhoff/adbind/ad` in `pki/go.mod` (`v0.65.8` -> `v0.65.11`).

## 0.23.12 / AD SDK 0.65.11 / PKI 0.2.3 - 2026-12-17

Tags: `v0.23.12` (application), `ad/v0.65.11` (AD SDK), and `pki/v0.2.3` (PKI module).

CLI development defaults advance to `v0.23.12+dev`; release builds inject `v0.23.12`.
Consumers can pin `github.com/otuschhoff/adbind/ad v0.65.11` and
`github.com/otuschhoff/adbind/pki v0.2.3`.

- **DCE/RPC & NDR safety, worker panic recovery, hedged KDC racing, and buffer pooling (`ad`, `pkg`, `internal`, `pki`, `cmd`)**:
  - Fixed `pki/internal/dcerpc` `time.Timer` stop/reset deadlock hazards,
    added fragment/auth-length bounds validation in `DecodePacket`, guarded
    `pki/internal/ndr.WaitChunk` `Close`/`Done` with `sync.Once`, capped NDR
    string allocations (even when `AllocHint == 0`), and eliminated
    intermediate rune/UTF-16 slice allocations in `pki/internal/ndr/ndr_strings`.
  - Added deferred `recover()` guards to per-request/worker goroutines in
    `pkg/dns`, `pkg/krb5`, `pkg/ldapproxy`, `pkg/domain`, `pkg/sssdifp`,
    `internal/kdcforward`, `ad/gpo/smb`, and `pki/internal/dcerpc`.
  - Fixed shadowed `pamExtraEntries` in `pkg/handlers.handlePamAuth` (restoring
    PAM `Info3` group and extra-SID counts), added `clear(...)` zeroing for
    transient password slices in `pkg/handlers`, `pkg/ldapproxy`, and
    `ad/internal/credential`, and removed debug `INFO` noise from `handleGetPwNam`.
  - Added `sync.Pool` 64 KiB UDP buffers and `net.Buffers` (`writev`) TCP
    framing in `internal/kdcforward` and `pkg/dns`, hedged KDC candidate
    racing in `internal/kdcforward.Race`, zero-alloc body slicing in
    `pkg/protocol.WinbinddRequest.GetFstringAt`, and host caching in
    `ad/gpo/smb.Client`.

## 0.23.11 / AD SDK 0.65.10 / PKI 0.2.2 - 2026-12-17

Tags: `v0.23.11` (application), `ad/v0.65.10` (AD SDK), and `pki/v0.2.2` (PKI module).

CLI development defaults advance to `v0.23.11+dev`; release builds inject `v0.23.11`.
Consumers can pin `github.com/otuschhoff/adbind/ad v0.65.10` and
`github.com/otuschhoff/adbind/pki v0.2.2`.

- **Panic isolation, error-returning hardening, and zero-reflection codecs (`ad`, `pkg`, `pki`)**:
  - Added panic-to-error recovery and guaranteed flight cleanup/drain in
    `ad/internal/flight`, `pkg/netutil.Flights`, and `ad/readrace` so worker
    panics cannot hang coalesced waiters, block `Close`, or crash the process.
  - Added per-connection deferred `recover()` guards in
    `pkg/server.QueryEndpoints.serve` and `pkg/server.Server.handleConnection`
    to isolate panicking client connections without leaking `netutil.Work`
    admission credits or crashing the daemon.
  - Hardened `pki/internal/midl/uuid` against nil-receiver panics in `String()`
    and replaced `bytes.Buffer`/`binary.Write`/`binary.Read` reflection with
    stack-allocated `[16]byte`/`[36]byte` and `encoding/binary` codecs.
  - Replaced explicit `panic(...)` calls in `pki/internal/ndr` (`DataSize`,
    `SkipMod`/`FillMod` bounds, `WaitChunk`), `ad/adclient.Client.dialEndpoint`,
    and `ad/ldap.SDFlagsControl` (replaced with direct minimal two's-complement
    DER encoding) with structured error returns.

## 0.23.10 / AD SDK 0.65.9 - 2026-12-17

Tags: `v0.23.10` (application) and `ad/v0.65.9` (AD SDK; PKI module remains `pki/v0.2.1`).

CLI development defaults advance to `v0.23.10+dev`; release builds inject `v0.23.10`.
Consumers can pin `github.com/otuschhoff/adbind/ad v0.65.9`.

- **addns test-race fix, warmup worker bounds, and zero-alloc handler filtering (`ad/addns`, `pkg/ldapclient`, `pkg/handlers`, `pkg/dns`)**:
  - Exposed `FlightWaiters` on `ad/addns/internal/topology.Snapshot` and
    synchronized `TestD3CallerCancellationAndSharedProducer` on
    `ActiveOperations == 2 && FlightWaiters == 2`, eliminating an intermittent
    CI test race.
  - Guarded `nil` `credentialService()` in `prefetchTrustedDomainLDAPTickets`
    and replaced the per-DC goroutine burst + semaphore channel in
    `prefetchJoinedLDAPTickets` with bounded `atomic.Int64` workers
    (`maxWarmupWorkers = 8`).
  - Consolidated five duplicate `filterExcluded*` loops in `pkg/handlers` into
    a generic zero-alloc-fast-path `filterSlice` helper and extracted
    `defaultCallStatsInterval = 60 * time.Second`.
  - Added a defensive `nil` `s.work.Context` guard in `dns.ResolverService.queryPacket`.

## 0.23.9 - 2026-12-17

Tag: `v0.23.9` (application; AD SDK remains `ad/v0.65.8` and PKI module remains `pki/v0.2.1`).

CLI development defaults advance to `v0.23.9+dev`; release builds inject `v0.23.9`.

- **Domain scanner lifecycle, coalescing, and hot-path pool optimization (`pkg/domain`, `pkg/ldapclient`)**:
  - Fixed `ADClient` use-after-release and untracked goroutines in
    `warmupNewTrustedDomains` by tracking warmups on `d.wg` and borrowing a
    dedicated `pickClient()` lease per warmup worker.
  - Unsubscribed temporary `AddOnDcRoleAddKRB` and `AddOnDcRoleAddLDAP`
    listeners in `ldapclient.ADClient.WarmupTrustedDomain` so long-lived
    `Router` callback maps do not retain stale `ADClient` references.
  - Replaced `sync.Cond.Wait()` in `RefreshTrustedDomains` with the shared
    stop-aware `acquireScanSlot` channel helper, bounded online-probe and
    domain-info workers to `maxDCScanWorkers = 8` via `atomic.Int64`, wired
    `stopCh` cancellation into `isDomainOnline`, and guarded scanner startup
    against `stopCh`.
  - Precomputed `healthRank` once per candidate in `orderedLDAPClients` before
    `slices.SortStableFunc` (eliminating nested `RLock` and `strings.ToLower`
    calls per sort comparison) and switched `stableSortAdDCs` to zero-alloc
    `compareFoldDomainASCII`.

## 0.23.8 / AD SDK 0.65.8 / PKI 0.2.1 - 2026-12-17

Tags: `v0.23.8` (application), `ad/v0.65.8` (AD SDK), and `pki/v0.2.1` (PKI module).

CLI development defaults advance to `v0.23.8+dev`; release builds inject `v0.23.8`.
Consumers can pin `github.com/otuschhoff/adbind/ad v0.65.8` and
`github.com/otuschhoff/adbind/pki v0.2.1`.

- **DC scanner coalescing, stop-aware cancellation, and routing sort optimization (`pkg/domain`, `internal/dcroute`, `ad/internal/route`)**:
  - Coalesced concurrent `Domain.RefreshDomainDCs()` calls, bounded worker
    concurrency to `maxDCScanWorkers = 8` via `atomic.Int64`, wired `stopCh`
    cancellation into `lookupDomainDCs`, and switched DC sort comparators to
    zero-alloc `compareFoldDomainASCII`.
  - Precomputed `rankedCandidate` keys `(dc, rank, status, local, priority,
    weight)` in a single O(N) pass under `RLock` in `internal/dcroute` and
    `ad/internal/route` before `slices.SortStableFunc`, eliminating O(N log N)
    `strings.ToLower` allocations, map lookups, and `fmt.Sprintf` group keys.
- **PKI wire bounds & DNS tier set allocation (`pki`, `internal/dnsowner`)**:
  - Capped `pki.ParseCATemplates` preallocation (`maxCATemplatesPrealloc = 256`)
    and total parsed template count (`maxCATemplates = 4096`).
  - Pre-sized `map[string]struct{}` in `dnsowner.RemoveServers`.

## 0.23.7 / AD SDK 0.65.7 - 2026-12-17

Tags: `v0.23.7` (application) and `ad/v0.65.7` (AD SDK; PKI module remains `pki/v0.2.0`).

CLI development defaults advance to `v0.23.7+dev`; release builds inject `v0.23.7`.
Consumers can pin `github.com/otuschhoff/adbind/ad v0.65.7`.

- **AD SDK allocation and fan-out concurrency improvements (`ad/directory`, `ad/discovery`, `ad/multidc`, `ad/adclient`, `ad/kerberos/gssapi`)**:
  - Switched 9 `slices.SortFunc` comparators across `ad/directory`
    (`topology.go`, `domain.go`, `enrollment_services.go`) from per-comparison
    `strings.ToLower` allocations to zero-alloc `compareFold`.
  - Sorted `discovery.Locator` inventory candidates by `(FQDN, Port)` directly
    instead of allocating `Endpoint.Address()` strings under `RLock`.
  - Replaced channel-based job queues in `multidc.FanOut` and `adclient.FanOut`
    with zero-allocation `atomic.Int64` work cursors (eliminating channel
    allocations and panic-deadlock risk in `multidc.FanOut`).
  - Replaced repeated `append([]byte(nil), ...)` key copies in
    `ad/kerberos/gssapi/acceptor.go` with `slices.Clone`.

## 0.23.6 / AD SDK 0.65.6 - 2026-12-17

Tags: `v0.23.6` (application) and `ad/v0.65.6` (AD SDK; PKI module remains `pki/v0.2.0`).

CLI development defaults advance to `v0.23.6+dev`; release builds inject `v0.23.6`.
Consumers can pin `github.com/otuschhoff/adbind/ad v0.65.6`.

- **GPO SMB client concurrency & test-race fixes (`ad/gpo/smb`)**:
  - Removed double error wrapping in `smb.Client.FetchSYSVOL`, lazily
    initialized `sysvolFlight` under mutex so zero-value clients coalesce
    concurrent fetches, and replaced the buffered `jobs` channel in
    `fetchPoliciesConcurrently` with a zero-allocation `atomic.Int64` cursor.
  - Synchronized `TestClientFetchSYSVOLCoalescingAndCancellation` on
    `sysvolFlight.Snapshot()` waiter count before releasing the blocked
    `ReadDir`, fixing an intermittent CI test race.

## 0.23.5 / AD SDK 0.65.5 - 2026-12-17

Tags: `v0.23.5` (application) and `ad/v0.65.5` (AD SDK; PKI module remains `pki/v0.2.0`).

CLI development defaults advance to `v0.23.5+dev`; release builds inject `v0.23.5`.
Consumers can pin `github.com/otuschhoff/adbind/ad v0.65.5`.

- **GPO SMB concurrency coalescing, context control, and scalability (`ad/gpo/smb`, `ad/gpo`, `ad/dfs`)**:
  - Coalesced concurrent `smb.Client.FetchSYSVOL` calls per `(domain, GUID)`
    and RootDSE domain/host lookups via `ad/internal/flight.Group` without
    holding a mutex across network I/O, deep-cloning shared `SYSVOLDetails`
    results to prevent slice aliasing.
  - Added bounded concurrent SYSVOL traversal (`smb.WithConcurrency`, default
    4, max 16) in `smb.Client.ListWithSYSVOL` over the single shared SMB2
    session while preserving deterministic order and aborting immediately on
    context cancellation even when `WithContinueOnError(true)` is set.
  - Bounded `smb.Store.Close()` share `Umount()` and session `Logoff()` with a
    2-second teardown timeout before closing the TCP connection.
  - Replaced per-comparison `strings.ToLower` allocations in `gpo.List`,
    `dfs.ListNamespaces`, and `dfs.ListLinks` sort comparators with zero-alloc
    `compareFoldASCII`.
- **Windows CI reliability (`v0.23.5`)**:
  - Matched Winsock `windows.WSAECONNRESET` / `windows.WSAECONNABORTED` on
    Windows in `pkg/ldapproxy.TestOversizedAndMalformedFramesNeverReachBackend`,
    added `runtime.GC()` and bounded O(1) handle-drift tolerance in
    `pkg/windowsplatform.TestPrivateStateExcludesDuplicateOwnersAndLeaksNoHandles`,
    and extended the logger drain budget in `cmd/adbind` observe tests under `-race`.

## 0.23.4 / AD SDK 0.65.4 - 2026-12-17

Tags: `v0.23.4` (application) and `ad/v0.65.4` (AD SDK; PKI module remains `pki/v0.2.0`).

CLI development defaults advance to `v0.23.4+dev`; release builds inject `v0.23.4`.
Consumers can pin `github.com/otuschhoff/adbind/ad v0.65.4`.

- **GPO SMB store defensive hardening (`ad/gpo/smb`)**:
  - Capped `Stat()`-driven upfront buffer preallocation in `smb.Store.ReadFile`
    to 1 MiB (`maxReadPrealloc`) so untrusted server-reported sizes cannot
    trigger 32 MiB upfront allocations.
  - Rejected all Unicode control characters (not only NUL) in `normalizeSMBPath`.

## 0.23.3 / AD SDK 0.65.3 - 2026-12-17

Tags: `v0.23.3` (application) and `ad/v0.65.3` (AD SDK; PKI module remains `pki/v0.2.0`).

CLI development defaults advance to `v0.23.3+dev`; release builds inject `v0.23.3`.
Consumers can pin `github.com/otuschhoff/adbind/ad v0.65.3`.

- **GPO & DFS serialization hardening and SDK leaf-boundary enforcement (`ad/gpo`, `ad/dfs`, `internal/librarycontract`)**:
  - Sanitized control characters (including CR/LF and NUL) in `gpo.FormatGPTINI`
    to prevent INI line injection when writing `GPT.INI`.
  - Hardened `dfs.EncodeTargetList` to require a valid `\\host\share` UNC path
    without control characters.
  - Added `cmp.Or(v.Properties.Name, v.Name)` fallback in
    `gpo.ParseEnvironmentVarsXML` and added `omitempty` to `PolicyFile.RawXML`
    and `SYSVOLDetails.DriveMaps`.
  - Enforced transport-free SDK leaf boundaries for `ad/gpo` and `ad/dfs`
    (forbidding `go-smb2.fork`, `ad/kerberos`, `ad/discovery`, and
    `ad/adclient`) in `internal/librarycontract`.

## 0.23.2 / AD SDK 0.65.2 - 2026-12-17

Tags: `v0.23.2` (application) and `ad/v0.65.2` (AD SDK; PKI module remains `pki/v0.2.0`).

CLI development defaults advance to `v0.23.2+dev`; release builds inject `v0.23.2`.
Consumers can pin `github.com/otuschhoff/adbind/ad v0.65.2`.

- **GPO & DFS LDAP validation and cleanup (`ad/gpo`, `ad/dfs`)**:
  - Validated `gpoDN` with `adldap.ParseDN` before querying in `gpo.BumpVersion`.
  - Canonicalized DN comparisons in `gpo.LinkToContainer` and
    `gpo.UnlinkFromContainer` via `adldap.DN.EqualFold` so RDN spacing
    differences do not duplicate links or miss removals.
  - Deduplicated optional `uint32` LDAP attribute parsing into
    `parseOptionalUint32`, unified `gpLinkLDAPPrefix` constants, switched
    `isSafeGPLinkDN` to `unicode.IsControl`, and documented `Options`
    precedence in `gpo.FormatGPLink`.
  - Sanitized domain inputs in `dfs.DecodeNamespace` and `dfs.DecodeLink` so
    unsafe strings containing `/`, `\`, or control characters do not produce
    malformed UNC `DFSPath` values.
- **Windows CI reliability (`v0.23.2`)**:
  - Accepted `syscall.ECONNABORTED` alongside `syscall.ECONNRESET` in
    `pkg/ldapproxy.TestOversizedAndMalformedFramesNeverReachBackend` when
    Windows resets a connection with unread bytes.

## 0.23.1 / AD SDK 0.65.1 - 2026-12-17

Tags: `v0.23.1` (application) and `ad/v0.65.1` (AD SDK; PKI module remains `pki/v0.2.0`).

CLI development defaults advance to `v0.23.1+dev`; release builds inject `v0.23.1`.
Consumers can pin `github.com/otuschhoff/adbind/ad v0.65.1`.

- **GPO & DFS parser hardening and allocation cleanup (`ad/gpo`, `ad/dfs`, `ad/kerberos`)**:
  - Added UTF-16LE/BE and UTF-8 BOM decoding in `gpo.ParseFile` so Windows
    UTF-16LE `GptTmpl.inf` and `scripts.ini` SYSVOL files parse accurately.
  - Made `gpo.ParseGPLink` match `[LDAP://` case-insensitively and replaced
    colon-concatenated map keys in `gpo.ParseScriptsINI` with a typed struct key.
  - Fixed `REG_MULTI_SZ` decoding/encoding in `gpo.ParseRegistryPOL` and
    `gpo.EncodeRegistryPOL` (embedded NUL ↔ `\n` with double-NUL termination),
    pre-scanned string lengths in `readPOLUTF16String`, and eliminated
    intermediate slice allocations in `appendPOLUTF16Z`.
  - Fixed `dfs.DecodeTargetList` slice-offset handling on leading NUL/whitespace
    bytes, avoided `string(raw)` copies on binary UTF-16LE blobs, and removed
    the redundant 5× outer scan in `findUTF16LEXMLOffset`.
  - Replaced custom `firstNonEmpty` in `ad/gpo/parse_gpp.go` with stdlib
    `cmp.Or` and removed redundant one-line wrapper helpers.
- **CI & Windows test compatibility (`v0.23.1`)**:
  - Updated `integration/library-consumers/{combined,kerberos,ldap}` module pins
    to `github.com/otuschhoff/gokrb5/v9 v9.6.0` and updated
    `pkg/windowsservice/foreground_windows_test.go` to pass `[]byte` to
    `kt.AddEntry`.

## 0.23.0 / AD SDK 0.65.0 / PKI 0.2.0 - 2026-12-16

Tags: `v0.23.0` (application), `ad/v0.65.0` (AD SDK), and `pki/v0.2.0` (PKI module).

CLI development defaults advance to `v0.23.0+dev`; release builds inject `v0.23.0`.
Consumers can pin `github.com/otuschhoff/adbind/ad v0.65.0` and
`github.com/otuschhoff/adbind/pki v0.2.0`.

- **Upgraded `github.com/otuschhoff/gokrb5/v9` from `v9.2.0` to `v9.6.0` (`ad`, `pki`, root)**:
  - Migrated password-based Kerberos client and keytab calls to `[]byte` password
    buffers with explicit `clear(...)` wiping across `ad/internal/credential`,
    `cmd/adctl`, `pkg/join`, `pkg/krb5`, and test suites.
  - Migrated `pkg/windowsservice` Kerberos failure classification to `errors.Is`
    against `krberror.Err*` sentinel errors.
- **GPO SMB2/3 & Kerberos SPNEGO hardening (`ad/kerberos`, `ad/gpo`, `ad/gpo/smb`)**:
  - Exported `kerberos.NewSPNEGOContextFromClient` and removed the duplicate
    `ad/gpo/smb/initiator.go`; bounded `SPNEGOContext.AcceptSecContext` response
    tokens to 1 MiB.
  - Released Kerberos leases and SPNEGO contexts immediately after `smb.Dial`
    completes session setup rather than retaining them until `Store.Close()`.
  - Pre-statted files in `smb.Store.ReadFile` to fail fast and preallocate
    buffers; bounded `smb.Store.WriteFile` and `gpo.FSStore.ReadFile` to
    exported `gpo.MaxSYSVOLFileBytes` (32 MiB).
  - Stopped permanently caching target DC hosts in `smb.Client` so DC failover
    works dynamically; serialized cold RootDSE domain discovery under mutex;
    failed fast on invalid `WithDomainBase`; added `smb.WithContinueOnError` for
    resilient `ListWithSYSVOL` across domains with orphaned GPOs.
  - Stopped sibling directory walks in `gpo.FetchSYSVOL` once truncated,
    omitted `PolicyFile.RawXML` for non-XML files, and replaced stringly-typed
    XML kind dispatch with a typed `xmlKind` enum.

## 0.22.3 / AD SDK 0.63.1 / PKI 0.1.5 - 2026-12-16

Tags: `v0.22.3` (application), `ad/v0.63.1` (AD SDK), and `pki/v0.1.5` (PKI module).

CLI development defaults advance to `v0.22.3+dev`; release builds inject `v0.22.3`.
Consumers can pin `github.com/otuschhoff/adbind/ad v0.63.1` and
`github.com/otuschhoff/adbind/pki v0.1.5`.

- **GPO SMB2/3 SYSVOL transport & high-level consumer client (`ad/gpo/smb`, `ad/kerberos`)**:
  - Added `(*kerberos.Lease).NewSPNEGOContext` and `*kerberos.SPNEGOContext` in
    `ad/kerberos/spnego.go` providing SPNEGO-framed DCE-style 3-leg Kerberos
    session setup for SMB2/3 without importing any SMB library into `ad/kerberos`.
  - Added `github.com/otuschhoff/adbind/ad/gpo/smb` (`Store`, `Dial`, `WrapShare`,
    `Client`, `NewClient`, `NewClientWithQuerier`) while preserving `ad/gpo`'s
    transport-free `FileStore` and `MutableFileStore` abstractions:
    - `*smb.Store` implements `gpo.FileStore` and `gpo.MutableFileStore` over
      Kerberos-authenticated SMB2/3 with signing required by default, optional
      SMB3 encryption, strict relative path validation, and bounded reads.
    - `*smb.Client` accepts an `*adclient.Client` (or `directory.Querier`) and
      auto-discovers `defaultNamingContext`, DNS domain, and target Domain
      Controller from RootDSE and discovery inventory, exposing `List`, `Get`,
      `FetchSYSVOL`, `GetWithSYSVOL`, `ListWithSYSVOL`, and `OpenSYSVOL`.
  - Simplified SYSVOL walk/parse helpers in `ad/gpo/sysvol.go` to keep all
    functions within cognitive-complexity limits.
- **SMB2 dependency security upgrade (`ad`, `pki`, root)**:
  - Upgraded `github.com/oiweiwei/go-smb2.fork` from `v1.0.2` to `v1.1.0`,
    picking up final `SESSION_SETUP` response signature verification when
    signing is required.

## 0.22.2 - 2026-12-16

Tag: `v0.22.2` (application; AD SDK remains `ad/v0.62.2` and PKI module remains `pki/v0.1.4`).

CLI development defaults advance to `v0.22.2+dev`; release builds inject `v0.22.2`.

- **File-size & cohesion refactoring (zero non-generated production files >1,000 lines)**:
  - Split oversized production files along responsibility boundaries with no
    behavior changes across `pkg/ldapclient` (`dns_optimize.go`, `auth_bind.go`,
    `queries.go`), `pkg/join` (`resolve.go`, `computer_account.go`,
    `keytab_artifacts.go`), `pkg/domain` (`ldap_pool.go`), `pkg/config`
    (`yaml_shape.go`, `proxy_logging.go`), `pkg/automount`
    (`publication_manifest_linux.go`, `publication_stage_linux.go`),
    `pkg/windowsinstall` (`install_actions_windows.go`, `install_os_windows.go`),
    `cmd/adbind` (`runtime_listeners_nonwindows.go`), `pkg/handlers`
    (`backend.go`), `internal/dcroute` (`selection.go`), and `cmd/strace-decode`
    (`request_decode.go`, `response_decode.go`, `packet_format.go`,
    `comparison_diff.go`).
  - Updated `integration/daemon/wbinfo_integration_test.go` (`//go:build integration`)
    to match current `protocol` and `handlers.NewHandler` APIs.

## 0.22.1 / PKI 0.1.4 - 2026-12-15

Tags: `v0.22.1` (application) and `pki/v0.1.4` (PKI module; AD SDK remains `ad/v0.62.2`).

CLI development defaults advance to `v0.22.1+dev`; release builds inject `v0.22.1`.
Consumers can pin `github.com/otuschhoff/adbind/pki v0.1.4`.

- **Project structure cleanup (`v0.22.1` / `pki/v0.1.4`)**:
  - Removed obsolete unbuilt root test scripts (`test_protocol.go`,
    `test_server.go`, `test_socket.go`, `test_wbinfo_server.go`).
  - Renamed `internal/krbdiag/main*.go` and `internal/dnsdiag/main*.go` to
    package-named files (`krbdiag.go`, `krbdiag_test.go`, `entrypoint_test.go`,
    `dnsdiag.go`, `dnsdiag_test.go`).
  - Consolidated `pkg/sitedetect` and `pkg/sitequery` into `pkg/site`, removed
    unused `pkg/sitemanager`, and moved test-only `pkg/integration` to
    `integration/daemon`.
  - Inlined the 16-line `pki/internal/text/encoding/utf16le` wrapper into
    `pki/wcce_codec.go` and removed `pki/internal/text`.

## 0.22.0 - 2026-12-15

Tag: `v0.22.0` (application; AD SDK remains `ad/v0.62.2` and PKI module remains `pki/v0.1.3`).

CLI development defaults advance to `v0.22.0+dev`; release builds inject `v0.22.0`.

- **Migrated `krbdiag` and `dnsdiag` into `adctl` subcommands**:
  - Replaced standalone `cmd/krbdiag` and `cmd/dnsdiag` binaries with internal
    packages (`internal/krbdiag`, `internal/dnsdiag`) wired into `adctl` as
    `adctl krbdiag` (`legacy-discovery`, `tgs <spn>`, `ccache`) and
    `adctl dnsdiag` (`live-test`).
  - Unified `adctl` signal handling on `internal/diagsignal.Run` so all `adctl`
    subcommands support graceful `SIGINT`/`SIGTERM` cancellation with signal
    restoration on first interrupt.
  - Updated `README.md`, `DNSDIAG.md`, and `.gitignore` to reflect the unified
    `adctl` CLI surface.

## 0.21.3 / PKI 0.1.3 - 2026-12-15

Tags: `v0.21.3` (application) and `pki/v0.1.3` (PKI module; AD SDK remains `ad/v0.62.2`).

CLI development defaults advance to `v0.21.3+dev`; release builds inject `v0.21.3`.
Consumers can pin `github.com/otuschhoff/adbind/pki v0.1.3`.

- **PKI transport & internal hardening (`pki/v0.1.3`)**:
  - `pki/internal/smb2` & `pki/icpr`: enabled `smb2.WithSign()` for MS-ICPR
    named-pipe connections, bounded `ErrNotActive` pipe-open retries with
    context cancellation and backoff, fixed connection/session/share leaks on
    partial `Connect` failures, switched TCP dial to `DialContext`, propagated
    `ctx` to Kerberos SPN fallback, cloned returned session keys, and added nil
    guards on `NamedPipe` accessors.
  - `pki/internal/msrpc/xcep`: restricted `NewClient` to `https://` URLs without
    userinfo, enforced `MinVersion: tls.VersionTLS12` on cloned transports,
    cloned `*tls.Config` in `WithTLSConfig`, removed unchecked
    `http.DefaultTransport` type assertion, truncated non-200 HTTP error
    snippets, eliminated double XML unmarshal on SOAP faults, and pre-sized
    SOAP envelope buffers.
  - `pki/enroll` & `pki/internal/spn` & `pki/internal/text/encoding/utf16le`:
    unified `WritePrivateKeyFile`, `WriteCertOutput`, and `WriteCRLOutput` on
    atomic symlink-refusing `0600` writes, capped CNAME fallback candidates with
    `ctx.Err()` checks, checked `bufio.Scanner.Err()` in `parseResolvConf`, and
    removed per-call `UTF16LECodec` wrapper allocations.
- **`cmd/adctl` PKI cleanup (`v0.21.3`)**:
  - Deduplicated `ownedKrbClients` tracking to prevent double `Destroy()` on
    cached interactive Kerberos clients, extracted `withADClient` with bounded
    `context.WithoutCancel` close timeouts, simplified `pkiMutedOrText`, and
    collapsed `csra approve`/`deny` subcommand wiring.

## 0.21.2 / SDK 0.62.2 / PKI 0.1.2 - 2026-12-15

Tags: `v0.21.2` (application), `ad/v0.62.2` (AD SDK), and `pki/v0.1.2` (PKI module).

CLI development defaults advance to `v0.21.2+dev`; release builds inject `v0.21.2`.
SDK consumers can pin `github.com/otuschhoff/adbind/ad v0.62.2` and
`github.com/otuschhoff/adbind/pki v0.1.2`.

- **PKI module (`pki/v0.1.2`) and `adctl pki` security & code-quality hardening**:
  - Capped server-reported counts (`CAINFO` cert/exit-module counts and CSRA
    `EnumViewColumn` pagination) to prevent OOM/DoS on malformed CA responses.
  - Added atomic, symlink-refusing `0600` private key writer
    `pki.WritePrivateKeyFile`, wiped discarded ECDSA key material before RSA
    fallback in `EnrollWithFallback`, and tracked/destroyed all owned Kerberos
    clients in `adctl pki` cleanup.
  - Added hex serial validation in `RevokeCertificate`, stderr warnings for
    `--level connect` and `--insecure`, bounded `context.WithoutCancel` cleanup
    for `Close`/`CloseView`, and nil guards on DCOM activation and session
    accessors.
  - Propagated CSRA column decode errors, respected `ctx.Err()` on optional WCCE
    property reads, bounded `parseAttrInt32` to `[math.MinInt32, math.MaxUint32]`,
    and removed per-comparison allocations in `ParseCATemplates`.
  - Split `pki/wcce_codec.go` and `cmd/adctl/pki_auth.go`, deduplicated WCCE
    cert/request/ping helpers and key-strength validation, and replaced magic
    protocol literals with named constants.
- **AD SDK (`ad/v0.62.2`) & CI archive qualification**:
  - `ad/multidc`: default nil `AlignmentOptions.Gates` to `NewKeyedLocks()` and
    deduplicate `roster` by canonical host in `ApplyAlignment`.
  - `internal/librarycontract`: included the nested `pki` module in SDK archive
    prerequisite preparation and replacement-free candidate archive tests.

## 0.21.1 / SDK 0.62.1 / PKI 0.1.1 - 2026-12-15

Tags: `v0.21.1` (application), `ad/v0.62.1` (AD SDK), and `pki/v0.1.1` (PKI module).

CLI development defaults advance to `v0.21.1+dev`; release builds inject `v0.21.1`.
SDK consumers can pin `github.com/otuschhoff/adbind/ad v0.62.1` and
`github.com/otuschhoff/adbind/pki v0.1.1`.

- **Switch LDAP dependency to `github.com/otuschhoff/ldap/v3 v3.5.1`**:
  - Replaced `github.com/go-ldap/ldap/v3` across the root application, `ad` SDK,
    `pki` module, and library consumer fixtures.
  - Dropped indirect `github.com/Azure/go-ntlmssp` and `github.com/google/uuid`
    dependencies from all module graphs (`ad/go.mod` now has zero indirect
    dependencies).
  - Updated library contract provenance gates (`internal/librarycontract`) to
    require `github.com/otuschhoff/ldap/v3 v3.5.1` and forbid
    `github.com/go-ldap/ldap`.
- **CI quality gate fixes**:
  - Guarded `pki-*` targets in `Makefile` with single-shell directory checks so
    quality-gate fixtures without a `pki/` directory pass cleanly, and aligned
    `internal/qualitygate/testdata/blocking-policy.yml` with `.golangci.yml`.

## 0.21.0 / SDK 0.62.0 / PKI 0.1.0 - 2026-12-15

Tags: `v0.21.0` (application), `ad/v0.62.0` (AD SDK), and `pki/v0.1.0` (PKI module).

CLI development defaults advance to `v0.21.0+dev`; release builds inject `v0.21.0`.
SDK consumers can pin `github.com/otuschhoff/adbind/ad v0.62.0` and
`github.com/otuschhoff/adbind/pki v0.1.0`.

- **New nested `github.com/otuschhoff/adbind/pki` ADCS client module (`pki/v0.1.0`)**:
  - High-level Active Directory Certificate Services client covering `MS-WCCE`,
    `MS-ICPR`, `MS-CSRA`, `MS-OCSPA`, and `MS-XCEP` over Kerberos/SPNEGO
    DCE/RPC and DCOM, including ADCS CA discovery, certificate template
    inspection, CSR enrollment/retrieval, CA database queries, request
    approve/deny/revoke, CRL publication, OCSP responder administration, and
    enrollment policy retrieval.
  - Integrated `pki-check-core` / `pki-quality` gates into `Makefile` and
    `.golangci.yml`.
- **New `adctl pki` subcommand tree (`cmd/adctl`)**:
  - Added `adctl pki discover`, `wcce` (`server-alive`, `ping`, `ping2`,
    `ca-cert`, `ca-prop`, `ca-prop-info`, `ca-info`, `ca-certs`, `crl`,
    `templates`, `request`, `request2`, `retrieve`, `enroll`, `probe`), `icpr`
    (`probe`, `request`, `retrieve`, `enroll`), `csra` (`roles`, `columns`,
    `list`, `approve`, `deny`, `revoke`, `publish-crl`), `ocspa` (`ping`,
    `roles`, `prop`, `hash-algs`, `probe`), and `xcep` (`policies`).
- **AD SDK (`ad/v0.62.0`) hardening and refinements**:
  - `ad/adtls`: enforce `clientTrust.VerifyClient` CA Allow/Deny selectors and
    leaf constraints during TLS handshakes via `ServerTLSConfig`
    `VerifyConnection`, require non-nil `serverCert.PrivateKey`, and deduplicate
    public-key strength extraction.
  - `ad/kerberos` & `ad/kerberos/gssapi`: add `NewAcceptorWithDecryptor` to
    synchronize keytab ticket decryption with `Acceptor.Close()` erasure,
    validate RFC 4120 `SeqNumber` bounds, enforce RFC 4752 zero max-buffer-size
    and reject unexpected `authzid`, and wrap underlying SASL parse/verify
    errors.
  - `ad/directory`: enforce `[0, math.MaxInt32]` bounds and exhaustion checks in
    `AllocatePOSIXID`, guard nil `ctx`/`Querier` in `PlanMemberDesiredState`,
    and unify UAC `ACCOUNTDISABLE` decoding via `syntax.ParseUserAccountControl`.
  - `ad/multidc`: preserve `Replica` and propagate `ctx.Err()` for skipped
    replicas in `StrictRead`, and preserve underlying `ParseDN` errors in
    `ReadDesiredStateBaseline`.
  - Consolidates SDK features added in `ad/v0.43.0`–`ad/v0.61.0` (`ad/multidc`,
    `ad/adclient.ControllerPin`, `ad/directory` WhoAmI/POSIX/matrix/desired-state
    helpers, `ad/syntax` UAC/time/formatting helpers, `ad/schema` attribute rules,
    and `ad/kerberos/prompt.Confirm`).

## 0.20.4 / SDK 0.30.4 - 2026-12-14

Tags: `v0.20.4` (application) and `ad/v0.30.4` (SDK).

CLI development defaults advance to `v0.20.4+dev`; release builds inject `v0.20.4`.
SDK consumers can pin `github.com/otuschhoff/adbind/ad v0.30.4`.

- Server-side mTLS/GSSAPI authentication and reusable CLI/telemetry helpers
  across `ad/adtls`, `ad/kerberos`, `ad/kerberos/gssapi`, `ad/discovery`, and
  `ad/adcli`:
  - `ad/adtls`:
    - Add `(*PreparedTrust).VerifyClient(peerCerts, now, opts)` enforcing leaf
      non-CA/KeyUsage/ClientAuth EKU and CA Allow/Deny SHA-256 selectors.
    - Add `ServerTLSConfig(serverCert, clientTrust, opts)` with TLS 1.2+ floor
      and `RequireClientCert` / `VerifyClientCertIfGiven` wiring.
    - Add `ExtractClientPrincipal(cert)` (AD UPN/PKINIT SAN -> Email SAN -> DNS
      SAN -> CN), `ChainCertificates(state)` for deduplicated chain inspection,
      and `TLSStrengthAssessment.VerifiedChainBits`.
  - `ad/kerberos` & `ad/kerberos/gssapi`:
    - Add server-side Kerberos GSSAPI acceptor (`kerberos.NewAcceptor`,
      `Acceptor`, `AcceptorOptions`, `AcceptorSession`, `gssapi.NewAcceptor`)
      verifying `AP-REQ` tokens against a private service keytab, issuing
      mutual-auth `AP-REP`, and completing RFC 4752 SASL negotiation.
    - Add `ValidateRealm(raw)`, `ValidateSPN(raw)`,
      `(TicketMetadata).HasSSPIContext()`, and
      `(TicketMetadata).AssessStrength()` (`TicketStrengthAssessment`).
  - `ad/discovery`:
    - Add `(InventoryEvent).Clone()` for safe callback slice retention.
  - `ad/adcli`:
    - Add `NewLogger(level, format, output)` for standardized CLI `slog` setup.

## 0.20.3 / SDK 0.30.3 - 2026-12-11

Tags: `v0.20.3` (application) and `ad/v0.30.3` (SDK).

CLI development defaults advance to `v0.20.3+dev`; release builds inject `v0.20.3`.
SDK consumers can pin `github.com/otuschhoff/adbind/ad v0.30.3`.

- Small CLI credential-selection helpers across `ad/kerberos`, `ad/kerberos/keytab`, and `ad/adcli`:
  - `ad/kerberos`: add `(Options).SourcePath(Source) string` returning the configured credential file path (`Keytab`, `CCache`, or `ClientCertFile`) for file-backed sources.
  - `ad/adcli`: add `IsFatalFallbackError(ctx, err) bool` to centralize SDK/context short-circuit checks during credential-backend and principal fallback loops.
  - `ad/kerberos/keytab`: add `InspectAccountPrincipals(path, realm)` combining private keytab inspection and single-component account principal enumeration.

## 0.20.2 / SDK 0.30.2 - 2026-12-11

Tags: `v0.20.2` (application) and `ad/v0.30.2` (SDK).

CLI development defaults advance to `v0.20.2+dev`; release builds inject `v0.20.2`.
SDK consumers can pin `github.com/otuschhoff/adbind/ad v0.30.2`.

- Ergonomics, JSON metadata, and hook-forwarding refinements across `ad/adcli`,
  `ad/adclient`, and `ad/adtls`:
  - `ad/adcli`:
    - Add `PasswordPromptConfig`, `PromptPasswordCredentials(ctx, cfg)`, and
      exported `OpLocalUserLookup`/`OpCredentialPrompt` operation constants for
      interactive Kerberos password prompting with principal normalization,
      `CurrentUser` default lookup, panic-safe password zeroing, terminal
      lifecycle cleanup, and `observe.Hooks` completion events.
    - Refine `ClientConfig.Build` leaf hook inheritance to forward `Observe` and
      `Logger` without duplicating `Exchange`/`Trace`/`SecurityContext`
      diagnostics already forwarded by `adclient.NewAD`.
  - `ad/adclient`:
    - Export `(*Client).DiagnoseDNS(ctx, err)` to delegate `*addns.ResolutionError`
      diagnostics to the owned `addns.Client` while returning `nil` on non-DNS
      errors, and make `(*Client).DNS()` nil-receiver safe.
  - `ad/adtls`:
    - Add `(*PreparedTrust).Matches(ServerTrust) bool` for safe cached trust
      reuse, accept `certificate-sha256:` as a `ParseCASelector` alias for
      `cert-sha256:`, and add explicit `json` struct tags to `CertificateInfo`
      and `ServerVerificationInfo`.

## 0.20.1 / SDK 0.30.1 - 2026-12-11

Tags: `v0.20.1` (application) and `ad/v0.30.1` (SDK).

CLI development defaults advance to `v0.20.1+dev`; release builds inject `v0.20.1`.
SDK consumers can pin `github.com/otuschhoff/adbind/ad v0.30.1`.

- Follow-up validation, allocation, and hygiene fixes across `ad/adcli`,
  `ad/kerberos`, `ad/adtls`, `ad/adclient`, and `ad/directory`:
  - `ad/adcli`:
    - Canonicalize and validate `CredentialConfig.Principal` against `Realm`
      via `keytab.NormalizePrincipal` in `CredentialConfig.Build`.
    - Start `Discovery.Hooks` from zero `observe.Hooks{}` in `ClientConfig.Build`
      so caller component tags do not suppress `"discovery"` tagging.
    - Fail closed in `ClientConfig.Build` when `DNSDiagnostic != nil` without
      `DNSProbeZone`.
  - `ad/kerberos`:
    - Reject NUL bytes in `ConfigurePKINIT` paths and clear any previously set
      `opts.ClientCertificate` on success.
  - `ad/adtls`, `ad/adclient`, `ad/directory`:
    - Eliminate per-selector string concatenation allocations in
      `ParseCASelectorLists` via shared `parseSHA256Digest`.
    - Remove redundant `slices.Clone` in `adclient.(*Client).LookupHost` and
      extract attribute/objectClass constants in `ad/directory/mail.go`.

## 0.20.0 / SDK 0.30.0 - 2026-12-11

Tags: `v0.20.0` (application) and `ad/v0.30.0` (SDK).

CLI development defaults advance to `v0.20.0+dev`; release builds inject `v0.20.0`.
SDK consumers can pin `github.com/otuschhoff/adbind/ad v0.30.0`.

- Add Tier 1 reusable helpers across existing `ad/` packages and introduce the
  opt-in `ad/adcli` leaf package for flag-library-agnostic AD CLI setup:
  - `ad/dns`:
    - Export `NormalizeHostname(s string) (string, error)` (reusing
      `ad/internal/dnsname`; rejects empty strings, IP literals, >253 chars,
      invalid labels, and whitespace).
  - `ad/directory`:
    - Export `CanonicalMailbox` and `LookupCanonicalMailbox(ctx, finder, principal, realm)`
      distinguishing mail-less computer accounts (`IsComputer: true`) from
      missing mailboxes (`ErrMissingAttribute`).
  - `ad/adclient`:
    - Export `(*Client).LookupHost(ctx, host)` and
      `(*Client).LookupCanonicalMailbox(ctx, principal, realm, raceCandidates)`
      supporting both ordinary and single-use raced lookups under
      `SearchOptions{SingleNamingContext: true}`.
  - `ad/kerberos`, `ad/kerberos/keytab`, `ad/kerberos/prompt`:
    - Export `kerberos.ResolveFileCCacheFlag(flag)` and
      `kerberos.ConfigurePKINIT(opts, certFile, keyFile, caFile)`.
    - Export `keytab.NormalizePrincipal(raw, realm)`.
    - Export `prompt.NormalizeUsername(raw)`.
  - `ad/adtls`:
    - Export `ParseCASelectorLists(allowCert, denyCert, allowSPKI, denySPKI)`.
  - `ad/adcli` (new opt-in leaf package):
    - Export `CredentialConfig` (`Validate`, `Build`, `FallbackAttempts`),
      `ClientConfig` (`Build`), `DNSFailureSummary`, and
      `SummarizeDNSFailure(err, domain, realm)`.

## 0.19.2 / SDK 0.29.2 - 2026-12-11

Tags: `v0.19.2` (application) and `ad/v0.29.2` (SDK).

CLI development defaults advance to `v0.19.2+dev`; release builds inject `v0.19.2`.
SDK consumers can pin `github.com/otuschhoff/adbind/ad v0.29.2`.

- Tighten `ad/adtls` `AssessTLSStrength` fallback anchor check:
  - Only treat a trailing self-signed certificate in `PeerCertificates` (when
    `VerifiedChains` is empty) as an anchor if it cryptographically signed the
    preceding certificate (`peerChainHasVerifiedAnchor`), and clarify
    `CipherStrength` godoc on symmetric-only NIST SP 800-57 scoring.

## 0.19.1 / SDK 0.29.1 - 2026-12-11

Tags: `v0.19.1` (application) and `ad/v0.29.1` (SDK).

CLI development defaults advance to `v0.19.1+dev`; release builds inject `v0.19.1`.
SDK consumers can pin `github.com/otuschhoff/adbind/ad v0.29.1`.

- Follow-up security, allocation, and maintainability fixes in `ad/adtls` and `ad/adtest`:
  - `ad/adtls`:
    - Check signatures across all non-anchor certificates when `AssessTLSStrength`
      falls back to `PeerCertificates` (avoiding skipping an intermediate CA's
      signature algorithm when `VerifiedChains` is empty).
    - Reject empty/truncated `ed25519.PublicKey` values in `PublicKeyStrength`
      and fall back to `ECDSA-<bits>` when an ECDSA curve omits `Name`.
    - Split out allocation-free `publicKeyStrengthBits` for chain evaluation,
      reuse pre-computed `CertificateInfo` in `selectClientCertificate`, and
      consolidate `verifyServerConnection`'s parameters into `serverVerifyConfig`.
  - `ad/adtest`:
    - Return `LDAPResultProtocolError` `ExtendedResponse` before closing on
      unsupported `ExtendedRequest` OIDs.

## 0.19.0 / SDK 0.29.0 - 2026-12-11

Tags: `v0.19.0` (application) and `ad/v0.29.0` (SDK).

CLI development defaults advance to `v0.19.0+dev`; release builds inject `v0.19.0`.
SDK consumers can pin `github.com/otuschhoff/adbind/ad v0.29.0`.

- Harden `ad/adtest` StartTLS and add NIST SP 800-57 TLS strength assessment +
  handshake callbacks in `ad/adtls`:
  - `ad/adtest`:
    - Enforce mutual exclusion between `Options.Plaintext` and
      `Options.StartTLS`.
    - Reject pre-StartTLS bind/search requests with
      `LDAPResultConfidentialityRequired` and duplicate StartTLS extended
      requests on upgraded connections with `LDAPResultOperationsError`.
  - `ad/adtls`:
    - Compute `CertificateInfo.ClassicalKeyStrength` using NIST SP 800-57
      Part 1 Rev. 5 Table 2 classical strength tiers (`80`, `112`, `128`,
      `192`, `256`) and export `PublicKeyStrength`, `SignatureStrength`,
      `CipherStrength`, `KeyExchangeStrength` (including hybrid ML-KEM
      classical components and TLS 1.2 RSA key transport),
      `TLSStrengthAssessment`, and `AssessTLSStrength`.
    - Add `ConfigOptions.OnVerified func(tls.ConnectionState, ServerVerificationInfo) error`
      so callers can inspect verified handshakes and abort on fatal output/policy
      errors.
    - Populate `HandshakeEvidence.ClientCertificate()` immediately at
      `TLSConfig` construction time (and preserve it when the server does not
      send a `CertificateRequest`).
- Upgrade active Go toolchain pins to Go `1.26.12` (addressing `govulncheck`
  stdlib advisories `GO-2026-7049` and `GO-2026-7039`).

## 0.18.1 / SDK 0.28.1 - 2026-12-11

Tags: `v0.18.1` (application) and `ad/v0.28.1` (SDK).

CLI development defaults advance to `v0.18.1+dev`; release builds inject `v0.18.1`.
SDK consumers can pin `github.com/otuschhoff/adbind/ad v0.28.1`.

- Follow-up security and allocation fixes in `ad/adtls`:
  - Restrict `InsecureAllowUnverifiableIssuer` supplied-path candidate anchors
    to top-level supplied CAs (excluding intermediates signed by another
    supplied CA) so a `Deny` selector on a supplied root cannot be bypassed via
    a truncated `[leaf, intermediate]` chain.
  - Propagate `x509.UnknownAuthorityError` from `verifyWithExpiryGrace` into
    `verifyWithUnverifiableIssuer` so expired leaves within grace under an
    unknown supplied CA work when both `ExpiredServerCertificateGrace` and
    `InsecureAllowUnverifiableIssuer` are enabled.
  - Tighten `ParseCABundlePEM` line-ending whitespace handling (rejecting
    embedded `\r` before trailing spaces), remove redundant `slices.Clone` on
    `pem.Decode` output, avoid empty intermediate `x509.CertPool` allocations,
    and deduplicate `extendLeafForGrace` / `isSelfSigned` helpers.

## 0.18.0 / SDK 0.28.0 - 2026-12-11

Tags: `v0.18.0` (application) and `ad/v0.28.0` (SDK).

CLI development defaults advance to `v0.18.0+dev`; release builds inject `v0.18.0`.
SDK consumers can pin `github.com/otuschhoff/adbind/ad v0.28.0`.

- Harden `ad/adtls` PEM bundle framing, client-cert isolation, and server trust-policy verification:
  - `ParseCABundlePEM`: enforce strict per-block `-----BEGIN CERTIFICATE-----` /
    `-----END CERTIFICATE-----` framing so malformed blocks, non-whitespace junk,
    mismatched/nested markers, or PEM headers before, between, or after valid
    certificates are always rejected.
  - `CloneClientCertificate`: clone DER bytes before `x509.ParseCertificate` so
    `cloned.Leaf.Raw` never aliases caller-owned input slices.
  - `PrepareTrust`: fail closed when `Mode == RootsSystem` (including default)
    is given non-empty `Certificates`; accept RFC 5280 signing CAs with omitted
    `KeyUsage == 0`; include `ios` alongside `windows`/`darwin` for
    `ErrFeatureUnavailable` expiry-grace checks; clone input CA DER slices before
    parsing.
  - Leaf-only `ExpiredServerCertificateGrace`: keep `VerifyOptions.CurrentTime`
    at `now`, reject `leaf.IsCA` under grace, and extend only a shallow copy of
    the leaf's `NotAfter` so intermediate and root CAs remain strictly validated
    at `now`.
  - Cryptographic supplied-path verification for
    `InsecureAllowUnverifiableIssuer`: verify self-signed leaves or peer-supplied
    signing-CA chains cryptographically and enforce CA allow/deny policy on the
    verified chains.
  - Anchor-scoped `Allow` & CA validity/`Deny` enforcement: `Allow` selectors
    must match the verified chain's trust anchor; `Deny` selectors and
    `[NotBefore, NotAfter]` validity at `now` apply to every CA in the chain
    (or the self-signed leaf when `len(chain) == 1`).
  - Export `(*PreparedTrust).VerifyPeer(peer []*x509.Certificate, serverName string, now time.Time) (ServerVerificationInfo, error)`
    for direct trust-policy verification without a live TLS socket.

## 0.17.1 / SDK 0.27.1 - 2026-12-11

Tags: `v0.17.1` (application) and `ad/v0.27.1` (SDK).

CLI development defaults advance to `v0.17.1+dev`; release builds inject `v0.17.1`.
SDK consumers can pin `github.com/otuschhoff/adbind/ad v0.27.1`.

- Hardening, performance, and maintainability improvements across `ad/adtls`,
  `ad/ldap`, `ad/adclient`, `ad/kerberos`, and `ad/internal`:
  - `ad/adtls`:
    - Eliminate $O(N^2)$ string copying in `ParseCABundlePEM` (`bytes.TrimSpace`),
      duplicate `chain[0]` parsing in `CloneClientCertificate`, deep-cloning inside
      `ValidateClientCertificate`, per-handshake `CertPool.Clone()`, and double
      `leaf.Verify` when standard TLS verification already populated
      `cs.VerifiedChains`.
    - Export `ErrClientCertificateInvalid`, `ErrCAPolicyRejected`,
      `ClientCertificateGetter`, and `(*PreparedTrust).HasCustomPolicy`.
    - Align `ClientCertPKINIT` EKU validation with `gokrb5` (Smartcard Logon or
      PKINIT + ClientAuth), guard expiry-grace backdate against `NotBefore`,
      reset per-handshake client-cert evidence in `VerifyConnection`, and remove
      unused struct fields.
  - `ad/kerberos`:
    - Hash the full client certificate chain in `SourcePKINIT` cache digests so
      intermediate CA rotation invalidates cached credentials.
    - Reject `PKINITTrust` carrying unsupported custom TLS policy fields
      (`HasCustomPolicy()`) in `kerberos.New` instead of silently ignoring them.
    - Route `AuthenticatePKINIT` through `adtls.CloneClientCertificate` for
      typed-nil signer protection.
  - `ad/internal/ldaptransport`, `ad/ldap`, `ad/adclient`, `ad/internal/testpki`:
    - Consolidate `dialBounded`'s parameter list into an unexported `dialConfig`,
      reuse `adtls.ClientCertificateGetter` in `ad/ldap`, replace inline protocol
      string literals with constants, and deduplicate test PKI helpers into
      `ad/internal/testpki`.

## 0.17.0 / SDK 0.27.0 - 2026-12-11

Tags: `v0.17.0` (application) and `ad/v0.27.0` (SDK).

CLI development defaults advance to `v0.17.0+dev`; release builds inject `v0.17.0`.
SDK consumers can pin `github.com/otuschhoff/adbind/ad v0.27.0`.

- Add X.509 client-certificate authentication across TLS policy, LDAPS mTLS +
  SASL `EXTERNAL`, and Kerberos PKINIT (`[MS-PKCA]` / RFC 4556) in
  `github.com/otuschhoff/adbind/ad`:
  - `ad/adtls` (new leaf package):
    - Hardened client-certificate and CA loading: `LoadClientCertificate`,
      `CloneClientCertificate`, `ValidateClientCertificate` (`ClientCertTLS`,
      `ClientCertPKINIT`), `ExtractCertificatePrincipals` (AD UPN SAN
      `1.3.6.1.4.1.311.20.2.3` and PKINIT SAN `1.3.6.1.5.2.2`),
      `LoadCABundle`, and `ParseCABundlePEM`.
    - Server trust policy & verification: `RootMode` (`RootsSystem`,
      `RootsAppend`, `RootsReplace`), `CASelectorKind` (`CACertificateSHA256`,
      `CASPKISHA256`), `CASelector`, `ParseCASelector`, `ServerTrust`,
      `ErrFeatureUnavailable`, `PreparedTrust`, `PrepareTrust`, `ConfigOptions`,
      `ServerVerificationInfo`, `CertificateInfo`, `DescribeCertificate`,
      `HandshakeEvidence`, and `TLSConfig`.
  - `ad/ldap` and `ad/adclient`:
    - Add optional `ClientCertificate *tls.Certificate` and `ExternalBind bool`
      on `ldap.Options`, `adclient.Options`, and `adclient.ADOptions` for direct
      LDAPS mTLS + SASL `EXTERNAL` bind without breaking existing GSSAPI /
      Kerberos paths.
    - Extend `ad/adtest.Options` with `ClientCAs` / `ClientAuth` and
      `adtest.BindRequest` with `PeerCertificates`.
  - `ad/kerberos`:
    - Add `SourcePKINIT` (`"pkinit"`) and `Options` fields `ClientCertificate`,
      `ClientCertFile`, `ClientKeyFile`, and `PKINITTrust` implementing RFC 4556
      / `[MS-PKCA]` AS-REQ/AS-REP TGT acquisition returning a standard
      `*kerberos.Lease`.

## 0.16.0 / SDK 0.26.0 - 2026-12-11

Tags: `v0.16.0` (application) and `ad/v0.26.0` (SDK).

CLI development defaults advance to `v0.16.0+dev`; release builds inject `v0.16.0`.
SDK consumers can pin `github.com/otuschhoff/adbind/ad v0.26.0`.

- Complete RootDSE metadata projection and add `secdesc` ACE/SACL helpers in
  `github.com/otuschhoff/adbind/ad`:
  - `ad/schema`:
    - Add `RootDSESchemaNamingContext`, `RootDSEServerName`,
      `RootDSEDomainFunctionality`, `RootDSEForestFunctionality`,
      `RootDSEDomainControllerFunctionality`, and `RootDSEIsGlobalCatalogReady`.
  - `ad/directory`:
    - Extend `RootDSEMetadata` (and `DecodeRootDSE` / `ReadRootDSE*`) with
      `SchemaNamingContext`, `ServerName`, `Site`, `DomainFunctionality`,
      `ForestFunctionality`, `DomainControllerFunctionality` (validated as
      ASCII decimal digits), and `IsGlobalCatalogReady bool`.
    - Add `SiteFromServerDN(serverDN string) string`.
    - Add `WriteSACL(ctx, mutator, dn, sd) error` using
      `LDAP_SERVER_SD_FLAGS_OID=8` (`SACL`), sharing `writeSecurityDescriptor`
      with `WriteDACL` (with typed-nil `Mutator` guard and DN trimming).
  - `ad/secdesc`:
    - Export `IsDenyACEType(aceType uint8) bool`, `NewACE`, `EqualACE`, and
      `InsertACECanonical` (single-allocation canonical insertion with
      non-inherited duplicate detection).

## 0.15.0 / SDK 0.25.0 - 2026-12-10

Tags: `v0.15.0` (application) and `ad/v0.25.0` (SDK).

CLI development defaults advance to `v0.15.0+dev`; release builds inject `v0.15.0`.
SDK consumers can pin `github.com/otuschhoff/adbind/ad v0.25.0`.

- Add generic AD container resolution, Plan → Apply move planning, fuzzy
  principal matching/classification, domain base DN helpers, `Session.ClientFor`,
  and additional syntax decoders to `github.com/otuschhoff/adbind/ad`:
  - `ad/ldap` (and re-exported in `ad/adclient`):
    - Add `DomainBaseDNString(dnsDomain string) (string, error)` and
      `ParseDomainBaseDN(dnsDomain string) (*DN, error)`.
  - `ad/directory`:
    - Add container resolution and read-only move planning:
      `ParseContainerDN` (full DN, relative DN, and slash-separated OU paths),
      `ResolveContainer` (verifying `organizationalUnit`/`container`/`builtinDomain`
      and canonical server DN), `MovePlan`, and `PlanMove` (validating ≥ 2 RDNs,
      domain containment, non-descendant target, and `SameParent`).
    - Add fuzzy principal matching and classification: `PrincipalKind`,
      `MatchOptions`, `ErrTooManyMatches`, `TooManyMatchesError`,
      `MatchPrincipals` (SID, DN, collapsed wildcards, exact-SAM preference,
      `ResultSizeLimitExceeded` mapping), `ClassifyObjectClass`, and `GroupKind`.
  - `ad/adclient`:
    - Add `(*Session).ClientFor(ctx, dryRun, writeProfile)` returning `Pinned()`
      + no-op cleanup on dry-run or `OpenWritablePin` + `writable.Close` on
      writes, plus nil-receiver safety on `OpenWritablePin`.
  - `ad/syntax`:
    - Add `LookupSAMAccountType(uint32) (string, bool)` and
      `DecodeGroupTypeLabels(uint32) []string` alongside existing
      `DecodeSAMAccountType`, `DecodeInstanceType`, and `DecodeGroupType`.
  - `ad/kerberos`:
    - Use POSIX `path.Clean` for non-Windows ccache paths in
      `cleanAbsoluteCCachePath` (fixing Windows runner validation of Darwin
      ccache paths).
- Upgrade Go dependencies across root, `ad/` SDK, and `integration/library-consumers/*`
  (`gokrb5/v9 v9.2.0`, `asn1-ber v1.5.8`, `go-ntlmssp v0.1.1`, `x/crypto v0.61.0`,
  `x/net v0.65.0`, `x/sys v0.51.0`, `x/term v0.49.0`, `bbolt v1.5.1`,
  `cobra v1.10.2`, `pflag v1.1.0`, `go-systemd v22.8.0`, `go-winio v0.6.4`,
  `color v1.19.0`).

## 0.14.0 / SDK 0.24.0 - 2026-12-10

Tags: `v0.14.0` (application) and `ad/v0.24.0` (SDK).

CLI development defaults advance to `v0.14.0+dev`; release builds inject `v0.14.0`.
SDK consumers can pin `github.com/otuschhoff/adbind/ad v0.24.0`.

- Expand `github.com/otuschhoff/adbind/ad` with high-leverage AD/LDAP
  primitives so downstream apps never need to hand-wire entry decoding,
  batched DN lookups, structured user/group searches, attribute diffs,
  session lifecycle orchestration, or Exchange/ISO attribute formatters:
  - `ad/ldap`:
    - Add ergonomic typed accessors on `*Entry`: `Text`, `Texts`, `Bytes`
      (rejecting multivalued/duplicated/ranged attributes), `AllBytes`,
      `Int64`, `Uint32` (handling signed AD 32-bit flags), `GUID` (rejecting
      all-zero GUIDs), and `SID`.
  - `ad/directory`:
    - Add batched DN resolution: `ResolveDNs` (validates/canonicalizes DNs,
      filters out-of-domain DNs, deduplicates, queries in batches of 32).
    - Add structured search & selector resolution: `SearchUsers`
      (`UserSearchOptions`), `SearchGroups` (`GroupSearchOptions`),
      `ResolveSelector` (`ObjectKind`, supporting `guid:`, `dn:`, `sam:`,
      `upn:`, `sid:`, bare DNs, and flexible search with exact SAM/UPN
      preference), `ResolvePrincipal`, and `IsNotFound`.
    - Add generic LDAP attribute diff & patch helpers: `AttrAction`
      (`AttrSet`, `AttrAdd`, `AttrRemove`), `AttributeOp`,
      `PlanAttributeChanges` (idempotent diffing), and `ApplyAttributeChanges`
      (validating `MutationApplied`).
    - Add `Querier`-first `*Query` overloads: `ReadDomainMetadataQuery`,
      `ListDomainControllersQuery`, `ListDomainControllersWithSitesQuery`,
      `EffectiveGroupUsersQuery`, `EffectiveUserGroupsQuery`,
      `ReadTokenGroupsQuery`, `ResolveSIDsQuery`,
      `ReadSecurityDescriptorQuery`, and `ReadRangedValuesQuery`.
  - `ad/adclient`:
    - Add high-level authenticated session builder: `OpenSession`
      (`SessionOptions`, `SessionAuthSource`, `Session`, `SessionEvidence`,
      `SessionAttempt`) unifying `NewAD`, credential acquisition (`auto`
      keytab → ccache → password/prompt with retries and zeroing), identity
      verification, `ConnectPinned`, optional `SaveTGTWithPolicy`,
      `OpenWritablePin`, and idempotent `Close`.
  - `ad/syntax`:
    - Add `DecodeCountryCode`, `DecodeRecipientDisplayType`,
      `DecodeTextMessagingState`, `GroupCategoryLabel`, `FormatGroupType`,
      `FormatSystemFlags`, `FormatFlagsWithRemainder`, and `FormatRawBytes`,
      and wire them into `FormatAttributeValue`.

## 0.13.1 / SDK 0.23.1 - 2026-12-10

Tags: `v0.13.1` (application) and `ad/v0.23.1` (SDK).

CLI development defaults advance to `v0.13.1+dev`; release builds inject `v0.13.1`.
SDK consumers can pin `github.com/otuschhoff/adbind/ad v0.23.1`.

- Harden and refine `ad/hostinfo`:
  - Validate DNS syntax inside `HostDomain` via shared `normalizeDNSName` so
    malformed names (e.g. double dots or whitespace) return `""`.
  - Bound total `/etc/resolv.conf` reads to 256 KiB (failing closed and joining
    any `Close()` error), reduce initial scanner buffer from 64 KiB to 4 KiB,
    and avoid per-line `strings.Fields` allocations on non-matching directives.
  - Bound `GetComputerNameExW` buffer resize retries on Windows and require
    strictly growing buffer sizes on `ERROR_MORE_DATA`.

## 0.13.0 / SDK 0.23.0 - 2026-12-10

Tags: `v0.13.0` (application) and `ad/v0.23.0` (SDK).

CLI development defaults advance to `v0.13.0+dev`; release builds inject `v0.13.0`.
SDK consumers can pin `github.com/otuschhoff/adbind/ad v0.23.0`.

- Add opt-in leaf package `ad/hostinfo` to `github.com/otuschhoff/adbind/ad`
  for cross-platform host FQDN and AD DNS domain discovery without implicit
  host integration in `adclient.NewAD`:
  - Exports `ErrHostDomainUnavailable`, `HostInfo` (`FQDN`, `Domain`),
    `HostDomain(host string) string`, `PlatformHostname() (string, error)`,
    `PlatformDomain() (string, error)`, and
    `DiscoverHost(ctx context.Context, domainOverride string) (HostInfo, error)`.
  - Linux / macOS: `os.Hostname()` and `/etc/resolv.conf` parsing (`search` and
    `domain` directives, stripping `#` and `;` comments in either order, last
    matching directive's first domain, preserving both scan and `Close()` errors
    via `errors.Join` and failing closed on close error).
  - Windows: `kernel32.dll` `GetComputerNameExW` (`ComputerNameDnsFullyQualified`
    and `ComputerNameDnsDomain`).
  - Unsupported platforms (`!linux && !darwin && !windows`): fail closed with
    `ErrHostDomainUnavailable`.
  - Fail-closed DNS validation via `ad/internal/dnsname`, ignoring `localdomain`
    and `localhost` suffixes, normalizing explicit overrides without consulting
    the OS suffix, and preserving caller context cancellation.

## 0.12.1 / SDK 0.22.1 - 2026-12-10

Tags: `v0.12.1` (application) and `ad/v0.22.1` (SDK).

CLI development defaults advance to `v0.12.1+dev`; release builds inject `v0.12.1`.
SDK consumers can pin `github.com/otuschhoff/adbind/ad v0.22.1`.

- Harden and refine `ad/directory` and `ad/adclient` primitives introduced in
  `ad/v0.22.0`:
  - `ad/directory`:
    - Canonicalize RFC 4514 DN keys via parsed RDNs in `ModifyGroupMembers` and
      `WalkMemberOf` to prevent spacing/escaping bypasses on overlap detection,
      deduplication, and cycle tracking; deduplicate per-node `memberOf` edges;
      trim `groupDN` consistently; zero popped queue slots; preallocate
      direct/indirect edge slices; and sort with zero-allocation `compareFold`.
    - Guard `SearcherFromQuerier` and control conversion against typed-nil
      interfaces, validate BER octet-string control values and `ctx != nil`,
      and deduplicate base-object ranged attribute lookups.
    - Enforce AD's 32-bit signed integer upper bound (`math.MaxInt32`) on
      `uidNumber`/`gidNumber` and make `ListUsedUIDNumbers` /
      `ListUsedGIDNumbers` collision resolution deterministic.
  - `ad/adclient`:
    - Add `(*EndpointLocker).LockContext` backed by a 1-buffered channel so
      `FanOut` honors `ctx.Done()` while waiting for per-DC serialization.
    - Require nonzero discovered port and cap merged addresses at
      `discovery.MaxAddresses` in `ReconcileReplicaRoster`, reject unknown-role
      controllers in `RosterFromDomainControllers`, short-circuit `ConnectPinned`
      on `ErrClosed` / `ErrAuthenticationInvalidated`, and deduplicate hostname
      normalization.

## 0.12.0 / SDK 0.22.0 - 2026-12-10

Tags: `v0.12.0` (application) and `ad/v0.22.0` (SDK).

CLI development defaults advance to `v0.12.0+dev`; release builds inject `v0.12.0`.
SDK consumers can pin `github.com/otuschhoff/adbind/ad v0.22.0`.

- Reduce downstream AD/LDAP boilerplate across `ad/directory`, `ad/adclient`,
  `ad/kerberos`, and `ad/secdesc` so callers never need to import
  `go-ldap/ldap/v3`:
  - `ad/directory`:
    - Add `SearcherFromQuerier(q Querier) Searcher` converting
      `*ldap.SearchRequest` ↔ `adldap.SearchRequest` (preserving `Controls`
      such as `SDFlagsControl`, `Scope`, `DerefAliases`, `SizeLimit`,
      `TimeLimit`, `TypesOnly`, `ReadProfile`, and `*adclient.SearchView`
      options such as `SingleNamingContext: true`).
    - Add `ModifyGroupMembers` (atomic `MutationAddValues` /
      `MutationDeleteValues` on `member`, never replacing `member`) and
      `ReadDirectMembers` (base lookup + `ReadRangedValues` with GUID drift
      verification).
    - Add `WalkMemberOf` (`WalkOptions`, `MemberOfEdge`, `MemberOfGraph`,
      `ErrWalkLimitExceeded`) for bounded iterative transitive `memberOf`
      traversal with domain-NC scoping, cycle detection, and `MaxGroups` /
      `MaxLinks` caps.
    - Add RFC 2307 / POSIX helpers: `ListUsedUIDNumbers`, `ListUsedGIDNumbers`,
      `SetUserPOSIXAttributes` (`POSIXUserAttributes`), and `SetGroupGIDNumber`.
  - `ad/adclient`:
    - Add multi-DC replica roster & reconciliation primitives: `ReplicaRole`,
      `ReplicaEntry`, `ReconciledController`, `RosterReconciliation`,
      `ParseReplicaRoster`, `RosterFromDomainControllers`, and
      `ReconcileReplicaRoster`.
    - Add `(*Client).ConnectPinned` (`ConnectPinnedOptions`) to refresh
      topology and return the first healthy, RootDSE-verified pinned DC client.
    - Add `FanOut[T]` (`FanOutOptions`, `FanOutResult[T]`, `EndpointLocker`)
      for bounded concurrent per-DC execution with per-endpoint timeouts and
      optional per-DC serialization.
  - `ad/kerberos`:
    - Reject relative paths in `ResolveFileCCache` /
      `ResolveFileCCacheDetailed` explicit overrides (e.g. `"FILE:relative"` or
      `"relative"`) with `Source: CCacheSourceOverride, Reason: "relative_path"`
      and `ErrCCacheDestination` instead of resolving against CWD.
  - `ad/secdesc`:
    - Add `LookupWellKnownSID(name string) (SID, string, bool)` for
      case-insensitive reverse lookup of well-known Windows SID names.

## 0.11.1 / SDK 0.21.1 - 2026-12-10

Tags: `v0.11.1` (application) and `ad/v0.21.1` (SDK).

CLI development defaults advance to `v0.11.1+dev`; release builds inject `v0.11.1`.
SDK consumers can pin `github.com/otuschhoff/adbind/ad v0.21.1`.

- Harden and refine `ad/kerberos/prompt`:
  - Flush TTY input queues on echo disable/restore (`TCSETSF` on Linux,
    `TIOCSETAF` on macOS) and disable echo before writing the password prompt
    label to eliminate early-keystroke echo races.
  - Add foreground process-group check (`TIOCGPGRP == Getpgrp()`) on macOS
    matching Linux, and handle `POLLIN|POLLHUP` without dropping buffered data.
  - Eliminate early-cancellation race on Windows `ReadConsole` by retrying
    `CancelIoEx` until the blocked read returns, return unwrapped `io.EOF` from
    `windowsTerminal.Read`, and size `decodeUTF16Bytes` to exact UTF-8 length.
  - Reject control/escape characters in `Notice`, `ExpectedPrincipal`, `Domain`,
    and `Realm` before writing to the terminal; make `Close()` idempotent;
    handle partial reads and `\r\n` in Unix canonical username reads; use
    accurate platform prompt hints (`Esc` only on Unix); and remove per-byte
    `PollFd` slice allocation and duplicated validation/read loops.

## 0.11.0 / SDK 0.21.0 - 2026-12-10

Tags: `v0.11.0` (application) and `ad/v0.21.0` (SDK).

CLI development defaults advance to `v0.11.0+dev`; release builds inject `v0.11.0`.
SDK consumers can pin `github.com/otuschhoff/adbind/ad v0.21.0`.

- Enhance `ad/kerberos/prompt` with cross-platform terminal support, explicit
  realm handling, injectable `Terminal`, and prompt lifecycle hooks:
  - Cross-platform controlling terminals: adds `darwin` (`/dev/tty` with
    `TIOCGETA`/`TIOCSETA` + `unix.Poll` cancellation) and `windows`
    (`CONIN$`/`CONOUT$` with `GetConsoleMode` console check, `ReadConsole`, and
    `CancelIoEx` cancellation, plus native `DETACHED_PROCESS` test); retains
    `ErrNoTerminal` on unsupported platforms.
  - Explicit `Realm` and username normalization: adds `PasswordRequest.Realm`
    (uppercase override, allowed without `Domain`), normalizes
    `os/user.Current().Username` by stripping `DOMAIN\`/`host/` prefixes and
    `@suffix`, and accepts both bare usernames and case-insensitively matching
    `user@realm` principals while rejecting mismatched realms with
    `ErrInvalidUsername`.
  - Injectable terminal API: exports `Terminal`, `OpenTerminal() (Terminal, error)`,
    and `PasswordWithTerminal(ctx, term, req)`, treating any write error or
    short write as fatal before reading credentials and zeroing partial
    password bytes on every error path.
  - Optional prompt customization: adds `SuppressPersistNotice`,
    `OnPasswordPrompt`, and `Notice` to `PasswordRequest` while keeping
    `Password(ctx, req)` defaults backwards-compatible.

## 0.10.0 / SDK 0.20.0 - 2026-12-10

Tags: `v0.10.0` (application) and `ad/v0.20.0` (SDK).

CLI development defaults advance to `v0.10.0+dev`; release builds inject `v0.10.0`.
SDK consumers can pin `github.com/otuschhoff/adbind/ad v0.20.0`.

- Add opt-in leaf package `ad/kerberos/prompt` to `github.com/otuschhoff/adbind/ad`
  for interactive controlling-terminal (`/dev/tty`) Kerberos password prompting
  without coupling `ad/adclient`, `ad/kerberos`, `ad/ldap`, `ad/directory`, or
  `ad/discovery` to terminal/TTY behavior:
  - Exports `ErrNoTerminal`, `ErrEmptyPassword`, `ErrInvalidUsername`,
    `PasswordRequest`, `ValidUsername(username string) bool`, and
    `Password(ctx context.Context, req PasswordRequest) (string, []byte, error)`.
  - On Linux: verifies foreground `/dev/tty` (`TIOCGPGRP == Getpgrp()`), honors
    `ctx` cancellation via `unix.Poll` on reads and writes, uses noncanonical
    no-echo mode (`ISIG` preserved, `TCSETSF` restored on exit) supporting
    immediate `Esc` or empty-Enter username switching, UTF-8 backspace, line
    kill, retry/non-persistence notices, and internal buffer zeroing.
  - On non-Linux (`!linux`): returns `ErrNoTerminal`.

## 0.9.5 / SDK 0.19.5 - 2026-12-10

Tags: `v0.9.5` (application) and `ad/v0.19.5` (SDK).

CLI development defaults advance to `v0.9.5+dev`; release builds inject `v0.9.5`.
SDK consumers can pin `github.com/otuschhoff/adbind/ad v0.19.5`.

- Expand `github.com/otuschhoff/adbind/ad` with reusable AD membership,
  security-descriptor, syntax, mutation, verified pinning, filter-builder, and
  typed object projection primitives:
  - `ad/directory`:
    - Membership resolution: `ResolvePrimaryGroupSID`, batched `ResolveSIDs`
      (32 per query), `EffectiveGroupUsers` and `EffectiveUserGroups`
      (combining `LDAP_MATCHING_RULE_IN_CHAIN` with `primaryGroupID` across
      nested same-domain groups with bounded `MembershipOptions`), and
      `ReadTokenGroups`.
    - Security descriptor I/O: `Mutator`, `ReadSecurityDescriptor`, and
      `WriteDACL` (with `SDFlagsControl(4)`).
    - Standard AD object mutations: `MoveObject` (same-domain + self/descendant
      validation, escaped RDN preservation), `RenameGroup`,
      `SetUserAccountState`, `UnlockUser`, `SetUserAccountExpiry`, and
      `ResetUserPassword` (atomic `unicodePwd` + enable/unlock/must-change +
      encoded buffer zeroing).
    - Filter builders: `FilterUsers`, `FilterGroups`, `FilterComputers`,
      `FilterAccounts`, `FilterDisabledAccounts`, `FilterGroupScope`,
      `FilterGroupCategory`, `FilterBitAnd`, `FilterBitOr`, `FilterInChain`,
      `FilterEquals`, `FilterPrefix`, `FilterSubstring`, `FilterBinaryEquals`,
      `FilterObjectGUID`, `FilterObjectSID`, `FilterAnd`, `FilterOr`,
      `FilterNot`.
    - Site-enriched DC inventory: `DomainController.Site` and
      `ListDomainControllersWithSites`.
    - First-class typed object projections with `Default*Attributes()`,
      `Decode*()`, and `Read*`/`List*`: `UserDetails` (`Enabled()`,
      `Locked()`, POSIX fields), `GroupDetails` (`Scope`, `Category`),
      `Computer`, `OrganizationalUnit`, `Contact`, `Site`, `Subnet`, and
      `Netgroup`.
  - `ad/secdesc`: add `WellKnownSIDName`, `WellKnownSchemaGUIDName`,
    `LookupSchemaGUID`, `ParseAccessMask`, `ACETypeName`, `FormatACEFlags`,
    and `InspectDACLRights`.
  - `ad/syntax`: add `DecodeLogonHours`, `DecodeBinaryFileTime`, and
    `FormatAttributeValue`.
  - `ad/ldap` & `ad/adclient`: add `MutationModifyDN` (`NewRDN`,
    `DeleteOldRDN`, `NewSuperior`), `(*Client).DirectoryMutator()`,
    `PinEndpointOptions`, and `(*Client).PinEndpoint` (verified RootDSE
    `DNSHostName` and `DefaultNamingContext` pinning).
  - `ad/adtest`: add `Options.StartTLS` support for StartTLS upgrade tests.

## 0.9.4 / SDK 0.19.4 - 2026-12-10

Tags: `v0.9.4` (application) and `ad/v0.19.4` (SDK).

CLI development defaults advance to `v0.9.4+dev`; release builds inject `v0.9.4`.
SDK consumers can pin `github.com/otuschhoff/adbind/ad v0.19.4`.

- Eliminate remaining downstream `go-ldap/ldap/v3` and `asn1-ber` test/API
  dependencies in `github.com/otuschhoff/adbind/ad`:
  - `ad/directory`: add `go-ldap`-free `Querier` interface (satisfied by
    `adclient.Client`, `adclient.RaceClient`, `adclient.SearchView`, and
    `ad/ldap.Client`) along with `FindUniqueQuery`, `RootDSEQuery`, and
    `ReadRootDSEQuery`.
  - `ad/adtest`: export a supported in-process fake LDAP/LDAPS DC test server
    (`New`, `NewEntry`, `CACertPEM`, `Trust`, `DialContext`, `Listen`,
    `Requests`, `BindCount`, `ConnectionCount`, `Close`) with built-in 3-step
    SASL GSSAPI bind, automatic paging response controls, referral emission,
    configurable delays, and synthetic `NewBinder` / `NewAuthenticator` helpers
    with zero `go-ldap`/`asn1-ber` types in its public API.
  - `ad/kerberos`:
    - Classify legacy 3DES IANA enctypes `DES_EDE3_CBC_ENV_OID` (`15`) and
      `DES3_CBC_SHA1_KD` (`16`) as `EnctypeStrengthLegacy` (with 192-bit
      nominal key size).
    - Normalize explicit relative `override` paths (e.g. `./cache`,
      `FILE:./cache`) via `filepath.Abs` consistently across Linux, `darwin`,
      and `windows` in `ResolveFileCCache` / `ResolveFileCCacheDetailed`, while
      keeping `KRB5CCNAME` and `krb5.conf` fail-closed on relative paths.

## 0.9.3 / SDK 0.19.3 - 2026-12-10

Tags: `v0.9.3` (application) and `ad/v0.19.3` (SDK).

CLI development defaults advance to `v0.9.3+dev`; release builds inject `v0.9.3`.
SDK consumers can pin `github.com/otuschhoff/adbind/ad v0.19.3`.

- Add Active Directory syntax, ranged-retrieval, DACL, domain metadata, and
  fixed-lease authentication utilities to `github.com/otuschhoff/adbind/ad`:
  - `ad/syntax`: add pure, bounded codecs for Windows FILETIME
    (`ParseFileTime`, `FormatFileTime`), AD GeneralizedTime
    (`ParseGeneralizedTime`), negative 100ns AD duration intervals
    (`ParseADDuration`), mixed-endian `objectGUID` (`DecodeGUID`, `EncodeGUID`,
    `FormatGUID`), bitmask flag decoders (`DecodeFlags`,
    `DecodeUserAccountControl`, `DecodeGroupType`, `DecodeInstanceType`,
    `DecodeSupportedEncryptionTypes`, `DecodeSystemFlags`,
    `DecodeSAMAccountType`), and single-allocation UTF-16LE `unicodePwd`
    encoding (`EncodeUnicodePwd`).
  - `ad/schema`, `ad/ldap`, & `ad/adclient`: export AD extensible matching-rule
    OID constants (`MatchingRuleBitAnd`, `MatchingRuleBitOr`,
    `MatchingRuleInChain`) and single-allocation `EscapeBinaryFilter`.
  - `ad/secdesc`: export standard/AD access-mask constants (`RightCreateChild`
    .. `RightGenericRead`), `FormatAccessMask`, `DecodeGUID` / `(GUID).Bytes()`,
    and stable `SortCanonicalDACL`.
  - `ad/directory`:
    - Add `ReadRangedValues` with `RangedOptions` (`MaxPages`, `MaxValues`),
      `ErrRangedLimitExceeded`, and `ErrRangedObjectDrift` (per-page
      `objectGUID` drift verification and deleted-object `ErrNotFound`).
    - Add `FunctionalLevelName`, `ReadDomainMetadata` (domain SID/GUID,
      functional level, password/lockout policy, and `CN=Partitions` NetBIOS
      name), and `ListDomainControllers` (writable DC vs RODC classification).
  - `ad/adclient`: add `NewFixedLeaseAuthenticator` adapting a single
    already-acquired `*kerberos.Lease` into an `adclient.Authenticator` with
    fixed generation `1` and generation-context revocation.

## 0.9.2 / SDK 0.19.2 - 2026-12-10

Tags: `v0.9.2` (application) and `ad/v0.19.2` (SDK).

CLI development defaults advance to `v0.9.2+dev`; release builds inject `v0.9.2`.
SDK consumers can pin `github.com/otuschhoff/adbind/ad v0.19.2`.

- `ad/directory`:
  - Support RFC 5321/5322 quoted local-parts (e.g. `"john doe"@example.com`,
    `"a@b"@example.com`) in `CanonicalMail` while preserving stored spelling
    and strict fail-closed validation.
  - Export `Values(entry, name)` and `HasObjectClass(entry, class)` for strict
    multi-valued attribute and `objectClass` inspection.
- `ad/kerberos`:
  - Export `APOptionMutualRequired` and `InitMutualSecContext` so callers can
    request mutual authentication without importing `gokrb5/v9/iana/flags`.
  - Add `EnctypeStrength` (`EnctypeStrengthModern`, `EnctypeStrengthLegacy`,
    `EnctypeStrengthUnknown`), `(EnctypeMetadata).Strength()`, and
    `ClassifyEnctype(id)` without exposing `gokrb5` etype packages.
  - Support cross-platform read-only `FILE:` ccache path resolution in
    `ResolveFileCCache` / `ResolveFileCCacheDetailed` on `darwin` (with
    `/tmp/krb5cc_<euid>` fallback) and `windows` (distinguishing drive letters
    such as `C:\...` from unsupported ccache schemes).
- `ad/kerberos/keytab`:
  - Add `AccountPrincipals(entries, realm)` to enumerate deduplicated,
    order-preserving single-component user/machine account principals.
- `ad/addns`:
  - Add `ParseBootstrap(servers)` to parse `IP` (default port 53) or `IP:port`
    bootstrap DNS servers with port-0, unspecified, multicast, and IPv4-mapped
    IPv6 rejection.
- `ad/adclient`:
  - Add `(*Client).WithSingleUseRace(ctx, options, fn)` to run a single-use
    racing view with guaranteed `context.WithoutCancel` cleanup (including on
    panic) and joined close errors.
- Fix Windows CI test setup in `cmd/adbind/observe_test.go` (protected DACL
  log directory creation) and `pkg/persist/read_cache_test.go` (expiry timing
  margin and `t.Cleanup` store close).

## 0.9.1 / SDK 0.19.1 - 2026-12-10

Tags: `v0.9.1` (application) and `ad/v0.19.1` (SDK).

CLI development defaults advance to `v0.9.1+dev`; release builds inject `v0.9.1`.
SDK consumers can pin `github.com/otuschhoff/adbind/ad v0.19.1`.

- Add generic Active Directory / LDAP protocol primitives and pure-Go binary
  codecs to `github.com/otuschhoff/adbind/ad` with zero `go-ldap` leakage in
  public signatures:
  - `ad/ldap` & `ad/adclient`: export AD/RFC 4528 control OIDs
    (`ControlOIDShowDeleted`, `ControlOIDSDFlags`, `ControlOIDAssertion`),
    builders/decoders (`ShowDeletedControl`, `SDFlagsControl`,
    `DecodeSDFlagsControl`, `EncodeObjectVersionAssertion`,
    `ObjectVersionAssertionControl`, `ToMutationControl`), RFC 4514 DN helpers
    (`EscapeDNValue`, `FormatRDNs`, `(*DN).Parent`, `ParentDN`), write/precondition
    result codes (`ResultNoSuchAttribute`, `ResultAttributeOrValueExists`,
    `ResultAssertionFailed`), and `NewResultError` for unit tests.
  - `ad/dnsrecord`: add pure-Go `[MS-DNSP]` `dnsRecord` binary encoder/decoder
    supporting `A`, `AAAA`, `CNAME`, `PTR`, `SRV`, `TXT`, `MX`, `NS`, `SOA`,
    `ZERO` tombstones, unknown `RawData`, and `DNS_COUNT_NAME` wire names.
  - `ad/secdesc`: add pure-Go `[MS-DTYP]` self-relative `nTSecurityDescriptor`
    binary encoder/decoder (`Decode`, `Encode`, `DecodeSID`, `EncodeSID`,
    `ParseSID`, `ParseGUID`) covering Owner/Group SIDs, control flags,
    DACL/SACL, standard/object/callback ACEs, and NULL vs. empty DACLs.
  - `ad/adclient`: add `WaitForReplication` and `IsTransientReplicationError`
    to wait for AD replication convergence with bounded backoff.
- Scope Linux mount path constants (`pathProcMountInfo`, `pathEtcFstab`) in
  `pkg/automount/constants_linux.go` to fix Windows CI lint runs.

## 0.9.0 / SDK 0.19.0 - 2026-12-10

Tags: `v0.9.0` (application) and `ad/v0.19.0` (SDK).

CLI development defaults advance to `v0.9.0+dev`; release builds inject `v0.9.0`.
SDK consumers can pin `github.com/otuschhoff/adbind/ad v0.19.0`.

- Add ADCS PKI Enrollment Services discovery API to the nested AD SDK
  (`github.com/otuschhoff/adbind/ad`):
  - `ad/schema`: add `ObjectClassPKIEnrollmentService` and attribute wire-name
    constants (`AttrCN`, `AttrDisplayName`, `AttrDNSHostName`,
    `AttrCertificateTemplates`, `AttrCACertificate`, `AttrCACertificateDN`,
    `AttrFlags`).
  - `ad/directory`: add caller-owned `EnrollmentService`, pure decoder
    `DecodeEnrollmentService` (with defensive slice copies and `ErrMissingAttribute`
    / `ErrAmbiguousAttribute` / `ErrIncompleteAttribute` / `ErrMalformed`
    validation), `EnrollmentServicesBaseDN`, `ListEnrollmentServices` (with
    explicit or RootDSE-discovered `configurationNamingContext`, deterministic
    sorting, and empty result on `LDAPResultNoSuchObject`), and
    `FindEnrollmentServicesByHost` / `FilterEnrollmentServicesByHost` (case-
    insensitive FQDN, trailing-dot, and single-label shortname host matching).
  - Composable directly with `adclient.Client`, `adclient.RaceClient`, and
    `adclient.SearchView` via `directory.Searcher`.

## 0.8.6 / SDK 0.18.2 - 2026-12-10

Tags: `v0.8.6` (application) and `ad/v0.18.2` (SDK).

CLI development defaults advance to `v0.8.6+dev`; release builds inject `v0.8.6`.
SDK consumers can pin `github.com/otuschhoff/adbind/ad v0.18.2`.

- Upgrade `github.com/otuschhoff/gokrb5` from `v8.6.1` to `v9.0.1` across the
  nested AD SDK (`ad/`), root daemon module, and all integration consumer
  modules.
- Adopt the nested `ad/` SDK across daemon and diagnostic packages:
  - Migrate `cmd/dnsdiag` SRV probing to `ad/dns` + `ad/observe` and
    `cmd/krbdiag` to `ad/kerberos` + `ad/ldap` + `ad/observe`.
  - Migrate `pkg/windowsjoin`, `pkg/automount`, `pkg/join` verification, and
    `pkg/domain` (`dc_scanner`, `query_scope`, `query_metadata`, `proxy_bind`)
    onto `ad/kerberos`, `ad/ldap`, `ad/directory`, `ad/discovery`, `ad/schema`,
    and `ad/observe`.
  - Plumb `(*logging.Logger).Slog()` and `ad/observe.Hooks` through `cmd/adbind`,
    `pkg/domain`, and `pkg/windowsservice`, and retire 2,544 LOC of redundant
    concrete client wrappers in `pkg/ldap`, `pkg/ldapclient`, and `pkg/krb5`.
- Reduce hot-path heap allocations across cold identity rebuilds and persistent
  store lookups:
  - Add a direct CBOR byte-string map decoder for `ldapcache.IdentityRecord`
    and fast ASCII DN/case-fold paths (`scan_decode` -84.2% B/op, -76.0%
    allocs/op; `domain_from_dn` -96.1% B/op; `index_records` -85.3% allocs/op).
  - Add a bounded, revision-fenced read cache and negative-entry cache to
    `pkg/persist` (`StoreLookup/warm` -57.6% B/op; `StoreLookup/missing`
    -98.8% B/op, -94.7% allocs/op).
- Remove the legacy Samba `net getlocalsid` subprocess fallback from
  `pkg/domain/trust_scanner.go`.
- Code quality, error-handling, and maintainability cleanup across root and
  `ad/`:
  - Eliminate all production `prealloc`, `perfsprint`, `modernize`, `nilnil`,
    `funlen`, and `cyclop > 20` findings.
  - Replace magic numbers and repeated string literals with colocated constants
    (root prod `mnd` 1,178 → 578, `goconst` 153 → 67; `ad/` prod `mnd`/`goconst`
    cleared).
  - Prune redundant production `//nolint:` directives (503 → 371, -26.2%) with
    contextual `%w` wrapping and reorder `ad/` methods (`funcorder` 130 → 49,
    -62.3%).
- Store daemon bbolt cache payloads as CBOR in `adbind-cbor-v1.db`. The
  daemon leaves existing JSON caches untouched and rebuilds from an empty
  cache; it does not migrate or read the old format.

- Isolate the native Windows certificate-chain handle probe in its own copy of
  the race-instrumented test binary with one scheduler processor for its
  already-sequential workload. Preserve all trust/revocation checks, ten
  warmups, fifty success/failure cycles and the original two-handle tolerance;
  unrelated transport/runtime handles must not contaminate the process-wide
  count. Repeat the isolated probe ten times early in both Windows CI jobs.

- Use loopback TCP buffering for synthetic broker TLS certificate-rejection
  fixtures. Unbuffered `net.Pipe` can deadlock simultaneous server-flight and
  client-alert writes until the operation expires, consuming repeated SDK race
  budgets. Require the actual typed certificate/hostname errors, retaining
  original operation deadlines, suite timeouts and repetition counts.

- Advance all active build, CI and consumer toolchain pins to Go 1.26.11 to
  fix reachable standard-library vulnerability GO-2026-6859, which caused the
  latest Linux vulnerability gates to fail. Keep the Go 1.26.0 language minimum,
  existing security gates and immutable published SDK tags unchanged. Consumers
  building SDK v0.9.0 should explicitly select the patched toolchain.

- Reserve a randomized loopback port usable by both UDP and TCP before running
  the native DNS fallback fixture. Retry bounded, logged reservation failures
  instead of assuming Windows permits UDP on a TCP-selected ephemeral port;
  DNS fallback assertions and production transports are unchanged.
- Run the DNS host-policy failure matrix under Go's synthetic clock. Preserve
  the 50 ms attempt budget and every failure-category assertion while preventing
  Windows race-detector scheduling delays from turning valid in-memory replies
  into unrelated attempt timeouts.
  Apply the same clock isolation to the 100 ms provisional-negative and endpoint
  health fixtures, preserving timeout causes, independently valid answers and
  older-versus-newer health completion ownership.
- Allow the complete Windows CI job 60 minutes instead of 40 for prerequisite
  setup, packaging, native tests and all repeated race/shuffle passes. Individual
  test alarms, repeat counts, both Windows platforms and all Linux gates remain
  unchanged.
- Enforce absolute read-race deadlines even if the context cancellation callback
  has not run yet. Reject late admission, retry, hedge and winner publication;
  retain loser cancellation, joining and result disposal. This fixes a native
  Windows LDAP deadline regression without loosening its assertions.

## SDK 0.18.1 - 2026-12-09

Tag: `ad/v0.18.1` (SDK only).

- Upgrade `github.com/otuschhoff/gokrb5/v8` to `v8.6.1` across the SDK, root
  module, and integration consumer modules.
- Delegate Linux `kerberos.ResolveFileCCache` and
  `kerberos.ResolveFileCCacheDetailed` resolution to `gokrb5`'s
  `credentials.ResolveDefaultCCache`, removing duplicated `krb5.conf` parsing
  and scheme/token classification code while preserving redacted
  `CCacheResolution` diagnostics and absolute-path `KRB5_CONFIG` validation.
- Fall back to the MIT Kerberos Linux default `/tmp/krb5cc_<euid>` with
  `CCacheSourceDefault` when `override` and `KRB5CCNAME` are unset and
  `krb5.conf` is valid without `default_ccache_name` or `/etc/krb5.conf` is
  absent (`KRB5_CONFIG` unset), without creating cache files on disk.
- Honor MIT-compatible `include`/`includedir` drop-ins (failing closed on
  drop-ins that configure non-FILE caches such as `KCM:` and on `module`
  directives) and fail closed on explicit missing/unreadable/malformed
  `KRB5_CONFIG`, unreadable `/etc/krb5.conf`, unsupported schemes, relative
  paths, and unexpandable tokens.

## SDK 0.18.0 - 2026-12-09

Tag: `ad/v0.18.0` (SDK only).

- Add redacted, low-cardinality `Reason` classification on `observe.Event`,
  `observe.ExchangeEvent`, and `observe.TraceEvent` (and `observe.Hooks.Logger`
  output when non-empty) via `observe.Reasoner`, `observe.WithReason`, and
  `observe.Reason`. Surface failure categories for `ccache_write_back`
  (`conflict`, `unsafe_path`, `permission_denied`, `principal_mismatch`,
  `unsupported_cache`, `invalid_cache`, `publish_failed`), Kerberos/KDC
  exchanges (RFC 4120 `KDC_ERR_*` / `KRB_AP_ERR_*` codes), LDAP result codes
  (`invalidCredentials`, `insufficientAccessRights`, `operationsError`, etc.),
  and TLS verification/handshake errors without leaking secrets or PII.
- Tag `observe.Hooks.Logger` records with subsystem `component` attributes
  (`dns`, `discovery`, `kerberos`, `gssapi`, `ldap`, `adclient`) via
  `Hooks.WithComponent` and `Hooks.InheritLogger`, log non-canceled failures
  and deadlines at `slog.LevelWarn` instead of `slog.LevelDebug`, and suppress
  parent logger duplication in `Hooks.WithExchanges` so a single `*slog.Logger`
  on `ADOptions.Hooks` emits cleanly without duplicate exchange logs.
- Add `kerberos.ResolveFileCCacheDetailed` returning `CCacheResolution` with
  the inspected source (`override`, `KRB5CCNAME`, `KRB5_CONFIG`, `none`),
  resolved FILE path, and redacted failure reason (`unsupported_scheme:<SCHEME>`,
  `relative_path`, `krb5_conf_unset`, `krb5_conf_unreadable`,
  `unexpanded_username_token`, etc.) while keeping `ResolveFileCCache` intact.
- Add `observe.SecurityContextEvent`, `Hooks.SecurityContext`, and
  `Hooks.SecurityContextCompleted` to report GSSAPI/SSPI security context
  setup (`target_spn`, `tls_channel_binding`, `cache_hit`, `enctype`,
  `enctype_id`, `outcome`, `reason`, `duration`) from
  `(*kerberos.Lease).NewSecurityContextWithTLS` under `component=gssapi`.
- Add context-aware DNS summary callbacks `dns.Options.SummaryContext` and
  `adclient.ADOptions.DNSSummaryContext` for `slog.*Context` correlation while
  preserving `Summary` and `DNSSummary`.

## SDK 0.17.0 - 2026-12-05

Tag: `ad/v0.17.0` (SDK only).

- Random cleanup.

## SDK 0.16.0 - 2026-12-04

Tag: `ad/v0.16.0` (SDK only).

- Build LDAP queries with SDK-owned requests, scopes, and binary controls.
  The new `Query` methods preserve paging, naming-context restrictions,
  critical controls, deadline handling, and endpoint provenance. Existing
  go-ldap search methods remain available.
- Parse and compare DNs, inspect their RDNs, escape and validate filters,
  and match LDAP result codes without importing go-ldap in consumer code.
- Add context to non-Linux Kerberos FILE-cache read errors while preserving
  the underlying cause, fixing the native Windows SDK lint failure.

## SDK 0.15.0 - 2026-12-04

Tag: `ad/v0.15.0` (SDK only).

- On Linux, use cancellable POSIX record locks for Kerberos FILE cache
  reads and writes. Add `(*kerberos.Lease).SaveTGTInPlace` for callers
  coordinating with readers and appenders on the same inode. Existing
  atomic TGT save policies remain available. In-place rewrites are not
  crash-atomic, and neither mode protects against external path replacement.
- Reuse valid service tickets from a same-principal FILE cache before
  contacting the KDC. Opt in with `kerberos.Options.CCacheWriteBack` to
  append newly acquired service tickets to a FILE v4 cache without
  discarding other records. A write-back failure is observable and does
  not invalidate the acquired ticket.
- Verify concurrent append and fresh-process cache reopen with synthetic
  fixtures. MIT `klist` 1.21.3 reads both the saved TGT and appended service
  ticket. Protected LDAP bind against an isolated live realm remains pending.

## SDK 0.14.0 - 2026-12-02

Tag: `ad/v0.14.0` (SDK only).

- Add `(*kerberos.Lease).SaveTGTWithPolicy` for opt-in Linux FILE cache
  updates. Create-or-merge saves the original password-acquired TGT while
  preserving unrelated records and retaining a newer usable TGT. Explicit
  replacement discards unrelated records in a valid same-principal cache.
  `Lease.SaveTGT` remains create-only.
- Report whether the cache was created, updated, or left unchanged, and
  distinguish conflicts from invalid caches, unsafe destinations, and
  principal mismatches. Updates publish atomically and coordinate SDK
  writers; callers must exclude non-cooperating Kerberos writers.
- Verify cache-only reopen in a separate process with synthetic fixtures.
  Protected LDAP bind against an isolated live realm remains pending.

## SDK 0.13.0 - 2026-12-02

Tag: `ad/v0.13.0` (SDK only).

- Add CGO-free Linux FILE cache persistence through `(*kerberos.Lease).SaveTGT`.
  It explicitly saves the original password-acquired TGT, without contacting
  the KDC or storing service tickets. Publication is atomic and create-only;
  existing entries are never opened or replaced.
- Add `kerberos.ResolveFileCCache` for selecting an explicit override,
  `KRB5CCNAME`, or a supported configured Linux default without opening the
  cache. Existing credential discovery behavior is unchanged.
- Upgrade the pure-Go Kerberos backend to `gokrb5/v8 v8.5.4` for FILE
  serialization. Offline tests verify that a reopened cache can obtain an
  LDAP service ticket without a password or keytab. Fresh-process protected
  LDAP bind in an isolated realm remains pending.
- Document coordinated updates of SDK-managed caches as a proposal only;
  this release does not update existing caches.

## SDK 0.12.0 - 2026-12-01

Tag: `ad/v0.12.0` (SDK only).

- **Breaking:** remove every `ad/compat` package, including test fixtures.
  Update both application and test imports before upgrading. See the
  [SDK migration guide](ad/README.md#migrating-to-v0120).
- Add caller-owned protocol building blocks for protected LDAP sockets,
  ticket-backed GSSAPI, and Windows SSPI exchanges. Share bounded DNS exchange
  and host resolution without moving daemon routing or credential lifecycle
  into the SDK.
- Includes typed RootDSE and machine-account reads and public LDAP trust
  constructors from the intervening SDK releases.

## SDK 0.9.0 - 2026-11-12

Tag: `ad/v0.9.0` (SDK only; Phase 6a mutation prerequisite).

- Add explicitly enabled bounded Add/Modify/Delete APIs to the fixed-endpoint
  LDAP owner and the pinned broker-backed AD facade. Copy binary values and
  controls before I/O, preserve critical controls, and enforce finite operation
  deadlines and attribute/value/conservative-frame capacities.
- Track physical transmission below TLS/GSS sealing and join pending writes
  before distinguishing not-sent, confirmed applied, confirmed rejected and
  possibly-applied outcomes. Preserve correlated result codes despite later
  cancellation, revocation, malformed extensions, duplicates or cleanup errors;
  retain typed transport/protection/protocol/authentication causes.
- Never replay unknown outcomes, follow referrals, fail over after dispatch,
  expose pooled handles, synthesize credentials or perform dual/shadow writes.
  Failed dispatched facade mutations terminate their pinned lane; receipts
  preserve actual endpoint/socket provenance.
- Qualify protected synthetic wire ownership, exact bounds, failures, broker
  admission/generation/drain and no-replay behavior. Existing reads remain
  unchanged. No live AD writes, DNS/user-creation migration or opsctl membership
  integration is included. See the SDK README for public usage, outcome-driven
  handling, rollback and interoperability limitations.

## SDK 0.8.9 - 2026-11-11

Tag: `ad/v0.8.9` (SDK only).

- Add immutable `ReadProfile.KeepPermissionRejectedSession` for explicit
  same-controller SACL-to-DACL fallback. A completely received insufficient-
  access reply can retain its healthy protected connection, preserving the
  original typed error and discarding partial rows. `ErrPermissionRejected`
  identifies this narrow outcome; strict session disposal remains the default.
- Keep other LDAP failures, incomplete/malformed pages, cancellation and
  authentication invalidation terminal. Never replay a rejected request or
  reconnect a failed pinned sequence. Subsequent reads reauthorize normally.
- Qualify the explicit policy over verified TLS and GSS confidentiality,
  including strict defaults, terminal referral/size/time-limit failures,
  connection identity and repeated admission.

## SDK 0.8.8 - 2026-11-11

Tag: `ad/v0.8.8` (SDK only).

- Add explicit `ReadProfile.IgnoreSearchReferences` compatibility for consumers
  that discard search-reference messages without following their URLs. Strict
  rejection remains the default; final LDAP referral and permission errors
  still discard all rows. Reference-message counts are bounded by `MaxEntries`
  per response/page, and frame, byte, entry and deadline limits remain active.
- Preserve request filters, scopes, attributes and controls. This addresses
  ordinary AD naming-context searches that return subordinate-NC references;
  no automatic domain-scope control, cross-controller fallback or referral
  chasing is introduced.

## 0.8.5 - 2026-11-09

Tags: `v0.8.5` (application) and `ad/v0.8.5` (SDK).
The repository remains private; tags do not grant module download access.
CLI development defaults advance to `v0.8.5+dev`; release builds inject `v0.8.5`.
SDK consumers can pin `github.com/otuschhoff/adbind/ad v0.8.5`.

### Cold-runner compiler prerequisites

- Prepare Linux/Windows trimmed, CGO-free consumer compiler caches in the existing
  explicit SDK prerequisite gate. Keep the independent consumer probes' 90-second
  deadlines and all offline/race checks unchanged; a fresh runner must not spend
  their runtime budget compiling a second platform's standard library.
- Validate preparation from an empty compiler cache with two Go workers, then
  run three shuffled race repetitions of both previously failing consumers.
  Preparation takes 45 seconds locally; individual probes take 2-3 seconds.
  The full root and SDK gates, independent consumer integrations, archive
  qualification and Windows cross-builds pass locally. Existing tags and
  production resolution behavior are unchanged.

## 0.8.4 - 2026-11-09

Tags: `v0.8.4` (application) and `ad/v0.8.4` (SDK).
The repository remains private; tags do not grant module download access.
CLI development defaults advance to `v0.8.4+dev`; release builds inject `v0.8.4`.
SDK consumers can pin `github.com/otuschhoff/adbind/ad v0.8.4`.

### Windows DNS placeholder qualification

- Update Windows DNS placeholder regression coverage for liberal host resolution:
  retain validated IPv4 addresses and failed-AAAA diagnostics with unfiltered
  defaults, retain strict-policy rejection, and preserve valid AAAA NODATA
  evidence without endpoint failures after filtering under either policy.
  Production resolver behavior is unchanged.
- Pass the full SDK checks, including original repeated race/shuffle gates,
  both independent consumer integrations, replacement-free archive qualification,
  ten shuffled race repetitions of the OS DNS tests, and Windows amd64/arm64
  regression cross-compilation. These are offline/synthetic checks, not live AD
  or native Windows certification.

## 0.8.3 - 2026-11-09

Tags: `v0.8.3` (application) and `ad/v0.8.3` (SDK).
The repository remains private; tags do not grant module download access.
CLI development defaults advance to `v0.8.3+dev`; release builds inject `v0.8.3`.
SDK consumers can pin `github.com/otuschhoff/adbind/ad v0.8.3`.

### CI contract qualification

- Update root DNS library-contract qualification for the v0.8.2 host-policy API
  and dual-family failure handling. Keep the exact Linux/Windows exported API
  inventory frozen, require one failed A and one failed AAAA observation, and
  reconcile elected exchanges against the measured failed wire attempts.
  Production resolver behavior and existing release tags are unchanged.
- Pass the full root library-contract suite, five shuffled race repetitions of
  the two failing contract tests, and root/SDK formatting, tidy and pinned lint
  gates. Offline/synthetic checks do not imply live AD or native Windows
  certification.

## 0.8.2 - 2026-11-09

Tags: `v0.8.2` (application) and `ad/v0.8.2` (SDK).
The repository remains private; tags do not grant module download access.
CLI development defaults advance to `v0.8.2+dev`; release builds inject `v0.8.2`.
SDK consumers, including ztmail, can pin
`github.com/otuschhoff/adbind/ad v0.8.2` to consume the shared resolver fix.

### Resilient DNS host resolution and phase policies

- Add per-purpose DNS host-resolution policies for bootstrap, discovery,
  application, qualification, recursion and diagnostics. Configure independent
  partial-result handling for service/transport failures, attempt timeouts,
  malformed data and conflicting NXDOMAIN, plus IPv4/IPv6 query and address
  preference. Defaults stay liberal and IPv4-first; timeout durations, strict
  response/proof validation and mandatory lifecycle/namespace/resource guards
  are unchanged. Discovery caching preserves the selected preference.
- Fix shared SDK DNS host resolution to retain validated IPv4 or IPv6 addresses
  when the other family's validation or service fails, including contradictory
  NXDOMAIN. Preserve failed-family issues and wire diagnostics without failing
  the host operation or backing off its working resolver. Cancellation, closure,
  topology, namespace and resource guards remain operation-wide; strict DNS
  validation is unchanged. This applies to bootstrap, AD topology,
  DC/KDC discovery, LDAP and relay resolution through the shared DNS layer.
- Qualify both family directions, failure categories, negative/diagnostic
  evidence, phase isolation, both preferences, cached and uncached discovery,
  lifecycle/namespace/resource guards and synthetic `NewAD` Kerberos
  acquisition behind malformed AAAA replies. Affected suites and race checks,
  five shuffled policy repetitions, independent consumer integrations and
  Windows amd64/arm64 cross-builds pass. These are offline/synthetic checks,
  not live AD or native Windows certification.

### Offline qualification

- Harden Windows Server 2022 offline qualification fixtures: select a randomized
  port verified available to both UDP and TCP through the existing paired-socket
  helper, synchronize all protected bind candidates before measuring the
  unchanged 250 ms positive-election bound, and exercise the credential timeout/
  fallback margin under Go's synthetic clock. Production routing, authentication,
  fallback policy, cleanup limits, shuffle repetitions and CI deadlines are unchanged.

## 0.8.1 - 2026-11-03

Tags: `v0.8.1` (application) and `ad/v0.8.1` (SDK).
The repository remains private; tags do not grant module download access.
CLI development defaults advance to `v0.8.1+dev`; release builds inject `v0.8.1`.
SDK consumers can pin `github.com/otuschhoff/adbind/ad v0.8.1`.

### Validated principal selectors

- Add `directory.UserByPrincipal(principal, realm)` as a validated opaque user
  selector preserving exact UPN/SAM or service-style UPN/SPN alternatives.
  Require a bounded, fully qualified identity and matching realm, reject
  malformed/control-containing inputs, escape every LDAP value and preserve
  supplied casing without adding an objectCategory restriction.
- Qualify ordinary and raced search-policy views with per-candidate unscoped
  RootDSE followed by critical scoped principal lookup, complete unique/empty/
  ambiguous outcomes, prompt loser cleanup and borrowed-owner/grant lifetime.
  Existing selectors, racing policy, credential selection and consumers are
  unchanged; canonical-mail policy remains separate.
- Document the principal-selector migration and an error-handled racing example
  that closes its borrowed view with a live, bounded cleanup context.
- Pass focused three-repeat shuffled selector/integration races, SDK quality/
  build/vet, full directory/adclient three-repeat shuffled races (116.9 seconds
  within the unchanged 120-second adclient budget), SDK boundary/platform
  checks and Windows amd64/arm64 cross-builds. These are offline/synthetic
  checks, not live AD or native Windows certification.

## 0.8.0 - 2026-11-03

Tags: `v0.8.0` (application) and `ad/v0.8.0` (SDK).
The repository remains private; tags do not grant module download access.
CLI development defaults advance to `v0.8.0+dev`; release builds inject `v0.8.0`.
SDK consumers can pin `github.com/otuschhoff/adbind/ad v0.8.0`.

### Immediate LDAP read racing

- Add opt-in `adclient.Client.WithRacing` with bounded single-use or reusable
  pooled complete LDAP reads. Competitors start immediately, skip busy pool
  lanes and may perform cold setup; losers are canceled and joined. Canceled
  in-flight sockets are retired rather than reused unsafely. Preserve broker
  admission, generation/health retirement, search policy, protected paging,
  copied provenance and typed nested timing scopes on the real `NewAD` path.
- Consolidate adbind's generic authorized-read hedge scheduler with the public,
  dependency-light SDK `readrace` package. Keep password-bind voting separate:
  authoritative-negative authentication policy is not first-success read policy.
- Opt in using `WithRacing(RaceOptions)`: zero options select single-use,
  three candidates and 32 concurrent operations. Pooled mode retains at most
  the configured candidate count; per-attempt read budgets remain authoritative.
  Existing ordinary reads, credential selection and pinned sequences are unchanged.
  Close the borrowed racing view with a live cleanup context. Healthy completed
  sessions can be reused; canceled in-flight LDAP sockets cannot safely survive.
- Qualify cancellation before winner cleanup, parent-observer/grant drain,
  capacity and backoff admission, generation retirement, copied provenance,
  first complete negative results and unmixed paging. Real software-Kerberos
  `NewAD` fixtures cover TLS and sealed LDAP with 10 initial DNS exchanges and
  zero added by a fresh repeated read. Full SDK checks, affected application
  races/vet and Windows amd64/arm64 cross-builds pass; native Windows/live AD
  qualification is not claimed.

### Qualification and publication

- Pin hosted Linux qualification and release jobs to Ubuntu 26.04; retain
  existing Windows matrices and self-hosted query-qualification labels.
- Fix native Windows qualification fixtures to use platform-supported ECDSA
  P-256 certificates without changing production TLS verification. Fast DNS
  diagnostic durations may legitimately be zero at native clock resolution;
  fixtures retain nonnegative timing and positive elapsed timing for probes
  that actually expire, not for immediate probes after a timed-out lookup.
- Run isolated consumer/composed qualification fixtures in parallel under the
  test runner's existing concurrency limit, preserving all repeated race and
  shuffle assertions and the unchanged 120-second package timeout.
  Copied-source builds use `-trimpath` to reuse content-validated compiler
  cache entries across temporary directories, matching release build semantics.
- Pace shipped Linux credential-cache fixture admissions beyond the configured
  1000/s caller/account interval so fast cache hits cannot turn an expected
  session upgrade or credential verdict into a rate-limit rejection. Production
  admission policy and cache assertions remain unchanged.
- Drain synthetic canceled DNS peers before cache-owner isolation comparisons;
  a peer may still record an already-read losing query after SDK attempts drain.
- Allow 45 minutes for complete release-candidate qualification and publication.
  The expanded offline gates alone can consume the former 30-minute job budget;
  all package/operation deadlines, shuffle seeds and repetitions are preserved.
- Give complete Linux offline qualification a 40-minute job budget: hosted
  runner variation can exhaust 30 minutes during SDK races even after root
  gates pass. Package deadlines and complete repeated coverage are unchanged.
- Keep user-owned private candidate repositories private when GitHub refuses
  hosted artifact attestations. Explicitly warn and label those candidates
  `UNATTESTED`, including an artifact-name suffix; supported repository contexts
  still require attestation. Checksums/SBOMs do not substitute for signed
  provenance, and unsigned candidates do not satisfy signed promotion gates.
- Run the shared DNS host-family deadline fixture under the existing standard
  synthetic-clock testing pattern. Native scheduling must not exhaust its
  unchanged 60 ms budget before AAAA starts; both attempts must still carry
  the exact outer deadline, reject partial success and drain all owned work.
- Keep combined LDAP fixture convergence active until canceled peer handlers
  drain before entering the warm race. Isolate native private-state handle
  accounting from suite activity without changing its 50-cycle/+2-handle gate,
  duplicate-owner denial, idempotent close or directory-handle release checks.

## 0.7.0 - 2026-11-03

Tags: `v0.7.0` (application) and `ad/v0.7.0` (SDK).
The repository remains private; tags do not grant module download access.
CLI development defaults advance to `v0.7.0+dev`; release builds inject `v0.7.0`.
SDK consumers can pin `github.com/otuschhoff/adbind/ad v0.7.0`.

### Read-only Kerberos service-ticket diagnostics

- Add `Ticket.Metadata()`, `SecurityContextTicketMetadata` and the optional
  `TicketMetadataProvider` interface. Existing `SecurityContext` implementations
  need no new mandatory methods. Snapshots contain actual service/realm,
  separate ticket/session-key enctypes, known nominal encoded key sizes and
  retained authentication/validity/renewal times, with per-field availability,
  provenance and typed unavailable reasons.
- Capture software metadata under the same serialized operation that selects
  the exact ticket/key, and retain a detached snapshot through negotiation,
  acceptor subkey changes, credential replacement and context cleanup. Never
  reacquire a ticket for reporting. The dependency normalizes omitted KDC
  `StartTime`; equal AuthTime/StartTime therefore exposes effective validity
  with explicitly ambiguous presence provenance. Unset FILE-cache StartTime
  instead explicitly uses AuthTime.
- Retain existing SSPI proof attributes without extra native queries: actual
  proved server, context lifetime and context protection ALG_ID/name/key bits.
  These are separate from ticket lifetime and Kerberos enctype IDs. Authoritative
  OS-managed ticket fields remain explicitly unavailable; no ticket/session-key
  export, LSA cache inference or TGT substitution.
- Correct SSPI `Ticket.Expires` to zero when actual ticket EndTime is unavailable.
  Its former value was context expiry; use `Metadata().Context.Expires` if context
  lifetime is wanted. Use keyed `Ticket` literals; added private snapshot state
  means external positional literals must migrate.
- No additional DNS/KDC/LDAP exchanges, credential-file writes, external
  commands, authentication/renewal/selection changes or security-strength rating.
  The diagnostic APIs are available starting with SDK `ad/v0.7.0`.
- Validation: focused credential/context shuffled race suites, ten repeated
  metadata race executions, SDK format/tidy/Staticcheck/golangci/build/vet/full
  short tests, combined public-consumer quality/shuffled races, root Linux
  build/vet, and Windows amd64/arm64 SDK/test/CLI/consumer cross-compilation.
  Actual synthetic AP-REQ ticket verification, cached/new wire-count assertions
  and borrowed FILE-cache byte comparisons cover association/no-extra-work.
  No live AD or native SSPI execution is claimed.

## 0.6.0 - 2026-11-03

Tags: `v0.6.0` (application) and `ad/v0.6.0` (SDK).
The repository remains private; tags do not grant module download access.

### Release summary and migration

- Release the four SDK capability phases: borrowed broker authentication,
  explicit/pinned controller lanes, configurable bounded read profiles and
  combined public-consumer qualification.
- Application CLI development defaults advance to `v0.6.0+dev`; release
  builds inject `v0.6.0`. SDK consumers can pin
  `github.com/otuschhoff/adbind/ad v0.6.0`.
- Existing zero/default read profiles and SDK-owned credential source selection
  retain finite ordinary-read behavior. Use keyed options when adopting added
  fields; select exactly one authentication owner/seam. Borrowed owners and
  callbacks remain application-owned.
- Replace caller paging controls with the SDK's explicit paging policy/page
  size; conflicting controls now fail before LDAP connection work instead of
  being silently stripped. Do not mix nonzero profiles and legacy LDAP limits.
  Independent bulk lanes cannot mutate shared owner policy.
- Pinned LDAP failures are terminal: explicitly restart after interruption.
  Final authorization/cleanup causes remain inspectable on latched errors.
  No automatic retry, write/mutation API, range aggregation, consumer adoption,
  live AD/native SSPI qualification or benchmark improvement is included.

### Phase 4 - Public capability integration qualification

- Add a public-API-only fixture in the existing external combined-consumer
  module combining application-owned broker admission, shared discovery/trust/
  authentication/hooks, independent ordinary/bulk lanes and pinned controller
  collection over verified TLS and a toy sealed-record protocol.
- Qualify complete 1200-entry binary inventory in two pages, preserved controls/
  options, authenticated RootDSE/NTDS invocation-ID/USN reads, pre-wire target
  denial, cancellation, idle generation recovery and explicit restart after
  terminal active revocation. Capacity failures return no partial inventory.
- Verify exactly-once grant/context cleanup, parent/sibling Close isolation,
  paired operation scopes and actual LDAP attempt counts without synthetic
  replay or double counting.
- Retain final authorization/cleanup causes in latched pinned failures so
  subsequent terminal returns preserve `ErrAuthenticationInvalidated` and
  broker revocation causes. Terminal policy, routing and no-replay behavior are
  unchanged; an interrupted pin does not recover merely because credentials do.
- Document combined API/ownership/migration, limit/error references, checkpoint
  scope, qualification commands and remaining visibility/interoperability
  limits. Record a separate mutation API proposal with explicit possibly-applied/
  unknown outcomes and blockers; do not implement writes.
- No opsctl/ztmail changes, new caching or benchmark/performance claim.
  Synthetic broker contexts are not production Kerberos or channel
  bindings; Windows cross-compilation is not native SSPI/live AD validation.

### Phase 4 validation

- `make sdk-combined-consumer-check`: external module format/tidy/vet,
  Staticcheck, golangci-lint and three shuffled race executions. The combined
  capability scenario additionally passes 20 shuffled race executions over
  TLS/sealed traffic; the terminal guarded-error SDK regression passes 10.
- Full `make sdk-check` passes formatting/tidy/static analysis, build/tests/vet
  and all seven maintained shuffled race executions.
- Root composed/compatibility races pass twice; application build/vet pass.
  Complete SDK, external combined consumer and composed fixtures cross-compile
  for Windows amd64 and arm64. No native SSPI/live AD run or benchmark is claimed.

### Phase 3 - Configurable bounded read profiles

- Expose `adclient.ReadProfile` / `ldap.ReadProfile`, `PagingPolicy`,
  `PagingAutomatic`, `PagingUnpaged`, finite defaults and validation through
  borrowed/composed/credential constructors. Getters return immutable effective
  configuration; `WithReadProfile` creates an independent borrowed session lane,
  while an optional copied `PinOptions.ReadProfile` overrides inheritance.
- Bound complete-read entries/estimated retained bytes, per-entry attributes,
  per-response values and predecode message bytes/BER nodes. Raise permitted
  profiles beyond legacy 1000-entry, 128-attribute, 8192-value and one-MiB
  message ceilings without introducing unlimited reads. Typed projections
  inherit profiles, including direct directory reads through clients/views.
- Apply one finite operation budget from before queue admission through
  discovery, authorization, credential/service-ticket work and every page.
  Earlier caller deadlines remain authoritative. Default shared producers,
  including NewAD discovery caching, inherit scoped budgets without broker
  grants; different budgets remain isolated and explicit producer caps remain
  independently honored. Omitted NewAD DNS total timeout follows the profile
  up to 30 seconds; configured DNS/attempt/topology limits remain unchanged.
- Preserve unpaged base reads and add explicit bounded unpaged one-level/subtree
  policy. Reject conflicting caller paging controls before LDAP connection
  work instead of silently stripping them; preserve exact binary/options and
  Microsoft SD Flags/Show Deleted request controls.
- Reject missing/duplicate/repeated/stalled receipts, referrals, unsupported
  response controls and aggregate/decoder budget violations without partial
  success. `ErrUnsupportedResponseControl` preserves typed classification
  through LDAP dependency wrappers. Control bytes count once per response.
- SDK LDAP reads use the finite operation context instead of a competing
  response timer, preserving deadline attribution and producer drain.
  Early retained-memory rejection remains failed wire work, not a fabricated
  completed response. Legacy leaf fields remain supported but cannot be mixed
  with a nonzero profile. Pinned terminal failure, shared-owner lifecycle,
  routing, privacy and observation correlation remain unchanged.
- Public deterministic TLS/sealed fixtures cover below/at/above limits,
  1500-entry binary inventory, wide objects and >8192 values, multi-page
  aggregation, actual >5-second success, independent lanes, explicit paging,
  earlier deadlines, constructor forwarding and scoped discovery reuse.
  No opsctl/ztmail adoption, new caching or mutations.

### Phase 3 validation

- Full `make sdk-check`: formatting, tidy, Staticcheck, golangci-lint,
  build/tests/vet and seven shuffled race executions. Additional profile,
  discovery-budget and failed-shuffle regressions run three times.
- Root composed/compatibility races run twice; root build/vet and complete SDK
  plus composed-fixture Windows amd64/arm64 cross-compilation pass.
- Re-evaluation corrected legacy validation-before-clamping, per-response
  control accounting, dependency deadline/error flattening, owned cache
  producer budgets and constructor validation order. Exact-frame fixtures
  construct their target length directly; independent TLS-rejection fixtures
  run concurrently without changing the maintained timeout or assertions.
  Shared-refresh cancellation fixtures wait for actual producer joining, not
  merely facade admission, before canceling one waiter.
- Qualification uses deterministic synthetic services. No live AD, production
  broker cryptography or native Windows SSPI execution is claimed.

### Phase 2 - Explicit endpoints and DC affinity

- Add `adclient.Options.Endpoint`/`Resolver`, `Endpoint`, `HostResolver`,
  `PinOptions`, `Client.Pin` and read-only `PinnedEndpoint` for separate borrowed
  LDAP lanes. Logical TLS/SPN hostname and explicit port stay separate from
  bounded numeric hints; controlled lazy resolution never uses ambient DNS.
- Expose the configured target through `TargetFromContext` before broker
  admission/resolution/authentication. Pinning grants no permission or source
  fallback; every admitted warm read retains Phase 1 authorization.
- Fix one elected address per sequence and fail terminally on LDAP
  connection/authentication/read failures, preserving original causes through
  `ErrPinnedFailed`. No failed-read replay, discovery failover or idle reconnect.
  A new pin explicitly restarts collection. Generation recovery retains that
  address and retires authenticated default-base metadata.
- Add per-operation `EndpointProvenance`, `EndpointSource`, `ConnectionID`,
  `SearchWithProvenance` and `FindUniqueWithProvenance`, including SearchView
  forwarding. Receipts distinguish logical target, numeric dial and observed
  peer without claiming physical DC identity or successful authentication on
  errors. Result/receipt copies and wire observations remain truthful.
- Pinned Refresh returns `ErrPinnedOperation` without network work; inventory
  contains only real borrowed discovery, not synthetic pinned candidates.
  Existing discovery health/routing, credential constructors and KDC policy
  remain unchanged. Bulk profiles are described in Phase 3; opsctl integration
  remains a later phase.
- Public two-controller TLS/sealed fixtures cover RootDSE, invocation-ID/USN,
  schema/category, exact binary/ranged attributes, IPv6/ports, owner isolation,
  concurrent receipts, cancellation and terminal failures. Re-evaluation tests
  cover idle loss, multi-address election and late resolution revocation.
  A synthetic SDK credential-owner fixture qualifies protected pinning too.

### Phase 2 validation

- Full `make sdk-check`: formatting, tidy, Staticcheck, golangci-lint,
  build/tests/vet and seven shuffled race executions. Focused pinned races
  additionally run three times; composed/root compatibility races run twice.
- Root build/vet and complete SDK plus composed/pinned-fixture Windows
  amd64/arm64 cross-compilation. Synthetic services only; no live AD,
  production broker crypto or native Windows SSPI execution is claimed.

### Phase 1 - Broker authentication

- Phase 1 broker-compatible authentication through borrowed
  `adclient.Options.Authentication`, `Authenticator`, `AuthenticationLease`
  and `AuthenticationIdentity`. Existing SDK credential-owner constructors
  retain their behavior. Optional `Options.Principal` and explicit broker
  realm constraints are checked before discovery/authenticated network work.
- Every broker-backed facade operation acquires authorization, including
  already-bound sessions and Refresh. Generation-validity cancellation,
  monotonic generations and final publication guards prevent stale session
  reuse and late results after revocation, deadline or Close.
- Public-only synthetic broker fixtures use opaque contexts, verified TLS and
  sealed LDAP without credential files, raw clients or SDK internals/compat.
  API inventories freeze the new options and interfaces.

### Lifecycle and compatibility

- Generation changes retire sessions and authenticated default-base metadata;
  borrower Close/denial does not close shared discovery/authentication owners
  or sibling sessions. Cleanup reports unfinished callbacks explicitly.
- Reject missing security contexts; delete contexts returned alongside factory
  errors. Mutual authentication, verified TLS state/channel-binding handoff,
  confidentiality and complete-result/referral policies remain enforced.
- Document ownership, expiry/lock recovery, error classification, observation
  boundaries and the nil `Credentials()` accessor for broker-backed clients.
  Use keyed option literals for added fields. Broker implementations are
  trusted and must retain scoped context material independently of operation
  leases; no temporary-file workaround or automatic source fallback is added.
- The broker seam adds no opsctl changes, in-memory ccache importer or mutation
  API. Endpoint pinning and bulk profiles are described in the phases above.

### Validation

- Full SDK format/tidy/staticcheck/lint/build/vet gates and seven shuffled
  race executions; focused authentication races and composed/root
  authentication compatibility races.
- Root command build/vet and Windows amd64/arm64 SDK/composed-fixture
  cross-compilation. Fixtures are synthetic; Windows checks are compile-only,
  not live AD, production Kerberos or native SSPI qualification.

## 0.5.1 - 2026-11-02

Tags: `v0.5.1` (application) and `ad/v0.5.1` (SDK).
The repository remains private; tags do not grant module download access.

### Added

- Bounded, instance-owned, memory-only discovery reuse on `adclient.NewAD`.
  Sequential fresh LDAP/Kerberos discovery reuses current topology; common DC
  A/AAAA and alias questions are shared across roles. Existing
  `Discovery.CacheMaxEntries`/`CacheMaxBytes` configure the owned cache
  (defaults: 4096 entries / 16 MiB encoded packet/key accounting).
- `discovery/addns.NewCached`, `CacheOptions`, and `Resolver.Close` support
  explicitly owned adapter composition. Existing `New` and direct DNS APIs
  remain cache-free; no consumer-side deduplication or global/disk cache.

### Freshness, compatibility and observability

- Application CLI development defaults advance to `v0.5.1+dev`; release
  builds inject `v0.5.1`. Pin the SDK as
  `github.com/otuschhoff/adbind/ad v0.5.1`.
- Reuse is bounded by every required SRV/address/alias/negative TTL and DNS
  topology validity. Zero TTL prevents retention; proven negatives are capped
  by relevant SOA evidence and one minute. Failed/partial/canceled lookups
  publish no new answers. Refresh invalidates then revalidates both roles;
  generation changes invalidate dependent entries. No stale-on-error fallback,
  health reset, automatic read replay, policy change or successful-resolution
  recursion probe is introduced.
- Equivalent callers coalesce within existing admission/producer budgets;
  cancellation preserves surviving waiters. Close drains owned cache work
  and releases answers while preserving final inventory. Cache hits do not
  fabricate wire observations, diagnostic receipts, topology generations or
  advertisements. Existing callbacks remain borrowed and instance-scoped.
- Migration from v0.5.0 requires no option changes for `NewAD`; intentionally
  fresh topology requires explicit `Refresh`. Standalone cached adapters must
  be closed before their borrowed DNS owner. See the SDK README for limits,
  timing/privacy semantics and conservative invalidation behavior.
- Deterministic protected LDAP/KDC integration measured 23 → 9 DNS exchanges
  through cold RootDSE plus three canonical-user reads; repeated reads add
  9 → 0. The comparison uses a v0.5.0-style cache-free fixture composition,
  not an old binary or live AD/native SSPI verification.

### Validation

- Full `make sdk-check` passed, including formatting, tidy-diff, Staticcheck,
  golangci-lint, build, tests, vet and seven repeated/shuffled race passes.
- Full library-contract races passed twice with randomized order; affected
  root DNS, routing, LDAP and Kerberos compatibility races passed twice.
  Root application build and full root `make vet` passed.
- All SDK tests and combined-owner fixtures cross-compiled for Windows
  amd64/arm64. This is synthetic/local and compile-only qualification, not
  native Windows SSPI execution or live AD verification.
- CLI/release-package tests, release-version validation, all three injected
  `v0.5.1` CLI outputs and Windows amd64 CLI compilation passed.

## 0.5.0 - 2026-11-02

Tags: `v0.5.0` (application) and `ad/v0.5.0` (SDK).
The repository remains private; tags do not grant module download access.

### Added

- Read-only `adclient.Client.DiscoveryInventory()` and
  `discovery.Locator.Inventory()` return consistent, caller-owned current
  LDAP/Kerberos candidates, advertised ports/roles, resolved addresses,
  publication generations and existing health evidence. Undiscovered roles
  differ from published empty results; snapshots remain readable after Close
  without network I/O, admission or route selection.
- Opt-in `discovery.Options.Inventory` reports validated SRV advertisements
  (including unresolved targets), current publications and retired/address-
  replaced candidates. Consumers can retain lifetime discovery history; the SDK
  keeps bounded current state only. Available through `ADOptions.Discovery`.
- Opt-in `observe.Hooks.Trace` adds typed start/completion events for actual
  connection attempts, protocol exchange attempts, operations and visible
  OS-managed calls. Covers SDK-managed DNS, KDC, LDAP connection/TLS/SASL/search
  work and discovery/credential/service-ticket stages. Process-local scope IDs,
  parent IDs and DNS summary scope links support concurrent/nested attribution.

### Changed

- Application CLI development defaults and build examples advance to
  `v0.5.0+dev`. Release builds continue to inject the exact release version.
- Pin the SDK as `github.com/otuschhoff/adbind/ad v0.5.0`. This minor release
  introduces opt-in inventory and tracing APIs; review keyed-literal and
  observation counting guidance before adopting them.

### Compatibility, ownership and visibility

- Existing hooks/loggers retain their behavior. Combined ownership forwards
  parent/leaf trace events without additional routing, retries, discovery or
  probes. Borrowed owners retain their construction-time callbacks/policy.
- Connection/exchange/operation categories are not additive; elected exchanges
  and DNS summaries are not additional attempts. Complete transport responses,
  failed attempts, cancellations, deadlines and aggregate operation outcomes
  remain distinguishable. Canceled losers and unattempted protocols do not
  establish unreachability; KDC error responses do not establish authentication.
- Inventory/trace opt-ins disclose hostnames/network topology, not credentials,
  tokens, LDAP filters, wire payloads or raw message/error content. Existing
  name-free hooks stay name-free; DNS names require separate summary opt-in.
- SSPI call durations are observable where exposed, but native OS KDC endpoints,
  retries and wire timings remain OS-managed/unavailable. SMTP/GSSAPI/overall
  application wall-clock reporting stays consumer-owned.
- New public option/event fields require keyed literals for source compatibility.
  No ztmail changes, caching, dependency upgrades or archive candidate
  version/replacement changes are included.

### Qualification

- Full `make sdk-check` passed: formatting, tidy-diff, Staticcheck,
  golangci-lint, build, vet, tests and fixed/random shuffled repeated races.
- Deterministic fixtures cover inert/owned snapshots, published absence,
  advertisements including unresolved targets, multiple roles/ports/addresses,
  retirement/address replacement, concurrent discovery/snapshot/Close,
  unchanged health, attempt success/failure/cancellation/deadline attribution,
  cached-operation timing without invented exchanges, StartTLS/SASL rounds,
  concurrent/nested scopes and nonduplicated parent/leaf forwarding.
- Complete library-contract and application DNS compatibility races passed,
  as did affected application LDAP transport/client/query and Kerberos races.
  The complete SDK and combined AD fixture tests cross-compiled for Windows
  amd64 and arm64.
- CLI/release-package tests, release-version validation, versioned Linux CLI
  outputs and the Windows amd64 adbind CLI cross-build passed for v0.5.0.
- These are synthetic Linux results and Windows compilation, not native
  Windows SSPI or live AD verification, private module download access, or
  success of hosted release-tag workflows.

## 0.4.2 - 2026-11-02

Tags: `v0.4.2` (application) and `ad/v0.4.2` (SDK).
The repository remains private; tags do not grant module download access.

### Added

- `addns.QualificationOptimistic`: prove AD namespace SOA service, then resolve
  actual internal/external questions and required CNAME targets without an
  advance random recursion probe. Authoritative responses need no RA; recursive
  responses, aliases and relevant SOA-backed negatives retain validation.
  Zero/default and namespace-only policies remain unchanged.
- Separate `addns.Options.Diagnostics` / `adclient.ADOptions.DNS.Diagnostics`
  and explicit `Client.Diagnose(ctx, lookupErr)`. No lookup, qualification or
  refresh automatically launches diagnostic probes. Optimistic mode requires
  no probe zone unless diagnostics are enabled; supplied zones remain validated.
- Enabled diagnostics provide owner-bound `ResolutionError` receipts after
  whole data-lookup failures, preserving original error text and errors.Is/As.
  Owned `ResolutionFailure` and typed `DiagnosticResult` snapshots distinguish
  original REFUSED/SERVFAIL/timeout/transport/malformed/unusable evidence,
  negative answers, skipped reasons and actual probe outcomes/attribution.
- Failure diagnostics require eligible failed external wire work, not failed
  children of successful questions or successful A plus AAAA NODATA. Negatives,
  internal-only failures, local/policy/capacity/closure/cancellation errors and
  expired operations cannot trigger probes. Arbitrary/foreign/stale receipts
  cannot authorize new endpoint selection.
- One single-use receipt, one endpoint, at most UDP/TCP fallback (two dials),
  shared owner capacity, original/caller deadlines and configurable bounded
  timeout/cooldown prevent detached work and concurrent probe storms.
  Diagnostics never promote servers, alter health/routing/answers, request
  refresh or replay the failed lookup.
- Opt-in probe summaries labeled `diagnostic_recursion`, correlated lookup and
  question IDs, and a borrowed diagnostic callback that reports explicit skips
  as well as work. Existing name-free hooks remain name-free.

### Changed

- Application CLI development defaults and build examples advance to
  `v0.4.2+dev`. Release builds continue to inject the exact release version.
- Pin the SDK as `github.com/otuschhoff/adbind/ad v0.4.2`. The patch version
  is explicitly requested for these opt-in additions.

### Compatibility, privacy and limitations

- Diagnostic enablement is construction-time and independent of qualification
  policy; borrowing an AD client does not grant mutable owner policy/hooks.
  Disabled diagnostics add no probes or error wrappers. New fields require
  keyed option literals for source compatibility.
- Reports expose topology but no names/payloads/raw errors; separate DNS
  summary opt-in exposes query/probe names. Callbacks are borrowed, synchronous,
  concurrent-safe and must return promptly without closing/reentering owners.
- Diagnostics select one eligible failed endpoint, not every candidate, and
  skip final semantic failures without relevant failed external wire evidence.
  Probe success proves only that the probe worked; probe failure is not a
  causal explanation. Consumers must always retain the original lookup error.
- No SMTP inference, ztmail changes, caching, dependency upgrades or archive
  candidate version/replacement changes are included.

### Qualification

- Full `make sdk-check` passed: formatting, tidy-diff, Staticcheck,
  golangci-lint, build, vet, tests and fixed/random shuffled repeated races.
- Synthetic fixtures cover successful authoritative-only internal/external
  resolution and CNAMEs with zero probes; namespace/response validation;
  original REFUSED/SERVFAIL/malformed/transport/timeout evidence; expected
  family negatives; explicit skip reasons; bounded concurrent failures;
  UDP/TCP diagnostic fallback and negative probe answers; deadline/cancellation
  binding; retirement/late-result rejection; cleanup; and unchanged error,
  routing/health and borrowed observation semantics.
- Complete library-contract and application DNS compatibility races passed,
  including combined AD parent/leaf forwarding and diagnostic correlation
  without duplicate events. Affected SDK/composition tests cross-compiled for
  Windows amd64 and arm64.
- CLI/release-package tests, release-version validation, all versioned Linux
  CLI outputs and the Windows amd64 adbind CLI cross-build passed for v0.4.2.
- These are synthetic Linux results and Windows compilation, not native
  Windows SSPI or live AD qualification, private module download access, or
  success of hosted release-tag workflows.

## 0.4.1 - 2026-11-02

Tags: `v0.4.1` (application) and `ad/v0.4.1` (SDK).
The repository remains private; tags do not grant module download access.

### Added

- Typed `addns.Options.QualificationPolicy`, also available through
  `adclient.ADOptions.DNS`. Zero/default and
  `QualificationNamespaceAndRecursion` preserve existing namespace plus
  external-recursion qualification. Invalid values return `ErrInvalidOptions`.
- Opt-in `QualificationNamespaceOnly` retains exact AD-domain SOA qualification
  without generating random external names, issuing recursion probes or
  requiring `RecursionProbeZone`. A supplied probe zone is still validated,
  but unused. Authoritative in-domain data remains valid without RA.
- Namespace-only questions and CNAME chains are domain-confined, including
  inline terminal positive/negative evidence and raw `Query`/`TypeCNAME`
  results. External initial questions fail before dispatch; external required
  alias targets fail without external wire work or partial answers. Use
  `errors.Is(err, addns.ErrNamespaceScope)` to identify this policy refusal.

### Changed

- Application CLI development defaults and build examples advance to
  `v0.4.1+dev`. Release builds continue to inject the exact release version.

### Compatibility and operational limits

- Policies are copied at construction. Borrowed clients cannot change their
  owner's policy; the SDK contains no SMTP hostname inference or automatic
  resolver/policy escalation. Separately resolving external advertised record
  targets requires a suitably configured owner.
- Bootstrap remains control-plane only. Candidate membership/namespace proof,
  bounded reads, deadlines, cancellation, refresh, endpoint retirement and
  default-mode response checks remain enforced. No answer cache or ambient
  data resolver fallback is added.
- DNS summaries retain truthful namespace-qualification attempts and no
  `recursion_probe` events in namespace-only mode. Existing callbacks and
  default observations retain their behavior.
- Pin the SDK as `github.com/otuschhoff/adbind/ad v0.4.1`. The new option is
  additive; keyed option literals remain compatible and zero-value policy
  behavior is unchanged. External unkeyed option literals may require changes.
  The patch version is explicitly requested for this opt-in addition.
- No ztmail changes, caching feature, dependency upgrades or archive candidate
  version/replacement changes are included.

### Qualification

- Full `make sdk-check` passed, including format/tidy/lint/build/vet, standard
  tests, and fixed/random shuffled repeated races. Focused policy/DNS and
  combined composition races also passed three repetitions.
- Deterministic fixtures cover default recursion requirements, namespace-only
  authoritative answers, zero random labels/probe attempts, rejected namespace
  evidence, domain boundaries, inline/wire/external aliases, endpoint refresh
  and retirement, invalid configuration, immutable composition and accurate
  parent/leaf DNS observations.
- Complete library-contract and application DNS compatibility races passed.
  Affected SDK/composition tests cross-compiled for Windows amd64 and arm64.
  These are synthetic Linux results and Windows compilation, not native SSPI
  or live AD qualification, private module download access, or success of
  hosted release-tag workflows.

## 0.4.0 - 2026-11-02

Tags: `v0.4.0` (application) and `ad/v0.4.0` (SDK).
The repository remains private; tags do not grant module download access.

### Added

- Explicit opt-in `dns.Options.Summary` and `adclient.ADOptions.DNSSummary`
  callbacks with owned, structured per-question DNS completion snapshots.
  Existing name-free observation hooks and default logging are unchanged.
- Query names/types, process-local lookup/question correlation IDs, total
  question/race duration through loser drain, typed answered/negative/failure/
  cancellation/deadline outcomes, elected server/actual peer/transport, and
  final distinct queried-endpoint/dial-attempt counts. UDP/TCP fallback is one
  server but two attempts; unscheduled candidates do not count.
- Summaries throughout owned bootstrap, DC/KDC discovery, candidate namespace
  and recursion probes, and application/relay DNS paths, with explicit work
  purposes. Admission/preparation failures report zero-attempt completions.
  Consensus negatives retain all elected contributors without inventing one
  winner for a multi-response decision or an entire A/AAAA/alias lookup.

### Changed

- Application CLI development defaults and build examples advance to
  `v0.4.0+dev`. Release builds continue to inject the exact release version.

### Migration, privacy and compatibility

- Summary callbacks explicitly reveal DNS names and network topology; enable
  only for intentional diagnostics and handle retention/access accordingly.
  No credentials, payloads, answer records, LDAP filters or raw errors are
  added. Consumers must still report returned lookup/application errors:
  an answered question is not successful complete resolution or authentication.
- Set either `ADOptions.DNSSummary` or `ADOptions.DNS.DNS.Summary`; setting both
  is rejected instead of duplicating forwarding or silently replacing a hook.
  Borrowed concurrent-safe callbacks remain caller-owned; no global logger or
  change to routing, election, budgets, cancellation or cleanup is introduced.
- Pin the SDK as `github.com/otuschhoff/adbind/ad v0.4.0`; `ad/` prefixes the
  Git tag, not the module version. Existing keyed options need no changes;
  summary callbacks remain nil by default. Use keyed option literals because
  the new public option fields can break external unkeyed literals.
- No ztmail changes, referral/routing policy changes, dependency upgrades or
  release-archive replacement changes are included.

### Qualification

- The complete SDK standard gate passed: formatting, tidy-diff, Staticcheck,
  golangci-lint, build, vet, tests, and fixed/random shuffled repeated races.
- Synthetic DNS fixtures cover actual started-attempt counts, canceled losers,
  unscheduled candidates, UDP/TCP fallback, repeated/concurrent queries, A/AAAA
  and alias attribution, negative consensus, connection/malformed failures,
  cancellation, deadlines, and rejected admission/capacity.
- Combined protected AD fixtures verify bootstrap/probe/DC/KDC/application
  coverage, unique IDs, exact dial-count totals, preserved existing hooks,
  parent/leaf registration without duplicate forwarding, and session reuse.
  Complete library-contract and application DNS compatibility races passed.
- Affected SDK and composition tests cross-compiled for Windows amd64/arm64.
  Linux synthetic results and cross-compilation do not establish native
  Windows SSPI or live AD validation, private module download access, or
  success of release-tag workflows.

## 0.3.0 - 2026-11-02

Tags: `v0.3.0` (application) and `ad/v0.3.0` (SDK).
This is the first versioned SDK tag; earlier SDK consumers used commit
pseudo-versions. The repository remains private.

### Added

- Per-search `adclient.SearchOptions{SingleNamingContext: true}` and
  `Client.SearchWithOptions` for explicit AD naming-context confinement.
- Immutable borrowed `Client.WithSearchOptions` views supporting raw searches,
  unique reads, `Users()` and `Groups()` without changing shared-client policy.
  Concurrent scoped and ordinary consumers share existing protected sessions
  and ownership safely.
- Critical, value-less Microsoft domain-scope control
  `1.2.840.113556.1.4.1339`, preserving SDK paging and compatible caller controls.
  Equivalent controls are normalized; conflicting controls return
  `adclient.ErrSearchPolicy`. No unscoped retry is attempted on server refusal.
- `adclient.ErrReferralRejected` and `ldap.ErrReferralRejected` for
  machine-readable local referral rejection, distinct from server-originated
  LDAP refusals. Diagnostics redact referral URLs and payloads and retain
  server/peer attribution.

### Changed

- Application CLI development defaults and documented build examples advance
  from `v0.2.1+dev` to `v0.3.0+dev`. Release builds continue to inject the exact
  release version.
- Local referral rejection now explicitly identifies the SDK in its message.
  The bounded path retains its legacy LDAP unwilling-to-perform result
  classification; use `errors.Is(err, adclient.ErrReferralRejected)` to
  distinguish local rejection from a server refusal.

### Migration and compatibility

- Existing `Search`, directory helpers and zero-value search options retain
  their current behavior. No global default is changed.
- For a domain-local canonical-mail lookup:

  ```go
  local := owner.WithSearchOptions(adclient.SearchOptions{
      SingleNamingContext: true,
  })
  user, err := local.Users().FindBySAM(ctx, account)
  if err != nil {
      return "", err
  }
  return user.CanonicalMail()
  ```

- Pin the SDK module as
  `github.com/otuschhoff/adbind/ad v0.3.0`. The `ad/` prefix belongs to the Git
  tag, not the module version. Private repository access is still required.
- Consumers predating the namespace restructuring must migrate `client` to
  `adclient`, `dns/ad` to `addns`, `ldapclient` to `ldap`, and
  `discovery/dnsad` to `discovery/addns`; see the
  [SDK import migration](ad/README.md#breaking-import-migration-before-the-first-sdk-tag).
  Retired paths do not have compatibility aliases.
- Scoped raw searches require a nonempty explicit base. Typed default-base
  lookups first obtain RootDSE unpaged and unscoped, then scope the actual
  directory search. Ordinary base-object reads remain unpaged.
- Naming-context confinement is not referral chasing or forest-wide search.
  A scoped absence is absence only in the selected naming context. Unsupported
  critical controls and unexpected referrals remain errors; do not broaden
  queries silently or forward credentials to referral destinations.
- Keep closing only the original client. Views retain the same lifecycle,
  protection, discovery, deadlines, capacities and observation hooks.
  Monorepo development requirements/replacements are unchanged.

### Qualification

- Synthetic Linux protected TLS/GSS fixtures cover exact control encoding,
  request ownership, scoped paging and session reuse, concurrent policy
  isolation, server/control refusals, referral rejection, paging/cookie errors,
  limits, cancellation/deadlines, and absent/ambiguous unique results.
- Focused SDK and composition races passed three repetitions. SDK
  format/tidy/lint/build/vet and affected application compatibility races passed.
  Hosted SDK qualification passed for the implementation commit
  `ab0a14df26ce0ff82b272feaef897dc672843184`.
- Affected SDK and composition tests cross-compiled for Windows amd64 and arm64.
  These results do not establish native Windows SSPI or live AD validation,
  public proxy/checksum availability, or success of release-tag workflows.

## 0.2.1 - 2026-11-02

Application tag: `v0.2.1`. No corresponding SDK tag was published.

### Fixed

- Protected SDK RootDSE and ordinary base-object reads no longer require
  irrelevant paging receipts. Successful empty-DN RootDSE responses can supply
  `defaultNamingContext` before the canonical-user subtree lookup.
- Base-object reads use a bounded private unpaged request and reject impossible
  multi-entry results. Caller requests remain unchanged. Strict paging for
  one-level/subtree searches, cookie progression, result-code validation,
  referrals rejection, cancellation and entry/byte budgets remain enforced.
- Paging errors distinguish missing, duplicate, malformed and oversized
  responses without including filters, cookies or payloads. Completed wire
  exchanges remain distinct from final search validation.

### Qualification

- Protected synthetic RootDSE/base/canonical-user/session-reuse regressions,
  focused races, SDK quality checks and Windows test cross-compilation passed.
  SDK CI passed at implementation commit
  `ef0ec959ecdcde75d10b400116f418148814e256`.
- The preceding general CI retained a Windows 2022 LDAP proxy live-wire test
  failure; the application tag was not a claim that all native gates passed.

## Earlier history

`v0.2.0` predates this maintained changelog. Consult the commit history and
architecture documents for earlier implementation decisions; no retrospective
claim is made that every historical revision was individually qualified.
