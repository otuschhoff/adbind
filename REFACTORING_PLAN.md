# Adbind Refactoring Plan

> Preserved historical draft. Consolidated into [REFACTORING.md](REFACTORING.md), the single active assessment and implementation roadmap as of 2026-09-10. Original proposals remain below for provenance, not direct implementation.

**Objective:** Improve source code structure, eliminate duplication, remove ambiguity, and optimize maintainability.

**Status:** Planned | **Estimated Duration:** 7-10 days | **Priority Phases:** 3

---

## Executive Summary

The adbind codebase has grown organically to 2800+ lines in the handlers package alone, with significant duplication in command dispatching, error handling, and protocol version logic. This plan identifies refactoring opportunities across protocol abstraction, command routing, response builders, and test infrastructure.

---

## 1. Critical Issues (Phase 1 – Priority 0)

### 1.1 Duplicate Command Dispatching Logic

**Problem:**
- Two nearly-identical switch statements in [HandleRequest](pkg/handlers/handler_requests.go#L83-L220) (~137 lines) and [handleProto31Request](pkg/handlers/handler_requests.go#L229-L389) (~160 lines).
- 90+ duplicated cases; adding a command requires edits in 2+ locations.
- Error-prone when proto31/proto33 feature parity diverges.

**Impact:** High – Every new command adds maintenance debt.

**Refactoring Strategy:**

Create a unified command registry:

```go
// pkg/protocol/command.go

type CommandHandler func(*protocol.WinbinddRequest) (*protocol.WinbinddResponse, error)

type CommandDef struct {
    ID        uint32
    Name      string
    Handler   CommandHandler
    MinProto  int // 0 = all, 31 = proto31+, 33 = proto33+
    Compat    bool
}

type Registry struct {
    commands map[uint32]CommandDef
    protoMap map[int]map[uint32]CommandDef // proto-specific overrides
}

func (r *Registry) Dispatch(req *Request, handler *Handler, proto int) (*Response, error) {
    cmd := r.Lookup(req.Cmd, proto)
    if cmd == nil {
        return nil, ErrUnhandledCommand
    }
    return cmd.Handler(req)
}
```

**Implementation:**
1. Move all handler references into a registry struct.
2. Replace both switch statements with single `registry.Dispatch(req, h, h.EffectiveProtocolVersion())`.
3. Define proto-specific overrides (e.g., cmd=13 proto31 → PAM_AUTH).

**Files Affected:**
- Create [pkg/protocol/command.go](pkg/protocol/command.go) (new)
- Modify [pkg/handlers/handler_requests.go](pkg/handlers/handler_requests.go)
- Modify [pkg/handlers/handler.go](pkg/handlers/handler.go) (registry init)

---

### 1.2 Unified Error Handling & Response Builders

**Problem:**
- Four nearly-identical "not found" response functions:
  - `getLookupNameNotFoundResponse()`
  - `getLookupSidNotFoundResponse()`
  - `getGetPwNamNotFoundResponse()`
  - `getGetGrNamNotFoundResponse()`
- Repeated response construction boilerplate across 50+ handlers.
- Error detection relies on brittle substring matching: `strings.Contains(ldapErr, "LDAP_NO_SUCH_OBJECT")`.

**Impact:** Medium – Error paths are less tested and fragile.

**Refactoring Strategy:**

```go
// pkg/handlers/response.go (new)

type ResponseBuilder struct {
    Result        uint32
    StructVersion uint32
    Data          [4000]byte
    ExtraData     []byte
}

func (b *ResponseBuilder) NotFound(kind string) *Response {
    resp := &Response{
        Result:        WINBINDD_ERROR,
        StructVersion: 2,
    }
    // Standardized empty response for any not-found case
    return resp
}

func (b *ResponseBuilder) OK() *Response {
    return &Response{Result: WINBINDD_OK, StructVersion: 2}
}

func (b *ResponseBuilder) WithData(data interface{}) *Response {
    // Serialize data into resp.Data
}

// Centralized error classification
func ClassifyLDAPError(err error) ErrorKind {
    if err == nil { return None }
    if strings.Contains(err.Error(), "LDAP_NO_SUCH_OBJECT") { return NotFound }
    if strings.Contains(err.Error(), "invalid credentials") { return AuthFailed }
    return Other
}
```

**Implementation:**
1. Create [pkg/handlers/response.go](pkg/handlers/response.go) with ResponseBuilder.
2. Replace all `return &protocol.WinbinddResponse{...}` with builder calls.
3. Consolidate error classification into `ClassifyLDAPError()`.

**Files Affected:**
- Create [pkg/handlers/response.go](pkg/handlers/response.go) (new)
- Modify all `handler_*.go` files (50+ replacements)

---

### 1.3 Protocol Version Strategy & Centralized Logic

**Problem:**
- Version checks scattered: `HandleRequest` (L67-69), `call_stats.go`, individual compat checks.
- No unified protocol version contract.
- Compat command constants (e.g., `compatWinbinddSID2XID = 25_001`) obscure intent.

**Impact:** Medium – Fragile; hard to add protocol versions (v34+).

**Refactoring Strategy:**

```go
// pkg/protocol/version.go (new)

type Version uint32

const (
    V31 Version = 31
    V32 Version = 32
    V33 Version = 33  // Current default
)

// ProtocolStrategy defines version-specific behavior
type ProtocolStrategy interface {
    ResolveCommand(rawID uint32) (uint32, string, error)
    IsSupported(cmd uint32) bool
    ResponseHeader() ResponseHeaderFmt
}

type V31Strategy struct{}
func (s *V31Strategy) ResolveCommand(id uint32) (uint32, string, error) {
    return protocol.Proto31CommandName(id)
}

type V33Strategy struct{}
func (s *V33Strategy) ResolveCommand(id uint32) (uint32, string, error) {
    return id, protocol.CommandName(id), nil
}

// Factory
func NewStrategy(v Version) ProtocolStrategy { /* ... */ }
```

**Implementation:**
1. Create [pkg/protocol/version.go](pkg/protocol/version.go).
2. Remove scattered version checks; use `strategy.ResolveCommand()`.
3. Update `HandleRequest` to use unified strategy.

**Files Affected:**
- Create [pkg/protocol/version.go](pkg/protocol/version.go) (new)
- Modify [pkg/handlers/handler.go](pkg/handlers/handler.go)
- Modify [pkg/handlers/handler_requests.go](pkg/handlers/handler_requests.go)
- Modify [pkg/handlers/call_stats.go](pkg/handlers/call_stats.go)

---

## 2. High-Priority Issues (Phase 2 – Priority 1)

### 2.1 Refactor Oversized Functions

**Problem:**
- `handlePamAuth()`: 160 lines – mixes auth, group lookup, encoding, error handling.
- `handleDsGetDCName()`: 175 lines – site detection, DNS, DC selection logic tangled.
- `collectUserSIDList()`: 85 lines – manual SID collection with repeated loop patterns.

**Impact:** High – Difficult to test, understand, and maintain.

**Refactoring Strategy:**

For `handlePamAuth()`:
```go
// Split into:
func (h *Handler) handlePamAuth(req *Request) (*Response, error) {
    auth, err := h.performAuth(req)
    if err != nil { return h.authFailureResponse(err) }
    
    groupGID, err := h.resolveUserGroup(auth.Username)
    if err != nil { /* fallback */ }
    
    return h.encodeAuthResponse(auth, groupGID)
}

func (h *Handler) performAuth(req *Request) (*AuthResult, error) { /* ... */ }
func (h *Handler) resolveUserGroup(username string) (uint32, error) { /* ... */ }
func (h *Handler) encodeAuthResponse(auth *AuthResult, gid uint32) (*Response, error) { /* ... */ }
```

**Files Affected:**
- Modify [pkg/handlers/handler_requests.go](pkg/handlers/handler_requests.go) (split 3+ handlers)

---

### 2.2 Extract & Name Magic Numbers/Offsets

**Problem:**
- 256, 840, 3224, 3992, 4000 repeated without documentation.
- No link to protocol specs.

**Refactoring Strategy:**

```go
// pkg/protocol/constants.go (enhance existing)

const (
    FStringLen              = 256                // fstring[256]
    ResponseDataLen         = 4000               // Total data buffer
    ResponseHeaderLen       = 8                  // Length + StructVersion
    ResponseTotalLen        = 4008               // 8 + 4000
    AuthResponseStatusOff   = 4                  // Offset of nt_status in auth response
    AuthResponsePasswdOff   = 4 + 256            // Offset of passwd in auth response
    AuthResponseExtraOff    = 3224               // Offset of extra fields
)
```

**Implementation:**
1. Add constants to [pkg/protocol/constants.go](pkg/protocol/constants.go).
2. Replace all magic numbers; add comments linking to spec sections.

**Files Affected:**
- Modify [pkg/protocol/constants.go](pkg/protocol/constants.go)
- Bulk-replace in [pkg/handlers/handler_requests.go](pkg/handlers/handler_requests.go)

---

### 2.3 Clarify Compat Command Constants

**Problem:**
- 12 `compatWinbindd*` constants; unclear when/why each is used.
- `compatWinbinddSID2XID = 25_001` is fabricated, not a real protocol value.

**Refactoring Strategy:**

```go
// pkg/handlers/compat.go (new)

// CompatMapping documents protocol version differences and client remappings
type CompatMapping struct {
    Description string
    ProtoMin    int
    ProtoMax    int
    RawID       uint32
    MapsTo      uint32
    Handler     string
    Detector    func(*Request) bool
}

var CompatMappings = []CompatMapping{
    {
        Description: "PING carrying SID in sideband is actually SID2XID",
        ProtoMin:    0,
        ProtoMax:    33,
        RawID:       protocol.WINBINDD_PING,
        MapsTo:      0, // Special: check detector
        Handler:     "handleSidToUid",
        Detector:    func(req *Request) bool {
            return sidToUIDSideband(req.ExtraData) != ""
        },
    },
    // ... more mappings
}

func ResolveCompat(req *Request) (uint32, string, bool) {
    for _, m := range CompatMappings {
        if m.RawID == req.Cmd && m.Detector(req) {
            return m.MapsTo, m.Handler, true
        }
    }
    return req.Cmd, "", false
}
```

**Implementation:**
1. Create [pkg/handlers/compat.go](pkg/handlers/compat.go).
2. Document each compat mapping with intent/reason.
3. Replace scattered compat checks with `ResolveCompat()`.

**Files Affected:**
- Create [pkg/handlers/compat.go](pkg/handlers/compat.go) (new)
- Modify [pkg/handlers/handler_requests.go](pkg/handlers/handler_requests.go)
- Modify [pkg/handlers/call_stats.go](pkg/handlers/call_stats.go)

---

### 2.4 Centralize & Test LDAP Error Classification

**Problem:**
- Error detection scattered: substring matches on LDAP error messages.
- Fragile to Samba version changes or message format variations.

**Refactoring Strategy:**

```go
// pkg/ldapclient/errors.go (enhance)

type ErrorClassification int

const (
    ErrNotFound ErrorClassification = iota
    ErrAuthFailed
    ErrNetworkTimeout
    ErrInvalidRequest
    ErrOther
)

func ClassifyError(err error) ErrorClassification {
    if err == nil { return ErrOther }
    
    // Check LDAP-specific errors
    if ldapErr, ok := err.(*ldap.Error); ok {
        switch ldapErr.ResultCode {
        case ldap.LDAPResultNoSuchObject:
            return ErrNotFound
        case ldap.LDAPResultInvalidCredentials:
            return ErrAuthFailed
        case ldap.LDAPResultUnavailable:
            return ErrNetworkTimeout
        }
    }
    
    // Check message patterns as fallback
    msg := strings.ToLower(err.Error())
    if strings.Contains(msg, "no such object") {
        return ErrNotFound
    }
    
    return ErrOther
}
```

**Implementation:**
1. Create/enhance [pkg/ldapclient/errors.go](pkg/ldapclient/errors.go).
2. Add unit tests for error classification.
3. Replace all substring-based error checks.

**Files Affected:**
- Modify [pkg/ldapclient/errors.go](pkg/ldapclient/errors.go)
- Modify [pkg/ldapclient/client.go](pkg/ldapclient/client.go)
- Modify [pkg/handlers/handler_requests.go](pkg/handlers/handler_requests.go) (50+ replacements)
- Add [pkg/ldapclient/errors_test.go](pkg/ldapclient/errors_test.go) (new)

---

## 3. Medium-Priority Issues (Phase 3 – Priority 2)

### 3.1 String Extraction & Field Parsing Utilities

**Problem:**
- 20+ instances of similar extraction patterns (Agent[40:], Domain field offsets, etc.).
- No centralized utilities; repeated code in each handler.

**Refactoring Strategy:**

```go
// pkg/protocol/parser.go (new)

type RequestParser struct {
    req *WinbinddRequest
}

func NewParser(req *WinbinddRequest) *RequestParser {
    return &RequestParser{req}
}

// Convenience methods for common patterns
func (p *RequestParser) AgentString(offset int) string {
    return ExtractString(p.req.Agent[offset:])
}

func (p *RequestParser) DomainName() string {
    return ExtractString(p.req.Domain[:])
}

func (p *RequestParser) GetUIDFromData() uint32 {
    return binary.LittleEndian.Uint32(p.req.Data[:4])
}

func (p *RequestParser) GetSIDFromAgent40() string {
    return p.AgentString(40)
}
```

**Implementation:**
1. Create [pkg/protocol/parser.go](pkg/protocol/parser.go).
2. Replace all direct `ExtractString(req.Agent[...])` calls.
3. Add unit tests.

**Files Affected:**
- Create [pkg/protocol/parser.go](pkg/protocol/parser.go) (new)
- Add [pkg/protocol/parser_test.go](pkg/protocol/parser_test.go) (new)
- Modify 50+ handler functions (bulk replacements)

---

### 3.2 Simplify LDAP Client Initialization & Priority

**Problem:**
- Three clients: `adClient`, `domainObj`, `ldapClient` with unclear precedence.
- Multiple fallback chains; hard to reason about which client is active.

**Refactoring Strategy:**

```go
// pkg/handlers/ldap.go (new)

type LDAPClientSource int

const (
    SourceAD LDAPClientSource = iota
    SourceDomain
    SourceInjected
)

type LDAPBridge struct {
    clients [3]adldap.Client
    source  LDAPClientSource
}

func (l *LDAPBridge) GetActiveClient() adldap.Client {
    // Check in priority order
    if l.clients[SourceInjected] != nil { return l.clients[SourceInjected] }
    if l.clients[SourceDomain] != nil { return l.clients[SourceDomain] }
    if l.clients[SourceAD] != nil { return l.clients[SourceAD] }
    return nil
}

func (l *LDAPBridge) QueryUser(username string) (*UserInfo, error) {
    // All queries route through GetActiveClient
    client := l.GetActiveClient()
    if client == nil { return nil, ErrNoLDAPClient }
    return client.QueryUser(username)
}
```

**Implementation:**
1. Create [pkg/handlers/ldap.go](pkg/handlers/ldap.go).
2. Refactor Handler to use LDAPBridge.
3. Remove scattered `adClient` vs `ldapClient` checks.

**Files Affected:**
- Create [pkg/handlers/ldap.go](pkg/handlers/ldap.go) (new)
- Modify [pkg/handlers/handler.go](pkg/handlers/handler.go)
- Modify [pkg/handlers/handler_requests.go](pkg/handlers/handler_requests.go) (100+ replacements)

---

### 3.3 Expand Test Coverage

**Problem:**
- No tests for proto31/proto33 parity.
- Compat detection untested.
- Error classification fragile.
- Field parsing functions untested.

**Refactoring Strategy:**

Create integration test suites:
1. [pkg/handlers/handler_protocol_test.go](pkg/handlers/handler_protocol_test.go) – Proto31 vs Proto33 parity.
2. [pkg/handlers/compat_test.go](pkg/handlers/compat_test.go) – Compat detection and mapping.
3. [pkg/ldapclient/errors_test.go](pkg/ldapclient/errors_test.go) – Error classification.
4. [pkg/protocol/parser_test.go](pkg/protocol/parser_test.go) – Field extraction.

**Files Affected:**
- Add 4 new test files (new)

---

### 3.4 Package Reorganization

**Problem:**
- Single [pkg/handlers/](pkg/handlers/) package: 2800+ lines across 15+ files.
- Could logically split into concerns.

**Refactoring Strategy:**

```
pkg/handlers/
├── handler.go                     # Main request dispatcher
├── response.go                    # Response builders (NEW)
├── compat.go                      # Compat detection (NEW)
├── ldap.go                        # LDAP bridge (NEW)
├── errors.go                      # Error classification (NEW)
│
├── commands/                      # (NEW) Logical command groups
│   ├── user.go                    # GETPWNAM, GETPWUID, GETPWSID, etc.
│   ├── group.go                   # GETGRNAM, GETGRGID, GETGROUPS, etc.
│   ├── sid.go                     # LOOKUPSID, LOOKUPNAME, SID conversions
│   ├── dc.go                      # GETDCNAME, DSGETDCNAME, DOMAIN_*, etc.
│   ├── server.go                  # PING, INFO, NETBIOS_NAME, etc.
│   ├── admin.go                   # CHECK_MACHACC, CHANGE_MACHACC, etc.
│   └── commands_test.go           # Command-level tests
│
├── handler.go                     # Main + registry + dispatch
├── handler_test.go                # Integration tests
├── handler_requests.go            # (DEPRECATED, refactored away)
└── ...
```

**Implementation:**
1. Create `pkg/handlers/commands/` subdirectory.
2. Move related handlers into logical files.
3. Update imports in main handler.

**Files Affected:**
- Create [pkg/handlers/commands/](pkg/handlers/commands/) (new directory)
- Move 50+ handlers into logical files
- Modify [pkg/handlers/handler.go](pkg/handlers/handler.go) (dispatch + imports)

---

## 4. Low-Priority Issues (Phase 3 – Priority 3)

### 4.1 Document Protocol Offsets & Struct Alignment

**Refactoring Strategy:**

Add comments to protocol constants linking to spec sections:

```go
// pkg/protocol/constants.go

const (
    // Winpasswd struct: user information response (man 5 passwd)
    // Offset      Field           Size
    // 0           pw_name         256 bytes (fstring[256])
    // 256         pw_passwd       256 bytes (fstring[256])
    // 512         pw_uid          4 bytes (uint32)
    // 516         pw_gid          4 bytes (uint32)
    // 520         pw_gecos        256 bytes (fstring[256])
    // 776         pw_dir          256 bytes (fstring[256])
    // 1032        pw_shell        256 bytes (fstring[256])
    // Total: 1288 bytes
    
    WinpasswdNameOff      = 0
    WinpasswdPasswdOff    = 256
    WinpasswdUIDOff       = 512
    WinpasswdGIDOff       = 516
    WinpasswdGecosOff     = 520
    WinpasswdDirOff       = 776
    WinpasswdShellOff     = 1032
    WinpasswdTotalSize    = 1288
)
```

**Files Affected:**
- Modify [pkg/protocol/constants.go](pkg/protocol/constants.go)

---

### 4.2 Add Logging Context & Structured Logs

**Refactoring Strategy:**

Use contextual logging with request tracing:

```go
// pkg/handlers/handler.go

func (h *Handler) HandleRequest(req *protocol.WinbinddRequest) (*protocol.WinbinddResponse, error) {
    ctx := context.WithValue(context.Background(), "req_id", uuid.New().String())
    ctx = context.WithValue(ctx, "cmd", req.Cmd)
    ctx = context.WithValue(ctx, "proto", h.EffectiveProtocolVersion())
    
    logging.Infof(ctx, "Request: %s (cmd=%d proto=%d pid=%d)", 
        h.commandName(req.Cmd), req.Cmd, h.EffectiveProtocolVersion(), req.Pid)
    
    defer func() { logging.Infof(ctx, "Request completed in %dms", elapsed.Milliseconds()) }()
    
    return h.dispatch(ctx, req)
}
```

**Files Affected:**
- Modify [pkg/handlers/handler.go](pkg/handlers/handler.go)
- Modify [pkg/handlers/handler_requests.go](pkg/handlers/handler_requests.go) (50+ log calls)

---

## Implementation Roadmap

### Phase 1 – Critical (Days 1-3)

| Day | Task | Files | Est. Hours |
|-----|------|-------|-----------|
| 1 | Create command registry + dispatch refactor | `protocol/command.go`, `handler_requests.go` | 8h |
| 2 | Response builders + error handler consolidation | `handlers/response.go`, `handler_requests.go` | 6h |
| 3 | Protocol version strategy + version constants | `protocol/version.go`, `handler.go` | 4h |
| **Total** | | | **18h** |

### Phase 2 – High Priority (Days 4-7)

| Day | Task | Files | Est. Hours |
|-----|------|-------|-----------|
| 4 | Split oversized functions | `handler_requests.go` | 6h |
| 5 | Extract constants, document offsets | `protocol/constants.go` | 4h |
| 6 | Compat clarity + LDAP error classification | `handlers/compat.go`, `ldapclient/errors.go` | 8h |
| 7 | String extraction utilities + tests | `protocol/parser.go`, `parser_test.go` | 6h |
| **Total** | | | **24h** |

### Phase 3 – Medium/Low Priority (Days 8-10)

| Day | Task | Files | Est. Hours |
|-----|------|-------|-----------|
| 8 | LDAP bridge + client simplification | `handlers/ldap.go`, `handler.go` | 6h |
| 9 | Package reorganization + command groups | `handlers/commands/` | 8h |
| 10 | Expand test suite + documentation | test files, `constants.go` | 6h |
| **Total** | | | **20h** |

**Grand Total: ~62 hours (~8-10 developer days)**

---

## Success Criteria

- ✅ Zero duplicate command dispatch logic
- ✅ All handlers < 100 lines (except comprehensive integration handlers)
- ✅ All magic numbers documented with protocol section references
- ✅ Unified error handling with 90%+ error classification test coverage
- ✅ 50+ new tests (protocol parity, compat detection, error cases)
- ✅ No scattered `EffectiveProtocolVersion()` calls; centralized via strategy
- ✅ Command registry enables adding commands with single entry
- ✅ Handlers package logically organized into subdirectories/concerns

---

## Risk Mitigation

| Risk | Mitigation |
|------|-----------|
| Refactoring breaks existing tests | Run full test suite after each phase; maintain behavior parity |
| Compat logic changes introduce bugs | Create comprehensive compat test suite before refactoring |
| Protocol changes missed during split | Document all proto version branches; create integration tests |
| Performance regression | Benchmark dispatch before/after; profile registry lookups |

---

## References

- Samba 4.16.10 protocol spec: `nsswitch/winbind_struct_protocol.h`
- Current implementation: `pkg/handlers/handler_requests.go`, `pkg/handlers/handler.go`
- Test baseline: `pkg/handlers/handler_test.go` (~1000 lines)

---

**Next Steps:**
1. Review and approve this plan
2. Begin Phase 1 with command registry refactoring
3. Track progress in commit history and this document
4. Update this plan as new insights emerge during implementation
