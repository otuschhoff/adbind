# adbind Codebase Refactoring Analysis

> Preserved historical draft. Consolidated into [REFACTORING.md](REFACTORING.md), the single active assessment and implementation roadmap as of 2026-09-10. Original analysis remains below for provenance.

**Date:** June 4, 2026  
**Scope:** Comprehensive code quality and maintainability assessment  
**Focus:** Patterns that increase maintenance burden and technical debt

---

## Executive Summary

The adbind codebase implements a sophisticated winbindd protocol server with extensive command dispatching, protocol version compatibility, and LDAP integration. Several patterns have emerged that create maintenance challenges and increase cognitive load. This analysis identifies 10 categories of refactoring opportunities with concrete examples and impact assessment.

---

## 1. Duplicate Command Dispatching Logic

### Severity: **HIGH** – Maintainability Impact: **CRITICAL**

### Problem
Two massive, nearly-identical switch statements handle command routing:
- **Primary dispatcher**: [handler_requests.go#L83-L220](pkg/handlers/handler_requests.go#L83-L220) – Handles current protocol commands (40+ cases)
- **Proto31 dispatcher**: [handler_requests.go#L229-L389](pkg/handlers/handler_requests.go#L229-L389) – Handles legacy Samba 4.16 commands (50+ cases)

Each maintains its own mapping of command IDs to handler functions with similar patterns.

### Concrete Examples

**Current Protocol (L83-L220):**
```go
case protocol.WINBINDD_GETPWNAM:
    return h.handleGetPwNam(req)
case protocol.WINBINDD_GETPWUID:
    return h.handleGetPwUid(req)
case protocol.WINBINDD_GETGRNAM:
    return h.handleGetGrNam(req)
// ... 37 more cases
```

**Proto31 Protocol (L229-L389):**
```go
case 1:  // WINBINDD_GETPWNAM
    if effectiveCmd != nil {
        *effectiveCmd = protocol.WINBINDD_GETPWNAM
    }
    return h.handleGetPwNam(req)
case 2:  // WINBINDD_GETPWUID
    if effectiveCmd != nil {
        *effectiveCmd = protocol.WINBINDD_GETPWUID
    }
    return h.handleGetPwUid(req)
// ... 48 more cases with identical *effectiveCmd pattern
```

### Root Cause
Protocol version detection at entry point (L67-69) creates two parallel dispatch paths that must be kept in sync. Adding a new command requires changes in both locations.

### Maintenance Impact
- **Adding a new command:** Minimum 4 edits (define constant, add proto33 case, add proto31 case, add handler)
- **Removing a command:** Must remember both dispatch tables exist
- **Testing burden:** Proto31 compatibility matrix isn't clearly specified
- **Bug risk:** Dispatch mismatch between proto31/proto33 (e.g., proto31 maps cmd 8 to PAM_AUTH, proto33 maps cmd 8 to something else)

### Recommended Refactoring

#### Option A: Unified Dispatch Table (Recommended)
```go
type commandRouter interface {
    handle(req *protocol.WinbinddRequest) (*protocol.WinbinddResponse, error)
}

type commandDispatch struct {
    proto31Handler commandRouter
    proto33Handler commandRouter
}

var dispatchTable = map[uint32]commandDispatch{
    protocol.WINBINDD_GETPWNAM: {
        proto31Handler: handler31Case(1),
        proto33Handler: handler33Cmd(protocol.WINBINDD_GETPWNAM),
    },
    // ... single definition per command
}
```

**Benefits:**
- Single source of truth for all commands
- Commands grouped by logical function
- Proto31 vs proto33 differences explicit and localized
- Easier to add/remove commands (one location)

#### Option B: Separate Protocol Router Types
```go
type proto31Router struct{ h *Handler }
type proto33Router struct{ h *Handler }

func (r *proto33Router) route(cmd uint32) (handler, error) {
    switch cmd { /* current cases */ }
}

func (r *proto31Router) route(cmd uint32) (handler, error) {
    switch cmd { /* proto31 cases */ }
}

// In HandleRequest:
var router protocolRouter
if h.EffectiveProtocolVersion() == 31 {
    router = &proto31Router{h}
} else {
    router = &proto33Router{h}
}
return router.route(req.Cmd)
```

---

## 2. Compatibility Remaps and Magic Constants

### Severity: **MEDIUM** – Maintainability Impact: **HIGH**

### Problem
12 compatibility constants scattered across handler dispatch add cognitive overhead and aren't easily discoverable:

**Defined at [handler_requests.go#L17-L28](pkg/handlers/handler_requests.go#L17-L28):**
```go
const (
    compatWinbinddGetPwSid         uint32 = 3      // Proto31 cmd 3
    compatWinbinddLookupSid        uint32 = 21     // Proto31 cmd 21
    compatWinbinddLookupName       uint32 = 22     // Proto31 cmd 22
    compatWinbinddSID2XID          uint32 = 25_001 // Special marker for cmd25
    compatWinbinddPingDC           uint32 = 31     // Proto31 cmd 31
    compatWinbinddPing             uint32 = 32     // Proto31 cmd 32
    compatWinbinddInfo             uint32 = 33     // Proto31 cmd 33
    compatWinbinddGetUserSIDs      uint32 = 44     // Proto31 cmd 44
    compatWinbinddGetUserDomGroups uint32 = 45     // Proto31 cmd 45
    compatWinbinddGetSidAliases    uint32 = 46     // Proto31 cmd 46
    compatWinbinddGetSidAliasesV2  uint32 = 47     // Proto31 cmd 47
)
```

**Usage Locations:**
- [handler_requests.go#L71-L78](pkg/handlers/handler_requests.go#L71-L78) – Pre-dispatch compat override
- [handler_requests.go#L140-L154](pkg/handlers/handler_requests.go#L140-L154) – Inline dispatch cases
- [handler_requests.go#L346-L382](pkg/handlers/handler_requests.go#L346-L382) – Proto31 dispatch with effectiveCmd mutation
- [call_stats.go#L324-L328](pkg/handlers/call_stats.go#L324-L328) – Call stats naming

### Issues
1. **Unclear intent:** Why is `compatWinbinddSID2XID = 25_001`? (Special marker, not a real proto31 command)
2. **Scattered checks:** Compat detection happens in 3 separate places (pre-dispatch, main dispatch, proto31 dispatch)
3. **effectiveCmd mutation:** Proto31 dispatch requires `&effectiveCmd` pointer to track which canonical command was mapped
4. **Naming confusion:** `compat*` prefix suggests compatibility shim, but they're really proto31 command aliases

### Concrete Example: SID2XID Compat
[handler_requests.go#L92-L97](pkg/handlers/handler_requests.go#L92-L97):
```go
case protocol.WINBINDD_PING:
    if sid, isCompat := sidToUIDSIDFromRequest(req); sid != "" && isCompat {
        effectiveCmd = compatWinbinddSID2XID
        return h.handleSidToUid(req)
    }
    return h.handlePing(req)
```

This special case uses:
- Helper function `sidToUIDSIDFromRequest()` to detect cmd25 (SID2XID) masquerading as cmd25/PING
- Magic constant `compatWinbinddSID2XID = 25_001` (not even a real proto31 value)
- Mutates `effectiveCmd` for call stats tracking

### Recommended Refactoring

#### Create Explicit Protocol Version Mapping
```go
// Map from proto31 command ID to proto33 canonical command
var proto31Mapping = map[uint32]uint32{
    0: protocol.WINBINDD_INTERFACE_VERSION_OP,
    1: protocol.WINBINDD_GETPWNAM,
    2: protocol.WINBINDD_GETPWUID,
    3: protocol.WINBINDD_GETPWSID,
    // ... all 50 proto31 commands mapped
}

// Map from proto33 non-standard IDs to canonical proto33 commands
// (for clients using old Samba enum values)
var proto33Aliases = map[uint32]uint32{
    3: protocol.WINBINDD_GETPWSID,      // proto31 cmd 3 as sent by some clients
    21: protocol.WINBINDD_LOOKUPSID,    // proto31 cmd 21 as sent by some clients
    // ...
}
```

**Benefits:**
- Single source of truth for all protocol versions
- Version mapping logic in one place
- Clearer intent (explicit mapping vs magic constants)
- Easier to audit protocol correctness

---

## 3. Oversized Functions and Complex Decision Trees

### Severity: **HIGH** – Maintainability Impact: **HIGH**

### Problem
Several handler functions exceed 500+ lines with deeply nested logic and multiple concerns:

### Concrete Examples

#### 3a. `handlePamAuth()` – [handler_requests.go#L2093-L2254](pkg/handlers/handler_requests.go#L2093-L2254)
**Size:** 160+ lines  
**Concerns:**
- User authentication via LDAP bind
- Response code mapping (LDAP error 49 → NT_STATUS_WRONG_PASSWORD)
- PAM auth extra entries collection (SID expansion)
- Complex response field population at hardcoded offsets

**Nested Complexity:** 5 levels of nesting in error handling path
```go
if err != nil {
    logging.Infof("...")
    resp := &protocol.WinbinddResponse{...}
    if isNoSuchUserAuthError(err) {
        resp.StructVersion = 0
        setPamAuthResponseData(resp, 0xC0000064, 10, ...)
        setPamAuthAuthoritative(resp, 1)
    } else if isWrongPasswordAuthError(err) {
        resp.StructVersion = 0
        setPamAuthResponseData(resp, 0xC000006A, 7, ...)
        setPamAuthAuthoritative(resp, 1)
    } else {
        setPamAuthResponseData(resp, 1, 1, ...)
    }
    return resp, err
}
// ... 50+ more lines of response field population
```

#### 3b. `handleDsGetDCName()` – [handler_requests.go#L2366-L2542](pkg/handlers/handler_requests.go#L2366-L2542)
**Size:** 175+ lines  
**Concerns:**
- Domain lookup and validation
- DC resolution from cached metadata
- Complex response buffer construction (multiple 256-byte string fields, bit flags)
- 9 binary.Write/copy operations in sequence

```go
// Response format construction (L2434-L2503):
buf := new(bytes.Buffer)

dcUNC := dcName
if !strings.HasPrefix(dcUNC, "\\\\") {
    dcUNC = "\\\\" + dcUNC
}
dcUNCBytes := make([]byte, 256)
copy(dcUNCBytes, dcUNC)
buf.Write(dcUNCBytes)

dcAddress := dcIP
if !strings.HasPrefix(dcAddress, "\\\\") {
    dcAddress = "\\\\" + dcAddress
}
dcAddressBytes := make([]byte, 256)
copy(dcAddressBytes, dcAddress)
buf.Write(dcAddressBytes)
// ... 6 more field constructions, each similar
```

#### 3c. `collectUserSIDList()` – [handler_requests.go#L2644-L2731](pkg/handlers/handler_requests.go#L2644-L2731)
**Size:** 85+ lines  
**Concerns:**
- Two different code paths (includeUser branch)
- Three different LDAP query strategies (primary, injected client, fallback group lookup)
- Deduplication logic with seen map
- Multiple fallback chains

### Impact
- **Difficult to test:** Can't easily test individual concerns (e.g., error response mapping separate from field population)
- **High cyclomatic complexity:** Makes branch coverage incomplete
- **Cognitive load:** Reviewers must hold entire function state to validate correctness
- **Refactoring risk:** Changes in one section may inadvertently affect another

### Recommended Refactoring

#### For `handlePamAuth()`:
Extract error handling and response construction:
```go
// Extract error classification
func classifyAuthError(err error) authErrorClass {
    if isNoSuchUserAuthError(err) {
        return authErrorUserNotFound
    }
    if isWrongPasswordAuthError(err) {
        return authErrorWrongPassword
    }
    return authErrorGeneric
}

// Extract response building
func buildPamAuthErrorResponse(class authErrorClass) *protocol.WinbinddResponse {
    resp := &protocol.WinbinddResponse{...}
    switch class {
    case authErrorUserNotFound:
        setPamAuthResponseData(resp, 0xC0000064, 10, ...)
    case authErrorWrongPassword:
        setPamAuthResponseData(resp, 0xC000006A, 7, ...)
    case authErrorGeneric:
        setPamAuthResponseData(resp, 1, 1, ...)
    }
    setPamAuthAuthoritative(resp, 1)
    return resp
}

// Extract extra entries building
func (h *Handler) buildPamAuthExtraEntries(username string) ([]string, error) {
    // Already somewhat extracted, but could be clearer
}

// Simplified handler
func (h *Handler) handlePamAuth(req *protocol.WinbinddRequest) (*protocol.WinbinddResponse, error) {
    username := extractPamAuthUsername(req)
    password := extractPamAuthPassword(req)
    
    err := h.authenticateUser(username, password)
    if err != nil {
        class := classifyAuthError(err)
        return buildPamAuthErrorResponse(class), err
    }
    
    resp := buildPamAuthSuccessResponse()
    entries, _ := h.buildPamAuthExtraEntries(username)
    h.populatePamAuthResponseFields(resp, req, username, entries)
    return resp, nil
}
```

#### For `handleDsGetDCName()`:
Extract response buffer construction:
```go
type dsGetDCNameResponse struct {
    dcUNC          string
    dcAddress      string
    addressType    uint32
    domainGUID     string
    domainName     string
    forest         string
    dcFlags        uint32
    dcSiteName     string
    clientSiteName string
}

func (r *dsGetDCNameResponse) MarshalBinary() ([]byte, error) {
    buf := new(bytes.Buffer)
    r.writeField(buf, r.dcUNC, 256)
    r.writeField(buf, r.dcAddress, 256)
    binary.Write(buf, binary.LittleEndian, r.addressType)
    // ... more consistent pattern
    return buf.Bytes(), nil
}

func (h *Handler) handleDsGetDCName(req *protocol.WinbinddRequest) (*protocol.WinbinddResponse, error) {
    domainRequested := protocol.ExtractString(req.Data[0:256])
    resolved, err := h.domainObj.ResolveDsGetDCName(domainRequested, h.config.Domain.NetbiosName)
    if err != nil {
        return &protocol.WinbinddResponse{Result: protocol.WINBINDD_ERROR, StructVersion: 2}, nil
    }
    
    respData := &dsGetDCNameResponse{
        dcUNC: "\\\\" + resolved.DC.Name,
        dcAddress: "\\\\" + resolved.DC.IP,
        // ... populate fields
    }
    
    data, _ := respData.MarshalBinary()
    return &protocol.WinbinddResponse{
        Result:        protocol.WINBINDD_OK,
        StructVersion: 2,
        Data:          copyToArray(data),
    }, nil
}
```

---

## 4. Inconsistent Error Handling and Response Shapes

### Severity: **MEDIUM** – Maintainability Impact: **MEDIUM**

### Problem
Error responses and "not found" responses are inconsistent and scattered across the codebase:

### Concrete Examples

#### 4a. Not-Found Response Functions
Multiple functions implement similar "not found" responses with slight variations:

**[handler_requests.go#L2255-L2260](pkg/handlers/handler_requests.go#L2255-L2260) – `getPasswdNotFoundResponse()`:**
```go
func getPasswdNotFoundResponse() *protocol.WinbinddResponse {
    return &protocol.WinbinddResponse{
        Result:        protocol.WINBINDD_ERROR,
        StructVersion: 0,  // Key: struct_version=0 for not-found
    }
}
```

**[handler_requests.go#L2402-L2407](pkg/handlers/handler_requests.go#L2402-L2407) – `getGroupNotFoundResponse()`:**
```go
func getGroupNotFoundResponse() *protocol.WinbinddResponse {
    return &protocol.WinbinddResponse{
        Result:        protocol.WINBINDD_ERROR,
        StructVersion: 0,
    }
}
```

**[handler_requests.go#L2626-L2632](pkg/handlers/handler_requests.go#L2626-L2632) – `getLookupNameNotFoundResponse()`:**
```go
func getLookupNameNotFoundResponse() *protocol.WinbinddResponse {
    return &protocol.WinbinddResponse{
        Result:        protocol.WINBINDD_ERROR,
        StructVersion: 0,
    }
}
```

**[handler_requests.go#L2640-L2646](pkg/handlers/handler_requests.go#L2640-L2646) – `getLookupSidNotFoundResponse()`:**
```go
func getLookupSidNotFoundResponse() *protocol.WinbinddResponse {
    return &protocol.WinbinddResponse{
        Result:        protocol.WINBINDD_ERROR,
        StructVersion: 0,
    }
}
```

**But [handler_requests.go#L2866-L2879](pkg/handlers/handler_requests.go#L2866-L2879) – `getSidAliasesEmptyResponse()`:**
```go
func getSidAliasesEmptyResponse(cmd uint32) *protocol.WinbinddResponse {
    if cmd == compatWinbinddGetSidAliases {
        return &protocol.WinbinddResponse{
            Result:        protocol.WINBINDD_ERROR,
            StructVersion: 0,
        }
    }
    resp := buildSIDListResponse(cmd, nil)
    resp.ExtraData = []byte{0}
    return resp
}
```

#### 4b. Error Detection Functions
Pattern-matching error messages with case-insensitive strings:

**[handler_requests.go#L2409-L2420](pkg/handlers/handler_requests.go#L2409-L2420) – `isNotFoundLookupError()`:**
```go
func isNotFoundLookupError(err error) bool {
    if err == nil {
        return false
    }
    msg := strings.ToLower(err.Error())
    return strings.Contains(msg, "not found") ||
        strings.Contains(msg, "no such object") ||
        strings.Contains(msg, "result code 32") ||
        strings.Contains(msg, "ldap error 32")
}
```

**[handler_requests.go#L2286-L2298](pkg/handlers/handler_requests.go#L2286-L2298) – `isWrongPasswordAuthError()`:**
```go
func isWrongPasswordAuthError(err error) bool {
    if err == nil {
        return false
    }
    msg := strings.ToLower(err.Error())
    return strings.Contains(msg, "invalid credentials") ||
        strings.Contains(msg, "ldap error 49") ||
        strings.Contains(msg, "ldap result code 49") ||
        strings.Contains(msg, "wrong password") ||
        strings.Contains(msg, "data 52e")
}
```

**[handler_requests.go#L2299-L2310](pkg/handlers/handler_requests.go#L2299-L2310) – `isNoSuchUserAuthError()`:**
```go
func isNoSuchUserAuthError(err error) bool {
    if err == nil {
        return false
    }
    msg := strings.ToLower(err.Error())
    return strings.Contains(msg, "not found") ||
        strings.Contains(msg, "no such user") ||
        strings.Contains(msg, "no such object") ||
        strings.Contains(msg, "ldap error 32") ||
        strings.Contains(msg, "ldap result code 32") ||
        strings.Contains(msg, "result code 32")
}
```

### Issues
1. **Boilerplate:** 4 nearly-identical "not found" response functions (all return `{Result: WINBINDD_ERROR, StructVersion: 0}`)
2. **String matching fragility:** Error detection relies on substring matching of LDAP error messages
3. **Scattered logic:** Error classification functions are defined near usage sites, not centralized
4. **Inconsistency:** Some handlers check for `isNotFoundLookupError()`, others hardcode error messages

### Recommended Refactoring

#### Centralized Error Handling Module
Create `pkg/handlers/errors.go`:
```go
package handlers

import "github.com/go-ldap/ldap/v3"

type errorClass int

const (
    errorClassNotFound errorClass = iota
    errorClassWrongPassword
    errorClassNoSuchUser
    errorClassGeneric
)

// ClassifyError maps an error to a standard error class
// based on LDAP response codes rather than string matching
func ClassifyError(err error) errorClass {
    if err == nil {
        return errorClassGeneric
    }
    
    // Check LDAP error code if available
    var ldapErr *ldap.Error
    if errors.As(err, &ldapErr) {
        // LDAP error code 32 = noSuchObject
        if ldapErr.ResultCode == ldap.LDAPResultNoSuchObject {
            return errorClassNotFound
        }
        // LDAP error code 49 = invalidCredentials
        if ldapErr.ResultCode == ldap.LDAPResultInvalidCredentials {
            return errorClassWrongPassword
        }
    }
    
    // Fallback to string matching for legacy clients
    msg := strings.ToLower(err.Error())
    if strings.Contains(msg, "not found") || strings.Contains(msg, "no such object") {
        return errorClassNotFound
    }
    if strings.Contains(msg, "invalid credentials") || strings.Contains(msg, "wrong password") {
        return errorClassWrongPassword
    }
    
    return errorClassGeneric
}

// NotFoundResponse returns the standard "not found" response shape
// for all commands (struct_version=0, error result)
func NotFoundResponse() *protocol.WinbinddResponse {
    return &protocol.WinbinddResponse{
        Result:        protocol.WINBINDD_ERROR,
        StructVersion: 0,
    }
}

// PamAuthErrorResponse builds PAM auth error response based on error class
func PamAuthErrorResponse(class errorClass) *protocol.WinbinddResponse {
    resp := &protocol.WinbinddResponse{
        Result:        protocol.WINBINDD_ERROR,
        StructVersion: 0,
    }
    
    switch class {
    case errorClassNotFound:
        setPamAuthResponseData(resp, 0xC0000064, 10, "NT_STATUS_NO_SUCH_USER", "The specified account does not exist.")
    case errorClassWrongPassword:
        setPamAuthResponseData(resp, 0xC000006A, 7, "NT_STATUS_WRONG_PASSWORD", "When trying to update a password, this return status indicates that the value provided as the current password is not correct.")
    default:
        setPamAuthResponseData(resp, 1, 1, "NT_STATUS_LOGON_FAILURE", "Logon failure")
    }
    
    setPamAuthAuthoritative(resp, 1)
    return resp
}
```

**Usage:**
```go
func (h *Handler) handleGetPwNam(req *protocol.WinbinddRequest) (*protocol.WinbinddResponse, error) {
    username := extractTargetNameFromRequest(req)
    if username == "" {
        return handlers.NotFoundResponse(), nil
    }
    
    userInfo, err := h.getUserByName(username)
    if err != nil {
        class := handlers.ClassifyError(err)
        if class == handlers.errorClassNotFound {
            return handlers.NotFoundResponse(), nil
        }
        return &protocol.WinbinddResponse{
            Result:        protocol.WINBINDD_ERROR,
            StructVersion: 2,
        }, err
    }
    
    // ... build response
}
```

---

## 5. Magic Numbers, Hardcoded Offsets, and Undocumented Constants

### Severity: **MEDIUM** – Maintainability Impact: **HIGH**

### Problem
Hardcoded binary offsets, string field sizes, and response structure layouts are scattered throughout without clear documentation:

### Concrete Examples

#### 5a. String Field Size Constants
**Multiple uses of 256-byte fstring fields:**

[handler_requests.go#L2381-L2394](pkg/handlers/handler_requests.go#L2381-L2394) – `handleDsGetDCName()`:
```go
dcUNCBytes := make([]byte, 256)     // Magic number: 256
copy(dcUNCBytes, dcUNC)
buf.Write(dcUNCBytes)

dcAddressBytes := make([]byte, 256) // Magic number: 256
copy(dcAddressBytes, dcAddress)
buf.Write(dcAddressBytes)

guidBytes := make([]byte, 256)      // Magic number: 256
copy(guidBytes, info.GUID)
buf.Write(guidBytes)
```

[handler_requests.go#L2331-L2340](pkg/handlers/handler_requests.go#L2331-L2340) – `handlePamAuth()`:
```go
const (
    authOffset             = 0
    authKrb5CCNameOffset   = authOffset + 4 + protocol.FSTRING_LEN + protocol.FSTRING_LEN + 4 + 16 + 8
    authAuthoritative      = authOffset + 4 + protocol.FSTRING_LEN + protocol.FSTRING_LEN + 4 + 16 + 8 + protocol.FSTRING_LEN + 4
    authValidationLevel    = authAuthoritative + 2
    info3Offset            = 840        // Magic: why 840?
    info3LogonTime         = info3Offset + 0
    info3LogoffTime        = info3Offset + 8
    info3KickoffTime       = info3Offset + 16
    info3PassLastSetTime   = info3Offset + 24
    // ... more magic offsets
)
```

#### 5b. Response Buffer Boundaries
**Hardcoded tail data positions:**

[handler_requests.go#L31-L39](pkg/handlers/handler_requests.go#L31-L39):
```go
var (
    lookupRIDsCompatDataTail         = [8]byte{0xe0, 0xbc, 0x5c, 0x90, 0xef, 0x55, 0x00, 0x00}
    lookupRIDsCompatNotFoundDataTail = [8]byte{0xf0, 0x0f, 0xc8, 0xa8, 0x8d, 0x55, 0x00, 0x00}
    // ...
)

// Used in response building:
copy(resp.Data[3992:4000], lookupRIDsCompatDataTail[:])  // Why 3992:4000?
copy(resp.Data[3992:4000], getGrGidCompatDataTail[:])
```

#### 5c. Offset Calculations in Binary Unpacking
[handler_requests.go#L2344-L2360](pkg/handlers/handler_requests.go#L2344-L2360) – `populatePamAuthResponseFields()`:
```go
const (
    authOffset             = 0
    authKrb5CCNameOffset   = authOffset + 4 + protocol.FSTRING_LEN + protocol.FSTRING_LEN + 4 + 16 + 8
    authAuthoritative      = authOffset + 4 + protocol.FSTRING_LEN + protocol.FSTRING_LEN + 4 + 16 + 8 + protocol.FSTRING_LEN + 4
    authValidationLevel    = authAuthoritative + 2
    info3Offset            = 840
    info3LogonTime         = info3Offset + 0
    info3LogoffTime        = info3Offset + 8
    info3KickoffTime       = info3Offset + 16
    info3PassLastSetTime   = info3Offset + 24
    info3PassCanChangeTime = info3Offset + 32
    info3PassMustChange    = info3Offset + 40
    info3LogonCount        = info3Offset + 48
    info3UserRID           = info3Offset + 56
    info3GroupRID          = info3Offset + 60
    info3NumGroups         = info3Offset + 64
    info3UserFlags         = info3Offset + 68
    info3AcctFlags         = info3Offset + 72
    info3NumOtherSIDs      = info3Offset + 76
    info3DomSID            = info3Offset + 80
    info3UserName          = info3Offset + 80 + protocol.FSTRING_LEN
    info3FullName          = info3Offset + 80 + protocol.FSTRING_LEN*2
    info3LogonScript       = info3Offset + 80 + protocol.FSTRING_LEN*3
    info3HomeDir           = info3Offset + 80 + protocol.FSTRING_LEN*5
    info3LogonSrv          = info3Offset + 80 + protocol.FSTRING_LEN*7
    info3LogonDom          = info3Offset + 80 + protocol.FSTRING_LEN*8
    info6DNSDomain         = 3224
    info6PrincipalName     = 3224 + protocol.FSTRING_LEN
    unixUsername           = 3224 + protocol.FSTRING_LEN*2
)
```

### Issues
1. **Not self-documenting:** Magic numbers like `840`, `3992`, `3224` lack explanation
2. **Fragile:** If buffer layout changes, all dependent offsets break silently
3. **Error-prone:** Complex offset calculations are easy to miscalculate (e.g., `info3LogonScript = info3Offset + 80 + protocol.FSTRING_LEN*3` – why *3 and not *4?)
4. **Untraceable:** No reference to Samba protocol documentation or wire format spec
5. **Inconsistent naming:** `info3Offset = 840` vs `authOffset = 0` – different naming patterns

### Recommended Refactoring

#### Create Protocol Structure Definitions
Move to `pkg/protocol/structures.go` or similar:
```go
package protocol

// PAMAuthResponse defines the wire layout for WINBINDD_PAM_AUTH response
// Based on Samba's auth_reply structure
type PAMAuthResponse struct {
    // Auth section (offset 0)
    NTStatusCode uint32           // 0-3: NT status code
    NTStatus     [256]byte        // 4-259: NT status string (fstring)
    Message      [256]byte        // 260-515: Error message (fstring)
    PAMError     uint32           // 516-519: PAM error code
    Flags        [16]byte         // 520-535: Auth flags
    Reserved1    [8]byte          // 536-543: Reserved
    KRB5CCName   [256]byte        // 544-799: Kerberos CC name (fstring)
    Reserved2    uint32           // 800-803: Reserved
    Authoritative uint8           // 804: Authoritative flag
    ValidationLevel uint16        // 805-806: Validation level
    
    // INFO3 section (offset 840)
    Info3 NetLogonInfo3           // 840-1079: NETLOGON_INFO_3 struct
    
    // INFO6 section (offset 3224)
    Info6DNSDomain [256]byte      // 3224-3479: DNS domain (fstring)
    Info6PrincipalName [256]byte  // 3480-3735: Principal name (fstring)
    UnixUsername [256]byte        // 3736-3991: Unix username (fstring)
    Reserved3 [8]byte             // 3992-3999: Reserved
}

// ValidateLayout ensures the struct layout matches wire format
func (p *PAMAuthResponse) ValidateLayout() {
    assert(unsafe.Offsetof(p.NTStatusCode) == 0)
    assert(unsafe.Offsetof(p.NTStatus) == 4)
    assert(unsafe.Offsetof(p.Info3) == 840)
    assert(unsafe.Sizeof(p) == 4000)  // Total response size
}
```

**Benefits:**
- Single source of truth for all offsets
- Type-safe field access
- Easier to compare against Samba source
- Breaking changes (buffer resize) caught at compile time
- Self-documenting via field names and comments

---

## 6. Proto31 vs Proto33 Branching Scattered Throughout

### Severity: **MEDIUM** – Maintainability Impact: **HIGH**

### Problem
Protocol version checks are scattered across the codebase, not centralized:

### Concrete Examples

**[handler_requests.go#L67-69](pkg/handlers/handler_requests.go#L67-L69):**
```go
if h.EffectiveProtocolVersion() == 31 {
    return h.handleProto31Request(req, resp, &effectiveCmd)
}
```

**[handler_requests.go#L2179-L2183](pkg/handlers/handler_requests.go#L2179-L2183) – In `isCompatCmd13PamAuthReq()`:**
```go
func (h *Handler) isCompatCmd13PamAuthReq(req *protocol.WinbinddRequest) bool {
    if req == nil || req.Cmd != protocol.WINBINDD_LOOKUPNAME {
        return false
    }
    version := h.protocolVersion
    if version == 0 {
        version = int(protocol.DefaultProtocolVersion)
    }
    return version == 31
}
```

**[call_stats.go#L314-L337](pkg/handlers/call_stats.go#L314-L337) – Call stats command naming:**
```go
func callCommandName(cmd uint32) string {
    // Manually lists all commands with proto31/proto33 variations
    switch cmd {
    case protocol.WINBINDD_NULL:
        return "WINBINDD_NULL"
    case protocol.WINBINDD_GETPWNAM:
        return "WINBINDD_GETPWNAM"
    // ... 50+ cases
    case compatWinbinddLookupSid:
        return "WINBINDD_LOOKUPSID"
    case compatWinbinddLookupName:
        return "WINBINDD_LOOKUPNAME"
    // ... more compat cases
    }
}
```

### Issues
1. **Version checks appear in 3+ locations** (HandleRequest, individual compat checks, call_stats)
2. **No centralized protocol strategy:** Each caller must handle version differences
3. **Duplication:** Proto31 command name mapping duplicated in protocol.Proto31CommandName()
4. **Unclear feature toggles:** What does proto31 vs proto33 enable? Not documented.

### Recommended Refactoring

#### Create Protocol Strategy Pattern
```go
package handlers

// ProtocolStrategy encapsulates all protocol-version-specific logic
type ProtocolStrategy interface {
    // Route command to handler (isolates dispatch logic)
    RouteCommand(cmd uint32) (commandHandler, error)
    
    // Format command name for logging/stats
    CommandName(cmd uint32) string
    
    // Check if request matches a compat pattern
    DetectCompatRequest(req *protocol.WinbinddRequest) (canonicalCmd uint32, isCompat bool)
}

// Proto33Strategy handles current protocol
type Proto33Strategy struct{}

func (s *Proto33Strategy) RouteCommand(cmd uint32) (commandHandler, error) {
    switch cmd {
    case protocol.WINBINDD_GETPWNAM:
        return &getpwnamHandler{}, nil
    // ...
    }
    return nil, fmt.Errorf("unknown command: %d", cmd)
}

func (s *Proto33Strategy) CommandName(cmd uint32) string {
    switch cmd {
    case protocol.WINBINDD_GETPWNAM:
        return "WINBINDD_GETPWNAM"
    // ...
    }
    return fmt.Sprintf("UNKNOWN_%d", cmd)
}

func (s *Proto33Strategy) DetectCompatRequest(req *protocol.WinbinddRequest) (uint32, bool) {
    // Handle proto33-specific compat cases (cmd25 SID2XID, etc.)
    return req.Cmd, false
}

// Proto31Strategy handles legacy Samba protocol
type Proto31Strategy struct{}

func (s *Proto31Strategy) RouteCommand(cmd uint32) (commandHandler, error) {
    // Map proto31 cmd IDs to proto33 canonical handlers
    canonicalCmd, ok := proto31Mapping[cmd]
    if !ok {
        return nil, fmt.Errorf("unknown proto31 command: %d", cmd)
    }
    // Delegate to proto33 handler
    proto33 := &Proto33Strategy{}
    return proto33.RouteCommand(canonicalCmd)
}

func (s *Proto31Strategy) CommandName(cmd uint32) string {
    // Use protocol.Proto31CommandName() or custom mapping
    return protocol.Proto31CommandName(cmd)
}

// In Handler:
func (h *Handler) HandleRequest(req *protocol.WinbinddRequest) (*protocol.WinbinddResponse, error) {
    var strategy ProtocolStrategy
    if h.EffectiveProtocolVersion() == 31 {
        strategy = &Proto31Strategy{}
    } else {
        strategy = &Proto33Strategy{}
    }
    
    handler, err := strategy.RouteCommand(req.Cmd)
    if err != nil {
        return &protocol.WinbinddResponse{Result: protocol.WINBINDD_ERROR, StructVersion: 2}, err
    }
    
    return handler.Handle(req, h)
}
```

**Benefits:**
- Version-specific logic isolated in strategy objects
- Single route for all command handling
- Command naming centralized
- Easier to add new protocol versions
- Clearer separation of concerns

---

## 7. LDAP Client Initialization, Caching, and Query Patterns

### Severity: **MEDIUM** – Maintainability Impact: **MEDIUM**

### Problem
Multiple LDAP client instances and caching strategies create confusion about which client is authoritative:

### Concrete Examples

#### 7a. Three Separate Client Types in Handler
[handler.go#L20-L32](pkg/handlers/handler.go#L20-L32):
```go
type Handler struct {
    adClient        *ldapclient.ADClient           // Primary LDAP client
    domainObj       *domain.Domain                 // Domain wrapper (has its own caching)
    ldapClient      adldap.Client                  // Injected LDAP client (optional backup)
    // ... other fields
}
```

#### 7b. Backend Selection Logic
[handler.go#L439-L446](pkg/handlers/handler.go#L439-L446):
```go
func (h *Handler) backend() (handlerBackend, error) {
    if h.domainObj != nil {
        return domainBackend{domainObj: h.domainObj}, nil
    }
    if h.adClient != nil {
        return adBackend{adClient: h.adClient, ldapClient: h.ldapClient}, nil
    }
    return nil, fmt.Errorf("no backend initialized")
}
```

#### 7c. Multiple Fallback Chains
[handler_requests.go#L2896-L2954](pkg/handlers/handler_requests.go#L2896-L2954) – `collectUserSIDList()`:
```go
// Try primary backend first
if sids, sidErr := h.getUserSIDsBySID(userSID); sidErr == nil && len(sids) > 0 {
    return sids, nil
}

// Try injected LDAP client
if sids := h.collectAliasSIDsFromLDAPClient(username, userSID); len(sids) > 0 {
    return sids, nil
}

// Fall back to group lookup
gids, err := h.getUserGroups(username)
if err != nil {
    if h.ldapClient != nil {
        // Fallback to injected client
        gids, err = h.ldapClient.GetUserGroups(username)
    }
    if err != nil {
        return nil, err
    }
}

// Build SIDs from GIDs
// ... complex mapping logic
```

#### 7d. Inconsistent Cache Behavior
Manual caching in handler for LIST_USERS/LIST_GROUPS:
```go
func (h *Handler) listUsersCacheGet() (*protocol.WinbinddResponse, bool) {
    h.listUsersCacheMu.Lock()
    defer h.listUsersCacheMu.Unlock()
    
    if time.Now().After(h.listUsersCacheExpiresAt) {
        return nil, false
    }
    
    resp := &protocol.WinbinddResponse{
        Result:        protocol.WINBINDD_OK,
        StructVersion: 2,
        ExtraData:     h.listUsersCachePayload,
    }
    binary.LittleEndian.PutUint32(resp.Data[0:4], h.listUsersCacheCount)
    return resp, true
}
```

### Issues
1. **Unclear prioritization:** Why is domainObj preferred over adClient? When should ldapClient be used?
2. **Cache duplication:** Domain object has its own cache, but handler also caches LIST_USERS/LIST_GROUPS
3. **Multiple fallback chains:** No clear policy for when to fall back to injected client
4. **Hard to test:** Three different backends make unit testing complex
5. **Initialization ambiguity:** Not clear how these three clients are initialized or which is active

### Recommended Refactoring

#### Simplify to Single Authoritative Backend
```go
// Single unified backend interface
type LDAPBackend interface {
    GetUserByName(username string) (*ldapclient.UserInfo, error)
    GetUserByUID(uid uint32) (*ldapclient.UserInfo, error)
    GetGroupByName(groupname string) (*ldapclient.GroupInfo, error)
    // ... all queries
}

type Handler struct {
    backend LDAPBackend  // Single source of truth
    config  *config.Config
}

// Initialize with explicit backend choice
func NewHandler(backend LDAPBackend, config *config.Config) *Handler {
    return &Handler{
        backend: backend,
        config:  config,
    }
}

// All queries route through single backend
func (h *Handler) getUserByName(username string) (*ldapclient.UserInfo, error) {
    if isExcludedUserName(username) {
        return nil, excludedUserNotFoundError()
    }
    user, err := h.backend.GetUserByName(username)
    if err != nil {
        return nil, err
    }
    if isExcludedUserInfo(user) {
        return nil, excludedUserNotFoundError()
    }
    return user, nil
}
```

**Benefits:**
- Single backend to reason about
- Clear initialization point
- Easier to mock for testing
- Obvious fallback strategy (or no fallback)
- Caching policy centralized in backend

---

## 8. String Extraction, Field Parsing, and Binary Operations Repeated

### Severity: **LOW** – Maintainability Impact: **MEDIUM**

### Problem
Multiple similar field extraction patterns are repeated throughout handler_requests.go:

### Concrete Examples

#### 8a. String Extraction Pattern (Repeated 20+ times)
```go
// Pattern 1: From fixed field array
username := extractTargetNameFromRequest(req)

// Pattern 2: From Agent field
targetValue := strings.TrimSpace(protocol.ExtractString(req.Agent[40:]))

// Pattern 3: With fallback chain
name := protocol.ExtractString(req.AgentExtra[40:])
if name == "" {
    name = protocol.ExtractString(req.Agent[40:])
}
if name == "" {
    name = protocol.ExtractString(req.Data[:])
}

// Pattern 4: With known-tag filtering
candidate := strings.TrimSpace(protocol.ExtractString(field))
if candidate == "" || isKnownWinbindClientTag(candidate) {
    return ""
}
return candidate
```

#### 8b. Binary Field Unpacking
Multiple locations manually copy uint32 values from binary data:
```go
// Pattern 1: Direct byte access
resp.Data[0] = byte(uid)
resp.Data[1] = byte(uid >> 8)
resp.Data[2] = byte(uid >> 16)
resp.Data[3] = byte(uid >> 24)

// Pattern 2: Using binary.LittleEndian
binary.LittleEndian.PutUint32(resp.Data[0:4], uint32(uid))

// Pattern 3: Reading from request
rid := binary.LittleEndian.Uint32(req.Data[:4])

// Pattern 4: Checking for empty
if rid := binary.LittleEndian.Uint32(req.Data[:4]); rid != 0 {
    appendRID(rid)
}
```

#### 8c. String Normalization
```go
// Pattern 1: SID validation
if !strings.HasPrefix(sid, "S-") {
    // error
}

// Pattern 2: Domain stripping
if idx := strings.Index(name, "\\"); idx != -1 {
    name = name[idx+1:]
} else if idx := strings.Index(name, "@"); idx != -1 {
    name = name[:idx]
}

// Pattern 3: Trimming and case normalization
username = strings.TrimSpace(username)
username = strings.ToLower(username)
```

### Recommended Refactoring

#### Create Request Parsing Utilities
Create `pkg/handlers/parsing.go`:
```go
package handlers

import (
    "strings"
    "github.com/otuschhoff/adbind/pkg/protocol"
)

// RequestField extracts a string from a request field with fallback chain
func RequestField(req *protocol.WinbinddRequest, fields ...[]byte) string {
    for _, field := range fields {
        value := strings.TrimSpace(protocol.ExtractString(field))
        if value != "" && !isKnownWinbindClientTag(value) {
            return value
        }
    }
    return ""
}

// StripDomain removes domain prefix from name (DOMAIN\user or user@domain)
func StripDomain(name string) string {
    if idx := strings.Index(name, "\\"); idx != -1 {
        return name[idx+1:]
    }
    if idx := strings.Index(name, "@"); idx != -1 {
        return name[:idx]
    }
    return name
}

// ValidateSID checks if string is a valid SID
func ValidateSID(sid string) bool {
    return strings.HasPrefix(strings.TrimSpace(sid), "S-")
}

// ExtractSID finds a valid SID in request fields with fallback
func ExtractSID(req *protocol.WinbinddRequest, fields ...[]byte) string {
    for _, field := range fields {
        sid := strings.TrimSpace(protocol.ExtractString(field))
        if ValidateSID(sid) {
            return sid
        }
    }
    return ""
}

// ParseUint32LE reads a uint32 from little-endian bytes
func ParseUint32LE(data []byte) uint32 {
    if len(data) < 4 {
        return 0
    }
    return data[0] | (uint32(data[1]) << 8) | (uint32(data[2]) << 16) | (uint32(data[3]) << 24)
}

// PutUint32LE writes a uint32 as little-endian bytes
func PutUint32LE(data []byte, value uint32) {
    if len(data) < 4 {
        return
    }
    data[0] = byte(value)
    data[1] = byte(value >> 8)
    data[2] = byte(value >> 16)
    data[3] = byte(value >> 24)
}

// Normalize prepares a username/domain name for lookup
func Normalize(s string) string {
    return strings.TrimSpace(s)
}

// NormalizeLower prepares a username for case-insensitive comparison
func NormalizeLower(s string) string {
    return strings.ToLower(Normalize(s))
}
```

**Usage:**
```go
func (h *Handler) handleGetPwNam(req *protocol.WinbinddRequest) (*protocol.WinbinddResponse, error) {
    username := Normalize(StripDomain(
        RequestField(req, req.Agent[40:], req.Agent[32:], req.Data[:])
    ))
    
    if username == "" {
        return handlers.NotFoundResponse(), nil
    }
    
    // ... rest of handler
}
```

**Benefits:**
- DRY principle applied to common patterns
- Easier to change parsing behavior globally
- Clearer intent in handler functions
- Easier to unit test parsing logic separately

---

## 9. Test Infrastructure and Coverage Gaps

### Severity: **MEDIUM** – Maintainability Impact: **MEDIUM**

### Problem
Test coverage has gaps for critical paths and complex scenarios:

### Concrete Examples

#### 9a. Test Files
Available tests:
- [handler_test.go](pkg/handlers/handler_test.go) – Basic handler tests
- [handler_comprehensive_test.go](pkg/handlers/handler_comprehensive_test.go) – Extended tests
- [call_stats_test.go](pkg/handlers/call_stats_test.go) – Call stats tests

But **no dedicated tests** for:
- Proto31 vs proto33 dispatch parity
- Compat command detection and remapping
- Error classification and response shapes
- All field parsing functions (extractPamAuthUsername, extractPamAuthPassword, etc.)
- String normalization and SID validation
- Response buffer field packing at specific offsets

#### 9b. Integration vs Unit Test Balance
Most tests use full-stack setup (real LDAP backend required):
```go
// From handler_comprehensive_test.go
func TestHandleGetPwNam_Found(t *testing.T) {
    // Requires: setup backend, connect to LDAP, load test data
    setup := setupTestBackend(t)
    defer setup.cleanup()
    
    resp, err := setup.handler.HandleRequest(&protocol.WinbinddRequest{...})
    // ... assertions
}
```

This means:
- Tests require LDAP server to be running
- Hard to test error conditions (can't easily inject LDAP failures)
- Slow test execution
- Difficult to test specific edge cases

### Recommended Test Additions

#### Create Mock Backend
```go
// pkg/handlers/testutil/mock_backend.go
type MockBackend struct {
    GetUserByNameFunc func(username string) (*ldapclient.UserInfo, error)
    GetGroupByNameFunc func(groupname string) (*ldapclient.GroupInfo, error)
    // ... all backend interface methods
}

func (m *MockBackend) GetUserByName(username string) (*ldapclient.UserInfo, error) {
    if m.GetUserByNameFunc != nil {
        return m.GetUserByNameFunc(username)
    }
    return nil, fmt.Errorf("not found")
}
```

#### Add Unit Tests for Parsing
```go
// pkg/handlers/parsing_test.go
func TestStripDomain(t *testing.T) {
    tests := []struct {
        input    string
        expected string
    }{
        {"DOMAIN\\user", "user"},
        {"user@domain.com", "user"},
        {"user", "user"},
        {"", ""},
    }
    for _, tt := range tests {
        if got := StripDomain(tt.input); got != tt.expected {
            t.Errorf("StripDomain(%q) = %q, want %q", tt.input, got, tt.expected)
        }
    }
}

func TestValidateSID(t *testing.T) {
    tests := []struct {
        sid      string
        expected bool
    }{
        {"S-1-5-21-323-141-556", true},
        {"S-1-0-0", true},
        {"invalid", false},
        {"", false},
    }
    for _, tt := range tests {
        if got := ValidateSID(tt.sid); got != tt.expected {
            t.Errorf("ValidateSID(%q) = %v, want %v", tt.sid, got, tt.expected)
        }
    }
}
```

#### Add Proto Version Parity Tests
```go
// pkg/handlers/dispatch_test.go
func TestProto31Proto33DispatchParity(t *testing.T) {
    // Ensure all commands in proto31 mapping have corresponding handlers
    for proto31Cmd, proto33Cmd := range proto31Mapping {
        // Create request with each proto31 command
        req := &protocol.WinbinddRequest{Cmd: proto31Cmd}
        
        // Route through proto31 strategy
        proto31Strategy := &Proto31Strategy{}
        handler31, err := proto31Strategy.RouteCommand(proto31Cmd)
        if err != nil {
            t.Errorf("Proto31 command %d: route error: %v", proto31Cmd, err)
            continue
        }
        
        // Route through proto33 strategy with mapped command
        proto33Strategy := &Proto33Strategy{}
        handler33, err := proto33Strategy.RouteCommand(proto33Cmd)
        if err != nil {
            t.Errorf("Proto33 command %d (from proto31 %d): route error: %v", proto33Cmd, proto31Cmd, err)
            continue
        }
        
        // Handlers should be equivalent (same name)
        if fmt.Sprintf("%T", handler31) != fmt.Sprintf("%T", handler33) {
            t.Errorf("Handler type mismatch for proto31 %d -> proto33 %d: got %T vs %T",
                proto31Cmd, proto33Cmd, handler31, handler33)
        }
    }
}
```

---

## 10. Package Organization and Naming Clarity

### Severity: **LOW** – Maintainability Impact: **MEDIUM**

### Problem
Some organization patterns could be clearer:

### Concrete Examples

#### 10a. Large Monolithic Package
`pkg/handlers` contains:
- **handler.go** (800+ lines) – Multiple concerns: initialization, backend selection, helper methods
- **handler_requests.go** (2800+ lines) – All command handlers in single file
- **call_stats.go** (400+ lines) – Performance tracking and statistics
- **handler_test.go**, **handler_comprehensive_test.go**, **call_stats_test.go** – Tests scattered

Better organization:
```
pkg/handlers/
  handler.go                    # Core Handler struct and initialization
  dispatch.go                   # Command routing and protocol strategies
  parsing.go                    # Request field extraction utilities
  errors.go                     # Error classification and response building
  
  commands/
    passwd.go                   # GETPWNAM, GETPWUID, GETPWSID handlers
    group.go                    # GETGRNAM, GETGRGID, GETGROUPS handlers
    lookup.go                   # LOOKUPSID, LOOKUPNAME handlers
    sid_conversion.go           # SID_TO_UID, UID_TO_SID, etc.
    auth.go                     # PAM_AUTH handler
    list.go                     # LIST_USERS, LIST_GROUPS handlers
    dc_lookup.go                # GETDCNAME, DSGETDCNAME handlers
    misc.go                     # PING, INFO, DOMAIN_NAME, etc.
  
  testutil/
    mock_backend.go
    fixtures.go
  
  tests/
    parsing_test.go
    dispatch_test.go
    passwd_handlers_test.go
    group_handlers_test.go
    auth_handlers_test.go
    integration_test.go
```

#### 10b. Confusing Function Names
Some extraction functions have similar names that don't clearly express intent:

```go
extractGetDCNameTargetDomain(req)        // Specific to one command
extractTargetNameFromRequest(req)        // Generic
extractPamAuthUsername(req)              // Specific to one command
extractPamAuthPassword(req)              // Specific to one command
extractGetGroupsUsername(req)            // Specific to one command
RequestField(req, fields...)             // Generic utility (proposed)
```

**Better naming pattern:**
```go
// Specific extractors for complex commands
func extractDsGetDCNameDomain(req *protocol.WinbinddRequest) string
func extractPamAuthCredentials(req *protocol.WinbinddRequest) (username, password string)
func extractGetGroupsUsername(req *protocol.WinbinddRequest) (username, callerTag string)

// Generic utilities
func RequestField(req *protocol.WinbinddRequest, fields ...[]byte) string
func ExtractSID(req *protocol.WinbinddRequest, fields ...[]byte) string
```

### Recommended Refactoring

#### Reorganize Package Structure
Move to:
```
pkg/handlers/
  core.go                       # Handler struct, initialization, backend selection
  dispatch.go                   # Command routing, protocol strategies
  parsing.go                    # Field extraction utilities
  errors.go                     # Error handling and response builders
  
  commands/                     # Each command type in its own file
    passwd.go                   # GETPWNAM, GETPWUID, GETPWSID, LIST_USERS
    group.go                    # GETGRNAM, GETGRGID, GETGROUPS, LIST_GROUPS
    lookup.go                   # LOOKUPSID, LOOKUPNAME
    sid_xid.go                  # SID/UID/GID conversions, XIDS_TO_SIDS
    auth.go                     # PAM_AUTH
    dc.go                       # GETDCNAME, DSGETDCNAME, DOMAIN_INFO
    misc.go                     # PING, INFO, DOMAIN_NAME, NETBIOS_NAME, etc.
```

**Benefits:**
- Handlers logically grouped by functionality
- Easier to find related handlers
- Commands/ package could be reused by other servers
- Clear separation of concerns

---

## Summary Table

| Category | Severity | Impact | Effort | Priority |
|----------|----------|--------|--------|----------|
| 1. Duplicate dispatch | HIGH | CRITICAL | Medium | **P0** |
| 2. Compat remaps | MEDIUM | HIGH | Small | P1 |
| 3. Oversized functions | HIGH | HIGH | Large | P1 |
| 4. Error handling | MEDIUM | MEDIUM | Small | P2 |
| 5. Magic numbers | MEDIUM | HIGH | Medium | P1 |
| 6. Proto31 branching | MEDIUM | HIGH | Medium | P1 |
| 7. LDAP initialization | MEDIUM | MEDIUM | Medium | P2 |
| 8. String operations | LOW | MEDIUM | Small | P3 |
| 9. Test coverage | MEDIUM | MEDIUM | Medium | P2 |
| 10. Package organization | LOW | MEDIUM | Large | P3 |

---

## Recommended Implementation Order

1. **Phase 1 (High Impact):**
   - Unify command dispatch (category #1) – enables all other improvements
   - Extract error handling (category #4) – low risk, immediate clarity
   - Create response builders (category #5) – document response layouts

2. **Phase 2 (Medium Impact):**
   - Refactor oversized functions (category #3) – split into command-specific handlers
   - Centralize protocol strategies (category #6) – eliminate scattered version checks
   - Extract parsing utilities (category #8) – DRY up field extraction

3. **Phase 3 (Quality):**
   - Add comprehensive unit tests (category #9) – mock backends
   - Reorganize package structure (category #10) – refactor into commands/ subpackage
   - Simplify LDAP backends (category #7) – single authoritative backend

---

## References

- [Protocol Implementations](pkg/protocol/winbind.go#L1-L100)
- [Command Handler Dispatch](pkg/handlers/handler_requests.go#L50-L220)
- [Error Handling Patterns](pkg/handlers/handler_requests.go#L2093-L2315)
- [Handler Repository Notes](/memories/repo/handlers-refactor-notes.md)

