# Winbind Protocol v33 Response Serialization Fix

## Problem
`wbinfo -i username` returned truncated/incorrect output:
```
::0:0:.N:/bin/bash:
```

Instead of expected:
```
user01:x:10001:5000:User One, Example:/fme/users/user01:/bin/bash
```

## Root Causes

### 1. Incorrect Header Format
- **Was using:** 16-byte header (Length + StructVersion + Result + ExtraLen)  
- **Should be:** 8-byte header (Length + StructVersion only)
- Protocol v33 uses simplified 8-byte header for struct responses

### 2. Wrong Data Array Size  
- **Was:** `Data[3992]byte` (total 16 + 3992 = 4008 bytes)
- **Should be:** `Data[4000]byte` (total 8 + 4000 = 4008 bytes)
- Total response size must be exactly 4008 bytes

### 3. PING Response Format
- **Was:** Protocol version in `Result` field (part of removed 16-byte header)
- **Should be:** Protocol version in first 4 bytes of `Data` array
- For PING/NULL command, version goes in `Data[0:4]` as uint32

## Changes Made

### File: `pkg/protocol/winbind.go`

#### 1. Changed Data Array Size (Line 156)
```go
// Before:
Data [3992]byte

// After:
Data [4000]byte
```

#### 2. Modified Serialize() Method (Lines 215-241)
```go
// Before (16-byte header):
r.Length = uint32(16 + len(r.Data) + len(r.ExtraData))
binary.Write(buf, binary.LittleEndian, r.Length)
binary.Write(buf, binary.LittleEndian, r.StructVersion)
binary.Write(buf, binary.LittleEndian, r.Result)        // REMOVED
binary.Write(buf, binary.LittleEndian, r.ExtraLen)      // REMOVED
buf.Write(r.Data[:])

// After (8-byte header):
dataSize := len(r.Data)
r.Length = uint32(8 + dataSize)
binary.Write(buf, binary.LittleEndian, r.Length)
binary.Write(buf, binary.LittleEndian, r.StructVersion)
buf.Write(r.Data[:])  // Data starts immediately after 8-byte header
```

### File: `pkg/handlers/handler.go`

#### Fixed handlePing() (Lines 158-173)
```go
// Before:
return &protocol.WinbinddResponse{
    Result: uint32(version),  // Wrong: tried to use Result in header
}, nil

// After:
resp := &protocol.WinbinddResponse{
    Result: protocol.WINBINDD_OK,
}

// Protocol version goes in first 4 bytes of Data array
binary.LittleEndian.PutUint32(resp.Data[0:4], uint32(version))

return resp, nil
```

## Protocol Details (from strace analysis)

### Real Samba winbind PING response:
```
\xa8\x0f\x00\x00  # Length: 4008 bytes
\x02\x00\x00\x00  # StructVersion: 2
\x21\x00\x00\x00  # First 4 bytes of Data: protocol version 33 (0x21)
\x00\x00\x00\x00  # Rest of Data: zeros
...
```

### Real Samba winbind GETPWNAM response:
```
\xa8\x0f\x00\x00  # Length: 4008 bytes
\x02\x00\x00\x00  # StructVersion: 2
user01\0...       # Data starts immediately: Winpasswd struct begins
```

## Response Format Rules

1. **ALL responses:** Use 8-byte header (Length + StructVersion)
2. **Total size:** Always 4008 bytes (8 + 4000)
3. **PING responses:** Protocol version in `Data[0:4]` as uint32 little-endian
4. **Struct responses:** Serialized struct starts at `Data[0]`
5. **No Result/ExtraLen** in header (unlike protocol v32 or older versions)

## Verification

```bash
$ wbinfo -p
Ping to winbindd succeeded

$ wbinfo -i user01  
user01:x:10001:5000:User One, Example:/fme/users/user01:/bin/bash

$ wbinfo -i root
root:x:10000:10000:Serviceaccount: root:/home/root:/bin/bash

$ wbinfo -i administrator
Administrator:x:10000:10000:Administrator:/home/administrator:/bin/bash
```

## Key Insights

- Header format varies by protocol version, not command type
- Protocol v33 simplified headers to reduce overhead
- For simple responses (PING), data payload contains the result value
- Total response size is constant (4008 bytes) regardless of actual data length
- Byte alignment is critical - 8 extra bytes in header shifted entire payload

## Affected Commands

This fix applies to all winbind commands returning struct data:
- `WINBINDD_GETPWNAM` (get user by name) ✓ Fixed
- `WINBINDD_GETPWUID` (get user by UID) - needs same fix
- `WINBINDD_GETPWSID` (get user by SID) - needs same fix  
- Other struct responses (groups, etc.) - review needed

PING command (WINBINDD_NULL) also fixed specifically for protocol version exchange.
