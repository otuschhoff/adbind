# WINBINDD_DSGETDCNAME (Command 37 / 0x25) Protocol Definition

## 1. Command Code Definition

```c
// From nsswitch/winbind_struct_protocol.h
enum winbindd_cmd {
    ...
    WINBINDD_DSGETDCNAME,    /* Issue a DsGetDCName Request */
    ...
};

// Command number: 37 (0x25)
// Added in interface version 26
```

---

## 2. Request Structure

### Winbind Request (Wrapper)

```c
// From nsswitch/winbind_struct_protocol.h
struct winbindd_request {
    uint32_t length;
    enum winbindd_cmd cmd;          /* WINBINDD_DSGETDCNAME */
    enum winbindd_cmd original_cmd;
    pid_t pid;
    uint32_t wb_flags;
    uint32_t flags;
    fstring domain_name;
    char client_name[32];
    uint64_t traceid;
    
    union {
        ...
        struct {
            fstring domain_name;    /* Domain to query (e.g., "ADDOMAIN") */
            fstring domain_guid;    /* Domain GUID as string (e.g., "{12345678-...}") */
            fstring site_name;      /* Specific site to query (optional) */
            uint32_t flags;         /* DS_* flags */
        } dsgetdcname;
        ...
    } data;
    
    union {
        SMB_TIME_T padding;
        char *data;
    } extra_data;
    uint32_t extra_len;
    char null_term;
};

// Field sizes in winbind_struct_protocol.h:
#define FSTRING_LEN 256

typedef char fstring[FSTRING_LEN];
```

### Request Field Details

| Field | Type | Size | Description |
|-------|------|------|-------------|
| `domain_name` | fstring | 256 bytes | Domain name in NetBIOS or DNS format (e.g., "ADDOMAIN" or "addomain.com") |
| `domain_guid` | fstring | 256 bytes | Domain GUID as string representation (e.g., "{12345678-1234-5678-90ab-cdef12345678}") |
| `site_name` | fstring | 256 bytes | Site name (e.g., "Default-First-Site-Name") or empty if not specified |
| `flags` | uint32_t | 4 bytes | DS_* flags controlling DC discovery behavior |

### Common DS_* Flags

```c
// From librpc/idl/netlogon.idl
typedef [bitmap32bit] bitmap {
    DS_FORCE_REDISCOVERY              = 0x00000001,
    DS_DIRECTORY_SERVICE_REQUIRED     = 0x00000010,
    DS_DIRECTORY_SERVICE_PREFERRED    = 0x00000020,
    DS_GC_SERVER_REQUIRED             = 0x00000040,
    DS_PDC_REQUIRED                   = 0x00000080,
    DS_BACKGROUND_ONLY                = 0x00000100,
    DS_IP_REQUIRED                    = 0x00000200,
    DS_KDC_REQUIRED                   = 0x00000400,
    DS_TIMESERV_REQUIRED              = 0x00000800,
    DS_WRITABLE_REQUIRED              = 0x00001000,
    DS_GOOD_TIMESERV_PREFERRED        = 0x00002000,
    DS_AVOID_SELF                     = 0x00004000,
    DS_ONLY_LDAP_NEEDED               = 0x00008000,
    DS_IS_FLAT_NAME                   = 0x00010000,
    DS_IS_DNS_NAME                    = 0x00020000,
    DS_TRY_NEXTCLOSEST_SITE           = 0x00040000,
    DS_DIRECTORY_SERVICE_6_REQUIRED   = 0x00080000,  /* 2008 */
    DS_WEB_SERVICE_REQUIRED           = 0x00100000,
    DS_DIRECTORY_SERVICE_8_REQUIRED   = 0x00200000,  /* 2012 */
    DS_DIRECTORY_SERVICE_9_REQUIRED   = 0x00400000,  /* 2012R2 */
    DS_DIRECTORY_SERVICE_10_REQUIRED  = 0x00800000,  /* 2016 */
    DS_RETURN_DNS_NAME                = 0x40000000,
    DS_RETURN_FLAT_NAME               = 0x80000000
} netr_DsRGetDCName_flags;
```

---

## 3. Response Structure

### Winbind Response (Wrapper)

```c
// From nsswitch/winbind_struct_protocol.h
struct winbindd_response {
    uint32_t length;
    enum winbindd_result result;    /* WINBINDD_OK, WINBINDD_ERROR, or WINBINDD_PENDING */
    
    union {
        int interface_version;
        ...
        struct {
            fstring dc_unc;              /* \\DC_HOSTNAME */
            fstring dc_address;          /* IP address or \\NETBIOS_NAME */
            uint32_t dc_address_type;    /* DS_ADDRESS_TYPE_INET or DS_ADDRESS_TYPE_NETBIOS */
            fstring domain_guid;         /* Domain GUID as string */
            fstring domain_name;         /* Domain name (NetBIOS or DNS) */
            fstring forest_name;         /* Forest name */
            uint32_t dc_flags;           /* DC capability flags */
            fstring dc_site_name;        /* DC site name */
            fstring client_site_name;    /* Client site name */
        } dsgetdcname;
        ...
    } data;
    
    union {
        SMB_TIME_T padding;
        void *data;
    } extra_data;
};
```

### Response Field Details

| Field | Type | Size | Description |
|-------|------|------|-------------|
| `dc_unc` | fstring | 256 bytes | DC UNC name in format `\\COMPUTERNAME` (with leading backslashes) |
| `dc_address` | fstring | 256 bytes | DC IP address (IPv4 or IPv6) or `\\NETBIOS_NAME` (if NetBIOS address type) |
| `dc_address_type` | uint32_t | 4 bytes | Address type: 1=INET (IPv4/IPv6), 2=NETBIOS |
| `domain_guid` | fstring | 256 bytes | Domain GUID as string (e.g., "{12345678-...}") |
| `domain_name` | fstring | 256 bytes | Domain name (NetBIOS or DNS based on DS_RETURN_* flags) |
| `forest_name` | fstring | 256 bytes | Forest root domain name |
| `dc_flags` | uint32_t | 4 bytes | DC server type flags |
| `dc_site_name` | fstring | 256 bytes | DC's site name |
| `client_site_name` | fstring | 256 bytes | Client's site name |

### Address Type Enumeration

```c
// From librpc/idl/netlogon.idl
typedef [v1_enum] enum {
    DS_ADDRESS_TYPE_INET    = 1,    /* IPv4 or IPv6 address */
    DS_ADDRESS_TYPE_NETBIOS = 2     /* NetBIOS name */
} netr_DsRGetDCNameInfo_AddressType;
```

### DC Flags (Server Type Flags)

```c
// From librpc/idl/netlogon.idl / librpc/idl/nbt.idl
typedef [bitmap32bit] bitmap {
    DS_SERVER_PDC                    = 0x00000001,  /* PDC */
    DS_SERVER_GC                     = 0x00000004,  /* Global Catalog */
    DS_SERVER_LDAP                   = 0x00000008,  /* LDAP server */
    DS_SERVER_DS                     = 0x00000010,  /* Directory Services */
    DS_SERVER_KDC                    = 0x00000020,  /* Kerberos KDC */
    DS_SERVER_TIMESERV               = 0x00000040,  /* Time service */
    DS_SERVER_CLOSEST                = 0x00000080,  /* Closest DC to client */
    DS_SERVER_WRITABLE               = 0x00000100,  /* Writable DC */
    DS_SERVER_GOOD_TIMESERV          = 0x00000200,  /* Good time server */
    DS_SERVER_NDNC                   = 0x00000400,  /* Non-domain NC replicated */
    DS_SERVER_SELECT_SECRET_DOMAIN_6 = 0x00000800,  /* 2008 RODC */
    DS_SERVER_FULL_SECRET_DOMAIN_6   = 0x00001000,  /* 2008 full secrets */
    DS_SERVER_ADS_WEB_SERVICE        = 0x00002000,  /* Web service */
    DS_SERVER_DS_8                   = 0x00004000,  /* 2012 */
    DS_SERVER_DS_9                   = 0x00008000,  /* 2012R2 */
    DS_SERVER_DS_10                  = 0x00010000,  /* 2016 */
    DS_SERVER_HAS_DNS_NAME           = 0x00020000,  /* Has DNS name */
    DS_SERVER_IS_DEFAULT_NC          = 0x00040000,  /* Is default NC */
    DS_SERVER_FOREST_ROOT            = 0x00080000   /* Forest root */
} nbt_server_type;
```

---

## 4. Complete netr_DsRGetDCNameInfo Structure (IDL Definition)

```c
// From librpc/idl/netlogon.idl
typedef [public] struct {
    [string,charset(UTF16)] uint16 *dc_unc;           /* UNC name */
    [string,charset(UTF16)] uint16 *dc_address;       /* IP address */
    netr_DsRGetDCNameInfo_AddressType dc_address_type;
    GUID domain_guid;
    [string,charset(UTF16)] uint16 *domain_name;
    [string,charset(UTF16)] uint16 *forest_name;
    nbt_server_type dc_flags;
    [string,charset(UTF16)] uint16 *dc_site_name;
    [string,charset(UTF16)] uint16 *client_site_name;
} netr_DsRGetDCNameInfo;

// GUID structure (UUID)
typedef struct {
    uint32 time_low;
    uint16 time_mid;
    uint16 time_hi_and_version;
    uint8  clock_seq_hi_and_reserved;
    uint8  clock_seq_low;
    uint8  node[6];
} GUID;  /* Total: 16 bytes */
```

---

## 5. NDR Binary Encoding Format

### Overview

The response data is encoded using NDR (Network Data Representation) as per MS-NRPC specification. The `netr_DsRGetDCNameInfo` structure is serialized using Samba's NDR marshalling code.

### Serialization Method (from source3/libsmb/dsgetdcname.c)

```c
// Cache storage: encode NETLOGON_SAM_LOGON_RESPONSE_EX containing DsGetDCNameInfo
enum ndr_err_code ndr_err;
DATA_BLOB blob;

// The response is serialized as NETLOGON_SAM_LOGON_RESPONSE_EX
ndr_err = ndr_push_struct_blob(&blob, mem_ctx, response_struct,
                               (ndr_push_flags_fn_t)
                               ndr_push_NETLOGON_SAM_LOGON_RESPONSE_EX);

// For deserialization (when reading from cache):
ndr_err = ndr_pull_struct_blob(&blob, mem_ctx, &response_struct,
                               (ndr_pull_flags_fn_t)
                               ndr_pull_NETLOGON_SAM_LOGON_RESPONSE_EX);
```

### Field Encoding Details

#### Strings (UTF-16 LE)

All string fields (`dc_unc`, `dc_address`, `domain_name`, `forest_name`, `dc_site_name`, `client_site_name`) are:

1. **Length-prefixed**: 4-byte little-endian length value (count of characters, NOT bytes)
2. **UTF-16 LE encoded**: Each character is 2 bytes
3. **Null-terminated**: Includes 2-byte null terminator in encoded data

Example for `dc_unc = "\\DC01"` (5 characters + 1 null = 6 chars):
```
04 00 00 00              // Length: 5 (0x04 in little-endian)
5c 00 44 00 43 00 30 00 31 00 00 00  // \\DC01 in UTF-16 LE + null
```

#### GUID (16 bytes, little-endian)

```c
struct {
    uint32_t time_low;           // 4 bytes, little-endian
    uint16_t time_mid;           // 2 bytes, little-endian
    uint16_t time_hi_and_version; // 2 bytes, little-endian
    uint8_t  clock_seq_hi_and_reserved; // 1 byte
    uint8_t  clock_seq_low;      // 1 byte
    uint8_t  node[6];            // 6 bytes
} GUID;  // Total: 16 bytes
```

Example: `12345678-1234-5678-90ab-cdef12345678`
```
78 56 34 12              // time_low:    0x12345678
34 12                    // time_mid:    0x1234
78 56                    // time_hi_and_version: 0x5678
90 ab cf ef              // clock_seq and node first 2 bytes
12 34 56 78              // node last 4 bytes
```

#### Enumerations (uint32_t)

`dc_address_type` is encoded as:
```
01 00 00 00              // 0x00000001 = DS_ADDRESS_TYPE_INET
// or
02 00 00 00              // 0x00000002 = DS_ADDRESS_TYPE_NETBIOS
```

#### Flags (uint32_t)

`dc_flags` is encoded as:
```
13 00 00 08              // Example: 0x08000013 (multiple flags combined)
```

---

## 6. Winbind Protocol Handler Code

### Request Processing (from source3/winbindd/winbindd_dsgetdcname.c)

```c
struct winbindd_dsgetdcname_state {
    struct GUID guid;
    char *domain_name;
    char *site_name;
    struct netr_DsRGetDCNameInfo *dc_info;
};

struct tevent_req *winbindd_dsgetdcname_send(TALLOC_CTX *mem_ctx,
                                           struct tevent_context *ev,
                                           struct winbindd_cli_state *cli,
                                           struct winbindd_request *request)
{
    // 1. Parse request fields
    request->data.dsgetdcname.domain_name[sizeof(...)-1] = '\0';
    request->data.dsgetdcname.site_name[sizeof(...)-1] = '\0';
    request->data.dsgetdcname.domain_guid[sizeof(...)-1] = '\0';

    // 2. Convert domain_guid string to GUID binary
    ds_flags = get_dsgetdc_flags(request->data.dsgetdcname.flags);
    status = GUID_from_string(request->data.dsgetdcname.domain_guid, &state->guid);

    // 3. Call async RPC to DsGetDCName
    subreq = dcerpc_wbint_DsGetDcName_send(
        state, ev, child_binding_handle,
        request->data.dsgetdcname.domain_name,
        guid_ptr,
        request->data.dsgetdcname.site_name,
        ds_flags, &state->dc_info);
    
    tevent_req_set_callback(subreq, winbindd_dsgetdcname_done, req);
    return req;
}

NTSTATUS winbindd_dsgetdcname_recv(struct tevent_req *req,
                                  struct winbindd_response *response)
{
    struct winbindd_dsgetdcname_state *state = tevent_req_data(req, ...);
    struct GUID_txt_buf guid_str_buf;
    char *guid_str;
    
    // Copy results from dc_info to response
    fstrcpy(response->data.dsgetdcname.dc_unc, state->dc_info->dc_unc);
    fstrcpy(response->data.dsgetdcname.dc_address, state->dc_info->dc_address);
    response->data.dsgetdcname.dc_address_type = state->dc_info->dc_address_type;
    
    // Convert GUID back to string
    guid_str = GUID_buf_string(&state->dc_info->domain_guid, &guid_str_buf);
    fstrcpy(response->data.dsgetdcname.domain_guid, guid_str);
    
    fstrcpy(response->data.dsgetdcname.domain_name, state->dc_info->domain_name);
    fstrcpy(response->data.dsgetdcname.forest_name, state->dc_info->forest_name);
    response->data.dsgetdcname.dc_flags = state->dc_info->dc_flags;
    fstrcpy(response->data.dsgetdcname.dc_site_name, state->dc_info->dc_site_name);
    fstrcpy(response->data.dsgetdcname.client_site_name, state->dc_info->client_site_name);
    
    return NT_STATUS_OK;
}
```

### DC Info Construction (from source3/libsmb/dsgetdcname.c)

```c
static NTSTATUS make_domain_controller_info(TALLOC_CTX *mem_ctx,
                                            const char *dc_unc,
                                            const char *dc_address,
                                            uint32_t dc_address_type,
                                            const struct GUID *domain_guid,
                                            const char *domain_name,
                                            const char *forest_name,
                                            uint32_t flags,
                                            const char *dc_site_name,
                                            const char *client_site_name,
                                            struct netr_DsRGetDCNameInfo **info_out)
{
    struct netr_DsRGetDCNameInfo *info;
    
    info = talloc_zero(mem_ctx, struct netr_DsRGetDCNameInfo);
    
    // DC UNC: ensure backslash prefix
    if (dc_unc && !(dc_unc[0] == '\\' && dc_unc[1] == '\\')) {
        info->dc_unc = talloc_asprintf(mem_ctx, "\\\\%s", dc_unc);
    } else {
        info->dc_unc = talloc_strdup(mem_ctx, dc_unc);
    }
    
    // DC Address: same backslash handling
    if (dc_address && !(dc_address[0] == '\\' && dc_address[1] == '\\')) {
        info->dc_address = talloc_asprintf(mem_ctx, "\\\\%s", dc_address);
    } else {
        info->dc_address = talloc_strdup(mem_ctx, dc_address);
    }
    
    info->dc_address_type = dc_address_type;
    
    if (domain_guid) {
        info->domain_guid = *domain_guid;  // Copy 16-byte GUID
    }
    
    if (domain_name) {
        info->domain_name = talloc_strdup(mem_ctx, domain_name);
    }
    
    if (forest_name && *forest_name) {
        info->forest_name = talloc_strdup(mem_ctx, forest_name);
        flags |= DS_DNS_FOREST_ROOT;
    }
    
    info->dc_flags = flags;
    
    if (dc_site_name) {
        info->dc_site_name = talloc_strdup(mem_ctx, dc_site_name);
    }
    
    if (client_site_name) {
        info->client_site_name = talloc_strdup(mem_ctx, client_site_name);
    }
    
    *info_out = info;
    return NT_STATUS_OK;
}
```

---

## 7. Protocol Flow Diagram

```
Client (wbinfo/application)
    |
    v
[1] Send WINBINDD_DSGETDCNAME request
    {
        domain_name:  "ADDOMAIN" or "addomain.com"
        domain_guid:  "{12345678-1234-5678-90ab-cdef12345678}" (or empty)
        site_name:    "Default-First-Site-Name" (or empty)
        flags:        DS_DIRECTORY_SERVICE_REQUIRED | DS_IP_REQUIRED
    }
    |
    v
Winbind Daemon (winbindd_dsgetdcname_send)
    |
    [2] Parse and convert request fields
    [3] Call DsGetDCName RPC internally
    |
    v
Domain Controller Discovery
    |
    [4a] Cache lookup (if not DS_FORCE_REDISCOVERY)
    [4b] DNS SRV query (for DNS names)
    [4c] NetBIOS broadcast (for flat names)
    [4d] CLDAP ping to DC
    |
    v
DC Info Retrieved (netr_DsRGetDCNameInfo)
    |
    [5] Convert info to response format
    [6] Send WINBINDD_OK response with:
    {
        dc_unc:           "\\DC01"
        dc_address:       "192.168.1.100" or "\\DC01"
        dc_address_type:  1 (INET) or 2 (NETBIOS)
        domain_guid:      "{12345678-...}"
        domain_name:      "ADDOMAIN" or "addomain.com"
        forest_name:      "forest.com"
        dc_flags:         0x08000013 (combination of DS_SERVER_* flags)
        dc_site_name:     "Default-First-Site-Name"
        client_site_name: "Default-First-Site-Name"
    }
    |
    v
Client receives response
```

---

## 8. Example Binary Encoding (Complete DsGetDCName Response)

### Request Bytes:
```
Command:    0x25 (37 decimal = WINBINDD_DSGETDCNAME)
data.dsgetdcname:
  domain_name:   "ADDOMAIN\0" (fstring[256])
  domain_guid:   "{12345678-1234-5678-90ab-cdef12345678}\0" (fstring[256])
  site_name:     "\0" (empty, fstring[256])
  flags:         0x00000010 (DS_DIRECTORY_SERVICE_REQUIRED)
```

### Response Bytes (simplified):
```
result:     0x00 (WINBINDD_OK)
data.dsgetdcname:
  dc_unc:             "\\DC01\0" (fstring[256])
  dc_address:         "192.168.1.100\0" (fstring[256])
  dc_address_type:    0x00000001 (DS_ADDRESS_TYPE_INET)
  domain_guid:        "{12345678-1234-5678-90ab-cdef12345678}\0" (fstring[256])
  domain_name:        "ADDOMAIN\0" (fstring[256])
  forest_name:        "addomain.com\0" (fstring[256])
  dc_flags:           0x08000013 (various DS_SERVER_* flags)
  dc_site_name:       "Default-First-Site-Name\0" (fstring[256])
  client_site_name:   "Default-First-Site-Name\0" (fstring[256])
```

---

## 9. Key Implementation Notes

1. **String Handling**: All strings in the winbind protocol are fstring (fixed-size char arrays, 256 bytes each), NOT length-prefixed like in NDR encoding.

2. **GUID Conversion**: 
   - Request: string format "{12345678-1234-5678-90ab-cdef12345678}"
   - Response: string format (converted back from 16-byte binary)
   - Internally: 16-byte binary GUID structure

3. **Address Handling**:
   - If `dc_address_type = DS_ADDRESS_TYPE_INET`, `dc_address` contains an IP address (IPv4 or IPv6)
   - If `dc_address_type = DS_ADDRESS_TYPE_NETBIOS`, `dc_address` contains a NetBIOS name with `\\` prefix

4. **DC UNC Format**: Always has `\\` prefix (two backslashes) when returned, e.g., `\\DC01` or `\\SERVER.addomain.com`

5. **Caching**: Results are cached using gencache with TTL of 15 minutes (900 seconds) by default.

6. **Async Processing**: The operation is fully asynchronous using tevent callbacks.

---

## References

- **Samba Source**: `librpc/idl/netlogon.idl`
- **Samba Source**: `nsswitch/winbind_struct_protocol.h`
- **Samba Source**: `source3/libsmb/dsgetdcname.c`
- **Samba Source**: `source3/winbindd/winbindd_dsgetdcname.c`
- **MS-NRPC**: Network Data Representation Protocol Specification
- **MS-ADTS**: Active Directory Technical Specification
