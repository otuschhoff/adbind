# Protocol Command Contract (R7)

Qualification date: 2026-10-07. This is an implemented-command contract, not complete winbind, NETLOGON, or live AD parity. Production reads use the leased Domain owner; password authentication has a separate explicit backend and never uses read failover. Legacy constructors remain for compatibility/fixtures, not daemon generations. User/group types are shared with `ldapattr`; the legacy facade's unused topology/site/computer stubs have been removed.

## Wire Profiles

The authoritative mapping is `pkg/protocol/commands.go`. `NativeCommands` returns an independent copy; `ResolveCommand` rejects unknown commands/versions. Protocol code imports no handlers. The public Samba `nsswitch/winbind_struct_protocol.h` definitions from tags `samba-4.16.10`, `samba-4.17.12`, and `samba-4.22.6` were compiled with `sizeof`/`offsetof` on this Linux x86-64 host:

| Version | Fixed Request | Command Union Offset | Extra Length Offset | Fixed Response | Response Data Offset |
| --- | --- | --- | --- | --- | --- |
| 31 | 2128 | 312 | 2120 | 4008 | 8 |
| 32 | 2136 | 320 | 2128 | 4008 | 8 |
| 33 | 2136 | 320 | 2128 | 4008 | 8 |

Native flags are at offset 20, **not** extra length. Declared native sidebands follow the fixed request and are read under the existing I/O deadline and total 1 MiB frame cap. Truncated frames, absent declared sidebands and oversized responses fail closed. The response header is length/result, not length/struct-version. Legacy `StructVersion` fields remain replay metadata; serialization writes the actual ERROR (0), PENDING (1), or OK (2) result.

These sizes describe the tested 64-bit ABI, not every architecture. The historical 2096-byte request remains recognized for compatibility tests but is not a measured native structure. The internal 1824-byte fixture profile has older opcode numbering; its constants are not native opcodes. Configure the server version to match the client. Version 32 removes INIT_CONNECTION; version 33 additionally removes SHOW_SEQUENCE, shifting later opcodes.

## Native Matrix

Implemented means the dispatcher provides the operation; limitations are part of its contract. Numbers below are native opcodes, not internal fixture constants.

| Command(s) | v31 | v32 | v33 | Contract |
| --- | --- | --- | --- | --- |
| INTERFACE_VERSION | 0 | 0 | 0 | Implemented; configured version |
| GETPWNAM, GETPWUID, GETPWSID | 1,2,3 | 1,2,3 | 1,2,3 | Implemented POSIX user lookup |
| GETGRNAM, GETGRGID, GETGROUPS | 4,5,6 | 4,5,6 | 4,5,6 | Implemented group/membership lookup |
| SETPWENT, ENDPWENT, GETPWENT | 7,8,9 | 7,8,9 | 7,8,9 | Limited stateless snapshot enumeration |
| SETGRENT, ENDGRENT, GETGRENT | 10,11,12 | 10,11,12 | 10,11,12 | Limited stateless snapshot enumeration |
| PAM_AUTH | 13 | 13 | 13 | Implemented; single credential submission, verified TLS backend |
| PAM_AUTH_CRAP, PAM_CHAUTHTOK, PAM_LOGOFF, PAM_CHNG_PSWD_AUTH_CRAP | 14-17 | 14-17 | 14-17 | Unsupported; never reinterpret challenge payloads as plaintext passwords |
| LIST_USERS, LIST_GROUPS, LIST_TRUSTDOM | 18,19,20 | 18,19,20 | 18,19,20 | Implemented best-effort inventory/trust metadata, not trust verification |
| LOOKUPSID, LOOKUPNAME, LOOKUPRIDS | 21,22,23 | 21,22,23 | 21,22,23 | Implemented native union fields/RID sidebands |
| LOOKUPSIDS, SIDS_TO_XIDS | 24,25 | 24,25 | 24,25 | Unsupported native bulk SID conversions |
| XIDS_TO_SIDS | 26 | 26 | 26 | Implemented bounded textual XID sideband |
| ALLOCATE_UID, ALLOCATE_GID | 27,28 | 27,28 | 27,28 | Unsupported; no synthetic allocation success |
| CHECK_MACHACC, CHANGE_MACHACC | 29,30 | 29,30 | 29,30 | Unsupported; SID metadata is not machine-password verification |
| PING_DC | 31 | 31 | 31 | Limited selected-DC metadata, not NETLOGON ping |
| PING, INFO, DOMAIN_NAME, DOMAIN_INFO | 32-35 | 32-35 | 32-35 | Implemented metadata |
| GETDCNAME, DSGETDCNAME | 36,37 | 36,37 | 36,37 | Implemented discovery metadata, not full Windows locator behavior |
| DC_INFO | 38 | 38 | 38 | Unsupported |
| SHOW_SEQUENCE | 39 | 39 | absent | Unsupported |
| WINS_BYIP, WINS_BYNAME, GETGRLST | 40-42 | 40-42 | 39-41 | Unsupported |
| NETBIOS_NAME | 43 | 43 | 42 | Implemented |
| PRIV_PIPE_DIR | 44 | 44 | 43 | Unsupported |
| GETUSERSIDS | 45 | 45 | 44 | Implemented user-token SID expansion |
| GETUSERDOMGROUPS | 46 | 46 | 45 | Implemented same-domain groups; excludes user and foreign/builtin SIDs |
| GETSIDALIASES | 47 | 47 | 46 | Limited user-token alias expansion, not arbitrary multi-SID NETLOGON alias resolution |
| INIT_CONNECTION | 48 | absent | absent | Unsupported |
| DUAL_SID2UID, DUAL_SID2GID, DUAL_SIDS2XIDS, DUAL_UID2SID, DUAL_GID2SID, DUAL_USERINFO, DUAL_GETSIDALIASES, DUAL_NDRCMD | 49-56 | 48-55 | 47-54 | Unsupported internal/privileged operations |
| CCACHE_NTLMAUTH, CCACHE_SAVE | 57,58 | 56,57 | 55,56 | Unsupported |

Enumeration has no connection-scoped cursor/reset state and does not certify complete AD inventory. Unix records and SID-to-POSIX conversions now require explicit positive `uidNumber` / `gidNumber` in 1–4294967294; there is no RID fallback. Malformed or ambiguous mappings fail rather than produce ID zero or a guessed ID. Name-only AD discovery and credential verification remain independent of POSIX provisioning. Allocation and unsupported bulk conversions remain unsupported. PAM failure replies preserve NT status/PAM fields but always carry ERROR on the wire, including generic backend/TLS failures. No password mutation or replay is implemented.

The internal compatibility profile retains SID/UID/GID conversions and raw aliases, raw 23 MACHINE_METADATA (SID resolution only), raw 25 SID-to-UID sidebands, and payload-tagged raw 36/43 overrides. Raw 25 retains its historical OK plus newline/NUL no-ID payload when unresolved; invalid mappings never manufacture `U0` or `U10000`. Native numeric mapping failures retain ERROR and existing layouts. These discriminators cannot reinterpret native unsupported opcodes. Native raw 23 is LOOKUPRIDS, raw 29 verification is unsupported, and native raw 25 is not legacy SID-to-UID.

`GETPWNAM`, `GETPWUID`, and `GETPWSID` place a `Winpasswd` record in the
fixed response data. All four commands use the same 1,288-byte layout:
256 bytes each for the name and password placeholder, little-endian 32-bit
UID and GID, then 256 bytes each for GECOS, home directory, and shell.
`GETPWSID` uses `*` as the password placeholder; the other three commands
use `x`. `GETPWENT` writes the little-endian 32-bit count at the start of
fixed data and concatenates records in extra data without padding between
them. An empty snapshot has no extra data.

`GETGRNAM` and `GETGRGID` use the same 520-byte `Wingroup` layout at the
start of fixed response data: 256 bytes for the name, 256 for the
password placeholder, then the little-endian 32-bit GID and member count.
Extra data holds a comma-separated member list with a trailing NUL, even
when the list is empty. The record counts the lookup result's members
before any legacy normalization. `GETGRENT` puts the record count in fixed
data and concatenates records of the same layout in extra data, with no
member strings or inter-record padding. An empty enumeration has no extra
data. All three use `x` as the password placeholder.

`GETPWENT` and `GETGRENT` return an error rather than partial records on
an invalid identity or a duplicate record ID. The unique IDs are user
UIDs and group GIDs, respectively. Users may share a primary GID, but
each primary GID must still be valid.

## Replay Exceptions

Generated goldens retain the eight-byte tails in `handler_requests.go`: lookupRIDs success/not-found, SID-to-UID success/not-found, user SIDs, domain-group SIDs, both alias variants, and group-by-GID. Pointer-like bytes characterize historical reference buffers, not protocol fields or valid current pointers. WireLengthOverride is replay-only and may describe a captured truncated read rather than actual byte count.

The group ordering exception requires the reference group `group_proj_example`, 46 members, and the complete expected set. It is not general AD sorting policy. Fresh synthetic passwd/empty-group captures do not prove old membership order or tails unnecessary. No exception is retired without a matching sanitized reference scenario. No fresh credential bytes or real account captures were added.

## Qualification Evidence

Existing protocol/handler/socket goldens pass, including v31/v33 status/not-found variants. New v31/v32/v33 full native-frame tests cover name/SID union decoding and passwd-by-SID. Tables cover enum shifts and internal/native collisions. Every unsupported native command is tested with empty and SID-shaped payloads, including serialized ERROR. Native PAM tests preserve complete usernames and password whitespace. Socket tests deliver declared sidebands for both measured request sizes.

Four actual fuzz runs (`-fuzztime=5s -parallel=2`) passed: frames (1214 executions), response round trips (143613), binary SID/GUID (151325), and sidebands (98890). SIDs require revision 1, at most 15 subauthorities and exact size; GUIDs require exactly 16 bytes. Seeds also run in the ordinary gate.

Fresh sanitized evidence used the cached Fedora 44 `gokrb5-samba-ad:latest` NSS module with Docker `--network none`, a root-owned temporary synthetic socket and actual handlers. The client required trusted root ownership; it never contacted AD. The initial fixture exposed and fixed standalone injected-facade selection/forwarding. Captured metadata/results:

```text
native fixed=2136 command=INTERFACE_VERSION extra=0 -> configured 33
native fixed=2136 command=GETPWNAM extra=0 -> NSS status=1 errno=0
r7fixture:40123:40124:R7 synthetic fixture:/nonexistent:/bin/false
native fixed=2136 command=GETPWUID extra=0 -> passwd lookup 40123 passed
native fixed=2136 command=GETGRGID extra=0 -> r7group:x:40124:
```

This is v33 native passwd/group interoperability with synthetic data, not v31/v32 binary-client certification, full command parity or AD policy qualification. The image has no wbinfo. Full live Samba-reference, trusted-realm certificate, mutation and platform gates remain separately scoped to R0.3/R5/R6/R8. No host DNS/Kerberos/SSH configuration or active service changed. Temporary helpers, containers, keys and raw captures are excluded from the commit.

Reproduction uses `GOPROXY=off make check` with pinned Go 1.26.3. Commit qualification also uses an exact staged-tree clean export with that gate and `go mod verify`; see REFACTORING.md for implementation versus broader release qualification.