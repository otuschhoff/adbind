# Independent InfoPipe qualification

This is **private-bus qualification, not production or live-directory support**.
The source receipt pins original SSSD introspection, path composition, property,
error, and public-client implementations at the seven commits underlying the
eight frozen profiles. Original bytes and Git blob/SHA-256 digests are checked
offline by `TestInfoPipeSourceReceipt`.

Approved methods are user/group `FindByName(s) -> o`, `FindByID(u) -> o`, and root
`FindDomainByName(s) -> o` / `ListDomains() -> ao`. Domain `name` is a property of
`org.freedesktop.sssd.infopipe.Domains`, **not** `.Domains.Domain`.

Public user properties are `name`, `uidNumber`, `gidNumber`, `gecos`,
`homeDirectory`, `loginShell`, `groups`, `domain`, and `domainname`; group
properties are `name`, `gidNumber`, and `users`. `uniqueID` is deliberately
unsupported: upstream reads `SYSDB_UUID`, not SID, and the typed identity owner
does not supply a verified UUID. Group `groups` is also unsupported because
upstream exposes direct nested-group paths, while the typed owner has no such
inventory. Neither field is fabricated.

## Reproduce the owned-image matrix

The original image inventory and package receipts must already exist under the
session artifact directory used by `prepare-clients.mjs`.

```sh
node pkg/sssdifp/testdata/pin-sources.mjs
node pkg/sssdifp/testdata/prepare-clients.mjs
ADBIND_SSSD_IFP_CLIENT_INVENTORY="$ARTIFACTS/lq066-clients/inventory.json" \
ADBIND_SSSD_IFP_ORIGINAL_INVENTORY="$ARTIFACTS/lq04-clients/inventory.json" \
TMPDIR="$ARTIFACTS/lq066-clients/go-work" \
go test ./pkg/sssdifp -run '^TestStockInfoPipeMatrix$' -count=1 -v
```

`ARTIFACTS` is the existing session's `files` directory. Set
`ADBIND_SSSD_IFP_RACE=1` to compile the service candidate with the race detector.
Restoration only extracts packages into owned isolated root filesystems after
the original images' tools/libraries were found missing; it installs no host
packages or services and does not modify shared images or caches.

Ubuntu 22.04 and Debian 12 use genuine `libsss_simpleifp` through original public
headers and exported APIs. Debian 12 i386 uses both an ELF32 library and ELF32
caller; the service remains ELF64. Other tuples use genuine stock GDBus tools,
restored in isolated roots where absent. Original native `dbus-send` additionally
checks method paths for public-library tuples. All binaries, libraries, package
archives, and the independent C consumer have digest receipts.

The original public `sss_sifp_fetch_user_by_uid()` convenience helper sends
`DBUS_TYPE_UINT64` (`t`) despite the original introspection declaring
`FindByID(u)`. Its `InvalidArgs` response is retained as a measured upstream
client negative control, including on i386. The correct `u` ABI is independently
exercised with stock `dbus-send`/GDBus; the service does not accept the wrong
signature to accommodate that helper.

The matrix starts a separate explicit EXTERNAL-only `dbus-daemon` per tuple on
a short repository-local Unix socket. No default bus address, host bus, SSSD
daemon, activation directories, or policy installation is used. Containers are
read-only and network-disabled. The synthetic typed identity backend is queried
only through actual bus messages. Tests check sender UID 0 versus UID 65534,
object paths, signatures, introspection, `Get`/`GetAll`, exact public-client
errors, unsupported operations before provider work, outage versus absence,
and parallel successful/error queries. Per-tuple output is retained in
`lq066-clients/<profile>/qualification.log`.
