# Consolidated Code Review and Refactoring Plan

**Reassessed:** 2026-11-16, source `23f522d35ad5d1f5c1d2fa8b30620e13b2cf7b4c`.
**Full lint inventory baseline:** 2026-11-17, `d3f5f9d` plus configuration/NilAway repairs;
plugin loading and scope are fixed. The expanded blocking gate still fails
on diagnostics. Its independent old-policy contract is now reconciled with
the approved expanded selection, as detailed below.
**Latest owner batches:** configuration filesystem and Kerberos diagnostic
causes, followed by temporary-file ownership and logging-configuration context
and constructor/fixture ownership follow-ups, Unix configuration and Linux
join-identity fixtures, and diagnostic LDAP close-error/local-variable handling
committed in `cd652ef`; ordered SPN cause-preservation, LDAP preparation and
diagnostic declaration/discovery-signature/input-preparation/LDAP-phase
follow-ups are described below. Latest selected owner totals are
**40 Linux / 38 Windows**, with zero diagnostic-owner occurrences on either
platform. R11 pre-cancellation admission, KDC/LDAP SRV cancellation, protected
LDAP dial/bind socket cancellation and service-ticket boundary guards are also
qualified below, followed by both Login and all TGS acquisition/reporting
boundaries and in-flight Kerberos ticket transport cancellation. These
selected reports do not replace the full inventory.
The first approved 50-occurrence configuration batch closed **54 Linux-baseline
occurrences** without counting duplicate Windows reports; its independent Windows
reduction was **45 occurrences**. The next documentation-only batch closes
**59 more Linux-baseline occurrences**, independently removing 59 on Windows,
followed by a test-fixture batch closing **56 more Linux-baseline occurrences**
and independently 14 on Windows. The subsequent required-snapshot phase closes
the remaining **six selected NilAway occurrences on each platform**, leaving
zero selected nilability reports, as qualified below.
The subsequent lint-policy contract phase preserves the expanded configuration
and clears the maintained normal-suite blocker; actual blocking lint still
reports existing debt.
The approved parser/defaults/validation phase then closes **six more selected
occurrences per platform**, preserving exact defaults, rejection order and
trust/credential side effects through private stages. This closes the tagged
owner's parser/validator complexity contract, not all configuration lint debt.
The following local-shadowing phase closes 23 Linux occurrences and 13 Windows
occurrences without changing configuration or test behavior.
The subsequent root-wide shadow-renaming batch removes **718 Linux and 545
Windows baseline `govet` shadow findings** across 200 files, with no new shadow
findings or lint suppressions. The uncapped root inventory falls from 7,119 to
6,401 Linux findings and 5,754 to 5,210 Windows findings; 509 Linux and 339
Windows shadow findings remain. Root vet and Windows test compilation pass.
Root tests pass except the already-reproduced `TestDNSCompatibleExportedSurface`
digest mismatch at baseline `24b9c4e`; this batch does not change the exported
surface.
The next root-wide shadow batch removes all **509 remaining Linux and 339
Windows baseline `govet` shadow findings** across 125 Linux / 75 Windows
files, with no shadow regressions or suppressions. The
uncapped root inventory falls from 6,401 to 5,892 Linux findings and 5,210 to
4,870 Windows findings. Per-file/per-linter totals do not increase; diagnostic
wording changes where the renamed local appears in an analyzer trace. Root vet
and Windows test compilation pass. Root tests again fail only at the baseline-
reproduced `TestDNSCompatibleExportedSurface` inventory digest.
The next 500-finding batch removes **507 Linux and 502 Windows source analyzer
occurrences**: 195 `errcheck`, 166 `gosec` G104, 50 `revive`, and respectively
96 / 91 `nilaway`. Many unchecked sites were reported by both `errcheck` and
G104, not independent defects; the platform totals also overlap. Fixed-width
Winbind parsing and serialization use bounded byte operations, fixture I/O and
cleanup errors are checked, and test prerequisites and local names are
clarified. Affected package race tests, vet and Windows test compilation pass;
short protocol parser and serializer fuzz runs pass. The uncapped inventories
change from 5,892 to 5,394 on Linux and 4,871 to 4,374 on Windows. The
difference from the source reduction is variable `gomoddirectives` reporting
for the existing local SDK replacement; no other per-file analyzer count
increased. Root normal tests still fail at the baseline-reproduced
`TestDNSCompatibleExportedSurface` digest mismatch. This batch does not clear
root lint or qualify a live AD deployment.
The following 100-finding batch removes **116 Linux and 101 Windows source
analyzer occurrences**: respectively 82 / 75 `errcheck`, 28 / 24 `gosec`,
and 6 / 2 `nilaway`. Overlapping analyzer reports are not independent defects.
Domain and LDAP cache fixtures now check global-store cleanup, while logging
and socket fixtures check I/O, cleanup, and reservation prerequisites.
Affected package race tests, vet and Windows test compilation pass. Uncapped
inventories change from 5,394 to 5,278 Linux and 4,374 to 4,272 Windows;
variable `gomoddirectives` reports account for the Windows difference between
raw totals and source reductions. No other per-file analyzer count increased.
The broader lint backlog and baseline DNS contract failure remain open.
The next cleanup removes **126 source analyzer occurrences on each target**,
short of the requested 200: 55 `gosec`, 31 `revive`, 25 `nilaway` and 15
`errcheck`. The 25 nil-flow reports arise from a smaller number of unchecked
test constructors; `errcheck` and `gosec` reports also overlap, and Linux and
Windows inventories overlap. These are not 252 independent defects.
Fixtures now validate numeric lengths, cache construction and cleanup errors;
identity/cache locals no longer shadow built-ins, and handler ID encoding uses
the equivalent little-endian primitive. Affected package race tests, vet and
Windows test compilation pass. Uncapped inventories fall from 5,278 to 5,150
Linux and 4,272 to 4,146 Windows; the Linux raw difference includes variable
`gomoddirectives` reports. No other per-file analyzer count increased. Native
Windows execution and live AD operations were not performed. The lint backlog
and baseline DNS contract failure remain open.
The next cleanup removes **217 Linux and 165 Windows source analyzer
occurrences**: respectively 129 / 88 `errcheck`, 68 / 58 `gosec`, 19 / 18
`nilaway`, and one `revive` on each target. Overlapping analyzers and platform
inventories are not independent defects. The work checks fixture I/O,
cleanup and bounded conversions, and rejects nil POSIX identity results in
native Winbind. Affected-package normal and race tests, vet, and Windows test
cross-compilation pass; Windows tests were not run natively. Uncapped raw
inventories fall from 5,150 to 4,933 on Linux and 4,146 to 3,982 on Windows;
the existing local SDK replacement causes variable `gomoddirectives`
reporting, excluded from source counts. No per-file analyzer count increased.
The broader lint backlog and baseline DNS contract failure remain open; no
live AD operations were performed.
The next Linux fixture-lifecycle batch removes **190 source analyzer
occurrences**: 109 `errcheck` and 81 `gosec` G104 reports. These categories
overlap at many sites and are not 190 independent defects. Query, runtime and
configuration fixtures now check socket, process, file and shutdown errors;
process exit and output-close errors remain separate. Linux source findings
fall from 4,912 to 4,722; raw findings fall from 4,933 to 4,746, with the
difference attributable to variable `gomoddirectives` reports for the
existing local SDK replacement. No per-file analyzer count increased. The
Windows source inventory remains 3,964 because the changed fixtures are
Linux-specific. Affected-package normal and race tests and vet pass; Windows
tests cross-compile but were not executed natively. No production behavior or
live AD operations changed. The wider lint backlog and baseline DNS contract
failure remain open.
The provisioning fixture cleanup removes **35 Linux and 38 Windows source
analyzer occurrences**, short of the requested approximately 200. Linux
reductions comprise 23 `errcheck`, 11 `gosec` G104 and one `nilaway`; Windows
reductions comprise 21 `errcheck` and 17 G104. Analyzer and platform reports
overlap and are not independent defect counts. Ownership, recovery, protected
bind and Windows provisioning fixtures now report selected setup and cleanup
errors without hiding them behind expected operation failures. Source totals
fall from 4,722 to 4,687 on Linux and from 3,964 to 3,926 on Windows; variable
`gomoddirectives` reports are excluded. No per-file analyzer count increased.
Affected-package normal and race tests and vet pass; Windows tests compile but
were not run natively. No live AD operations were performed. The wider lint
backlog and baseline DNS contract failure remain open.
The query-wire fixture batch removes **22 Linux `gosec` G115 occurrences**,
short of the requested approximately 200; Windows source findings are
unchanged. Checked fixture lengths now account for framing overhead before
encoding, and protocol observers compare bounded frame lengths without
truncation. New controls cover exact uint32 limits and fragmented SSH, sudo
and sub-ID frames. Linux source findings fall from 4,687 to 4,665; Windows
remains at 3,926. No per-file analyzer count increased; variable
`gomoddirectives` reports are excluded. Affected-package normal and race tests,
vet, and synthetic one-iteration capacity benchmarks pass. The length helper's
tests also pass on Linux 386; Windows tests cross-compile but were not run
natively. Stock-client container matrices were not run, and no live AD
operations were performed. The wider lint backlog and baseline DNS contract
failure remain open.
The fixture safety batch removes **70 Linux and 32 Windows source analyzer
occurrences**, short of the requested approximately 200. Linux reductions
comprise 53 `nilaway`, 10 `errcheck` and seven `gosec` G104; Windows
reductions comprise 15 `nilaway`, 10 `errcheck` and seven G104. Analyzer and
platform reports overlap and are not independent defect counts. Paired
listener and deployment fixtures now guard failed prerequisites, while LDAP
and sealed Kerberos fixtures report selected deadline and close failures.
LDAP cleanup has a regression test for draining an open connection, including
the shutdown/deadline race. Source totals fall from 4,665 to 4,595 on Linux and
from 3,926 to 3,894 on Windows; variable `gomoddirectives` reports are excluded
and no per-file analyzer count increased. Offline affected-package normal and
race tests, repeated fixture race tests and vet pass; Windows tests
cross-compile but were not run natively. The disposable-container deployment
matrix and live AD operations were not run. The wider lint backlog and
baseline DNS contract failure remain open.
The LDAP paging fixture batch removes **12 `forcetypeassert` occurrences on
each of Linux and Windows**, substantially short of the requested approximately
200. These platform inventories overlap and do not represent 24 independent
sites. Paging test callbacks now report missing or wrong-type controls and
return an error rather than panicking; test-thread assertions fail explicitly.
New controls exercise missing, wrong-type and valid paging controls. Linux
source findings fall from 4,595 to 4,583 and Windows from 3,894 to 3,882;
variable `gomoddirectives` reports are excluded and no per-file analyzer count
increased. LDAP proxy normal and race suites and vet pass; Windows tests
cross-compile but were not run natively. No live AD operations were performed.
The wider lint backlog and baseline DNS contract failure remain open.
The automount safety batch removes **58 Linux and 34 Windows source analyzer
occurrences**, short of the requested approximately 200. Linux reductions
comprise 34 `nilaway`, 12 `errcheck`, 11 `forcetypeassert` and one `gosec`
G104; Windows reductions comprise 34 `nilaway`. Analyzer and platform
inventories overlap and are not independent defect counts. Configuration is
snapshotted before its availability is checked, missing parsed mount records
fail explicitly, and test fixtures check paging inputs, bus types and close
errors. New controls cover nil or disabled live policy, a missing mount record
and malformed paging controls and cookies. Source totals fall from 4,583 to
4,525 on Linux and from 3,882 to 3,848 on Windows; variable `gomoddirectives`
reports are excluded and no per-file analyzer count increased. Automount normal
and race suites and vet pass; Windows tests cross-compile but were not run
natively. No live AD operations were performed. The wider lint backlog and
baseline DNS contract failure remain open.
The operational error-handling batch removes **222 Linux and 152 Windows
source analyzer occurrences** across release packaging, automount, persistence,
LDAP caching and logging. Linux falls from 4,525 to 4,303; Windows falls from
3,848 to 3,696. The respective reductions are 179/114 `wrapcheck`, 20/17
`errcheck`, 7/5 `gosec`, 14/14 `nilaway`, 1/1 `nestif` and 1/1 `staticcheck`.
The platform counts overlap, exclude variable `gomoddirectives` reports, and
show no increase for any file/analyzer pair. Tests cover ownership of partial
release outputs, redaction and typed causes, cancellation versus corruption,
partial writes and callback errors that must not be retried. Normal tests,
race tests and vet passed for all six affected packages. Windows tests were
cross-compiled, not run natively. Production delivery fixtures were not
supplied; no live AD operations were performed. The unrelated baseline DNS
contract failure remains open.

The directory-read and fixture lifecycle batch removes **493 Linux and 457
Windows source analyzer occurrences** across 22 packages. Linux falls from
4,303 to 3,810; Windows from 3,696 to 3,239. The largest reductions are
`wrapcheck` (261 on each), `errcheck` (109/83), and `gosec` (55/46).
The inventories overlap and exclude variable `gomoddirectives` reports. No
file/analyzer count increased, and no lint suppressions were added. The
regression tests cover LDAP errors on a later page without partial inventory,
typed SID lookup failures without wire disclosure, and read-only handler
selection. Offline normal and race tests and vet passed for the affected
packages; Windows tests cross-compiled but were not run natively. No live AD
operations were performed. The unrelated baseline DNS contract failure remains
open.

The service, directory-adapter and publication cleanup removes **545 Linux
and 385 Windows source analyzer occurrences** across 26 packages. Linux
falls from 3,810 to 3,265; Windows from 3,239 to 2,854. The largest
reductions are `wrapcheck` (408/272), `errcheck` (50/41), and `gosec` (26/23).
The inventories overlap and exclude variable `gomoddirectives` reports. No
per-file analyzer count increased, and no lint suppressions were added.
The changes add operation context, retain cleanup failures, and check fixture
assertions and teardown. Offline normal and race tests and vet passed for the
affected packages. Windows tests cross-compiled but were not run natively.
No live AD operations were performed. The unrelated baseline DNS contract
failure remains open.

The next batch reduces the root Linux amd64 inventory from 3,265 to 2,817
(-448) and the Windows amd64 inventory from 2,854 to 2,545 (-309). The
inventories overlap and exclude variable `gomoddirectives` reports. The largest
reductions are `wrapcheck` (219/199), `gosec` (97/32), and `errcheck` (58/32).
No suppressions were added. One named-result warning remains on both platforms
so deferred SPN ownership cleanup can report a staged keytab removal failure.

This batch improves error diagnostics and cleanup in local identity responders,
enrollment and command tooling, and bounded file reads. Offline normal and
race tests and vet passed for the 18 affected packages. Two config tests with
pre-existing exact Unix-socket message mismatches were excluded after reproducing
them at the baseline. Windows tests cross-compiled but were not run natively.
No live AD operations were performed.

The fourth batch reduces the root Linux amd64 inventory from 2,817 to 2,368
(-449) and the Windows amd64 inventory from 2,545 to 2,132 (-413). The
inventories overlap and exclude variable `gomoddirectives` reports. The
largest reductions are `wrapcheck` (273/270), `gosec` (50/38), and
`staticcheck` (24/24). No per-file analyzer count increased, and no lint
suppressions were added.

This batch adds operation context to directory reads and protocol I/O,
checks DNS and logging cleanup, and hardens offline fixtures. Normal and
race tests and vet passed across 21 affected packages, excluding the
baseline-reproduced `TestDNSCompatibleExportedSurface` digest mismatch
from the test runs. Windows tests cross-compiled but were not run natively.
No live AD operations were performed.

The fifth batch reduces the root Linux amd64 inventory from 2,368 to 1,923
(-445) and the Windows amd64 inventory from 2,132 to 1,897 (-235). The
inventories overlap and exclude variable `gomoddirectives` reports. No
per-file analyzer count increased, and no lint suppressions were added.

The changes cover local query adapters, automount, directory and cache
lifecycle, and offline fixtures. Normal and race tests and vet passed across
24 affected packages, excluding the existing DNS export digest mismatch
from the test runs. The 23 Windows-supported packages cross-compiled but
were not run natively. No live AD operations were performed.

The partial sixth batch reduces the root Linux amd64 inventory from 1,923 to
1,872 (-51) and the Windows amd64 inventory from 1,897 to 1,851 (-46).
The inventories overlap and exclude variable `gomoddirectives` reports.
No lint suppressions were added and no per-file analyzer count increased.
The changes cover directory reader errors, enrollment and Kerberos code,
and offline fixtures. Normal and race tests and vet passed for all 13
affected packages; Windows tests cross-compiled but were not run natively.
No live AD operations were performed.

The seventh batch reduces the root Linux amd64 inventory from 1,872 to
1,548 (-324) and the Windows amd64 inventory from 1,851 to 1,353 (-498).
The inventories overlap and exclude variable `gomoddirectives` reports.
Neither inventory had type-check errors or an increased per-file analyzer
count. No lint suppressions were added.

The changes cover Windows service and install cleanup, directory and identity
queries, LDAP proxy validation, automount, logging, and release diagnostics.
Offline Linux tests, race tests, and vet passed in all 17 changed Go packages.
Windows amd64 builds and vet passed for the same package set, but Windows
tests were not run natively. No live AD operations were performed.

The partial eighth batch reduces the root Linux amd64 inventory from 1,548 to
1,406 (-142) and the Windows amd64 inventory from 1,353 to 1,148 (-205).
The inventories overlap and exclude variable `gomoddirectives` reports.
Neither inventory had type-check errors or an increased per-file analyzer
count. No lint configuration changes or suppressions were added.

The changes cover LDAP proxy and cache handling, Windows join and install,
SSPI, DNS and Kerberos, and identity query responders. Offline Linux normal
and race tests and vet passed in all 12 changed Go packages. Windows amd64
builds, test cross-compilation, and vet passed; no Windows tests ran natively.
The separate DNS exported-surface guard still reports the baseline digest
mismatch for both targets; its golden was left unchanged. No live AD
operations were performed.

The partial ninth batch reduces the root Linux amd64 inventory from 1,406
to 1,368 (-38) and the Windows amd64 inventory from 1,148 to 1,117 (-31).
The inventories overlap and exclude variable `gomoddirectives` reports.
Neither inventory had type-check errors or an increased per-file analyzer
count. No lint configuration changes or suppressions were added.

The changes cover query and protocol validation, shared application code,
trace and release tooling, daemon and server fixtures, and service-log
archive handling. Offline Linux normal and race tests and vet passed for
all 18 changed Go packages. Windows amd64 test cross-compilation and vet
passed; no Windows tests ran natively. No live AD operations were performed.

The tenth batch reduces the root Linux amd64 inventory from 1,368 to 1,239
(-129) and the Windows amd64 inventory from 1,117 to 1,012 (-105), short of
the 200-finding target. The inventories overlap and exclude variable
`gomoddirectives` reports. Neither inventory had type-check errors or an
increased per-file analyzer count. No lint configuration changes or
suppressions were added.

The changes cover daemon and server error handling, Windows installation
and join diagnostics, domain and automount control flow, and offline trace
decoding. Offline Linux normal tests, race tests, and vet passed for all
10 changed Go packages. Windows amd64 build, test cross-compilation, and
vet passed for the same package set; no Windows tests ran natively. No live
AD operations or live trace checks were performed.

The eleventh batch reduces the root Linux amd64 inventory from 1,239 to
1,166 (-73) and the Windows amd64 inventory from 1,012 to 921 (-91), short
of the 200-finding target. The inventories overlap and exclude variable
`gomoddirectives` reports. Neither had type-check errors or an increased
per-file analyzer count. Lint configuration and suppressions are unchanged.

The changes cover Windows join and service code, protocol profile ownership,
query clients, logging and persistence, and release and contract tooling.
Offline Linux normal and race tests and vet passed for the 16 changed Go
packages, excluding the existing DNS exported-surface mismatch. The network
utility file fixture passed separately under a trusted temporary directory.
Windows amd64 build, test cross-compilation, and vet passed where applicable;
no Windows tests ran natively. No live AD operations were performed.

The twelfth batch reduces the root Linux amd64 inventory from 1,166 to
1,059 (-107) and the Windows amd64 inventory from 921 to 826 (-95), short
of the 200-finding target. The inventories overlap and exclude variable
`gomoddirectives` reports. Neither had type-check errors or an increased
per-file analyzer count. No lint configuration changes or new suppressions
were added.

The changes cover cache iteration and pruning, daemon reload and systemd
listener diagnostics, directory and join helpers, and offline tooling.
Offline Linux normal tests, race tests, and vet passed for all 17 changed
Go packages. Windows amd64 build, test cross-compilation, and vet passed
where applicable; no Windows tests ran natively. No live AD or trace
operations were performed.

The thirteenth batch reduces the root Linux amd64 inventory from 1,059 to
1,001 (-58) and the Windows amd64 inventory from 826 to 789 (-37), short
of the 200-finding target. The inventories overlap and exclude variable
`gomoddirectives` reports. Neither had type-check errors or an increased
per-file analyzer count. No lint configuration changes or new suppressions
were added.

The changes cover daemon and socket lifecycle, Windows join, installation,
services and SSPI, and automount, identity-query, and host configuration
helpers. Regression coverage checks duplicate JSON members, trailing values,
and bounded nesting in automount publication state. Offline Linux normal
tests, race tests, and vet passed for all 10 changed Go packages. Windows
amd64 build, test cross-compilation, and vet passed; no Windows tests ran
natively. No live AD operations were performed.

The fourteenth batch reduces the root Linux amd64 inventory from 1,001 to
941 (-60) and the Windows amd64 inventory from 789 to 725 (-64), short of
the 100-finding target. The inventories overlap and exclude variable
`gomoddirectives` reports. Neither had type-check errors or an increased
per-file analyzer count. The Windows named-pipe implementation has no
remaining findings. Lint configuration and suppressions are unchanged.

The changes cover the Windows named pipe and lifecycle helpers, directory
queries, LDAP bind completion, listener validation, reload checks, and
offline trace comparison and decoding. Offline Linux normal tests, race
tests, and vet passed for all 16 changed Go packages. Windows amd64 builds,
test cross-compilation, and vet passed; no Windows tests ran natively.
No live AD or trace operations were performed.

The fifteenth batch reduces the root Linux amd64 inventory from 941 to
886 (-55) and the Windows amd64 inventory from 725 to 678 (-47), short of
the 100-finding target. The inventories overlap and exclude variable
`gomoddirectives` reports. Neither had type-check errors or an increased
per-file analyzer count. Lint configuration and suppressions are unchanged.

The changes simplify automount and responder helpers, directory queries
and cache projection, controller discovery, and host configuration and
reload validation. Offline Linux vet passed for all 27 changed Go
packages. Normal and race tests passed for 26; the three configuration
test failures also reproduced on the unchanged baseline. Windows amd64
builds, test cross-compilation, and vet passed for all 27 packages. No
Windows tests ran natively, and no live AD operations were performed.

The sixteenth batch reduces the root Linux amd64 inventory from 886 to
865 (-21) and the Windows amd64 inventory from 678 to 654 (-24), short of
the 100-finding target. The inventories overlap and exclude variable
`gomoddirectives` reports. Neither had type-check errors or an increased
per-file analyzer count. Lint configuration and suppressions are unchanged.

The changes simplify offline trace decoding, contract and release test
fixtures, logging, and Windows service and join helpers. Capture and
replay code is unchanged. Offline Linux vet passed for all 10 changed Go
packages. The normal test run failed only at the DNS exported-surface
check, which reproduced the same digest mismatch on the unchanged
baseline. Race tests passed with that one test excluded; its golden
digest is unchanged. Windows amd64 builds passed for all nine buildable
packages; test cross-compilation and vet passed for all 10. No Windows
tests ran natively, and no live AD operations were performed.

The seventeenth batch reduces the root Linux amd64 inventory from 865 to
781 (-84) and the Windows amd64 inventory from 654 to 588 (-66).
Taking the larger reduction for each file/analyzer pair gives a
conservative cross-platform total of 100 without double-counting shared
findings. Counts exclude variable `gomoddirectives` reports. Neither
platform had type-check findings or increased per-file analyzer counts.
Lint configuration and suppressions are unchanged.

The changes simplify daemon and CLI helpers, directory and transport
setup, Windows lifecycle and logging, and bounded offline fixtures.
Linux vet passed for all 28 changed Go packages. Normal and race tests
passed for 26; the failures in `pkg/config` and `cmd/krbdiag` matched the
unchanged baseline. Windows amd64 builds, test cross-compilation, and vet
passed; `pkg/server` has no Windows tests. No Windows tests ran natively,
and no live AD operations were performed.

The eighteenth batch reduces the root Linux amd64 inventory from 781 to
694 (-87) and the Windows amd64 inventory from 588 to 536 (-52).
Taking the larger reduction for each file/analyzer pair gives a
conservative cross-platform total of 100 without double-counting shared
findings. Counts exclude variable `gomoddirectives` reports. Neither
platform had type-check findings or increased per-file analyzer counts.
Lint configuration and suppressions are unchanged.

The changes simplify daemon and CLI helpers, directory enumeration,
query responders, Windows lifecycle and logging, and offline fixtures.
Offline Linux vet passed for all 29 changed Go packages. Normal and
race runs had the same failures as the unchanged baseline in
`cmd/krbdiag` and `internal/librarycontract`. Windows amd64 builds passed
for all 28 buildable packages; test cross-compilation and vet passed
across the changed scope. The Windows Event Log resource check confirmed
the checked-in objects are unchanged. No Windows tests ran natively,
and no live AD operations were performed.

The nineteenth batch is in progress: the root Linux amd64 inventory
decreased from 694 to 628 and Windows amd64 from 536 to 492. The larger
reduction per file/analyzer pair gives 71 distinct closures, excluding
variable `gomoddirectives` reports, with no type-check findings or
per-file analyzer increases. The 100-finding target is not yet met.
The changes simplify CLI and lifecycle setup, directory and responder
queries, endpoint planning, and Unix disconnect monitoring, and improve
offline fixtures. Changed packages passed offline Linux normal and race
tests and vet. Windows amd64 builds, test cross-compilation, and vet
passed for applicable packages. No Windows tests ran natively, and no
live AD operations were performed.

The twentieth batch tracks 100 additional closures from `9cef0a04`.
The root Linux amd64 inventory fell from 628 to 607 and Windows amd64
from 492 to 472. Taking the larger reduction per file and analyzer
gives 25 distinct closures, excluding variable `gomoddirectives`
reports. Neither platform reported type-check findings or per-file
analyzer increases. The batch is still in progress.

The changes simplify Windows CLI dispatch, automount state and path
handling, reload bookkeeping, query adapters, and offline fixtures.
The Winbind SID file had no baseline findings and was left unchanged.
Offline Linux normal and race tests and vet passed for the changed
packages. Windows amd64 builds, test cross-compilation, and vet passed
without native Windows execution or live AD operations.

The twenty-first batch starts from `50d88981`. Root amd64 lint findings
fell from 607 to 587 on Linux and from 472 to 458 on Windows. The larger
reduction per file and analyzer gives 21 distinct closures, excluding
variable `gomoddirectives` reports. Neither platform reported type-check
errors or per-file analyzer count increases. The 100-finding target is
not yet met.

The changes simplify automount publication, reload validation, sudo
rule validation, persistence diagnostics, and Linux service fixtures.
NSS directory reads use fresh schema profiles instead of shared maps.
Call timing diagnostics reject negative samples and report an explicit
warning when an average exceeds the representable range.
Linux normal and race tests and vet passed for the changed packages.
Windows amd64 builds, test cross-compilation, and vet passed. No Windows
tests ran natively, and no live AD operations were performed.

The twenty-second batch closed 50 distinct findings from `78f3d68f`.
Root amd64 lint findings fell from 587 to 549 on Linux and from 458 to
415 on Windows. The count takes the larger reduction per file and
analyzer across the two platforms and excludes variable `gomoddirectives`
reports. Neither platform reported type-check findings or per-file
analyzer increases.

The changes simplify reload wiring, directory readers, LDAP test
fixtures, and Kerberos and LDAP client setup. They also bound Linux
service UID conversions and replace mutable lookup data with constants
or fresh values. All 17 changed Go packages passed offline Linux normal
and race tests and vet, and Windows amd64 build, test cross-compilation,
and vet. No Windows tests ran natively, and no live AD operations were
performed.

The twenty-third batch closed 50 distinct findings from `56ab98e4`.
Root amd64 lint findings fell from 549 to 507 on Linux and from 415 to
385 on Windows. The count takes the larger reduction per file and
analyzer across the two platforms and excludes variable `gomoddirectives`
reports. Neither platform reported type-check findings or per-file
analyzer increases.

The batch confines qualification artifact I/O, simplifies join setup
and query adapter error handling, and checks Windows cleanup errors.
The tagged test mock retains its exported method name. Offline Linux
normal and race tests and vet passed for the changed Go packages, as
did Windows amd64 build, test cross-compilation, and vet. No Windows
tests ran natively, and no live AD operations were performed.

The twenty-fourth batch closed 50 distinct findings from `b65e97cd`.
Root amd64 lint findings fell from 507 to 460 on Linux and from 385 to
363 on Windows. The count takes the larger reduction per file and
analyzer across the two platforms and excludes variable `gomoddirectives`
reports. Neither platform reported type-check findings or per-file
analyzer increases.

The batch confines qualification artifact I/O, simplifies join setup
and router registry handling, and improves service diagnostics. The
pending-join marker code and DNS package are unchanged.
Offline Linux normal and race tests and vet passed for changed packages,
apart from the DNS exported-surface check, which produced the same
digest mismatch on the baseline and final tree. Windows amd64 builds,
test cross-compilation, and vet passed for packages with Windows sources.
No native Windows tests or live AD operations were performed.

The twenty-fifth batch closed 50 distinct findings from `55ef5119`.
Root amd64 lint findings fell from 460 to 415 on Linux and from 363 to
331 on Windows. The count takes the larger reduction per file and
analyzer across the two platforms and excludes variable `gomoddirectives`
reports. Neither platform reported type-check findings or per-file
analyzer increases.

The batch confines fixture and qualification file access, simplifies
join and credential handling, and groups routing and metrics state with
its locks. Offline Linux normal and race tests passed for affected
packages except for the inherited DNS exported-surface digest mismatch,
which was reproduced at `55ef5119`. Linux vet and Windows amd64 builds,
test cross-compilation, and vet passed for supported packages. No native
Windows tests or live AD operations were performed.

The twenty-sixth batch closed 50 distinct findings from `2ebed2da`.
Root amd64 lint findings fell from 415 to 368 on Linux and from 331 to
299 on Windows. The count takes the larger reduction per file and
analyzer across the two platforms and excludes variable `gomoddirectives`
reports. Neither platform reported type-check findings or per-file
analyzer increases.

The batch splits Windows join into smaller steps without changing when
compensation is allowed, simplifies trace decoding and comparison, and
confines qualification fixture I/O. Offline Linux normal and race tests
passed for affected packages with the inherited DNS exported-surface
check excluded; that check still reports the previously recorded digest
mismatch. Linux vet and Windows amd64 builds, test cross-compilation, and
vet passed for supported packages. No native Windows tests or live AD
operations were performed.

The twenty-seventh batch closed 50 distinct findings from `537600ce`.
Root amd64 lint findings fell from 368 to 320 on Linux and from 299 to
276 on Windows. The count takes the larger reduction per file and
analyzer across the two platforms and excludes variable `gomoddirectives`
reports. Neither platform reported type-check findings or per-file
analyzer increases.

The batch confines fixture I/O, simplifies trace attribute comparison,
and preserves typed causes in runtime error reports. Offline Linux
normal and race tests passed for affected packages with the inherited
DNS exported-surface check excluded; a separate run reproduced the same
digest mismatch. Linux vet and Windows amd64 builds, test
cross-compilation, and vet passed for supported packages. No native
Windows tests or live AD operations were performed.

The twenty-eighth batch closed 50 distinct findings from `f068693d`.
Root amd64 lint findings fell from 320 to 280 on Linux and from 276 to
246 on Windows. The count takes the larger reduction per file and
analyzer across the two platforms and excludes variable `gomoddirectives`
reports. Neither platform reported type-check findings or per-file
analyzer increases.

The batch confines fixture file access, preserves causes in directory
projection and shutdown errors, and consolidates Windows Event Log and
process accounting code. Offline Linux normal and race tests passed for
affected packages with the inherited DNS exported-surface check excluded
and `krbdiag` scoped to its progress tests. A separate DNS check reproduced
the recorded digest mismatch. Linux vet and Windows amd64 build, test
cross-compilation, and vet passed for supported packages. No native
Windows tests or live AD operations were performed.

The twenty-ninth batch closed 50 distinct findings from `cd501a60`.
Root amd64 lint findings fell from 280 to 237 on Linux and from 246 to
217 on Windows. The count takes the larger reduction per file and
analyzer across the two platforms and excludes variable `gomoddirectives`
reports. Neither platform reported type-check findings or per-file
analyzer increases.

The batch confines file access, narrows stock-client fixture invocations,
and preserves LDAP cache callback errors unchanged while adding context
to storage errors. Offline Linux normal and race tests passed for
affected packages with the inherited DNS digest check and three
baseline-reproduced configuration tests excluded, and with `krbdiag`
scoped to progress and KDC tests. Linux vet and Windows amd64 build,
test cross-compilation, and vet passed for supported packages. No native
Windows tests or live AD operations were performed.

The thirtieth batch is in progress. So far, it closes 33 distinct findings
from `76ce2305` (17 short of the target). Root amd64 lint findings fell
from 237 to 205 on Linux and from 217 to 209 on Windows, using the same
per-file and analyzer count as the previous batch. Neither platform
reported type-check findings or per-file analyzer increases.

The changes simplify directory membership, refresh, credential read and
Windows service ownership code, and constrain test fixture subprocess
mounts and metrics connections. Offline Linux normal and race tests and
vet passed for the affected packages. Windows amd64 build, test
cross-compilation, and vet passed for supported packages. No native
Windows, container qualification, or live AD operations ran.

The thirty-first batch is in progress. It closes 16 distinct configured
findings from `f87d8a56`, leaving 34 of the requested 50 outstanding.
The uncapped amd64 inventories went from 205 to 192 on Linux and from
209 to 195 on Windows, excluding variable `gomoddirectives` reports.
Neither platform reported type-check findings or per-file analyzer
increases.

The changes simplify trace formatting and LDAP interface composition,
consolidate DNS topology reads, and update selected file and test fixture
boundaries. Offline Linux normal and race tests and vet passed for the
affected packages. Windows amd64 build, test cross-compilation, and vet
passed. The separate DNS exported-surface test still reports the inherited
digest mismatch on both platforms; the observed digest is unchanged. No
native Windows tests, container qualification, or live AD operations ran.

The thirty-second batch closes 6 distinct configured findings from
`d1bea7cf`, leaving 44 of the requested 50 outstanding. The uncapped
amd64 inventories went from 192 to 186 on Linux and from 195 to 190 on
Windows, excluding variable `gomoddirectives` reports. Neither platform
reported type-check findings or per-file analyzer increases.

The changes split reload preparation and trace response formatting into
smaller stages and replace mutable protocol lookup tables with fixed
lookups that retain the legacy constants and mappings. Offline Linux
normal and race tests and vet passed for the affected packages. Windows
amd64 build, test cross-compilation, and vet passed. No native Windows
tests, container qualification, or live AD operations ran.

The thirty-third batch closes 9 distinct configured findings from
`8eefcb24`, leaving 41 of the requested 50 outstanding. The uncapped
amd64 inventories went from 186 to 177 on Linux and from 190 to 189 on
Windows, excluding variable `gomoddirectives` reports. Neither platform
reported type-check findings or per-file analyzer increases.

The changes simplify daemon startup and join recovery preparation and
use fixed compiler arguments with private staging directories for five
stock-client fixtures. Offline Linux normal and race tests and vet passed
for the affected packages. Windows amd64 build, test cross-compilation,
and vet passed. No native Windows tests, container qualification, or
live AD operations ran.

The thirty-fourth batch closes 4 distinct configured findings from
`159b5669`, leaving 46 of the requested 50 outstanding. The uncapped
amd64 inventories went from 177 to 173 on Linux and from 189 to 185 on
Windows, excluding variable `gomoddirectives` reports. Neither platform
reported type-check findings or per-file analyzer increases.

The changes split the join operation into stages, simplify SPN cleanup
error handling, place the SDK credential cache's nil-context check at
the acquisition boundary, and test that replay cancellation at the dial
handoff closes the connection without sending a request. The tagged
InfoPipe fixture is unchanged. Offline Linux normal and race tests and
vet passed for the affected packages. Windows amd64 build, test
cross-compilation, and vet passed. No native Windows tests, container
qualification, or live AD operations ran.

The thirty-fifth batch closes 75 distinct configured findings from
`d6e22f99`. The uncapped amd64 inventories went from 173 to 98 on Linux
and from 185 to 112 on Windows, excluding variable `gomoddirectives`
reports. Neither platform
reported type-check findings or per-file analyzer increases.

The changes replace the private generic configuration-default helper.
Defaults still apply only to omitted fields; explicit zero and false
values retain their existing handling. The Linux controller fixture runs
fixed pre-secret refusal cases in a private directory and checks the
specific diagnostic for each case. The tagged credential cache is
unchanged. The deployment fixture pins the frozen SSSD executable path
and still verifies its digest. The release fixture stages the collected
binaries and example in a private directory before running its checks.
An earlier pass rewords three profile and Kerberos diagnostics and adds
field context to host-integration and principal errors without changing
validation order or discarding their causes. A subsequent pass removes four
unused result names from the two DNS lookup plan functions without changing
the returned values or selection logic. It also wraps the credential backend
parse error with profile validation context, preserving the cause and
validation order. Focused configuration and DNS tests passed on Linux with
and without the race detector. Windows amd64 test cross-compilation and
vet on both platforms passed for those packages.

A subsequent pass changes six `pkg/dns` and four `pkg/krb5` constructors to
return named concrete pointers instead of interfaces. The existing
interfaces and implementation behavior are unchanged. Direct results
remain assignable to those interfaces; callers using an interface-returning
function type need a wrapper, and callers type-asserting a direct result
can now use it directly. The nested AD SDK module is unchanged. Linux short
tests and race tests passed for both packages and their diagnostic commands
with four baseline-reproduced `krbdiag` failures excluded. Vet passed on
both platforms and Windows amd64 tests cross-compiled but were not run.

An earlier pass renames 30 exported Go command constants in
`pkg/protocol/winbind.go` to `WinbindCmd...` and updates
their in-tree callers. The old Go identifiers are not retained; wire
values and Samba command spellings in output and fixtures are unchanged.
Linux short and race tests passed for the protocol, handlers, server, and
trace decoder. Vet passed on both platforms and Windows tests cross-compiled.
The tagged Linux integration suite still has baseline compile errors.

A subsequent pass renames the remaining 20 exported Winbind constants:
five command and count constants, ten flags, three result codes, and two
size limits. The in-tree uses were updated without changing numeric values
or protocol strings. The tagged sideband source had no configured finding
and was unchanged in this pass. Linux short and race tests passed for the
protocol, handlers, server, and trace decoder. The daemon tests compiled on
Linux, and applicable tests cross-compiled for Windows amd64. Vet passed
on both platforms for these packages.

The latest pass closes the last constant naming finding by renaming
`DefaultMaxWatchedDNs` to `DefaultWatchedDNLimit`. Its value remains 4096;
the configuration key and watch behavior are unchanged. Focused Linux
tests passed with and without the race detector. Vet passed on both
platforms and the affected Windows amd64 tests cross-compiled.

Linux controller normal and race tests passed. Linux
configuration normal and race tests passed after excluding three
diagnostic-text failures reproduced on the baseline:
`TestQueryEndpointErrorOrder`, `TestEffectiveLinuxSettingsValidationOrder`,
and `TestLoadConfigReadErrorCauses`. Linux vet and Windows amd64 build,
test cross-compilation, and vet passed. Short Linux daemon and release
normal and race tests and the release fixture with fresh local binaries
and SBOMs passed. No native Windows tests, container qualification, or
live AD operations ran.

**Configured lint cleanup, batch 36:** Closed eight `revive` naming
findings and twelve `ireturn` findings relative to `80324a99`. The
uncapped Linux amd64 inventory fell from 98 to 78, and Windows amd64
from 112 to 92, excluding variable `gomoddirectives` reports. No
lint rules, suppressions, nested AD SDK code, or sideband code changed.

Approved Go source changes: `MaxWatchedDNs` became `WatchedDNLimit`
in both configuration structs; `dns.DNSHealthProvider` became
`dns.HealthProvider`; `domain.DomainInfo` and `DomainInfoScannerOptions`
became `domain.Info` and `InfoScannerOptions`; `Domain.GetDnsDCs` became
`GetDNSDCs`; `logging.LoggingHealth` became `logging.Health`; and the
test mock's `GetPwUid` became `GetPwUID`. The watched-DN limit retains
its serialized YAML and JSON keys, default, and bounds.

Five LDAP constructors, two Kerberos authenticator factories, both
Kerberos machine security-context methods, `dns.GetResolver`,
`windowsplatform.OpenState`, and `windowsservice.PrepareInstalled`
now return concrete pointers. Existing interfaces remain usable for
consumers; callers that depend on the exact old function or method
signatures must adapt them. The Windows service factory still returns
a nil engine on failure and adds context while preserving the cause.

Affected Linux short normal and race tests passed, including sideband
tests, after excluding the three baseline configuration diagnostic
failures listed above. Linux and Windows vet, Windows amd64 build and
test cross-compilation, and the watched-DN serialization regression
test passed. Windows tests were not run natively; no live AD work ran.

**Configured lint cleanup, batch 37:** Closed 12 distinct findings
relative to `76bb80ec`: seven `ireturn`, three `gosec`, one
`gochecknoglobals`, and one `wrapcheck`. The uncapped inventories fell
from 78 to 66 on Linux amd64 and from 92 to 82 on Windows amd64,
excluding variable `gomoddirectives` reports. No new findings,
suppressions, lint-policy changes, or nested SDK changes. The batch
did not reach the 40-finding target.

The automount lifecycle opener, router DNS provider, and domain LDAP
dialer accessor now return concrete types. Listener clocks now own their
cancellable retry waits, and timed LDAP lookups reuse the router's
concrete result type. Each proxy backend owns its cache-policy sequence
so servers sharing a backend still cannot reuse results across policies.
Diagnostics listener errors retain their causes and temporary-error
retry behavior. The process fixtures build into private output directories,
and the non-private input test uses a rooted synthetic negative control.

Focused Linux tests and race tests, Linux vet, and Windows test
cross-compilation passed. The broader Linux daemon tests encountered
fixture setup failures, including scratch-directory mode validation.
No native Windows tests or live AD operations ran.

**Configured lint cleanup, batch 38:** Closed nine distinct findings
relative to `ba52cad4`: six `gochecknoglobals`, one `ireturn`, and two
Linux-only `gosec`. Uncapped inventories fell from 66 to 57 on Linux
amd64 and from 82 to 75 on Windows amd64, excluding variable
`gomoddirectives` reports. No new findings, suppressions, lint-policy
changes, or nested SDK changes. The batch did not reach the 30-finding
target.

DNS resolvers own their wire-cache limits and lazy IPv6 detection;
legacy listeners own their running state. The lookup default is constant,
fallback timing is configured at construction, and controller discovery
uses a narrower lookup interface. Request counters belong to the runtime
and are shared across reloads with the diagnostics endpoint. The Linux
fixtures use a verified daemon in its private build directory and pin
the frozen `userdbctl` executable.

Affected library packages passed Linux short normal and race tests.
Affected packages passed Linux and Windows vet and Windows test
cross-compilation. Focused offline daemon fixture checks passed;
additional process checks were blocked by workspace permissions.
Docker, native Windows, and live AD were not exercised.

**Configured lint cleanup, batch 39:** Closed 10 distinct findings
relative to `c7ca8bce`: four `gosec`, three `gochecknoglobals`, two
`ireturn`, and one `interfacebloat`. The uncapped inventories fell
from 57 to 50 on Linux amd64 and from 75 to 67 on Windows amd64,
excluding variable `gomoddirectives` reports. The Linux activation
fixture still has a `G204` finding at the same operation with changed
wording; that finding was not counted as closed. No suppressions,
lint-policy changes, or nested SDK changes. The batch fell short of
the roughly 30-finding target.

DNS tiers now use a concrete `*ServerTierManager`. Callers with an
exact signature or custom tier implementation must adapt; the fallback
resolver retains its one-hour negative TTL. Linux controlled reads now
open each ancestor by descriptor, reject symlinks and parent traversal,
and still permit search-only directories. New persistent cache directories
allow no more than `0750`; existing modes are unchanged. Windows Event
Log queries release their DLL reference after closing native handles, and
Windows process memory accounting uses a typed wrapper.

Affected Linux short and race tests, focused activation and Make fixture
tests, Linux and Windows vet, and Windows test cross-compilation passed.
Broader daemon lifecycle fixture setup was blocked by checkout permissions
and Unix socket path length. Native Windows and live AD were not exercised.

**Configured lint cleanup, batch 40:** Closed 14 distinct findings
relative to `bdc9a246`: 11 `gosec` and three `gochecknoglobals`.
Uncapped counts fell from 50 to 39 on Linux amd64 and from 67 to 60
on Windows amd64, excluding variable `gomoddirectives` reports.
The userdb fixture's `G204` diagnostic changed wording at the same
operation and was not counted as closed. No checks were suppressed
or weakened. This was short of the roughly 30-finding target.

The daemon now owns protocol counters, DC observations, and enumeration
accounting across reloads. Go callers that used package-level counters
now use a collector or the query service's enumeration accounting.
Linux join recovery verifies directory ancestors by descriptor for
lock creation and directory sync. Windows ACL and DNS adapter handling
remove raw casts, and offline subprocess fixtures use more constrained
execution paths.

Focused Linux short and race tests, Linux and Windows vet, and Windows
test cross-compilation passed. Broader fixture runs were not all green:
checkout permissions and socket path limits blocked some setup, and
other runs hit DNS inventory mismatches and an automount test timeout.
Native Windows tests, stock-client matrices, and live AD were not run.

**Configured lint cleanup, batch 41:** Closed eight distinct findings
relative to `7091dc21`: five `gosec`, two `ireturn`, and one `wrapcheck`.
Uncapped counts fell from 39 to 34 on Linux amd64 and from 60 to 54
on Windows amd64, excluding variable `gomoddirectives` reports. No
new findings or suppressions. The batch fell short of the roughly
30-finding target.

The Linux NSS deployment and quality-gate fixtures now allow only
explicit lookup pairs and Make targets. Windows Event Log uses a
structured provider query, and the service SID type uses a typed
buffer. LDAP packet-capture writes now preserve typed causes with
operation context; reads still pass through the original error.
Kerberos diagnostics and domain reads no longer use redundant generic
result adapters.

Affected vet checks, Linux domain and LDAP client race suites,
focused offline fixture tests, and Windows test cross-compilation
passed. Broader daemon tests were blocked by checkout permissions
and Unix socket path length; four baseline Kerberos CLI test failures
were excluded from the focused run. Native Windows and live AD were
not exercised.

**Configured lint cleanup, batch 42:** Closed five distinct `gosec`
findings relative to `7237884c`. Uncapped counts fell from 34 to 32 on
Linux amd64 and from 54 to 51 on Windows amd64, excluding variable
`gomoddirectives` reports. No new findings or suppressions. The batch
fell short of the roughly 30-finding target.

The Linux process fixture now pins its executable for ordinary and
socket-activated launches. The Windows Event Log retention-gap fixture
uses the existing query and bookmark APIs instead of raw native calls
and a hand-laid-out native value. Cache ownership findings remain open:
the proposed owner wiring did not preserve active-store rotation and
retirement semantics.

Focused Linux handoff race tests, Linux service-log tests, Linux and
Windows vet, and Windows test cross-compilation passed. Native Windows
tests and live AD were not run.

**Configured lint cleanup, batch 43:** Closed one `wrapcheck` finding
on both platforms. Compared with batch 42, uncapped counts fell from
32 to 31 on Linux amd64 and from 51 to 50 on Windows amd64, excluding
variable `gomoddirectives` reports. No new findings or suppressions.

LDAP packet-capture reads now add operation context without wrapping
bare EOF or treating an otherwise unclassified error as retryable.
Tests cover deadlines, partial reads, and joined EOF failures. Linux
LDAP client race tests, Linux and Windows vet, and Windows test
cross-compilation passed.

**Configured lint cleanup, batch 44:** Removed six Windows `G103`
findings relative to batch 43 after accounting for relocated native
conversions. One new `G204` finding remains visible on the fixture's
system PowerShell launch. Uncapped counts, excluding variable
`gomoddirectives` reports, stayed at 31 on Linux amd64 and fell from
50 to 45 on Windows amd64. No suppressions were added.

The join and SSPI packages now share ownership of the native
primary-domain query buffer. They retain their separate membership and
domain-name checks. The independent Event Log writer fixture now reads
full record IDs, native entry types, and raw insertion strings through
Windows PowerShell's managed Event Log API. The service-log reader's
required native pointer conversions remain visible.

Windows vet and test cross-compilation passed for the affected
packages. Native Windows tests and live AD operations were not run.

**Configured lint cleanup, batch 45:** Closed ten distinct `gosec`
findings relative to batch 44. Uncapped counts, excluding variable
`gomoddirectives` reports, fell from 31 to 22 on Linux amd64 and from
45 to 42 on Windows amd64. No new findings or suppressions; the one
remaining Windows join-buffer conversion moved into the shared owner.

The Linux deployment, InfoPipe and userdb fixtures pin executables or
validate their command operands before launch. The MIT baseline uses
fixed arguments and a private keytab restricted to the selected
principal. Join and SSPI share one owner for the Windows join name
buffer without changing their membership checks. Packet capture keeps
its shared retention registry so separate callers cannot bypass the
cap or prune each other's active recordings.

Focused Linux normal and race checks, a real MIT client against a
loopback KDC, Windows vet and Windows test cross-compilation passed.
Docker matrices, native Windows tests and live AD were not run.

**Configured lint cleanup, batch 46:** Closed ten distinct `gosec`
findings relative to batch 45. Uncapped counts, excluding variable
`gomoddirectives` reports, fell from 22 to 19 on Linux amd64 and from
42 to 34 on Windows amd64. No new findings or suppressions.

The Linux joined-identity fixture pins its SPN-list executable and
keeps configuration paths as single arguments. The archive fixture
allowlists its Go commands and flags. Windows fixtures validate
operator-approved builds and service operands, use fixed self-reexec
selectors, and require the exact system PowerShell executable for the
independent Event Log check. DNS ownership and LDAP capture were unchanged.

Focused Linux normal and race tests, affected-package vet, and Windows
amd64 test cross-compilation passed. Native Windows tests and live AD
operations were not run.

**Configured lint cleanup, batch 47:** Closed one `gosec` finding
relative to batch 46. Uncapped counts, excluding variable
`gomoddirectives` reports, fell from 19 to 18 on Linux amd64 and
remained 34 on Windows amd64. No new findings or suppressions.

The privileged socket runner accepts only the command forms used for
socket setup and cleanup. It rejects option-like path operands without
changing the arguments of supported sudo commands. Focused socket tests
passed normally and under the race detector; server vet passed. No live
sudo or AD operations ran. The tagged LDAP packet capture code was unchanged.

**Configured lint cleanup, batch 48:** Removed two shared mutable globals.
Uncapped counts, excluding variable `gomoddirectives` reports, fell from
18 to 16 on Linux amd64 and from 34 to 32 on Windows amd64. No new
findings or suppressions.

Persistence diagnostics now belong to the runtime. Metrics follow the
active store across rotation and retain failure counts when no store
is open. The Linux runtime shares one recording registry across reloads
for LDAP and socket recording. The per-directory, per-prefix limit
still counts open files deleted externally and protects active files
from pruning. Captures still omit payloads. Standalone app-package
callers must pass a recording owner to opt in.

Focused Linux normal and race tests, Windows vet and Windows test
cross-compilation passed. Two broader Linux runtime tests could not run
under the checkout's permissions. The DNS and controller-routing
prototype was reverted; the store and LDAP cache configuration globals
remain. The nested SDK was unchanged. No live AD operations ran.

**Configured lint cleanup, batch 49:** Closed two shared findings.
Uncapped counts, excluding variable `gomoddirectives` reports, fell from
16 to 14 on Linux amd64 and from 32 to 30 on Windows amd64. No new
findings or suppressions.

Kerberos topology, reusable credentials, and legacy proxy state now
belong to explicit owners instead of process defaults. Identity queries
publish typed results only after the freshness check accepts the read.
The single retry and cancellation precedence are unchanged. Timed
Winbind name lookups reject a missing result rather than dereferencing it.

Focused Linux tests and race tests, vet, and Windows test
cross-compilation passed. Broader testing encountered existing
checkout-permission and DNS inventory failures. Native Windows and live
AD operations were not run. The nested SDK was unchanged.

**Configured lint cleanup, batch 50:** Closed one shared finding.
Uncapped counts, excluding variable `gomoddirectives` reports, fell from
14 to 13 on Linux amd64 and from 30 to 29 on Windows amd64. No new
findings or suppressions.

Linux and Windows runtimes now own LDAP cache policy, debug settings,
and query revisions. Reload generations share that owner so policy
changes still invalidate in-flight reads. The persistent store's
rotation and ownership are unchanged.

Offline cache-consumer tests, targeted race tests, vet, and Windows test
cross-compilation passed. Checkout permissions and Unix socket path
limits blocked some Linux startup and reload tests. Native Windows and
live AD operations were not run. The nested SDK was unchanged.

**Configured lint cleanup, batch 51:** Closed one shared finding.
Uncapped counts, excluding variable `gomoddirectives` reports, fell from
13 to 12 on Linux amd64 and from 29 to 28 on Windows amd64. No new
findings or suppressions.

An application-owned persistent cache replaces the process singleton.
Readers follow active-store rotation. A refresh started against a
retired store cannot write into its replacement, and query freshness
checks reject snapshots from the retired store.

Offline tests, targeted race tests, root vet, and Windows amd64 build
and test cross-compilation passed. Checkout permissions and Unix socket
path limits blocked some Linux startup rollback tests. Native Windows
tests and live AD operations were not run. The nested SDK was unchanged.

**Configured lint cleanup, batch 52:** Closed one shared finding.
Uncapped counts, excluding variable `gomoddirectives` reports, fell from
12 to 11 on Linux amd64 and from 28 to 27 on Windows amd64. No new
findings or suppressions.

Resolvers now use their own DNS suffix, server tiers, and discovery
caches instead of the package-wide DNS server state. Startup, reload,
join, and Windows callers supply topology explicitly. The compatibility
resolver and DC-router registry remain.

Focused offline and race tests, the DNS API contract, Linux and Windows
amd64 builds, and Staticcheck passed. The full offline suite did not pass.
No live AD operations ran, and the nested SDK was unchanged.

**Configured lint cleanup, batch 53:** Closed one shared finding.
Uncapped counts, excluding variable `gomoddirectives` reports, fell from
11 to 10 on Linux amd64 and from 27 to 26 on Windows amd64. No new
findings or suppressions.

Application runtimes and join operations now pass their DNS resolver
explicitly. Standalone callers retain OS DNS fallback without a
process-wide resolver. The DC-router registry remains.

Focused offline tests, race tests, vet, Staticcheck, and Windows amd64
cross-compilation passed. Broader tests encountered checkout permissions
and configuration assertion failures. The nested SDK was unchanged and
no live AD operations ran.

**Configured lint cleanup, batch 54:** Closed one shared finding.
Uncapped counts, excluding variable `gomoddirectives` reports, fell from
10 to 9 on Linux amd64 and from 26 to 25 on Windows amd64. No new
findings or suppressions.

Linux and Windows runtimes, the legacy service, and join operations
now pass a DC-routing owner to their discovery consumers. The owner
holds per-domain routers, site state, and the persistence binding.
Tests cover owner isolation, persisted state restoration, and reload
fingerprints.

Focused offline and race tests, Linux vet, and Windows amd64 test
cross-compilation and vet for maintained packages passed. Broader
Linux tests hit trusted-directory and Unix socket path constraints.
The standalone root Winbind test helper still does not build on
Windows. No native Windows tests or live AD operations ran, and the
nested SDK was unchanged.

**Configured lint cleanup, batch 55:** Closed one shared finding.
Uncapped counts, excluding variable `gomoddirectives` reports, fell from
9 to 8 on Linux amd64 and from 25 to 24 on Windows amd64. No new
findings or suppressions.

Application runtimes now share an explicit proxy loop guard across
listener and upstream dial paths, including overlapping reload
generations. Listener registrations remain active until listeners
and detached workers drain. Tests cover guard isolation, wildcard
matching, overlapping registrations, and drain behavior.

Targeted offline race tests, Linux vet, and Windows amd64
cross-compilation passed. Native Windows tests and live AD operations
were not run, and the nested SDK was unchanged.

**Configured lint cleanup, batch 56:** Closed one shared finding.
Uncapped counts, excluding variable `gomoddirectives` reports, fell from
8 to 7 on Linux amd64 and from 24 to 23 on Windows amd64. No new
findings or suppressions.

Application entry points now own and close their loggers. Components
receive those loggers explicitly instead of binding a process-wide
default. Offline tests cover output isolation, severity, debug
filtering, and draining accepted events.

Focused offline and race tests, vet, and Windows amd64 build and
test cross-compilation passed. Broader Linux runtime fixtures hit
Unix socket path and directory-permission limits. No native Windows
tests or live AD operations ran. The nested SDK was unchanged.

**Configured lint cleanup, batch 57:** Closed one shared finding.
Uncapped counts, excluding variable `gomoddirectives` reports, fell from
7 to 6 on Linux amd64 and from 23 to 22 on Windows amd64. No new
findings or suppressions.

Credential outage classification rejects typed-nil LDAP errors before
unwrapping and inspects LDAP result codes at their own error-tree node.
A joined failure still qualifies only if every cause qualifies. Tests
cover mixed causes, nested rejections, cancellation, and typed nils.

Focused credential tests, race tests, vet, and Windows amd64 test
cross-compilation passed. The nested SDK was unchanged and no live AD
operations ran.

**Configured lint cleanup, batch 58: accepted compatibility exception.**
The direct-bind legacy Winbind endpoint keeps automatic parent creation
with mode `0755` (subject to umask). This permits clients outside the
directory owner/group to list and traverse the parent, but not write to it.
The parent chain is checked before and after creation. The socket itself
keeps its separate `0666` mode; that mode does not bypass directory traversal
checks. Explicit endpoints still require operator-provisioned parents
when not socket-activated.

The rule-specific `G301` annotation applies only to the legacy directory
creation call in `pkg/server/query_endpoints.go`, not to the socket file or
other permission checks. Revisit the exception if legacy auto-creation is
retired or the supported client access policy changes.

Uncapped lint, excluding variable `gomoddirectives` reports, went from
6 to 5 on Linux amd64 and stayed at 22 on Windows amd64. Only the
acknowledged report was removed. Focused query endpoint and planning
link tests passed.

**Configured lint cleanup, batch 59: accepted test-only exceptions.**
The Linux process fixture uses `exec` on the inherited executable
descriptor to preserve the PID for socket activation and signal tests
(`G204`). The syslog fixture deliberately supplies `InsecureSkipVerify`
to verify that the constructor rejects it (`G402`). Each annotation
applies only to its test site. Test coverage and production behavior
are unchanged.

Uncapped lint, excluding variable `gomoddirectives` reports, went from
5 to 3 on Linux amd64 and from 22 to 21 on Windows amd64. No new
reports appeared. Focused handoff, syslog, and planning link tests passed.

**Configured lint cleanup, batch 60: accepted godbus interface exceptions.**
The InfoPipe dispatcher implements the exact interface-return signatures
required by godbus for object, interface, and method lookup. Keep each
`ireturn` exception on its required method rather than changing the
dispatcher or the global lint configuration. Admission and caller
authorization still precede request interpretation. Windows native
`gosec` reports are outside this batch.

Uncapped lint, excluding variable `gomoddirectives` reports, went from
3 to 0 on Linux amd64 and from 21 to 18 on Windows amd64. Only the
three acknowledged reports disappeared. InfoPipe tests, race tests,
and planning link tests passed.

**Configured lint cleanup, batch 61: accepted Windows fixture exceptions.**
The stale Event Log bookmark fixture passes UTF-16 XML to
`EvtCreateBookmark`. The installer access-denial fixture passes one SID
entry and receives one token handle from `CreateRestrictedToken`. Each
`G103` annotation is scoped to its native test call. The calls and test
assertions are unchanged; production native reports remain visible.

Uncapped lint, excluding variable `gomoddirectives` reports, stayed at
0 on Linux amd64 and went from 18 to 15 on Windows amd64. Only the
three acknowledged reports disappeared. Both affected Windows amd64
test suites cross-compiled; neither was run on Windows.

**Configured lint cleanup, batch 62: accepted Windows ABI exceptions.**
`GetProcessHandleCount` writes one DWORD into a Go `uint32`. The domain
queries keep their original native buffer ownership: `NetApiBufferFree`
receives the original join-name allocation address, and the primary
domain query returns an OS-owned pointer released by `DsRoleFreeMemory`
after decoding. Each `G103` annotation is scoped to its conversion.
The calls, ownership, and error handling are unchanged.

Uncapped lint, excluding variable `gomoddirectives` reports, stayed at
0 on Linux amd64 and went from 15 to 11 on Windows amd64. Only the
four acknowledged reports disappeared. Domain and process accounting
tests cross-compiled for Windows amd64; they were not run on Windows.

**Configured lint cleanup, batch 63: accepted Windows Event Log ABI exceptions.**
`EvtQuery` and `EvtSubscribe` take NUL-terminated UTF-16 structured
queries. `EvtNext` receives output slots for one handle and its count.
`EvtRender` receives either nil with a zero size for sizing or a
size-capped UTF-16 buffer, plus two DWORD outputs. Each `G103` annotation
is scoped to the corresponding call. Buffer sizing, handle ownership,
error handling, and subscription behavior are unchanged.

Uncapped lint, excluding variable `gomoddirectives` reports, stayed at
0 on Linux amd64 and went from 11 to 4 on Windows amd64. Only the
seven acknowledged reports disappeared. Service logging tests passed
on Linux and cross-compiled for Windows amd64; they were not run on
Windows.

**Configured lint cleanup, batch 64: accepted Windows identity ABI exceptions.**
The domain-name reader copies a live Windows-owned UTF-16 string one
code unit at a time, stopping at NUL or the existing 256-unit scan cap.
`RtlCreateServiceSid` receives the counted UTF-16 service name, an
aligned SID buffer, and a DWORD size. The returned SID shape is still
validated before use. The two call-site `G103` annotations cover four
reports without changing the decoding or SID derivation behavior.

Uncapped lint across the root application packages, excluding variable
`gomoddirectives` reports, stayed at 0 on Linux amd64 and went from 4
to 0 on Windows amd64. Portable join tests passed on Linux. Both
affected test suites cross-compiled for Windows amd64 but were not
run on Windows.

**Scope:** application, nested AD SDK, public consumers and delivery tooling.
**Status:** assessment plus automated analyzer reporting; delivery closure R20,
platform retirement R17/R18 and legacy drain R15 implemented and qualified
below. Other product findings remain unimplemented.

This is the single prioritized engineering backlog. Completed work retains
its original scope; a green selected gate does not certify every legacy path.
The [previous plan at the reviewed source](https://github.com/otuschhoff/adbind/blob/23f522d35ad5d1f5c1d2fa8b30620e13b2cf7b4c/REFACTORING.md)
preserves detailed phase narratives, failed attempts and historical receipts.
Use that record rather than duplicating execution transcripts here.

## Executive summary

**Retain the architecture; repair specific ownership and contract gaps.**
Semantic query services, generation fences, protected transport owners,
transactional host changes and explicit privilege/live gates remain valuable.
No evidence justifies a wholesale rewrite or generalized lifecycle framework.

Normal tests, configured correctness lint and vet passed at the previously
qualified sources. The expanded blocking configuration is not green:
NilAway now runs on owned packages, but promoted diagnostics remain.
The old ten-analyzer policy contract has been replaced by the explicitly approved
37-analyzer contract and negative controls; the complete maintained normal suite
passes. NilAway-specific normal/race controls and vet pass. Separate diagnostic
inventories and the earlier 23-analyzer report receipts are not a successful
full-gate receipt.
Source review identifies cancellation/drain gaps, a software
credential budget inconsistency, endpoint-validation ordering, wrapped LDAP
error handling and diagnostic false success. The replacement-free archive
gate's application failure at the review baseline is now fixed by R20 below.
These are distinct from optional analyzer suggestions and external rollout
qualification.

| Area | Assessment / next action |
|---|---|
| Correctness and lifecycle | Platform retirement R17/R18, legacy drain R15, and R12–R14/R16/R19 complete; fix remaining R11 using owner-local controls and preserve identity, wire and mutation guarantees |
| Delivery reproducibility | R20 complete: exact downstream versions staged; full fresh-cache offline archive gate and rejection controls pass |
| Error handling / lint | R4 remains open: baseline default inventory **1,123**; last separate 23-analyzer reports produce **22,477 Linux** and **18,837 Windows** diagnostic occurrences, not demonstrated bug counts |
| Updated lint configuration | NilAway scope/pin/tool wiring and expanded policy/test reconciliation complete; blocking root/SDK lint still reports debt. Earlier full post-fix inventories: **11,778 Linux / 10,419 Windows** occurrences; subsequent selected-owner deltas are recorded separately |
| Maintainability | R5: extract only proven common mechanics after parity tests; preserve compatibility-specific behavior |
| Coverage | Review-baseline Linux owner-local statements: root **68.73%**, SDK **74.92%**; R7 tracks meaningful failure coverage, not an arbitrary target |
| Capacity | R8 retains the measured default/enlarged envelope; 100K full refresh is not qualified within five seconds |
| SDK / consumer status | Immutable `ad/v0.9.0` and offline opsctl membership qualification are complete for their documented scope; new review findings do not retroactively alter that tag |
| Native CI | The go-winio close race is fixed; hosted Linux, Windows 2022 and Windows 2025 passed at this source |
| Deployment qualification | R9/F6 remain open for designated protected, booted-host, actual-identity/live and soak receipts |

P1/P2/P3 below are **engineering priorities, not vulnerability severities**.
“Confirmed” means a causal source trace or a stated isolated reproduction;
source-only findings are not presented as live/runtime qualifications.
This is not an exploitability audit. No live AD writes, host installation,
service activation, join or opsctl changes were performed for this review.

## Review scope and evidence

### Coverage of the review

| Baseline tracked selection | Go files | Test files | Lines, including tests |
|---|---:|---:|---:|
| Root maintained `pkg/`, `cmd/`, `internal/` | 1,063 | 590 | 201,179 |
| Nested `ad/` SDK | 305 | 157 | 50,867 |
| `integration/library-consumers/` | 14 | 6 | 2,741 |
| All tracked Go, including remaining scratch/fixture sources | 1,386 | 753 | 255,097 |

Linux selects **84 root packages and 49 SDK packages**. The four root
scratch programs and fixture module are not maintained root test selections.
A root `go test ./...` is not a substitute for testing the nested SDK and
consumer modules separately.
The reporting follow-up adds the validator command and its regression controls:
three Go files, including two test files, and one root package. The inventory
and full coverage figures above/below remain baseline measurements, not
silently recomputed whole-project coverage claims.

Whole-project coverage means complete maintained inventory, configured lint,
normal tests and representative critical source traces, **not a line-by-line
manual audit of 255K lines**. Reviewed traces include:

- Startup, configuration, platform installation/join, generation reload,
  Windows service/control pipes, credential gates and logging retirement.
- Domain identity/cache/persistence, discovery, LDAP/DNS/Kerberos owners,
  query listeners/responders and compatibility adapters.
- SDK credentials, endpoint pinning, protected read/mutation ownership,
  cancellation, no-replay outcomes and public consumer isolation.
- Commands/diagnostics, release filesystem publication, CI and module-archive
  qualification. Remaining helpers are included in test/lint inventories;
  that does not imply exhaustive function-level source review.

### Baseline review verification

Selected **Go 1.26.11**; module language minimum remains **1.26.0**.
Pinned golangci-lint **v2.15.0** and Staticcheck **2026.2.2 / v0.8.2**.

| Check at the review source | Result / boundary |
|---|---|
| `make quality query-support vet sdk-vet` | Pass: formatting, tidy diff, both-module configured lint/Staticcheck, generated catalog freshness and vet |
| Configured root + SDK lint with Windows amd64 selection | Pass, zero issues; analysis/cross-selection, not fresh native execution |
| Root `go test -short -count=1 -timeout=120s -coverprofile=... ./pkg/... ./cmd/... ./internal/...` and SDK equivalent `./...` | Both pass; current full normal short selection, not a full race matrix |
| Root coverage | **29,714 / 43,236 = 68.7251%** |
| SDK coverage | **7,560 / 10,091 = 74.9182%** |
| Focused command/release/quality race tests | Pass: decoder, adbench, adctl, releasepkg, qualitygate; fixed seed `1789043125467111301`, count3 |
| `make sdk-dns-consumer-check sdk-combined-consumer-check` | Pass: public-consumer quality/tidy/vet and random count3 races |
| `make security` | Pass: no reachable vulnerabilities reported in either module; non-reachable package/module advisories remain in tool output |
| Diagnostic failure-presence overlays | Historical baseline: pre-canceled DNS command accessed configuration; missing-config Kerberos errors lost `os.ErrNotExist`. Kerberos cause preservation and pre-cancel admission are now fixed below; the DNS cancellation defect remains open |
| Owner failure-presence overlays | Pass: mapped-unspecified endpoint acceptance, synthetic-time credential/lease five-second cutoff, blocked retirement after reload deadline, joined LDAP error misclassification, lost Domain child-drain error and ignored compatibility search timeout |
| `make sdk-archive-check`, first attempt | Fails before consumer checks: local archive prerequisite `golang.org/x/tools@v0.50.0` absent with `GOPROXY=off` |
| `make sdk-archive-prerequisites` then `make sdk-archive-check` | Preparation passes; six SDK consumer leaves, SDK source tests/builds and negative controls pass, but **application** tidy fails on missing private-proxy `golang.org/x/sync@v0.10.0` archive (R20) |
| Prior full hosted run [43629846522](https://github.com/otuschhoff/adbind/actions/runs/43629846522) | Pass at `23f522d`: Linux, Windows 2022/2025, including repeated named-pipe regressions; prior execution receipt, not a new local full-gate run |

Coverage is owner-local Linux statement attribution; subprocesses and native
Windows branches are not thereby covered. Root **66.63%** from October is
historical, not a matched baseline: SDK extraction and denominators changed.
No fresh full `make check`, complete race matrix, live directory matrix or
24-hour daemon soak was executed during this review.

Failure-presence probes were injected through Go overlays stored outside the
checkout, without tracked source/test changes. Root package probes selected
`./pkg/reconfigure ./pkg/join` (30 s package budget) and
`./pkg/domain ./pkg/ldap` (15 s); SDK probes selected
`./adclient ./internal/credential` (45 s), all count1 and exact review-test
selectors. Private pipes, blocked callbacks and `testing/synctest` replaced
external dependencies. Their pass means **the baseline defect was observed**,
not that remediation acceptance passed. Initial offline toolchain-wrapper
checksum failures were setup failures; invoking the installed Go 1.26.11
binary allowed the root/SDK probes to execute without downloads.

### Analyzer integrations and debt inventory

[The configured policy](.golangci.yml) enables exactly ten analyzers:
`bidichk`, `bodyclose`, `copyloopvar`, `durationcheck`, `govet`, `ineffassign`,
`nilerr`, `nilnesserr`, `nolintlint`, `staticcheck`; Staticcheck selects `SA*`.
This blocking configuration is preserved. The subsequent requested expansion
uses the separate reporting configuration and official module plugin below;
the original review's “no module-plugin configuration” observation is no longer
the current toolchain state.

Baseline default inventories used `--no-config --max-issues-per-linter=0
--max-same-issues=0 --uniq-by-line=false`, with tests and JSON output.
Diagnostic exit status is not a clean gate.

| Analyzer | Root tests | Root other | Root total | SDK tests | SDK other | SDK total |
|---|---:|---:|---:|---:|---:|---:|
| errcheck | 758 | 156 | 914 | 11 | 0 | 11 |
| staticcheck | 35 | 97 | 132 | 13 | 4 | 17 |
| unused | 4 | 44 | 48 | 0 | 1 | 1 |
| **Total** | **797** | **297** | **1,094** | **24** | **5** | **29** |

Supplemental inventories, kept separate: root **368** (`contextcheck` 258,
`errorlint` 72, `gocritic` 38); SDK **61** (33, 14, 14 respectively).
These overlap other evidence and are not additive unique defects.
Detached shared-producer/cleanup contexts and recursive error classifiers
need contract-specific review; an analyzer warning alone is not proof.
The old root 1,158 / SDK zero default-debt statements are superseded.

### Automatic requested-analyzer reports

**Integrated 2026-11-16; inventory rerun 2026-11-17 on `d3f5f9d` plus the
staged lint configuration changes.** This report profile is unchanged.
All **23** requested
analyzers are enabled in [.golangci-report.yml](.golangci-report.yml).
Twenty-two are built into pinned golangci-lint v2.15.0, including the exact
`exhaustruct_v5` name; NilAway uses its official `cmd/gclplugin` module adapter.
The installed report binary still embeds the previously pinned
`go.uber.org/nilaway@v0.0.0-20261112030514-ccd005690d1e`, confirmed with
`go version -m`. Its complete version/plugin fingerprint is checked, not just
the base golangci version. The initial rerun found a moving `latest` request;
the NilAway repair below restores this qualified immutable pin in
[.custom-gcl.yml](.custom-gcl.yml), matching the installed binary.
Application/SDK manifests are unchanged.

**Operator-selected policy: automatic full reports, non-blocking findings;
existing correctness gates remain blocking.** The updated blocking allowlist
is a separate, currently failing policy change. `make lint-tools` prepares the
standard tools and custom `golangci-lint-report` binary online. Both blocking
and report targets now require the same verified plugin-enabled binary.
`make lint-report` runs root and SDK offline; `LINT_REPORT_GOOS=windows`
selects Windows/amd64 analysis, not native execution.
`make check` includes both reports, and `make sdk-check` includes the SDK report.
The independent push/PR [CI report matrix](.github/workflows/check.yml)
runs Linux/Windows selections even when a separate gate fails and uploads
complete JSON/text reports plus the enabled-analyzer manifest.
Local output defaults to ignored `lint-reports/`; `LINT_REPORT_DIR` overrides it.

Reports include tests/generated sources, have no preset/path exclusions or
new-code baseline, and preserve duplicate-by-line occurrences without truncation.
Pinned analyzer defaults are retained rather than raising thresholds to hide
debt. `exhaustive` checks enum switches; `gochecksumtype` checks annotated
sealed interfaces. `exhaustruct_v5` does not allow empty-literal exemptions.
NilAway scopes owned-package analysis to `github.com/otuschhoff/adbind`,
includes tests and disables message grouping; experimental struct-initialization
and anonymous-function modes remain off. This is not a claim about unanalyzed
experimental modes or dependency implementation correctness.

| Analyzer | Root Linux | SDK Linux | Root Windows | SDK Windows |
|---|---:|---:|---:|---:|
| exhaustive | 29 | 21 | 27 | 21 |
| gochecksumtype | 0 | 0 | 0 | 0 |
| exhaustruct_v5 | 3,945 | 1,197 | 3,362 | 1,237 |
| nilaway | 492 | 81 | 387 | 100 |
| cyclop | 1,412 | 431 | 1,123 | 439 |
| errcheck | 912 | 11 | 686 | 14 |
| funlen | 541 | 138 | 416 | 144 |
| funcorder | 192 | 82 | 173 | 83 |
| exptostd | 0 | 0 | 0 | 0 |
| goconst | 3,575 | 511 | 2,609 | 513 |
| gocognit | 432 | 133 | 306 | 136 |
| gosec | 1,368 | 59 | 857 | 130 |
| lll | 3,106 | 769 | 2,366 | 786 |
| mnd | 1,511 | 170 | 1,440 | 194 |
| modernize | 361 | 53 | 328 | 58 |
| nilnil | 48 | 15 | 43 | 15 |
| perfsprint | 560 | 155 | 525 | 155 |
| prealloc | 46 | 12 | 40 | 12 |
| unparam | 52 | 5 | 47 | 6 |
| unused | 48 | 1 | 54 | 2 |
| usestdlibvars | 0 | 0 | 0 | 0 |
| sloglint | 0 | 0 | 0 | 0 |
| interfacebloat | 3 | 0 | 3 | 0 |
| **Total** | **18,633** | **3,844** | **14,792** | **4,045** |
| Of total: test files | 12,103 | 2,485 | 8,573 | 2,539 |
| Of total: other Go | 6,530 | 1,359 | 6,219 | 1,506 |

These are platform/configuration occurrences, **not additive unique defects**:
Linux/Windows overlap, analyzers overlap, and “other” includes fixture helpers.
Do not add this table to the separate default/supplemental inventories.
Zero means enabled with no findings, not skipped. Each JSON report independently
records every requested analyzer as enabled and has no tool warnings/errors.
R20's root totals were 18,566 Linux / 14,728 Windows; platform retirement
added 37 test-file occurrences on each platform (18,603 / 14,765).
R15 adds a net 31 Linux / 28 Windows test-file occurrences and removes one
non-test occurrence on each platform: net totals increase by 30 / 27.
SDK inventories are unchanged. Changed-owner NilAway paths were triaged:
existing tests discard domain-construction errors, and the paired-socket
fixture's interface-dispatched fatal path is not recognized as non-returning.
These diagnostics remain visible; they do not demonstrate another R15 drain
defect. This is overlapping report-only debt, not a count of new runtime bugs.

The [report validator](cmd/lint-report/main.go) is necessary: a real private
undefined-identifier control showed that `--issues-exit-code=0` alone also
accepts `typecheck` issues. Validation now rejects those, missing/disabled
analyzers, incomplete/malformed JSON, tool warnings/errors, NilAway internal
errors/recovered panics and failed/short
summary output; nonzero tool exits remain fatal. Previous output files are
removed before a run so a missing result cannot reuse stale success.
Tool-lock contention on the first Windows attempt is retained as a failed
attempt; serial-runner mode was enabled and the complete Windows run then
passed validation, without enabling concurrent analyzers or suppressing errors.

**Historical integration follow-up:** the documented custom-builder target
passed; all four full reports passed completeness validation; the then-current
`make quality vet sdk-vet` passed unchanged. Targeted validator/automation
normal and race tests passed, and validator tests cross-compiled for Windows.
These are not current green receipts for the newly staged configuration.
Configuration and fake-tool
controls cover exact pins/automatic wiring, missing/wrong tools, failed version
checks, plugin/config/loading/analyzer failures, findings versus typechecking
and incomplete results. A private valid-source fixture produced one diagnostic
each from enum exhaustiveness, sealed-interface exhaustiveness, full struct
initialization and interprocedural NilAway; a real invalid-source report is
rejected by the validator. Initial manual probe attempts also exposed an
incorrect toolchain PATH and config-relative output placement; corrected
toolchain selection/absolute paths were used, not counted as analyzer defects.
No new full race matrix, native Windows execution or live qualification is
claimed from this tooling follow-up.

### Updated blocking configuration rerun (2026-11-17)

**Historical pre-fix receipt.** The subsequent NilAway repair and current
results are recorded in the next subsection; the failures and inventory here
describe the earlier configuration, not the repaired source.

**Source:** `d3f5f9d` with the user's staged [.golangci.yml](.golangci.yml) and
[.custom-gcl.yml](.custom-gcl.yml); those edits were left intact. No application
or SDK Go source was changed, no analyzer auto-fix was applied, and no new
`latest` plugin was installed. The updated blocking configuration passes schema
validation with both installed binaries; schema validity alone does not
establish executable wiring or correct scope.

| Actual rerun | Result / boundary |
|---|---|
| `GOPROXY=off make -k golangci sdk-golangci` | Both modules fail before analysis: `plugin "nilaway" not found`; each linter process exits 3, make exits 2 |
| Same targets with `GOOS=windows GOARCH=amd64 CGO_ENABLED=0` | Same pre-analysis failure in both modules; not native Windows execution |
| Updated config run directly with the installed plugin-enabled `golangci-lint-report` | Root/SDK Linux/Windows diagnostic inventories complete; issue exit status and issue limits are overridden only for inventory collection, not a blocking pass |
| `go test ./internal/qualitygate -count=1 -timeout=90s` | Fails `TestMaintainedGolangciConfiguration` and `TestRequestedAnalyzerConfiguration`; existing gate/pin contracts were not weakened to accept the edits |
| `GOPROXY=off make lint-report`, then `LINT_REPORT_GOOS=windows` | All four unchanged 23-analyzer reports pass completeness validation with the installed old-pinned binary; totals in the preceding table are unchanged |

The updated blocking profile enables **37 linters and two formatters**;
reports also list the internal `typecheck` analyzer. These are separate
diagnostic-only runs, not replacements for the preceding 23-analyzer inventory.
They use the checked-in updated settings/exclusions with
`--issues-exit-code=0 --max-issues-per-linter=0 --max-same-issues=0
--uniq-by-line=false`, covering root `./pkg/... ./cmd/... ./internal/...`
and SDK `./...`, on Linux and Windows/amd64. All four emitted complete JSON
envelopes with no typecheck issues or tool warnings/errors; the command's zero
status is deliberately not treated as a lint pass.

| Diagnostic source | Root Linux | SDK Linux | Root Windows | SDK Windows |
|---|---:|---:|---:|---:|
| errcheck | 912 | 11 | 686 | 14 |
| errorlint | 72 | 14 | 63 | 14 |
| exhaustive | 29 | 21 | 27 | 21 |
| forbidigo | 225 | 0 | 225 | 0 |
| forcetypeassert | 155 | 19 | 97 | 19 |
| gci | 26 | 9 | 29 | 10 |
| gochecknoglobals | 125 | 32 | 137 | 48 |
| gochecknoinits | 1 | 0 | 1 | 0 |
| gocognit | 445 | 97 | 416 | 104 |
| gocritic | 38 | 14 | 38 | 14 |
| gofumpt | 417 | 121 | 323 | 122 |
| gomoddirectives | 1 | 0 | 1 | 0 |
| gosec | 1,368 | 59 | 857 | 130 |
| govet | 1,218 | 204 | 873 | 225 |
| interfacebloat | 11 | 4 | 11 | 4 |
| ireturn | 55 | 20 | 54 | 20 |
| nakedret | 2 | 2 | 2 | 2 |
| nestif | 232 | 72 | 184 | 72 |
| nonamedreturns | 128 | 105 | 115 | 110 |
| revive | 1,658 | 650 | 1,606 | 667 |
| staticcheck | 132 | 17 | 129 | 26 |
| unconvert | 3 | 2 | 3 | 2 |
| unparam | 52 | 5 | 47 | 6 |
| unused | 48 | 1 | 54 | 2 |
| wrapcheck | 1,730 | 303 | 1,666 | 335 |
| **Total** | **9,083** | **1,782** | **7,644** | **1,967** |
| Of total: test files | 3,333 | 372 | 2,131 | 397 |
| Of total: other Go | 5,750 | 1,410 | 5,513 | 1,570 |

Other enabled checks report zero: bodyclose, copyloopvar, depguard,
durationcheck, exhaustruct_v5, gochecksumtype, gomodguard_v2, ineffassign,
nilaway, nilerr, nilnesserr, nolintlint, rowserrcheck and sqlclosecheck.
**NilAway's pre-fix zero is not a clean analysis of this repository:** that
configuration used `include-pkgs: github.com/your-org/your-repo`.
`exhaustruct_v5` now uses annotated-only `explicit-mode`, not the complete
struct-initialization policy in the separate report profile. Test exclusions,
generated/default exclusions, thresholds and enabled checks also differ.
Do not compare the lower totals as a debt reduction or add the two inventories.
The raw rerun files are ignored
`lint-reports/updated-{root,sdk}-{linux,windows}.{json,txt}`.

For the tagged [recovery owner](pkg/domain/recovery.go), the updated Linux
profile reports six occurrences: cognitive complexity **38** in
`recoverLDAPContext` and **20** in `reconcileLDAPSnapshot` against threshold
15; one nested-block complexity **9**; and three `wrapcheck` returns from
`DialContext`, `SplitHostPort` and `ctx.Err`. These are scoped follow-up
candidates, not evidence that R15's drain/retirement behavior regressed.

**Reconciliation identified by that rerun:**

1. Make root/SDK blocking targets use a plugin-capable binary and verify its
   exact version/fingerprint. Merely declaring NilAway in YAML does not load it
   into the stock binary. **Resolved by the repair below.**
2. Resolve the intended NilAway version to an immutable pin, rebuild/verify
   that binary and reconcile the manifest, expected fingerprint and automation
   tests. Leaving `latest` fails the existing reproducibility guard.
   **Resolved by restoring and verifying the qualified immutable pin.**
3. Replace the repository placeholders. **NilAway is now correctly scoped to
   `github.com/otuschhoff/adbind`.** The user's subsequently selected GCI prefix,
   `github.com/otuschhoff`, is preserved; it intentionally also treats other
   account-owned modules as local. The narrower repository prefix would group
   application/SDK imports without those other modules.
   The `domain_isolation` selector currently names `internal/domain`, whereas
   the application owner is under `pkg/domain`; confirm the intended boundary
   before changing that architecture rule.
4. Explicitly reconcile the promoted blocking policy with its tests and
   baseline: the old ten-analyzer allowlist included `bidichk`, explicit test
   coverage, `SA*`, no preset exclusions and untruncated issue reporting.
   The new selection/settings are intentionally different in several respects;
   the current contract test cannot pass as written. Do not silently relax the
   test or claim missing explicit settings mean tests were actually skipped
   (the diagnostic inventories above do include tests).
5. Triage/fix or explicitly baseline the promoted diagnostics under an agreed
   policy, then rerun the real blocking invocation and contract tests. No
   full `make check`, new race matrix or native Windows run was performed for
   this configuration-only rerun; prior R15 receipts remain source-bound.

### NilAway configuration repair and verification (2026-11-17)

The blocking profile now uses the official module adapter for the real
`github.com/otuschhoff/adbind` package prefix, explicitly including tests,
with ungrouped, non-pretty-printed diagnostics. The custom manifest again
pins `v0.0.0-20261112030514-ccd005690d1e`; installed module metadata and the
complete custom version fingerprint match. No new plugin revision was
downloaded or substituted.

A shared Make prerequisite verifies that plugin binary for blocking root/SDK
lint and report generation. Both public consumer targets also invoke it.
Native Windows CI builds the same pinned adapter online, then checks the
custom fingerprint before offline root/SDK lint; the stock binary remains
the builder only. The broader enabled-linter policy, exclusions and the user's
account-wide GCI prefix were not narrowed to make the gate pass.

Verification:

- Real `make -k golangci sdk-golangci` runs on Linux and with Windows/amd64
  selection now execute analysis. Each linter exits **1 for diagnostics**,
  rather than the previous plugin-loading exit **3**; each make exits **2**.
- Four complete post-fix blocking-profile inventories use the same explicit
  issue-exit/status and truncation overrides as the earlier inventories.
  Each lists **40 enabled entries** (37 linters, two formatters and internal
  typecheck), with no typecheck findings or tool warnings/errors.
- The NilAway scope/pin/automatic-wiring guard, root/SDK/consumer tool-failure
  controls and report-failure controls pass normally and under `-race`.
  Missing/wrong tools, failed version checks and analyzer exits remain fatal;
  clean controls work without a stock analyzer executable.
- `go vet ./internal/qualitygate` passes. The full qualitygate suite now has
  only the pre-existing `TestMaintainedGolangciConfiguration` failure: its old
  exact ten-analyzer policy does not match the user's expanded profile.
  That independent policy guard was not weakened.

| Post-fix inventory | Root Linux | SDK Linux | Root Windows | SDK Windows |
|---|---:|---:|---:|---:|
| All diagnostic occurrences | 9,844 | 1,934 | 8,282 | 2,137 |
| Of total: test files | 3,761 | 458 | 2,416 | 487 |
| Of total: other Go | 6,083 | 1,476 | 5,866 | 1,650 |
| NilAway occurrences | 492 | 81 | 387 | 100 |
| Of NilAway: test files | 267 | 39 | 148 | 43 |
| Of NilAway: other Go | 225 | 42 | 239 | 57 |

These are diagnostic occurrences, not confirmed panics. The change from the
earlier totals includes both repaired NilAway scope and the user's intervening
GCI prefix change; it is not a NilAway-only delta. Complete ignored outputs:
`lint-reports/nilaway-fixed-{root,sdk}-{linux,windows}.{json,txt}`.
The separate 23-analyzer report profile was not changed or reinventoried by
this repair; its preceding receipts retain their original source scope.

**Still outstanding:** agree and encode the expanded blocking policy, triage
its promoted diagnostics and pass the actual gate. No production Go changes,
analyzer auto-fixes, full `make check`, new product race matrix, native Windows
execution, live AD writes or SDK publication were performed for this
tooling-only repair.

## As-built structure and decisions

| Owner | Keep / boundary |
|---|---|
| `cmd/` composition and platform engines | Explicit host policy, rollback, private state and lifecycle ownership; no implicit privilege escalation |
| Domain, persistence, SID/identity mapping | Authority, uniqueness and source/revision checks remain above transport adapters |
| Query services and wire adapters | Shared semantics, bounded admission and frozen protocol/ABI contracts; preserve negotiation/enumeration differences |
| Root LDAP/DNS/Kerberos integration | Application policy/composition; do not make the SDK import application internals |
| Nested public SDK | Caller-owned configuration/credentials, explicit borrowing and pinned mutation admission; preserve public-module isolation |
| Release tooling | Exact artifact inventories, write/sync/close/rename ownership and replacement-free qualification; no success-shaped fallback |

SDK design, publication and consumer readiness belong in
[GO_LIBRARY_DESIGN](GO_LIBRARY_DESIGN.md) and [the SDK README](ad/README.md).
The mutation prerequisite is published as immutable **`ad/v0.9.0`** from
`d5e9d1520778fe610dba664516a0b79f951df3b9`.
Offline opsctl Phase 6a membership migration/qualification is complete in its
own repository. Do not reopen it as “SDK unpublished,” infer live rollout
approval, or migrate DNS/user creation as part of this backlog.

Mutations remain explicitly enabled, facade-pinned and broker-admitted,
bounded and nonpooled. Preserve copied exact binary values/critical controls,
finite deadlines, revocation drain, physical protected-wire transmission
tracking and typed endpoint/socket causes. Outcomes remain not-sent,
confirmed applied, confirmed rejected or possibly applied; preserve known
replies, join pending writes and **never automatically replay unknown outcomes**.
No hidden credentials, referrals, post-dispatch failover, dual/shadow writes
or local replacement/private-API consumer bridge is authorized.

### Phase 2 — Correct identity mapping (F1)

**Complete; stable operator anchor.** Only provisioned `uidNumber`/`gidNumber`
in **1..4294967294**; no RID fallback. Reject malformed, duplicate and ambiguous
values. UID uniqueness is among users, GID uniqueness among groups; namespaces
may overlap and users may share a primary GID. Scalar SID-to-UID does not
require a primary GID. Candidate indexes never replace authority, expiry,
uniqueness or revision checks. Inventory/authentication remain independent
of Unix eligibility. See [identity parsing](pkg/ldapattr/identity.go) and
[mapping validation](pkg/sidmapper/mapper.go).

### Phase 9 — Cover critical owners before further extraction (Q7)

**Selected contract complete, not whole-owner coverage closure.** Preserve
[LDAP facade controls](pkg/ldapclient/read_contracts_test.go), strict
metadata/SID/membership reads, paging-control ownership and
[one owned trusted session](pkg/ldapclient/trusted_session.go).
Canceled/protection/closed-session failures retain their causes and must not
become successful empty results. Remaining coverage debt is R7.

### Phase 10 — Establish and enforce capacity ownership (Q8)

**Measured optimization complete; availability limits remain R8.**
Generation-fenced candidates replaced repeated warm identity scans; retired
router health/aliases are reclaimed. Historical 100K warm-name lookup changed
from about **6.05 s to 0.093 ms**, cold rebuild was **1.247 s**, retained
candidate accounting about **47 MB/domain**. These are historical owner
measurements, not a fresh matched production benchmark.
Continuous-write fixtures validated zero reads at 10K/100K; correct refusal
of unstable reads is not an availability SLO.

## Prioritized current backlog

R1-R10 keep their historical identities. R11-R20 are this review's bounded
findings; do not relabel old completed contracts as newly broken. New source
references use line numbers at the reviewed source, not moving branch claims.

### R17 / P2: Proxy-generation retirement can block reload indefinitely

**Complete: protected platform lifecycle; legacy behavior preserved.**
The review baseline synchronously retired zero-reference proxy generations
because `NewProxy` leaves `linux=false`. Its overlay published generation 2
but reload stayed blocked 100 ms beyond its deadline and returned nil only
after the old closer was released. Persistent regressions reproduced both
reload-gate blocking and last-borrower release blocking on `af8177e`.

The [reconciler](pkg/reconfigure/reconciler.go) now uses its existing tracked
asynchronous disposer for all proxy managers, including `NewLinux`, rather
than only Linux managers. The compatibility `New` manager deliberately retains
its synchronous retirement semantics. Publication/cancellation fences,
borrower references and exactly-once disposal are unchanged.

[Deterministic proxy controls](pkg/reconfigure/proxy_test.go) cover both
zero-reference retirement and last-borrower release. New generations serve while
old destructors remain blocked; two blocked owners reject further preparation
with `ErrCapacity`. Releasing one owner restores capacity. Shutdown returns at
its exact synthetic deadline without forgetting the other owner; a later join
returns both typed cleanup causes, and each generation retires/closes once.
The existing connection-drain control now waits for completed retirement,
not the earlier callback counter increment. Qualification is recorded at R18.

### R15 / P2: Legacy Domain.Close loses child drain errors and retry ownership

**Implemented 2026-11-17 on `7b5ae09` plus this change; legacy composition,
not a new protected-generation shutdown architecture.**
The baseline [Domain](pkg/domain/domain.go) ignored DNS/Kerberos close errors
and cleared their handles although [ListenerDrain](pkg/netutil/listener_drain.go)
deliberately permits a timeout followed by a later rejoin. Persistent private
DNS/Kerberos probes reproduced false success, lost owners and early owned
credential shutdown on legacy, managed UDP and managed TCP paths.

**Ownership correction:**

- Close attempts serialize in the shared `domainState`, including `WithContext`
  views. Admission/cancellation/unsubscription remain one-shot; drain attempts
  remain retryable. Both infrastructure children are attempted outside the
  domain/startup locks. Errors identify the child, preserve typed causes with
  `%w`/`errors.Join`, and retain only failed owners.
- Infrastructure publication uses its existing per-service startup lock.
  Close joins publication already in progress; stopped/canceled ensure waiters
  cannot bind a replacement. Legacy `Start` context behavior is unchanged;
  application bootstrap preserves primary and cleanup error causes rather
  than discarding cleanup errors.
- LDAP removal/replacement registers retirement under the same lock as the
  current-pool change. Candidate removal, topology reconciliation and the last
  borrower retain that registration through physical `ADClient.Close` return.
  Transport close runs outside the domain mutex.
- After fencing/retiring the pool, one configured shutdown budget waits for
  outstanding LDAP borrowers/retirements. Release/completion wakes that wait;
  partial progress does not reset its deadline. Timeout retains
  `context.DeadlineExceeded` and ownership for the next close attempt.
- Owned machine credentials shut down only after infrastructure and LDAP
  dependents drain. Injected credentials remain borrowed. Successful child
  drains are not repeated; a prior timeout does not poison a later clean join.
  The credential owner itself remains available for a repeated shutdown call
  if its existing cache drain returns an error.

**Persistent controls:** [domain close tests](pkg/domain/domain_close_test.go)
cover held private DNS/Kerberos callbacks past 20 ms, both errors and retained
handles, selective retry, callbacks acquiring domain/startup locks, recursion
exclusions through failed/clean drains, shared-view concurrent close, typed
joined and persistent causes, owned/injected credential ordering, canceled
ensure waiters, late publication, held LDAP leases and physically blocked
candidate/topology/last-borrower retirement. Synthetic time proves no early
return at budget-minus-one-nanosecond, exact deadline identity and no budget
reset after partial release.

**Re-evaluation corrections:** the first full targeted race run exposed that
an immediate pending-lease error broke existing cooperative authentication
cancellation. The bounded, notified LDAP drain replaced that shortcut; the
unchanged authentication cancellation regression now passes. An initial
synthetic-time concurrency fixture also exposed that `sync.Mutex` contention
is not durably blocked for `synctest.Wait`; those ordering controls now use
channel handshakes, while exact timer controls retain synthetic time.
Blocking Staticcheck rejected empty test critical sections; callbacks now
inspect actual domain admission state while holding the lock.
Re-evaluation also removed unnecessary startup-context propagation: shared
startup-lock wrappers preserve legacy partial-start behavior, while ensure
waiters retain their original under-lock cancellation check. The in-progress
full gate was stopped for this source correction and restarted afterward;
it is not counted as a completed receipt.

**2026-11-17 qualification, `7b5ae09` plus this change (pre-commit):**
ten random-order race repetitions of the final controls pass, as do
fixed-seed count2 owner/dependent races. The full unchanged offline
`GOPROXY=off make check` passes formatting/tidy, both-module blocking
Staticcheck/golangci, builds, normal tests, vet, fixed seeds
`1789043125467111301` / `1789043125432650147` count2, random count3 races,
public DNS/combined consumers and validated Linux reports. Domain races take
43.450 / 38.884 / 62.205 s against the unchanged 120 s budget; automount
158.202 / 159.541 / 238.020 s against its unchanged 300 s budget.
Windows-selected blocking checks pass in both modules, owner vet and the
domain test-binary/shipped `adbind`/`adctl` cross-builds pass, and all four
complete 23-analyzer reports validate with the inventory above.
The final replacement-free archive gate passes in **140.63 s**, original
300 s package deadline, including all six SDK leaves, source/application
consumption, Linux/Windows builds and existing negative controls.
Canonical planning-link/stable-anchor tests and whitespace checks pass.

**Boundary:** callers retain the domain until `Close` succeeds, release leases,
finish `Start` before close, and do not close from work that close must join.
There is no forced callback termination, automatic cleanup retry or new
whole-domain deadline around background/socket/listener joins. Existing
credential-cache shutdown budgets are unchanged. No native Windows run,
live directory writes, host activation, SDK publication or opsctl change is
claimed by this batch.

### R12 / P2: Software credential acquisition has hidden five-second ceilings

**Complete: software Kerberos credential budgets.**
The [credential cache](ad/internal/credential/cache.go) now applies the scoped
SDK budget to shared acquisition and serialized lease use. Without a scoped
budget both retain the five-second default. The producer inherits cache
generation cancellation, not the initiating caller's deadline or arbitrary
context values. One producer per credential and generation remains the rule:
a larger-profile waiter may retry after a smaller producer's own deadline,
under the waiter's original deadline. Provider rejections do not trigger this
retry. Cache clear still cancels producers; in-progress retained lease work
keeps its existing lifetime, and owner close cancels and drains it.

The [private password KDC exchange test](ad/kerberos/password_test.go)
completes AS preauthentication and an uncached TGS with cancellation-aware
six-second synthetic delays under a 30-second scope. The original owner
fails that AS regression with a deadline error. Cache controls verify waiter
isolation, sequential retry, rejection, generation clear, close/drain, and
the default and earlier caller deadlines. Individual network attempt limits
and native credential backends were not changed. Qualification is offline,
not evidence from a live domain.

SDK normal tests and vet, the serialized race suite, eight focused race
repetitions after the final waiter extraction, and Linux/Windows SDK builds
passed. `make sdk-archive-check` passed on the final source, including all six
replacement-free consumer leaves and the application consumer. Windows was
cross-built, not run natively. The existing SDK lint backlog is separate.

### R14 / P2: Site discovery escapes domain cancellation

**Complete: domain-owned site discovery cancellation.** The
[scanner](pkg/domain/domain_info_scanner.go) passes one DNS lookup budget
through [site SRV discovery](pkg/dcrouter/site_state.go) and
[LDAP site DNS optimization](pkg/ldapclient/ad_client.go). Neither SRV target
queueing nor individual lookups restart the clock. The router and site DNS
cache consume the same resolved SRV answer; the router does not resolve it
again. The LDAP optimizer keeps the existing system resolver policy and uses
its context-aware API. Existing context-free signatures remain available.

The scanner is admitted before shutdown can begin waiting, and close cancels
and joins it. Each publication step checks cancellation before committing;
already committed state is not rolled back. The legacy preference setter still
records local site detection if DNS times out. Shutdown joins cooperative
lookup calls; it cannot force an arbitrary blocked resolver to return.

Offline tests stall twelve targets, verify that only eight start and that
all eight exit before refresh returns, and reject late successful answers
without changing prior site or router state. Additional controls cover shared
deadlines, successful routing publication, LDAP DNS tier publication on a
private pipe, and scanner cancellation and join through `Domain.Close`.

### R18 / P2: Timed-out Windows shutdown releases diagnostics before its owners

**Complete: diagnostic lifetime; duplicate-instance policy unchanged.**
The [generation engine](pkg/windowsservice/generation.go) previously restored
the default binding and closed logging after the first caller's manager/watcher
deadline, even while those owners could still log. Persistent synthetic-time
controls reproduced early restoration, early logger closure and lost late
watcher diagnostics on `af8177e`.

Each caller now bounds only its own wait. The single process-owned finalizer
uses `context.WithoutCancel` to join listeners, manager disposal and the
watcher, then restores the binding and drains logging exactly once. Nil input
is rejected without changing ownership. Pre-cancellation still initiates
shutdown, returns cancellation promptly and permits a later independent join.
Only actual cleanup errors are retained; an earlier waiter's deadline does not
become the final disposal result.

[Generation controls](pkg/windowsservice/generation_test.go) release the
manager and watcher in either order, retain diagnostics between releases,
test concurrent/repeated close, and preserve typed generation/binding errors.
Late owner and watcher records must reach the private file before logging
finishes. A second control runs the actual `watch`/`Manager.Run` callback
through the service lifecycle with a blocked reload source: caller timeout
does not release duplicate-instance protection, and both runtime timeout and
late reload diagnostics reach the owned destination after cancellation.
The generic service runner's conservative failed-drain ownership policy is
unchanged; this does not add in-process restart or release a failed instance.

**2026-11-17 qualification, `af8177e` plus this change (pre-commit):**
focused owner/logging/listener race suites pass fixed shuffle count3;
the new deterministic controls pass random shuffle race count10. Changed
reconfigure/windowsservice test binaries and shipped `adbind`/`adctl` commands
cross-build for Windows/amd64; Windows-selected vet also passes for both changed
owners. The full unchanged offline `make check` passes root/SDK quality,
builds, normal tests, vet, both fixed-seed count2 race matrices and random count3
races, public DNS/combined consumers and validated Linux reports.
Windows-selected blocking Staticcheck/golangci checks pass in both modules, and
all four complete 23-analyzer reports validate (root 18,603 Linux / 14,765
Windows at that receipt; SDK 3,844 / 4,045).
The full replacement-free `make sdk-archive-check` also passes (**148.66 s**),
including all six SDK leaves, source tests, application consumption, Linux/
Windows builds, native private-peer scenarios and existing rejection controls.
Final planning-link/stable-anchor tests and whitespace checks pass.
These are local Linux/private-fixture and Windows
cross-build results, not native SCM, live directory, booted-host or soak
receipts. R15 child-drain ownership was separate open work at that receipt
and is now completed above; R9/F6 external qualification remains open.

### R19 / P2: Wrapped LDAP errors break already-absent SPN deletion

**Complete: classify already-absent LDAP replies through the production wrapper.**
[SPN deletion](pkg/join/spn.go) previously asserted `*ldap.Error` directly,
but the [operation directory](pkg/join/operation.go) joins the LDAP reply with
the context error even when the latter is nil. A locally retained SPN already
absent from AD could not reach verified keytab cleanup.

The delete helper now inspects the typed LDAP result in the error chain. A bare
or wrapped `noSuchAttribute` returns `(false, nil)` unless the chain also
contains cancellation or deadline expiry. Interrupted operations, unrelated
LDAP rejections and transport failures retain their causes. The caller still
requires protected readback of the same computer identity and SPN absence
before publishing a keytab; the LDAP reply alone does not establish either.

[Helper tests](pkg/join/spn_test.go) cover bare, wrapped, interrupted and unrelated
results. A [loopback TLS test](pkg/join/operation_test.go) reproduced the failure
through the real wrapper before the fix. It now verifies one GUID-targeted
delete with no replay, joined cancellation and rejection, protected readback
success only when the SPN is absent, and no active keytab change at the helper
boundary. Normal and shuffled race suites for join and `adctl`, 20 focused race
repetitions, vet, changed-line Linux/Windows lint and Windows/amd64 test
cross-compilation passed. No live directory mutation was performed.

### R13 / P2: SDK endpoint normalization accepts mapped unspecified addresses

**Complete: SDK pinned endpoint validation.** The previous shared validator
checked `IsUnspecified` before `Unmap`, so `::ffff:0.0.0.0` could become a dial
target. A zone also hid an unspecified IPv6 address from `IsUnspecified`.
The offline regression confirmed both forms reached an injected dialer on the
baseline. This was a target-validation defect, not an authentication bypass.

[Endpoint validation](ad/adclient/endpoint.go) now unmaps before classifying
and ignores the zone for the unspecified check without removing it from valid
IPv6 targets. `New`, `Pin`, and borrowed resolver answers share the rule.
[Public tests](ad/adclient/endpoint_test.go) cover native, mapped, and zoned
unspecified and multicast inputs, including mixed answers. Invalid static
targets fail before admission; invalid resolver answers fail after one matched
broker acquisition and release, with no authentication context, dial, or
discovery fallback. Valid mapped IPv4 still deduplicates with native IPv4 and
works through protected LDAP after a resolver failure. Valid link-local
addresses retain order and distinct interface zones. TLS hostname and SPN
selection are unchanged.

Offline qualification passed the SDK normal and shuffled race suites, eight
focused race repetitions, vet, and a Windows/amd64 cross-build.
`make sdk-archive-check` passed with replacement-free SDK and application
consumers. The pinned linter reported no findings on changed AD client lines
for Linux and Windows; this does not clear the existing SDK lint backlog.

### R16 / P2: Compatibility LDAP search ignores its timeout argument

**Complete: per-search timeout for the exported compatibility API.**
The [legacy searcher](pkg/ldap/searcher.go) now uses the shared context-aware
LDAP response reader with the supplied duration; `Search` retains its
30-second default. Nonpositive durations expire without sending a request.
Timeouts and typed LDAP errors remain inspectable, and partial entries are
neither returned nor cached. Successful empty results remain non-nil, and
explicit client-side size enforcement is preserved. The shared reader's
existing five-second default and modern protected-session reads are unchanged.

[Private-pipe tests](pkg/ldap/searcher_test.go) reproduced the missed 10 ms
deadline on baseline and verify the exact 10 ms and 30 s thresholds with
synthetic time. A concurrent search on the same connection completes despite
a late reply to the expired message. The compatibility API borrows its
connection: it drains local response handling without closing the socket,
changing socket timeouts, or guaranteeing interruption of blocked writes.

### R11 / P2: Diagnostic commands can ignore cancellation and report false success

**Confirmed source trace plus offline cancellation and error-chain controls.**
The prior [DNS live diagnostic](cmd/dnsdiag/live.go) used detached stage
timers and query contexts, ignored validation and lookup errors, and could
report success before the domain DC stage. The lifecycle receipt below closes
those findings and removes the implicit public bootstrap servers with operator
approval. SDK and daemon DNS routing are unchanged.

[Kerberos diagnostic](cmd/krbdiag/main.go) now passes Cobra's command context
into both handlers and rejects pre-canceled/expired admission before loading
configuration, as qualified below. All three KDC SRV lookup sites and LDAP-server
discovery now propagate that context through an operation-owned Go resolver.
Protected LDAP connect/StartTLS/LDAPS setup now receives the same context and
preserves caller cancellation/custom causes alongside known transport failures.
LDAP bind socket I/O now aborts on cancellation through a stopped/joined physical
socket owner, and service-ticket boundaries and SPN attempts observe cancellation.
Both handlers' Login calls and every diagnostic TGS acquisition now have pre/post
cancellation guards. Both final Kerberos reports are now checked stderr writes
after operation cleanup; write failures return a nonzero command status.
Both handlers' diagnostic progress and injected Kerberos client logs now use
the same cancelable Linux anonymous-pipe output path.
The `krbdiag` process now converts OS interrupts (and Unix `SIGTERM`) into
command cancellation. Active Kerberos UDP/TCP exchanges now abort and drain
with their ticket call. Local Kerberos and GSSAPI stages now cooperate at
call boundaries and finish synchronously; executing calls are not preempted.
Missing-configuration
`os.ErrNotExist`/typed filesystem causes are already preserved by the
[config loader](pkg/config/config.go) and diagnostic load boundary; the original
cause-loss finding is historical, not remaining debt.

**Fix/exit:** command/signal context through all stages, cancellation before
input, cancelable timers and joined workers, returned stage/query failures,
truthful final status and preserved typed causes. Use private resolvers/peers
and failed-output controls; prove no lookup after pre-cancel, no post-return
worker activity, and nonzero command status for actual diagnostic failure.
No live directory run is required or authorized.

#### Kerberos diagnostic pre-cancellation admission

**Source:** `cd652ef` plus the preceding uncommitted diagnostic follow-ups.
After explicit approval, the command tree moved into a private
constructor, with seven help/argument/error controls.
Complete diagnostic normal/race tests and vet passed for that structural step
before adding cancellation behavior. Command registration, local flags and
defaults, argument validation, usage/error silencing and main's exit behavior
remain unchanged.

Both handlers now receive `cmd.Context()` and enter a shared admission/config
load boundary. Already-canceled or expired contexts return before the loading
log or configuration access. The error preserves `context.Canceled` or
`context.DeadlineExceeded` together with the original custom cause, including
typed provenance; causes already wrapping the sentinel are not duplicated.
Live contexts retain the existing loader, log/error text, full-versus-partial
validation distinction and subsequent command behavior.

Twenty cancellation controls exercise both handlers directly and through fresh
Cobra commands under ordinary cancellation, typed custom cancellation,
sentinel-wrapping cancellation, expired deadline and custom deadline cause.
They check rejection before missing-configuration errors, exact error prefix,
single sentinel text, no configuration pathname in admission errors and
original typed cause identity. A canceled-handler probe first reproduced
configuration access before the fix. Existing ten configuration failure
controls remain green with live contexts. One successful load fixture uses an
explicit private scratch keytab pathname/principal, avoiding dependence on
host join-identity metadata; it creates no credential file or runtime session.

The first guard placement raised TGS complexity to 16. Grouping admission
with the already-duplicated configuration-loading sequence removed that new
finding without weakening the configured maximum 15. Final full-profile
receipts `lint-reports/r11-admission-after-{linux,windows}.{json,txt}` compare
identically with `r4-ldap-phase-after`: **244 Linux / 181 Windows**, zero
diagnostic-owner occurrences, no new identities and all **40 enabled entries**
unchanged. This remains a selected inventory, not a green whole-product gate.

**Qualification:** complete diagnostic/configuration/logging normal tests,
twenty shuffled complete diagnostic race iterations, diagnostic vet, semantic
diagnostics, Linux/Windows command builds, Windows diagnostic test
cross-compilation, planning links/anchors and whitespace checks pass. Both
admission and configuration-load helpers have **100% statement coverage** in
the focused cancellation/configuration controls (10.9% of the command in that
run). Scratch executables were removed.

**Explicitly partial R11:** no signal interception, goroutine, in-flight
DNS/KDC/LDAP cancellation or joined network drain is added. Main retains its
existing OS signal behavior; this step consumes contexts supplied to the
command/handler, not a new signal-derived context. Cancellation racing after
the admission check can still proceed into configuration and later work.
DNS diagnostic cancellation, truthful output-failure handling and successful
authenticated integration remain open. No live DNS/AD/KDC or native Windows
execution is claimed. All pending edits remain uncommitted/unpushed.

#### Kerberos diagnostic KDC SRV cancellation and socket ownership

**Source:** `cd652ef` plus the preceding uncommitted diagnostic follow-ups.
After explicit approval, KDC discovery now receives the
handler context at the legacy, joined-realm and cross-realm lookup sites.
Shared cancellation-cause extraction was qualified before changing discovery.
Pre-canceled/expired discovery performs zero lookup calls; after dispatch,
the lookup must finish before classification. Cancellation observed at that
boundary wins over records, but known resolver errors and original typed custom
causes remain in the returned chain. Existing non-canceled selection, query,
endpoint formatting and injected resolver-error text controls remain green.

The initial context-aware default-resolver substitution failed the real stalled
UDP test's five-second cancellation bound. A separately approved policy change
now uses an **operation-owned Go resolver**, with DNS servers selected from
system configuration rather than a new server list. Native OS resolver
selection and a customized global default resolver are not used by this KDC
path. No new default operation timeout is imposed. Go resolver DNS retries and
transport fallback remain standard resolver behavior, not wrapper-level replay.

Each operation owns sockets returned by its context-aware dialer. Cancellation
atomically takes the registered sockets and closes them outside the registry
lock. A socket completing its dial after cancellation is closed rather than
admitted. The operation stops or joins its cancellation callback, drains
remaining sockets and retains close failures before discovery classifies the
result. Native connection types are returned unchanged, preserving UDP packet
versus TCP stream handling. Expected `net.ErrClosed` shutdown results are benign;
other close errors retain their typed causes. The existing generic
`netutil.CloseOnCancel` does not expose callback close errors, so this bounded
owner keeps its own joined error result rather than weakening that contract.

Fourteen new [controls](cmd/krbdiag/main_test.go) cover six injected cancellation
cases, a stalled private UDP resolver, one successful private UDP SRV reply and
six socket-close cases. They assert zero pre-cancel dispatch, exactly one
logical lookup after admission, unchanged caller context/query, callback
completion, no endpoint after canceled replies, resolver/custom cause identity,
typed close failures and one close per socket in the close-helper controls.
The real stalled query must complete within **five seconds after cancellation**;
its completion timestamp is checked, and both test workers are joined.
The success case checks canonical query, target, port, priority and weight.
Logical lookup counts are not physical DNS packet counts, and the close-helper
counts are not a claim that the standard resolver never closes the same socket.

**Qualification:** complete diagnostic/configuration/logging normal tests,
twenty shuffled complete diagnostic race iterations, diagnostic vet, semantic
diagnostics, Linux/Windows command builds, Windows diagnostic test
cross-compilation, planning links/anchors and whitespace checks pass.
Full-profile receipts `lint-reports/r11-kdc-after-{linux,windows}.{json,txt}`
are unchanged from `r11-admission-after`: **244 Linux / 181 Windows**, zero
diagnostic-owner occurrences, no new identities and all **40 enabled entries**
unchanged. These are selected receipts, not a green whole-product gate.

Focused controls cover KDC selection, shared cancellation causes and the socket
close helper at **100% statement coverage**, and the owned resolver/dial boundary
at **94.4%** (25.9% of the command in that run). The system-server forwarding
wrappers are deliberately unexecuted (0%). Late-dial cancellation registration
and dial-failure branches are not forced by these controls; TCP fallback,
native Windows behavior and real system DNS server selection are not
integration-qualified. No external DNS, live AD/KDC service or authenticated
session was contacted; scratch executables were removed.

**Still partial R11:** LDAP-server discovery was open at this receipt and is
covered by the next follow-up. Kerberos ticket transport, protected LDAP bind
cancellation, signal-context wiring and output-failure handling remain open.
No SDK API, dependency manifest, lint policy or unrelated daemon source changed.
All pending edits remain uncommitted/unpushed.

#### Kerberos diagnostic LDAP-server discovery cancellation

**Source:** `cd652ef` plus the preceding uncommitted diagnostic follow-ups.
After explicit approval, LDAP-server discovery now uses
the same operation-owned Go resolver and handler context as KDC discovery.
The KDC pre/post-lookup checks and wrapping first moved into a private shared
SRV boundary; complete diagnostic normal/race tests and vet passed before
changing LDAP discovery policy. Native/global-default resolver selection is
now bypassed on this LDAP discovery path too, using system DNS settings and
the already-qualified socket cancellation/drain owner.

Ordinary resolver failures and empty results retain the existing domain
fallback, including first-record/port selection and the legacy `ldap://`
scheme when `UseTLS` selects port 636. **Observed caller cancellation and
owned socket-close failures now return errors rather than fallback.** A private
cancellation marker distinguishes caller cancellation from an ordinary resolver
error merely wrapping a context sentinel. Close failures carry a private
classification sentinel while retaining their displayed context and typed
original cause. The private `discoverDC` error result is therefore meaningful
again, unlike the always-nil historical signature removed in the R4 batch.
The LDAP phase receives and forwards context and propagates discovery errors
before TLS preparation, credential attempts or dial.

A regression first demonstrated the old failure mode: zero lookup calls for
pre-canceled discovery still produced a success-shaped domain fallback.
The fix retains empty output, cancellation/deadline/custom causes, known DNS
rejections and close failures, after synchronous lookup completion. No
wrapper-level retry, alternate endpoint selection or new default timeout is
added. Pinned URL behavior is unchanged; context is used only if this phase
needs server discovery, not yet for its protected dial/bind.

Twenty-one additional controls comprise fifteen
additional shared-cancellation cases (seven KDC cases plus fourteen LDAP cases,
against six prior KDC cases), four LDAP failure-classification cases and two
actual LDAP-phase cancellation cases. Both TLS flag values are covered.
Assertions include exact context/query and zero/one logical calls, no endpoint
on cancellation even with records, preserved resolver/custom/close causes,
ordinary independently canceled-resolver fallback and phase error propagation
without a Kerberos client. The original twenty-six LDAP routing/record-ownership
controls remain green, including non-caller DNS timeout fallback. TLS flags here
exercise port selection, not TLS handshakes or authenticated LDAP sessions.

**Qualification:** complete diagnostic/configuration/logging normal tests,
twenty shuffled complete diagnostic race iterations, diagnostic vet, semantic
diagnostics, Linux/Windows command builds, Windows diagnostic test
cross-compilation, planning links/anchors and whitespace checks pass. The
shared SRV boundary, cancellation unwrapping, KDC/LDAP selection and socket-close
helpers have **100% statement coverage** in focused controls (25.4% of the
command in that run). The forwarding `discoverDC` statement is covered by
pre-cancel phase tests; this is not system-server routing qualification.
The existing stalled/successful loopback UDP resolver controls are rerun.

Full-profile receipts
`lint-reports/r11-ldap-discovery-after-{linux,windows}.{json,txt}` compare
identically with `r11-kdc-after`: **244 Linux / 181 Windows**, zero diagnostic
occurrences, no new identities and all **40 enabled entries** unchanged.
This is selected-owner qualification, not a green whole-product gate.
Scratch executables were removed; no external DNS or live AD/KDC service
was contacted and no native Windows execution is claimed.

**Remaining at this receipt:** Kerberos ticket transport, protected LDAP dial/bind cancellation,
signal-context wiring and output-failure handling. System DNS routing,
TCP fallback, late-dial ownership branches and successful authenticated
integration retain the preceding receipt's qualification limits. No SDK API,
dependency manifest, lint policy or unrelated daemon source changed.
All pending edits remain uncommitted/unpushed.

#### Kerberos diagnostic protected LDAP dial cancellation

**Complete for connection/protection setup only; R11 remains partial.**
The approved diagnostic-only follow-up replaces the background context at the
protected dial with the handler context. A private `dialDiagnosticLDAP` boundary
rejects an already canceled/expired caller before invoking the transport and
preserves the original `failed to connect to protected LDAP` prefix. In-flight
failures retain the transport error together with the caller's context sentinel
and custom cause. Successful verified connections still transfer to the existing
LDAP phase and its checked close owner.

The existing shared transport continues to own the socket, two-second setup
budget and cancellation callback/drain. No resolver, transport, SDK API or
published tag changes were needed. Passing a context into this dial does not
make subsequent service-ticket acquisition or GSSAPI bind cancelable.

**Nine offline controls:** pre-canceled/pre-expired zero-dial admission; connect
cancellation/deadline with exact one-dial counts and a simultaneous typed
transport failure; ordinary typed connection rejection without false caller
cancellation; a pinned-endpoint phase canceled before ticket/bind work; stalled
StartTLS and LDAPS setup with a private pipe peer; and successful certificate-
verified LDAPS setup/close. Synthetic time proves stalled setup returns without
waiting for the transport's two-second deadline. Every fixture worker is joined;
the success fixture uses an ephemeral self-signed certificate trusted only by
its own client. No authentication or application LDAP request is sent.

**Qualification:** complete diagnostic/transport/configuration/logging normal
tests, twenty shuffled complete diagnostic race iterations, diagnostic vet and
semantic diagnostics, Linux/Windows command builds, Windows diagnostic test
cross-compilation, planning links/anchors and whitespace checks pass. The new
dial boundary has **100% statement coverage** in focused controls (6.9% of the
command in that narrow run). Initial controls were corrected to join the
synthetic deadline callback and generate certificate validity inside the
synthetic clock; no production timeout was lengthened. Nil-safe fixture checks
and local naming corrections resolve the new analyzer findings without
suppressions or unrelated source changes.

Full-profile receipts
`lint-reports/r11-ldap-dial-after-{linux,windows}.{json,txt}` compare identically
with `r11-ldap-discovery-after`: **244 Linux / 181 Windows**, zero diagnostic
occurrences and all **40 enabled entries** unchanged. These are selected-owner
inventories, not a green whole-product blocking gate. Scratch executables were
removed; no external DNS or live AD/KDC service was contacted, and Windows is
cross-build/test-compilation qualification rather than native execution.

**Remaining at this receipt:** Kerberos ticket transport, GSSAPI bind cancellation, signal-context
wiring and output-failure handling. Cancellation after dial handoff is not
claimed to interrupt bind; signal interception remains intentionally unwired.
The preceding discovery receipt's system DNS/TCP/late-dial and authenticated
integration limitations remain. All pending edits remain uncommitted/unpushed;
no dependency manifest, lint policy or unrelated daemon source changed.

#### Kerberos diagnostic LDAP bind socket cancellation and ticket boundaries

**Complete for the approved LDAP bind I/O/boundary batch; R11 remains partial.**
The diagnostic retains the physical socket from protected dial through the bind
phase. Its operation-owned cancellation callback closes that socket before
ordinary LDAP cleanup: the resolved LDAP client's `Close` can otherwise wait
behind a blocked bind write before reaching the network connection. The owner
stops or joins the callback before LDAP cleanup and outcome classification,
preserving operation, physical-abort and LDAP-close errors together with caller
cancellation/custom causes. Each owner action runs once; LDAP cleanup may itself
close the already-aborted underlying socket, whose errors remain visible.
No callback can continue closing resources after the session returns.

The shared SPN selector now observes context before and after each attempt,
returns no selected SPN after observed cancellation, retains preceding quoted
per-candidate failures, and never starts another candidate after observing
cancellation. Live-context order, duplicate candidates, first-success selection
and failure prefixes remain unchanged. Both legacy service-ticket sites use a
typed pre/post boundary: pre-canceled calls do not enter acquisition, and
cancellation during acquisition preserves any simultaneous ticket error and
prevents subsequent bind work. The bind-phase final `OK` message now follows
joined ownership cleanup, so cancellation or close failure cannot produce it.

**Thirty-one additional offline controls:** seven canceled SPN selection cases;
seven service-ticket admission/return cases; nine session result/close/abort
cases; a blocked-abort join control; a pending-ticket ownership control; and six
actual LDAP-client stalled-read/stalled-write/deadline cases. Three wire controls
run beneath certificate-verified TLS and three use a bare private pipe to isolate
the LDAP client's own behavior. They use a synthetic GSSAPI client and
noncredential tokens, assert one attempted candidate/init/context-deletion and
synthetic completion at cancellation or the one-second caller deadline rather
than the existing two-second LDAP timeout, and join fixture workers.
The existing verified TLS fixture also checks the returned physical socket's
identity. No live credentials or authenticated-directory behavior is claimed.

The pending-ticket control proves an important limit: cancellation promptly
aborts the owned LDAP socket, but a synchronous in-flight ticket acquisition must
return before the diagnostic finishes. No ticket worker is detached, and no bind
or second candidate starts afterward. These guards are not Kerberos transport
cancellation; `Login`, the separate TGS handler's ticket path, and local GSSAPI
computation remained outside this batch's cancellation qualification. The next
receipt covers Login/TGS stage boundaries, not in-flight transport cancellation.

**Qualification:** structural seams passed diagnostic normal/race/vet and semantic
checks before the behavior change; the new SPN/ticket controls then reproduced
the canceled-attempt/false-success failures. Final complete diagnostic,
transport, configuration and logging normal tests, twenty shuffled complete
diagnostic race iterations, diagnostic vet/semantic checks, Linux/Windows command
builds, Windows diagnostic test cross-compilation, planning links/anchors and
whitespace checks pass. The session owner, typed ticket boundary, SPN selector and
protected dial helper each have **100% statement coverage** in focused controls
(12.7% of the command in that narrow run). The required service-ticket/GSSAPI
integration with a real Kerberos client is still not exercised.

Full-profile receipts
`lint-reports/r11-ldap-bind-after-{linux,windows}.{json,txt}` compare identically
with `r11-ldap-dial-after`: **244 Linux / 181 Windows**, zero diagnostic
occurrences and all **40 enabled entries** unchanged. A redundant conditional
inside the extracted phase callback and test-local declaration/condition style
were corrected without changing analyzer policy. These are selected-owner
inventories, not a green whole-product blocking gate.

**Remaining at this checkpoint:** operation-owned Kerberos ticket transport,
local GSSAPI computation boundaries, signal-context wiring and output-failure
handling. Later batches below close the ticket transport, signal and
output items for `krbdiag`.
The preceding DNS/system-routing/TCP/late-dial and authenticated-integration
limits remain. Scratch executables were removed; no external DNS or live AD/KDC
service was contacted, no native Windows execution is claimed, and no SDK API,
tag, dependency manifest, lint policy or unrelated daemon source changed.
All pending edits remain uncommitted/unpushed.

#### Kerberos diagnostic Login and TGS cancellation boundaries

**Complete for the approved synchronous stage-boundary batch; R11 remains
partial.** Both legacy and TGS handlers now use a shared `diagnosticLogin`
pre/post guard. Already canceled/expired callers make no Login call; cancellation
during Login is returned with any known typed Login failure rather than
advancing to ticket work. The TGS handler's cross-realm TGT and final service-
ticket acquisitions now use the same typed boundary already qualified at the
two legacy sites. All four diagnostic service-ticket acquisition sites therefore
observe cancellation before entry and after synchronous return.

A private reporting gate rejects observed cancellation before the final
TGS-REP/success report and rechecks context after reporting. Live-context report
text/order, error prefixes, realm/SPN selection, ticket/cache handling and native
Kerberos UDP/TCP routing remain unchanged. Extracting this gate keeps the added
check from reopening the TGS handler's complexity finding; no analyzer threshold
or suppression was changed.

**Twelve additional offline controls:** seven Login admission/return cases,
including custom cancellation causes, expired deadlines, simultaneous typed
transport failure and live success/rejection; one blocked Login control proving
the synchronous call is joined before returning and no ticket stage starts;
and four final-report cases proving zero report calls after pre-cancel/expiry,
one live call, and a cancellation error when cancellation occurs during reporting.
The existing seven typed service-ticket controls and complete diagnostic controls
remain green. The new helpers have **100% statement coverage** in focused
controls (4.6% of the command in that narrow run); this is boundary qualification,
not authenticated execution of either complete handler.

**Qualification:** diagnostic/transport/configuration/logging normal tests,
twenty shuffled complete diagnostic race iterations, diagnostic vet and semantic
diagnostics, Linux/Windows command builds, Windows diagnostic test
cross-compilation, planning links/anchors and whitespace checks pass.
Full-profile receipts
`lint-reports/r11-login-tgs-after-{linux,windows}.{json,txt}` compare identically
with `r11-ldap-bind-after`: **244 Linux / 181 Windows**, zero diagnostic
occurrences and all **40 enabled entries** unchanged. These selected inventories
do not replace or turn green the broader blocking gate.

**At this checkpoint:** an in-flight Login or service-ticket call
must return before its post-check; no worker is detached and no KDC routing,
HTTP-adapter policy, transport timeout or SDK interface was changed. A report
already in progress cannot be retracted or interrupted by these guards, standard
logger write errors are not yet returned, and the final TGS report still precedes
temporary-configuration cleanup. Operation-owned ticket transport, local GSSAPI
computation boundaries, signal wiring and output/final-status handling remain
separate work. Existing DNS/system-routing/TCP/late-dial and authenticated-session
qualification limits remain. Scratch executables were removed; no external DNS
or live AD/KDC service was contacted, no native Windows execution is claimed, and
no SDK API/tag, dependency manifest, lint policy or unrelated daemon source
changed. All pending edits remain uncommitted/unpushed.

#### Kerberos diagnostic final output and exit status

**Complete for final `krbdiag` reports; R11 remains partial.** Both
`legacy-discovery` and `tgs` return their report to the command only after
the operation and its deferred cleanup complete. The command keeps the
existing timestamped report text, field order and stderr routing. It
attempts one report write and returns typed write errors and short writes
as command failures. Cancellation before reporting suppresses the write;
cancellation observed during it is returned alongside any write failure.
An operation or cleanup error prevents the final report. There is no replay
or stdout fallback, and a partial write cannot be retracted.

The old report gate returned nil with a failing writer. Offline controls
now exercise both Cobra paths and their exit-code mapping, including short
writes, unavailable stderr, and cleanup failures. They also verify report
format and that cancellation and typed write failures remain inspectable.
Normal tests, 20 shuffled race runs, vet, Linux/Windows changed-line lint,
and Linux/Windows builds with Windows test cross-compilation passed. The
unfiltered lint profile still flags the existing root-module SDK replacement.
Progress logs remain best-effort. Blocked writes are not interrupted, and
DNS diagnostics and in-flight Kerberos/GSSAPI cancellation were not changed.
Signal handling was added in the subsequent batch below. No live AD or KDC
was contacted.

#### Kerberos diagnostic OS signal handling

**Complete for the `krbdiag` entrypoint; R11 remains partial.** Ctrl+C
(`SIGINT` on Unix) and Unix `SIGTERM` now cancel the Cobra context for both
diagnostic subcommands. The process stops intercepting signals before the
command observes cancellation. After that point, another signal follows the
prior OS disposition and can terminate an unresponsive command if that
disposition is the default. Signals sent in quick succession before
restoration can be coalesced. Normal command return also unregisters the
signal handlers and joins the watcher before process exit.

Native subprocess tests reproduced immediate termination on the baseline.
They now prove graceful exit with status 1 and no final success report for
both commands, termination by a second signal during a simulated cleanup
stall, and restored signal handling after an ordinary return. Windows
compiled with Ctrl+C handling but was not run natively. Normal diagnostic and
LDAP transport tests, 20 shuffled diagnostic race runs, vet, Linux/Windows
changed-line lint and command builds, and Windows test cross-compilation
passed. The signal batch alone does not interrupt ticket I/O, local GSSAPI
work, or blocked output; a forced termination can skip cleanup. Ticket I/O
was addressed in the subsequent batch below. DNS diagnostic signal wiring
remains open. No live AD or KDC was contacted.

#### Kerberos diagnostic in-flight ticket transport cancellation

**Complete for both `krbdiag` subcommands; R11 remains partial.** Both Login
paths and all four service-ticket call sites use a synchronous, operation-owned
[KDC transport](cmd/krbdiag/kdc.go). The pinned library's KKDCP hook transports
an envelope in process only: no HTTP endpoint is contacted. The client's
exchange realm selects the already-discovered native KDC, including when
the request's service realm differs. The adapter retains the inclusive UDP
threshold, TCP-only setting, conditional fallback and five-second dial and
socket limits. An earlier caller deadline takes precedence. The enveloped
TCP reply must also fit the pinned client's 16 MiB proxy-message limit.

Cancellation closes the active UDP or TCP socket and joins the close callback
before the ticket call returns. It prevents fallback or another wire attempt
after cancellation is observed. Caller and socket errors remain inspectable
even where the dependency flattens errors, and received Kerberos errors still
reach the dependency's preauthentication and referral handling. The
dependency's internal renewal timer is unchanged; the relay admits no KDC
socket attempts outside an active ticket call. Hostname resolution retains
the system dialer's behavior, including platform resolver cancellation limits.

Loopback controls distinguish the native baseline's blocked read from prompt
UDP/TCP cancellation, verify TCP peer EOF and no additional requests, and
exercise the AS preauthentication round, encrypted AS/TGS replies, a stalled
uncached TGS, the ticket cache, typed rejection, both fallback directions,
and exchange-realm routing. Normal diagnostic and adjacent tests, 20 shuffled
diagnostic race runs, vet, Linux/Windows changed-line lint and command builds,
and Windows test cross-compilation passed. No live AD or KDC was contacted.
Local Kerberos/GSSAPI computation and blocked report writes remain outside
this batch. DNS diagnostic lifecycle was handled in the following batch.

#### DNS diagnostic lifecycle

**Complete for `dnsdiag live-test`; R11 remains partial.** The command owns
ordered stages and cancelable waits instead of estimating when detached work
will finish. Every lookup inherits the command context and retains its
500 ms limit. The final resolver waiter joins the exchange worker, and the
command does not report success until every enabled stage and output write
succeeds. Input validation precedes network work. The bootstrap policy uses
system DNS or an explicit `--bootstrap-dns` override, never an implicit public
resolver. The diagnostic checks the existing single-tier policy and site
metadata without changing production routing.

Offline controls exercise inverted delays, cancellation during a wait,
lookup and output failures, missing bootstrap targets, exact loopback wire
routes and probe counts, and Unix signal-driven TCP drain after a truncated
UDP reply. Both diagnostic commands share the previously qualified signal
owner. Repeated race qualification exposed a test-only Kerberos paired-port
collision; both paired fixtures now use the repository's reservation helper.
The diagnostic, DNS and configuration tests, 20 shuffled race runs of both
diagnostic commands, vet, Linux/Windows changed-line lint and command builds,
and Windows test cross-compilation passed. See [DNSDIAG.md](DNSDIAG.md) for
target policy and usage. No external DNS or live AD was contacted. Native
Windows signal behavior, preemption of blocked output or local configuration
reads, and local Kerberos/GSSAPI computation are not covered by this batch.

#### Kerberos diagnostic local cancellation boundaries

**Complete for the synchronous `krbdiag` Kerberos/GSSAPI stages; R11 remains
partial.** Both handlers check cancellation around Kerberos setup, including
keytab loading, generated config parsing, and client construction. An acquired
client is destroyed even if it cannot be handed off. Canceled ticket calls
withhold ticket/key results without modifying dependency-owned buffers; local
expiry reads preserve the successful `unknown` display fallback.

The diagnostic's go-ldap adapter checks each initial and continuation GSSAPI
callback and SASL negotiation before and after the synchronous call. It does
not hand a canceled callback's token to LDAP. Cleanup runs once per bind and
is joined before return, even if canceled; cleanup, operation, and
cancellation causes remain discoverable, and cleanup failure blocks another
SPN attempt. The earlier socket owner still drains network I/O; no worker is
detached and no SDK, daemon, or dependency implementation is changed.

Offline controls assert exact callback and bind packet counts for pre-cancel,
initial, continuation, SASL, cleanup, and a complete handshake. The synthetic
peer stays connected while local cancellation is tested, so socket abort cannot
hide a stray token. Existing verified-TLS socket cancellation cases also
exercise the adapter. Normal and race tests for the diagnostics and adjacent
Kerberos, LDAP transport, and config packages, 20 shuffled `krbdiag` race
runs, vet, Linux/Windows changed-line lint and command builds, and Windows
`krbdiag` test cross-compilation passed. No live AD or KDC was contacted.

Cancellation does not interrupt an already-running library call, local file
operation, metadata read, or cleanup. Already-blocked report writes and
native Windows signal behavior were not qualified by this batch.

#### Diagnostic final output on Linux pipes

**Complete for final reports on Linux anonymous byte-stream pipes.** The
`krbdiag` final stderr reports and the `dnsdiag live-test` final stdout report
use a shared writer. It reopens a verified pipe through `/proc/self/fd` as a
private nonblocking handle, without changing flags or closing the inherited
stream. Cancellation closes only the private handle and waits for the write
and close to finish before returning. It exits nonzero, does not replay the
report, and does not print the cancellation error back to stderr, which may
be the same pipe. A partial report can already have reached the reader.
Failure to reopen a recognized pipe is an output error, not a fallback to an
uninterruptible write.

Offline controls use subprocesses with blocking stdout and stderr aliased to
one pipe and send SIGTERM once report bytes have arrived. They require exit
status 1 before draining, verify unchanged inherited flags and no replay or
secondary error text, and exercise a full pipe with a deadline and EOF to
check private handle cleanup. A synthetic DNS lifecycle fills its output
pipe at the final report boundary and preserves exactly the earlier output.
Normal tests, 20 shuffled race runs of both diagnostics and the shared
writer, 100 shuffled race runs of the writer alone, and vet passed.
Linux/Windows changed-line lint and command builds passed, and Windows test
binaries cross-compiled. No live directory service was contacted.

At this checkpoint, DNS stage output, progress logs,
regular files, terminals, named FIFOs, arbitrary writers, and non-Linux
platforms do not get in-flight output cancellation from this change. Local
library calls also remain cooperative rather than preemptible, and native
Windows signal behavior has not been qualified.

#### DNS diagnostic stage output on Linux pipes

**Complete for `dnsdiag live-test` output on Linux anonymous byte-stream
pipes.** Stage headings and formatted DNS answers now share the checked,
cancelable writer used by the final report. A failed heading prevents its
lookup; a failed answer prevents later stages and the final success report.
The DNS query timeout is unchanged and does not govern output. A canceled
output error is not printed back to stderr, which may alias stdout. No
change was made to Kerberos progress logging or other sink types.

Full-pipe controls cover bootstrap and domain headings, a bootstrap answer,
and final success output. They assert lookup counts, typed cancellation
causes, exact output through EOF, and no retry. Before the fix, the three
stage-write controls had to wait for the fixture's independent writer
deadline; the existing final-report control already passed. See
[DNSDIAG.md](DNSDIAG.md) for user-facing behavior and limits.
Normal tests, 20 shuffled race runs, and vet passed for both diagnostic
commands and the shared output writer. Linux/Windows changed-line lint,
command builds, and Windows test cross-compilation passed. No live DNS or
directory service was used for this phase.

#### Kerberos diagnostic progress output on Linux pipes

**Complete for diagnostic-owned `krbdiag` progress.** Both handlers route
progress and the injected Kerberos client logger through one command-owned
stderr writer. It preserves the message order on synchronous paths and the
client's prefix and timestamps. The first failed write stops later operation
admission, including alternate SPN attempts. Client callbacks cannot return
logger errors, so the owner records the failure and merges it with the
operation and cleanup errors before the command can report success. Client
destruction remains synchronous. The owner joins admitted output and prevents
late renewal callbacks from reaching the sink; it does not change the pinned
client's renewal lifecycle.

Before the fix, Linux subprocesses with an undrained inherited pipe stalled
until an independent watchdog killed them in both real CLI entry paths and
in a callback through the pinned Kerberos client's logger. Those cases now
exit with status 1 before the pipe is drained, preserve inherited descriptor
flags, and leave only a partial progress line, without replay or a secondary
write to aliased stderr. Offline controls also cover direct write failures,
callback short writes, cancellation causes, SPN admission, cleanup-only
failure, and healthy output order.

Only Linux anonymous byte-stream pipes support in-flight write cancellation.
Other sinks remain synchronous. Shared application logging (including
optional LDAP trust warnings) retains its existing path.
Offline qualification passed normal tests, 20 shuffled race runs, and vet
for the diagnostic packages; Linux and Windows changed-line lint and command
builds passed, and the Windows tests cross-compiled. No live DNS, KDC, or
directory service was used.

#### Ordinary diagnostic error output on Linux pipes

**Complete for the `krbdiag` and `dnsdiag` command error printers.** Both
commands reuse the private pipe writer for ordinary stderr errors. A signal
interrupts an active print; if cancellation has already occurred, the printer
makes a single nonblocking attempt so a writable pipe can still receive the
signal message. A full pipe does not delay exit, and a partial message is not
retried. The original descriptor and exit status 1 are preserved. Canceled
report/progress failures still suppress a secondary write, even if stderr
aliases stdout. Other sinks, Cobra help/usage, and shared logs are unchanged.

The active-write and already-canceled full-pipe regressions reproduced on
the baseline. Offline controls check exit before drain, unchanged descriptor
flags, exact available output, no replay, and EOF after closing the original
writer. Existing command tests still check the signal text on a writable
stderr and the cleanup required before exiting. Both built Linux commands
also passed an offline blocked-stderr smoke test using only invalid flags.
Focused normal tests, 20 shuffled race runs, vet, Linux/Windows changed-line
lint, both platform builds, and Windows test cross-compilation passed.

### Configuration formatting and exported-contract closure: 50-occurrence target

**Complete: 54 net Linux-baseline lint occurrences closed, with no Windows
regressions.** The explicitly approved counting rule uses the preceding
`r11-login-tgs-after` selected inventory as its frozen baseline, not a sum of
Linux and Windows reports. Changes are confined to behavior-preserving
configuration formatting and exported-contract documentation; the existing
uncommitted diagnostic work is retained.

| Selected inventory | Baseline | After | Net reduction |
|---|---:|---:|---:|
| Linux | 244 | **190** | **54** |
| Windows | 181 | **136** | **45** |

The Linux reduction consists of **21 gofumpt**, **3 GCI** and **30 revive exported-
contract** occurrences. Windows independently removes **11 gofumpt**, **4 GCI**
and the same **30 revive** occurrences; these are not added to the Linux total.
Twenty-seven documented contracts cover the shared profile/listener/proxy/logging
owner in [windows.go](pkg/config/windows.go), including nil/default semantics,
copied effective-policy slices, separate host/risk checks and principal-selection
provenance. Three document the reserved legacy endpoint/profile and explicit-
endpoint cap in [identity_queries.go](pkg/config/identity_queries.go). This avoids
claiming missing-comment closures merely because the formatter grouped their
previously separate declarations.

The existing configured formatters were applied only to `pkg/config`, changing
24 configuration source/test files in total. No executable logic, public names,
field tags, defaults, error text, authentication/routing policy or dependency
manifest was intentionally changed. A temporary standard-library AST fingerprint
check compared all **55 configuration Go files** with the clean configuration
baseline. All fingerprints match after ignoring comments/source positions,
sorting imports, normalizing equivalent literal spellings, and flattening
equivalent explicit-value declaration groups while preserving iota/implicit
constant groups. The first strict comparison exposed only the formatter's
constant/variable grouping in the query owner; that specific diff was inspected
before the safe normalization was applied.

**Qualification:** complete configuration/diagnostic normal tests, three shuffled
complete configuration/diagnostic race iterations, both owners' vet checks,
Linux-selected semantic checks and Windows-only formatted-test semantic checks,
Linux and Windows builds of all production `./cmd/... ./pkg/...` packages,
Windows configuration-test cross-compilation, planning links/anchors and
whitespace checks pass. Semantic checks retain two pre-existing modernization
suggestions in the unchanged Linux join-identity fixture; no new semantic errors
were reported.

Full-profile receipts
`lint-reports/fifty-config-after-{linux,windows}.{json,txt}` preserve every
remaining selected diagnostic identity, with duplicate counts retained and only
source-location references normalized (`file.go:line:column` and shadow-report
`at line N`). Both platforms have **zero new selected identities**, zero
diagnostic-command occurrences and unchanged **40 enabled entries**. No lint
policy, exclusion, suppression or baseline file was weakened.

**Explicit broader-build limit:** `go build ./...` still stops at the tracked,
unchanged standalone [test_wbinfo_server.go](test_wbinfo_server.go):34 probe:
`undefined: server.NewServer`. That root-only probe was not repaired or excluded;
the production command/package builds above pass. This is not a claim that the
whole-product build or broader blocking lint gate is green, nor that 54 runtime
correctness bugs were fixed. Existing NilAway, complexity and error-handling debt
remains.

The temporary AST checker and scratch executables were removed. No native Windows
runtime execution, live AD/KDC service or external DNS qualification is claimed.
No SDK API/tag, daemon runtime logic or published artifact changed. All pending
edits remain uncommitted/unpushed.

### Configuration exported contracts: next 50-occurrence target

**Complete: 59 additional net Linux-baseline lint occurrences closed, with no
new selected identities on either platform.** The frozen baseline is committed
`bd040874d4fd8ac31d815abdc802e3d94af91cc4` and its
`fifty-config-after` selected inventory. Windows duplicates are not added to the
requested Linux count.

| Selected inventory | Baseline | After | Net reduction |
|---|---:|---:|---:|
| Linux | 190 | **131** | **59** |
| Windows | 136 | **77** | **59** |

All 59 closures are missing exported-contract comments reported by revive,
across 18 configuration source files. The comments distinguish configured
enablement from runtime readiness and caller authorization; document copied
allowlists versus shared cached trust; and preserve explicit schema/base-DN,
default, nil-receiver and validation boundaries. Sensitive-family empty UID
allowlists authorize nobody, including root. No implementation, public name,
field tag, default, error message or behavior changed, and no new tests or
runtime functionality are claimed.

A temporary standard-library Go scanner compared all **55 configuration Go
files** against `HEAD`: non-comment token kinds/literals and compiler/build
directives match exactly, with no import, literal or declaration normalization.
The combined unchanged-token receipt is SHA-256
`3478e6b328b86a5f7b1a2ad19c7ead4b606b59b26bf318ea6ca65d1b51a5d0ee`.
The configured formatters remain at a fixed point.

**Qualification:** complete configuration/diagnostic normal tests, three shuffled
complete configuration/diagnostic race iterations, both owners' vet checks,
semantic checks on all changed Go sources, Linux and Windows production builds
of `./cmd/... ./pkg/...`, Windows configuration-test cross-compilation, planning
links/anchors and whitespace checks pass.

Full-profile receipts
`lint-reports/next-fifty-config-after-{linux,windows}.{json,txt}` retain every
remaining selected occurrence. Duplicate-preserving comparisons against the
frozen baseline normalize only source references (`file.go:line:column` and
shadow-report `at line N`): exactly **59 revive occurrences removed and zero
added**, independently on each platform. Diagnostic-command findings remain
zero. The existing **40 enabled entries**, NilAway scope, suppressions, exclusions
and dependency manifests are unchanged.

These are documentation findings, not 59 runtime bugs. Remaining selected
NilAway, complexity, error-handling and other debt is still real; the expanded
blocking gate is not green. The previously reproduced root-only
`go build ./...` blocker in unchanged
[test_wbinfo_server.go](test_wbinfo_server.go):34 (`undefined: server.NewServer`)
remains outside this batch; the production package builds above do pass.
No native Windows runtime, live AD/KDC or external-DNS qualification is claimed.
The temporary scanner and scratch executable were removed. No SDK API/tag,
daemon runtime source or published artifact changed. This batch remains
uncommitted/unpushed.

### Configuration snapshot-fixture boundaries: third 50-occurrence target

**Complete: 56 additional net Linux-baseline lint occurrences closed, with no
new selected identities on either platform.** The frozen baseline is committed
`63678f109d2fa5e8537cd265a5477cdf7b9dbc71` and its
`next-fifty-config-after` selected inventory. The target remains at least 50
Linux-baseline occurrences, not a sum of platform reports.

| Selected inventory | Baseline | After | Net reduction |
|---|---:|---:|---:|
| Linux | 131 | **75** | **56** |
| Windows | 77 | **63** | **14** |

All removed occurrences are NilAway reports in test fixtures, tracing the
intentionally nullable public `Snapshot` result into assumed-present
configuration fields. A shared
[snapshotForTest](pkg/config/windows_test.go) helper invokes the actual public
method and fails the calling test immediately if no configuration is returned;
it never constructs a replacement snapshot or suppresses an analyzer report.
The helper lives alongside the existing cross-platform fixture helpers.
Thirty-four fixture calls across 16 affected test files use it, including
non-`cfg` receiver names. The principal-resolution fixture separately asserts
that a successful result is nonnil before dereferencing it.

A new cross-platform nil-receiver test preserves the public `Snapshot(nil) ==
nil` contract. An isolated temporary Go overlay exercised the helper's failure
path: the probe must fail with `snapshot lost the configuration`, attributed to
the probe's call site through `t.Helper`, without a panic or continuation past
the helper. That expected failure was checked explicitly; it is not presented
as an ordinary passing test run.

**Exact source-scope proof:** all 55 tracked configuration Go files were compared
against the committed baseline. Reversing only the 34 helper substitutions,
one explicit result-nil guard and two added functions in memory restores every
file byte-for-byte. Existing fixture inputs, mutations and assertions remain;
no production source, public API, default, routing/authentication behavior or
dependency changed.

**Qualification:** complete configuration/diagnostic normal tests, three shuffled
complete configuration/diagnostic race iterations, both owners' vet checks,
semantic checks on all changed Go sources, Linux and Windows production builds
of `./cmd/... ./pkg/...`, Windows configuration-test cross-compilation, configured
formatter fixed point, planning links/anchors and whitespace checks pass.

Full-profile receipts
`lint-reports/third-fifty-config-after-{linux,windows}.{json,txt}` preserve every
remaining selected occurrence. Duplicate-preserving comparisons against the
frozen baseline normalize only source references (`file.go:line:column` and
shadow-report `at line N`): Linux removes exactly **56 NilAway occurrences** and
Windows independently removes **14**, with **zero new selected identities** on
either platform. Diagnostic-command findings remain zero. All six remaining
selected NilAway occurrences on each platform are in unchanged production
consumers; their contracts are not altered to make this fixture batch pass.
The existing 40 enabled lint entries, NilAway scope, suppressions and exclusions
are unchanged.

These are explicit test-fixture preconditions, not 56 repaired production nil
panics. Broader analyzer debt and the independent old-policy contract remain;
the expanded blocking gate is not green. The previously reproduced root-only
`go build ./...` blocker in unchanged
[test_wbinfo_server.go](test_wbinfo_server.go):34 (`undefined: server.NewServer`)
remains outside this batch; production command/package builds do pass.
No native Windows runtime, live AD/KDC or external-DNS qualification is claimed.
The temporary overlay/probe and scratch executable were removed. No SDK tag,
daemon runtime source or published artifact changed. This batch remains
uncommitted/unpushed.

### Configuration required snapshots: production nilability phase

**Complete: all six remaining selected production NilAway occurrences closed on
both platforms, with zero new selected identities.** After committing the fixture
batch as `4f29b0376d6fff27174bdcc5554ea966cc47750d`, the operator selected this
bounded phase explicitly, rather than a blanket lint-policy or runtime rewrite.
Its baseline is the `third-fifty-config-after` selected inventory.

| Selected inventory | Baseline | After | Net reduction |
|---|---:|---:|---:|
| Linux | 75 | **69** | **6** |
| Windows | 63 | **57** | **6** |
| NilAway, independently on each platform | 6 | **0** | **6** |

The public [Snapshot](pkg/config/config.go) retains its original nil-receiver
guard and delegates nonnil inputs to private `snapshotRequired`. The existing
clone body is unchanged, including optional-block presence, deep-copied mutable
policy, shared cached trust, joined-identity metadata and default/provenance
flags. Five required call sites in reload comparison, read-only automount
validation, trust replacement and principal resolution use that private path.
No new public API or synthetic replacement configuration was introduced.

Principal resolution now rejects a nil receiver explicitly at its existing
admission boundary, preserving the same `configuration is required` error and
empty results. The Windows facade still rejects nil first with
`Windows settings require runtime.profile: windows_proxy`. Initial parity tests
caught that distinct precedence before production edits. A subsequent inventory
exposed two additional analyzer paths through the deliberately nil-input
controls; explicit local admission resolved them without weakening the tests or
changing error text. Neither `WithLDAPTrust` nor read-only automount validation
gains a nil-receiver fallback: their existing required-input contracts remain.

**Parity and ownership:** 21 new named leaf controls cover zero, allocated-empty
and explicit-zero optional policy; trust installation/removal/replacement and
shared trust identity; detached credential/join/automount policy; successful and
rejected read-only validation without changing the synchronization owner;
all nil reload combinations and both principal facades; hostname/join-metadata
provenance; and backend/listener/Kerberos/metadata rejection without publishing
or mutating a configuration. Non-metadata rejection controls use otherwise valid
keytab metadata so an unrelated selection failure cannot mask a broken guard.
The existing public nil-receiver snapshot test
remains. Initial controls passed against the original clone implementation
before extraction; further principal controls were added during re-evaluation.

A source comparison restores all four production files byte-for-byte after
reversing only the extraction/delegation, five required call substitutions and
explicit principal nil admission. The clone body itself and public nil guard
match exactly. All six affected functions have **100% statement coverage**:
`Snapshot`, `snapshotRequired`, `ValidateReload`, `EffectiveQueryAutomount`,
`WithLDAPTrust` and `ResolveProxyPrincipal`. Complete configuration coverage is
**92.6%**; these statement figures are not a claim of exhaustive state coverage.

**Qualification:** complete configuration/diagnostic normal tests and three
shuffled race iterations, maintained `./pkg/... ./cmd/... ./internal/...` vet,
changed-source semantic checks, Linux and Windows maintained-package builds,
Windows configuration-test cross-compilation, formatter fixed point, planning
links/anchors and whitespace checks pass. An additional downstream short race
pass with seed `1789043125467111301` covers the daemon command, reconfiguration,
handlers, Windows service, domain and automount owners; automount retains its
existing separate 300-second timeout, while the other packages retain 120 seconds.

**Broader gate is still red:** the unchanged complete maintained normal test
command (`go test -short -count=1 -timeout=120s ./pkg/... ./cmd/... ./internal/...`)
passes every package except `internal/qualitygate`, where
`TestMaintainedGolangciConfiguration` still expects the old exact ten-analyzer
policy. Both that test and its `.golangci.yml` input were verified byte-identical
to the committed baseline. This independent contract was not weakened or fixed
under nilability authorization. No successful full `make check` is claimed.
The previously recorded root-only standalone probe build failure also remains
outside this phase.

Repeated full-profile receipts
`lint-reports/production-snapshot-after-{linux,windows}.{json,txt}` retain every
remaining selected occurrence. Duplicate-preserving comparisons against the
frozen baseline normalize only source references: exactly six NilAway reports
removed on each platform, none added, zero selected NilAway reports and zero
diagnostic-command findings. Other analyzer debt remains at **69 Linux /
57 Windows**. All 40 enabled lint entries, NilAway scope, suppressions,
exclusions and dependency manifests remain unchanged.

The chosen phase is closed, not the broader backlog. No daemon lifecycle,
SDK API/tag, routing/authentication behavior, published artifact, native Windows
execution, live AD/KDC service or external-DNS qualification changed or is
claimed. The scratch executable was removed. Qualification is local; no push or
publication is part of this phase.

### Expanded blocking lint policy: contract reconciliation

**Complete: the approved 37-analyzer policy is encoded without changing the live
configuration, and the complete maintained normal test suite passes.** The
operator selected this phase at
`1c288bad142724bb31a8e1c25dc291072c7cc93d`, explicitly distinguishing policy-contract
closure from eliminating promoted lint debt. The original
`TestMaintainedGolangciConfiguration` failure was reproduced first.

The independent
[approved fixture](internal/qualitygate/testdata/blocking-policy.yml) pins every
current configuration section: analyzer membership, both formatters and the
account-wide GCI prefix, readonly modules and timeout, all analyzer thresholds
and settings, dependency/forbidden-API rules, NilAway scope/rendering/test
settings, and the exact existing test-only exclusion rule. Unknown fields,
disabled-analyzer overrides, extra issue/baseline/exit overrides and altered
settings cannot silently pass. The fixture is reviewed policy, not generated
from the live configuration at test runtime.

The decoder requires exactly one valid YAML mapping/document, rejects duplicate
keys through yaml.v3, and normalizes only nonsemantic analyzer ordering and the
pinned default `run.tests: true`. Explicitly disabling tests remains a failure.
Full map comparison rejects additional or removed settings rather than ignoring
unmodeled fields in a partial typed test struct.

**The old contract and current policy intentionally differ:** the old exact
ten-analyzer selection included `bidichk`, restricted integrated Staticcheck to
`SA*`, prohibited preset/test exclusions and required explicit unlimited issue
reporting. The approved expanded profile is preserved byte-for-byte, including
its existing default-based settings and five test-only exclusions. It is not
silently rewritten to the old profile or described as equivalent to it.
Standalone Staticcheck remains separately pinned to `SA*`; the independent
23-analyzer report policy still explicitly includes tests/generated files,
uncapped diagnostics and duplicate-preserving output.

The installed pinned CLI confirms that omitted `run.tests` still analyzes tests;
the blocking output defaults remain 50 issues per linter, three identical
messages and unique-by-line output, with diagnostic exit status 1. This phase
does not claim those defaults provide a complete inventory. The report-only
profile's existing completeness, duplicate, typecheck/plugin-error and tool
failure controls remain intact.

**Adversarial controls:** 93 new named subtests comprise removal of each of the
37 analyzers, 40 setting/scope/exclusion/override mutations, 12 malformed,
incomplete or multi-document inputs, and four equivalent-form controls. The
live checked-in policy is validated separately. Comments, explicit/default
test enablement and reordered analyzer lists pass without mutating input bytes;
missing/duplicate/unknown analyzers, disabled tests, narrowed NilAway scope,
altered limits and broader exclusions fail. Unknown/duplicate analyzer
substitutions retain 37 entries, so a count-only check cannot pass those controls.
Repeated decoding uses fresh maps so mutations do not leak between cases.

**Qualification:** the complete qualitygate suite, including existing real
Make/subprocess tool and report-failure controls, passes normally and for three
shuffled race iterations. Maintained-package vet, changed-source semantic
checks, Linux/Windows maintained-package builds, configured formatting, both
live/fixture schema checks, planning links/anchors and whitespace checks pass.
The unchanged complete maintained command
`go test -short -count=1 -timeout=120s ./pkg/... ./cmd/... ./internal/...`
now passes every package, including `internal/qualitygate`.

**Actual blocking lint remains red, as expected:** root and SDK Linux/amd64
analysis with CGO disabled and the unchanged blocking configuration each exit
**1 for diagnostics**, with no report-only exit or issue-limit overrides.
Their default-capped reports contain 705 and 478 occurrences respectively;
these are not complete debt inventories or new closure counts. Both manifests
retain all **40 enabled entries** (37 linters, two formatters and internal
typecheck), without typecheck findings or tool warnings/errors. Ignored
receipts are `lint-contract-blocking-{root,sdk}-linux.{json,txt,log}` in the
session workspace.

Re-evaluation confirms the live/report configurations, plugin manifest and pin,
Makefile, CI workflow, application/SDK sources and dependency manifests are
unchanged. No exclusion, suppression, analyzer or failing-lint exit was weakened.
Only the old contract, its independent fixture/controls and directly related
documentation changed. The chosen policy-contract phase is closed; broader R4
debt and actual blocking-lint qualification remain open. No full `make check`,
native Windows runtime, live AD/KDC service, external-DNS qualification, SDK
publication or push is claimed.

### Configuration planning and validation: ordered stages

**Complete: the approved parser/defaults/validation complexity phase closes all
six selected occurrences on each platform without changing runtime behavior.**
The operator selected configuration cleanup and approved this bounded contract
at `d8e5ab066979042407f38e4dac1be21767bb2f63`, rather than authorizing changes to
all remaining configuration diagnostics.

The [configuration owner](pkg/config/config.go) now separates ordered common,
domain, Kerberos and rescan defaults from runtime-trust, runtime-settings,
bootstrap-route, common-policy and authentication checks. Only the two existing
`parseConfigPlan` and `validate` bodies change; a Go AST/source comparison proves
the other **25 existing declarations** unchanged, including public wrappers,
snapshot/reload behavior and discovery helpers. Ten added methods are private.
No field/tag/API, error string, error wrapping, default, backend selection,
credential-read boundary or cached-trust ownership is intentionally changed.

**Characterization and re-evaluation:** 83 permanent named leaf controls pass
against both the exact original production source (an isolated Go overlay) and
the refactor. They cover all three public planning modes, caller-owned bytes,
exact one-MiB admission and one-byte-over rejection, malformed/unknown/trailing
YAML, optional/default/provenance shape, LDAP page boundaries, nil admission,
first-error ordering, backend/filesystem causes, trust installation before
later failures, cached-pointer retention and file-free plan validation.
Both KDC override fields retain their existing loopback/default-port guard.
Malformed legacy routing still reaches the same later policy rejection;
this is not new routing validation or an SDK endpoint fix.

An independent temporary overlay extracts the exact baseline parser and
validator, redirecting its internal final-validation call to the baseline
validator rather than the refactor. **766 differential cases pass**:
382 parser and 384 validator combinations spanning legacy, explicit Linux,
Windows and invalid profiles, three parsing flags/validation modes and 32
policy variants. Error-chain types/messages, nil results, complete policy and
principal/default provenance, trust presence/matching and input ownership agree.
No missing-domain case enters host/network autodiscovery during these checks.
Temporary comparison source is not part of the production tree.

**Exact uncapped diagnostic delta:** both platform reports use the unchanged
approved custom analyzer configuration, explicit report-only exit behavior,
unlimited issue/message counts and duplicate-preserving output.

| Platform | Before | After | Removed | New identities |
|---|---:|---:|---:|---:|
| Linux | 69 | **63** | **6** | **0** |
| Windows | 57 | **51** | **6** | **0** |

The removals are exactly the two cognitive-complexity reports (53 and 69 at
baseline, limit 15) and four nested-block reports (7, 6, 4 and 5, threshold 4).
All original and extracted production stages now satisfy both configured
thresholds. No selected NilAway reports reappear, and the new test file has
zero configured findings. Counts exclude the separately reported unchanged
root `go.mod` local-replacement diagnostic. Both analyzer manifests retain all
40 enabled entries, without typecheck findings or tool warnings/errors.
Receipts are `config-flow-{before,after}-{linux,windows}.{json,txt,log}` and
`config-flow-lint-comparison.json` in the session workspace; these are selected
owner inventories, not a successful full blocking lint gate.

**Qualification:** complete maintained normal tests, owner vet and three
shuffled owner race iterations pass. Maintained vet and Linux/Windows builds
pass; Windows compilation includes the new test file, without claiming native
Windows execution. Owner statement coverage is **93.2%** versus 92.6% initially;
all public planning wrappers, `validate` and all five extracted validation
stages reach 100%. The unchanged host autodiscovery and Linux-unreachable
Windows host-rejection branches are not claimed as exercised.

A default-parallel full maintained race attempt, run alongside other
qualification commands, hit the unchanged one-second
`TestADClientSetupCancellation/bind` phase-start deadline. Its test-inclusive
dependency graph does not include `pkg/config`; ten isolated race repetitions
pass. The original failure is retained, not rewritten as a green default-parallel
receipt, and no unrelated test timeout is changed.
The complete maintained race command subsequently passes with serialized
package scheduling:
`go test -race -short -p=1 -count=1 -timeout=180s ./pkg/... ./cmd/... ./internal/...`.
This is the qualified full-race receipt, not a claim that the initial
default-parallel attempt passed.

Re-evaluation leaves naming, error-context/capitalization, generic-return and
other-owner complexity debt explicitly open. Live/report lint policy,
thresholds/exclusions, custom tool/pin, Make/CI wiring, SDK, dependencies and
unrelated daemon owners are unchanged. No full `make check`, native Windows
execution, live AD/KDC service, external-DNS qualification, SDK publication or
push is claimed.

### Configuration local identifier shadowing

**Complete.** At baseline `32ef4116a50bc7b7e81b1f92b68903ff74126a47`,
all configuration `govet` reports were local error-variable shadowing, and
the only `revive` built-in redefinitions were local variables named `copy`.
The approved R4 batch renames those bindings in production and tests. It
leaves exported names, type and field declarations, tags, error text,
control flow, and test assertions unchanged.

Before each rename, `gopls` resolved the declaration and references within
the owning file. The resulting diff changes only those identifier
occurrences: 138 across 12 Go files. No workaround or suppression was added.

| Configuration-owned diagnostics | Before | After | Error shadowing removed | Built-in shadowing removed | New |
|---|---:|---:|---:|---:|---:|
| Linux/amd64 | 63 | 40 | 13 | 10 | 0 |
| Windows/amd64 | 51 | 38 | 6 | 7 | 0 |

The uncapped, duplicate-preserving inventories retain all 40 enabled
manifest entries on both platforms, with no typecheck or tool errors.
The separate root `go.mod` diagnostic is unchanged and not counted here.
There are no remaining configuration diagnostics in either scoped category.
Other `revive` naming findings and the broader blocking lint backlog remain open.

Qualification passed: full maintained short normal suite (85 packages),
configuration normal tests and three shuffled race runs, Linux and Windows
configuration vet/build, Windows configuration-test compilation, `gopls`
diagnostics, configured formatting, documentation links and whitespace checks.
No native Windows execution, full blocking lint pass, or live AD qualification
is claimed.

### Configuration proxy settings: ordered resolution

**Complete.** From `cb8e0183da4c1af40b504fff818352d4aca415d3`, the R4
proxy-settings batch separates listener resolution, LDAP machine protection and
search/auth policy, logging, identity, and path validation. The public entry
point still returns zero settings on the first failure. Defaults, exact error
text and causes, listener overlap rules, and ownership of normalized slices
are unchanged. Resolution does not open listeners, read credential files, or
contact the domain.

| Configuration-owned diagnostics | Before | After | Cognitive complexity removed | Nesting removed | New |
|---|---:|---:|---:|---:|---:|
| Linux/amd64 | 40 | 33 | 5 | 2 | 0 |
| Windows/amd64 | 38 | 31 | 5 | 2 | 0 |

The uncapped comparison used the unchanged blocking policy, all 40 enabled
manifest entries, and duplicate-preserving diagnostic identities. The unchanged
root `go.mod` finding is outside these owner totals. All scoped complexity
findings are closed; profile and YAML validation complexity, other
configuration findings, and the broader blocking lint backlog remain open.

Sixteen new characterization cases passed with the exact baseline source and
again with the refactor. They cover first-error precedence, zero results on
failure, listener overlap across address families and transports, and CIDR
normalization without input mutation. Qualification also passed all 85 packages
in the maintained normal suite, three shuffled configuration race runs,
Linux and Windows configuration vet/build, Windows test compilation,
`gopls` diagnostics, and configured formatting. Windows binaries were not run.

### Configuration profile validation: ordered policy checks

**Complete.** From `68f347204812aa8acac77deff2736319f6c4f268`, this R4
batch separates join-identity path, credential backend, and Linux ownership
checks from profile dispatch. It preserves first-error precedence and exact
messages, including automount validation before the shared credential
checks and Windows identity-query rejection before Winbind rejection. Profile
validation still neither opens credential files nor implies that the
configured backend is available at runtime.

The uncapped comparison under the unchanged blocking policy removed the
`validateProfile` cognitive-complexity finding on both platforms. Configuration
totals fell from 33 to 32 on Linux/amd64 and from 31 to 30 on Windows/amd64,
with no new diagnostic identities. The unchanged root `go.mod` finding is
outside those totals. Other configuration findings, including YAML validation
complexity, and the broader blocking lint backlog remain open.

Twenty-one characterization cases passed on the exact baseline and the
refactor. Qualification covered the 85-package maintained normal suite,
shuffled configuration race runs, configuration vet/build on Linux and
Windows, Windows test compilation, `gopls` diagnostics, and configured
formatting. No native Windows execution or live AD qualification is claimed.

### Configuration YAML validation: ordered field rules

**Complete.** From `39d2a5a9218aeb27ad76094466d5bf105a0ce03e`, this R4
batch separates document-wide alias and merge checks, top-level policy, tree
traversal, and field shape rules. It preserves source-order errors, stricter
proxy and opted-in Linux checks, legacy LDAP alias handling, and Windows TLS
defaulting only after successful validation. The parser's one-document and
1 MiB limits and known-field decoding are unchanged.

The uncapped comparison under the unchanged blocking policy removed one
cognitive-complexity and one nesting finding on each platform, with no new
diagnostic identities. Configuration totals fell from 32 to 30 on Linux/amd64
and from 30 to 28 on Windows/amd64. The unchanged root `go.mod` finding is
outside those totals. Remaining configuration debt and broader blocking lint
findings stay open.

Twenty-six characterization cases passed on the exact baseline and the
refactor. All 85 maintained packages passed normal qualification. Three
shuffled configuration race runs, Linux and Windows configuration vet/build,
Windows test compilation, `gopls` diagnostics, and configured formatting also
passed. Windows tests were not run natively.

### Configuration automount policy: ordered validation

**Complete.** From `55ae464bdb12b384275d337cabddb29d66697137`, this R4
batch separates base DN, interval, mount-root, and filesystem-type checks.
It preserves the host/profile gate, defaults, exact first errors, and zero
settings on failure. All RDNs are validated before checking that the leaf
contains an OU attribute. Omitted and explicitly empty allowlists still
differ, and successful results retain input order without sharing slices
with the configuration.

The uncapped comparison under the unchanged blocking policy removed one
cognitive-complexity and one nesting finding per platform, with no new
diagnostic identities. Configuration totals fell from 30 to 28 on Linux/amd64
and from 28 to 26 on Windows/amd64. The unchanged root `go.mod` finding is
outside those totals. Remaining configuration debt and broader blocking lint
findings stay open.

Twelve new characterization cases passed on the baseline and refactor.
Qualification passed the configuration, automount, and reconfiguration
normal suites, three shuffled runs of configuration automount tests under
the race detector, Linux and Windows configuration vet/build, Windows test
compilation, `gopls` diagnostics, and configured formatting. Windows tests
were not run natively.

### Configuration Linux settings: ordered assembly

**Complete.** From `e72bdbfe38d05f4b355026d94e11898cfcf639eb`, this R4
batch separates shared and optional query policy assembly from LDAP and
Kerberos target validation. Proxy and automount checks still precede query
policy; LDAP still precedes both KDC overrides. Failures still return zero
settings and preserve the first error and its wrapping. Successful assembly
retains pointer presence, metadata, defaults, and ownership without contacting
the directory or opening listeners.

The uncapped comparison under the unchanged blocking policy removed the
assembly function's cognitive-complexity finding (score 34, limit 15) on
both platforms, with no new diagnostic identities: 28 to 27 on Linux/amd64
and 26 to 25 on Windows/amd64. The unchanged root `go.mod` finding is outside
these totals. The capitalization style finding on the existing profile error
remains to preserve its exact text. Query endpoint complexity is separate.

Eleven characterization cases passed on the baseline and refactor.
Qualification passed configuration, daemon, and release packaging normal
tests; three shuffled configuration race runs; Linux and Windows configuration
vet/build; Windows test compilation; `gopls` diagnostics; and configured
formatting. Windows tests were not run natively.

### Configuration query endpoints: ordered resolution and topology

**Complete.** From `88b5ad5b1bb6d26005bada446a02dd7bd15bb5e0`, this R4
batch separates provider policy, endpoint resolution, admission reservations,
and topology validation. All endpoints still resolve before topology checks
begin, so a later resolution error can precede an earlier socket error.
Failures return nil endpoints. Disabled endpoints still reserve names, paths,
and activation names; they do not have to meet the minimum connection
reservation. The legacy endpoint, frozen profile gates, service defaults,
limits and ownership copies are unchanged.

The uncapped comparison under the unchanged blocking policy removed one
cognitive-complexity finding (score 165, limit 15) and one nesting finding
per target, with no new diagnostic identities. Configuration totals fell
from 27 to 25 on Linux/amd64 and from 25 to 23 on Windows/amd64, excluding
the unchanged root `go.mod` finding. The endpoint owner has no remaining
findings in these inventories; broader lint debt remains open.

Eight error-order controls and fourteen known/unknown codec gate checks
passed against the original owner and the refactor, alongside the existing
configuration suite. Daemon and release packaging normal tests, three
shuffled configuration race runs, Linux and Windows configuration vet/build,
Windows test compilation, `gopls` diagnostics, and configured formatting
passed. Windows tests were not run natively.

### R20 / P2: Archive qualification omits a downstream-selected dependency version

**Complete: delivery tooling only.** Reproduced on `b168d9d` after explicit
preparation: the ordinary application consumer needed
`golang.org/x/sync@v0.10.0` through bbolt's tests, while the root selected
**v0.23.0**. Selected-root downloads plus a special LDAP test version were not
the downstream closure. Passing six SDK leaves did not make that failure a pass.
The baseline receipt above remains historical.

[Prerequisite discovery](internal/librarycontract/archive_proxy_test.go)
now evaluates temporary root/SDK manifests and all six SDK plus the application
consumer's tidy/test graphs. Exact graph endpoints include alternative versions;
consumer-specific selection loads older versions' transitive requirements.
There is no hardcoded supplemental dependency version. The
[consumer source templates](internal/librarycontract/archive_test.go) are shared
between discovery and actual archive qualification.

Missing test imports also require version-list lookup: an initial offline
re-evaluation exposed `github.com/kr/text` discovery failing with `GOPROXY=off`
despite prepared archives. A bootstrap file proxy derived from the root/SDK
graphs now bounds those queries rather than trusting unrelated cached versions.
Only explicit online preparation has configured upstream fallback. Offline
discovery and every qualification consumer remain file-only, with sumdb and
private/direct-proxy bypass disabled. Source replacements are confined to
prerequisite discovery; candidate manifests and qualification consumers retain
no replacements. Complete upstream `.mod`/`.info`/`.zip` sets are required;
optional files are no longer copied opportunistically from checksum/cache
inventory. Duplicate archive bytes must agree.

SDK source and application checks now receive independent empty module caches,
as the six SDK leaves already did. The
[closure regressions](internal/librarycontract/archive_closure_test.go) prove
root/new versus consumer/old selection, older transitive requirements absent
from the root graph alone, complete staging of both versions, bounded
missing-import discovery despite a newer unrelated warm archive, malformed
graph rejection, and missing-archive failure from an independently empty cache
despite two other warm caches.

**2026-11-17 qualification on `b168d9d` plus this change (pre-commit evidence):**
explicit preparation passes; full `make sdk-archive-check` passes all six SDK
leaves, native private-peer scenarios, SDK source tests, Linux/Windows builds,
ordinary application consumer/source checks and all three existing rejection
controls. A second run starts explicit online preparation with an entirely empty
upstream module cache (**10.77 s**) and passes the complete offline archive
matrix using only that prepared inventory (**87.08 s**), ruling out accidental
global-cache prerequisites. Focused closure races pass count2, and two full
archive iterations under `-race -count=2 -timeout=300s` pass (**208.38 s**).
The changed contract test binary cross-compiles for Windows/amd64; Windows code
is not natively executed here. The aggregate retains its original 300-second
limit and existing selectors. Unchanged offline `make check` passes all quality,
build, normal, vet, fixed/random repeated race and public-consumer gates,
including complete root/SDK Linux analyzer reports. The separately refreshed
Windows-selected reports also validate; R20 totals were **22,410 Linux** and
**18,773 Windows** occurrences. The inventory above reflects later phases.
An initial full-gate attempt stopped on shared golangci-lint lock contention,
not a code finding; it was rerun after contention cleared without weakening
gates or terminating another process. Final planning-link tests pass.
This does not change SDK APIs,
immutable `ad/v0.9.0`, opsctl, daemon behavior or live-directory authorization.

### R4 / P2: The broader lint backlog needs contract-based ownership

**Selected administrative-output, configuration-cause and Kerberos returned-cause
batches complete; broader debt remains open.**
Use the separately labeled baseline and requested-analyzer tables above; do
not carry historical totals forward or interpret successful reporting as clean.
The inspected SDK default Staticcheck diagnostics are quick-fix suggestions,
not newly demonstrated runtime defects.

| Remaining family | Bounded disposition / task |
|---|---|
| Exhaustiveness | Triage enum/closed-interface evolution at the owning contract; preserve deliberate partial protocol/state switches. Do not add a catch-all merely to conceal missing cases |
| Struct initialization | Strict v5 findings include valid optional/default-bearing literals. Make initialization intent explicit owner-by-owner; no project-wide zero-filling or weakened exclusions |
| NilAway / nilnil | Root Linux NilAway: 265 test / 224 other; SDK: 39 / 42. Inspect actual guards, interface typed-nil and API absence/error contracts; intentional nil-input tests are not demonstrated production panics |
| gosec | Root Linux: 1,087 test / 281 other; SDK: 34 / 25. Prioritize reachable trust/input/file/crypto contracts with source/caller evidence. Scanner labels alone are not verified vulnerabilities or permission to change trust behavior |
| Complexity / length / order / interfaces | Use cyclop, gocognit, funlen, lll, funcorder and interfacebloat as R5/R7 inspection signals; establish parity before splitting a semantic owner or frozen protocol declaration |
| Constants / modernization / allocation / logging | Keep wire values, test thresholds and defaults distinct; preserve Go minimum, evaluation/error semantics and public API before acting on mnd/goconst/modernize/exptostd/perfsprint/prealloc/unparam/unused/usestdlibvars/sloglint |
| Command output | `strace-decode` report, generated help/usage, and shell completion output batches complete below; other commands are separate |
| Shutdown/publication errors | Prioritize real owner failure contracts; R15/R18/R19 now have distinct findings. Do not mechanically return every cleanup error |
| Network deadlines/writes | Separate fallible setup/wire I/O from bounded in-memory parsing; preserve framing, cancellation and ownership |
| Typed causes | Configuration filesystem, diagnostic Kerberos, and legacy LDAP GSSAPI candidate batches below complete. Other origin owners remain; inspect recursive/multi-error classification before replacing it |
| Test setup | Fail immediately on fallible file/socket/process/deadline setup; distinguish cleanup after an already-reported primary failure |
| Staticcheck/unused | Check callers, exports and build tags before removal; stylistic quick-fixes are separate from semantic bugs |

Already-reviewed exceptions remain bounded: domain index hints report storage
failure through the existing persistence owner; fixed parser header reads have
their minimum input checked. Release archive output already joins write/sync/
close errors before rename in [writeOutput](internal/releasepkg/package.go);
an unchecked read-only descriptor close is not evidence of false publication.

**Exit:** one contract/owner per batch, exact duplicate-preserving before/after
diagnostic counts, fault controls and valid parity. No blanket exclusions,
new-code-only baseline, bulk analyzer enablement or unsupported default-clean
claim. The approved expansion is automatic reporting, not blanket remediation
or a weakening of the blocking policy. `makezero`'s initialized wire-header findings are not a mandate to
change packet construction.

#### Offline CI formatter cleanup

[Run 44771465311](https://github.com/otuschhoff/adbind/actions/runs/44771465311)
on `55171e5` and the preceding
[run 44727416962](https://github.com/otuschhoff/adbind/actions/runs/44727416962)
both stopped at blocking lint on Linux and Windows 2022/2025. The separate
analyzer-report jobs passed; neither run established that the checks after
blocking lint passed.

The pinned GCI and gofumpt formatters now report no changes in the five files
selected from the local Linux and Windows blocking output (`adbench`,
`automountmap`, and `keytabutil`). Shuffled race tests, vet, and Windows amd64
compile-only tests passed for those three packages. The unchanged blocking
profile still fails locally: its capped output reports 703 Linux and 686
Windows findings, including formatter findings in other files. The full gate
remains blocking; no analyzer, threshold, or exclusion changed.

The follow-up batch from baseline `f5d3b37` closed 25 additional formatter findings
in 17 [domain join files](pkg/join): 10 GCI and 15 gofumpt. Uncapped
before/after runs of the blocking profile verified all 25 closures on Linux
and 18 of the same closures on the Windows amd64 target. After accounting for
shifted line numbers, the only other difference was one extra duplicate of
the existing local-replacement diagnostic in the unchanged `go.mod` on each
target. The policy is unchanged and the gate remains blocking. Offline
shuffled tests, three shuffled race passes, vet, and Windows amd64 compile-only
checks passed for the join package.

The batch from `c2b19da` closed 50 more formatter findings across
[LDAP client](pkg/ldapclient), [cache](pkg/ldapcache), and [query](pkg/ldapquery):
33 GCI and 17 gofumpt in 39 files. Uncapped blocking-profile counts fell from
9,126 to 9,076 on Linux and from 7,657 to 7,608 on Windows amd64. The 49 Windows
closures overlap the Linux set; neither target gained findings after accounting
for shifted line numbers. All three packages passed offline shuffled tests,
three shuffled race passes, vet, and Windows amd64 compile-only checks.
The blocking policy is unchanged, and the remaining findings still fail the gate.

The batch from `8b527dc` closed another 50 formatter findings in 39 files
across [LDAP proxy](pkg/ldapproxy), [proxy listeners](pkg/proxylisteners),
and [domain-controller routing](pkg/dcrouter). Uncapped blocking-profile
runs verified the same 30 GCI and 20 gofumpt closures on Linux and Windows
amd64. The total counts fell from 9,076 to 9,026 and from 7,608 to 7,558,
respectively. On both targets, formatting grouped the two existing
exported-constant documentation diagnostics into one, while the unchanged
local-replacement diagnostic appeared once more. Neither reporting difference
counts toward the 50 closures. Offline shuffled tests, three shuffled race
passes, vet, and Windows amd64 compile-only checks passed in all three packages.
The blocking policy is unchanged.

The batch from `b3d4737` closed 100 more formatter findings in 79 files:
70 in [domain](pkg/domain) and 30 in [library-contract tests](internal/librarycontract).
Uncapped runs confirmed 61 GCI and 39 gofumpt closures on Linux and 90 of
the same closures on Windows amd64. Each target also reported one extra
duplicate of the existing local-replacement diagnostic in the unchanged
module manifest; the total counts fell from 9,026 to 8,927 and from 7,558
to 7,469, respectively. The blocking policy is unchanged.

Offline shuffled tests, three shuffled race passes, vet, and Windows amd64
compile-only checks passed in both packages, except that
`TestDNSCompatibleExportedSurface` was excluded from the passing
library-contract reruns. The full normal suite failed that test with the
same fingerprint mismatch reproduced on the untouched `b3d4737` baseline.
The DNS contract and its expected fingerprint were not changed.

The batch from `80c51f7` closed 100 more formatter findings in 80 files
across [automount](pkg/automount), [automount maps](pkg/automountmap),
[identity queries](pkg/identityquery), [SSSD InfoPipe](pkg/sssdifp), and
[SSSD queries](pkg/sssdquery). Uncapped blocking-profile runs confirmed
34 GCI and 66 gofumpt closures across the two targets: 98 on Linux and
57 on Windows amd64, counted once per source finding. The totals fell from
8,927 to 8,818 and from 7,469 to 7,401, respectively. Neither the 12
documentation diagnostics grouped by `revive` nor the extra occurrence
of the existing module-replacement diagnostic on each target counts
toward the 100 closures. Offline shuffled normal and race tests, vet,
and Windows amd64 compile-only checks passed in all five packages.
The blocking policy is unchanged.

The batch from `8a2b36e` closed 100 more formatter findings in 79 files
covering [Windows installation](pkg/windowsinstall), [domain join](pkg/windowsjoin),
[SSPI machine credentials](pkg/sspimachine), [service](pkg/windowsservice),
[platform](pkg/windowsplatform), [host configuration](pkg/hostconfig), and
[LDAP certificates](pkg/ldapcert). Uncapped blocking-profile runs confirmed
30 GCI and 70 gofumpt closures: 51 on Linux and 96 on Windows amd64, counted
once per source finding. Changes in duplicate module-replacement reporting
and one grouped documentation diagnostic are not part of the closure count.
Offline shuffled normal and race tests passed on Linux; vet passed for both
targets, and Windows amd64 tests compiled but were not run. The blocking
policy is unchanged.

The batch from `14146c5` closed 100 more formatter findings in 81 Go
files across `adctl`, `strace-decode`, release packaging, logging,
service logging, Kerberos, LDAP, and certificate mapping. Uncapped blocking
reports verified 37 GCI and 63 gofumpt closures: 86 on Linux and 79 on
Windows amd64, counted once per source finding. Changes in duplicate
module-replacement reports and grouped documentation diagnostics are
excluded. The blocking policy is unchanged.

Offline shuffled normal and race tests passed except for the release
planning-link test, which also failed on untouched `14146c5`: the canonical
plan already exceeds its 256-inline-link limit. This batch adds no inline
links and leaves that check intact. Vet passed on both targets, and Windows
amd64 test binaries compiled but were not run.

The batch from `5f44623` closed 100 more formatter findings in 81 Go
files across DNS, identity query and policy packages, and shared utilities.
Uncapped blocking reports verified 42 GCI and 58 gofumpt closures: 97 on
Linux and 82 on Windows amd64, counted once per source finding. Changes in
duplicate module-replacement reports and one grouped documentation
diagnostic are excluded. The blocking policy is unchanged.

Scoped offline shuffled normal and race tests passed on Linux, and vet
passed on both targets. Windows amd64 test binaries compiled but were not
run.

The batch from `d45c064` closed the remaining 341 blocking formatter
findings: 131 GCI and 210 gofumpt, counted once per source finding.
Uncapped Linux and Windows amd64 reports show zero for both formatters
in the root module, SDK, and all six consumer modules. The blocking
policy is unchanged; other analyzers still report findings.

Offline SDK and consumer normal and race tests passed. Vet passed on
both targets, and Windows amd64 tests compiled but were not run. Root
normal and race testing found the same DNS inventory and planning-link
contract failures as the baseline; both root reruns passed with only
those two tests excluded. The optional Linux integration package still
has its pre-existing compile errors. The malformed, build-ignored
`test_protocol.go` scratch file remains outside the lint gate.

The ADDNS correctness follow-up cleared the scoped `govet`, `staticcheck`,
`nilaway`, and `errcheck` reports on Linux and Windows amd64. Missing DNS
responses now fail as malformed where a response is required. The DNS
inventory check retains its original fingerprint and normalizes only the
grouping of qualified router aliases, preserving their names and targets.
The canonical plan is back within the existing inline-link budget after
consolidating duplicate source references. Neither contract is skipped.

The diagnostic lifecycle follow-up cleared all 12 blocking findings in
`ad/addns/diagnostics.go` on Linux and Windows amd64. Receipt checks,
probe admission, and outcome classification are now separate; the probe
budget and observer ordering are unchanged. The frozen DNS API fingerprint
still checks the same `Diagnose` method type.

The lookup summary follow-up cleared seven blocking findings in
`ad/addns/summary.go`. Rejected lookups still emit one summary after
releasing any admitted operation; admitted lookups report at the DNS
layer. Question validation and namespace rejections add context to the
returned errors while retaining their `errors.Is` classifications.

The ADDNS client follow-up separated lookup policy construction from
preparation and cleared 20 blocking findings. Completion hooks still run
after admitted work is released, and wrapping preserves error causes and
publication precedence. The frozen DNS API fingerprint is unchanged.

The final public ADDNS lint batch documented the remaining exported
declarations and simplified offline fixtures and assertions without
changing the DNS API.

The private ADDNS topology follow-up separated discovery, endpoint proof,
and refresh publication into reviewable steps, added context to returned
errors while preserving their causes, and tightened the offline wire
fixtures. This closes the 45 topology lint findings without changing the
public DNS API or relaxing the lint policy.

The general-purpose DNS client follow-up cleared all 91 baseline findings
in `ad/dns` on Linux and Windows amd64. The frozen public DNS API
fingerprint is unchanged, and the delegation contract still requires
the shared DNS race engine. The blocking lint policy is unchanged;
internal DNS packages are outside this batch.

The shared DNS wire follow-up cleared 79 baseline findings in
`ad/internal/dnswire` on Linux and Windows amd64. It retains the existing wire limits, response
validation, cancellation, and observation contracts. The only lint
exception is for the atomic counter that provides process-wide
observation IDs across independent DNS owners. The discovery cache
binding remains private; public DNS clients remain cache-free unless
composed with discovery.

The compatibility DNS client follow-up cleared all 73 baseline findings
in `ad/internal/dnsclient` on Linux and Windows amd64. Resolver tier
ordering, cache ownership, cancellation, and exchange telemetry remain
covered by offline tests and the existing shared-engine contract. Local
lint exceptions preserve error identity at resolver boundaries and keep
negative caching from treating mixed error aggregates as proof of
absence. The blocking lint policy and frozen public DNS API are unchanged.

The discovery-owned DNS cache follow-up cleared all 30 baseline findings
in `ad/internal/dnscache` on Linux and Windows amd64. Cache expiry,
eviction, and invalidation behavior are unchanged. The only local lint
exception preserves the return type required by the private DNS wire
cache interface.

The DNS compatibility adapter follow-up cleared all 19 baseline findings
in `ad/compat/dns` on Linux and Windows amd64. Two declaration-block
exceptions keep the existing function-valued exports assignable. Type
aliases, cache constants, and the error sentinel remain unchanged; the
adapter still delegates to the shared resolver.

The top-level SDK discovery follow-up cleared 52 baseline findings in
`ad/discovery` on Linux and Windows amd64. Resolver setup, domain and
site lookup, and address validation were separated without changing the
public API or selection policy. The discovery subpackages are separate
batches.

The discovery ADDNS adapter follow-up cleared 24 baseline findings in
`ad/discovery/addns` on Linux and Windows amd64. Cache admission, producer
publication, and caller drain are separated without changing cache
invalidation or discovery host policy. The public API and blocking
lint policy are unchanged. Local exceptions retain exact owner and
context errors and limit a test fixture to the address families it models.

The Netlogon discovery follow-up cleared all 31 baseline findings on
Linux and Windows amd64. Address validation, the single UDP exchange,
and BER/EX parsing are separated without changing reply validation,
cancellation, or the public API. Local exceptions preserve the
historical `DnsDomainName` field and error identity, and distinguish
LDAP application tags from BER universal tags.

The SDK internal routing follow-up cleared all 91 baseline findings on
Linux and Windows amd64. It preserves candidate membership and ordering,
role-scoped health, and protection and failover policy. An offline
regression test pins the precedence of cancellation, protection, and
retryable causes in aggregate errors.

The remaining SDK compatibility adapters cleared 139 Linux amd64 and
147 Windows amd64 blocking lint findings. Exported declarations and
delegation are unchanged. Local lint exceptions preserve assignable
function bindings and pass through the original errors without wrapping.
The DNS and flight adapters were already clean.

The shared SDK LDAP read package cleared all 51 baseline blocking
findings on Linux and Windows amd64. Bounded response collection and
paging now separate accounting from reply handling without changing
public signatures, error identity, cancellation precedence, or partial
result policy. Offline regressions verify the exact LDAP wire page-size
boundary and rejection of nil paging receipts. Whole-SDK lint reported
no findings in this package and no type-check findings; 892 Linux and
1,086 Windows findings remain elsewhere.

The fixed-endpoint SDK LDAP client package is now lint-clean on Linux
and Windows amd64. Search accounting and mutation preparation are split
into smaller steps without changing public declarations, session reuse
rules, or mutation outcome classification. The shared dialer carries
validated TLS trust only on TLS paths; an offline regression checks
that missing trust fails before either StartTLS or LDAPS can dial.
Whole-SDK lint has 818 Linux and 1,012 Windows findings remaining,
including the separate optional GSSAPI binder package.

The shared LDAP transport cleanup separates socket setup, protection
negotiation, and session startup. It retains the existing TLS and GSS
policies, framing limits, and mutation transmission accounting. Windows
certificate-store and revocation code is cross-checked separately from
native Linux tests. All 111 Linux and 179 Windows amd64 blocking
transport findings are cleared. Whole-SDK lint has 707 Linux and 833
Windows findings remaining outside the package.

The optional GSSAPI binder cleared eight blocking findings on Linux and
Windows amd64. It still borrows credentials, transfers the security
context to the LDAP session, and returns the original errors. Local lint
exceptions preserve the binder interface and error identity. The
whole-SDK lint scan now reports 699 Linux and 825 Windows findings, none
in the binder package.

The directory read helpers cleared 34 blocking findings on Linux and
Windows amd64. Unique-result validation and SMTP proxy selection are
separate from search and fallback handling. API declarations, caller-owned
snapshots, and original errors are preserved. Mail policy tests cover
empty fallback values and malformed proxies after a valid primary.
Whole-SDK lint reports 665 Linux and 791 Windows findings elsewhere.

The read-race scheduler separates admission, result selection, and worker
drain. All six blocking findings are cleared on Linux and Windows amd64
without changing the public API, cancellation precedence, or result
ownership. An offline regression verifies retry after a failed read even
when timed hedging is disabled, including disposal of the failed value.
Whole-SDK lint reports 659 Linux and 785 Windows findings elsewhere.

The SDK observation package cleared 11 blocking findings on Linux and
Windows amd64. Trace outcome classification retains cancellation and
timeout precedence, and process-local scope IDs remain unique across
instances. Tests verify outcome precedence and exact callback counts.
Whole-SDK lint reports 648 Linux and 774 Windows findings elsewhere.

The shared endpoint dialer cleared three blocking findings on Linux and
Windows amd64. Dial attempts, connection selection, and worker drain are
separate, with the existing two-worker limit and error aggregation intact.
An offline regression verifies that simultaneous parent cancellation and
losing-connection cleanup failure both remain visible to the caller.
Whole-SDK lint reports 645 Linux and 771 Windows findings elsewhere.

#### Kerberos discovery adapter

The Kerberos discovery adapter cleared 12 blocking findings on each target
without changing its public declarations or routing behavior. The adapter
still returns locator and dial errors unchanged; the offline regression
checks that lookup returns the exact closed-locator sentinel.
Uncapped SDK lint reports 633 Linux and 759 Windows findings elsewhere.

#### Shared Kerberos KDC transport

The shared KDC transport cleared 38 blocking findings on each target.
Candidate admission, UDP-to-TCP fallback, classification, and reply
selection are separate. The four-worker cap, cancel-before-join order,
wire limits, and original error propagation are unchanged. The offline
backoff regression verifies one admission, no dial, and no completion
callback for a denied candidate. Uncapped SDK lint reports 595 Linux
and 721 Windows findings elsewhere.

#### Kerberos credential owner

The core Kerberos package cleared 140 blocking findings on each target.
Credential source loading, owner lifecycle, borrowed contexts, metadata,
and SSPI retain their public declarations. Borrowed context setup handles
construction and acquisition failures before transferring ownership.
Uncapped SDK lint reports 455 Linux and 581 Windows findings outside
the core Kerberos package.

#### Shared credential internals

The shared credential package cleared 93 blocking findings on each target
without changing the lint gate. The cleanup preserves cache and lease
ownership, ticket selection, and GSSAPI wire behavior. An offline regression
checks that extending the KDC list preserves order and removes duplicates
from new entries, and that replacement copies the caller's input.
Uncapped SDK lint reports 362 Linux and 488 Windows findings elsewhere.

#### Internal SSPI

The internal SSPI package cleared 36 Linux and 125 Windows blocking findings
without changing the lint gate or public compatibility declarations. The cleanup
preserves the Kerberos-only policy and native cleanup ownership. An offline
regression checks exact TLS channel-binding bytes for SHA-256, SHA-384, and
SHA-512, including the SHA-1 upgrade to SHA-256 and rejection of an unsupported
signature algorithm. Linux normal and race tests, consumer and release
contracts, native and cross-vet, and Windows test compilation passed. Native
Windows tests were not run. Uncapped SDK lint reports 326 Linux and 363 Windows
findings elsewhere.

#### AD client facade

The AD client package cleared 213 blocking findings on each target without
changing the lint gate or public declarations. Nil-context guards now run
before tracing, also clearing two downstream NilAway reports in each SDK scan.
The cleanup preserves pinned endpoint selection, broker lease and session
ownership, read scheduling, and mutation result and provenance handling.
Offline Linux normal and race tests, consumer and release contracts, Linux and
Windows vet, and Windows test compilation passed. Native Windows tests were
not run. Uncapped SDK lint reports 111 Linux and 148 Windows findings elsewhere.

#### SDK file guard

The shared file guard cleared 12 Linux and 40 Windows blocking findings.
The cleanup preserves bounded reads, Unix trust-bundle symlinks, and Windows
handle-relative traversal and ACL checks. Unexpected missing Windows security
metadata now fails closed. Linux tests, consumer race tests, consumer and
release contracts, native and cross-vet, and Windows test compilation passed.
Native Windows tests were not run. Uncapped SDK lint reports 99 Linux and
108 Windows findings elsewhere; the lint gate is unchanged.

#### SDK OS DNS bootstrap

The OS DNS package cleared 13 Linux and 22 Windows blocking findings.
Resolver-file parsing and Windows adapter traversal retain their ordering,
deduplication, bounds, and address filters. A regression checks acceptance at
the exact distinct-server limit, including a mapped IPv4 duplicate, and
rejection of the next distinct server. Repeated Linux tests, DNS and ADDNS
normal and race tests, consumer and release contracts, Linux and Windows vet,
and Windows test compilation passed. Native Windows tests were not run.
Uncapped SDK lint reports 86 findings per target outside this package.

#### SDK synthetic KDC fixture

The private KDC fixture cleared 17 blocking findings on each target.
Request decoding, TGS authenticator handling, and AS reply proof generation
are separate; reply fields, key selection, and original errors are unchanged.
Five Linux runs of the Kerberos and AD client consumer tests, race tests,
consumer and release contracts, Linux and Windows vet, and Windows test
compilation passed. Native Windows tests were not run. Uncapped SDK lint
reports 69 findings per target outside the fixture; the lint gate is unchanged.

#### SDK private keytab loading and selection

The private keytab package cleared 15 blocking findings on each target.
Principal selection retains explicit and hostname precedence, ambiguity
checks before key usability, and the AES-only policy with exact key lengths.
File protections, key erasure, and original load errors are unchanged.
A regression covers realm and ordered component matching, including unequal
component counts. Repeated Linux keytab tests, normal and race consumer tests,
consumer and release contracts, Linux and Windows vet, and Windows test
compilation passed. Native Windows tests were not run. Uncapped SDK lint
reports 54 findings per target outside the package; the lint gate is unchanged.

#### SDK synthetic LDAP fixture

The private LDAP fixture cleared 13 blocking findings on each target.
Connection setup and teardown are separate from request handling. TLS
settings, deadlines, request dispatch, response ordering, and cancellation
error identity are unchanged. Linux normal and race tests for the LDAP,
transport, directory, and AD client consumers passed, as did consumer and
release contracts, Linux and Windows vet, and Windows test compilation.
Native Windows tests were not run. Uncapped SDK lint reports 41 findings
per target outside the fixture; the lint gate is unchanged.

#### SDK lint cleanup complete

The final SDK batch cleared 41 findings per target across shared work,
bounded BER validation, Kerberos identity and keytab helpers, peer metadata,
DNS names, operation budgets, and the admail example. The public API and
blocking analyzer configuration are unchanged. The BER regression checks
that a maximum-width declared length is rejected as truncated and that an
exhausted node budget still takes precedence.

Uncapped whole-SDK lint reports zero findings on Linux and Windows amd64.
Full offline Linux normal and race tests, consumer and release contracts,
Linux and Windows vet, and the Windows build and test compilation passed.
Native Windows tests were not run.

#### Offline repository gate after SDK lint cleanup

At `fad0562`, offline `make check` stopped at the root blocking `golangci`
target, before the later checks. It printed 700 capped diagnostics; an
uncapped Linux amd64 root scan with CGO disabled reported 8,457.
The first scoped follow-up cleared six LDAP search wrapper findings on
Linux and Windows amd64 without changing forwarding or error identity.
Offline LDAP client, join, LDAP proxy, and domain tests and focused LDAP
race tests passed. The root module's `gomoddirectives` diagnostic for its
local SDK replacement remains, along with unrelated root findings.

At `99b6fbe`, uncapped root scans (amd64, CGO disabled) measured 8,453
Linux and 7,070 Windows findings before the SID query cleanup. The
[domain and computer SID query owner](pkg/domainsid) went from five
findings to zero on each target: shared reply parsing preserves the
original mapping errors, and the test no longer shadows its client.
Linux SID and caller short tests, SID race tests, and Windows SID and
LDAP client test compilation passed. The scoped scans still reported
the module replacement, and the full repository gate was not rerun.

The two `nilaway` reports in `pkg/ldapattr/mapper.go` were reproduced
on Linux and Windows amd64. Both traces start at `cachedMappedEntry`
in `pkg/domain/identity.go`, on its `SingleEntry` error
return, which returns a nil entry with a non-nil error. The user and
group callers both check `err != nil || !found` before mapping. A cache
miss also stops at that guard, and the success path requires a non-nil
entry from `SingleEntry`. The mappers
independently reject nil input before reading the DN: the user mapper
through POSIX attribute validation, and the group mapper through
membership attribute validation. The reported flows are unreachable
under these contracts; no runtime change or lint suppression was added.
Focused cache cancellation, malformed identity, and LDAP mapping tests
passed offline.

Independent offline Linux checks on `946ed66` passed for resources,
query-support, root build, short tests, vet, and both fixed root race
seeds (including automount), as well as SDK build, short tests, and vet.
Root `shuffle`, `sdk-race`, and `sdk-shuffle` did not pass: the runs
reported package timeouts and the root shuffle also reported a join
test that did not observe the protected bind starting. The SDK tests
named at the timeouts passed in a focused race rerun; this does not
qualify the full targets. The DNS and combined consumer targets stopped
at blocking lint (54 and 29 findings respectively); their race tests
passed when run directly. No gate was changed or marked green.

Running the three incomplete targets sequentially with the existing
timeouts cleared both fixed `sdk-race` seeds. Root `shuffle` still
reported package timeouts and LDAP setup and DNS lifecycle test
failures; `sdk-shuffle` timed out in `ad/adclient`. The named LDAP, DNS,
and SDK TLS tests passed focused race reruns. This did not qualify
either shuffle target.

The combined consumer capability fixtures cleared ten uncapped Linux
findings without changing successful exchanges or admission and
observation assertions. Linux and Windows amd64 both reported zero
findings in the test files and 27 remaining findings in the command
and module manifest. The combined consumer race tests, Windows test
compilation, and standalone consumer contract passed.

The combined consumer command then cleared its 26 remaining source
findings on Linux and Windows amd64. The staged checks retain the
qualification transcript, SDK error causes, and owner cleanup order;
the command now reports stdout write failures instead of ignoring
them. The handoff regression test, consumer race tests, Windows test
compilation, and standalone consumer contract passed. The existing
local SDK replacement is the only remaining combined consumer lint
finding on either target.

The DNS consumer's offline qualification fixture cleared all eleven
of its findings on Linux and Windows amd64. Uncapped module lint went
from 82 to 71 findings on each target. The fixture retains its
loopback-only transport, packet and connection counts, and reply
gates. The native matrix passed under race detection (13 measurements,
418 packets, 418 dials, and zero final connections). The standalone
DNS and ADDNS consumer contracts and Windows test compilation also
passed. The module replacement and blocking policy were unchanged.

The DNS consumer command then cleared all 18 of its findings on Linux
and Windows amd64. Uncapped module lint went from 71 to 53 on each
target. The loopback success transcript and exact query counts remain
unchanged. Missing or malformed IPv4 answers now return diagnostics
instead of panicking, and stdout write failures are reported. The
consumer race tests, standalone DNS and ADDNS contracts, and Windows
test compilation passed.

DNS qualification result validation removed four forced type assertions
and eight diagnostics that discarded error causes. Failure messages
retain their original text, and non-nil causes are available through
the error chain. The exact qualification matrix passed under race
detection. Uncapped consumer lint fell from 53 to 41 findings on both
Linux and Windows amd64.

The DNS qualification runner then added operation context to 16 SDK
errors while preserving their causes. The offline qualification matrix
passed under race detection, and vet and Windows test compilation
passed. Uncapped lint fell from 41 to 25 findings on each target:
24 in the runner and one for the unchanged local SDK replacement.

The DNS qualification runner then cleared all 17 error-shadowing
findings without changing scenario order or deferred cleanup. Uncapped
lint reported eight findings on Linux and Windows amd64: six named
returns, one complexity finding, and the unchanged module replacement.
The exact offline matrix passed under race detection; vet and Windows
test compilation also passed.

The DNS runner now separates scenario phases from fixture accounting and
cleanup. The matrix checks the order of all 13 scenarios as well as the
existing exact work counts and drain bounds. Consumer build, vet, normal
tests, shuffled race tests, and Windows test compilation passed. Uncapped
blocking lint dropped from eight findings to one on Linux and Windows
amd64: the unchanged local SDK replacement. Neither standalone consumer
has remaining Go source findings in its latest uncapped scans.

Root lint was remeasured at `a8a6ef7` using the maintained
`./pkg/... ./cmd/... ./internal/...` scope: 8,450 findings on Linux and
7,067 on Windows amd64. The LDAP attribute policy cleanup removed all four
findings in `pkg/ldappolicy` on both targets without changing accepted
attribute names or sensitive-attribute classification. The repeat scans
reported 8,448 and 7,064 total, respectively; the differences beyond the
four source findings were in module diagnostics with no manifest changes.
The policy and its callers passed offline short tests, and policy vet,
shuffled race tests, and Windows test compilation passed.

The SDK shuffle timeout reproduced in `ad/adclient` at seed
`1795264514900121663`. Several goroutines were still loading host CAs
when the 120-second timeout fired. The non-Windows test binary now uses a
test-only CA bundle rather than the machine's CA store. Synthetic peers
still supply their own trust anchors, and production trust loading is
unchanged. The full offline `make sdk-shuffle` target passed with its
original timeout; the previously failing seed also passed three race
iterations in about 31 seconds.

The full offline root `make shuffle` target then passed at `141cd44`
with its existing timeouts, including three shuffled race iterations
of `pkg/automount` in 242 seconds. The earlier LDAP setup and DNS
lifecycle failures did not recur in this run; their causes remain
unconfirmed. Root lint still blocks `make check`.

The next root lint batch removed three test variable shadowing findings
and six documentation findings in `pkg/queryaccess` and `pkg/trustdomain`.
Both packages had zero source findings on Linux and Windows amd64; the
existing root SDK replacement was still reported. Focused normal and
shuffled race tests, vet, and Windows test compilation passed. Production
authorization and LDAP behavior did not change.

The domain discovery adapter cleared two source lint findings on Linux
and Windows amd64. Offline tests verify normalized input, no discovery
for empty domains, and preservation of the router error text and cause.
Focused race tests, vet, and Windows test compilation passed.

The `pkg/sitedetect` batch cleared two documentation findings on Linux
and Windows amd64 without changing site detection or sorting behavior.

The next root lint batch cleared 13 source findings in
`pkg/credentialbackend` and `pkg/sitemanager` on Linux and Windows amd64.
Credential selection is unchanged. The site wrappers retain their existing
function types and continue to ignore the legacy DNS arguments.

The `internal/testcert` batch cleared five documentation findings on Linux
and Windows amd64. Certificate generation and trust behavior did not change.

The `pkg/domaininfo` batch removed eight source lint findings. Metadata
mapping failures now identify the failed lookup stage while preserving
typed causes. Synthetic tests check the cause and search count for each
updated error path; LDAP requests and successful results are unchanged.

The `pkg/automountmap` batch separated entry validation from projection
assembly while retaining byte and object budgets, error precedence, and
ordering of repeated direct-map records. Tests pin the exact byte boundary
and reject partial results on failure. All eight source findings cleared
on Linux and Windows amd64; focused consumer tests, shuffled race tests,
vet, and Windows test compilation passed.

The `pkg/proxygeneration` batch cleared nine source lint findings on Linux
and Windows amd64. The extracted forwarding callbacks still resolve
controllers per request, and setup errors now retain their cause with
stage context. Offline tests cover LDAP-disabled wiring, ownership on
preparation failure, and closing a successful candidate. Reload and
daemon short tests, focused race tests, vet, and Windows service test
compilation passed.

The `cmd/lint-report` batch cleared five source lint findings on Linux and
Windows amd64 by separating NilAway failure recognition from inventory
counting, clarifying error propagation, and documenting the command.
Report validation, summary order, and help behavior are unchanged; summary
write failures retain their cause and identify the failed operation. The
uncapped focused scans reported only the unchanged root SDK replacement.
Offline command, quality-gate, and release-package tests, three shuffled
command race runs, vet, and Windows command test compilation passed.

The exported API documentation batch cleared 203 `revive` findings:
122 in `pkg/domain` and 81 in `pkg/identityquery`. Uncapped root lint
under the unchanged policy fell from 8,392 to 8,189 on Linux amd64 and
from 7,008 to 6,805 on Windows amd64. Both totals still include 18
module-directive findings. Go token comparison confirmed that the code
and directives did not change.

The next documentation-only batch cleared 512 source findings on Linux
amd64 and 515 on Windows amd64 across 18 root packages. Under the unchanged
uncapped policy, source findings fell from 8,171 to 7,659 on Linux and from
6,787 to 6,272 on Windows. The scanner also reported the existing root SDK
replacement with varying duplicate counts; it was not credited toward the
reduction. Go token comparison confirmed that code and directives did not
change.

The following Revive cleanup closed 542 Linux-baseline occurrences and
518 Windows-baseline occurrences. It documented exported API and package
comments and renamed genuinely unused parameters to `_`, with no lint-policy
or suppression changes. Fresh uncapped scans fell from 7,672 to 7,119 on
Linux amd64 and from 6,284 to 5,754 on Windows amd64. The existing root SDK
replacement remained excluded from the credited reduction. Scoped package
tests and Windows cross-compilation passed for the changed packages.

#### DNS TCP listener deadline setup

At `7177cea`, the DNS TCP listener continued after either deadline
setter returned an error. The listener now ends only that connection,
before reading or dispatching a frame without a read deadline, or
writing a response without a write deadline. Unexpected setup errors
are logged at debug level; connection ownership and cleanup are
unchanged.

An in-memory stream reproduced both ignored errors and a failed read
deadline renewal with a second frame already buffered. The tests verify
the exact I/O sequence and output bytes, reservation release, and no
retry after a short write. The successful control retains two ordered,
length-prefixed replies on one connection.

Uncapped, duplicate-preserving `errcheck` reports for `pkg/dns` went
from **55 to 53** on both Linux and Windows amd64. Only the two unchecked
deadline calls were removed; no diagnostics were added. Shuffled DNS,
shared-listener and daemon tests, twenty focused race runs, related race
suites, scoped vet, Linux command builds, Windows amd64 compile-only
tests, and changed-line lint on both platforms passed. UDP, upstream DNS
transport, and unrelated lint findings are outside this batch.

#### Legacy winbind socket framed I/O

At `f77b22b`, the [legacy winbind serving loop](pkg/server/socket_server.go)
ignored read and write deadline failures and retried a response write that
returned zero bytes and no error. It now ends the affected session before
processing a frame without a fresh read deadline or writing without a
write deadline. Zero progress also ends the session. A positive partial
write without error still sends only the remaining bytes under the same
deadline; a write error never triggers another write.

The [synthetic stream controls](pkg/server/socket_server_test.go) reproduced
unchecked initial read/write setup, failure to stop on a buffered second frame,
and zero-progress retry. They check exact I/O order, dispatch counts, response
bytes and admission release. Controls also cover write deadline renewal,
a partial write with error, and two ordered replies with positive partial
progress. The standalone listener and translated query adapter share this
loop and retain their existing connection ownership. Optional sideband
probing, framing, request budgets, and native/SSSD codecs are unchanged.

Uncapped, duplicate-preserving `errcheck` reports for `pkg/server` went
from **75 to 73** on Linux amd64: exactly the two unchecked setters, with
no added findings. Windows amd64 remained **0 to 0** because the legacy
socket source is excluded. Scoped shuffled normal and fixed-seed race
suites, twenty focused race runs, vet, Linux command builds, Windows amd64
daemon test compilation, and Linux/Windows changed-line lint passed.
The host `wbinfo` integration suite requires its own setup and was not
run; no live directory was used.

#### Legacy LDAP constructor socket deadline

At `a9cefe7`, the legacy constructor
ignored failure to set its setup deadline after the protected transport
returned. It now closes the connection and returns the typed deadline error
before any remaining constructor authentication or client publication.
The existing deadline-clear check and transport, trust and credential
policies are unchanged. GSS-sealed transport authentication can already have
completed inside the transport before this constructor deadline is set.

A [private StartTLS fixture](pkg/ldapclient/ad_client_test.go) reproduced the
ignored error: the baseline sent an anonymous bind and published the client.
The regression checks the exact caller deadline, one dial, no bind or search
on install failure, and connection closure. A clear failure still discards
the bound client. The successful control cancels the setup context and then
reads over the same protected connection.

Uncapped, duplicate-preserving `errcheck` reports for `pkg/ldapclient` went
from **40 to 39** on Linux and Windows amd64, removing exactly the unchecked
deadline setter. Qualification used offline fixtures, not a live directory.
Shuffled LDAP client, transport, domain, proxy and daemon tests passed.
The four LDAP-related packages passed fixed-seed race count2, and the focused
regression passed twenty shuffled race repetitions. Scoped vet, Linux command
builds, Windows amd64 compile-only tests and changed-line lint on both
platforms also passed.

#### Legacy LDAP constructor cleanup errors

At `ec8a7f2`, the legacy constructor
discarded synchronous LDAP close errors on several failure paths, including
anonymous bind rejection and setup deadline clearing. Failed construction
now retains the setup cause and, when returned by LDAP close, the typed
cleanup cause. A successful close leaves the setup error unchanged.
Cancellation still interrupts the raw socket as before; this batch does not
change its error handling, transport policy, or successful client ownership.

The [private StartTLS fixture](pkg/ldapclient/ad_client_test.go) reproduced
both dropped errors. It checks that both causes survive, no client is
published, the socket closes once on the injected failures, and the
constructor neither redials nor sends an unexpected bind or search. The
successful control still reads over the same protected connection after
setup-context cancellation.

Uncapped, duplicate-preserving `errcheck` reports for `pkg/ldapclient`
went from **39 to 33** on Linux and Windows amd64, removing exactly six
unchecked constructor closes with no additions. Offline shuffled normal
tests, fixed-seed race count2, twenty focused shuffled race repetitions,
scoped vet, Linux command builds, Windows amd64 compile-only tests, and
changed-line lint on both platforms passed. No live directory was used.

#### Legacy LDAP password-authentication cancellation causes

At `87bbccd`, legacy password authentication
returned the standard context status but lost a custom cancellation cause
during bind-target lookup, auth-connection dial, or password bind. Callers
can now match both with `errors.Is`. Lookup cancellation retains its
bind-target error context. Cancellation still takes precedence over an
owned dial or bind error when the context is done, so teardown errors do
not replace it. Non-canceled LDAP results, trust policy, and connection
ownership are unchanged.

The [offline authentication controls](pkg/ldapclient/auth_contracts_test.go)
reproduced the loss at all three stages. They also cover an already-expired
deadline with a custom cause and no search or dial, ordinary cancellation,
success, invalid credentials, and server busy. The protected-wire tests
check that cancellation does not close the shared LDAP connection, send a
plaintext operation, or replay the password bind.

Shuffled normal tests, fixed-seed race count2, twenty focused shuffled race
runs, scoped vet, Linux command builds, Windows amd64 compile-only tests,
and changed-line lint on both platforms passed. Uncapped `errcheck` stayed
at **33** on both platforms, with identical diagnostic multisets.

#### Legacy LDAP password-bind deadline cleanup

At `d0e4d8f`, failure to install the dedicated [password-bind connection's
deadline](pkg/ldapclient/ad_client.go) closed the raw socket directly and
then closed it again through LDAP, discarding both cleanup errors. Setup
now closes through LDAP alone and retains the deadline error and any
synchronous close error. This occurs before the connection is returned or
a password bind is sent. The bind budget, TLS policy, and raw-socket
interrupt path for an in-flight bind are unchanged.

A [private StartTLS fixture](pkg/ldapclient/ad_client_test.go) reproduced the
double close and lost cleanup error against the baseline. It verifies one
dial, one close, both causes, and no bind on failure. The success control
performs one protected bind, and both cases check the installed operation
deadline and absence of plaintext LDAP operations.

Uncapped `errcheck` went from **33 to 31** on Linux and Windows amd64:
exactly the two unchecked closes were removed, with no additions.
Scoped shuffled normal tests, fixed-seed race count2, twenty focused
shuffled race runs, vet, Linux command builds, Windows amd64 compile-only
tests, and changed-line lint on both platforms passed offline.

#### Legacy LDAP proxy user-bind deadline cleanup

At `66e4505`, the [proxy user bind](pkg/ldapclient/proxy_bind.go) used the
raw-socket interrupt path when installing or clearing its bind deadline
failed. That produced two underlying closes and lost cleanup errors.
When setup still owns the connection, these failures now close it through
LDAP alone and preserve the deadline and synchronous close causes.
If cancellation already took ownership during deadline installation,
setup waits for that cleanup and does not close again.

[Private StartTLS controls](pkg/ldapclient/proxy_bind_test.go) reproduced
both failures and verify one dial and close, both causes, and no session
publication. Installation failure sends no bind; clearing failure follows
exactly one protected bind without replay. The existing controls retain
same-session search after successful handoff and prompt cancellation of a
blocked bind. TLS policy and bind-error classification are unchanged.

Scoped shuffled normal and fixed-seed race suites, twenty focused race
runs, vet, Linux command builds, Windows amd64 compile-only tests, and
Linux/Windows changed-line lint passed offline.

#### Legacy LDAP proxy user-bind cancellation at handoff

At `4209955`, the [proxy user bind](pkg/ldapclient/proxy_bind.go) could
return a session when cancellation arrived while clearing the bind
deadline. It now checks cancellation after the clear and before handing
off the connection. If canceled, it closes through LDAP and preserves the
context status, caller-supplied cause, and any deadline-clear or close
error. After a successful handoff, the bind context still does not own
the session.

The [StartTLS regression](pkg/ldapclient/proxy_bind_test.go) injects
cancellation during both a successful and a failed deadline clear. Each
case checks one dial, one protected bind, one close, and no returned
session. The existing successful-handoff test still searches on the
same socket after canceling the bind context.

Scoped shuffled normal and fixed-seed race suites, twenty focused race
repetitions, vet, Linux command builds, Windows amd64 compile-only tests,
and Linux/Windows changed-line lint passed offline.

#### Legacy LDAP proxy user-bind cancellation in flight

At `edafdf9`, canceling a [proxy user bind](pkg/ldapclient/proxy_bind.go)
waiting for its reply lost the caller's cause and interrupted the raw
socket again after the cancellation callback had finished. The bind now
joins the callback before returning both the context status and its cause.
If the callback was stopped before it could run, the bind still owns
cleanup and closes through LDAP. The [proxy credential classifier](pkg/ldapproxy/auth.go)
does not treat a cancellation cause carrying LDAP result 49 as a directory
rejection.

The [StartTLS regression](pkg/ldapclient/proxy_bind_test.go) checks no
returned session, one dial, one protected bind, no plaintext application
operations, and no repeated interrupt after the raw interrupt and TLS
close. A [classification control](pkg/ldapproxy/credentials_edges_test.go)
contrasts cancellation and deadline errors carrying result 49 with a
genuine LDAP rejection. The successful handoff control still searches
on the same socket after cancellation of the bind context.

Scoped shuffled normal and fixed-seed race suites, twenty focused race
repetitions, vet, Linux command builds, Windows amd64 compile-only tests,
and Linux/Windows changed-line lint passed offline.

#### Legacy LDAP retained proxy search cancellation

At `d437f15`, an already-canceled or expired [retained proxy search](pkg/ldapclient/proxy_bind.go)
registered a socket-close callback and retired a usable session without
sending a search. In-flight cancellation bypassed the session's close
guard, so a later explicit close interrupted the socket again. Both
paths lost the caller's custom context cause.

An already-done context now returns its status and cause without
touching the socket. Cancellation observed by an admitted search retires
the session through the same close guard as explicit cleanup. The search
joins a started callback before returning. If completion stops the
callback and did not report cancellation, the original result stands.

[Private StartTLS controls](pkg/ldapclient/proxy_bind_test.go) verify a
same-socket search after either pre-canceled case, and retirement before
an interrupted search returns. Each fixture sees one dial, one bind, one
search and no plaintext LDAP operations. The underlying close count
remains one raw interrupt plus one TLS-owned close, even after explicit
session cleanup. Uncapped LDAP-client `errcheck` diagnostics were
unchanged (31 on both Linux and Windows, with identical multisets).

Offline qualification passed: shuffled normal and fixed-seed race suites
for the LDAP client, domain and LDAP proxy; twenty focused race runs;
focused automount tests; vet; Linux command builds; Windows amd64
compile-only tests; and Linux/Windows changed-line lint.

#### Legacy LDAP proxy user-bind cancellation before dispatch

At `0e0a6b0`, cancellation during [proxy bind deadline installation](pkg/ldapclient/proxy_bind.go)
could race synchronous setup cleanup. A failed setter could hide the
context status and caller cause; even a successful setter could hand a
canceled attempt to the bind path. In both cases the interrupt callback
could take ownership before a password bind actually needed interrupting.

Setup now retains ownership until deadline installation and the subsequent
cancellation check succeed. If either fails, it closes through LDAP and
preserves the context status, caller cause, deadline error, and synchronous
close error as applicable. The interrupt callback still drains an in-flight
bind, and cancellation during deadline clearing still prevents handoff.

[Private StartTLS controls](pkg/ldapclient/proxy_bind_test.go) inject
cancellation during both successful and failing deadline installation.
Each sees one dial, one close, no LDAP bind or plaintext application
operation, no returned session, and all applicable typed causes. The
deadline-clear cases still see exactly one protected bind and no handoff.

Offline qualification passed: shuffled normal and fixed-seed race suites
for the LDAP client, domain and LDAP proxy; twenty focused race repetitions;
vet; Linux command builds; Windows amd64 compile-only tests; and changed-line
lint on both platforms. Uncapped LDAP-client `errcheck` diagnostics were
unchanged (31 on both platforms, with identical multisets).

#### Legacy LDAP proxy user-bind cancellation during transport setup

At `f183fc7`, [proxy user bind](pkg/ldapclient/proxy_bind.go) returned
protected transport errors unchanged. When the transport reported the
caller's cancellation or deadline, this dropped a custom context cause
before password bind setup could report it. The bind now adds that cause
only when the transport error already matches the caller's context
status. It keeps the original error chain, including any cleanup error.
An independent transport failure does not become a cancellation error
merely because the context also finished.

[Offline controls](pkg/ldapclient/proxy_bind_test.go) cover an already
expired context (zero dials), cancellation during dial and StartTLS
(one dial each), and an independent dial failure racing cancellation.
The StartTLS fixture stops at its first write and verifies that the
transport's cleanup error remains discoverable. No case returns a
session or sends a password bind.

Shuffled normal and fixed-seed race suites for the LDAP client, domain,
and LDAP proxy passed, as did twenty focused race runs, vet, Linux
command builds, Windows amd64 compile-only tests, and Linux/Windows
changed-line lint. Uncapped LDAP-client `errcheck` remained at 31 on each
platform, with the same multiset as the pre-change baseline.

#### Legacy LDAP password-bind cancellation cleanup ownership

At `dfc61d0`, legacy password authentication
joined the cancellation callback but then unconditionally closed the
dedicated bind connection again. The callback had already interrupted
the raw socket and closed the LDAP/TLS owner, so the deferred close issued
a second raw interrupt. Authentication now closes the connection itself
only when it stops the callback before it starts; otherwise it waits for
the callback to finish. The raw interrupt still precedes LDAP close so
it can unblock a request write. Authentication results and the shared
lookup session's ownership are unchanged.

The [StartTLS regression](pkg/ldapclient/auth_contracts_test.go) reproduced
three underlying close calls after canceling a bind waiting for its reply.
Cancellation and the successful control now each record one dedicated
dial, one password bind, one raw interrupt, and one TLS-owned close.
The cancellation status and caller cause remain discoverable, there are
no plaintext LDAP operations, and the shared lookup connection stays open.

Twenty focused race repetitions (including the blocked-write control),
shuffled normal and race LDAP client, domain and LDAP proxy suites, scoped
vet, Linux command builds, Windows amd64 compile-only tests, and
Linux/Windows changed-line lint passed. No live directory was used.

#### Legacy LDAP password-bind setup error provenance

At `d43a6e5`, legacy password authentication
replaced a dedicated connection setup failure with the caller's context
status whenever the context had finished. This hid independent dial
failures and discarded cleanup errors even when setup reported actual
cancellation. Authentication now keeps the setup error chain and adds
the caller's custom cause only when that chain matches the caller's
context status. The bind and shared lookup ownership are unchanged.

[Offline regressions](pkg/ldapclient/auth_contracts_test.go) reproduced
both failures: a dial cancels the caller but returns an independent
error, and a verified StartTLS socket reports cancellation while
installing the password-bind deadline and fails during cleanup. Each
attempt dials once; the second closes once and sends no LDAP operations
after StartTLS. Both leave the shared lookup connection open. Existing
controls still preserve the custom cause for a canceled dial and a
pre-expired lookup.

Twenty focused race repetitions, shuffled normal and race LDAP client,
domain and LDAP proxy suites, Go diagnostics, scoped vet, Linux command
builds, Windows amd64 compile-only tests, and Linux/Windows changed-line
lint passed. No live directory was used.

#### Legacy LDAP password-bind cancellation during deadline installation

At `303b841`, successful installation of the dedicated password-bind
deadline could hand a connection to the bind path even though the
context was canceled during the setter. The bind path then raced its
asynchronous interrupt and discarded the synchronous cleanup error.
The connection constructor now checks the
context after a successful install. On cancellation it closes through
the LDAP owner and returns an error without handing off the connection.
Once setup has completed, in-flight cancellation still uses the raw
interrupt to unblock writes. A failed deadline setter still returns its
own error chain.

The [offline StartTLS regression](pkg/ldapclient/auth_contracts_test.go)
observed two underlying closes and a missing close error on baseline
when the setter succeeded. Both the successful and failing setter
cases now verify one dedicated dial, one close, no LDAP operations
after StartTLS, an untouched shared lookup session, and preservation of
the context status, caller cause, and injected close error.

Focused normal tests and twenty focused race repetitions passed,
including the blocked-bind-write control. Shuffled LDAP client, domain,
and LDAP proxy suites passed normally and under race detection. Go
diagnostics, scoped vet, Linux command builds, Windows amd64
compile-only tests, and Linux/Windows changed-line lint also passed.

#### Legacy LDAP proxy user-bind rejection cleanup

At `3b5856c`, the [proxy user bind](pkg/ldapclient/proxy_bind.go)
interrupted the raw socket after a failed bind had already returned and
discarded the LDAP close error. This path now closes through the LDAP
owner and retains any synchronous close error alongside the original
bind error. In-flight cancellation still interrupts the raw socket so
blocked writes can drain. Only successful binds can hand off a session.

The [offline StartTLS regression](pkg/ldapclient/proxy_bind_test.go)
reproduced two underlying closes and a missing close error on baseline.
It now verifies one dial, one protected password bind, one close, no
plaintext LDAP operations, and no returned session. LDAP result 49
remains discoverable alongside the injected close error.

Focused bind tests and twenty focused race repetitions passed,
including the hung-bind and blocked-write controls. Shuffled LDAP
client, domain, and LDAP proxy suites passed normally and under race
detection. Go diagnostics, scoped vet, Linux command builds, Windows
amd64 compile-only tests, and Linux/Windows changed-line lint passed.

#### Legacy LDAP password-bind cleanup after completion

At `86aed40`, legacy password authentication
interrupted the raw socket even when the bind had already returned and
the cancellation callback had not started. It now closes through LDAP
in that case. If the callback has started, authentication still joins
it, and the callback still interrupts the raw socket before closing
LDAP so blocked writes can drain.

Synchronous close failures are logged without connection or credential
details and do not replace the authentication result. In particular,
joining a transport close failure to a directory rejection would let
the router classify a confirmed rejection as a transport failure.

The [StartTLS controls](pkg/ldapclient/auth_contracts_test.go) reproduced
two underlying closes on success, invalid credentials, and server busy.
Each now uses one dial, one protected password bind, and one close.
Injected close failures leave success and result 49 unchanged.
Cancellation while waiting for the reply still uses one raw interrupt
and one TLS-owned close. No plaintext operations reach the peer, and
the shared lookup connection stays open.

Shuffled normal and race suites for the LDAP client, domain, handlers,
and LDAP proxy passed, as did twenty focused race repetitions including
the blocked-write control. Go diagnostics, scoped vet, Linux command
builds, Windows amd64 compile-only tests, and Linux/Windows changed-line
lint passed. No live directory was used.

#### Legacy LDAP bounded machine-read cancellation causes

At `5f16f20`, [bounded machine reads](pkg/ldapclient/proxy_read.go)
returned the standard context status but dropped the caller's custom cause,
both at admission and while waiting on a protected reply. The read now
retains both. It attaches the cause to an in-flight error only when
that error already matches the caller's context status; a completed
result or independent LDAP or transport failure is not replaced.

The [wire regression](pkg/ldapclient/proxy_read_test.go) reproduced all
three losses (pre-canceled proxy read, expired machine read, and
cancellation after dispatch) over both verified TLS and GSS sealing.
It checks exact protected search and authentication counts, no plaintext
operations, and a successful same-session search after interruption.
Directory denial and explicit session close retain their LDAP statuses.

Shuffled normal and race suites for the LDAP client, domain, LDAP proxy,
automount, and join passed offline, as did twenty focused race runs.
Go diagnostics, scoped vet, Linux command builds, Windows amd64
compile-only tests, and Linux/Windows changed-line lint passed.

#### Legacy LDAP domain failover cancellation causes

At `8db7c26`, the [domain LDAP read coordinator](pkg/domain/domain.go)
dropped the caller's custom context cause before admission, after
connection recovery, and while draining a canceled read. It now
preserves the context status and cause at each boundary, without
replacing errors returned by the hedge runner or changing candidate
selection and health feedback.

[Offline regressions](pkg/domain/failover_test.go) reproduced the loss
with pre-canceled and expired contexts, cancellation inside the recovery
factory, and cancellation after dispatch. The first three cases submit
no search. The in-flight case uses two candidates with hedging disabled:
it submits one search attempt, publishes no result or endpoint failure,
and joins the worker and releases its lease before returning. Existing
successful hedging and independent failure aggregation controls still
pass.

Shuffled normal and race suites for the domain, LDAP client, and LDAP
proxy passed, as did twenty focused race repetitions. Go diagnostics,
scoped vet, Linux command builds, Windows amd64 compile-only tests,
and Linux/Windows changed-line lint passed.

#### Legacy LDAP read reservations abandoned before launch

At `9f62006`, the [domain LDAP read coordinator](pkg/domain/domain.go)
borrowed the selected client and reserved a router attempt before
handing the work to the hedge runner. If cancellation stopped the
runner between reservation and worker launch, the worker never ran
its cleanup. This could strand the client lease and leave a backoff
probe marked in progress.

The coordinator now releases reservations that no worker claimed,
after the runner has joined all started workers. It finishes an
abandoned router attempt as canceled, without publishing an endpoint
failure or success. Started workers keep their existing cleanup and
feedback responsibilities; candidate order and retry rules are unchanged.

[Deterministic offline tests](pkg/domain/failover_test.go) reproduced the
stranded lease and probe, then verified zero started attempts, no
health change, and immediate probe re-admission. A sequential failover
control verifies that cleanup is not repeated for a started worker
when the second reservation is canceled before launch.

Shuffled normal and race suites for the domain, LDAP client, and LDAP
proxy passed, as did twenty focused race repetitions. Go diagnostics,
scoped vet, Linux command builds, Windows amd64 compile-only tests,
and Linux/Windows changed-line lint passed.

#### Legacy domain password authentication canceled before dispatch

At `f170443`, [domain password authentication](pkg/domain/winbind.go)
returned only the standard status for an already-done request and
reported LDAP unavailable when cancellation interrupted connection
recovery. Before dispatch it now returns both the context status and
the caller's cause. If cancellation is observed after reserving a
candidate but before invoking authentication, the coordinator releases
the lease and finishes the router attempt as canceled.

[Offline tests](pkg/domain/auth_failure_test.go) reproduced the
pre-canceled, expired, and recovery cases through the public domain
entry point. The recovery fixture runs once, without retaining a
client lease or changing endpoint health. A completed rejection still
returns the original verdict even if cancellation arrives before the
coordinator returns; the password is not retried on another candidate.

Shuffled normal and race suites for the domain, LDAP client, and
handlers passed, as did twenty focused race repetitions. Go
diagnostics, scoped vet, Linux command builds, Windows amd64
compile-only tests, and Linux/Windows changed-line lint passed.

#### Legacy winbind metadata lookup admission

At `f269f70`, [name, SID, and computer SID lookups](pkg/domain/winbind.go)
returned only the standard status when the request was already done. These
admission checks now preserve the caller's cause alongside the standard
status and still return before cache lookup or LDAP dispatch. Input validation,
cache authority, ambiguity checks, and LDAP fallback are unchanged.

The [offline regression](pkg/domain/query_metadata_test.go) reproduced the
loss for both custom cancellation and custom deadline expiry on all three
entry points. A live-context control verifies the expected identity from
the warm cache; all six canceled calls must return no identity and match both
errors with `errors.Is`. Shuffled normal and race suites for the domain,
handlers, and LDAP adapter passed, as did twenty focused race repetitions,
Go diagnostics, scoped vet, Linux command builds, Windows amd64 compile-only
checks, and Linux/Windows changed-line lint.

#### Legacy cache checkpoint validation cancellation

At `337b8f9`, [checkpoint validation](pkg/domain/query_scope.go) returned
only the standard context status after a checkpoint had been captured.
The returned check now preserves the caller's cause as well, including
when invoked through `QueryFence`. Checkpoint capture and the validation
order for store replacement, revision, policy, and expiry are unchanged.

[Offline tests](pkg/domain/query_expiry_test.go) reproduced cause loss for
custom cancellation and deadline expiry, and through a fence canceled after
capture. A checkpoint remains usable with a fresh context after both setup
and validation contexts have been canceled. The existing write and
attribute-expiry tests still reject stale data.

Shuffled normal and race suites for the domain, handlers, and LDAP adapter,
twenty focused race repetitions, Go diagnostics, scoped vet, Linux command
builds, Windows amd64 compile-only checks, and Linux/Windows changed-line
lint passed.

#### Legacy cache checkpoint capture cancellation

At `ffcf4e0`, [identity snapshot capture](pkg/domain/identity_candidates.go)
returned only the standard status when cancellation was observed on entry,
while waiting for a shared build, or during a store scan. Capture now
preserves the caller's cause in all three cases without replacing independent
store errors. The coordinator checks cancellation under the snapshot lock
before reusing or claiming a snapshot and before publishing a completed build.

[Offline tests](pkg/domain/identity_cancellation_test.go) reproduced the
three cause-loss paths and cover cancellation at publication. An expired
caller starts no build; a canceled waiter leaves the existing builder in
charge. A canceled build leaves no snapshot, and a fresh caller can rebuild
and validate a complete checkpoint.

Shuffled normal and race suites for the domain, handlers, and LDAP adapter,
twenty focused race repetitions, Go diagnostics, scoped vet, Linux command
builds, Windows amd64 compile-only checks, and Linux/Windows changed-line
lint passed.

#### Legacy cached identity candidate cancellation

At `291e47d`, [indexed candidate reads](pkg/domain/identity_candidates.go)
and the [bounded scan fallback](pkg/domain/identity.go) dropped custom
cancellation causes. The indexed path could also return collected entries
with a cancellation error at its final check. Both paths now preserve the
standard status and custom cause, without returning candidates on
cancellation. Independent storage errors and revision checks retain their
existing precedence.

[Offline tests](pkg/domain/identity_candidates_test.go) reproduced cause
loss during an indexed record read, at indexed result publication, and at
the end of an over-budget fallback scan. Live controls return the same
candidate on both paths; an independent corruption error remains distinct.
Shuffled normal and race suites for the domain, handlers, and LDAP adapter,
twenty focused race repetitions, Go diagnostics, scoped vet, Linux command
builds, Windows amd64 compile-only checks, and Linux/Windows changed-line
lint passed.

#### Legacy cached POSIX point-read cancellation

At `b1dc260`, user/group name lookup admission and the final checks for
[cached POSIX mappings](pkg/domain/identity.go) returned only the
standard context status. The [name lookup entry points](pkg/domain/query.go)
and cached result checks now preserve the caller's cause as well. A cache
miss canceled at the final check still blocks LDAP fallback. Independent
mapping errors, revision checks, and validation order are unchanged.

[Offline tests](pkg/domain/identity_cancellation_test.go) reproduced the
lost cause at name lookup admission and before returning cached user,
group, UID/GID, and SID mapping results. Live controls return the expected
result shape, and a live miss still permits fallback. Shuffled normal and
race suites for the domain, handlers, and LDAP adapter, twenty focused
race repetitions, Go diagnostics, scoped vet, Linux command builds,
Windows amd64 compile-only checks, and Linux/Windows changed-line lint
passed.

#### Legacy strict member-name resolution cancellation

At `206e993`, [strict member-name resolution](pkg/domain/query_scope.go)
dropped caller-supplied causes at admission and could still access the
cache if cancellation arrived after admission. The cache read now uses
the request context, and cancellation checks preserve both the standard
status and the caller's cause through result publication. The selected
store, strict member validation, and LDAP fallback criteria are unchanged.

[Offline tests](pkg/domain/query_scope_test.go) reproduced the loss at
admission and publication and showed a canceled request touching a closed
store. The live controls still resolve the authoritative cached member
and reject invalid members and corrupt records. Shuffled normal and race
suites for the domain, handlers, and identity query service, twenty
focused race repetitions, Go diagnostics, scoped vet, Linux command
builds, Windows amd64 compile-only checks, and changed-line lint passed.

#### Legacy domain and computer metadata cancellation

At `7a489b3`, NetBIOS name and domain SID admission returned only the
standard context status, and cache scans for those fields and the computer
SID dropped custom cancellation causes. The [metadata readers](pkg/domain/metadata.go)
and [computer SID lookup](pkg/domain/winbind.go) now preserve both errors.
NetBIOS name and domain SID also check cancellation under the summary lock
before publishing. Independent storage and mapping errors, cache revision
checks, and LDAP fallback criteria are unchanged.

[Offline tests](pkg/domain/query_metadata_test.go) reproduced the cause
loss and cover expired admission, cancellation at scan entry and result
publication, and unchanged warm-cache results for all three reads.
Shuffled normal and race suites for the domain, handlers, and LDAP adapter,
twenty focused race repetitions, Go diagnostics, scoped vet, Linux command
builds, Windows amd64 compile-only checks, and changed-line lint passed.

#### Legacy POSIX enumeration cancellation

At `c98febf`, [POSIX user and group enumeration](pkg/domain/posix_enumeration.go)
dropped caller-supplied causes at index warm-up, cache scan completion,
row conversion, and result publication. Both lists now return no rows
when cancellation is reported at those boundaries and preserve both
the standard context status and the caller's cause. Shared name-only
warm-up, independent storage and mapping failures, revision checks, and
LDAP fallback criteria are unchanged.

[Offline regressions](pkg/domain/posix_enumeration_test.go) reproduced the
cause loss at all four boundaries, while waiting for the occupied group
warm-up gate, and on a canceled cache miss. The tests verify that the
canceled waiter leaves the gate held and that a canceled miss skips LDAP
fallback. Uncanceled controls distinguish a populated cache, an
authoritative empty list, and a true miss. Shuffled normal and race
suites for domain, handlers, and identity query, twenty focused race
repetitions, Go diagnostics, scoped vet, Linux command builds, Windows
amd64 compile-only checks, and Linux/Windows changed-line lint passed.

#### Legacy name inventory cancellation

At `458749c`, [name-only user and group enumeration](pkg/domain/enumeration.go)
returned only the standard context status from several cache and warm-up
boundaries. Timed and untimed calls now preserve the caller's cause as
well as the standard status and return no list on cancellation. Cache
misses check cancellation before and after LDAP client selection, before
starting a search. Eligibility rules, shared warm-up, cache writes, and
independent storage and LDAP errors are unchanged.

[Offline regressions](pkg/domain/enumeration_test.go) reproduced the
cause loss at admission, cached reads, result publication, and on an
empty-cache path. Uncanceled controls returned the cached rows and the
original no-client error. Shuffled normal and race suites for domain,
handlers, and identity query, twenty focused race repetitions, Go
diagnostics, scoped vet, Linux command builds, Windows amd64 compile-only
checks, and Linux/Windows changed-line lint passed.

#### Legacy POSIX group membership cancellation

At `bdac05a`, [legacy user-to-group lookup](pkg/domain/timing.go)
discarded custom cancellation causes at cached result publication. Its
member-record read also detached from the request and could report an
ordinary miss instead of cancellation. Timed and untimed calls now pass
the request through the existing global-store read, preserve the
standard status and custom cause, and discard results on observed
cancellation. They check cancellation before LDAP fallback and before
publishing successful LDAP results to the hint index. Membership
validation, store selection, and independent errors are unchanged.

[Offline regressions](pkg/domain/timing_test.go) reproduced the cause
loss and the missed post-read cancellation, with uncanceled hit and
miss controls. Shuffled normal and race suites for domain, handlers,
and identity query, twenty focused race repetitions, Go diagnostics,
scoped vet, Linux command builds, Windows amd64 compile-only checks,
and Linux/Windows changed-line lint passed.

#### Legacy cache refresh cancellation

At `0888100`, the legacy refresh worker could enter the search callback
with an already expired context, drop custom cancellation causes, and
apply a page to the local cache when cancellation arrived between the
connection check and acquiring the commit lock. The
[refresh worker](pkg/domain/refresh.go) now preserves cancellation causes,
checks cancellation under the commit lock, and passes its work context
through the full-refresh pruning scan. Earlier committed pages are not
rolled back; an interrupted refresh does not advance its checkpoint
when cancellation is observed before checkpoint publication.

[Scripted offline tests](pkg/domain/refresh_test.go) reproduced the
admission, page-reply, and page-commit failures and verify that a
canceled page leaves the original record and checkpoint intact.
Shuffled normal and race suites for domain, handlers, and identity
query, twenty focused race repetitions, scoped vet, Linux command
builds, Windows amd64 compile-only checks, and Linux/Windows changed-line
lint passed. Go diagnostics reported only a pre-existing modernization
hint outside the change.

#### Legacy DN-to-POSIX ID cancellation

At `409aacf`, DN-to-UID and DN-to-GID lookups dropped custom cancellation
causes, and the detached cache read could turn a canceled miss into an
identity-not-found error. The [DN resolver](pkg/domain/member_resolver.go)
now carries the request context through the existing global-store read,
checks cancellation before issuing an LDAP search, and preserves both the
standard context status and the caller's cause. Class and uniqueness
checks, store selection, independent errors, and best-effort DN-to-name
resolution are unchanged.

[Offline tests](pkg/domain/member_resolver_test.go) reproduced the
admission and miss failures and cover cancellation at cached result
publication for user UID, primary GID, and group GID. Shuffled normal and
race suites for domain, handlers, and identity query, twenty focused race
repetitions, Go diagnostics, scoped vet, Linux builds, Windows amd64
compile-only checks, and Linux/Windows changed-line lint passed.

#### Best-effort DN-to-name cancellation

At `7720eb8`, a canceled DN-to-sAMAccountName lookup could suppress the
returned name but still queue verification or update a cache hint. The
resolver now passes the request context
to both durable point reads, checks cancellation under the verification
queue lock, and checks before admitting a hint update or starting an
LDAP search. It still returns an empty string on cancellation and keeps
the same lookup order, store selection, and background verification.
Cancellation cannot interrupt a synchronous store read or undo an
already-admitted side effect.

Offline tests cover cancellation
before and after a durable read and at verification and hint admission,
with uncanceled controls for the exact queued DN and cached name.
Shuffled normal and race suites for domain, handlers, and identity query,
twenty focused race repetitions, Go diagnostics, scoped vet, Linux
command builds, Windows amd64 compile-only tests, and Linux/Windows
changed-line lint passed.

#### Background DN-index verification shutdown

At `49c96aa`, a cache-first DN lookup could still queue verification
after `Close`, and the verification batch had no domain cancellation
boundary. Its LDAP fallback could keep `Close` waiting for the search
timeout. The worker now registers
against the stop fence and uses the domain lifecycle context, not the
context of the request that queued the work. [Close](pkg/domain/domain.go)
discards the pending queue and throttle history. An active batch checks
for shutdown before starting another item or publishing hint updates.
Foreground cached lookups, verification order, and throttle timing are
unchanged. Cancellation does not interrupt a synchronous cache read or
roll back a hint update already admitted.

Offline tests reproduced the
post-stop admission and stale-hint update, and held a single verification
search unanswered on a loopback StartTLS peer to check that `Close`
cancels and joins the batch without waiting for the LDAP operation
timeout. Shuffled normal and race suites for domain, handlers, and
identity query, twenty focused race repetitions, Go diagnostics, scoped
vet, Linux builds, Windows amd64 compile-only tests, and Linux/Windows
changed-line lint passed.

#### DN verification throttle expiry

At `b847070`, the DN verifier retained one throttle timestamp for every
distinct DN it had processed until the domain closed. Each
verification batch now removes expired
timestamps under the queue lock, even when no work is pending. A DN
remains suppressed for two minutes after it is dequeued, and becomes
eligible at the exact two-minute boundary. Pending queue admission and
the number of entries processed per tick are unchanged.

A synthetic-clock regression
reproduced the retention and checks the boundary against a timestamp
one nanosecond newer. Shuffled normal and race suites for domain,
handlers, and identity query, twenty focused race repetitions, Go
diagnostics, scoped vet, Linux builds, Windows amd64 compile-only tests,
and Linux/Windows changed-line lint passed.

#### Single DN verification worker per domain

At `c7ab6a4`, repeated startup could register multiple DN verification
workers on the same domain. Each worker had its own ticker, so the first
tick could dequeue more than the intended 256 DNs. The
startup guard now allows only one
worker per domain lifecycle, including across request-scoped views,
under the same lock that fences startup against shutdown.

The offline regression reproduced
257 dequeues on the first tick. It now verifies that concurrent starts
dequeue 256 DNs on the first tick and leave the last DN for the next
tick. Shuffled normal and race suites for domain, handlers, and identity
query, twenty focused race repetitions, scoped vet, Linux builds,
Windows amd64 compile-only tests, and Linux/Windows changed-line lint
passed.

#### Bounded pending DN verification

At `499f69a`, the per-tick batch limit did not limit the pending
backlog. The verifier now admits at
most 1,024 pending DNs per domain. When full, it skips new verification
requests without evicting queued DNs or changing the foreground lookup
result. A later cache hit can queue a skipped DN once there is room.
The batch size, throttle, and separate LDAP cache sync loop are
unchanged.

An offline regression reproduced
admission of a 1,025th DN. It now checks the exact cap, the cached name
returned at capacity, and readmission after one slot opens. Shuffled
normal and race suites for domain, handlers, and identity query, twenty
focused race repetitions, Go diagnostics, scoped vet, Linux builds,
Windows amd64 compile-only tests, and Linux/Windows changed-line lint
passed.

#### FIFO DN verification

At `f7a9467`, the verifier selected pending DNs in map iteration order,
so newer work could overtake older admissions. The
verifier now takes DNs in admission
order. A duplicate hit does not change a DN's position. The 1,024-entry
cap, skip-new policy, 256-entry tick limit, dequeue-based throttle, and
separate LDAP cache sync loop are unchanged.

An offline regression reproduced
an older DN being skipped in the first batch. It now checks the
256-entry boundary, duplicate admission, and that a new arrival stays
behind a DN left from the previous batch. Shutdown coverage checks that
the ordered backlog is cleared. Shuffled normal and race suites for
domain, handlers, and identity query, twenty focused race repetitions,
scoped vet, Linux command builds, Windows amd64 compile-only tests, and
Linux/Windows changed-line lint passed.

#### Validate DN verification replies before caching

At `28d8d1c`, the LDAP fallback applied the first result's name and POSIX
ID hints to the requested DN, and the general searcher could cache all
returned objects before the verifier inspected the reply. The
verifier now requires one entry with a
matching parsed DN and no referrals before updating either the projected
object cache or the requested DN's hints. The base-object search,
attribute projection, LDAP counter, and best-effort writes for valid
replies are retained. The separate LDAP cache sync loop is unchanged.

A loopback StartTLS regression
reproduced both incorrect hint updates and unexpected durable objects
for wrong-DN and multi-entry replies. It also checks empty results,
referrals accompanying an entry, and acceptance of an equivalent DN
with different case and escaping. Shuffled normal and race suites for
domain, handlers, and identity query, twenty focused race repetitions,
Go diagnostics, scoped vet, Linux command builds, Windows amd64
compile-only tests, and Linux/Windows changed-line lint passed.

#### Validate live DN-to-name replies before caching

At `411d254`, the foreground DN-to-name fallback still accepted the first
LDAP result and cached returned objects before checking their identity.
The resolver now shares the verifier's
base-object reply validation: exactly one matching parsed DN and no
referrals are required before updating the projected object cache or
publishing a name hint. Cache-first lookup order, the request projection,
and the lowercase string-only return contract are unchanged.

A loopback StartTLS regression
reproduced incorrect returns and writes for wrong-DN, multi-entry, and
referral replies. It also checks empty results, equivalent DN spelling,
and one search per lookup. Shuffled normal and race suites for domain,
handlers, and identity query, twenty focused race repetitions, Go
diagnostics, scoped vet, Linux command builds, Windows amd64 compile-only
tests, and Linux/Windows changed-line lint passed.

#### Validate POSIX DN base replies before caching

At `2c588b6`, the live UID/GID-by-DN lookup cached base-search entries
before checking response cardinality or DN identity. A reply with a
matching entry and a referral could also return a GID. The
resolver now uses the shared base-object
validation before projected-cache admission. Missing or ambiguous
entries keep their typed errors; a referral accompanying a successful
search is an invalid mapping. LDAP errors and context causes are retained.
The existing projection, POSIX attribute and class checks, and reverse
lookups are unchanged.

A loopback StartTLS regression
reproduced cache writes for wrong-DN and multi-entry replies and the
incorrect success for a referred reply. It also checks a reply with no
entry and successful primary GID resolution, each with one base search.
Shuffled normal and race suites for domain, handlers, and identity query,
twenty focused race repetitions, Go diagnostics, scoped vet, Linux
command builds, Windows amd64 compile-only tests, and Linux/Windows
changed-line lint passed.

#### Reject incomplete SID and POSIX mapping replies

At `518a171`, the [shared mapper](pkg/sidmapper/mapper.go) could accept a
matching entry alongside an LDAP search reference as proof of uniqueness.
The mapper now returns a typed invalid-mapping error on a successful
search with any references, before inspecting entries or making another
reverse query. It does not follow references. Complete replies and LDAP
search errors keep their existing handling.

The [offline regression](pkg/sidmapper/mapper_test.go) reproduced the
incorrect success on both the POSIX ID and SID reverse searches. It
checks the typed error and exact search counts, including the complete
two-search success case. Shuffled normal and race tests for the mapper
and affected consumers, twenty focused race repetitions, Go diagnostics,
scoped vet, Linux command builds, Windows amd64 compile-only tests, and
Linux/Windows changed-line lint passed. This change did not prevent the
persistent searcher from admitting entries before mapper validation.

#### Skip cache admission for LDAP replies with search references

At `a4ae543`, the [persistent searcher](pkg/ldapclient/persistent_searcher.go)
could cache entries from a successful reply even when it contained search
references. It now skips cache admission for that reply. The caller still
receives the original entries, references, and controls and decides whether
the reply is usable. This change does not purge existing cached records,
roll back earlier writes, or change the sync worker.

An [offline wire regression](pkg/ldapclient/persistent_searcher_test.go)
reproduced the write in a temporary durable store. It verifies that a
reply with an entry and a reference returns both without caching the entry,
while the equivalent reference-free reply still populates the cache.
The existing cache-write failure regression still passes. Affected
shuffled normal and race suites, twenty focused race repetitions,
Go diagnostics, scoped vet, Linux command builds, Windows amd64
compile-only tests, and Linux/Windows changed-line lint passed.

#### Reject search references in singleton LDAP lookups

At `f845350`, the shared [singleton validator](pkg/ldapattr/identity.go)
could accept an entry from an incomplete search. It now rejects replies
with search references as `ErrInvalidMapping` before counting entries.
A reference-only reply is not evidence that the identity is absent.
The SID/POSIX mapper uses the same validator and retains its prior error
behavior. Reference-free replies, raw LDAP searches, and paging are unchanged.

The [offline membership regression](pkg/sidlookup/incomplete_test.go)
reproduced success when either the initial SID lookup or the `tokenGroups`
base read returned an entry with a reference. It checks that neither
returns SIDs, that the error identifies the affected field, and that
the initial failure stops the second search. A reference-free control
still returns both SIDs. Affected shuffled normal and race suites,
twenty focused race repetitions, Go diagnostics, scoped vet, Linux
command builds, Windows amd64 compile-only tests, and Linux/Windows
changed-line lint passed.

#### Reject incomplete LDAP alias membership replies

At `d6d24d8`, the legacy [alias expansion](pkg/sidlookup/lookup.go)
could return partial or empty success when the final group search
contained continuation references. It now returns `ErrInvalidMapping`
before filtering group entries and does not follow the references.
Reference-free results retain the existing filtering, deduplication,
and empty-set behavior. Search errors retain their causes.

The [offline regression](pkg/sidlookup/incomplete_test.go) reproduced both
false successes and checks the typed error, absence of partial results,
and exact search count. Reference-free matching and empty replies
remain successful. Affected shuffled normal and race suites, twenty
focused race repetitions, Go diagnostics, scoped vet, Linux command
builds, Windows amd64 compile-only tests, and Linux/Windows changed-line
lint passed.

#### Validate legacy supplementary group reply DNs

At `47131b7`, the legacy supplementary group lookup
could accept an unrelated group if both the `memberOf` lookup and the
reverse GID lookup returned that same group. It now compares the parsed
reply DN with the referenced DN before checking security flags or POSIX
attributes. A mismatch returns `ErrInvalidMapping` for `memberOf` without
returning partial GIDs or issuing the reverse query. Equivalent case and
escape spellings still match. Search scope, projections, and reverse
uniqueness checks are unchanged.

The [offline regression](pkg/sidlookup/lookup_test.go) reproduced the
wrong GID and an unnecessary reverse search for a reply with an empty
DN. It verifies exact search counts and the equivalent-DN success case.
Affected shuffled normal and race suites, twenty focused race repetitions
including the legacy wire suite, Go diagnostics, scoped vet, Linux command
builds, Windows amd64 compile-only tests, and Linux/Windows changed-line
lint passed.

#### Deduplicate equivalent supplementary group DNs

At `8e98134`, the supplementary group lookup
could validate two spellings of the same group DN, then report a GID
conflict because deduplication compared the raw strings. Deduplication
now uses the same parsed DN comparison as reply validation. Distinct
groups sharing a GID still return `ErrAmbiguousMapping`. Search order
and counts are unchanged.

The [offline regression](pkg/sidlookup/lookup_test.go) reproduced the
false conflict and verifies one returned GID, two membership reads,
and one reverse query after the initial user search. The existing
wire test still rejects a genuine conflict. Affected shuffled normal
and race suites, twenty focused race repetitions, Go diagnostics,
scoped vet, Linux command builds, Windows amd64 compile-only tests,
and Linux/Windows changed-line lint passed.

#### Reject invalid supplementary membership DNs before searching

At `c1377cd`, an empty or malformed `memberOf` DN triggered a group
search. An empty reply then reported `ErrIdentityNotFound`, masking
the invalid mapping. The legacy lookup
now validates each membership DN before issuing its search and reuses
the parsed DN for reply validation and GID deduplication. Valid
memberships keep their existing filters, search order, and counts.

The [offline regression](pkg/sidlookup/lookup_test.go) reproduced both
cases and verifies `ErrInvalidMapping` for `memberOf`, no GIDs, and
only the initial user search. Affected shuffled normal and race
suites, twenty focused race repetitions, Go diagnostics, scoped vet,
Linux command builds, Windows amd64 compile-only tests, and
Linux/Windows changed-line lint passed.

#### Reject ranged attributes in supplementary group replies

At `ab60925`, the legacy supplementary group lookup
could silently omit a group when its reply carried `groupType` or
`gidNumber` with a range option. The plain attribute lookup treated
the ranged value as absent. The lookup now rejects either range
option with `ErrInvalidMapping` before filtering the group or
validating its GID. Range-free replies use the same search sequence
and filtering rules as before.

The [offline regression](pkg/sidlookup/lookup_test.go) reproduced both
silent omissions and verifies the offending attribute, no GIDs, and
exactly two searches with no reverse query. Shuffled normal and race
tests for `sidlookup`, `ldap`, and `ldapclient`, twenty focused race
repetitions, Go diagnostics, scoped vet, Windows amd64 compile-only
tests, and changed-line lint passed.

#### Reject ambiguous supplementary group types

At `f8a2774`, the legacy supplementary group lookup
used only the first `groupType` value, so conflicting security and
distribution values could include or omit the same group depending on
their order. The lookup now uses the existing single-value validator
and returns `ErrAmbiguousMapping` for multiple values, including values
under case-variant attribute names. Missing types remain excluded.

The [offline regression](pkg/sidlookup/lookup_test.go) reproduced both
outcomes and verifies no GIDs and no reverse lookup. Shuffled normal
and race tests for `sidlookup`, `ldap`, and `ldapclient`, twenty focused
race repetitions, Go diagnostics, scoped vet, Windows amd64
compile-only tests, and Linux/Windows changed-line lint passed.

#### Reject malformed supplementary group types

At `9e28ab6`, a malformed or out-of-range `groupType` was treated as
an ordinary non-security group. The [legacy supplementary group
lookup](pkg/sidlookup/lookup.go) now reports `ErrInvalidMapping` for
`groupType` when a present value cannot be decoded. Signed and unsigned
decimal representations, missing types, and valid distribution groups
retain their previous behavior. Other callers of the boolean predicate
still receive `false` for invalid input.

The [offline regression](pkg/sidlookup/lookup_test.go) reproduced the
silent omissions for nondecimal input, signed underflow, and unsigned
overflow. Each now returns no GIDs after exactly two searches, with no
reverse lookup. Affected shuffled normal and race suites, twenty
focused race repetitions, Go diagnostics, scoped vet, Windows amd64
compile-only tests, and Linux/Windows changed-line lint passed.

#### Validate alias group type reply shape

At `be444e8`, legacy alias expansion
ignored ranged `groupType` values and used only the first value when
multiple were present. It now rejects ranged values with
`ErrInvalidMapping` and multiple values with `ErrAmbiguousMapping`
before classifying the group. Existing scalar parsing, distribution
group exclusion, and SID deduplication are unchanged.

The [offline regression](pkg/sidlookup/incomplete_test.go) reproduced
both partial success and extra aliases. It verifies the typed error,
no partial aliases even after a valid candidate, and exactly three
searches. Shuffled normal and race suites for `sidlookup` and
`ldapclient`, twenty focused race repetitions, Go diagnostics, scoped
vet, Windows amd64 compilation, and Linux/Windows changed-line lint
passed.

#### Reject conflicting DNs for a repeated alias SID

At `2b6b774`, legacy alias expansion
returned one SID successfully when two qualifying groups with different
DNs claimed it. It now checks repeated SIDs against the first entry
using parsed DN equality. Conflicting DNs return `ErrAmbiguousMapping`
for `objectSid` and no partial aliases. Identical and equivalent DN
spellings still yield one SID, and group-type filtering is unchanged.

The [offline regression](pkg/sidlookup/contracts_test.go) reproduced the
silent collapse and verifies both outcomes with exactly three searches.
Shuffled normal and race suites for `sidlookup` and `ldapclient`,
twenty focused race repetitions, Go diagnostics, scoped vet, Windows
amd64 compilation, and Linux/Windows changed-line lint passed.

#### Reject ranged objectSid in alias replies

At `b357d25`, legacy alias expansion
ignored a ranged `objectSid` if a plain value was also present and
misclassified a ranged-only reply as missing. For qualifying groups,
either shape now returns `ErrInvalidMapping` for `objectSid`. Group-type
filtering and deduplication of valid aliases are unchanged.

The offline regression reproduced both
cases and verifies no partial aliases even after a valid candidate and
exactly three searches. Shuffled normal and race suites for `sidlookup`
and `ldapclient`, twenty focused race repetitions, Go diagnostics,
scoped vet, Windows amd64 compilation, and Linux/Windows changed-line
lint passed.

#### Reject ranged objectSid in token membership replies

At `3a53076`, legacy token expansion
ignored a ranged `objectSid` alongside a plain value at either read
stage, and treated a ranged-only reply as missing. Both stages now use
the same SID shape validation as alias expansion. Either ranged reply
returns `ErrInvalidMapping` for `objectSid` and no SID memberships.

The offline regression reproduced
both reply shapes at both stages and verifies exactly one search for
an invalid initial reply and exactly two for an invalid base reply.
Shuffled normal and race suites for `sidlookup` and `ldapclient`,
twenty focused race repetitions, Go diagnostics, scoped vet, Windows
amd64 compilation, and Linux/Windows changed-line lint passed.

#### Reject ranged distinguishedName in the token DN fallback

At `8305864`, legacy token expansion
ignored ranged `distinguishedName` alongside a plain fallback value and
treated a ranged-only fallback as missing. When the initial entry has no
DN, either ranged shape now returns `ErrInvalidMapping` for
`distinguishedName` and no membership SIDs. A valid entry DN still
takes precedence over the fallback attribute.

The offline regression reproduced both
failures and verifies exactly one search for a rejected fallback and
two for a valid entry DN. Shuffled normal and race suites for `sidlookup`
and `ldapclient`, twenty focused race repetitions, Go diagnostics,
scoped vet, Windows amd64 compilation, and Linux/Windows changed-line
lint passed.

#### Detect LDAP range options regardless of position

At `b9f734c`, the [shared range validator](pkg/ldapattr/identity.go)
recognized `range=` only when it was the first attribute option.
Legacy supplementary GID lookup could therefore mistake a ranged
`memberOf` reply for an empty membership set. The validator now matches
the requested attribute and range option separately, case-insensitively.
It still ignores unrelated attributes and options and does not assemble ranges.

Offline tests reproduced the missed range and verify typed invalid
`memberOf` mapping, no GIDs, and exactly one LDAP search. Helper tests
also verify that option order does not matter and unrelated options
do not trigger rejection. Shuffled normal and race suites for `ldapattr`,
`sidlookup`, `domain`, and `ldapclient`, twenty focused race repetitions,
Go diagnostics, scoped vet, Windows amd64 compilation, and Linux/Windows
changed-line lint passed.

#### Reject repeated tokenGroups attributes

At `600e47d`, legacy token expansion
used only the first matching `tokenGroups` attribute and could return
an incomplete SID list as success. Like native membership, it now
rejects repeated attributes (including case variants). The error is
`ErrInvalidMapping` for `tokenGroups`, with no partial SIDs.
Multiple values within one attribute and missing or empty attributes
retain their existing behavior.

The offline regression reproduced
the silent truncation and verifies rejection and valid multivalue
decoding after exactly two LDAP searches. Shuffled normal and race
suites for `sidlookup` and `ldapclient`, twenty focused race repetitions,
Go diagnostics, scoped vet, Windows amd64 compilation, and Linux/Windows
changed-line lint passed.

#### Reject repeated memberOf attributes in supplementary GID lookup

At `62a7917`, legacy supplementary GID lookup
used only the first matching `memberOf` attribute. An empty first
attribute could hide memberships in the second and return empty success.
The lookup now shares reply-shape validation with `tokenGroups` and
returns `ErrInvalidMapping` for `memberOf` without GIDs or group reads.
Missing or empty attributes and multiple DNs within one attribute retain
their existing behavior.

The offline regression reproduced the
empty success for identical and case-variant attribute names and verifies
rejection after exactly one LDAP search. Shuffled normal and race suites
for `sidlookup`, `ldapclient`, and `ldap`, twenty focused race repetitions,
Go diagnostics, scoped vet, Windows amd64 compilation, and Linux/Windows
changed-line lint passed.

#### Validate cached groupType in supplementary GID lookup

At `340f30e`, [cached supplementary GID lookup](pkg/domain/timing.go)
used only the first nonempty `groupType` and treated an unparseable value
as a distribution group. This could return incorrect GIDs or hide a
group behind empty success. The cache path now uses the same range,
scalar, and numeric validation as the LDAP path for `groupType`.
Malformed, out-of-range, and ranged types return `ErrInvalidMapping`;
multiple values return `ErrAmbiguousMapping`. Neither returns partial
GIDs or falls back to LDAP. Missing types and distribution groups still
contribute no GID, and valid signed and unsigned security types still
qualify.

The [offline regression](pkg/domain/timing_test.go) reproduced the
incorrect results and exercises the public timed lookup against
persisted entries, with no LDAP fallback. Shuffled normal and race
domain suites, twenty focused race repetitions, Go diagnostics, scoped
vet, Windows amd64 compilation, and Linux/Windows changed-line lint passed.

#### Reject ranged gidNumber in cached supplementary GID lookup

At `38912d5`, [cached supplementary GID lookup](pkg/domain/timing.go)
ignored ranged `gidNumber` descriptions. It could silently omit the
group or accept a plain GID from the same entry. The cache path now
checks `groupType` and `gidNumber` for range options before filtering out
distribution groups, as the LDAP path does. A ranged GID returns
`ErrInvalidMapping` for `gidNumber`, with no partial GIDs or LDAP fallback.
Plain GIDs and groups without a GID retain their existing handling.

The [offline regression](pkg/domain/timing_test.go) reproduced successful
results for ranged GIDs with and without a plain value, and for a ranged
GID on a distribution group. Each case includes a valid group first to
verify that errors discard previously accumulated GIDs. Shuffled normal
and race domain suites, twenty focused race repetitions, Go diagnostics,
scoped vet, Windows amd64 compilation, and Linux/Windows changed-line
lint passed.

#### Reject malformed member DNs before cached supplementary lookup

At `aee3f02`, the [cached supplementary lookup](pkg/domain/timing.go)
could treat a malformed `memberOf` list as a cache miss and fall back to
LDAP. It now validates every member DN before reading group records.
An empty or malformed DN returns `ErrInvalidMapping` for `memberOf`,
with no GIDs or LDAP fallback. Well-formed DNs still use the existing
cache lookup and miss handling.

The [offline regression](pkg/domain/timing_test.go) reproduced the
fallback-admitting result with an uncached valid DN preceding an empty
or malformed one. Shuffled domain tests passed with and without the race
detector, as did twenty focused race repetitions, Go diagnostics, vet,
Windows amd64 compilation, and Linux/Windows changed-line lint.

#### Compare parsed DNs for cached supplementary GID deduplication

At `e2dfcf1`, two `memberOf` spellings that resolved to one cached
group could produce a false `ErrAmbiguousMapping` for `gidNumber`.
The [cached lookup](pkg/domain/timing.go) now reuses the parsed DNs
from membership validation to compare repeated GIDs, as the LDAP path
does. Cache keys and reverse GID validation are unchanged.

The [offline regression](pkg/domain/timing_test.go) reproduced the
false ambiguity with a leading-space variant and now verifies that it
returns one GID. Distinct groups sharing a GID still return ambiguity
with no GIDs. Neither case falls back to LDAP. Shuffled domain tests
passed with and without the race detector, as did twenty focused race
repetitions, Go diagnostics, vet, Windows amd64 compilation, and
Linux/Windows changed-line lint.

#### Verify the cached group DN against the membership reference

At `180fa77`, [cached supplementary GID lookup](pkg/domain/timing.go)
could return a GID when lowercasing produced the same cache key for
two DNs that are not equal under the LDAP path's parsed comparison.
The lookup now checks the record DN against the parsed `memberOf` DN
before interpreting group attributes. A mismatch returns
`ErrInvalidMapping` for `memberOf`, with no GIDs or LDAP fallback.
Cache keys, the domain check, and reverse GID validation are unchanged.

The [offline regression](pkg/domain/timing_test.go) reproduced the
incorrect GID with a dotted capital I in the member reference and a
plain lowercase i in the cached record. The existing equivalent-DN
case still returns one GID. Shuffled domain tests passed with and
without the race detector, as did twenty focused race repetitions,
Go diagnostics, vet, Windows amd64 compilation, and Linux/Windows
changed-line lint.

#### Reject repeated membership descriptions in POSIX group projection

At `aef4e0a`, the [group mapper](pkg/ldapattr/mapper.go) used the
first matching description for `member`, `memberUid`, and
`msSFU30MemberUid`. An empty first description could hide members
in a second one. The mapper now returns an attribute-specific
`ErrInvalidMapping` and no group for repeated descriptions, including
case variants. Multiple values in one description and the existing
DN, UID, then SFU fallback order are unchanged. The SID membership
lookups reuse the same duplicate check without changing their range
or value handling.

The [offline regression](pkg/ldapattr/mapper_test.go) reproduced the
empty success for all three fields. Shuffled normal and race suites
for `ldapattr`, `sidlookup`, `ldapquery`, `ldapclient`, `ldap`, and
`domain` passed, as did twenty focused race repetitions, Go diagnostics,
vet, Windows amd64 compilation, and Linux/Windows changed-line lint.

#### Reject repeated membership descriptions before persistent cache normalization

At `975227f`, [projected cache writes](pkg/ldapcache/store.go) still
kept the last description of `member`, `memberUid`,
`msSFU30MemberUid`, and `memberOf`, losing evidence of an invalid
reply. Admission now rejects repeated normalized names for those four
fields with `ErrInvalidMapping`. A list with multiple values in one
description remains valid. Rejection rolls back the projected batch
and leaves existing records intact; it cannot identify duplicates
already collapsed in older records.

The [store regression](pkg/ldapcache/store_test.go) reproduced the
silent admission for all four fields and verifies rollback. The
[offline LDAP fixture](pkg/ldapclient/persistent_searcher_test.go)
verifies exactly one search, no object cache write, and an unchanged
live reply for caller-side validation. Shuffled normal and race suites
passed for `ldapcache`, `ldapclient`, `domain`, `ldapproxy`, and
`sidlookup`, along with twenty focused race repetitions, vet, Go
diagnostics, Windows amd64 compilation, and Linux/Windows changed-line lint.

#### Preserve group type values during persistent cache normalization

At `075d39d`, repeated `groupType` descriptions were normalized by
keeping only the last list. The [projected cache writer](pkg/ldapcache/store.go)
now keeps all values from the current reply for scalar validation,
without merging values from older replies. Cached supplementary
lookup reports `ErrAmbiguousMapping` when more than one value is
present and accepts a valid scalar even if another description is empty,
matching live scalar validation.

The [offline regression](pkg/domain/timing_test.go) reproduced both
silent failures and verifies that neither corrected result falls back
to LDAP. Shuffled normal and race suites passed for `ldapcache`,
`domain`, `ldapclient`, `ldapproxy`, and `sidlookup`. Twenty focused race
repetitions, vet, Go diagnostics, Windows amd64 compilation, and
Linux/Windows changed-line lint also passed.

#### Replace stale range fragments on a bare attribute projection

At `55171e5`, an explicit bare attribute projection replaced only the
exact cached name. A stale `member;range=…` could therefore survive a
new complete, absent, or freshly ranged `member` reply. The
[projected cache writer](pkg/ldapcache/store.go) now removes older
range fragments for that base name, including their expiry metadata,
before storing the reply. Unrelated attributes, non-range options,
and explicit range requests retain their prior behavior. The writer
does not assemble ranges or issue additional LDAP searches.

The [offline regression](pkg/ldapcache/store_test.go) reproduced the
three stale-fragment cases and verifies explicit range selection as a
compatibility control. Shuffled normal and race suites passed for
`ldapattr`, `ldapcache`, `ldapclient`, `domain`, `ldapproxy`, and
`sidlookup`, along with twenty focused race repetitions, vet, Go
diagnostics, Windows amd64 compilation, and Linux/Windows changed-line lint.

#### Validate group type before admitting group names to inventory

At `7ff3db1`, [group inventory eligibility](pkg/domain/list_users_filter.go)
could admit a group using the first value of an ambiguous `groupType`
or treat a ranged description as missing. Live inventory normalization
could also discard a scalar if a later description was empty. Live and
persistent inputs now preserve the value count and exclude ambiguous
or ranged types. A missing type is still eligible if the other checks
pass; scalar security and distribution types retain their prior behavior.
No LDAP filters, projections, or search counts changed.

The [offline regression](pkg/domain/list_users_filter_test.go)
exercises both normalization paths. Shuffled normal and race tests,
twenty focused race repetitions, vet, Go diagnostics, Windows amd64
compilation, and Linux/Windows changed-line lint passed.

#### Project group type during USN refresh

At `f6eb1af`, the [USN refresh projection](pkg/domain/refresh.go)
omitted `groupType`. A distribution group first seen through refresh
could therefore pass group-name inventory eligibility as a group with
no type. Full and delta pages now request and persist `groupType`.
Existing records are repaired as they are refreshed; there is no
forced backfill or change to checkpoint cadence.

The [offline regression](pkg/domain/refresh_test.go) reproduces the
incorrect eligibility and verifies two rootDSE reads and one page
search for a single-page refresh, with no added LDAP requests.
Shuffled normal and race tests, twenty focused race repetitions, vet,
Go diagnostics, Windows amd64 compilation, and Linux/Windows
changed-line lint passed.

#### Validate USN page continuation before writing the page

At `259851a`, [USN refresh](pkg/domain/refresh.go) could cache a page
before rejecting its missing paging control or repeated cookie. It
could also accept a page with duplicate paging controls or continuation
references as complete. Refresh now rejects these replies, including
invalid paging control types, before writing the page. Earlier valid
pages remain committed, but a rejected page does not advance the
checkpoint or start final identity verification and pruning.

The [offline regression](pkg/domain/refresh_test.go) checks the absence
of invalid-page records and counts one rootDSE read and one page search
for an invalid first page, or one rootDSE read and two page searches
for a repeated cookie. Shuffled normal and race tests, twenty focused
race repetitions, vet, Windows amd64 compilation, and Linux/Windows
changed-line lint passed.

#### Validate base replies used to identify a refresh source

At `22921ed`, [refresh identity reads](pkg/domain/refresh.go) could
accept a wrong-DN entry or a reply with continuation references, and
could dereference a nil entry. Both reads now require a single non-nil
entry without references. The root DSE entry must have an empty DN;
the fallback invocation entry must match the requested service DN
under parsed, case-insensitive comparison.

The [offline regression](pkg/domain/refresh_test.go) reproduced the
wrong-DN and referred successes and verifies nil rejection. A direct
invocation ID still takes one search, and the service fallback takes
two. Shuffled domain tests in normal and race modes, twenty focused
race repetitions, vet, Windows amd64 compilation, and Linux/Windows
changed-line lint passed.

#### Validate scalar attributes used to identify a refresh source

At `df3e782`, the [refresh identity reader](pkg/domain/refresh.go) could
trust the first value of an ambiguous naming context, USN, service DN,
or invocation ID. It now validates scalar cardinality and rejects
ranged descriptions before interpreting a value. An absent or empty
direct invocation ID still permits the service fallback; ambiguity or
a range does not. Invocation bytes are preserved in the hex-encoded
checkpoint identity.

The [offline tests](pkg/domain/refresh_test.go) reproduced the
ambiguous-value failures, checked binary and ranged invocation IDs,
and verified one search for the direct path and two for the service
fallback. Shuffled normal and race tests, twenty focused race
repetitions, vet, Windows amd64 compilation, and Linux/Windows
changed-line lint passed.

#### Validate all refresh page entry DNs before applying tombstones

At `a6207f7`, [USN refresh](pkg/domain/refresh.go) could apply a
tombstone before rejecting a later out-of-domain entry. The domain
label check also accepted DNs outside the search subtree if their DC
labels matched. Refresh now validates every entry DN against the
parsed search base and the owning domain before applying any page
writes or deletions. Nil entries reject the page rather than being
silently skipped.

The [offline regression](pkg/domain/refresh_test.go) reproduces these
failures and verifies that the cached record survives, no checkpoint
is published, and rejection takes one rootDSE read and one page
search. Shuffled normal and race tests, twenty focused race repetitions,
vet, Windows amd64 compilation, and Linux/Windows changed-line lint passed.

#### Legacy LDAP GSSAPI candidate failures

The [legacy bind helper](pkg/ldapclient/gssapi_trusted.go) kept only the
last candidate error. Failed attempts now retain the original cause,
failed stage, and quoted SPN in attempt order. Duplicate attempts remain
visible. A successful candidate still returns success without earlier
errors. The fallback decision still uses the original ticket or client
error, not the formatted SPN or aggregate, and an LDAP bind attempt is
terminal whether it succeeds or fails.

Offline controls reproduced loss of earlier causes and verify the exact
attempt sequence and error text. Missing-SPN exhaustion, LDAP denial,
deadline and cancellation retain the expected router classifications.
Current scoped binds supply a single explicit SPN; that error still has
a single cause chain. The trusted multi-candidate helper has no current
caller. No shared classifier was changed: a mixed multi-candidate error
is subject to its existing aggregate precedence, not a last-error policy.

Uncapped, duplicate-preserving `errorlint` and `wrapcheck` reports for
`pkg/ldapclient` remained at **5 and 83** findings respectively on Linux
and Windows amd64, with no additions or removals. Shuffled LDAP client,
Kerberos, router, domain and LDAP proxy tests, twenty focused race runs,
related race suites, scoped vet, Linux command builds, Windows amd64
compile-only tests, and changed-line lint on both platforms passed.
No live KDC or LDAP bind was used.

#### Decoder report output (2026-11-18)

With stdout redirected to `/dev/full`, built `show` and `compare` commands
at `c35b484` exited 0. Both now exit 1 and report the write cause on stderr.
An invocation-local [report writer](cmd/strace-decode/report.go) preserves
the first write error, treats a short count without an error as
`io.ErrShortWrite`, and never retries output. Successful Linux reports,
including decoded packets and hexdumps, matched the baseline byte-for-byte
both under redirection and on an ANSI pseudo-terminal.

Offline writer tests cover immediate and packet-level failures.
An in-memory replay control verifies exact exchange counts before and
after a report failure and when only the final summary fails. A report
failure cannot send the next request or undo an earlier one. Target
selection, preflight, redaction and request retry policy are unchanged.
Normal and race tests, scoped vet, Linux builds and Windows amd64
compilation passed; native Windows console rendering and live services
were not qualified. Styled fields now send ANSI sequences through the
checked writer rather than the legacy Windows console translation path.
OS-level broken-pipe signal behavior is unchanged.

The duplicate-preserving Linux decoder lint inventory dropped from 342
to 172 findings (`forbidigo` 166 to 0, `errcheck` 25 to 22, `nilaway` 5
to 4). The blocking changed-line run still reports seven existing
high-complexity functions at their updated declarations and one existing
unused parameter; retained parser and rendering debt was not suppressed.

**Decoder dump flag ownership.** At `4ae2487`, creating a second command
reset the first command's enabled `--dump-packet` setting, removing both
request and response hexdumps. The flag now belongs to its Cobra command
tree and is copied into that invocation's report renderer. Tests cover
interleaved command construction, the default, explicit enabling and
disabling, and existing redaction controls. Shuffled decoder and protocol
tests, ten shuffled decoder race runs, scoped vet, changed-line blocking
lint, Linux command builds, and Windows amd64 cross-compilation passed.

**Decoder recording metadata ownership.** At `d51d295`, a nested `show`
could overwrite an outer report's invocation hints or protocol version.
In `compare`, target hints could also change reference attribute decoding
after packet collection. These inputs are now recording-local values that
retain only classification hints and the detected version, not invocation
arguments. Comparison packets carry their own metadata through rendering;
`live-test` uses the reference metadata through preflight, wire remapping,
and report rendering, including for the response to the replayed request.
Replay admission, targets, framing, and retries are unchanged.

Offline regressions exercise nested and concurrent reports, attribute
ownership in both comparison directions, redaction, and exact replay
request bytes and exchange counts with an in-memory peer. Three shuffled
decoder and protocol test runs, ten shuffled decoder race runs, scoped vet,
Linux command builds, and Windows amd64 compile-only tests passed. The
changed-line lint profile still flags 17 inherited findings at touched
declarations or call sites, checked against the baseline. This slice does
not qualify live services or native Windows execution.

**Decoder generated help and usage output.** At `7784d57`, Cobra v1.8.1
returned success for `--help` and `help compare` with stdout on `/dev/full`,
and discarded the write error when emitting usage after a command failure.
The decoder now writes the unchanged generated text through a checked
output boundary, retains an independent command error, and does not retry
failed or short writes. Help still defaults to stdout, and error usage
still defaults to stderr. Report streaming and replay policy are unchanged.

Offline checks covered implicit and explicit help, error usage, short
writes, unavailable diagnostics, and unknown help topics. Twenty-one
built CLI invocations matched the baseline's healthy output bytes,
streams and status, including completion scripts and completion queries;
six `/dev/full` cases returned nonzero. Shuffled decoder/protocol tests,
decoder race tests, scoped vet, Linux command builds and Windows amd64
compile-only tests passed. Changed-line lint reports the inherited
`newCommand` complexity finding at its changed signature.

**Decoder shell completion output.** At `2ffc42d`, Cobra's hidden completion
queries ignored write errors, including errors writing the final directive.
Script generators returned a write error but triggered an unrelated usage
write. Both paths now deliver Cobra's generated bytes through the decoder's
checked output boundary. A failed or short write exits nonzero without retry
or usage output; shell candidates, directives and script bytes are unchanged.
Only generated completion text is buffered; packet reports still stream.

Offline checks covered all four script generators, both query forms, and a
failure after candidates but during the directive write. All six built
completion paths exited nonzero with stdout on `/dev/full`. Twenty-one CLI
invocations matched baseline stdout, stderr and status with working writers.
Shuffled decoder/protocol tests, ten decoder race passes, scoped vet,
changed-line lint, Linux builds and Windows amd64 compile-only tests passed.

**Decoder long trace lines.** At `3625a77`, the default 64 KiB scanner
rejected a valid, fully octal-escaped Winbind response with maximum native
sideband data. The shared parser now grows its scan buffer on demand and
accepts up to 4,210,944 encoded bytes per physical line: four bytes for
each byte of the 1 MiB sideband allowance and 4,096-byte trace frame
allowance, plus 256 bytes of syscall metadata. LF and CRLF do not count
toward that limit. Oversized lines report the path, one-based line number,
and cap without trace contents. Read errors preserve their cause. Input
failures return no partial packet report and cannot reach replay dialing;
wire framing, replay admission, and request delivery are unchanged.

Offline checks covered exact and one-byte-over limits with LF, CRLF, and
EOF; byte-for-byte response decoding; malformed and failed reads; both
comparison inputs; and zero replay dials on rejection. Built short-input
`show`, `compare`, and help matched baseline stdout, stderr, and status.
Built `show` and `compare` accepted the long recording; all three commands
rejected oversized input with empty stdout. Shuffled decoder/protocol tests,
ten decoder race passes, scoped vet, changed-line lint, Linux command builds,
and Windows amd64 compile-only tests passed.

**Decoder range filters.** At `1d6442b`, `--packet` and
`--ignore-cmd-mismatch` allocated a map entry for every selected number.
Each flag now stores sorted inclusive intervals, merges overlaps, and
checks membership by binary search. Storage depends on the number of
comma-separated terms, not the span they cover. No endpoint increment
is needed at the platform's maximum `int` or at `MaxUint32`. Existing
syntax, packet numbering, empty-filter behavior, and replay checks are
unchanged. `--cmd` remains a list of individual command IDs.

Offline checks covered numeric limits on amd64 and 386, overlaps,
nested ranges, empty and malformed inputs, and a synthetic replay peer
that verified one dial and unchanged request bytes with wide filters.
Incomplete and empty packet selections still failed before dialing.
Twenty built `show` and `compare` cases matched baseline stdout, stderr,
and exit status; full-width ranges matched the unfiltered controls.
Shuffled decoder/protocol tests, ten decoder race passes, scoped vet,
Linux builds, and Windows amd64 compile-only tests passed. Changed-line
lint reported six baseline complexity findings and no new findings.

**Decoder show packet totals.** At `3bab47d`, `show` counted packets
without applying `--cmd`; with both filters, it could print a nonzero
total for an empty selection. Counting and streaming rendering now
share the same packet walk. Numbering remains relative to the command
selection, before applying `--packet`. The count pass skips warnings and
display-only command names and does not buffer the rendered report.
Comparison and replay are unchanged.

The regression reproduced five erroneous totals on baseline. It now
checks exact counts, packet numbers, trace line numbers, coalescing,
early reads, text filtering, and incomplete-write warnings. Across 64
built `show` combinations, 48 totals changed; every other output byte
and exit status matched baseline. Built compare and help matched, and
failed report writes still exited nonzero. Shuffled decoder/protocol
tests, ten decoder race passes, scoped vet, changed-line lint, Linux
command builds, and Windows amd64 compile-only tests passed.

**Decoder trace-loading cancellation.** At `fe347d5`, `show` and
`compare` could finish successfully with an already canceled context,
and `live-test` did not propagate its context into the reference scan.
All three now pass the caller context through the shared loader.
Cancellation prevents opening the next capture, stops the bounded scan
at a checkpoint, and discards invocation and packet data. No report
starts if cancellation is observed during loading, including during
the second input to `compare`. Replay retains its existing pre-dial
check and policy. This is cooperative: it does not interrupt an
already blocked open or read, or cancel report rendering.

Offline tests cover pre-canceled commands, an expired deadline before
open, cancellation with buffered data, and cancellation at EOF or
alongside a read failure. Thirteen uncanceled built CLI cases matched
baseline output and status. Eight Linux SIGINT/SIGTERM cases during
loading (including each `compare` input) exited 1 without report or
usage output; the private replay socket accepted no connections.
Shuffled decoder/protocol tests, ten decoder race passes, scoped vet,
changed-line lint, Linux command builds, and Windows amd64 compile-only
tests passed.

**Decoder capture-input ownership.** At `6654c98`, a Unix FIFO with
no writer blocked the shared capture loader in `open`; SIGTERM did not
release it, and the bounded baseline probe had to kill the process.
The loader now opens with `O_NONBLOCK` on Unix and checks the **open
handle** on all platforms, before scanning. This avoids a pathname
check followed by a potentially blocking open of a substituted FIFO.
It closes the handle on both admission and scan failures. Symlinks to
regular captures still work; links to FIFOs do not bypass admission.
Open/stat errors retain their causes and rejected handles report the
input path. The guarantee does not cover stalled filesystems or device
opens, and is not a new Windows open deadline.

Bounded FIFO tests exercise `show`, both `compare` input positions, and
`live-test` with no packet report and zero replay dials. Admission tests
also cover directories, a Unix character device, missing paths, a
pre-canceled load, and regular captures with and without a final
newline. Line limits, scan cancellation, and replay policy are unchanged.
Seven built CLI cases matched the baseline byte-for-byte, and ten
special-file cases exited 1 without a packet report or a connection to
the private test socket. Repeated shuffled decoder/protocol tests,
including race tests, scoped vet, Linux command builds, Windows amd64
compile-only tests, and Linux/Windows changed-line lint passed.

#### Configuration filesystem causes (2026-11-17)

**Source:** `17ba0af` plus this bounded batch. Filesystem failures were
flattened twice on the Kerberos diagnostic load path: by
[LoadConfigPlan](pkg/config/config.go), then by both
diagnostic entry points. Runtime keytab validation
also discarded its `os.Stat` cause. The original error text still named the
path, but `errors.Is(err, os.ErrNotExist)` and typed `*os.PathError`
inspection could not classify it.

The loader, keytab validator and two diagnostic load wrappers now preserve
the original cause with `%w`, without changing displayed error text.
The YAML document-boundary check uses `errors.Is` for EOF. Configuration
discovery, runtime/plan distinctions, file-size limits and YAML redaction
are unchanged; YAML decoder details are deliberately not exposed merely
to make more errors unwrap.

New controls reproduce cause loss before the fix and now verify missing
file/keytab identity, typed operation/path provenance and unchanged error
text. Both diagnostic entry points also reject malformed/type-invalid YAML,
multiple documents and oversized files without reporting success or leaking
the synthetic sensitive input. Planning still accepts an unprovisioned
keytab, while runtime validation rejects it. No DNS, KDC or AD peer is
needed for these controls.

Complete selected-package reports use the current 37-linter/two-formatter
profile, duplicate-preserving untruncated issue output, root package selectors
`./pkg/config ./cmd/krbdiag`, Linux and Windows/amd64, and disabled diagnostic
exit status for inventory collection only. Baselines include the new
reproduction controls; the targeted production counts are:

| errorlint source | Linux before | Linux after | Windows before | Windows after |
|---|---:|---:|---:|---:|
| Configuration owner | 3 | 0 | 3 | 0 |
| Kerberos diagnostic command | 18 | 16 | 18 | 16 |
| **Selected total** | **21** | **16** | **21** | **16** |

These are five resolved analyzer occurrences on each platform, not ten
independent defects. One reproduction-test nil-flow diagnostic was corrected
with an explicit nil guard, and the new test file uses the configured
formatter; neither is claimed as pre-existing production debt reduction.
No new diagnostics remain in the added controls.
Raw ignored receipts: `lint-reports/r4-config-{before,after}-{linux,windows}.{json,txt}`.
The reports have no typecheck findings or tool warnings/errors.

**Qualification:** complete configuration/diagnostic normal tests pass.
Five shuffled race iterations pass for configuration, the diagnostic command,
reconfiguration, Windows installation planning and proxy listeners; vet passes
for all five packages. Final owner-only race iterations also pass after the
test nil guards were tightened. Configuration-consuming `krbdiag`, `adbind`
and `dnsdiag` commands and the new diagnostic tests cross-build for
Windows/amd64; Windows code is not natively executed. An analyzer invocation
initially encountered another runner's lock and was rerun with serialized
admission, without changing checks or terminating that runner.

**Remaining at this receipt:** the other 16 diagnostic `errorlint` occurrences
are addressed by the follow-up below. Output errors, other analyzer families
and expanded-policy contract reconciliation remain open.
This is not a full `make check`, new SDK qualification, whole-project
lint pass or R11 diagnostic-lifecycle closure. No SDK API/tag, daemon runtime
policy, host configuration, live-directory state or lint baseline was changed.

#### Kerberos diagnostic returned causes (2026-11-17)

**Source:** preceding configuration batch plus this follow-up. All remaining
`errorlint` occurrences in krbdiag now preserve returned
DNS, temporary-file, keytab, Kerberos configuration, login and ticket-request
errors with `%w`. Nonempty-error text is unchanged. The command preserves
whatever typed cause the underlying dependency supplies; this does not add
unwrapping support inside third-party Kerberos implementations.

KDC discovery now separates a failed lookup from a successful response with
no SRV records. Failed lookups retain their original `*net.DNSError`, resolver
name/server metadata and nested deadline cause. Empty replies fail explicitly
with `no KDC SRV records for <query>`, instead of a misleading `<nil>` cause;
no `%w(nil)` formatting or endpoint success fallback is introduced.
A narrow lookup-function seam keeps controls offline while production still
uses the standard resolver. Logical lookup count, first-record selection,
trailing-dot handling and default/explicit ports are preserved.

New controls cover direct/wrapped resolver timeouts, an error returned alongside
records, nil/empty answers and valid record selection, each with exactly one
logical resolver call and the exact SRV query. Temporary-file controls verify
byte-for-byte configuration output, successful cleanup, and a missing-directory
`*os.PathError` without retained ownership. Fixture readback is confined with
`os.OpenRoot`; it does not silence path-analysis warnings or depend on arbitrary
filesystem input.

The same complete, duplicate-preserving selected-package inventories as the
preceding batch now report:

| errorlint source | Linux before | Linux after | Windows before | Windows after |
|---|---:|---:|---:|---:|
| Configuration owner | 0 | 0 | 0 | 0 |
| Kerberos diagnostic command | 16 | 0 | 16 | 0 |
| **Selected total** | **16** | **0** | **16** | **0** |

Across both batches the selected production count is **21 to 0** on each
platform, not a whole-project clean claim or 42 independent defects.
All configured checks remain enabled, and the added command controls have
no findings. Other analyzer families still produce **327 Linux / 242 Windows**
occurrences in these two owners; module-file diagnostics are outside those
owner counts. Receipts:
`lint-reports/r4-kerberos-after-{linux,windows}.{json,txt}`; the preceding
`r4-config-after` files are this follow-up's before inventory.

**Qualification:** owner normal tests, ten shuffled diagnostic race iterations,
owner vet, Windows/amd64 command builds and the diagnostic test cross-build
pass. Configuration redaction/validation controls from the preceding batch
remain in the suite. No live DNS/KDC/AD peer, native Windows execution,
automatic replay, full product gate or SDK publication was used.

**Remaining:** unchecked cleanup/output, the legacy all-candidates-failed
summaries that discard per-attempt causes, other lint families and the separate
R11 diagnostic-lifecycle work. Closing these 16 analyzer occurrences does not
claim those unreported contracts are fixed or the expanded lint gate is green.

#### Kerberos temporary-file ownership

**Source:** `83a073b` plus this follow-up. Both diagnostic paths now use one
private configuration writer in krbdiag. It performs
one write and one checked close before handing the path to the Kerberos loader.
A nil-error short write becomes `io.ErrShortWrite`; a full-length write with an
error still fails. Failed preparation attempts removal only after closing and
joins write, close and removal causes without losing filesystem provenance.
There is no write replay, double close or automatic cleanup retry.

The returned cleanup function reports removal failures with the owned path;
direct or wrapped `os.ErrNotExist` is harmless. Both callers join deferred
cleanup failures with their primary returned error, so cleanup no longer
silently discards a removal failure. An otherwise
successful operation can now return a cleanup error. Removal failure can leave
the private temporary file behind for operator cleanup; this is not a
durability, rollback or guaranteed-erasure claim. Existing configuration bytes,
private `os.CreateTemp` permissions and command selection are preserved.

Offline controls exercise eleven preparation/cleanup cases: full, short and
zero-byte writes; explicit write failure including a full byte count; close
failure; combined write/close/removal failures; cleanup-only failure; and direct
or wrapped already-removed results. They assert exact bytes, cause identity,
path provenance, closed-before-handoff ownership and write/close/remove ordering
and counts. A separate control proves that retrying cleanup is explicit and
does not repeat preparation. Existing real-file content, idempotent cleanup and
creation-failure controls still pass.

Complete selected-package reports retain all **40 enabled entries** (37 linters,
two formatters and typecheck), without policy changes or new suppressions:

| Selected owner occurrences | Linux before | Linux after | Windows before | Windows after |
|---|---:|---:|---:|---:|
| errcheck | 15 | 12 | 13 | 10 |
| wrapcheck | 23 | 20 | 22 | 19 |
| gosec | 11 | 10 | 4 | 3 |
| govet | 32 | 31 | 25 | 24 |
| **All analyzer families** | **327** | **319** | **242** | **234** |

Other family counts are unchanged. The new diagnostic controls have no findings;
`errorlint` remains zero, with no typecheck or named-return findings. These are
duplicate-preserving occurrence counts, not independent defect totals or a new
whole-project baseline. Receipts:
`lint-reports/r4-temp-after-{linux,windows}.{json,txt}`, compared with the
preceding `r4-kerberos-after` inventories.

**Qualification:** complete configuration/diagnostic normal tests, ten shuffled
diagnostic race iterations, owner vet, Windows/amd64 builds of the diagnostic,
application and DNS diagnostic commands, and diagnostic test cross-compilation
pass. No live DNS/KDC/AD activity or native Windows execution was performed.

**Remaining:** the LDAP connection's unchecked close, diagnostic output failures,
discarded per-candidate causes, other lint families and R11 lifecycle work.
The expanded blocking gate and its old-policy contract remain unresolved.

#### Logging-configuration error boundaries

**Source:** `83a073b` plus the preceding temporary-file batch and this follow-up.
The six external error boundaries in [logging configuration](pkg/config/logging.go)
now wrap logger construction, syslog destination validation, trust construction,
TLS configuration, certificate reads and private-key reads with their operation
context. The public logger constructor also identifies syslog preparation
failures, so shared trust code's LDAP-oriented messages no longer obscure which
configured sink failed. Underlying causes remain reachable with `errors.Is`
and `errors.AsType`; no logger, sink or transport fallback is introduced.

This intentionally adds context to returned error text, without changing
configuration policy, queue/file limits, initialization order or successful
logger behavior. Certificate parser/identity rejections retain their existing
sanitized messages and do not expose crypto-parser causes or credential input.
Private input clearing is unchanged.

Nine offline cases cover constructor rejection, invalid syslog destinations,
missing CA bundles, missing certificates/private keys, each identity input one
byte over its 1 MiB limit, exact-limit inputs reaching the sanitized parser,
and malformed identity data. Controls check the public constructor's operation
prefixes, filesystem sentinel/type/path/operation provenance, no credential
content leakage, no fabricated filesystem causes, no retained logger and no
local log-file creation on rejection. No injection seam, global hook or policy
exception was added.

| Selected owner occurrences | Linux before | Linux after | Windows before | Windows after |
|---|---:|---:|---:|---:|
| wrapcheck | 20 | 14 | 19 | 13 |
| **All analyzer families** | **319** | **313** | **234** | **228** |

Other family occurrence counts are unchanged; all six `wrapcheck` occurrences
in the production logging-configuration file are gone. The new controls have
no configured findings, and `errorlint` and typecheck remain zero. These reports
still include pre-existing findings in the edited files: constructor complexity
is **25 to 26** because checking the factory return adds one branch; formatting
and older test cleanup/shadow findings remain. This is not whole-owner closure.
All **40 enabled entries** remain active, without suppressions or policy changes.
Receipts: `lint-reports/r4-logging-context-after-{linux,windows}.{json,txt}`,
compared with `r4-temp-after`.

**Qualification:** complete configuration, diagnostic and logging tests;
three shuffled full configuration/logging race iterations; ten additional
shuffled race iterations of the new controls; owner/logging vet; configuration
consumer tests for reconfiguration, Windows installation and proxy listeners;
Windows/amd64 command builds and configuration-test cross-compilation pass.
The new controls perform no DNS, collector, KDC or AD exchanges. Existing
loopback logging fixtures remain in the full suites; native Windows execution,
full product qualification and SDK publication are not claimed.

**Remaining:** logging constructor complexity, older test cleanup/style debt,
other configuration boundaries, diagnostic lifecycle/output work and the
expanded gate's old-policy contract. Six contextual wrappers do not resolve
those contracts or make the broader blocking gate green.

#### Logging constructor policy separation

**Source:** `04ac34f` plus this behavior-preserving follow-up. The public
[logging constructor](pkg/config/logging.go) keeps its signature and ownership
contract. Private helpers now validate configured sinks/limits, copy and prepare
dispatcher policy, and share the native-mirror compatibility predicate between
validation and file preparation. The constructor still owns sink mapping,
syslog preparation and the checked logger factory call.

The configured cognitive-complexity maximum is **15**. The constructor's prior
**26** warning is gone, and neither it nor the extracted helpers exceeds the
maximum; the complete configured profile reports no production findings in
this file. Formatting the changed constructor also resolves its existing
`gofumpt` occurrence. No threshold, exclusion or suppression was changed.

Before extraction, 29 new public-constructor characterization cases passed
against the committed implementation. They also pass afterward:

- Sixteen limit cases exercise both inclusive endpoints and the immediately
  adjacent invalid values for file size, retention, queue events and queue bytes.
- Ten rejection cases preserve local-sink/limit/sink-override/queue-override
  precedence, including rejection before invalid syslog preparation. File,
  mirror, syslog and Event Log overrides remain bounded; a native mirror still
  requires its configured file sink.
- Three successful native-mirror cases cover nil/default/exact dispatcher
  options, caller-owned policy/sink-option immutability, unchanged ordinary
  paths and exactly one timestamp suffix when requested.

Invalid cases retain no logger and create no local file. Existing generation,
event identity, queue wiring, redaction, typed-error and syslog transport
controls remain in the full suite. Configured dispatcher bounds and mandatory
local-sink policy are still imposed on a value copy, not the caller's policy.

| Selected owner occurrences | Linux before | Linux after | Windows before | Windows after |
|---|---:|---:|---:|---:|
| gocognit | 15 | 14 | 15 | 14 |
| gofumpt | 28 | 27 | 15 | 14 |
| **All analyzer families** | **313** | **311** | **228** | **226** |

Other family counts are unchanged. All **40 enabled entries** remain active;
typecheck and `errorlint` remain zero, and the added controls have no findings.
Receipts: `lint-reports/r4-logger-prepare-after-{linux,windows}.{json,txt}`,
compared with `r4-logging-context-after`. These selected counts do not replace
the whole-project inventory or close the broader gate.

**Qualification:** complete configuration, logging, Kerberos diagnostic,
application-command and Windows-service package normal tests; three shuffled
full configuration/logging race iterations; owner and direct-consumer vet;
Windows/amd64 application/diagnostic builds and configuration-test
cross-compilation pass. New controls use private temporary files, do not change
global logging, and perform no DNS/collector/KDC/AD exchanges. Native Windows
execution and full product qualification are not claimed.

**Remaining:** older logging-test cleanup, shadow and formatting findings;
other configuration boundaries; diagnostic lifecycle/output work; and the
expanded gate's old-policy contract. This closes the constructor-complexity
follow-up, not those separate contracts.

#### Logging owner test cleanup

**Source:** `37ada1e` plus this follow-up. The bounded owner control in
[logging tests](pkg/config/logging_test.go) now registers checked cleanup
immediately after logger construction, so an earlier assertion failure cannot
skip draining the owned dispatcher. The explicit checked close still precedes
file readback and the four-event flush/identity/queue assertions. The subsequent
cleanup uses the logger's existing idempotent close contract.

Invalid-configuration cases close every unexpected returned owner, check close
errors and require both a nil owner and a non-nil rejection error. Emit/close/
decode error names no longer shadow the file/configuration error, and JSON
failure reporting now uses the actual decode error instead of the earlier
file-read error. Configured formatting is applied to the test file. Production
behavior, public APIs and lint policy are unchanged.

| Selected owner occurrences | Linux before | Linux after | Windows before | Windows after |
|---|---:|---:|---:|---:|
| errcheck | 12 | 11 | 10 | 9 |
| gosec | 10 | 9 | 3 | 2 |
| govet | 31 | 29 | 24 | 22 |
| gofumpt | 27 | 26 | 14 | 13 |
| **All analyzer families** | **311** | **306** | **226** | **221** |

These are five diagnostic occurrences per selection, not five independent
production defects: `errcheck` and `gosec` both reported the same unchecked
test close. Other family counts are unchanged. Both
[production logging configuration](pkg/config/logging.go) and its primary
[test file](pkg/config/logging_test.go) now have zero configured findings.
All **40 enabled entries** remain unchanged; typecheck and `errorlint` remain
zero. Receipts: `lint-reports/r4-logging-test-after-{linux,windows}.{json,txt}`,
compared with `r4-logger-prepare-after`.

**Qualification:** complete configuration/logging and application-command/
Windows-service consumer normal tests, ten shuffled race iterations of
configured-owner controls, configuration vet and Windows/amd64 configuration
test cross-compilation pass. The original flush, redaction, event identity,
sink bounds and constructor characterization assertions remain active.
Native Windows execution and a clean whole-product gate are not claimed.

**Remaining:** cleanup findings in separate syslog/certificate fixtures,
other configuration boundaries, diagnostic lifecycle/output work and the
expanded gate's old-policy contract. This closes only the primary logging
owner test's cleanup/shadow/formatting debt.

#### Private certificate fixture ownership

**Source:** `37ada1e` plus the preceding logging-owner control and
this follow-up. The [certificate identity fixture](pkg/config/syslog_certificate_test.go)
now closes its private file before evaluating the write result and joins write
and close errors, instead of discarding a close failure on the write-error
path. Error names and configured formatting remove its shadow/style findings.
All five existing invalid-identity cases remain active.

The [Unix private-file helper](pkg/config/syslog_private_unix_test.go) now opens
the fixture's parent with `os.OpenRoot` and creates only its basename through
that root, rather than suppressing `gosec` or relying on lexical path cleaning.
It retains exclusive creation and private directory/file modes. The root is
closed before returning the independent file owner; open/root-close failures
are joined, with any created file handle closed before returning an error.
This is test-fixture ownership, not a new production file API or an assertion
about arbitrary untrusted parent paths.

Three new Unix cases pass against both the preceding helper and the rooted
implementation. The successful-ownership case verifies that the returned
handle remains writable and privately readable, and that duplicate creation
preserves the existing bytes and `os.ErrExist`. The parent-file and symlink
subtests each require filesystem provenance, no returned owner and unchanged
target bytes. Windows keeps its existing ACL-aware creation helper.

| Selected owner occurrences | Linux before | Linux after | Windows before | Windows after |
|---|---:|---:|---:|---:|
| errcheck | 11 | 10 | 9 | 8 |
| gofumpt | 26 | 24 | 13 | 12 |
| gosec | 9 | 7 | 2 | 1 |
| govet | 29 | 28 | 22 | 21 |
| **All analyzer families** | **306** | **300** | **221** | **217** |

Other family counts are unchanged. The two fixture files have zero configured
findings where built, and the previously cleaned primary logging production/
test files remain clean. All **40 enabled entries** remain unchanged; typecheck
and `errorlint` remain zero. These are diagnostic occurrences, not independent
defect counts; Unix-only analysis accounts for the different platform deltas.
Receipts: `lint-reports/r4-cert-fixture-after-{linux,windows}.{json,txt}`,
compared with `r4-logging-test-after`.

**Qualification:** complete configuration/logging normal tests, three shuffled
full configuration race iterations, ten additional shuffled race iterations
of private-file, invalid-identity, bounded-input and mTLS controls, configuration
vet and Windows/amd64 configuration-test cross-compilation pass. Fixtures use
private temporary paths and the existing loopback mTLS peer, not live AD/KDC
or production collectors. No production source, lint policy or dependency was
changed; native Windows execution is not claimed.

**Remaining:** the network syslog fixture's listener/connection/sink cleanup,
deadline/error reporting and goroutine lifecycle; other configuration
boundaries; diagnostic output/lifecycle work; and the broader red gate.
The networking fixture is intentionally not mixed into this file-ownership
batch.

#### Network syslog fixture lifecycle

**Source:** `37ada1e` plus the preceding owner/certificate fixture batches and
this follow-up. The [network syslog fixtures](pkg/config/syslog_test.go) now
share a single-connection collector owner with finite wait and I/O deadlines.
Waiting on cancellation closes the listener and any accepted connection, joins
the worker, and only then returns the joined context/operation/cleanup failures.
Cleanup also joins the worker on earlier test failure and reports unobserved errors.
Memoized close/wait operations prevent duplicate physical closes or replay.

The recovery fixture still requires a loss summary before the normal event
and checks the surviving local diagnostics. The mTLS fixture still verifies
host/additional CA trust and the client certificate. Listener reservation,
logger, connection, listener and sink closes are now checked; private-key
fixture writes join close errors; deadline setup and address parsing no longer
discard errors. JSON/numeric/read failures retain their actual causes rather
than becoming generic unexpected-EOF results. No production logger/transport
implementation or policy is changed.

Six lifecycle cases cover cancellation during accept/read, an already-expired
parent deadline, receive failure, deadline-setup failure and successful receipt.
They check joined callbacks, exact accept/physical-close counts, original typed
network-error identity, context causes and repeated waiting without replay.
The successful result remains successful after later cancellation and waiting.
Ten frame cases cover inclusive minimum/maximum payloads, exact binary bytes,
empty/incomplete input, malformed numeric lengths, zero/oversized lengths,
truncated bodies and bounded prefix buffering. Parser/EOF causes remain typed.

| Selected owner occurrences | Linux before | Linux after | Windows before | Windows after |
|---|---:|---:|---:|---:|
| errcheck | 10 | 3 | 8 | 1 |
| gofumpt | 24 | 23 | 12 | 11 |
| gosec | 7 | 6 | 1 | 0 |
| govet | 28 | 19 | 21 | 12 |
| **All analyzer families** | **300** | **282** | **217** | **199** |

Other family counts are unchanged. The network fixture now has zero configured
findings, as do the previously cleaned primary logging and certificate/Unix
helper files where built. All **40 enabled entries** remain unchanged;
`errorlint` and typecheck remain zero. These are selected diagnostic occurrences,
not independent defects or whole-project security/quality certification.
Receipts: `lint-reports/r4-syslog-network-after-{linux,windows}.{json,txt}`,
compared with `r4-cert-fixture-after`.

**Qualification:** complete configuration/logging normal tests, twenty shuffled
race iterations of lifecycle/framing/recovery/mTLS controls, three shuffled
full configuration race iterations, configuration vet and Windows/amd64 test
cross-compilation pass. Fixtures use private loopback peers and temporary
files; there are no live AD/KDC or production collector exchanges. Native
Windows execution and a clean full product gate are not claimed.

**Remaining:** other configuration/test owners, the legacy diagnostic's LDAP
close/output/per-candidate cause handling, separate R11 lifecycle work and the
expanded gate's old-policy contract. This closes the scoped logging/syslog
fixture findings without changing the broader backlog's status.

#### Unix configuration fixture ownership and result assertions

**Source:** `37ada1e` plus the preceding owner/fixture batches and this follow-up.
The [Unix configuration tests](pkg/config/config_test.go) now create the empty
validation keytab inside `t.TempDir()` with `0o600` permissions, using a checked
`os.WriteFile` instead of retaining a manually closed/unlinked global temporary
file. The test framework owns directory removal and reports cleanup failures.
Synthetic configuration files containing bind credentials also use `0o600`.
The existing successful Kerberos validation and missing-keytab cause controls
remain intact; these fixtures are not real credentials or parsed keytabs.

TLS migration checks now explicitly reject a nil successful load before
validation/trust access. Snapshot controls assert a non-nil snapshot and the
expected Kerberos policy before mutation, including each restart-policy clone.
The snapshot variable no longer shadows the built-in `copy`. Existing isolation,
reload rejection, TLS migration and exact validation-error assertions remain.
These are strengthened test-result assertions, not a production nil fallback.

| Selected owner occurrences | Linux before | Linux after | Windows before | Windows after |
|---|---:|---:|---:|---:|
| errcheck | 3 | 1 | 1 | 1 |
| gci | 5 | 4 | 5 | 5 |
| gofumpt | 23 | 22 | 11 | 11 |
| gosec | 6 | 3 | 0 | 0 |
| nilaway | 70 | 65 | 20 | 20 |
| revive | 107 | 106 | 103 | 103 |
| **All analyzer families** | **282** | **269** | **199** | **199** |

Other family counts and all **40 enabled entries** are unchanged; `errorlint`
and typecheck remain zero. The configuration fixture is now clean, as are the
five previously cleaned logging/syslog files where built. One removed NilAway
occurrence was reported in the production trust accessor but originated from
the test's unchecked load result; no production file changed. No diagnostics
were added anywhere in the selected reports. Windows counts are unchanged
because this file is excluded there. These are diagnostic occurrences, not
independent defects or a whole-product clean-gate claim.
Receipts: `lint-reports/r4-config-fixture-after-{linux,windows}.{json,txt}`,
compared with `r4-syslog-network-after`.

**Qualification:** full configuration/logging normal tests, twenty shuffled
focused configuration race iterations, three shuffled full configuration race
iterations, configuration vet, Windows/amd64 test cross-compilation, planning
links/anchors and whitespace checks pass. No dependencies, production source
or lint policy changed. No live AD/KDC operations or native Windows execution
are claimed.

**Remaining:** Linux join-identity fixture permissions/result assertions, the
legacy diagnostic's LDAP close/output/per-candidate cause handling, other
configuration findings, separate R11 lifecycle work and the broader red gate.

#### Linux join-identity fixture ownership and result assertions

**Source:** `37ada1e` plus the preceding owner/fixture batches and this follow-up.
The [Linux join-identity fixtures](pkg/config/join_identity_linux_test.go) now
create pending markers and identity metadata privately with `0o600` permissions.
`t.TempDir()` already provides a private directory, so the redundant directory
chmod is removed. Identity marshaling and file writing are checked separately:
a write failure now reports the actual write error instead of a stale nil
marshal error. Production ownership/permission rules are unchanged; the
lower-level [identity tests](pkg/keytabutil/join_identity_test.go) retain their
existing root-owned `0644` metadata contract.

Named plan/runtime pending-marker controls now require a nil configuration and
a pending-ownership error, not merely any failure. Offline planning must still
succeed without reading the marker. Explicit-path rejection controls likewise
require no configuration on failure. Load and snapshot results are checked
before dereference; the same-account KVNO control additionally proves snapshot
mutation does not alter the original metadata. Existing different-account
restart, root-controlled handoff, principal-conflict and matching-principal
assertions remain, with explicit non-nil success checks.

| Selected owner occurrences | Linux before | Linux after | Windows before | Windows after |
|---|---:|---:|---:|---:|
| gofumpt | 22 | 21 | 11 | 11 |
| gosec | 3 | 0 | 0 | 0 |
| nilaway | 65 | 62 | 20 | 20 |
| **All analyzer families** | **269** | **262** | **199** | **199** |

Other family counts and all **40 enabled entries** are unchanged; `errorlint`
and typecheck remain zero. The join-identity fixture and six previously cleaned
configuration/logging/syslog files have zero configured findings where built.
No diagnostics were added in either selected report. An initially introduced
write-error shadow warning was corrected and the final code requalified.
Windows counts are unchanged because the fixture is Linux-only. These are
selected diagnostic occurrences, not a clean whole-product gate or a
whole-product security certification.
Receipts: `lint-reports/r4-join-fixture-after-{linux,windows}.{json,txt}`,
compared with `r4-config-fixture-after`.

**Qualification:** complete configuration/keytabutil normal tests, twenty
shuffled focused join/identity race iterations, three shuffled full
configuration/keytabutil race iterations, vet for both packages,
Windows/amd64 configuration test cross-compilation, planning links/anchors and
whitespace checks pass. Execution used UID 1000: pending-marker refusal,
runtime-owned metadata rejection, offline planning and reload/snapshot controls
ran; root-success handoff/conflict/decoding branches were compiled but not
executed. Native Windows execution, live AD/KDC operations and new root-owned
publication qualification are not claimed. No production source, dependency,
lint policy or SDK publication changed.

**Remaining:** the legacy diagnostic's LDAP close/output/per-candidate cause
handling, other configuration findings, separate R11 lifecycle work and the
expanded gate's old-policy contract.

#### Diagnostic LDAP close-error ownership

**Source:** `37ada1e` plus the preceding owner/fixture batches and this follow-up.
The legacy diagnostic now checks the protected LDAP
connection's deferred close through a private finalizer. A close failure gains
connection/diagnostic context and is joined with the already-known operation
result; a successful close preserves that result. The earlier temporary
Kerberos configuration cleanup still runs afterward and joins its own cause.
A successful bind followed by a failed close now returns a command error
instead of silent success, without claiming the bind itself failed.

Six offline controls cover success, operation
failure, close failure, both failures, a wrapped close failure, and combined
operation/close/temporary-cleanup failures. They require exactly one close
invocation, operation-before-close-before-temporary-cleanup ordering, original
typed socket/filesystem provenance, nested EOF/permission causes and contextual
close text. There is no cleanup retry, new bind attempt or discovery replay.
The finalizer operates only on the already-owned connection; it does not
change dialing, TLS/GSSAPI authentication, deadlines or credential sources.

| Selected owner occurrences | Linux before | Linux after | Windows before | Windows after |
|---|---:|---:|---:|---:|
| errcheck | 1 | 0 | 1 | 0 |
| gci | 4 | 3 | 5 | 4 |
| **All analyzer families** | **262** | **260** | **199** | **197** |

Other family counts and all **40 enabled entries** are unchanged; `errorlint`
and typecheck remain zero. Configured formatting also resolves the command's
import-group finding. The finalizer adds no complexity/other findings; the
complete diagnostic test file and the seven previously cleaned configuration
files remain lint-clean where built. There are no added owner diagnostic
identities (ignoring line-number shifts in existing shadow messages).
Module-file diagnostics remain excluded from owner counts: this rerun reports
the same pre-existing local-replacement policy message twice instead of once.
These are selected occurrences, not a green expanded/full-product lint gate.
Receipts: `lint-reports/r4-diagnostic-close-after-{linux,windows}.{json,txt}`,
compared with `r4-join-fixture-after`.

**Qualification:** complete diagnostic/configuration/logging normal tests,
twenty shuffled complete diagnostic race iterations, diagnostic vet,
Linux and Windows/amd64 command builds, Windows/amd64 diagnostic test
cross-compilation, planning links/anchors and whitespace checks pass. The
new controls use injected closers/errors and require no live AD/KDC service;
they do not qualify a real authenticated LDAP session or a new connection
drain/deadline contract. Native Windows execution is not claimed. No SDK,
dependency, lint policy or unrelated daemon code changed.

**Remaining:** diagnostic output failures, per-candidate cause aggregation,
LDAP preparation context and existing command complexity/shadow findings;
other configuration debt, separate R11 lifecycle work and the broader red gate.

#### Diagnostic local error/result clarity and principal parsing

**Source:** `37ada1e` plus the preceding owner/fixture batches and this follow-up.
The diagnostic command now uses purpose-specific
validation/login/ticket/bind error variables rather than shadowing earlier
operation errors. TGT, cross-realm TGT and service-ticket expiries have distinct
names; the service expiry still supplies both final ticket-expiry messages.
Calls, ordering, error wrapping, log text, ticket selection, temporary-file
cleanup and LDAP close ownership are unchanged.

The principal splitter uses `strings.Cut` instead of index/slicing logic, while
retaining its first-`@` split and empty/missing-realm fallback. The separate SPN
realm stripper deliberately retains last-`@` semantics. Twelve principal and
eight SPN characterization cases passed before and
after the production edit. They cover empty components, explicit/fallback
realms, multiple delimiters, service instances, case/whitespace preservation
and exact binary string bytes. These helpers remain splitters, not validators;
the controls do not authorize malformed principals for authentication.

| Selected owner occurrences | Linux before | Linux after | Windows before | Windows after |
|---|---:|---:|---:|---:|
| gocritic | 1 | 0 | 1 | 0 |
| govet | 19 | 13 | 12 | 6 |
| **All analyzer families** | **260** | **253** | **197** | **190** |

Other family counts and all **40 enabled entries** are unchanged; `errcheck`,
`errorlint` and typecheck remain zero. The diagnostic production file now has
zero configured shadow findings, and the complete diagnostic test file remains
clean, as do the seven previously cleaned configuration files where built.
No owner diagnostic identities were added. These are selected diagnostic
occurrences, not independent defect counts or a green whole-product gate.
Receipts: `lint-reports/r4-diagnostic-locals-after-{linux,windows}.{json,txt}`,
compared with `r4-diagnostic-close-after`.

**Qualification:** complete diagnostic/configuration/logging normal tests,
twenty shuffled complete diagnostic race iterations, diagnostic vet,
Linux and Windows/amd64 command builds, Windows/amd64 diagnostic test
cross-compilation, planning links/anchors and whitespace checks pass. No
dependencies, lint policy, SDK or unrelated daemon source changed. No live
AD/KDC authentication, native Windows execution or broader lifecycle
qualification is claimed.

**Remaining:** diagnostic output failures, per-candidate cause aggregation,
LDAP preparation context and existing command complexity; other configuration
debt, separate R11 lifecycle work and the expanded gate's old-policy contract.

#### Diagnostic ordered SPN attempts and per-candidate causes

**Source:** `cd652ef` plus this follow-up. After explicit approval, the two
legacy diagnostic SPN loops were wired through one private
ordered-attempt helper. A separately tested structural step retained the exact
old failure text and first-success selection before changing error semantics.
The behavioral follow-up then reproduced the lost typed-cause failure with
an offline regression control and repaired it.

On exhaustion, the returned error now keeps the existing phase prefix and
joins each failed candidate's original cause with quoted SPN context in attempt
order. Ticket retrieval and GSSAPI bind failures have explicit stage context,
including ticket retrieval during the bind phase. `errors.Is` and typed
inspection work through both the candidate aggregate and later LDAP/file
cleanup errors. Empty candidate lists still return the original phase failure
without calling the attempt function. A later successful candidate still
returns success, not an earlier candidate's error.

There are no new attempts or authentication fallbacks: candidate order,
duplicate candidates, stop-on-first-success, selection of only the successful
ticket SPN for the bind phase, and the existing second ticket retrieval before
bind are preserved. No replay, candidate deduplication, credential-source change,
TLS policy change or LDAP ownership change was introduced. Existing progress
logs remain; the final all-failed error intentionally carries additional detail.

Eighteen ordered-attempt controls cover nine cases
under both phase prefixes: nil/empty lists, one failure, first/later/last
success, all failed, duplicate candidates and an empty successful candidate.
They assert exact callback sequences, no attempts after success or exhaustion,
unchanged inputs and exact failure text/order. A nineteenth control preserves
wrapped network timeouts, LDAP rejection types, duplicate candidates/causes,
quoted unusual SPNs and all original causes after connection/file cleanup;
cleanup must close once without replaying any candidate.

| Selected qualification measure | Linux before | Linux after | Windows before | Windows after |
|---|---:|---:|---:|---:|
| All analyzer occurrences | 253 | 253 | 190 | 190 |
| Legacy discovery cognitive complexity | 27 | 25 | 27 | 25 |

All family counts and **40 enabled entries** are unchanged; `errcheck`,
`errorlint` and typecheck remain zero. The new helper and complete diagnostic
test file add no configured findings, and the seven previously cleaned
configuration files remain clean where built. An initially exposed unwrapped
ticket callback return was contextualized and the final code requalified.
The complexity reduction does **not** close the legacy command's finding:
25 remains above the configured maximum 15; `runTGS` remains 19.
Receipts: `lint-reports/r4-spn-after-{linux,windows}.{json,txt}`,
compared with `r4-diagnostic-locals-after`. These selected diagnostic counts
are not a green expanded/full-product lint gate.

**Qualification:** complete diagnostic/configuration/logging normal tests,
twenty shuffled complete diagnostic race iterations on the structural step
and again on the final behavioral code, diagnostic vet, Linux and
Windows/amd64 command builds, Windows/amd64 diagnostic test cross-compilation,
planning links/anchors and whitespace checks pass. The focused ordered-attempt
controls cover **100% of the helper's statements**, not the whole command
(that focused run covers 4.0% of command statements). Authentication and bind
callbacks are not exercised against live AD/KDC services; these tests prove
ordered helper invocations and error/cleanup composition, not live wire counts
or a new cancellation/drain guarantee. Native Windows execution is not claimed.
No SDK, dependency, lint policy or unrelated daemon source changed.

**Remaining:** diagnostic output failures, LDAP preparation context and existing
command complexity; other configuration debt, separate R11 lifecycle work and
the expanded gate's old-policy contract.

#### Diagnostic LDAP endpoint/TLS preparation context

**Source:** `cd652ef` plus the preceding SPN follow-up and this explicitly
approved extraction/fix. The legacy diagnostic now prepares
endpoint/TLS configuration through a private helper before the unchanged
protected dial call. It validates the endpoint first, then invokes the existing
immutable trust owner's TLS builder for exactly that hostname. No trust
construction, credentials, discovery, network fallback or SDK API is added.

Endpoint and TLS-builder failures now identify their diagnostic preparation
stage using `%w`, preserving the error supplied by the existing owner. Endpoint
rejections do not echo the rejected URL into the new context. Failed TLS
preparation never exposes a partial configuration; successful preparation
returns the builder's exact configuration without cloning or overriding it.
The real nil-trust builder remains fail-closed rather than creating default
trust. The offline missing-trust regression reproduced the absent context
before the wrapping fix.

Twenty offline controls cover sixteen endpoint cases,
three injected TLS-builder failure cases and the real nil-trust method.
Endpoint cases include StartTLS/LDAPS, IPv6, trailing-dot hostnames, the allowed
root path, inclusive port 1/65535, invalid 0/65536, malformed input, unsupported
schemes and rejected userinfo/query/fragment/path data. They assert zero builder
calls for rejected endpoints, exactly one call with the original hostname on
success, exact returned configuration identity, original endpoint-error
unwrapping and no rejected sensitive URL data in errors. Typed/wrapped
filesystem fault injection and a partial-result-plus-error case preserve
`errors.Is`/typed provenance without claiming the real TLS builder performs
that injected I/O.

| Selected qualification measure | Linux before | Linux after | Windows before | Windows after |
|---|---:|---:|---:|---:|
| wrapcheck | 14 | 12 | 13 | 11 |
| All analyzer occurrences | 253 | 251 | 190 | 188 |
| Legacy discovery cognitive complexity | 25 | 24 | 25 | 24 |

Other family counts and all **40 enabled entries** are unchanged; `errcheck`,
`errorlint`, gosec and typecheck remain zero. Both diagnostic `wrapcheck`
findings are closed. The new helper and diagnostic tests add no configured
findings, and the seven previously cleaned configuration files remain clean
where built. An initial synthetic password-URL fixture triggered G101; the
userinfo-rejection control now uses password-free userinfo, with no suppression
or policy weakening. Legacy discovery complexity 24 and TGS complexity 19
remain above the configured maximum 15.
Receipts: `lint-reports/r4-ldap-prepare-after-{linux,windows}.{json,txt}`,
compared with `r4-spn-after`. These are selected occurrences, not a green
whole-product gate.

**Qualification:** complete diagnostic/configuration/logging normal tests,
twenty shuffled complete diagnostic race iterations, diagnostic vet, Linux
and Windows/amd64 command builds, Windows/amd64 diagnostic test cross-compilation,
planning links/anchors and whitespace checks pass. The preparation helper has
**100% statement coverage** in its focused controls (2.5% for the whole command
in that focused run). These controls do not dial or authenticate; no live AD/KDC
exchange, real TLS handshake or native Windows execution is claimed. The
preceding SPN changes remain qualified and uncommitted. No dependency, SDK,
lint policy or unrelated daemon source changed.

**Remaining:** diagnostic output failures and existing command complexity;
other configuration debt, separate R11 lifecycle work and the expanded gate's
old-policy contract.

#### Diagnostic command declaration hygiene

**Source:** `cd652ef` plus the preceding SPN/LDAP preparation follow-ups.
The diagnostic command now has its missing command package
comment, and three unused Cobra callback parameters are explicitly `_`.
Callback types, command registration, arguments, flags, defaults and execution
bodies are unchanged. No argument validator, context propagation, output
handling or discovery policy is changed in this declaration-only batch.

Selected full-profile receipts
`lint-reports/r4-cli-hygiene-after-{linux,windows}.{json,txt}` compared with
`r4-ldap-prepare-after` remove exactly four revive occurrences per platform:
**251 to 247 Linux / 188 to 184 Windows**. There are no added diagnostic
identities; all other family counts and all **40 enabled entries** are
unchanged. The diagnostic has three remaining configured findings on each
platform: legacy discovery complexity 24, TGS complexity 19 (maximum 15),
and discovery's always-nil error result. The selected inventory is not a
green whole-product lint gate.

**Qualification:** complete diagnostic normal tests, twenty shuffled complete
diagnostic race iterations, diagnostic vet, Linux/Windows command builds,
Windows diagnostic test cross-compilation, planning links/anchors and
whitespace checks pass. Nine Linux executable controls cover root/subcommand
help, missing/extra TGS arguments, unknown command/flag and missing-config
failures in both handlers. They check expected exit status/output, errors on
stderr without usage output, and stop before discovery/authentication. These
are qualification probes, not new persistent regression tests. No live AD/KDC
or native Windows execution is claimed. Scratch executables were removed.
All pending SPN/preparation edits remain intact; nothing is committed or pushed.

#### Diagnostic discovery result signature

**Source:** `cd652ef` plus the preceding uncommitted diagnostic follow-ups.
After explicit approval, semantic references identified one caller of
discoverDC. A private injectable SRV lookup boundary
first characterized the unchanged discovery flow with its original
`(string, error)` result. Complete diagnostic normal/race tests and vet passed
before the always-nil error result and unreachable caller error branch were
removed. This is signature cleanup, not a discovery-policy correction.

Twenty-six offline controls cover thirteen resolver
cases under both values of `UseTLS`. They assert the exact SRV query and one
lookup, DNS-error/empty-result fallback, rejection of records accompanied by an
error, first-record selection without reordering, ignored canonical names,
default and explicit ports including 1/65535, removal of only one trailing dot,
unchanged empty-target output, and preservation of record pointer order/values.
Each subtest owns its copied resolver records. Plain and wrapped typed resolver
timeouts deliberately exercise the existing fallback; no preservation of those
discarded causes is claimed.

| Selected qualification measure | Linux before | Linux after | Windows before | Windows after |
|---|---:|---:|---:|---:|
| unparam | 1 | 0 | 1 | 0 |
| All analyzer occurrences | 247 | 246 | 184 | 183 |
| Legacy discovery cognitive complexity | 24 | 22 | 24 | 22 |

Receipts: `lint-reports/r4-dc-discovery-after-{linux,windows}.{json,txt}`,
compared with `r4-cli-hygiene-after`. All other family counts and all
**40 enabled entries** are unchanged; there are no new diagnostic identities,
and diagnostic tests and the seven previously cleaned configuration files
remain clean where built. Only two diagnostic findings remain on either
platform: legacy discovery complexity 22 and TGS complexity 19, above maximum
15. The broader product gate remains red.

**Qualification:** complete diagnostic/configuration/logging normal tests,
twenty shuffled complete diagnostic race iterations, diagnostic vet, semantic
diagnostics, Linux/Windows command builds, Windows diagnostic test
cross-compilation, planning links/anchors and whitespace checks pass.
The injected lookup helper has **100% statement coverage** in focused controls;
the real-resolver forwarding wrapper is intentionally unexecuted (0%), and
focused whole-command coverage is 5.1%. No live DNS/AD/KDC or native Windows
execution is claimed; scratch executables were removed.

**Remaining policy:** resolver errors still fall back silently to the domain,
and the legacy `UseTLS` default still returns `ldap://` with port 636 rather
than changing the scheme. No endpoint validation, alternate-record retry,
priority/weight selection, timeout or cancellation policy is added here.
Those concerns, diagnostic output failures, existing command complexity and
R11 cancellation/lifecycle work remain separate behavioral tasks. All pending
edits remain uncommitted and unpushed.

#### Diagnostic required identity and target-realm preparation

**Source:** `cd652ef` plus the preceding uncommitted diagnostic follow-ups.
After explicit approval, semantic references identified the two command
handlers' Cobra and configuration-failure-test callers. The duplicated
keytab/principal/domain checks and TGS target-realm parser were first copied
into private helpers with offline controls; complete diagnostic normal/race
tests and vet passed before either handler was rewired.

The shared required-identity check preserves the exact
error strings and Kerberos-before-domain rejection precedence. Legacy
discovery still runs its full `cfg.Validate()` first, while TGS gains no full
configuration validation. The target-realm helper preserves last-`@`
selection, uppercase conversion and fallback to the configured DNS domain
when the selected realm is empty. Principal parsing, cross-realm comparison,
logs, DNS/KDC calls, credential loading, TLS and cleanup order are unchanged.

Twenty-four offline controls cover ten identity
cases and fourteen realm cases. Identity cases include nil/empty Kerberos
configuration, each missing credential field, missing domain, error precedence,
successful input and unchanged treatment of whitespace/binary bytes; successful
and failed checks must not mutate the supplied configuration. Realm cases
include absent/empty realm and fallback, multiple delimiters, empty service,
instances, casing, preserved whitespace, Unicode uppercase and the existing
invalid-UTF-8 conversion behavior. These are narrow helper contracts, not
claims that full legacy configuration validation accepts those unusual inputs.

| Selected qualification measure | Linux before | Linux after | Windows before | Windows after |
|---|---:|---:|---:|---:|
| gocognit occurrences | 14 | 13 | 14 | 13 |
| All analyzer occurrences | 246 | 245 | 183 | 182 |
| Legacy discovery cognitive complexity | 22 | 20 | 22 | 20 |
| TGS complexity finding | 19 | None (at most 15) | 19 | None (at most 15) |

Receipts: `lint-reports/r4-diagnostic-input-after-{linux,windows}.{json,txt}`,
compared with `r4-dc-discovery-after`. The measured legacy reduction is smaller
than the initial estimate because the extracted check still needs a caller
error guard; the TGS finding nevertheless closes under the unchanged maximum
15. No new diagnostic identity is added; all other family counts and all
**40 enabled entries** remain unchanged. The new helpers, diagnostic tests
and seven previously cleaned configuration files remain clean where built.
Only legacy discovery complexity 20 remains as a configured diagnostic finding.

**Qualification:** complete diagnostic/configuration/logging normal tests,
twenty shuffled complete diagnostic race iterations, diagnostic vet, semantic
diagnostics, Linux/Windows command builds, Windows diagnostic test
cross-compilation, planning links/anchors and whitespace checks pass. Both
input helpers have **100% statement coverage** in their focused controls
(3.9% for the whole command in that run). No live DNS/AD/KDC or native Windows
execution is claimed; scratch executables were removed.

**Remaining:** legacy command complexity, existing discovery/output policy,
separate R11 cancellation/lifecycle work, broader configuration debt and the
expanded gate's old-policy contract. No dependency, SDK API, lint policy or
unrelated daemon source changed. All pending edits remain uncommitted/unpushed.

#### Diagnostic LDAP phase ownership

**Source:** `cd652ef` plus the preceding uncommitted diagnostic follow-ups.
After explicit approval, the existing LDAP preparation/dial/bind/close body
moved into a private LDAP phase owner. The caller retains
configuration validation, Kerberos client construction/login, initial ticket
selection and the step-two announcement, then returns the phase result.
The phase owns the unchanged deferred checked LDAP close; the caller still
destroys its Kerberos client before removing its temporary configuration.
Thus LDAP-close, client-destroy and temporary-file-cleanup ordering remains
source-preserved without introducing lifecycle hooks or transport abstractions.
Endpoint selection, TLS preparation, dial, candidate attempts, credentials,
messages and wrapped/joined causes are unchanged.

Four new offline phase controls cover unsupported
schemes, malformed endpoint escapes, rejected userinfo and missing immutable
trust. They assert exact preparation failure context, nonnil unwrapping,
endpoint/trust immutability and rejection-data privacy. A nil Kerberos client
ensures these failure paths do not attempt ticket/bind work; the debug flag
does not bypass missing-trust rejection. Existing ordered-attempt, typed-cause
and checked-close controls continue to run in the full diagnostic suite.

Full-profile receipts
`lint-reports/r4-ldap-phase-after-{linux,windows}.{json,txt}` compared with
`r4-diagnostic-input-after` remove the final diagnostic complexity finding:
**245 to 244 Linux / 182 to 181 Windows** selected owner occurrences.
Both legacy discovery and the extracted phase now meet the unchanged maximum
complexity 15. There are **zero configured occurrences under `cmd/krbdiag/`**
on either platform, no added diagnostic identities, and all other family
counts and all **40 enabled entries** remain unchanged. Previously cleaned
configuration files remain clean where built. This is diagnostic-owner closure,
not closure of broader configuration/R11 debt or a green whole-product gate.

**Qualification:** complete diagnostic/configuration/logging normal tests,
twenty shuffled complete diagnostic race iterations, diagnostic vet, semantic
diagnostics, Linux/Windows command builds, Windows diagnostic test
cross-compilation, planning links/anchors and whitespace checks pass. The new
preparation-failure controls cover **17.2% of the extracted phase's statements**
(3.9% of the command in that focused run); they do not execute its successful
protected dial, authenticated bind or production connection-close path.
Existing close/cause controls are not substitutes for that authenticated
integration qualification. No live DNS/AD/KDC or native Windows execution
is claimed; scratch executables were removed.

**Remaining:** successful authenticated phase integration, existing
discovery/output policy, separate R11 cancellation/lifecycle work, broader
configuration debt and the expanded gate's old-policy contract. No dependency,
SDK API, lint policy or unrelated daemon source changed. All pending edits
remain uncommitted/unpushed.

### R5 / P2: Repeated transport and compatibility paths amplify change cost

**DNS/Kerberos shutdown and SDK LDAP option extractions complete; broader structural risk.**
[ListenerDrain](pkg/netutil/listener_drain.go) owns their proven shared
close/drain/rejoin mechanic; adapters retain framing, admission and endpoints.
A private [LDAP option assembler](ad/adclient/session.go) now supplies the
serial facade and racing lanes with the same hostname-based endpoint, resolved
dial addresses, trust, protection, binder, hooks and read profile. The callers
still own connection receipts, pinning and session lifetimes. Only the serial
facade can forward explicit mutation enablement.

The protected-wire parity matrix passed before and after the extraction:
serial and racing reads succeed over StartTLS and GSS sealing, reject a trusted
certificate for the wrong controller before binding, and reject results over
the configured read limit. The controls check typed failures, success
provenance and exact dial, search, broker and trace counts. Pinned address
election, race pool reuse and mutation outcome/no-replay checks remain separate.

SDK build, normal tests, vet, Staticcheck, both maintained seeded race runs
and the randomized race run passed, as did the local DNS and combined consumer
race suites and protected LDAP consumer contracts. Windows SDK tests
cross-compiled; they were not run on Windows. The changed-line blocking
profile and Linux/Windows advisory profiles reported no findings. The
unfiltered blocking lint gate also fails on unchanged `4ac9531` (477 reported
findings); that backlog was not part of this extraction. No live directory
service or release publication was used.

**LDAP racing lifecycle follow-up:** the parent already propagates shutdown to
active racing candidates before waiting. A protected-wire regression showed
that caller, view, or parent cancellation could still publish rows when it
arrived during broker release. The racing facade now checks cancellation after
release, callback drain and any generation retirement, retaining caller causes
and elected connection provenance without publishing entries. A pooled lane
also becomes idle atomically with the decision that it need not be retired,
so topology reconciliation can either take ownership of an idle lane or leave
cleanup to its releasing operation. StartTLS and GSS release-barrier tests
check exact read/grant counts; a held socket close verifies that a timed-out
parent Close leaves cancellation in force and a retry joins cleanup. First
complete response election, directory-level negative results, serial reads
and mutation behavior are unchanged. Offline qualification passed the full SDK
build, normal tests, vet, both seeded race runs and the randomized race run,
plus 20 shuffled runs of the focused lifecycle matrix under the race detector.
Local DNS and combined consumer tests and the independent protected LDAP
consumer passed. Windows amd64 and arm64 SDK and combined consumer tests
cross-compiled. Changed-line lint was clean; the unfiltered lint gate still
reported 477 findings.

**Native Winbind and SSSD stream lifecycle extraction complete.**
[The internal NSS stream owner](internal/nsssession/session.go) runs the common
disconnect monitor, socket deadlines, request budget, frame clearing, request
accounting, and checked reply write. The existing query owner still controls
admission and normal socket close. The responders retain framing, Winbind's
negotiation gate, SSSD's optional version exchange, and protocol-specific
enumeration failure handling. The transport characterization passed on both
the original and refactored responders: clean EOF, back-to-back frames,
truncation, deadline setter errors, short writes, and cancellation during
write. Repeated focused race tests, root build and vet, changed-line lint,
and Windows amd64 cross-compilation passed.

The full normal suite remains blocked by five Linux process tests timing out
before the initial metadata scans and by the DNS exported-surface fingerprint
mismatch. The same six test failures reproduced on unchanged `e9e5445`.
The first maintained race pass hit the same process and DNS failures, then
reached the application package's 120-second timeout; later passes did not run.
No live directory or hosted-client qualification was performed.

**Compatibility point-lookup routing consolidated.**
[The compatibility handler](pkg/handlers/handler.go) uses one routing decision
for timed and untimed user and group name lookups. Numeric lookups select the
typed service, timed Domain, or standalone legacy backend once. The shipped
daemon constructs a Domain-backed typed handler; the legacy constructors and
standalone backend retain their contracts. The parity matrix checks complete
response payloads for all four point lookups and zero-ID refusals. It also
asserts the intentional differences: typed qualifier rejection and the legacy
group-ID replay tail. Authentication dispatch, enumeration/cache behavior and
SID batching were not changed. Focused normal and repeated race tests, vet,
changed-line lint, Linux build and Windows amd64 compile-only tests passed.

**Legacy list reply cache consolidated.** User and group list commands share
[one private cache implementation](pkg/handlers/list_cache.go), with separate
entries and locks. The typed production path still bypasses both caches.
The before/after characterization verifies complete reply fields, independent
expiry at the 30-second boundary, empty-payload misses, and copies on both
store and read. Enumeration and backend routing are unchanged. Shuffled
handler and caller tests, 20 handler race runs, vet, changed-line lint, Linux
command builds and Windows amd64 compile-only tests passed.

**Winbind passwd record construction consolidated.** Name, UID, SID and
enumeration replies use one [private record builder](pkg/handlers/users.go).
The command handlers still own their validation, logging and response
placement, including the SID-specific password placeholder. The
characterization compared complete replies on both production and legacy
routes before and after the extraction. Shuffled caller and handler tests,
20 shuffled handler race runs, vet, changed-line lint, Linux daemon build
and Windows amd64 test cross-compilation passed.

**Winbind group record construction consolidated.** Name, GID and
enumeration replies use one [private record builder](pkg/handlers/groups.go).
The callers retain their own membership normalization, reply placement
and serialization; the GID replay ordering and tail remain legacy-only.
Before/after tests checked full name and GID replies on both routes and
the complete multi-record enumeration payload. Three shuffled runs of
handler and caller tests, 20 shuffled handler race runs, vet, changed-line
lint, Linux command builds and Windows amd64 test cross-compilation passed.

**Winbind enumeration validation consolidated.** The passwd and group
packers share [name and duplicate ID checks](pkg/handlers/enumeration.go).
Each packer retains its validation order, record layout and backend routing.
Before/after tests checked the typed cause and attribute of the first invalid
record, the absence of partial replies, and the acceptance of distinct UIDs
that share a valid primary GID. Three shuffled handler and caller runs,
20 shuffled handler race runs, vet, changed-line lint, Linux command builds
and Windows amd64 test cross-compilation passed.

**Winbind group point-reply encoding consolidated.** `GETGRNAM` and
`GETGRGID` share one [fixed-record and member-list encoder](pkg/handlers/groups.go).
Lookup, normalization, legacy-only GID ordering and tail, and enumeration
stay outside it. Before/after characterization checked complete replies
on both routes for empty membership and a two-member group with a
full-width GID. Shuffled handler and caller tests, handler race tests,
vet, changed-line lint, Linux command builds, and Windows amd64 test
cross-compilation passed.

**Winbind fixed group record encoding consolidated.** Point replies and
group enumeration now use one [520-byte encoder](pkg/handlers/groups.go).
Before/after tests checked empty and adjacent enumeration records, name
truncation, full-width GID and member count, and complete point replies on
both production and legacy routes. Validation, record order, member sidebands
and the legacy GID tail are unchanged. Three shuffled handler and caller
runs, 20 shuffled handler race runs, vet, changed-line lint, Linux command
builds, and Windows amd64 test cross-compilation passed.

**Winbind fixed passwd record encoding consolidated.** `GETPWNAM`,
`GETPWUID`, `GETPWSID`, and `GETPWENT` now use one
[1,288-byte encoder](pkg/handlers/users.go). The SID-only `*` placeholder,
point/enumeration placement, lookup routing, and enumeration validation
order are unchanged. Complete replies matched the original serializer on
typed and legacy routes. Enumeration tests matched empty and adjacent
records, full-width IDs, and fixed-field boundaries before and after the
change. Three shuffled handler and caller runs, 20 shuffled handler race
runs, scoped vet, changed-line lint, Linux command builds, and Windows
amd64 test cross-compilation passed.

**Exit:** demonstrate the same mechanism, establish failure parity, extract
one mechanic, then verify both adapters and wire/ABI fixtures. Do not build
a second identity/admission framework or abstract dissimilar platform engines.

### R7 / P2: Remaining test gaps are concentrated at legacy and command edges

**Local qualification blockers repaired.** On `c8da9b0`, the maintained
normal gate reproduced five Linux process-test failures and the frozen
DNS/discovery inventory mismatch. R14 had removed the initial domain-info
completion message used with the trust and DC scan messages to establish a
stable boundary before the protected-directory probes. The scanner now
reports completion after the initial refresh returns with a live context;
the readiness assertions and their timeouts are unchanged.

The DNS/discovery contract now requires exactly one approved
`dcrouter.RefreshSitePreference` declaration on each platform and hashes
all other declarations against the original digest. Both Linux and
Windows inventories matched the historical digest after removing only
that addition.

Offline Go 1.26.11 qualification passed `make test build vet race shuffle`
with both original fixed seeds and the randomized run, without changing
package timeouts or skipping tests. The longest automount race pass took
246 seconds of its existing 300-second budget. Changed-line lint passed.
This restores the local gates; it does not qualify hosted or live systems.

**Selected Phase 16 contracts complete; broader coverage/headroom remains.**
Current Linux owner-local samples: directoryquery **18.5%**, legacy LDAP
**32.2%**, ldapclient **50.9%**, Kerberos proxy **55.1%**, domain **58.6%**,
DNS proxy **65.8%**, logging **84.9%**. SDK adclient **90.8%**, LDAP **86.8%**,
DNS **77.4%**, Kerberos **76.2%**. The historical diagnostic samples of
**0%** for both commands predate later command tests. These direct attribution
numbers guide probes, not “tested/untested owner” labels.

**DNS diagnostic entrypoint failure coverage.** At `ad5baf9`, Linux
owner-local `dnsdiag` coverage was **88.3%**. Existing command tests checked
admission, successful lifecycle routing, and signal cancellation; lookup
and short-write failures otherwise relied on lower-level tests. The added
controls use the real command exit-code path with these collaborators:

| Collaborator | Offline controls and observable result |
|---|---|
| Configuration reader and parser | Missing, directory, 1 MiB + 1 byte, malformed YAML, and invalid domain: status 1, no report, no system DNS load, and no query to the private peer. Valid configuration at exactly 1 MiB succeeds. |
| Injected OS DNS discovery | Too many endpoints and cancellation during discovery: one load, status 1, no report, and no query to the monitored peer. A success control filters and deduplicates entries and verifies child-domain routing before and after route installation. |
| Resolver over private UDP | NXDOMAIN at stages 1, 2, 4, and 5, and an unavailable SRV record at stage 3: status 1, failing stage and query on stderr, no success report or extra datagrams to any configured peer. |
| Final report writer | Zero-progress short write after five successful queries: status 1, one failed write attempt, no success report, and no extra datagrams. |

No production behavior changed. The Linux owner-local profile reached
**92.5%**, not a coverage target. Shuffled DNS diagnostic, resolver and output
tests, ten shuffled DNS diagnostic race passes, scoped vet, changed-line
lint, Linux command builds, and Windows amd64 compile-only tests passed.
A built Linux CLI check confirmed help status 0 and malformed-config
status 1 with empty stdout, sanitized stderr and no private DNS traffic.
Native platform discovery, live servers, and the broader R7 matrix remain
outside this batch.

**Kerberos diagnostic entrypoint failure coverage.** At `f53f715`, Linux
owner-local `krbdiag` coverage was **65.5%**. The exit-code wrapper and
lower-level failures already had tests, but coverage of the real command
runners stopped mostly at the configuration loader. A private KDC-discovery
function seam keeps the production resolver and ordering unchanged and lets
the normal suite exercise both runners without DNS, a KDC, or LDAP.

| Collaborator | Offline controls and observable result |
|---|---|
| Configuration and identity admission | Both commands reject missing or malformed configuration and missing Kerberos identity. Pre-cancellation preserves its cause without emitting configuration progress. None reach discovery. |
| KDC discovery | Joined discovery failure names the failed stage; cross-realm TGS stops before target discovery on joined failure. Cancellation at target discovery retains the context and caller cause after exactly two ordered lookups. |
| Local keytab loading and cleanup | Both commands reach local keytab loading after one successful discovery. Malformed synthetic keytabs fail before login and leave no temporary Kerberos configuration. |

All new controls assert status 1, stderr diagnostics, empty stdout, and
no success report. Existing report-write and signal tests remain in the
normal suite. The Linux owner-local profile reached **75.0%**. Shuffled
command and diagnostic-output tests, ten command race passes, scoped vet,
changed-line lint, Linux command builds, and Windows amd64 compile-only
tests passed. Six built Linux CLI cases matched baseline output and status
after excluding log timestamps. The wider R7 matrix and live platform
qualification remain open.

**Legacy LDAP name/SID lookup coverage.** At `1c83aad`, neither direction
was exercised at the [legacy client](pkg/ldap/client.go) boundary. An
in-memory LDAP peer now verifies the search base, subtree scope, escaped
filter, attribute projection, and a single request per lookup. Success
controls preserve first-entry selection and user, group, and unknown
account types. Empty searches retain the original not-found errors.

Both wrappers previously flattened LDAP denial and deadline causes.
They now retain the underlying errors without changing the displayed
text. Denial and expiry after an entry publish neither a value nor an
account type; the latter still uses the default 30-second search budget.
The tests use a synthetic clock and no network sockets or credentials.
The baseline reproduced cause loss in all four denial and expiry cases.
Linux owner-local coverage rose from **42.6%** to **69.7%**. Shuffled
LDAP, handler, SID lookup and SID mapping tests, ten shuffled legacy
LDAP race passes, a handler race pass, scoped vet, Linux command builds,
Windows amd64 compile-only tests, and Linux/Windows changed-line lint
passed. This batch does not change lookup selection, retries, or the SDK,
and does not qualify the other legacy LDAP methods or live directory
behavior.

**Legacy LDAP enumeration coverage.** At `871770f`, neither
`ListUsers` nor `ListGroups` was covered through the legacy client.
An in-memory peer now verifies the exact base, subtree scope, filters,
and requested attributes. Both methods issue one unpaged search with
no paging controls even when the connection provider supplies a page
size. Successful results retain directory order, and zero entries
produce a non-nil empty list. User enumeration omits computer accounts
and entries missing a primary GID; an invalid GID is not skipped.

Controls verify that an LDAP denial, server size limit, or deadline after
a valid row retains its typed cause and returns no list. Invalid POSIX
IDs or SIDs, duplicate IDs or SIDs, and ranged group membership likewise
fail without returning a prefix of the list. The tests verify caller
results, not whether raw entries may already have reached the object
cache. No runtime behavior changed: the borrowed transport, existing
budgets, and unpaged legacy policy remain unchanged. This batch does
not qualify large live directories, typed responder enumeration, or
user-to-group lookup.

Linux owner-local coverage rose from **69.7%** to **74.2%**. Shuffled
normal and race tests, scoped vet, Linux command builds, Windows amd64
compile-only tests, and Linux/Windows changed-line lint passed.

**Legacy LDAP direct membership coverage.** At `fd51db5`, the legacy
client's `GetUserGroups` had no facade-level coverage. An in-memory LDAP
peer now checks the exact ordered unpaged searches and projections:
escaped user lookup, one group lookup per `memberOf` reference, and
reverse GID validation for each eligible distinct group. The positive
control preserves directory order, excludes distribution groups and
groups without a POSIX GID, and returns a repeated membership only once.
The tests distinguish successful empty results from missing users.

Missing or ambiguous user rows and ranged `memberOf` stop before group
lookups. Denial, missing or invalid groups, a conflicting GID, and reverse
GID mismatch or timeout return no GIDs even after an earlier group
validated. The fake clock verifies the existing 30-second search budget
for a stalled reverse lookup; no subsequent search is sent. The legacy
path does not expand primary or nested groups. Runtime behavior and cache
policy did not change.

Linux owner-local coverage rose from **74.2%** to **76.1%**. Shuffled
normal tests, ten shuffled legacy LDAP race runs, related SID and handler
race tests, scoped vet, Linux command builds, Windows amd64 compile-only
tests, and Linux/Windows changed-line lint passed. No live directory,
membership mutation, or typed responder behavior was exercised by the
new tests.

**Legacy LDAP user and group point-read coverage.** At `a011b37`, the
legacy facade had static mapping-refusal tests but no wire coverage for
users by name, UID, or SID or groups by name or GID. An in-memory peer
now checks the exact ordered unpaged searches and projections for all
five routes, including escaped names, binary SID canonicalization,
and reverse POSIX ID and SID checks before returning a record. Numeric
lookups without an entry SID still succeed without a reverse SID search.

The tests distinguish missing and ambiguous results, reject mismatched
lookup keys, invalid IDs or SIDs, and conflicting inverse identities,
and verify that malformed SID and reserved numeric inputs send no
search. LDAP denials and deadlines after an entry preserve the typed
cause and return no record. The fake clock distinguishes the existing
30-second budget for each search from a single budget for the complete
lookup. Failure cases assert no further search. This qualifies caller
results only; runtime behavior, caching, and borrowed transport
ownership did not change.

Linux owner-local coverage rose from **76.1%** to **79.4%**. Shuffled
normal tests, ten shuffled legacy LDAP race runs, related query,
attribute, SID and handler race tests, scoped vet, Linux command builds,
Windows amd64 compile-only tests, and Linux/Windows changed-line lint
passed. No live directory, mutation, or typed responder behavior was
exercised by the new tests.

**Shared directory query census coverage.** At `effdc7c`, the shared
reader's direct tests mainly checked source metadata. A scripted machine
session now verifies schema and base probes, page controls, binary
attribute projection, and bounded admission. It checks publication only
after two consecutive complete inventories agree, even when row and page
order differ. USN, GUID, and projected data changes require another scan;
alternating results exhaust the four-scan limit.

The controls cover missing paging receipts, repeated cookies, referrals,
late denial or caller deadline, duplicate DNs and GUIDs, and projection
errors. They verify the exact 512 KiB decoded-inventory boundary across
pages and no partial result or further search on failure. Two controls
reproduced cancellation and DC change during the fourth scan being
reported as `ErrUnstable`. The reader now rechecks cancellation and
session provenance after every completed scan, not just a matching scan.
The scope is the shared reader and its request contract; this does not
requalify each provider's live AD schema or protected transport.

Linux owner-local coverage rose from **18.5%** to **91.0%**. Three
shuffled normal runs of the reader and related callers, twenty shuffled
reader race runs, related caller race tests (including the focused
automount census tests), scoped vet, Linux command builds, Windows amd64
compile-only tests, and Linux/Windows changed-line lint passed.

**Daemon bounded LDAP read lifecycle.** At `67c7648`, a pre-canceled
proxy search returned the expected error but still reached the server
over both verified TLS and mutually authenticated GSS sealing. The daemon
now checks the caller context before handing an admitted machine or proxy
read to asynchronous LDAP dispatch. Cancellation and deadline errors
remain matchable. This guard does not promise to prevent a send when
cancellation races with dispatch.

The loopback-only synthetic KDC and LDAP peer checks the projected binary
value, the exact decoded-byte limit, one byte over the limit, an extra
entry beyond the request size limit, and LDAP denial after an entry.
Cancellation after the peer sees a search returns no result and leaves
the machine connection usable without rebinding. Closing that connection
during a search returns a network error and refuses the next call.
Wire and bind counts rule out extra dispatches, including refused byte
bounds and already canceled or expired calls. No SDK, transport, or
credential policy changed.

Three shuffled Linux normal runs, twenty focused race runs, and the
LDAP client, proxy, and domain package race suites passed. Scoped vet,
Linux daemon build, Windows amd64 compile-only tests, and Linux/Windows
changed-line lint passed. LDAP client statement coverage moved from
**54.3%** to **54.7%**.

**Daemon Kerberos proxy deadline and lifecycle coverage.** At `fc1ba78`,
both serving loops sent a reply when a forwarder reported success after
observing the request deadline. Both now check the request context before
forwarding and after successful forwarding, before handing a reply to the
socket. A forwarder error retains its cause and request metadata. This
does not make the context check atomic with socket I/O or change the
separate TCP I/O deadlines.

Single-transport loopback fixtures verify that an expired UDP request
produces no datagram and that an expired TCP request closes the stream
without a frame. A fresh request succeeds on the same UDP socket or a new
TCP connection. Exact forwarder counts and empty connection, worker, and
byte reservations are checked after drain. In-process controls verify
already-canceled dispatch refusal, late success after cancellation, and
preservation of an upstream error. The fixtures own their bound sockets
directly: an initial test using legacy dual bind hit a TCP port collision
during race testing. Production startup, snapshot routing, and the SDK
KDC transport are unchanged.

Three shuffled Linux owner and work-budget runs, the shuffled daemon
suite, twenty focused race runs with the prior failing shuffle seed, and
related package race suites passed. Scoped vet, Linux command builds,
Windows amd64 compile-only tests, and Linux/Windows changed-line lint
passed. Kerberos package statement coverage moved from **55.1%** to
**55.4%**. No live KDC or AD was used.

**Daemon DNS proxy deadline and recovery coverage.** At `c979c93`, both
listener loops sent a reply when the packet handler returned success
after observing its request deadline. Both now check the request context
before invoking the handler and again before accepting its successful
response. Handler errors keep their original cause. This does not make
the context check atomic with socket writes or change TCP I/O deadlines.

Single-transport loopback fixtures verify no UDP datagram or TCP frame
for an expired query. A fresh query succeeds on the same UDP socket or
the same TCP connection, preserving the DNS stream's existing
skip-and-continue behavior. Exact handler counts and empty connection,
worker, and byte reservations are checked after drain. In-process
controls verify pre-canceled dispatch refusal, suppression after
retirement, and preservation of a handler error after cancellation.
The DNS parser, resolver and cache behavior, and listener binding policy
are unchanged.

Three shuffled Linux DNS and shared-listener runs, the shuffled daemon
suite, twenty focused race runs, and DNS and shared-listener race suites
passed. Scoped vet, Linux command builds, Windows amd64 compile-only
tests, and Linux/Windows changed-line lint passed. DNS package statement
coverage moved from **65.8%** to **66.0%**. No live DNS or AD was used.

#### R11-R20 entrypoint failure evidence matrix

This closes the offline R7 evidence-mapping batch. Each row identifies the
production path, the test boundary, and what the assertions establish. A
source trace between two tested boundaries is not an end-to-end test.
Subprocess status, socket EOF, and cleanup handshakes are asserted directly;
no aggregate coverage percentage or `-coverpkg` inference is used as proof.

| Finding | Entrypoint -> collaborator | Direct failure and positive controls | Evidence boundary |
|---|---|---|---|
| R11 DNS diagnostic | `dnsdiag live-test` -> config, staged discovery, resolver, and report writer | [Command controls](cmd/dnsdiag/main_test.go): malformed YAML, canceled admission, failed stages with no subsequent work, short final write with nonzero status, and a successful staged private DNS run. [Signal control](cmd/dnsdiag/signal_unix_test.go): SIGTERM during a TCP query yields peer EOF, exit 1, and no success report. | In-process command and re-executed test binary using the real signal runner and a private DNS peer. |
| R11 Kerberos diagnostic | `krbdiag legacy-discovery` / `tgs` -> configuration, operation-owned discovery, ticket/LDAP operations, and stderr | [Command admission/discovery and keytab cleanup](cmd/krbdiag/main_entrypoint_test.go); [report controls](cmd/krbdiag/report_test.go): both commands report success once, or return nonzero on short/failed output and suppress the report on cleanup error. [Private KDC controls](cmd/krbdiag/kdc_test.go): cancel and drain, preserve rejection, and complete authenticated exchange. [Signal runner](cmd/krbdiag/signal_unix_test.go) checks exit status, cleanup, and signal restoration; [Linux pipe controls](cmd/krbdiag/progress_linux_test.go) cover blocked progress. | Command tests, collaborator tests, and re-executed signal/pipe harnesses. The report tests inject operation results; they do not prove a full command transaction with a live KDC and DC. |
| R12 | Software password credential acquisition, including uncached service tickets -> shared producer and serialized credential lease | `TestSoftwareProfileBudgetThroughASAndTGS` exercises valid AS preauthentication and TGS with synthetic delays exceeding five seconds under a 30-second scope ([fixture](ad/kerberos/password_test.go)). [Cache controls](ad/internal/credential/cache_budget_test.go) verify earlier/default deadlines, producer/waiter isolation, retry after producer expiry but not rejection, and clear/close/lease behavior. | SDK credential and cache boundaries; not native credential backends or a daemon command. |
| R13 | SDK `New`, `Pin`, and pinned reads -> endpoint validation and resolver admission | [Pinned endpoint tests](ad/adclient/endpoint_test.go) reject unspecified and multicast variants, including mixed answers. Static rejection avoids admission; resolver rejection balances broker ownership without authentication, dial, or fallback. Valid mapped IPv4 deduplicates and reaches a protected peer; valid IPv6 zones stay distinct. | Public SDK API with injected resolver/broker/dialer and a private protected peer. |
| R14 | `Domain.StartDomainInfoScanner` -> site preference refresh and LDAP site DNS optimization under one lookup budget | [Domain scanner controls](pkg/domain/domain_info_context_test.go) verify canceled publication refusal and `Close` joining a held scanner. [Router controls](pkg/dcrouter/site_state_test.go) assert eight admitted and eight joined target lookups, no late publication, and successful deduplicated routing updates. [LDAP optimizer controls](pkg/ldapclient/ad_client_test.go) assert canceled versus successful DNS tier publication. | Scanner owner and separate collaborator assertions. The shared budget across both calls is traced in [scanner source](pkg/domain/domain_info_scanner.go), not measured by one full scanner-to-peer test. |
| R15 | Legacy `Domain.Close` -> scanner and DNS/Kerberos infrastructure, LDAP retirement, then owned credentials | [Close controls](pkg/domain/domain_close_test.go) hold infrastructure and LDAP owners, verify retained typed failures and selective rejoin, and check credential ordering and borrowed-owner exclusion. An exact LDAP timeout does not restart with progress; releasing held work permits a clean join. | Domain lifecycle with private children and controlled closers; not an installed daemon shutdown. |
| R16 | Compatibility `ldap.NewClient(...).SearchWithContext` / `Search` -> searcher and borrowed LDAP response reader | [Pipe controls](pkg/ldap/searcher_test.go) assert the exact supplied 10 ms and default 30 s thresholds, no dispatch with an expired budget, typed rejection, and successful empty/size behavior. A late entry and terminal reply on the expired ID neither complete nor add entries to the surviving request, which completes using its own replies. | Public client for the concurrent timeout case and direct searcher tests for the remaining controls. No guarantee that a blocked borrowed write is interrupted. |
| R17 | `Manager.Reload`, last lease release, and `Close` -> tracked proxy-generation retirement | [Proxy controls](pkg/reconfigure/proxy_test.go) hold old closers at zero references and on last release, check bounded capacity, successful publication and capacity recovery, and a later join preserving both cleanup causes with exactly-once disposal. [Linux runtime controls](cmd/adbind/linux_runtime_test.go) separately exercise reload/session retirement and retention during shutdown. | Exact blocked-retirement assertions at the `NewProxy` manager; Linux runtime fixture is separate. Not native Windows reload or a change to legacy synchronous `New`. |
| R18 | Windows service stop -> `generationEngine.Close`, manager/watcher drain, diagnostic binding and logger | [Engine controls](pkg/windowsservice/generation_test.go) assert both release orders, timeout without early binding/logger release, late log delivery, and final join with typed causes. The blocked reload fixture drives the real watcher under the generic service runner and verifies duplicate-instance ownership after timeout. | Portable engine/runner tests; Windows build is compile-only, not a native SCM stop. |
| R19 | `adctl spn delete` -> `join.DeleteSPN` -> `operationDirectory.Modify`, protected readback and keytab publication | [TLS wire control](pkg/join/operation_test.go) asserts one GUID-targeted delete with no replay, joined cancellation plus LDAP rejection, and that only actual SPN absence passes readback. The active keytab stays unchanged at this helper boundary. [CLI output controls](cmd/adctl/spn_output_test.go) assert result formatting, cancellation/failure suppression, and write failures using injected operations. | Production operation wrapper on a private peer and separate CLI tests. No full exported delete/keytab publication transaction or live AD write is claimed. |
| R20 | `make sdk-archive-check` -> file-only proxy, candidate archives and replacement-free consumers | [Closure controls](internal/librarycontract/archive_closure_test.go) assert malformed graph rejection, selection and staging of older/transitive versions, bounded discovery despite a warmer cache, and missing-archive failure from an empty cache. [Archive gate](internal/librarycontract/archive_test.go) builds the six SDK leaves and application, executes private/native-host fixtures, and rejects private imports, inconsistent cache data and missing candidates. | Actual Go subprocess statuses against local file proxies; not public tag retrieval or native Windows execution. |

**2026-11-19 offline qualification:** the 12 root command/owner packages and
three SDK owner packages passed scoped normal tests and fixed-seed
`-race -short -count=2 -timeout=120s` suites, using the root and SDK seeds
below, respectively. The strengthened R16 isolation test passed another 20
shuffled race repetitions. LDAP vet, Linux/Windows changed-line lint,
Windows/amd64 compile-only LDAP and service-owner tests, and planning link
checks passed. The full offline `make sdk-archive-check` passed (archive
matrix: **140.47 s**), including all six SDK leaves, source and application
consumers, and rejection controls. This receipt does not close the live,
native SCM, booted-host, or soak qualification tracked in R9/F6.

Historical aggregate daemon race failures at **120.077/120.078/120.087 s**
remain in the prior plan, including parent reproduction and initial narrow
headroom. Later matched fixture profiling found CA/setup cost; fixture-lifetime
correction allowed unchanged full gates to pass. That does not erase the
separate residual shared-host socket-handoff uncertainty or establish universal
timing reliability. Preserve both fixed seeds
`1789043125467111301` / `1789043125432650147` count2, random count3 and existing
120 s package / 300 s automount deadlines; do not retry unchanged failures
into a passing narrative.

### R8 / P2: Bounded capacity is not a refresh/read availability guarantee

**Phase 19 measured envelope complete; availability limitation remains.**
Historical three-trial, two-domain fixtures used default **10K / 64 MiB** and
explicitly enlarged **100K / 512 MiB** capacity with the existing **5 s**
operation budget:

| Work | Default | Enlarged 100K |
|---|---|---|
| Minute delta | About 219-242 ms | About 2,055-2,162 ms |
| Full refresh | Measured within the recorded default envelope | Six deadline refusals around 5,049-5,193 ms; not successful progress |
| Cumulative minute allocations | About 467 MB | About 3.88 GB |
| Cumulative full-refresh allocations | About 782 MB | About 5.38-6.21 GB |

Retained candidate accounting is roughly **47 MB/domain at 100K**, not an RSS
guarantee. [Refresh](pkg/domain/refresh.go):171 also caps traversal at
**100 x 500-entry pages**: raising a timeout alone does not establish a
complete 100K refresh contract.

**Exit for further optimization:** an accepted deployment/workload need,
fresh matched full-RPC cold/warm/restart and maintenance measurements,
explicit page-cap/completeness behavior, memory/GC and read-availability
criteria. Preserve stale/ambiguous/fenced-result refusal. Existing
[qualification evidence](R8_QUALIFICATION.md) is not a production SLO or
`release_qualified:true` claim.

### R9 / P1: External qualification is not closed by local integration

**Authorization-dependent gate, not a coding defect.**
[Query qualification CI](.github/workflows/query-qualification.yml) names a
protected environment/dedicated runner; reviewers and protected refs are
external settings. YAML alone does not prove approval enforcement, artifact
upload or OIDC issuance. Do not run untrusted PRs on privileged fixture hosts.
Container profiles do not boot packaged service units or certify full host
NSS/cache aggregation. Release exact-artifact checks do not fabricate hosted
attestation support where unavailable.

### F6 / P1: Offline checks do not close release qualification

**Open; historical Phase 5 remains blocked/unqualified.**
Native offline Windows 2022/2025 CI and the specific go-winio shutdown fix
are now completed receipts, **not remaining generic “no native execution”
blockers**. Separately gated actual-identity install, W19 SSPI and W20
dedicated-account/live workflows still need their own approved targets,
credentials/consent, elevation or interactive session where required.
Keep SSPI fail-closed pending its qualification criteria.

Remaining independent receipts: protected-hosted enforcement; booted service
ordering/restart/host aggregation; designated live two-DC/trust/failure cases;
full-daemon calibrated **24-hour soak**, rollback and recovery. No live writes
are authorized by this review. A historical read-only R6 container run is not
current live qualification. The [offline analyzer](R8_QUALIFICATION.md#offline-daemon-evidence-analysis)
still reports `release_qualified:false`, `full_daemon_soak:false`.
NSCD remains deferred pending a complete host aggregation contract.

## Completed work ledger

| Work / finding | Durable scope; not a claim about unrelated paths |
|---|---|
| F1-F5/F7, Phases 1-4 | Explicit POSIX identity, persistence/error truthfulness, bounded extraction and failure controls |
| Phase 5 preparation | Offline evidence analyzer only; external release qualification remains F6 |
| Phases 6-8 / Q6 | Router synchronization, cancellation/rollback and pinned reproducible gates; broader lint debt remains R4 |
| Phases 9-11 | Selected critical read contracts, measured candidates/health retirement and exact release delivery |
| LQ00-LQ08.3 | Frozen native/SSSD/query profiles and optional extensions, offline capacity/container/delivery integration; not booted/live certification |
| R1 / Phase 12 | Explicit-target, bounded, cancellable, privacy-safe diagnostic replay with private-peer controls; renderer output is separately R4 |
| R2 / Phase 13 | Retained optional CLDAP: actual LDAP ping/EX contract, truncation/fuzz/transport/fallback controls; no live interoperability claim |
| R3 / Phase 14 | Truthful synchronous legacy log destination health/errors/recovery and bounded safe failure diagnostics |
| R4 / Phase 15 selected batch | SPN result and offline host-preview output propagation; no automatic replay or rollback claim after completed mutation |
| R4 / typed-cause follow-ups | Configuration filesystem and Kerberos returned-error causes; selected errorlint count 21 to 0 on Linux/Windows selections, with redaction, offline resolver and temporary-file controls |
| R4 / temporary-file ownership | Shared Kerberos configuration writer, checked single close, joined cleanup failures and offline fault controls; selected total 327 to 319 Linux / 242 to 234 Windows, not whole-project closure |
| R4 / logging error boundaries | Six contextual external boundaries preserve typed causes and sanitized identity failures; nine offline controls, selected totals 319 to 313 Linux / 234 to 228 Windows |
| R4 / logging constructor separation | Private preparation helpers meet the configured complexity maximum; 29 characterization cases preserve bounds, validation order and caller ownership; selected totals 313 to 311 Linux / 228 to 226 Windows |
| R4 / logging owner test cleanup | Checked failure-safe cleanup, unchanged flush assertions and accurate decode-error reporting; both primary logging files lint-clean, selected totals 311 to 306 Linux / 226 to 221 Windows |
| R4 / private certificate fixtures | Joined write/close failures and root-confined exclusive Unix creation, three ownership cases; selected totals 306 to 300 Linux / 221 to 217 Windows |
| R4 / network syslog fixtures | Joined bounded collector ownership, checked cleanup and sixteen lifecycle/framing controls preserve recovery/mTLS; selected totals 300 to 282 Linux / 217 to 199 Windows |
| R4 / Unix configuration fixtures | Test-directory-owned private keytab/config files and explicit load/snapshot assertions; selected totals 282 to 269 Linux / 199 unchanged Windows; fixture lint-clean |
| R4 / Linux join-identity fixtures | Private metadata fixtures, actual write failures and explicit pending/load/snapshot assertions; selected totals 269 to 262 Linux / 199 unchanged Windows; non-root execution limits recorded |
| R4 / diagnostic LDAP close | Contextual close failures join known operation and later temporary cleanup causes; six offline controls, selected totals 262 to 260 Linux / 199 to 197 Windows; selected errcheck zero |
| R4 / diagnostic locals and parsing | Six shadow findings and redundant splitting logic removed; twenty before/after parsing controls, selected totals 260 to 253 Linux / 197 to 190 Windows |
| R4 / diagnostic SPN causes | Ordered first-success attempts preserve every exhausted candidate cause through cleanup; nineteen offline controls and helper statement coverage 100%; selected totals unchanged 253 Linux / 190 Windows |
| R4 / diagnostic LDAP preparation | Endpoint/TLS context preserves causes and rejection order; twenty offline controls, helper statement coverage 100%, diagnostic wrapcheck zero; selected totals 253 to 251 Linux / 190 to 188 Windows |
| R4 / diagnostic declarations | Command package comment and three explicit unused callback parameters; four revive findings removed, nine offline executable probes; selected totals 251 to 247 Linux / 188 to 184 Windows |
| R4 / diagnostic discovery signature | Twenty-six offline routing/ownership controls precede removal of always-nil error result and unreachable branch; legacy fallback preserved, selected totals 247 to 246 Linux / 184 to 183 Windows |
| R4 / diagnostic input preparation | Shared required-identity checks and target-realm parser with twenty-four offline controls; TGS complexity finding closed, selected totals 246 to 245 Linux / 183 to 182 Windows |
| R4 / diagnostic LDAP phase | Extracted LDAP phase owns checked connection close without changing parent cleanup order; four offline preparation-failure controls, zero diagnostic-owner findings; selected totals 245 to 244 Linux / 182 to 181 Windows |
| R11 / diagnostic admission | Testable command constructor, twenty pre-cancel/expired-context controls and shared checked configuration loading; original cancellation/custom causes preserved; selected totals unchanged 244 Linux / 181 Windows, active-operation cancellation still open |
| R11 / KDC SRV cancellation | Caller context at all three KDC lookup sites; approved operation-owned Go resolver, joined socket cancellation, fourteen new offline/private-DNS controls; selected totals unchanged 244 Linux / 181 Windows |
| R11 / LDAP SRV cancellation | Shared guarded SRV owner, meaningful discovery errors for caller cancellation/socket-close failure, ordinary fallback preserved; twenty-one additional controls, selected totals unchanged 244 Linux / 181 Windows |
| R11 / protected LDAP dial cancellation | Handler context through connect/StartTLS/LDAPS setup, preserved cancellation/custom/transport causes, nine offline controls including verified TLS success; selected totals unchanged 244 Linux / 181 Windows |
| R11 / LDAP bind socket cancellation | Joined physical-socket abort and LDAP cleanup, cancellation-aware SPN selection and service-ticket boundaries; thirty-one additional controls, selected totals unchanged 244 Linux / 181 Windows; in-flight ticket calls remain synchronous |
| R11 / Login and TGS boundaries | Both Login and all four service-ticket sites guarded before/after synchronous calls, final TGS reporting gate; twelve additional controls, selected totals unchanged 244 Linux / 181 Windows; transport/output ownership still open |
| R11 / Kerberos final output | Both final reports follow cleanup and return output/cancellation failures to the command; offline stderr, report formatting and nonzero-status controls pass; progress logs remain best-effort |
| R11 / Kerberos process signals | Unix interrupt and termination signals and Windows Ctrl+C reach the command context; restore signal handling before cancellation is visible and on ordinary return |
| R11 / Kerberos ticket transport | Both commands cancel and drain in-flight native UDP/TCP ticket exchanges without changing selected KDC routing or contacting an HTTP endpoint; offline AS/TGS, cancellation, fallback and wire-count controls |
| R11 / DNS diagnostic lifecycle | Ordered stages, joined context-aware probes, checked report and exit status; system or explicit bootstrap servers, with no implicit public DNS |
| Configuration / 50-occurrence target | Configured formatting plus 30 exported contracts; 54 net Linux-baseline occurrences closed, 244→190 Linux / 181→136 Windows, no new selected identities; no executable config AST changes after safe normalization |
| Configuration / next 50-occurrence target | Documentation-only closure of all 59 remaining missing exported contracts; 190→131 Linux / 136→77 Windows, no new selected identities; exact non-comment token/directive equality across all 55 config Go files |
| Configuration / third 50-occurrence target | Required snapshot fixture assertion at 34 call sites, explicit resolved-result guard and public nil-receiver test; 56 NilAway occurrences closed, 131→75 Linux / 77→63 Windows, no new selected identities; production source unchanged |
| Configuration / required production snapshots | All six remaining selected NilAway occurrences closed per platform; optional public nil contract and exact clone body preserved, 21 new parity controls, all six affected functions at 100% statement coverage; 75→69 Linux / 63→57 Windows, no new identities; independent old-policy test remains red |
| Expanded lint policy / contract reconciliation | Exact approved 37-analyzer policy fixture plus 93 mutation/equivalence controls; old ten-analyzer blocker closed and complete maintained normal suite passes; live policy and 40-entry manifests unchanged, actual blocking diagnostics remain |
| Configuration / ordered parser and validator stages | All six approved complexity/nesting findings closed per platform; 83 permanent characterizations and 766 baseline differential cases, no public/default/error/side-effect changes; 69→63 Linux / 57→51 Windows, zero new identities; remaining configuration lint debt stays open |
| Configuration / local identifier shadowing | All scoped error and built-in shadowing closed by semantic renames only; 63→40 Linux / 51→38 Windows, zero new identities |
| Configuration / proxy settings resolution | Five cognitive-complexity and two nesting findings closed per platform; 40→33 Linux / 38→31 Windows, zero new identities |
| Configuration / profile validation | Profile cognitive-complexity finding closed on both platforms; 33→32 Linux / 31→30 Windows, zero new identities |
| Configuration / YAML validation | YAML cognitive-complexity and nesting findings closed on both platforms; 32→30 Linux / 30→28 Windows, zero new identities |
| Configuration / automount policy | Automount cognitive-complexity and nesting findings closed on both platforms; 30→28 Linux / 28→26 Windows, zero new identities |
| Configuration / Linux settings assembly | Assembly cognitive-complexity finding closed on both platforms; 28→27 Linux / 26→25 Windows, zero new identities |
| Configuration / query endpoints | Endpoint cognitive-complexity and nesting findings closed on both platforms; 27→25 Linux / 25→23 Windows, zero new identities |
| R7 / Phase 16 selected batch | Output/cancellation, malformed LDAP/shared-session and invalidation controls; fixture attribution/cost corrections, residual handoff uncertainty retained |
| R6 / Phase 17 | Shared LDAP/DNS defaults, checked conversion, boundary/equality controls; preserve intentional wire/configuration/test budget distinctions |
| R5 / Phase 18 selected batch | Shared DNS/Kerberos listener close/drain/rejoin with real-socket parity |
| R10 / Phase 18A | Managed DNS/Kerberos TCP/UDP client CIDRs enforced before admission, denial/allow/recovery controls |
| R8 / Phase 19 measurement | Explicit default/enlarged two-domain envelope and accounting; 100K full-refresh refusals remain a limitation |
| SDK mutation prerequisite | Published immutable `ad/v0.9.0`; public protected mutation/outcome contract and consumer qualification, no live AD writes |
| SDK-side opsctl membership prerequisite | Documentation finalized in `b031841`; offline membership integration is consumer-owned, not an unfinished local migration |
| Windows named-pipe shutdown | `23f522d`: go-winio v0.6.3 / x/sync v0.23.0; close/drain/reacquisition/failed-factory regressions; full hosted Linux + native 2022/2025 pass |
| Requested analyzer automation | All 23 enabled, official NilAway module plugin pinned/built, both-module Linux/Windows reports and completeness/typecheck guards; findings remain report-only and R4 remains open |
| Legacy drain R15 | Retained DNS/Kerberos failures/retry handles, tracked physical LDAP retirement and bounded lease drain, typed causes, shared-view serialization and credential-release ordering; no forced/background cleanup or global deadline |
| Root-wide shadow cleanup | 718 Linux / 545 Windows baseline `govet` shadow findings removed across 200 files; zero new shadow findings or suppressions; 509 Linux / 339 Windows shadow findings remain |
| Root-wide shadow cleanup, continuation | Remaining 509 Linux / 339 Windows baseline `govet` shadow findings removed; zero shadow findings remain on either platform, no per-file/per-linter count increases or suppressions; root totals 6,401→5,892 Linux and 5,210→4,870 Windows |

### Suspicions explicitly rejected during this review

- Nil LDAP backend metrics are nil-safe, not a demonstrated health panic.
- Linux join option resolution already propagates its actual lifecycle context.
- Instance protection must remain owned while engines survive timeout; early
  release is not a remedy for R18's separate logging lifetime defect.
- Host journal lookup is bounded to eight records in its intended contract;
  arbitrary cumulative path growth was not demonstrated for shipped rendering.
- Protocol command numbers are checked against frozen native sources.
- Persistence hints already report failure through the existing owner.
- Release output checks write/sync/close before rename; do not infer failed
  publication handling merely from aggregate errcheck output.
- Contextcheck hits on deliberately detached shared/cleanup owners and
  errorlint hits on recursive classifiers require semantic triage, not blanket
  replacement.

## Execution roadmap

One batch means one observable contract, tests and documentation.
This review authorizes no implementation sweep or new live qualification.
Phase 20 remains the independent external qualification phase.

| Batch | Findings / prerequisite | Exit |
|---|---|---|
| Delivery closure — complete | R20; prepared upstream archives | Exact downstream dependency versions staged; full fresh-cache offline archive gate and negative controls pass |
| Platform retirement — complete | R17/R18; protected generation ownership | Blocked destructors do not hold reload/release; final drain retains diagnostics and retirement accounting until completion |
| Legacy drain — complete | R15; child and LDAP ownership traced | First close failure retains errors/handles; later close joins; credential ordering/concurrent-close behavior explicit |
| Lint policy contract — complete; debt open | R4; approved expanded blocking policy | NilAway scope/pin/wiring and exact expanded-policy contract/negative controls pass; triage promoted debt and pass the actual blocking lint gate separately |
| SDK budgets and endpoints | R12 and R13 are independently testable | Long software acquisition works under longer profile without short-waiter interference; invalid normalized targets never dial |
| Discovery/search | R14 and compatibility-only R16 complete | Shared discovery budget and per-search timeout without disrupting unrelated exchanges |
| SPN error classification — complete | R19; existing mutation/readback policy preserved | Actual wrapper-path already-absent control plus cancellation/unrelated errors, no live mutation/replay |
| Diagnostic truthfulness | R11 and bounded R4 output work | Signal/context, input ordering, joined stages, typed causes, failed-output and truthful exit controls |
| Evidence-driven cleanup | R4/R5/R7; parity before extraction | Exact diagnostic deltas and reachable failure coverage; no unrelated modernization or weakened gates |
| Capacity follow-up | R8; accepted workload/SLO need | Matched end-to-end envelope including page completeness; no invented availability guarantee |
| Phase 20 | R9/F6; explicit authorization/provisioning | Separate exact-source/artifact/platform receipts for each approved hosted/booted/live/soak gate |

### Execution contract

1. Reinspect the chosen owner, callers, prior helpers and tests at actual HEAD.
   Reproduce the contract before editing; setup errors are not defect proofs.
2. Make the smallest complete fix; preserve identity/wire/ABI behavior,
   credentials/privilege boundaries, mutation outcomes and cleanup ownership.
3. Test exact boundaries and failed/short I/O, cancellation, delayed disposal,
   malformed input and valid controls; assert counts/no replay where relevant.
4. Run targeted normal/race tests and applicable builds/lint, then escalate
   lifecycle/shared changes to the unchanged full maintained gate.
5. Record source, commands, failures and limitations; re-evaluate sibling
   surfaces. No silent defaults, retry-to-green narrative or blanket closure.
6. Update this backlog and the directly owned usage document. Commit/publish
   only when requested; immutable SDK tags are never moved.

## Document ownership

| Document | Authority |
|---|---|
| [REFACTORING](REFACTORING.md) | Current consolidated findings, priorities, completion boundaries and execution contracts |
| [README](README.md), [deployment guide](DEPLOYMENT_GUIDE.md) | Product/configuration/build entrypoints and operations/rollback |
| [SDK design](GO_LIBRARY_DESIGN.md), [SDK README](ad/README.md) | Public API/ownership/outcomes, publication and SDK-side consumer status |
| [Query design](LINUX_QUERY_PROTOCOL_DESIGN.md), [support catalog](LINUX_QUERY_SUPPORT.json), [protocol commands](PROTOCOL_COMMANDS.md) | Protocol contracts and generated support, not a second refactoring backlog |
| [Logging](LOGGING.md), [quick reference](LOGGING_QUICK_REFERENCE.md), [DNS diagnostics](DNSDIAG.md) | Owned operational behavior; change alongside fixes, not speculative promises |
| [R8 evidence](R8_QUALIFICATION.md), [R6 container evidence](R6_DOCKER_QUALIFICATION.md) | Historical source-bound measurements and qualification limits |
