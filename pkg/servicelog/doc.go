/*
Package servicelog queries one explicitly selected local logging sink. Query
does not perform source selection, merge sinks, fetch syslog collector history,
format output, provision an Event Log source, acquire a writer lock, or create
files or directories.

Callers should initialize Options.Lines to DefaultLines (100). An explicit zero
means no initial history, with new matching records still delivered in follow
mode. Since and Until are inclusive; relative durations are resolved once at
query start. Priority is a syslog threshold, such as "warning" or "4", or an
inclusive ascending range, such as "err..info" or "3..6". Grep matches the
redacted event Message. Selected history is emitted oldest-to-newest in source
record order, not sorted by the event's application-supplied Timestamp. Files
use archive sequence, then the unsuffixed active file, then timestamped run
filename, with byte-record order within each member. Native Event Log uses
channel record order. Out-of-order/equal timestamps remain unchanged; time
filters still compare the timestamp field. Equal byte-identical appended
records remain distinct. Only proven file representation/consumed-prefix
transfers are suppressed.

File paths identify the unsuffixed managed family. Both numbered archives
(including gzip) and timestamped run files are read. File readers reject links,
use read-only handles, and share active writers on Windows. Windows opens only
the drive root through Win32, then opens each filesystem component relative to
a validated directory handle with OBJ_DONT_REPARSE. This accepts legitimate
drive-letter object-manager links without permitting filesystem reparse points.
Follow polls at 250ms and reconciles file identities and record-prefix digests across rotation,
gzip publication, and restart adoption. Ambiguous provenance, truncation,
rewriting, lost archive sequences, and retention overtaking follow are explicit
errors rather than guessed deduplication or silent data loss. Incomplete active
records are held for a subsequent follow poll; archived incomplete records are
corrupt. Initial snapshots validate gzip checksums before producing output.

Resource limits:

  - Lines is validated in [0, 8388608], with CLI default 100. Both selected tail
    and aggregate file-follow batch have an 8388608-byte complete, redacted,
    encoded JSON-record budget, including newline and escaping. Oversized final
    tails/backlogs fail explicitly before emission; intermediate large tails
    can expire from the requested line window without poisoning a smaller final
    tail. Events/line input are capped at 65536 bytes.
  - File follow additionally holds at most one current-member pending list with
    an 8388608-byte encoded-record budget. Therefore history/query payload is
    capped at 8MiB and file-follow staging at 16MiB, plus bounded event structs,
    slice capacity, paths, file metadata, hashing, JSON/gzip buffers, and
    allocator/GC overhead. These are payload budgets, not an 8MiB process-RSS
    guarantee. Cleared tail slots are periodically compacted; callback-owned
    allocations are outside the reader budget.
  - A family has at most 1002 logical members. A plain/gzip pair for one archive
    is one member (gzip selected), so at most 2004 relevant physical names can
    exist within that logical cap. Directory enumeration uses batches of 128.
    Unrelated filenames and writer lock/scratch files are ignored. The reader
    does not enforce total on-disk retention or the sizes of ignored/unselected
    representations. Selected plaintext input is capped at 1GiB, gzip disk
    input at 1GiB+1MiB, and decompressed record data at 1GiB per member.
  - There are at most 1002 previous cursors, 1002 next cursors and 1002 temporary
    candidate copies. Each cursor stores identity/stat metadata, path/family
    key, complete-byte offset and a 32-byte SHA-256 prefix digest, never events.
    Scans use a 64KiB line buffer and streaming gzip. Unchanged members are
    skipped in follow; changed actives are rescanned to verify consumed prefix.
    A new unmatched file may be scanned twice before staging; work is bounded
    by member/file caps, not a fixed query latency. At most three read file or
    directory handles overlap during anchored opening/nested rescan.
  - File and native follow use a 250ms idle poll; file snapshot changes permit
    three attempts separated by 25ms, then fail explicitly. Context is checked
    before directory batches/reads/emission and polls. Native history EvtNext
    waits at most 250ms per call; native follow checks its manual-reset signal
    (initially signaled to enumerate the initial result set) with zero-timeout
    WaitForSingleObject, calls zero-timeout EvtNext only for
    signaled/draining results, then resets the signal after NO_MORE_ITEMS.
    Callback code must itself cooperate with cancellation if it blocks.
  - Native Event Log renders one event at a time with a 512KiB UTF-16 XML cap
    (decoded XML bounded at 1MiB), then enforces the common 64KiB event and 8MiB
    tail budgets. Query owns at most five native handles during follow: query,
    bookmark, signal, subscription and current event. Host-managed channel
    storage/subscription internals remain governed by existing Windows policy,
    which the reader never changes. Each Event Log query pins one OS thread for
    its full lifetime because native query handles are thread-affine; callers
    must bound concurrent queries.

Windows Event Log queries use wevtapi against the existing owned classic
Application source, parse its single structured JSON insertion, and use native
bookmarks and strict pull subscriptions for follow. Stale results, invalid
bookmark positions, and a strict starting bookmark's ERROR_NOT_FOUND report
ErrGap. Native verification requires an already
provisioned source and readable Application channel; the read-only opt-in test
uses ADBIND_NATIVE_EVENTLOG_TEST_SOURCE. Live append/order, access denial,
disconnect, clear/overwrite gaps, and source/file parity additionally require
operator-controlled native fixtures. No test here registers, clears, writes to,
or changes retention policy on the host Event Log by default. The Windows-only
TestNativeEventLogOwnedFixture additionally requires an explicit
-w15-eventlog-binary=<absolute resource executable> flag and elevation. It
registers one unique adbind-w15-* source, compares native/file filters, writes
scoped fixture events, exercises bookmark follow and an already existing
retention gap when available, always tests a deterministic nonexistent bookmark
record ID even when Application's oldest record remains 1, and removes only
that owned provider. It never
clears Application or changes channel retention; fixture entries remain subject
to the existing Application policy.

The native pull protocol follows Microsoft's EvtSubscribe remarks and pull
subscription example:
https://learn.microsoft.com/en-us/windows/win32/api/winevt/nf-winevt-evtsubscribe
https://learn.microsoft.com/en-us/windows/win32/wes/subscribing-to-events
The owned BookmarkFollow fixture logs subscription arguments (source/channel,
XPath, flags, starting bookmark and handles), syscall name, mode, timeout,
thread, numeric error code, returned count, signal state and context state.
Repeated idle wait diagnostics are capped at three, with final counters. A
readiness barrier waits for the initial pull batch to drain/reset before any
follow writes. Every successful fixture ReportEvent is independently verified
through a fresh source-filtered EvtQuery, including its native channel record
ID, before follow delivery is asserted within three seconds. The fixture
therefore separates provider-write visibility, subscription readiness, delivery
and cancellation, without treating cancellation alone as successful follow.
No native error is blanket-ignored.
*/
package servicelog
