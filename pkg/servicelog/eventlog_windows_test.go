package servicelog

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/otuschhoff/adbind/pkg/logging"
)

var w15EventLogBinary = flag.String("w15-eventlog-binary", "", "consent to an isolated adbind-w15-* Application provider fixture; absolute executable path containing logging message resources")

func TestProviderQuery(t *testing.T) {
	t.Parallel()

	query, err := newProviderQuery("adbind-fixture")
	if err != nil {
		t.Fatal(err)
	}
	var list struct {
		XMLName xml.Name `xml:"QueryList"`
		Queries []struct {
			Path   string `xml:"Path,attr"`
			Select struct {
				Path  string `xml:"Path,attr"`
				XPath string `xml:",chardata"`
			} `xml:"Select"`
		} `xml:"Query"`
	}
	if err := xml.Unmarshal([]byte(windows.UTF16PtrToString(query.text)), &list); err != nil {
		t.Fatal(err)
	}
	if len(list.Queries) != 1 {
		t.Fatalf("expected one channel query, got %d", len(list.Queries))
	}
	entry := list.Queries[0]
	if entry.Path != logging.EventLogChannel || entry.Select.Path != logging.EventLogChannel {
		t.Fatalf("query path = %q, select path = %q; want %q", entry.Path, entry.Select.Path, logging.EventLogChannel)
	}
	const want = "*[System[Provider[@Name='adbind-fixture']]]"
	if query.xpath != want || entry.Select.XPath != want {
		t.Fatalf("trace XPath = %q, select XPath = %q; want %q", query.xpath, entry.Select.XPath, want)
	}
}

// This fixture only reads an already provisioned source. It never registers a
// provider, writes an event, clears a channel, or changes retention policy.
func TestNativeEventLogReadOnlyFixture(t *testing.T) {
	source := os.Getenv("ADBIND_NATIVE_EVENTLOG_TEST_SOURCE")
	if source == "" {
		t.Skip("set ADBIND_NATIVE_EVENTLOG_TEST_SOURCE to consent to reading a provisioned Application source")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	err := Query(ctx, Source{Kind: "eventlog", EventSource: source}, Options{Lines: 100},
		func(e logging.Event) error {
			if e.SchemaVersion != 1 || e.ID == 0 || e.Timestamp.Location() != time.UTC {
				t.Errorf("invalid native event: %+v", e)
			}
			return nil
		})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel = context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	err = Query(ctx, Source{Kind: "eventlog", EventSource: source}, Options{Lines: 0, Follow: true},
		func(logging.Event) error { return nil })
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("native follow cancellation: %v", err)
	}
}

func TestNativeEventLogGapClassification(t *testing.T) {
	for _, code := range []syscall.Errno{15011, 15012} {
		if err := nativeError("fixture", code); !errors.Is(err, ErrGap) || !errors.Is(err, code) {
			t.Fatalf("native retention code %d lost: %v", code, err)
		}
	}
	if err := nativeError("fixture", windows.ERROR_ACCESS_DENIED); errors.Is(err, ErrGap) ||
		!errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		t.Fatalf("access denial misclassified: %v", err)
	}
	if err := subscriptionError(windows.ERROR_NOT_FOUND, true); !errors.Is(err, ErrGap) ||
		!errors.Is(err, windows.ERROR_NOT_FOUND) {
		t.Fatalf("missing strict bookmark was not a gap: %v", err)
	}
	if err := subscriptionError(windows.ERROR_NOT_FOUND, false); errors.Is(err, ErrGap) {
		t.Fatalf("missing channel without bookmark misclassified as retention: %v", err)
	}
}

func TestNativeEventLogPreciseCancellationErrors(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for _, code := range []syscall.Errno{
		windows.ERROR_CANCELLED, windows.ERROR_OPERATION_ABORTED,
		windows.ERROR_TIMEOUT, windows.ERROR_NO_MORE_ITEMS,
	} {
		if err := nextError(ctx, code, true); !errors.Is(err, context.Canceled) {
			t.Fatalf("canceled native result %d: %v", code, err)
		}
	}
	if err := nextError(ctx, windows.ERROR_INVALID_OPERATION, true); errors.Is(err, context.Canceled) ||
		!errors.Is(err, windows.ERROR_INVALID_OPERATION) {
		t.Fatalf("invalid native operation hidden by cancellation: %v", err)
	}
	if err := nextError(context.Background(), windows.ERROR_OPERATION_ABORTED, true); errors.Is(err, context.Canceled) || !errors.Is(err, windows.ERROR_OPERATION_ABORTED) {
		t.Fatalf("unexpected native abort hidden as context cancellation: %v", err)
	}
	deadline, stop := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer stop()
	if err := nextError(deadline, windows.ERROR_TIMEOUT, true); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expired native timeout did not preserve context deadline: %v", err)
	}
}

func TestNextEventDiagnosticPreservesNativeCause(t *testing.T) {
	t.Parallel()
	trace := nativeCallTrace{Mode: "query", Timeout: 10, Thread: 42, Code: 5, ContextError: context.Canceled}
	cause := errors.New("native failure")
	err := nextEventDiagnostic(trace, cause)
	const want = "EvtNext(mode=query timeout_ms=10 thread=42 native_code=5 context=context canceled): native failure"
	if err.Error() != want || !errors.Is(err, cause) || errors.Is(err, context.Canceled) {
		t.Fatalf("unexpected native error: %v", err)
	}
}

func TestNativePullSignalStateMachine(t *testing.T) {
	signal, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := windows.CloseHandle(signal); err != nil {
			t.Error(err)
		}
	}()
	ctx := context.Background()
	if ready, err := subscriptionReady(ctx, signal); err != nil || ready {
		t.Fatalf("unsignaled pull subscription enumerated: ready=%t err=%v", ready, err)
	}
	if err := windows.SetEvent(signal); err != nil {
		t.Fatal(err)
	}
	if ready, err := subscriptionReady(ctx, signal); err != nil || !ready {
		t.Fatalf("signaled pull subscription not ready: ready=%t err=%v", ready, err)
	}
	if err := resetSubscriptionSignal(ctx, signal); err != nil {
		t.Fatal(err)
	}
	if ready, err := subscriptionReady(ctx, signal); err != nil || ready {
		t.Fatalf("drained pull subscription remained ready: ready=%t err=%v", ready, err)
	}
	ctx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := subscriptionReady(ctx, signal); !errors.Is(err, context.Canceled) {
		t.Fatalf("idle signal wait ignored cancellation: %v", err)
	}
}

// This explicitly opted-in test owns exactly one unique provider and a private
// local fixture directory. It never clears Application or changes its policy.
func TestNativeEventLogOwnedFixture(t *testing.T) {
	if *w15EventLogBinary == "" {
		t.Skip("requires explicit -w15-eventlog-binary=<absolute resource executable> and elevated isolated-fixture consent")
	}
	if !filepath.IsAbs(*w15EventLogBinary) {
		t.Fatal("-w15-eventlog-binary must be an absolute executable path")
	}
	var random [12]byte
	if _, err := rand.Read(random[:]); err != nil {
		t.Fatal(err)
	}
	source := "adbind-w15-" + hex.EncodeToString(random[:])
	if err := logging.InstallEventLogSource(source, *w15EventLogBinary); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := logging.RemoveEventLogSource(source); err != nil {
			t.Errorf("remove only owned fixture provider %s: %v", source, err)
		}
	})
	native, err := logging.NewEventLogSink(logging.EventLogOptions{Source: source})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if closeErr := native.Close(); closeErr != nil {
			t.Error(closeErr)
		}
	})
	dir, err := os.MkdirTemp(".", "adbind-w15-")
	if err != nil {
		t.Fatal(err)
	}
	dir, err = filepath.Abs(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if removeErr := os.RemoveAll(dir); removeErr != nil {
			t.Error(removeErr)
		}
	})
	privateDir := filepath.Join(dir, "private")
	family := filepath.Join(privateDir, "adbind.jsonl")
	file, err := logging.OpenFileSink(logging.FileOptions{Path: filepath.Join(privateDir, "adbind-20261009-060000.jsonl"), FamilyPath: family})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := file.Close(); err != nil {
			t.Error(err)
		}
	})
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	base := time.Now().UTC().Add(-time.Minute)
	var records []logging.Event
	for i := range 6 {
		e := testEvent(fmt.Sprintf("w15 match %d", i))
		e.Instance, e.Timestamp = source, base.Add(time.Duration(i)*time.Second)
		e.Severity = logging.Severity(i + 1)
		if i == 1 {
			e.Component = "service"
		}
		if i == 2 {
			e.Message = "w15 excluded"
			e.Timestamp = base.Add(-2 * time.Second)
		}
		if i == 3 {
			e.ID = logging.EventListener
		}
		if i == 5 {
			e.Dropped, e.Truncated, e.OriginalBytes = 7, true, 125
		}
		record, err := logging.EncodeEvent(e)
		if err != nil {
			t.Fatal(err)
		}
		if err := native.Write(ctx, record); err != nil {
			t.Fatal(err)
		}
		if err := file.Write(ctx, record); err != nil {
			t.Fatal(err)
		}
		records = append(records, record.Event)
	}
	collect := func(src Source, opts Options) ([]logging.Event, error) {
		var events []logging.Event
		err := Query(ctx, src, opts, func(e logging.Event) error { events = append(events, e); return nil })
		return events, err
	}
	nativeSource := Source{Kind: "eventlog", EventSource: source}
	fileSource := Source{Kind: "file", Path: family}
	for {
		got, err := collect(nativeSource, Options{Lines: 100})
		if err != nil {
			t.Fatal(err)
		}
		if reflect.DeepEqual(got, records) {
			break
		}
		if err := pause(ctx, 100*time.Millisecond); err != nil {
			t.Fatalf("native fixture visibility/parity: got %d events: %v", len(got), err)
		}
	}
	for _, opts := range []Options{
		{Lines: 2},
		{Lines: 100, Priority: "warning"},
		{Lines: 100, Priority: "err..info"},
		{Lines: 100, Component: "ldap", EventID: logging.EventLegacy, Grep: "^w15 match"},
		{Lines: 2, Since: base.Add(time.Second).Format(time.RFC3339Nano), Until: base.Add(4 * time.Second).Format(time.RFC3339Nano)},
		{Lines: 100, Since: "10m ago", Grep: "does-not-match"},
	} {
		want, err := collect(fileSource, opts)
		if err != nil {
			t.Fatalf("file query while writer remains open: %v", err)
		}
		got, err := collect(nativeSource, opts)
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Fatalf("native/file filter parity %+v: got %+v want %+v: %v", opts, got, want, err)
		}
	}
	t.Run("BookmarkFollow", func(t *testing.T) {
		followCtx, stop := context.WithCancel(ctx)
		defer stop()
		var resetCount, idleCount atomic.Int32
		ready := make(chan struct{}, 1)
		followCtx = context.WithValue(followCtx, nativeTraceKey{}, func(trace nativeCallTrace) {
			logCall := true
			if trace.Operation == "ResetEvent" && trace.Code == 0 {
				resetCount.Add(1)
			}
			if trace.Operation == "WaitForSingleObject" && trace.SignalState == uint32(windows.WAIT_TIMEOUT) {
				logCall = idleCount.Add(1) <= 3
			}
			if logCall {
				t.Logf("native op=%s mode=%s timeout_ms=%d thread=%d native_code=%d returned=%d signal_state=%d ctx=%v",
					trace.Operation, trace.Mode, trace.Timeout, trace.Thread, trace.Code, trace.Returned, trace.SignalState, trace.ContextError)
			}
			if trace.Operation == "EvtSubscribeBegin" || trace.Operation == "EvtSubscribe" {
				t.Logf("subscription source=%q channel=%q xpath=%q flags=%#x signal=%#x subscription=%#x bookmark=%q",
					trace.Source, trace.Channel, trace.XPath, trace.Flags, trace.Signal, trace.Subscription, trace.Bookmark)
			}
			if trace.Operation == "SubscriptionReady" {
				select {
				case ready <- struct{}{}:
				default:
				}
			}
		})
		events := make(chan logging.Event, 4)
		done := make(chan error, 1)
		go func() {
			var queryThread uint32
			done <- Query(followCtx, nativeSource, Options{Lines: 1, Follow: true, Grep: "^w15 match"},
				func(e logging.Event) error {
					thread := windows.GetCurrentThreadId()
					if queryThread == 0 {
						queryThread = thread
					} else if queryThread != thread {
						t.Errorf("thread-affine query migrated from %d to %d", queryThread, thread)
					}
					// Force scheduling while handles remain live; both callbacks
					// and idle polls must retain the originating native thread.
					runtime.Gosched()
					select {
					case events <- e:
						return nil
					case <-followCtx.Done():
						return followCtx.Err()
					}
				})
		}()
		var finished bool
		var result error
		defer func() {
			t.Logf("before follow stop: ctx=%v completed=%t", followCtx.Err(), finished)
			stop()
			t.Logf("follow stop requested: ctx=%v", followCtx.Err())
			if !finished {
				result = <-done
			}
			t.Logf("follow final: ctx=%v result=%v resets=%d idle-waits=%d", followCtx.Err(), result, resetCount.Load(), idleCount.Load())
			if !errors.Is(result, context.Canceled) {
				t.Errorf("bookmark follow cancellation: %v", result)
			}
		}()
		expect := func(want logging.Event) {
			t.Helper()
			timer := time.NewTimer(3 * time.Second)
			defer timer.Stop()
			select {
			case got := <-events:
				if got != want {
					t.Fatalf("bookmark duplicate/order/shape: got %+v want %+v", got, want)
				}
			case result = <-done:
				finished = true
				t.Fatalf("follow exited before cancellation: ctx=%v result=%v", followCtx.Err(), result)
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			case <-timer.C:
				t.Fatalf("follow delivery stalled while context is live: ctx=%v want=%q resets=%d idle-waits=%d",
					followCtx.Err(), want.Message, resetCount.Load(), idleCount.Load())
			}
		}
		expect(records[len(records)-1])
		readyTimer := time.NewTimer(3 * time.Second)
		defer readyTimer.Stop()
		select {
		case <-ready:
			t.Log("subscription-ready barrier: initial pull batch drained/reset; writes begin now")
		case result = <-done:
			finished = true
			t.Fatalf("follow exited before readiness: ctx=%v result=%v", followCtx.Err(), result)
		case <-ctx.Done():
			t.Fatal("subscription never reached its initial drain/reset readiness barrier")
		case <-readyTimer.C:
			t.Fatal("subscription did not complete its initial drain/reset within 3s; no follow writes attempted")
		}
		anchorID := waitFixtureRecordID(ctx, t, source, records[len(records)-1])
		t.Logf("starting source record visible: source=%q native_record_id=%d", source, anchorID)
		for i := range 3 {
			e := testEvent(fmt.Sprintf("w15 match follow %d", i))
			e.Instance, e.Timestamp = source, time.Now().UTC()
			if i == 1 {
				e.Message = "w15 excluded follow"
			}
			record, err := logging.EncodeEvent(e)
			if err != nil {
				t.Fatal(err)
			}
			if err := native.Write(ctx, record); err != nil {
				t.Fatal(err)
			}
			t.Logf("ReportEvent success: source=%q event_id=%d timestamp=%s message=%q",
				source, record.Event.ID, record.Event.Timestamp.Format(time.RFC3339Nano), record.Event.Message)
			recordID := waitFixtureRecordID(ctx, t, source, record.Event)
			t.Logf("independent EvtQuery confirms write: source=%q native_record_id=%d event_id=%d message=%q",
				source, recordID, record.Event.ID, record.Event.Message)
			if recordID <= anchorID {
				t.Fatalf("new provider write did not advance native record ID: anchor=%d new=%d", anchorID, recordID)
			}
			anchorID = recordID
			if i != 1 {
				expect(record.Event)
			}
		}
		select {
		case duplicate := <-events:
			t.Fatalf("unexpected bookmark duplicate: %+v", duplicate)
		case result = <-done:
			finished = true
			t.Fatalf("idle follow exited before cancellation: ctx=%v result=%v", followCtx.Err(), result)
		case <-time.After(3 * pollInterval):
		}
		if resetCount.Load() == 0 || idleCount.Load() < 2 {
			t.Fatalf("pull protocol was not exercised: resets=%d idle-waits=%d", resetCount.Load(), idleCount.Load())
		}
	})
	t.Run("ExistingRetentionGap", func(t *testing.T) {
		testExistingNativeRetentionGap(ctx, t, source)
	})
	t.Run("MissingBookmarkGap", func(t *testing.T) {
		// A syntactically valid but nonexistent record ID must fail a strict
		// subscription even when Application has never overwritten a record.
		testMissingNativeBookmark(ctx, t, source, 1<<62)
	})
}

func waitFixtureRecordID(ctx context.Context, t *testing.T, source string, want logging.Event) uint64 {
	t.Helper()
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	for {
		id, err := fixtureRecordID(ctx, source, want)
		if err != nil {
			t.Fatalf("independent source visibility query: source=%q message=%q: %v", source, want.Message, err)
		}
		if id != 0 {
			return id
		}
		if err := pause(ctx, 25*time.Millisecond); err != nil {
			t.Fatalf("ReportEvent returned success but independent EvtQuery cannot see source=%q message=%q: %v",
				source, want.Message, err)
		}
	}
}

func fixtureRecordID(ctx context.Context, source string, want logging.Event) (_ uint64, err error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	filter, err := newProviderQuery(source)
	if err != nil {
		return 0, err
	}
	api, err := openEventAPI()
	if err != nil {
		return 0, err
	}
	defer func() { err = errors.Join(err, api.release()) }()
	query, err := api.queryChannel("fixture EvtQuery", filter, evtQueryReverseDirection)
	if err != nil {
		return 0, err
	}
	defer func() { err = errors.Join(err, api.closeEvent(query)) }()
	for range 16 {
		handle, nextErr := api.nextEvent(ctx, query, true)
		if errors.Is(nextErr, errNativePending) {
			continue
		}
		if nextErr != nil || handle == 0 {
			return 0, nextErr
		}
		data, renderErr := api.renderXML(handle, evtRenderEventXML, maxRenderBytes)
		if err := errors.Join(renderErr, api.closeEvent(handle)); err != nil {
			return 0, err
		}
		event, err := decodeEventXML(data, source)
		if err != nil {
			return 0, err
		}
		if event == want {
			var metadata struct {
				System struct {
					RecordID uint64 `xml:"EventRecordID"`
				} `xml:"System"`
			}
			if err := xml.Unmarshal(data, &metadata); err != nil || metadata.System.RecordID == 0 {
				return 0, errors.Join(ErrCorrupt, err)
			}
			return metadata.System.RecordID, nil
		}
	}
	return 0, nil
}

func openFixtureEventAPI(t *testing.T) *eventAPI {
	t.Helper()
	api, err := openEventAPI()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := api.release(); err != nil {
			t.Error(err)
		}
	})
	return api
}

func testExistingNativeRetentionGap(ctx context.Context, t *testing.T, source string) {
	t.Helper()
	oldest, err := oldestApplicationRecord(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if oldest <= 1 {
		t.Skip("Application has no existing retention gap; fixture will not clear the shared channel or change retention")
	}
	testMissingNativeBookmark(ctx, t, source, oldest-1)
}

func oldestApplicationRecord(ctx context.Context) (_ uint64, err error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	// Search the whole channel, not only the test provider. Otherwise a
	// missing provider record would not prove a channel-wide retention gap.
	filter, err := newApplicationQuery("*")
	if err != nil {
		return 0, err
	}
	api, err := openEventAPI()
	if err != nil {
		return 0, err
	}
	defer func() { err = errors.Join(err, api.release()) }()
	query, err := api.queryChannel("oldest Application record EvtQuery", filter, evtQueryForwardDirection)
	if err != nil {
		return 0, err
	}
	defer func() { err = errors.Join(err, api.closeEvent(query)) }()
	event, nextErr := api.nextEvent(ctx, query, true)
	for errors.Is(nextErr, errNativePending) {
		event, nextErr = api.nextEvent(ctx, query, true)
	}
	if nextErr != nil || event == 0 {
		return 0, nextErr
	}
	defer func() { err = errors.Join(err, api.closeEvent(event)) }()
	return fixtureBookmarkRecordID(api, event)
}

func fixtureBookmarkRecordID(api *eventAPI, event uintptr) (_ uint64, err error) {
	bookmark, err := api.newEventBookmark()
	if err != nil {
		return 0, err
	}
	defer func() { err = errors.Join(err, api.closeEvent(bookmark)) }()
	if updateErr := api.updateEventBookmark(bookmark, event); updateErr != nil {
		return 0, updateErr
	}
	// Bookmark XML exposes the record ID without rendering an unrelated
	// provider's full event payload or decoding a native EVT_VARIANT.
	data, err := api.renderXML(bookmark, evtRenderBookmark, maxRenderBytes)
	if err != nil {
		return 0, err
	}
	var list struct {
		XMLName   xml.Name `xml:"BookmarkList"`
		Bookmarks []struct {
			Channel  string `xml:"Channel,attr"`
			RecordID uint64 `xml:"RecordId,attr"`
		} `xml:"Bookmark"`
	}
	if err := xml.Unmarshal(data, &list); err != nil {
		return 0, fmt.Errorf("decode oldest Application record bookmark: %w", err)
	}
	if len(list.Bookmarks) != 1 {
		return 0, errors.New("expected exactly one bookmark for the oldest Application record")
	}
	entry := list.Bookmarks[0]
	if !strings.EqualFold(entry.Channel, logging.EventLogChannel) || entry.RecordID == 0 {
		return 0, errors.New("invalid bookmark for oldest Application record")
	}
	return entry.RecordID, nil
}

func testMissingNativeBookmark(ctx context.Context, t *testing.T, source string, recordID uint64) {
	t.Helper()
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	text, err := windows.UTF16PtrFromString(fmt.Sprintf(`<BookmarkList><Bookmark Channel="Application" RecordId="%d" IsCurrent="true"/></BookmarkList>`, recordID))
	if err != nil {
		t.Fatal(err)
	}
	api := openFixtureEventAPI(t)
	// #nosec G103 -- EvtCreateBookmark reads the fixture's UTF-16 XML during this call.
	bookmark, _, callErr := api.createBookmark.Call(uintptr(unsafe.Pointer(text)))
	if bookmark == 0 {
		t.Fatal(nativeError("EvtCreateBookmark stale fixture", callErr))
	}
	defer func() {
		if closeErr := api.closeEvent(bookmark); closeErr != nil {
			t.Error(closeErr)
		}
	}()
	filter, err := newProviderQuery(source)
	if err != nil {
		t.Fatal(err)
	}
	signal, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if closeErr := windows.CloseHandle(signal); closeErr != nil {
			t.Error(closeErr)
		}
	}()
	subscription, err := api.startSubscription(ctx, source, filter, signal, bookmark, true)
	if err != nil {
		if !errors.Is(err, ErrGap) {
			t.Fatal(err)
		}
		return
	}
	defer func() {
		if err := api.closeEvent(subscription); err != nil {
			t.Error(err)
		}
	}()
	for {
		ready, err := subscriptionReady(ctx, signal)
		if err != nil {
			t.Fatal(err)
		}
		if !ready {
			if pauseErr := pause(ctx, pollInterval); pauseErr != nil {
				t.Fatalf("strict subscription did not signal missing bookmark record %d: %v", recordID, pauseErr)
			}
			continue
		}
		event, err := api.nextEvent(ctx, subscription, false)
		if errors.Is(err, ErrGap) {
			return
		}
		if err != nil {
			t.Fatal(err)
		}
		if event != 0 {
			if err := api.closeEvent(event); err != nil {
				t.Fatal(err)
			}
			t.Fatalf("strict subscription accepted missing bookmark record %d", recordID)
		}
		if err := resetSubscriptionSignal(ctx, signal); err != nil {
			t.Fatal(err)
		}
		if err := pause(ctx, pollInterval); err != nil {
			t.Fatalf("strict subscription did not report missing bookmark record %d: %v", recordID, err)
		}
	}
}
