package servicelog

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"slices"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/otuschhoff/adbind/pkg/logging"
)

type eventAPI struct {
	dll                                                                   windows.DLL
	query, next, render, close, createBookmark, updateBookmark, subscribe *windows.Proc
}

type channelQuery struct {
	xpath string
	text  *uint16
}

// newProviderQuery takes a validated adbind Event Log source name.
func newProviderQuery(source string) (channelQuery, error) {
	return newApplicationQuery("*[System[Provider[@Name='" + source + "']]]")
}

func newApplicationQuery(xpath string) (channelQuery, error) {
	// Both EvtQuery and EvtSubscribe accept a structured query with no
	// separate channel pointer when Select specifies the channel.
	const channel = logging.EventLogChannel
	text, err := windows.UTF16PtrFromString(`<QueryList><Query Id="0" Path="` + channel +
		`"><Select Path="` + channel + `">` + xpath + `</Select></Query></QueryList>`)
	if err != nil {
		return channelQuery{}, fmt.Errorf("encode Event Log query: %w", err)
	}
	return channelQuery{xpath: xpath, text: text}, nil
}

func openEventAPI() (*eventAPI, error) {
	const library = "wevtapi.dll"
	handle, err := windows.LoadLibraryEx(library, 0, windows.LOAD_LIBRARY_SEARCH_SYSTEM32)
	if err != nil {
		return nil, fmt.Errorf("load Windows Event Log API: %w", err)
	}
	api := &eventAPI{dll: windows.DLL{Name: library, Handle: handle}}
	for _, entry := range []struct {
		name string
		proc **windows.Proc
	}{
		{name: "EvtQuery", proc: &api.query},
		{name: "EvtNext", proc: &api.next},
		{name: "EvtRender", proc: &api.render},
		{name: "EvtClose", proc: &api.close},
		{name: "EvtCreateBookmark", proc: &api.createBookmark},
		{name: "EvtUpdateBookmark", proc: &api.updateBookmark},
		{name: "EvtSubscribe", proc: &api.subscribe},
	} {
		proc, findErr := api.dll.FindProc(entry.name)
		if findErr != nil {
			return nil, errors.Join(fmt.Errorf("resolve %s: %w", entry.name, findErr), api.release())
		}
		*entry.proc = proc
	}
	return api, nil
}

func (api *eventAPI) release() error {
	if err := api.dll.Release(); err != nil {
		return fmt.Errorf("release Windows Event Log API: %w", err)
	}
	return nil
}

var errNativePending = errors.New("native Event Log query is pending")

type nativeTraceKey struct{}

type nativeCallTrace struct {
	Operation    string
	Mode         string
	Timeout      uint32
	Thread       uint32
	Code         uint32
	Returned     uint32
	SignalState  uint32
	ContextError error
	Channel      string
	XPath        string
	Source       string
	Flags        uint32
	Bookmark     string
	Signal       uintptr
	Subscription uintptr
}

func nativeCode(err error) uint32 {
	var code syscall.Errno
	if errors.As(err, &code) {
		return uint32(code)
	}
	return 0
}

func traceNative(ctx context.Context, trace nativeCallTrace) {
	if callback, ok := ctx.Value(nativeTraceKey{}).(func(nativeCallTrace)); ok {
		trace.Thread, trace.ContextError = windows.GetCurrentThreadId(), ctx.Err()
		callback(trace)
	}
}

func hasNativeTrace(ctx context.Context) bool {
	_, ok := ctx.Value(nativeTraceKey{}).(func(nativeCallTrace))
	return ok
}

const (
	evtQueryChannelPath       = 0x1
	evtQueryForwardDirection  = 0x100
	evtQueryReverseDirection  = 0x200
	evtRenderEventXML         = 1
	evtRenderBookmark         = 2
	evtSubscribeStartAtOldest = 2
	evtSubscribeAfterBookmark = 3
	evtSubscribeStrict        = 0x10000
)

func nativeError(operation string, err error) error {
	if err == nil || errors.Is(err, windows.ERROR_SUCCESS) {
		return fmt.Errorf("%s: Windows API failed without an error code", operation)
	}
	if errors.Is(err, windows.ERROR_EVT_QUERY_RESULT_STALE) || errors.Is(err, windows.ERROR_EVT_QUERY_RESULT_INVALID_POSITION) {
		return fmt.Errorf("%s: %w: %w", operation, ErrGap, err)
	}
	return fmt.Errorf("%s: %w", operation, err)
}

func subscriptionError(err error, hasBookmark bool) error {
	// Strict EvtSubscribe reports a missing starting bookmark as NOT_FOUND,
	// unlike EvtNext's QUERY_RESULT_STALE retention notification. A missing
	// channel without a starting bookmark must not be called a retention gap.
	if hasBookmark && errors.Is(err, windows.ERROR_NOT_FOUND) {
		return fmt.Errorf("EvtSubscribe: %w: %w", ErrGap, err)
	}
	return nativeError("EvtSubscribe", err)
}

func (api *eventAPI) closeEvent(handle uintptr) error {
	ok, _, err := api.close.Call(handle)
	if ok == 0 {
		return nativeError("EvtClose", err)
	}
	return nil
}

func (api *eventAPI) queryChannel(operation string, filter channelQuery, direction uintptr) (uintptr, error) {
	// #nosec G103 -- EvtQuery consumes the NUL-terminated UTF-16 query during the call.
	query, _, err := api.query.Call(0, 0, uintptr(unsafe.Pointer(filter.text)),
		evtQueryChannelPath|direction)
	if query == 0 {
		return 0, nativeError(operation, err)
	}
	return query, nil
}

func (api *eventAPI) nextEvent(ctx context.Context, handle uintptr, wait bool) (uintptr, error) {
	if err := ctx.Err(); err != nil {
		return 0, fmt.Errorf("before EvtNext: %w", err)
	}
	var event uintptr
	var returned uint32
	timeout := uint32(0)
	if wait {
		timeout = uint32(pollInterval / time.Millisecond)
	}
	// #nosec G103 -- EvtNext receives typed output slots for one handle and the DWORD count.
	ok, _, err := api.next.Call(handle, 1, uintptr(unsafe.Pointer(&event)), uintptr(timeout), 0, uintptr(unsafe.Pointer(&returned)))
	mode := "pull"
	if wait {
		mode = "query"
	}
	code := uint32(0)
	if ok == 0 {
		code = nativeCode(err)
	}
	trace := nativeCallTrace{Operation: "EvtNext", Mode: mode, Timeout: timeout, Code: code, Returned: returned}
	traceNative(ctx, trace)
	if ok == 0 {
		if nextErr := nextError(ctx, err, wait); nextErr != nil {
			trace.Thread, trace.ContextError = windows.GetCurrentThreadId(), ctx.Err()
			return 0, nextEventDiagnostic(trace, nextErr)
		}
		return 0, nil
	}
	if returned != 1 || event == 0 {
		return 0, errors.New("EvtNext returned an invalid event count")
	}
	return event, nil
}

func nextEventDiagnostic(trace nativeCallTrace, cause error) error {
	// Cancellation is diagnostic context here. nextError decides the cause.
	detail := fmt.Sprintf("EvtNext(mode=%s timeout_ms=%d thread=%d native_code=%d context=%v)",
		trace.Mode, trace.Timeout, trace.Thread, trace.Code, trace.ContextError)
	return fmt.Errorf("%s: %w", detail, cause)
}

func subscriptionReady(ctx context.Context, signal windows.Handle) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, fmt.Errorf("before checking Event Log subscription: %w", err)
	}
	state, err := windows.WaitForSingleObject(signal, 0)
	traceNative(ctx, nativeCallTrace{Operation: "WaitForSingleObject", Mode: "pull", Code: nativeCode(err), SignalState: state})
	if err != nil {
		return false, nativeError("wait Event Log subscription signal", err)
	}
	switch state {
	case windows.WAIT_OBJECT_0:
		return true, nil
	case uint32(windows.WAIT_TIMEOUT):
		return false, nil
	default:
		return false, fmt.Errorf("unexpected Event Log signal wait status %d", state)
	}
}

func resetSubscriptionSignal(ctx context.Context, signal windows.Handle) error {
	err := windows.ResetEvent(signal)
	traceNative(ctx, nativeCallTrace{Operation: "ResetEvent", Mode: "pull", Code: nativeCode(err)})
	if err != nil {
		return nativeError("reset Event Log subscription signal", err)
	}
	return nil
}

func nextError(ctx context.Context, err error, wait bool) error {
	if ctxErr := ctx.Err(); ctxErr != nil &&
		(errors.Is(err, windows.ERROR_CANCELLED) || errors.Is(err, windows.ERROR_OPERATION_ABORTED) ||
			errors.Is(err, windows.ERROR_TIMEOUT) || errors.Is(err, windows.ERROR_NO_MORE_ITEMS)) {
		return fmt.Errorf("%w", ctxErr)
	}
	if errors.Is(err, windows.ERROR_TIMEOUT) && wait {
		return errNativePending
	}
	if errors.Is(err, windows.ERROR_NO_MORE_ITEMS) || errors.Is(err, windows.ERROR_TIMEOUT) {
		return nil
	}
	return nativeError("EvtNext", err)
}

func (api *eventAPI) renderXML(handle uintptr, flags uintptr, limit uint32) ([]byte, error) {
	used, err := api.renderXMLBuffer("EvtRender size", handle, flags, nil, 0)
	if err != nil && !errors.Is(err, windows.ERROR_INSUFFICIENT_BUFFER) {
		return nil, err
	}
	if used == 0 || used > limit || used%2 != 0 {
		return nil, fmt.Errorf("%w: Event Log XML exceeds render cap", ErrLimit)
	}
	buffer := make([]uint16, used/2)
	if _, err := api.renderXMLBuffer("EvtRender", handle, flags, &buffer[0], used); err != nil {
		return nil, err
	}
	return []byte(windows.UTF16ToString(buffer)), nil
}

func (api *eventAPI) renderXMLBuffer(operation string, handle, flags uintptr, buffer *uint16, size uint32) (uint32, error) {
	var used, count uint32
	// #nosec G103 -- EvtRender receives nil/zero for sizing or a buffer of size bytes, plus two DWORD outputs.
	ok, _, err := api.render.Call(0, handle, flags, uintptr(size),
		uintptr(unsafe.Pointer(buffer)), uintptr(unsafe.Pointer(&used)), uintptr(unsafe.Pointer(&count)))
	if ok == 0 {
		return used, nativeError(operation, err)
	}
	return used, nil
}

func (api *eventAPI) renderEvent(handle uintptr, expectedSource string) (logging.Event, error) {
	data, err := api.renderXML(handle, evtRenderEventXML, maxRenderBytes)
	if err != nil {
		return logging.Event{}, err
	}
	return decodeEventXML(data, expectedSource)
}

func (api *eventAPI) updateEventBookmark(bookmark, event uintptr) error {
	ok, _, err := api.updateBookmark.Call(bookmark, event)
	if ok == 0 {
		return nativeError("EvtUpdateBookmark", err)
	}
	return nil
}

func (api *eventAPI) newEventBookmark() (uintptr, error) {
	bookmark, _, err := api.createBookmark.Call(0)
	if bookmark == 0 {
		return 0, nativeError("EvtCreateBookmark", err)
	}
	return bookmark, nil
}

func queryEventLog(ctx context.Context, source string, f filter, emit func(logging.Event) error) (err error) {
	// EvtQuery result handles are thread-affine. Go goroutines can migrate at
	// polls/callbacks; pin creation, use and final cleanup to one OS thread.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	// Inspect is read-only and enforces source ownership, schema and resources.
	// In particular, a nonexistent registration must not become an empty query.
	info, err := logging.InspectEventLogSource(source)
	if err != nil {
		return fmt.Errorf("inspect Event Log source: %w", err)
	}
	source = info.Source
	provider, err := newProviderQuery(source)
	if err != nil {
		return err
	}
	api, err := openEventAPI()
	if err != nil {
		return err
	}
	// Release the DLL after every query, bookmark and subscription handle closes.
	defer func() { err = errors.Join(err, api.release()) }()
	query, err := api.queryChannel("EvtQuery", provider, evtQueryReverseDirection)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, api.closeEvent(query)) }()
	bookmark, err := api.newEventBookmark()
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, api.closeEvent(bookmark)) }()
	history, haveBookmark, err := api.readHistory(ctx, source, f, query, bookmark)
	if err != nil {
		return err
	}
	if !f.opts.Follow {
		return history.emit(ctx, emit)
	}
	// Start signaled so the first batch is drained before waiting for updates.
	signal, err := windows.CreateEvent(nil, 1, 1, nil)
	if err != nil {
		return nativeError("CreateEvent", err)
	}
	defer func() { err = errors.Join(err, windows.CloseHandle(signal)) }()
	subscription, err := api.startSubscription(ctx, source, provider, signal, bookmark, haveBookmark)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, api.closeEvent(subscription)) }()
	if err := history.emit(ctx, emit); err != nil {
		return err
	}
	return api.followEvents(ctx, source, f, emit, signal, subscription, bookmark)
}

func (api *eventAPI) readHistory(ctx context.Context, source string, f filter, query, bookmark uintptr) (*tail, bool, error) {
	history := &tail{lines: f.opts.Lines}
	haveBookmark := false
scan:
	for {
		handle, eventErr := api.nextEvent(ctx, query, true)
		switch {
		case errors.Is(eventErr, errNativePending):
			continue
		case eventErr != nil:
			return nil, false, eventErr
		case handle == 0:
			break scan
		}
		e, renderErr := api.renderHistoryEvent(handle, source, bookmark, !haveBookmark)
		if renderErr != nil {
			return nil, false, renderErr
		}
		haveBookmark = true
		if f.opts.Lines == 0 {
			break
		}
		if !f.match(e) {
			continue
		}
		if err := history.add(e, eventBytes(e)); err != nil {
			return nil, false, err
		}
		// The native query is newest-first; stop after the filtered tail.
		if history.total == int64(f.opts.Lines) {
			break
		}
	}
	slices.Reverse(history.items)
	return history, haveBookmark, nil
}

func (api *eventAPI) renderHistoryEvent(handle uintptr, source string, bookmark uintptr, update bool) (logging.Event, error) {
	event, err := api.renderEvent(handle, source)
	if err == nil && update {
		err = api.updateEventBookmark(bookmark, handle)
	}
	return event, errors.Join(err, api.closeEvent(handle))
}

func eventBytes(e logging.Event) int {
	r, err := logging.EncodeEvent(e)
	if err != nil {
		return logging.MaxEventBytes
	}
	return len(r.Line)
}

func (api *eventAPI) startSubscription(ctx context.Context, source string, filter channelQuery, signal windows.Handle, bookmark uintptr, haveBookmark bool) (uintptr, error) {
	flags := uint32(evtSubscribeStartAtOldest | evtSubscribeStrict)
	start := uintptr(0)
	if haveBookmark {
		flags, start = evtSubscribeAfterBookmark|evtSubscribeStrict, bookmark
	}
	bookmarkText := ""
	if haveBookmark && hasNativeTrace(ctx) {
		data, renderErr := api.renderXML(bookmark, evtRenderBookmark, logging.MaxEventBytes)
		if renderErr != nil {
			return 0, fmt.Errorf("render diagnostic starting bookmark: %w", renderErr)
		}
		bookmarkText = string(data)
	}
	args := nativeCallTrace{
		Operation: "EvtSubscribeBegin", Mode: "pull", Channel: logging.EventLogChannel,
		XPath: filter.xpath, Source: source, Flags: flags,
		Bookmark: bookmarkText, Signal: uintptr(signal),
	}
	traceNative(ctx, args)
	// The documented pull protocol waits for this manual-reset signal,
	// drains EvtNext until NO_MORE_ITEMS, resets, then waits again.
	// #nosec G103 -- EvtSubscribe consumes the UTF-16 query during setup; pull mode has no callback context.
	subscription, _, callErr := api.subscribe.Call(0, uintptr(signal), 0,
		uintptr(unsafe.Pointer(filter.text)), start, 0, 0, uintptr(flags))
	args.Operation, args.Subscription = "EvtSubscribe", subscription
	if subscription == 0 {
		args.Code = nativeCode(callErr)
	}
	traceNative(ctx, args)
	if subscription == 0 {
		return 0, subscriptionError(callErr, haveBookmark)
	}
	return subscription, nil
}

func (api *eventAPI) followEvents(ctx context.Context, source string, f filter, emit func(logging.Event) error, signal windows.Handle, subscription, bookmark uintptr) error {
	draining := false
	announcedReady := false
	for {
		ready, err := pollSubscription(ctx, signal, draining)
		if err != nil {
			return err
		}
		if !ready {
			continue
		}
		handle, err := api.nextEvent(ctx, subscription, false)
		if err != nil {
			return err
		}
		if handle == 0 {
			if err := finishSubscriptionDrain(ctx, signal, subscription, source, announcedReady); err != nil {
				return err
			}
			draining = false
			announcedReady = true
			continue
		}
		draining = true
		if err := api.consumeEvent(ctx, source, f, emit, handle, bookmark); err != nil {
			return err
		}
	}
}

func finishSubscriptionDrain(ctx context.Context, signal windows.Handle, subscription uintptr, source string, announcedReady bool) error {
	if err := resetSubscriptionSignal(ctx, signal); err != nil {
		return err
	}
	if !announcedReady {
		traceNative(ctx, nativeCallTrace{
			Operation: "SubscriptionReady", Mode: "pull", Source: source,
			Channel: logging.EventLogChannel, Signal: uintptr(signal), Subscription: subscription,
		})
	}
	return nil
}

func pollSubscription(ctx context.Context, signal windows.Handle, draining bool) (bool, error) {
	if draining {
		return true, nil
	}
	ready, err := subscriptionReady(ctx, signal)
	if err != nil || ready {
		return ready, err
	}
	return false, pause(ctx, pollInterval)
}

func (api *eventAPI) consumeEvent(ctx context.Context, source string, f filter, emit func(logging.Event) error, handle, bookmark uintptr) error {
	e, renderErr := api.renderEvent(handle, source)
	if renderErr == nil {
		renderErr = api.updateEventBookmark(bookmark, handle)
	}
	if err := errors.Join(renderErr, api.closeEvent(handle)); err != nil {
		return err
	}
	if !f.match(e) {
		return nil
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("before emitting Event Log record: %w", err)
	}
	return emit(e)
}
