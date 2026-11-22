package servicelog

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/otuschhoff/adbind/pkg/logging"
)

var (
	wevtapi           = windows.NewLazySystemDLL("wevtapi.dll")
	evtQuery          = wevtapi.NewProc("EvtQuery")
	evtNext           = wevtapi.NewProc("EvtNext")
	evtRender         = wevtapi.NewProc("EvtRender")
	evtClose          = wevtapi.NewProc("EvtClose")
	evtCreateBookmark = wevtapi.NewProc("EvtCreateBookmark")
	evtUpdateBookmark = wevtapi.NewProc("EvtUpdateBookmark")
	evtSubscribe      = wevtapi.NewProc("EvtSubscribe")
	errNativePending  = errors.New("native Event Log query is pending")
)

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
	evtQueryReverseDirection  = 0x200
	evtRenderEventXML         = 1
	evtRenderBookmark         = 2
	evtSubscribeStartAtOldest = 2
	evtSubscribeAfterBookmark = 3
	evtSubscribeStrict        = 0x10000
)

func nativeError(operation string, err error) error {
	if err == syscall.Errno(0) {
		err = errors.New("Windows API failed without an error code")
	}
	if errors.Is(err, syscall.Errno(15011)) || errors.Is(err, syscall.Errno(15012)) {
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

func closeEvent(handle uintptr) error {
	ok, _, err := evtClose.Call(handle)
	if ok == 0 {
		return nativeError("EvtClose", err)
	}
	return nil
}

func nextEvent(ctx context.Context, handle uintptr, wait bool) (uintptr, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	var event uintptr
	var returned uint32
	timeout := uintptr(0)
	if wait {
		timeout = uintptr(pollInterval.Milliseconds())
	}
	ok, _, err := evtNext.Call(handle, 1, uintptr(unsafe.Pointer(&event)), timeout, 0, uintptr(unsafe.Pointer(&returned)))
	mode := "pull"
	if wait {
		mode = "query"
	}
	code := uint32(0)
	if ok == 0 {
		code = nativeCode(err)
	}
	traceNative(ctx, nativeCallTrace{Operation: "EvtNext", Mode: mode, Timeout: uint32(timeout), Code: code, Returned: returned})
	if ok == 0 {
		if nextErr := nextError(ctx, err, wait); nextErr != nil {
			return 0, fmt.Errorf("EvtNext(mode=%s timeout_ms=%d thread=%d native_code=%d context=%v): %w",
				mode, timeout, windows.GetCurrentThreadId(), code, ctx.Err(), nextErr)
		}
		return 0, nil
	}
	if returned != 1 || event == 0 {
		return 0, errors.New("EvtNext returned an invalid event count")
	}
	return event, nil
}

func subscriptionReady(ctx context.Context, signal windows.Handle) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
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
		return ctxErr
	}
	if errors.Is(err, windows.ERROR_TIMEOUT) && wait {
		return errNativePending
	}
	if errors.Is(err, windows.ERROR_NO_MORE_ITEMS) || errors.Is(err, windows.ERROR_TIMEOUT) {
		return nil
	}
	return nativeError("EvtNext", err)
}

func renderXML(handle uintptr, flags uintptr, limit uint32) ([]byte, error) {
	var used, count uint32
	ok, _, err := evtRender.Call(0, handle, flags, 0, 0,
		uintptr(unsafe.Pointer(&used)), uintptr(unsafe.Pointer(&count)))
	if ok == 0 && !errors.Is(err, windows.ERROR_INSUFFICIENT_BUFFER) {
		return nil, nativeError("EvtRender size", err)
	}
	if used == 0 || used > limit || used%2 != 0 {
		return nil, fmt.Errorf("%w: Event Log XML exceeds render cap", ErrLimit)
	}
	buffer := make([]uint16, used/2)
	ok, _, err = evtRender.Call(0, handle, flags, uintptr(used),
		uintptr(unsafe.Pointer(&buffer[0])), uintptr(unsafe.Pointer(&used)), uintptr(unsafe.Pointer(&count)))
	if ok == 0 {
		return nil, nativeError("EvtRender", err)
	}
	return []byte(windows.UTF16ToString(buffer)), nil
}

func renderEvent(handle uintptr, expectedSource string) (logging.Event, error) {
	data, err := renderXML(handle, evtRenderEventXML, maxRenderBytes)
	if err != nil {
		return logging.Event{}, err
	}
	return decodeEventXML(data, expectedSource)
}

func updateBookmark(bookmark, event uintptr) error {
	ok, _, err := evtUpdateBookmark.Call(bookmark, event)
	if ok == 0 {
		return nativeError("EvtUpdateBookmark", err)
	}
	return nil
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
	channel, err := windows.UTF16PtrFromString(logging.EventLogChannel)
	if err != nil {
		return err
	}
	xpath, err := windows.UTF16PtrFromString("*[System[Provider[@Name='" + source + "']]]")
	if err != nil {
		return err
	}
	query, _, callErr := evtQuery.Call(0, uintptr(unsafe.Pointer(channel)), uintptr(unsafe.Pointer(xpath)),
		evtQueryChannelPath|evtQueryReverseDirection)
	if query == 0 {
		return nativeError("EvtQuery", callErr)
	}
	defer func() { err = errors.Join(err, closeEvent(query)) }()
	bookmark, _, callErr := evtCreateBookmark.Call(0)
	if bookmark == 0 {
		return nativeError("EvtCreateBookmark", callErr)
	}
	defer func() { err = errors.Join(err, closeEvent(bookmark)) }()
	history := &tail{lines: f.opts.Lines}
	haveBookmark := false
	for {
		handle, eventErr := nextEvent(ctx, query, true)
		if errors.Is(eventErr, errNativePending) {
			continue
		}
		if eventErr != nil {
			return eventErr
		}
		if handle == 0 {
			break
		}
		e, renderErr := renderEvent(handle, source)
		if !haveBookmark && renderErr == nil {
			renderErr = updateBookmark(bookmark, handle)
			haveBookmark = renderErr == nil
		}
		if eventCloseErr := errors.Join(renderErr, closeEvent(handle)); eventCloseErr != nil {
			return eventCloseErr
		}
		if f.match(e) && f.opts.Lines > 0 {
			// The native query is newest-first; stop after the filtered tail.
			if historyErr := history.add(e, eventBytes(e)); historyErr != nil {
				return historyErr
			}
		}
		if f.opts.Lines == 0 || history.total == int64(f.opts.Lines) {
			break
		}
	}
	for i, j := 0, len(history.items)-1; i < j; i, j = i+1, j-1 {
		history.items[i], history.items[j] = history.items[j], history.items[i]
	}
	var subscription uintptr
	var signal windows.Handle
	if f.opts.Follow {
		var createErr error
		// The documented pull example starts the manual-reset event signaled
		// so the initial result set is enumerated before waiting for updates.
		signal, createErr = windows.CreateEvent(nil, 1, 1, nil)
		if createErr != nil {
			return nativeError("CreateEvent", createErr)
		}
		defer func() { err = errors.Join(err, windows.CloseHandle(signal)) }()
		flags := uintptr(evtSubscribeStartAtOldest | evtSubscribeStrict)
		start := uintptr(0)
		if haveBookmark {
			flags, start = evtSubscribeAfterBookmark|evtSubscribeStrict, bookmark
		}
		bookmarkText := ""
		if haveBookmark && hasNativeTrace(ctx) {
			data, renderErr := renderXML(bookmark, evtRenderBookmark, logging.MaxEventBytes)
			if renderErr != nil {
				return fmt.Errorf("render diagnostic starting bookmark: %w", renderErr)
			}
			bookmarkText = string(data)
		}
		args := nativeCallTrace{
			Operation: "EvtSubscribeBegin", Mode: "pull", Channel: logging.EventLogChannel,
			XPath: "*[System[Provider[@Name='" + source + "']]]", Source: source, Flags: uint32(flags),
			Bookmark: bookmarkText, Signal: uintptr(signal),
		}
		traceNative(ctx, args)
		// The documented pull protocol waits for this manual-reset signal,
		// drains EvtNext until NO_MORE_ITEMS, resets, then waits again.
		subscription, _, callErr = evtSubscribe.Call(0, uintptr(signal), uintptr(unsafe.Pointer(channel)),
			uintptr(unsafe.Pointer(xpath)), start, 0, 0, flags)
		args.Operation, args.Subscription = "EvtSubscribe", subscription
		if subscription == 0 {
			args.Code = nativeCode(callErr)
		}
		traceNative(ctx, args)
		if subscription == 0 {
			return subscriptionError(callErr, haveBookmark)
		}
		defer func() { err = errors.Join(err, closeEvent(subscription)) }()
	}
	if err := history.emit(ctx, emit); err != nil {
		return err
	}
	if !f.opts.Follow {
		return nil
	}
	draining := false
	announcedReady := false
	for {
		if !draining {
			ready, err := subscriptionReady(ctx, signal)
			if err != nil {
				return err
			}
			if !ready {
				if err := pause(ctx, pollInterval); err != nil {
					return err
				}
				continue
			}
			draining = true
		}
		handle, err := nextEvent(ctx, subscription, false)
		if err != nil {
			return err
		}
		if handle == 0 {
			if err := resetSubscriptionSignal(ctx, signal); err != nil {
				return err
			}
			draining = false
			if !announcedReady {
				traceNative(ctx, nativeCallTrace{
					Operation: "SubscriptionReady", Mode: "pull", Source: source,
					Channel: logging.EventLogChannel, Signal: uintptr(signal), Subscription: subscription,
				})
				announcedReady = true
			}
			continue
		}
		e, renderErr := renderEvent(handle, source)
		if renderErr == nil {
			renderErr = updateBookmark(bookmark, handle)
		}
		if err := errors.Join(renderErr, closeEvent(handle)); err != nil {
			return err
		}
		if f.match(e) {
			if err := ctx.Err(); err != nil {
				return err
			}
			if err := emit(e); err != nil {
				return err
			}
		}
	}
}
