//go:build windows

package adpkivalidator

import (
	"cmp"
	"context"
	"fmt"
	"log/slog"
	"runtime"
	"strings"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	evtSubscribeToFutureEvents = 1
	evtDrainBatchSize          = 32
	evtMaxDrainBatches         = 16
)

//nolint:gochecknoglobals // LazyDLL and LazyProc cache wevtapi.dll and its fixed Event Log entry points.
var (
	wevtapiDLL   = windows.NewLazySystemDLL("wevtapi.dll")
	evtSubscribe = wevtapiDLL.NewProc("EvtSubscribe")
	evtNext      = wevtapiDLL.NewProc("EvtNext")
	evtClose     = wevtapiDLL.NewProc("EvtClose")
)

func checkWevtapiProcs() error {
	if err := wevtapiDLL.Load(); err != nil {
		return fmt.Errorf("load wevtapi.dll: %w", err)
	}
	for _, proc := range [...]*windows.LazyProc{evtSubscribe, evtNext, evtClose} {
		if err := proc.Find(); err != nil {
			return fmt.Errorf("find %s in wevtapi.dll: %w", proc.Name, err)
		}
	}
	return nil
}

func startPlatformEventWatcher(
	ctx context.Context,
	cfg EventWatchConfig,
	logger *slog.Logger,
	wake func(),
) (bool, func(), error) {
	mode := cmp.Or(strings.ToLower(strings.TrimSpace(cfg.Enabled)), modeAuto)
	if mode == modeFalse {
		return false, func() {}, nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	if wake == nil {
		wake = func() {}
	}

	channel := cmp.Or(strings.TrimSpace(cfg.Channel), defaultEventWatchChannel)
	eventID := cmp.Or(cfg.EventID, uint32(defaultEventWatchID))

	sub, signalEvent, stopEvent, err := openWindowsEventSubscription(channel, eventID)
	if err != nil {
		if mode == modeTrue {
			return false, nil, fmt.Errorf("subscribe to Windows Event Log %s (EventID=%d): %w", channel, eventID, err)
		}
		logger.Info("Windows Event Log subscription unavailable; using standard polling",
			"channel", channel,
			"event_id", eventID,
			"err", err,
		)
		return false, func() {}, nil
	}

	logger.Info("subscribed to Windows Event Log for immediate request wake-up",
		"channel", channel,
		"event_id", eventID,
	)

	stopAfter := context.AfterFunc(ctx, func() {
		_ = windows.SetEvent(stopEvent)
	})

	var wg sync.WaitGroup
	wg.Go(func() {
		defer func() {
			if recovered := recover(); recovered != nil {
				logger.Error("recovered panic in Windows Event Log watcher", "panic", recovered)
			}
		}()
		runWindowsEventLoop(sub, signalEvent, stopEvent, logger, wake)
	})

	var stopOnce sync.Once
	stop := func() {
		stopOnce.Do(func() {
			stopAfter()
			_ = windows.SetEvent(stopEvent)
			wg.Wait()
			_, _, _ = evtClose.Call(sub)
			_ = windows.CloseHandle(signalEvent)
			_ = windows.CloseHandle(stopEvent)
		})
	}
	return true, stop, nil
}

func openWindowsEventSubscription(channel string, eventID uint32) (uintptr, windows.Handle, windows.Handle, error) {
	if err := checkWevtapiProcs(); err != nil {
		return 0, 0, 0, err
	}
	signalEvent, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return 0, 0, 0, fmt.Errorf("create signal event: %w", err)
	}
	stopEvent, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		_ = windows.CloseHandle(signalEvent)
		return 0, 0, 0, fmt.Errorf("create stop event: %w", err)
	}

	channelPtr, err := windows.UTF16PtrFromString(channel)
	if err != nil {
		_ = windows.CloseHandle(signalEvent)
		_ = windows.CloseHandle(stopEvent)
		return 0, 0, 0, fmt.Errorf("encode channel name: %w", err)
	}
	query := fmt.Sprintf("*[System[(EventID=%d)]]", eventID)
	queryPtr, err := windows.UTF16PtrFromString(query)
	if err != nil {
		_ = windows.CloseHandle(signalEvent)
		_ = windows.CloseHandle(stopEvent)
		return 0, 0, 0, fmt.Errorf("encode XPath query: %w", err)
	}

	//nolint:gosec // EvtSubscribe consumes the UTF-16 channel and XPath pointers synchronously during setup.
	sub, _, callErr := evtSubscribe.Call(
		0,
		uintptr(signalEvent),
		uintptr(unsafe.Pointer(channelPtr)),
		uintptr(unsafe.Pointer(queryPtr)),
		0,
		0,
		0,
		evtSubscribeToFutureEvents,
	)
	runtime.KeepAlive(channelPtr)
	runtime.KeepAlive(queryPtr)
	if sub == 0 {
		_ = windows.CloseHandle(signalEvent)
		_ = windows.CloseHandle(stopEvent)
		return 0, 0, 0, fmt.Errorf("EvtSubscribe: %w", callErr)
	}
	return sub, signalEvent, stopEvent, nil
}

func runWindowsEventLoop(sub uintptr, signalEvent, stopEvent windows.Handle, logger *slog.Logger, wake func()) {
	handles := [2]windows.Handle{stopEvent, signalEvent}
	for {
		waitRes, err := windows.WaitForMultipleObjects(handles[:], false, windows.INFINITE)
		if err != nil {
			logger.Error("Windows Event Log wait failed", "err", err)
			return
		}
		switch waitRes {
		case windows.WAIT_OBJECT_0:
			return
		case windows.WAIT_OBJECT_0 + 1:
			// Reset before draining so events arriving during EvtNext re-arm signalEvent.
			_ = windows.ResetEvent(signalEvent)
			drained, hitCap := drainSubscriptionEvents(sub, stopEvent)
			if hitCap {
				// Re-arm immediately so remaining queued events continue draining.
				_ = windows.SetEvent(signalEvent)
			}
			if drained > 0 {
				logger.Debug("AD CS event received; waking validator", "events", drained)
				wake()
			}
		default:
			return
		}
	}
}

func drainSubscriptionEvents(sub uintptr, stopEvent windows.Handle) (int, bool) {
	var batch [evtDrainBatchSize]uintptr
	total := 0
	for range evtMaxDrainBatches {
		if waitRes, err := windows.WaitForSingleObject(stopEvent, 0); err == nil && waitRes == windows.WAIT_OBJECT_0 {
			return total, false
		}
		var returned uint32
		//nolint:gosec // Passing stack buffer pointer to EvtNext for pull-mode handle draining.
		ret, _, _ := evtNext.Call(
			sub,
			evtDrainBatchSize,
			uintptr(unsafe.Pointer(&batch[0])),
			0,
			0,
			uintptr(unsafe.Pointer(&returned)),
		)
		if ret == 0 || returned == 0 {
			return total, false
		}
		count := min(int(returned), evtDrainBatchSize)
		for i := range count {
			if batch[i] != 0 {
				_, _, _ = evtClose.Call(batch[i])
			}
		}
		total += count
		if count < evtDrainBatchSize {
			return total, false
		}
	}
	return total, true
}
