//go:build windows

package main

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
)

//nolint:gochecknoglobals // LazyDLL and LazyProc cache wevtapi.dll and its fixed Event Log entry points.
var (
	wevtapiDLL   = windows.NewLazySystemDLL("wevtapi.dll")
	evtSubscribe = wevtapiDLL.NewProc("EvtSubscribe")
	evtNext      = wevtapiDLL.NewProc("EvtNext")
	evtClose     = wevtapiDLL.NewProc("EvtClose")
)

func startPlatformEventWatcher(
	ctx context.Context,
	cfg EventWatchConfig,
	logger *slog.Logger,
	wake func(),
) (bool, func(), error) {
	mode := strings.ToLower(strings.TrimSpace(cfg.Enabled))
	if mode == "" {
		mode = "auto"
	}
	if mode == "false" {
		return false, func() {}, nil
	}

	channel := cmp.Or(strings.TrimSpace(cfg.Channel), defaultEventWatchChannel)
	eventID := cfg.EventID
	if eventID == 0 {
		eventID = defaultEventWatchID
	}

	sub, signalEvent, stopEvent, err := openWindowsEventSubscription(channel, eventID)
	if err != nil {
		if mode == "true" {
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

	stop := func() {
		stopAfter()
		_ = windows.SetEvent(stopEvent)
		wg.Wait()
		_, _, _ = evtClose.Call(sub)
		_ = windows.CloseHandle(signalEvent)
		_ = windows.CloseHandle(stopEvent)
	}
	return true, stop, nil
}

func openWindowsEventSubscription(channel string, eventID uint32) (uintptr, windows.Handle, windows.Handle, error) {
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
	handles := []windows.Handle{stopEvent, signalEvent}
	for {
		waitRes, err := windows.WaitForMultipleObjects(handles, false, windows.INFINITE)
		if err != nil {
			logger.Error("Windows Event Log wait failed", "err", err)
			return
		}
		switch waitRes {
		case windows.WAIT_OBJECT_0:
			return
		case windows.WAIT_OBJECT_0 + 1:
			drained := drainSubscriptionEvents(sub)
			_ = windows.ResetEvent(signalEvent)
			if drained > 0 {
				logger.Debug("AD CS event received; waking validator", "events", drained)
				wake()
			}
		default:
			return
		}
	}
}

func drainSubscriptionEvents(sub uintptr) int {
	var batch [evtDrainBatchSize]uintptr
	total := 0
	for {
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
			break
		}
		count := min(int(returned), evtDrainBatchSize)
		for i := range count {
			if batch[i] != 0 {
				_, _, _ = evtClose.Call(batch[i])
			}
		}
		total += count
		if count < evtDrainBatchSize {
			break
		}
	}
	return total
}
