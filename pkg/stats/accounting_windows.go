package stats

import (
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	accountingKernel = windows.NewLazySystemDLL("kernel32.dll")
	memoryInfo       = accountingKernel.NewProc("K32GetProcessMemoryInfo")
	handleCount      = accountingKernel.NewProc("GetProcessHandleCount")
)

// processMemoryCounters matches the Windows PROCESS_MEMORY_COUNTERS layout.
type processMemoryCounters struct {
	Size, PageFaults                                                                                             uint32
	PeakWorkingSet, WorkingSet, PeakPagedPool, PagedPool, PeakNonPagedPool, NonPagedPool, PageFile, PeakPageFile uintptr
}

func processAccounting(result *ProcessSnapshot) error {
	process := windows.CurrentProcess()
	counters := processMemoryCounters{}
	counters.Size = uint32(unsafe.Sizeof(counters))
	if ok, _, err := memoryInfo.Call(uintptr(process), uintptr(unsafe.Pointer(&counters)), uintptr(counters.Size)); ok == 0 {
		return fmt.Errorf("read process memory accounting: %w", err)
	}
	result.RSSBytes = uint64(counters.WorkingSet)
	if ok, _, err := handleCount.Call(uintptr(process), uintptr(unsafe.Pointer(&result.Handles))); ok == 0 {
		return fmt.Errorf("read process handle accounting: %w", err)
	}
	var creation, exit, kernel, user windows.Filetime
	if err := windows.GetProcessTimes(process, &creation, &exit, &kernel, &user); err != nil {
		return fmt.Errorf("read process CPU accounting: %w", err)
	}
	seconds := func(value windows.Filetime) float64 {
		return float64(uint64(value.HighDateTime)<<32|uint64(value.LowDateTime)) / 1e7
	}
	result.UserCPUSeconds, result.SystemCPUSeconds = seconds(user), seconds(kernel)
	return nil
}
