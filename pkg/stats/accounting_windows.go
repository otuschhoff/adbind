package stats

import (
	"fmt"
	"unsafe"

	winprocess "github.com/Microsoft/go-winio/pkg/process"
	"golang.org/x/sys/windows"
)

func processAccounting(result *ProcessSnapshot) error {
	process := windows.CurrentProcess()
	counters, err := winprocess.GetProcessMemoryInfo(process)
	if err != nil {
		return fmt.Errorf("read process memory accounting: %w", err)
	}
	result.RSSBytes = uint64(counters.WorkingSetSize)
	if err := readHandleCount(process, &result.Handles); err != nil {
		return err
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

func readHandleCount(process windows.Handle, count *uint32) error {
	const kernelDLL = "kernel32.dll"
	name, err := windows.UTF16PtrFromString(kernelDLL)
	if err != nil {
		return fmt.Errorf("encode process accounting module name: %w", err)
	}
	// Kernel32 is a process-lifetime module on Windows. Borrow its handle
	// without loading another reference on every metrics request.
	var module windows.Handle
	if moduleErr := windows.GetModuleHandleEx(windows.GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT, name, &module); moduleErr != nil {
		return fmt.Errorf("find process accounting module: %w", moduleErr)
	}
	kernel := windows.DLL{Name: kernelDLL, Handle: module}
	handleCount, err := kernel.FindProc("GetProcessHandleCount")
	if err != nil {
		return fmt.Errorf("resolve process handle accounting: %w", err)
	}
	// #nosec G103 -- GetProcessHandleCount writes one DWORD to the caller's uint32 during the call.
	if ok, _, err := handleCount.Call(uintptr(process), uintptr(unsafe.Pointer(count))); ok == 0 {
		return fmt.Errorf("read process handle accounting: %w", err)
	}
	return nil
}
