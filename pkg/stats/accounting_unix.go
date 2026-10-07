//go:build !windows

package stats

import (
	"fmt"
	"os"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

func processAccounting(result *ProcessSnapshot) error {
	raw, err := os.ReadFile("/proc/self/statm")
	if err != nil {
		return err
	}
	fields := strings.Fields(string(raw))
	if len(fields) < 2 {
		return fmt.Errorf("invalid proc statm")
	}
	pages, err := strconv.ParseUint(fields[1], 10, 64)
	if err != nil {
		return err
	}
	result.RSSBytes = pages * uint64(os.Getpagesize())
	files, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		return err
	}
	result.FDs = len(files)
	var usage unix.Rusage
	if err := unix.Getrusage(unix.RUSAGE_SELF, &usage); err != nil {
		return err
	}
	result.UserCPUSeconds = float64(usage.Utime.Sec) + float64(usage.Utime.Usec)/1e6
	result.SystemCPUSeconds = float64(usage.Stime.Sec) + float64(usage.Stime.Usec)/1e6
	return nil
}
