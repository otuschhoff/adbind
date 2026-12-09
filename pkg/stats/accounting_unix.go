//go:build !windows

package stats

import (
	"errors"
	"fmt"
	"math"
	"os"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

func processAccounting(result *ProcessSnapshot) error {
	raw, err := os.ReadFile("/proc/self/statm")
	if err != nil {
		return fmt.Errorf("read proc statm: %w", err)
	}
	fields := strings.Fields(string(raw))
	if len(fields) < 2 {
		return errors.New("invalid proc statm")
	}
	pages, err := strconv.ParseUint(fields[1], 10, 64)
	if err != nil {
		return fmt.Errorf("parse resident page count: %w", err)
	}
	pageSize := os.Getpagesize()
	if pageSize <= 0 {
		return errors.New("invalid system page size")
	}
	if pages > math.MaxUint64/uint64(pageSize) {
		return errors.New("resident byte count overflows uint64")
	}
	result.RSSBytes = pages * uint64(pageSize)
	files, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		return fmt.Errorf("read proc descriptor directory: %w", err)
	}
	result.FDs = len(files)
	var usage unix.Rusage
	if err := unix.Getrusage(unix.RUSAGE_SELF, &usage); err != nil {
		return fmt.Errorf("read process resource usage: %w", err)
	}
	result.UserCPUSeconds = float64(usage.Utime.Sec) + float64(usage.Utime.Usec)/1e6
	result.SystemCPUSeconds = float64(usage.Stime.Sec) + float64(usage.Stime.Usec)/1e6
	return nil
}
