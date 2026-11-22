//go:build !windows

package windowsservice

import (
	"context"
	"errors"
)

var errUnsupported = errors.New("Windows service/control operations are unavailable on this platform")

// RunForeground reports that foreground service operation requires Windows.
func RunForeground(context.Context, Options, Factory) error { return errUnsupported }

// RunSCM reports that Service Control Manager operation requires Windows.
func RunSCM(Options, Factory) error { return errUnsupported }

// IsService reports that Service Control Manager detection requires Windows.
func IsService() (bool, error) { return false, errUnsupported }

// PipeName reports that local control-pipe addressing requires Windows.
func PipeName(string) (string, error) { return "", errUnsupported }

// Call reports that local service control requires Windows.
func Call(context.Context, string, uint32, Request) (Response, error) {
	return Response{}, errUnsupported
}
