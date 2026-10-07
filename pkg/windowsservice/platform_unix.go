//go:build !windows

package windowsservice

import (
	"context"
	"errors"
)

var errUnsupported = errors.New("Windows service/control operations are unavailable on this platform")

func RunForeground(context.Context, Options, Factory) error { return errUnsupported }
func RunSCM(Options, Factory) error                         { return errUnsupported }
func IsService() (bool, error)                              { return false, errUnsupported }
func PipeName(string) (string, error)                       { return "", errUnsupported }
func Call(context.Context, string, uint32, Request) (Response, error) {
	return Response{}, errUnsupported
}
