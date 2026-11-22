//go:build !windows

package windowsinstall

import (
	"context"

	"github.com/otuschhoff/adbind/pkg/windowsplatform"
)

// Enable reports that installation is unavailable on non-Windows platforms.
func Enable(context.Context, Options) (Result, error) {
	return Result{}, windowsplatform.ErrUnsupported
}
