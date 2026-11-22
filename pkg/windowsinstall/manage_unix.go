//go:build !windows

package windowsinstall

import (
	"context"

	"github.com/otuschhoff/adbind/pkg/windowsplatform"
)

// Inspect reports that service inspection is unavailable on non-Windows platforms.
func Inspect(context.Context, ManageOptions) (ServiceView, error) {
	return ServiceView{}, windowsplatform.ErrUnsupported
}

// Disable reports that service mutation is unavailable on non-Windows platforms.
func Disable(context.Context, ManageOptions) (ServiceView, error) {
	return ServiceView{}, windowsplatform.ErrUnsupported
}

// Restart reports that service mutation is unavailable on non-Windows platforms.
func Restart(context.Context, ManageOptions) (ServiceView, error) {
	return ServiceView{}, windowsplatform.ErrUnsupported
}
