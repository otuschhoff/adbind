//go:build !windows

package servicelog

import (
	"context"

	"github.com/otuschhoff/adbind/pkg/logging"
)

func queryEventLog(context.Context, string, filter, func(logging.Event) error) error {
	return ErrUnsupported
}
