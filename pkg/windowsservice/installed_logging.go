package windowsservice

import (
	"context"

	"github.com/otuschhoff/adbind/pkg/logging"
)

func installedLoggingOptions(ctx context.Context, generation uint64) logging.Options {
	var instance string
	if ctx != nil {
		instance, _ = ctx.Value(instanceContextKey{}).(string)
	}
	return logging.Options{DisableConsole: true, Structured: &logging.DispatcherOptions{
		Instance: instance, Generation: generation,
	}}
}
