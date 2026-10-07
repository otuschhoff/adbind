package config

import (
	"errors"

	"github.com/otuschhoff/adbind/pkg/logging"
)

// NewLogger is an explicit library owner, not a runtime bootstrap.
// W12 sinks must not be silently ignored while they remain unimplemented.
func (settings EffectiveLogging) NewLogger(opts logging.Options) (*logging.Logger, error) {
	if settings.EventLogEnabled || settings.SyslogEnabled {
		return nil, errors.New("configured Event Log/syslog sinks require W12; they are not implemented")
	}
	if !settings.FileEnabled {
		return nil, errors.New("configured logging requires a local bounded file sink")
	}
	if settings.MaxSizeMiB < 1 || settings.MaxSizeMiB > 1024 || settings.MaxRetainedFiles < 1 || settings.MaxRetainedFiles > 1000 ||
		settings.MaxQueueEvents < 1 || settings.MaxQueueEvents > 65536 || settings.MaxQueueBytes < logging.MaxEventBytes || settings.MaxQueueBytes > 64<<20 {
		return nil, errors.New("configured logging limits exceed supported ranges")
	}
	if opts.File != nil || opts.MirrorFilePath != "" {
		return nil, errors.New("configured logger options must not override configured sink bounds")
	}
	policy := logging.DispatcherOptions{}
	if opts.Structured != nil {
		policy = *opts.Structured
		if policy.MaxQueueEvents != 0 && policy.MaxQueueEvents != settings.MaxQueueEvents ||
			policy.MaxQueueBytes != 0 && policy.MaxQueueBytes != settings.MaxQueueBytes {
			return nil, errors.New("configured logger options must not override configured queue bounds")
		}
	}
	opts.File = &logging.FileOptions{Path: settings.FilePath, MaxBytes: int64(settings.MaxSizeMiB) << 20,
		MaxRetainedFiles: settings.MaxRetainedFiles, Compress: &settings.Compress}
	policy.MaxQueueEvents, policy.MaxQueueBytes, policy.RequireLocal = settings.MaxQueueEvents, settings.MaxQueueBytes, true
	opts.Structured = &policy
	return logging.NewLoggerWithOptions(opts)
}
