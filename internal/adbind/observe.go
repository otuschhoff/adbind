package adbind

import (
	"github.com/otuschhoff/adbind/ad/adclient"
	"github.com/otuschhoff/adbind/ad/observe"
	"github.com/otuschhoff/adbind/pkg/logging"
)

// sdkObserveHooks returns instance-scoped SDK observability hooks backed by a
// single *slog.Logger routed into the daemon's logging.Logger.
func sdkObserveHooks(logger *logging.Logger) observe.Hooks {
	if logger == nil {
		return observe.Hooks{}
	}
	return observe.Hooks{Logger: logger.Slog()}
}

// sdkADOptions wires the daemon's single *slog.Logger into adclient.ADOptions
// so adclient.NewAD propagates component-tagged SDK diagnostics ("dns",
// "discovery", "kerberos", "gssapi", "ldap", "adclient") to all owned leaves
// without custom adapters or duplicate exchange logs.
func sdkADOptions(logger *logging.Logger, options adclient.ADOptions) adclient.ADOptions {
	if options.Hooks.Logger == nil {
		options.Hooks = options.Hooks.InheritLogger(sdkObserveHooks(logger), "")
	}
	return options
}
