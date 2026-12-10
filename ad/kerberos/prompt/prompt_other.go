//go:build !linux && !darwin && !windows

package prompt

func openPlatformTerminal() (Terminal, error) { //nolint:ireturn // Platform-specific controlling terminal behind Terminal interface.
	return nil, ErrNoTerminal
}
