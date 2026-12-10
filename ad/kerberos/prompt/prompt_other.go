//go:build !linux && !darwin && !windows

package prompt

const switchUsernameHint = "Enter empty to change username"

func openPlatformTerminal() (Terminal, error) { //nolint:ireturn // Platform-specific controlling terminal behind Terminal interface.
	return nil, ErrNoTerminal
}
