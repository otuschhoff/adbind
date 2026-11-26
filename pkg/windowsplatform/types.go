// Package windowsplatform anchors Windows filesystem and state operations to private handles.
package windowsplatform

import "errors"

var (
	// ErrUnsupported reports that a Windows-specific operation is unavailable on the current platform.
	ErrUnsupported = errors.New("platform operations for Windows are unavailable on this operating system")
	// ErrAlreadyRunning reports that another process owns the private state lock.
	ErrAlreadyRunning = errors.New("another adbind process owns this state directory")
)

// Paths contains the managed installation, configuration, state, secret, and log locations.
type Paths struct {
	InstallDir string
	DataDir    string
	Config     string
	StateDir   string
	Keytab     string
	LogFile    string
}

// State owns an exclusive private-state handle until Close is called.
type State interface {
	Close() error
}
