package windowsplatform

import "errors"

var (
	ErrUnsupported    = errors.New("Windows platform operations are unavailable on this operating system")
	ErrAlreadyRunning = errors.New("another adbind process owns this state directory")
)

type Paths struct {
	InstallDir string
	DataDir    string
	Config     string
	StateDir   string
	Keytab     string
	LogFile    string
}

type State interface {
	Close() error
}
