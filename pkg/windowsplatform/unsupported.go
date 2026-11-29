//go:build !windows

package windowsplatform

import "os"

// DefaultPaths reports that Windows managed paths are unavailable on this platform.
func DefaultPaths() (Paths, error) { return Paths{}, ErrUnsupported }

// StateLock is unavailable on this platform; OpenState never returns one.
type StateLock struct{}

// Close reports that private state ownership is unavailable on this platform.
func (*StateLock) Close() error { return ErrUnsupported }

// OpenState reports that private state ownership is unavailable on this platform.
func OpenState(string) (*StateLock, error) { return nil, ErrUnsupported }

// PreparePrivateDirectory reports that private directory management requires Windows.
func PreparePrivateDirectory(string) error { return ErrUnsupported }

// ValidateLocalPath reports that Windows path validation is unavailable on this platform.
func ValidateLocalPath(string) error { return ErrUnsupported }

// OpenRegularFile reports that validated regular-file access requires Windows.
func OpenRegularFile(string) (*os.File, error) { return nil, ErrUnsupported }

// OpenPrivateFile reports that private-file access requires Windows.
func OpenPrivateFile(string, bool) (*os.File, error) { return nil, ErrUnsupported }

// OpenPrivateWritableFile reports that private writable-file access requires Windows.
func OpenPrivateWritableFile(string, bool) (*os.File, error) { return nil, ErrUnsupported }

// OpenPrivateLogFile reports that private log-file access requires Windows.
func OpenPrivateLogFile(string, bool) (*os.File, error) { return nil, ErrUnsupported }
