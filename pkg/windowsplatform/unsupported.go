//go:build !windows

package windowsplatform

import "os"

func DefaultPaths() (Paths, error)                           { return Paths{}, ErrUnsupported }
func OpenState(string) (State, error)                        { return nil, ErrUnsupported }
func PreparePrivateDirectory(string) error                   { return ErrUnsupported }
func ValidateLocalPath(string) error                         { return ErrUnsupported }
func OpenRegularFile(string) (*os.File, error)               { return nil, ErrUnsupported }
func OpenPrivateFile(string, bool) (*os.File, error)         { return nil, ErrUnsupported }
func OpenPrivateWritableFile(string, bool) (*os.File, error) { return nil, ErrUnsupported }
func OpenPrivateLogFile(string, bool) (*os.File, error)      { return nil, ErrUnsupported }
