//go:build !linux

package diagoutput

import "io"

func openPipe(io.Writer) (io.WriteCloser, error) { return nil, errUnsupportedPipe }
