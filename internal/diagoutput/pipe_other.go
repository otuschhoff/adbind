//go:build !linux

package diagoutput

import "io"

//nolint:ireturn // Match the native pipe contract without an implementation.
func openPipe(io.Writer) (diagnosticPipe, error) { return nil, errUnsupportedPipe }
