//go:build !unix

package stracedecode

import "os"

func openCapture(path string) (*os.File, error) {
	// Keep the native path error and its existing CLI text.
	return os.Open(path) //nolint:gosec,wrapcheck // The CLI intentionally reads the operator-selected capture path.
}
