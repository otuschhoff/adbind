package sspi

import (
	"context"

	core "github.com/otuschhoff/adbind/ad/internal/sspi"
)

type (
	// Session owns a native SSPI security context.
	Session = core.Session
	// Attributes describes the negotiated SSPI session.
	Attributes = core.Attributes
)

// Acquire obtains a session from the native SSPI provider.
func Acquire(ctx context.Context) (*Session, error) {
	return core.Acquire(ctx) //nolint:wrapcheck // Preserve the original native or cancellation error.
}

// NativeString reads a native UTF-16 string through the shared bounds checks.
func NativeString(pointer *uint16) (string, error) {
	return core.NativeString(pointer) //nolint:wrapcheck // Preserve the original string validation error.
}

// Status converts an SSPI status into its native error representation.
func Status(stage string, status uintptr) error {
	return core.Status(stage, status) //nolint:wrapcheck // Keep the native status error directly available to callers.
}

// NativeFailure extracts the original native failure stage and status.
func NativeFailure(err error) (string, uint32, bool) { return core.NativeFailure(err) }
