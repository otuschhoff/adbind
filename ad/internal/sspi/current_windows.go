package sspi

import (
	"context"
	"errors"
	"runtime"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

//nolint:gochecknoglobals // LazyProc caches the resolved system DLL entry point.
var queryCredentials = secur32.NewProc("QueryCredentialsAttributesW")

// Acquire refuses impersonation: the explicit handle must represent the
// process's current logon, not an arbitrary thread identity.
func Acquire(ctx context.Context) (*Session, error) {
	if err := ctx.Err(); err != nil {
		return nil, err //nolint:wrapcheck // Preserve the original cancellation error.
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	var token windows.Token
	err := windows.OpenThreadToken(windows.CurrentThread(), windows.TOKEN_QUERY, true, &token)
	if err == nil {
		return nil, errors.Join(errors.New("SSPI process credentials refuse thread impersonation"), token.Close())
	}
	if !errors.Is(err, windows.ERROR_NO_TOKEN) {
		return nil, err //nolint:wrapcheck // Preserve the original Windows error.
	}
	pkg, err := windows.UTF16PtrFromString("Kerberos")
	if err != nil {
		return nil, err //nolint:wrapcheck // Preserve the original encoding error.
	}
	owned := &Session{}
	var expiry timestamp
	//nolint:gosec // Pass the UTF-16 package name and writable handle/timestamp to the synchronous Win32 call.
	result, _, _ := acquireCredentials.Call(0, uintptr(unsafe.Pointer(pkg)), 2, 0, 0, 0, 0,
		uintptr(unsafe.Pointer(&owned.credential)), uintptr(unsafe.Pointer(&expiry)))
	runtime.KeepAlive(pkg)
	if err := Status("acquire", result); err != nil {
		return nil, err
	}
	owned.credentialOwned = true
	if err := ctx.Err(); err != nil {
		return owned, err //nolint:wrapcheck // Transfer the handle with the original cancellation error.
	}
	return owned, nil
}

//nolint:ireturn // The shared acquisition seam abstracts the native session for offline callers and tests.
func acquire(ctx context.Context) (session, error) { return Acquire(ctx) }

// Closed reports whether neither native handle remains owned.
func (s *Session) Closed() bool { return !s.contextOwned && !s.credentialOwned }

// NativeFailure extracts the SSPI stage and status from an error chain.
func NativeFailure(err error) (string, uint32, bool) {
	var failure *nativeError
	if !errors.As(err, &failure) {
		return "", 0, false
	}
	return failure.stage, failure.status, true
}

// Principal returns the identity associated with the acquired credential.
func (s *Session) Principal() (_ string, err error) {
	if !s.credentialOwned {
		return "", errors.New("SSPI credentials are closed")
	}
	var name *uint16
	//nolint:gosec // SSPI fills the pointer slot; FreeContextBuffer owns the returned allocation.
	defer func() { err = errors.Join(err, releaseNative(unsafe.Pointer(name))) }()
	//nolint:gosec // QueryCredentialsAttributesW reads the native handle and writes the pointer slot.
	result, _, _ := queryCredentials.Call(uintptr(unsafe.Pointer(&s.credential)), 1, uintptr(unsafe.Pointer(&name)))
	if err := Status("credential_identity", result); err != nil {
		return "", err
	}
	return NativeString(name)
}

// Expiry returns the native context expiry when SSPI supplied one.
func (s *Session) Expiry() (time.Time, error) {
	if s.expires.IsZero() {
		return time.Time{}, errors.New("SSPI context expiry is invalid")
	}
	return s.expires, nil
}
