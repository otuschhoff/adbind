// Package sspi bridges shared native primitives for the legacy machine gate.
package sspi

import (
	"context"

	core "github.com/otuschhoff/adbind/ad/internal/sspi"
)

type (
	Session    = core.Session
	Attributes = core.Attributes
)

func Acquire(ctx context.Context) (*Session, error)  { return core.Acquire(ctx) }
func NativeString(pointer *uint16) (string, error)   { return core.NativeString(pointer) }
func Status(stage string, status uintptr) error      { return core.Status(stage, status) }
func NativeFailure(err error) (string, uint32, bool) { return core.NativeFailure(err) }
