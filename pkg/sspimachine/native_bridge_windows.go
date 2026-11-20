package sspimachine

import (
	"context"
	"errors"

	core "github.com/otuschhoff/adbind/ad/compat/sspi"
)

type nativeSession struct{ owned *core.Session }

func acquireNativeSession(ctx context.Context) (*nativeSession, error) {
	owned, err := core.Acquire(ctx)
	if err != nil {
		if owned != nil {
			err = errors.Join(err, owned.Close())
		}
		return nil, err
	}
	return &nativeSession{owned: owned}, nil
}

func nativeString(pointer *uint16) (string, error)    { return core.NativeString(pointer) }
func nativeStatus(stage string, status uintptr) error { return core.Status(stage, status) }

func (s *nativeSession) initialize(ctx context.Context, target string, input, bindings []byte, confidential bool) ([]byte, bool, error) {
	return s.owned.Initialize(ctx, target, input, bindings, confidential)
}

func (s *nativeSession) attributes(ctx context.Context) (attributes, error) {
	value, err := s.owned.Attributes(ctx)
	return attributes{
		Package: value.Package, Client: value.Client, Server: value.Server,
		Mutual: value.Mutual, Replay: value.Replay, Sequence: value.Sequence,
		Integrity: value.Integrity, Confidential: value.Confidential, Delegated: value.Delegated,
		Trailer: value.Trailer, Block: value.Block, KeyBits: value.KeyBits, Expires: value.Expires,
	}, err
}

func (s *nativeSession) wrap(body []byte, confidential bool, sequence uint32) ([]byte, error) {
	return s.owned.Wrap(body, confidential, sequence)
}

func (s *nativeSession) unwrap(body []byte, sequence uint32) ([]byte, bool, error) {
	return s.owned.Unwrap(body, sequence)
}
func (s *nativeSession) close() error                { return s.owned.Close() }
func (s *nativeSession) closed() bool                { return s.owned.Closed() }
func nativeFailure(err error) (string, uint32, bool) { return core.NativeFailure(err) }
