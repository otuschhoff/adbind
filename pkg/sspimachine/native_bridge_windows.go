package sspimachine

import (
	"context"
	"errors"
	"fmt"

	core "github.com/otuschhoff/adbind/ad/compat/sspi"
)

type nativeSession struct{ owned *core.Session }

func acquireNativeSession(ctx context.Context) (*nativeSession, error) {
	owned, err := core.Acquire(ctx)
	if err != nil {
		if owned != nil {
			err = errors.Join(err, owned.Close())
		}
		return nil, fmt.Errorf("acquire native SSPI session: %w", err)
	}
	return &nativeSession{owned: owned}, nil
}

func nativeString(pointer *uint16) (string, error) {
	value, err := core.NativeString(pointer)
	if err != nil {
		return value, fmt.Errorf("decode native SSPI string: %w", err)
	}
	return value, nil
}

func nativeStatus(stage string, status uintptr) error {
	if err := core.Status(stage, status); err != nil {
		return fmt.Errorf("native SSPI operation: %w", err)
	}
	return nil
}

func (s *nativeSession) initialize(ctx context.Context, target string, input, bindings []byte, confidential bool) ([]byte, bool, error) {
	token, more, err := s.owned.Initialize(ctx, target, input, bindings, confidential)
	if err != nil {
		return token, more, fmt.Errorf("initialize native SSPI context: %w", err)
	}
	return token, more, nil
}

func (s *nativeSession) attributes(ctx context.Context) (attributes, error) {
	value, err := s.owned.Attributes(ctx)
	if err != nil {
		err = fmt.Errorf("query native SSPI context attributes: %w", err)
	}
	return attributes{
		Package: value.Package, Client: value.Client, Server: value.Server,
		Mutual: value.Mutual, Replay: value.Replay, Sequence: value.Sequence,
		Integrity: value.Integrity, Confidential: value.Confidential, Delegated: value.Delegated,
		Trailer: value.Trailer, Block: value.Block, KeyBits: value.KeyBits, Expires: value.Expires,
	}, err
}

func (s *nativeSession) wrap(body []byte, confidential bool, sequence uint32) ([]byte, error) {
	token, err := s.owned.Wrap(body, confidential, sequence)
	if err != nil {
		return token, fmt.Errorf("wrap native SSPI record: %w", err)
	}
	return token, nil
}

func (s *nativeSession) unwrap(body []byte, sequence uint32) ([]byte, bool, error) {
	message, confidential, err := s.owned.Unwrap(body, sequence)
	if err != nil {
		return message, confidential, fmt.Errorf("unwrap native SSPI record: %w", err)
	}
	return message, confidential, nil
}

func (s *nativeSession) close() error {
	if err := s.owned.Close(); err != nil {
		return fmt.Errorf("close native SSPI context: %w", err)
	}
	return nil
}

func (s *nativeSession) closed() bool                { return s.owned.Closed() }
func nativeFailure(err error) (string, uint32, bool) { return core.NativeFailure(err) }
