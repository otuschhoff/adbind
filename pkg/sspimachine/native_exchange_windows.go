package sspimachine

import (
	"context"
	"errors"
	"fmt"
	"unicode/utf16"
	"unsafe"

	"github.com/otuschhoff/adbind/ad/kerberos"
)

type nativeSession struct{ owned *kerberos.SSPIExchange }

func acquireNativeSession(ctx context.Context) (*nativeSession, error) {
	owned, err := kerberos.OpenSSPIExchange(ctx)
	if err != nil {
		if owned != nil {
			err = errors.Join(err, owned.Close())
		}
		return nil, fmt.Errorf("acquire native SSPI session: %w", err)
	}
	return &nativeSession{owned: owned}, nil
}

func nativeString(pointer *uint16) (string, error) {
	if pointer == nil {
		return "", errors.New("decode native SSPI string: SSPI native identity is absent")
	}
	const (
		nativeStringMaxUnits   = 4096
		nativeStringStackUnits = 256
	)
	var stack [nativeStringStackUnits]uint16
	units := stack[:0]
	for offset := range nativeStringMaxUnits {
		// #nosec G103 -- The domain API owns this buffer until its caller releases it.
		unit := *(*uint16)(unsafe.Add(unsafe.Pointer(pointer), uintptr(offset)*unsafe.Sizeof(*pointer)))
		if unit == 0 {
			return string(utf16.Decode(units)), nil
		}
		units = append(units, unit)
	}
	return "", errors.New("decode native SSPI string: SSPI native identity exceeds its bound")
}

type nativeDomainError struct {
	stage  string
	status uint32
}

func (e *nativeDomainError) Error() string {
	return fmt.Sprintf("native SSPI operation: SSPI native operation failed: stage=%s status=0x%08x", e.stage, e.status)
}

func nativeStatus(stage string, status uintptr) error {
	if status == 0 {
		return nil
	}
	// #nosec G115 -- The Windows status occupies only the low 32 bits.
	return &nativeDomainError{stage: stage, status: uint32(status & 0xffffffff)}
}

func (s *nativeSession) initialize(ctx context.Context, target string, input, bindings []byte, confidential bool) ([]byte, bool, error) {
	if s == nil || s.owned == nil {
		return nil, false, errors.New("native SSPI session is not open")
	}
	token, more, err := s.owned.Initialize(ctx, target, input, bindings, confidential)
	if err != nil {
		return token, more, fmt.Errorf("initialize native SSPI context: %w", err)
	}
	return token, more, nil
}

func (s *nativeSession) attributes(ctx context.Context) (attributes, error) {
	if s == nil || s.owned == nil {
		return attributes{}, errors.New("native SSPI session is not open")
	}
	value, err := s.owned.Protection(ctx)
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
	if s == nil || s.owned == nil {
		return nil, errors.New("native SSPI session is not open")
	}
	token, err := s.owned.Wrap(body, confidential, sequence)
	if err != nil {
		return token, fmt.Errorf("wrap native SSPI record: %w", err)
	}
	return token, nil
}

func (s *nativeSession) unwrap(body []byte, sequence uint32) ([]byte, bool, error) {
	if s == nil || s.owned == nil {
		return nil, false, errors.New("native SSPI session is not open")
	}
	message, confidential, err := s.owned.Unwrap(body, sequence)
	if err != nil {
		return message, confidential, fmt.Errorf("unwrap native SSPI record: %w", err)
	}
	return message, confidential, nil
}

func (s *nativeSession) close() error {
	if s == nil || s.owned == nil {
		return nil
	}
	if err := s.owned.Close(); err != nil {
		return fmt.Errorf("close native SSPI context: %w", err)
	}
	return nil
}

func (s *nativeSession) closed() bool {
	return s == nil || s.owned == nil || s.owned.Closed()
}

func nativeFailure(err error) (string, uint32, bool) {
	if failure, ok := errors.AsType[*nativeDomainError](err); ok {
		return failure.stage, failure.status, true
	}
	return kerberos.SSPIStatus(err)
}
