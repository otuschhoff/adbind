//go:build !windows

package dcerpc

import (
	"context"
	"errors"
)

type sspiContext struct{}

func newSSPIContext() (*sspiContext, error) {
	return nil, errors.New("Windows SSPI is only supported on Windows")
}

func (*sspiContext) init(_ context.Context, _ AuthType, _ AuthLevel, _ string, _ []byte) ([]byte, bool, error) {
	return nil, false, errors.New("Windows SSPI is only supported on Windows")
}

func (*sspiContext) micSize() int  { return 0 }
func (*sspiContext) wrapSize() int { return 0 }

func (*sspiContext) getMIC(_ *Packet, _ bool) ([]byte, error) {
	return nil, errors.New("Windows SSPI is only supported on Windows")
}

func (*sspiContext) verifyMIC(_ *Packet, _ bool, _ []byte) error {
	return errors.New("Windows SSPI is only supported on Windows")
}

func (*sspiContext) wrap(_ *Packet, _ bool) ([]byte, error) {
	return nil, errors.New("Windows SSPI is only supported on Windows")
}

func (*sspiContext) unwrap(_ *Packet, _ bool, _ []byte) error {
	return errors.New("Windows SSPI is only supported on Windows")
}

func (*sspiContext) close() {}
