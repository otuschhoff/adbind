//go:build !linux

package automount

import (
	"context"
	"errors"
)

func verifyCredentials(context.Context, string) error {
	return errors.New("CIFS credential metadata verification requires Linux")
}
