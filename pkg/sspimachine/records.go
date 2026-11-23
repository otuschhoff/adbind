package sspimachine

import (
	"fmt"

	core "github.com/otuschhoff/adbind/ad/compat/sspi"
)

func validateCFXToken(token []byte, acceptor bool) error {
	if err := core.ValidateCFXToken(token, acceptor); err != nil {
		return fmt.Errorf("validate SSPI CFX token: %w", err)
	}
	return nil
}
