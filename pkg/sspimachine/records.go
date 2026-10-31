package sspimachine

import core "github.com/otuschhoff/adbind/ad/compat/sspi"

func validateCFXToken(token []byte, acceptor bool) error {
	return core.ValidateCFXToken(token, acceptor)
}
