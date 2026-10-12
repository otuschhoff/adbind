package sspimachine

import "errors"

func validateCFXToken(token []byte, acceptor bool) error {
	if len(token) < 16 || len(token) > maxToken || token[0] != 5 || token[1] != 4 ||
		token[2]&^byte(7) != 0 || token[3] != 255 || (token[2]&1 != 0) != acceptor {
		return errors.New("SSPI requires bounded RFC 4121 CFX records with the correct peer direction; legacy DES/RC4 tokens are unsupported")
	}
	return nil
}
