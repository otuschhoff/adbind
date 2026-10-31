package sspi

import (
	"crypto/tls"

	core "github.com/otuschhoff/adbind/ad/internal/sspi"
)

func ChannelBindings(state *tls.ConnectionState, host string) ([]byte, error) {
	return core.ChannelBindings(state, host)
}

func ValidateCFXToken(token []byte, acceptor bool) error {
	return core.ValidateCFXToken(token, acceptor)
}
