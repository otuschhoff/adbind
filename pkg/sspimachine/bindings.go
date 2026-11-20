package sspimachine

import (
	"crypto/tls"

	core "github.com/otuschhoff/adbind/ad/compat/sspi"
)

// RFC 5929 tls-server-end-point, encoded as SEC_CHANNEL_BINDINGS.
func channelBindings(state *tls.ConnectionState, host string) ([]byte, error) {
	return core.ChannelBindings(state, host)
}
