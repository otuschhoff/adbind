package sspimachine

import (
	"crypto/tls"
	"fmt"

	core "github.com/otuschhoff/adbind/ad/compat/sspi"
)

// RFC 5929 tls-server-end-point, encoded as SEC_CHANNEL_BINDINGS.
func channelBindings(state *tls.ConnectionState, host string) ([]byte, error) {
	bindings, err := core.ChannelBindings(state, host)
	if err != nil {
		return bindings, fmt.Errorf("encode SSPI TLS channel bindings: %w", err)
	}
	return bindings, nil
}
