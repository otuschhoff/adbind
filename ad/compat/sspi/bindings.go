// Package sspi bridges shared protection primitives for the legacy machine gate.
package sspi

import (
	"crypto/tls"

	core "github.com/otuschhoff/adbind/ad/internal/sspi"
)

// ChannelBindings derives channel binding data from the TLS peer state.
func ChannelBindings(state *tls.ConnectionState, host string) ([]byte, error) {
	return core.ChannelBindings(state, host) //nolint:wrapcheck // Preserve the original channel binding error.
}

// ValidateCFXToken checks CFX framing for the specified sender role.
func ValidateCFXToken(token []byte, acceptor bool) error {
	return core.ValidateCFXToken(token, acceptor) //nolint:wrapcheck // Preserve the original token validation error.
}
