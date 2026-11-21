package conn

import (
	"context"
	"net"
)

// Peer is detached transport metadata captured before a connection is closed.
type Peer struct {
	Address, Transport string
}

// CapturePeer wraps a dialer to record its transport and the connection's remote address in peer.
func CapturePeer(dial func(context.Context, string, string) (net.Conn, error), peer *Peer) func(context.Context, string, string) (net.Conn, error) {
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		peer.Transport, peer.Address = network, ""
		connection, err := dial(ctx, network, address)
		if connection != nil && connection.RemoteAddr() != nil {
			peer.Address = connection.RemoteAddr().String()
		}
		return connection, err
	}
}
