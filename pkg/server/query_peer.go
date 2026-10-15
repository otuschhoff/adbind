//go:build !windows

package server

import "context"

type QueryPeer struct {
	PID int32
	UID uint32
	GID uint32
}

type queryPeerKey struct{}

// QueryPeerFromContext returns kernel credentials, never packet PID/UID fields.
func QueryPeerFromContext(ctx context.Context) (QueryPeer, bool) {
	peer, ok := ctx.Value(queryPeerKey{}).(QueryPeer)
	return peer, ok
}
