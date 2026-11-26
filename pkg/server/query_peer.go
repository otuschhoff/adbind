//go:build !windows

package server

import (
	"context"
	"fmt"
	"io/fs"

	"github.com/otuschhoff/adbind/pkg/queryaccess"
)

// QueryPeer records the process identity supplied by a Unix socket peer credential check.
type QueryPeer struct {
	PID int32
	UID uint32
	GID uint32
}

type queryPeerKey struct{}

// QueryPeerFromContext returns kernel credentials, never packet PID/UID fields.
func QueryPeerFromContext(ctx context.Context) (QueryPeer, bool) {
	if ctx == nil {
		return QueryPeer{}, false
	}
	peer, ok := ctx.Value(queryPeerKey{}).(QueryPeer)
	return peer, ok
}

// AuthorizeQueryPeer never accepts caller identities from request packets.
func AuthorizeQueryPeer(ctx context.Context, policy queryaccess.Policy) error {
	peer, ok := QueryPeerFromContext(ctx)
	if !ok || peer.PID <= 0 {
		return fmt.Errorf("query caller has no verified kernel identity: %w", fs.ErrPermission)
	}
	if err := policy.AuthorizeUID(peer.UID); err != nil {
		return fmt.Errorf("authorize verified query peer: %w", err)
	}
	return nil
}
