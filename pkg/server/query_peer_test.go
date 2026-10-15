//go:build linux

package server

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"os"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/pkg/netutil"
	"github.com/otuschhoff/adbind/pkg/protocol"
)

type queryPeerHandler struct {
	mockHandler
	observed chan QueryPeer
}

func (handler *queryPeerHandler) HandleRequestContext(ctx context.Context, request *protocol.WinbinddRequest) (*protocol.WinbinddResponse, error) {
	peer, ok := QueryPeerFromContext(ctx)
	_, deadline := ctx.Deadline()
	if !ok || !deadline || request.Pid != 0 {
		return nil, errors.New("codec lost kernel peer, request deadline or fixture packet PID")
	}
	handler.observed <- peer
	return &protocol.WinbinddResponse{Result: protocol.WINBINDD_OK}, nil
}

func TestQueryPeerSurvivesLegacyCodecRequestContext(t *testing.T) {
	handler := &queryPeerHandler{observed: make(chan QueryPeer, 1)}
	codec, err := NewServerWithLimits("", handler, netutil.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { codec.Stop() })
	endpoints := queryFixture(t, 1, func(context.Context, net.Conn) error { return nil })
	endpoints[0].Adapter = codec.QueryAdapter()
	set, _ := runQueryFixture(t, endpoints, netutil.Limits{})
	conn := queryDial(t, endpoints[0].Path)
	packet := make([]byte, 2136)
	binary.LittleEndian.PutUint32(packet, uint32(len(packet)))
	// A zero packet PID is deliberately not the actual client's process ID.
	if _, err := conn.Write(packet); err != nil {
		t.Fatal(err)
	}
	select {
	case peer := <-handler.observed:
		if peer.PID != int32(os.Getpid()) || peer.UID != uint32(os.Geteuid()) || peer.GID != uint32(os.Getegid()) {
			t.Fatal("packet identity replaced kernel peer", peer)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("kernel identity/request deadline did not reach the codec handler")
	}
	if err := set.Stop(); err != nil {
		t.Fatal(err)
	}
	if set.Admission().ReservedBytes != 0 {
		t.Fatal("codec working set leaked")
	}
}
