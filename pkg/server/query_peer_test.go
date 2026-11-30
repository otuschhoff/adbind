//go:build linux

package server

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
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
	return &protocol.WinbinddResponse{Result: protocol.WinbindResultOK}, nil
}

func TestQueryPeerSurvivesLegacyCodecRequestContext(t *testing.T) {
	handler := &queryPeerHandler{observed: make(chan QueryPeer, 1)}
	codec, err := NewServerWithLimits(nil, "", handler, netutil.Limits{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := codec.Stop(); err != nil {
			t.Error(err)
		}
	})
	endpoints := queryFixture(t, 1, func(context.Context, net.Conn) error { return nil })
	endpoints[0].Adapter = codec.QueryAdapter()
	set := runQueryFixture(t, endpoints, netutil.Limits{})
	conn := queryDial(t, endpoints[0].Path)
	const packetSize = 2136
	packet := make([]byte, packetSize)
	binary.LittleEndian.PutUint32(packet, packetSize)
	// A zero packet PID is deliberately not the actual client's process ID.
	if _, err := conn.Write(packet); err != nil {
		t.Fatal(err)
	}
	select {
	case peer := <-handler.observed:
		if !isCurrentQueryPeer(peer) {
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
