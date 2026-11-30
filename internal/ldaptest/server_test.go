package ldaptest

import (
	"errors"
	"io"
	"net"
	"testing"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"
)

func TestServerCleanupDrainsOpenConnections(t *testing.T) {
	var server *Server
	var peer net.Conn
	t.Run("open connection", func(t *testing.T) {
		server = Start(nil, t, "127.0.0.1", func(*ber.Packet) []byte {
			t.Error("idle peer unexpectedly produced an LDAP request")
			return nil
		})
		var err error
		peer, err = net.DialTimeout("tcp4", server.Address, time.Second)
		if err != nil {
			t.Fatal(err)
		}
		deadline := time.Now().Add(time.Second)
		for server.Active.Load() != 1 && time.Now().Before(deadline) {
			time.Sleep(time.Millisecond)
		}
		if server.Active.Load() != 1 {
			t.Fatal("fixture did not accept the peer")
		}
	})
	if server == nil || peer == nil {
		t.Fatal("fixture was not initialized")
	}
	defer func() {
		if err := peer.Close(); err != nil {
			t.Error(err)
		}
	}()
	if server.Active.Load() != 0 || server.Closed.Load() != 1 {
		t.Fatalf("fixture cleanup did not drain: active=%d closed=%d", server.Active.Load(), server.Closed.Load())
	}
	if err := peer.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := peer.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatalf("peer did not observe fixture shutdown: %v", err)
	}
}
