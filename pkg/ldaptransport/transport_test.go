package ldaptransport

import (
	"context"
	"crypto/tls"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/pkg/netutil"
)

type guardedDialer struct{ conn net.Conn }

func (d guardedDialer) DialContext(context.Context, string, string) (net.Conn, error) {
	return d.conn, nil
}

type guardedConn struct {
	net.Conn
	remote *net.TCPAddr
	closed atomic.Bool
}

func (c *guardedConn) RemoteAddr() net.Addr { return c.remote }
func (c *guardedConn) Close() error {
	c.closed.Store(true)
	return c.Conn.Close()
}

func TestLegacyDialGuardsDefaultAndCustomDialers(t *testing.T) {
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	endpoint, ok := listener.Addr().(*net.TCPAddr)
	if !ok {
		t.Fatalf("TCP listener address has type %T", listener.Addr())
	}
	transport := Transport{LoopGuard: new(netutil.LoopGuard)}
	unregister := transport.LoopGuard.Register([]netip.AddrPort{endpoint.AddrPort()})
	defer unregister()
	config := &tls.Config{ServerName: "dc.example.test", MinVersion: tls.VersionTLS12}
	server := "ldaps://" + endpoint.String()
	for _, custom := range []bool{false, true} {
		var dialer Dialer
		var owned *guardedConn
		if custom {
			client, peer := net.Pipe()
			defer func() { _ = peer.Close() }()
			owned = &guardedConn{Conn: client, remote: endpoint}
			dialer = guardedDialer{owned}
		}
		conn, raw, err := transport.Dial(context.Background(), server, config, dialer, nil)
		if conn != nil || raw != nil || err == nil || !strings.Contains(err.Error(), "recurse") {
			t.Fatalf("custom=%v: recursion escaped legacy guard: conn=%v raw=%v err=%v", custom, conn, raw, err)
		}
		if owned != nil && !owned.closed.Load() {
			t.Fatal("post-dial refusal leaked custom transport")
		}
	}
	if err := listener.SetDeadline(time.Now().Add(20 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if conn, err := listener.Accept(); err == nil {
		_ = conn.Close()
		t.Fatal("default dialer connected before checking recursion")
	}
}
