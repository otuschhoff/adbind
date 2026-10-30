package ldaptransport

import (
	"context"
	"errors"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

type pipeDialer struct{ conn net.Conn }

func (d pipeDialer) DialContext(context.Context, string, string) (net.Conn, error) {
	return d.conn, nil
}

type closeCounter struct {
	net.Conn
	count *atomic.Int32
}

func (c *closeCounter) Close() error {
	c.count.Add(1)
	return c.Conn.Close()
}

func TestCanceledSetupClosesOwnedWrapperWithoutApplicationLDAP(t *testing.T) {
	trust, err := NewTrust(Policy{})
	if err != nil {
		t.Fatal(err)
	}
	config, err := trust.TLSConfig("dc.example.test")
	if err != nil {
		t.Fatal(err)
	}
	for _, scheme := range []string{"ldap", "ldaps"} {
		t.Run(scheme, func(t *testing.T) {
			client, peer := net.Pipe()
			t.Cleanup(func() { _ = client.Close(); _ = peer.Close() })
			entered, drained := make(chan struct{}), make(chan struct{})
			go func() {
				defer close(drained)
				var first [1]byte
				if _, err := peer.Read(first[:]); err == nil {
					close(entered)
					_, _ = io.Copy(io.Discard, peer)
				}
			}()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			var closes atomic.Int32
			result := make(chan error, 1)
			go func() {
				conn, _, err := Dial(ctx, scheme+"://dc.example.test", config, pipeDialer{client}, func(conn net.Conn) net.Conn {
					return &closeCounter{Conn: conn, count: &closes}
				})
				if conn != nil {
					_ = conn.Close()
					result <- errors.New("unfinished TLS setup exposed an LDAP connection")
					return
				}
				result <- err
			}()
			select {
			case <-entered:
			case <-time.After(3 * time.Second):
				t.Fatal("setup did not enter handshake")
			}
			cancel()
			select {
			case err := <-result:
				// HandshakeContext can close the transport before owner cleanup.
				if !errors.Is(err, context.Canceled) || errors.Is(err, ErrProtection) || closes.Load() < 1 || closes.Load() > 2 {
					t.Fatalf("canceled handshake/ownership: %v closes=%d", err, closes.Load())
				}
			case <-time.After(3 * time.Second):
				t.Fatal("canceled TLS setup did not return")
			}
			select {
			case <-drained:
			case <-time.After(3 * time.Second):
				t.Fatal("canceled TLS peer did not drain")
			}
		})
	}
}
