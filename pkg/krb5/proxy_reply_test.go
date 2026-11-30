package krb5

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/pkg/listeners"
	"github.com/otuschhoff/adbind/pkg/netutil"
)

func TestProxyDropsExpiredSuccess(t *testing.T) {
	for _, transport := range []string{"udp", "tcp"} {
		t.Run(transport, func(t *testing.T) {
			const (
				stall = "slow request"
				fresh = "fresh request"
				reply = "fresh reply"
			)
			expired := make(chan error, 1)
			var calls atomic.Int32
			forward := func(ctx context.Context, payload []byte, network string) ([]byte, string, string, error) {
				calls.Add(1)
				if network != transport {
					return nil, "", "", errors.New("wrong forwarding transport")
				}
				switch string(payload) {
				case stall:
					<-ctx.Done()
					expired <- ctx.Err()
					return []byte("late reply"), "", "", nil
				case fresh:
					return []byte(reply), "", "", nil
				default:
					return nil, "", "", errors.New("unexpected request")
				}
			}
			service, address := startProxyReplyTest(t, transport, forward)
			client := dialProxyReplyTest(t, transport, address)
			sendProxyReplyRequest(t, client, transport, stall)
			select {
			case err := <-expired:
				if !errors.Is(err, context.DeadlineExceeded) {
					t.Fatalf("forwarder stopped with %v, want request deadline", err)
				}
			case <-time.After(3 * time.Second):
				t.Fatal("request did not reach its forwarder deadline")
			}

			if transport == "tcp" {
				if got, err := readTCPFrame(bufio.NewReader(client)); !errors.Is(err, io.EOF) {
					t.Fatalf("expired TCP request: got %q, %v; want EOF with no reply", got, err)
				}
				client = dialProxyReplyTest(t, transport, address)
			} else {
				waitProxyReplyWorker(t, service.work)
				checkNoProxyDatagram(t, client)
			}

			sendProxyReplyRequest(t, client, transport, fresh)
			read := readProxyDatagram
			if transport == "tcp" {
				read = func(r io.Reader) ([]byte, error) { return readTCPFrame(bufio.NewReader(r)) }
			}
			if got, err := read(client); err != nil || string(got) != reply {
				t.Fatalf("request after expiry: got %q, %v; want %q", got, err, reply)
			}
			if err := service.Close(); err != nil {
				t.Fatal(err)
			}
			if got := calls.Load(); got != 2 {
				t.Fatalf("forwarder called %d times, want 2", got)
			}
			if connections, workers, reserved := service.work.Snapshot(); connections != 0 || workers != 0 || reserved != 0 {
				t.Fatalf("drained service retained connections=%d workers=%d bytes=%d", connections, workers, reserved)
			}
		})
	}
}

func TestProxyForwardRequestCancellation(t *testing.T) {
	for _, name := range []string{"before-forwarding", "late-success", "forward-error"} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			wantErr := context.Canceled
			if name == "before-forwarding" {
				cancel()
			}
			upstreamErr := errors.New("upstream read failed")
			if name == "forward-error" {
				wantErr = upstreamErr
			}
			service := &ProxyService{forward: func(context.Context, []byte, string) ([]byte, string, string, error) {
				if name == "before-forwarding" {
					t.Fatal("canceled request reached the forwarder")
				}
				cancel()
				if name == "forward-error" {
					return nil, "EXAMPLE.TEST", "AS-REQ", upstreamErr
				}
				return []byte("late reply"), "EXAMPLE.TEST", "AS-REQ", nil
			}}
			reply, realm, kind, err := service.forwardRequest(ctx, []byte("request"), "udp")
			if reply != nil || !errors.Is(err, wantErr) {
				t.Fatalf("got %q, %v; want no reply and %v", reply, err, wantErr)
			}
			if name == "before-forwarding" {
				if realm != "" || kind != "" {
					t.Fatalf("undispatched request acquired metadata: %q, %q", realm, kind)
				}
				return
			}
			if realm != "EXAMPLE.TEST" || kind != "AS-REQ" {
				t.Fatalf("lost forwarder metadata: %q, %q", realm, kind)
			}
		})
	}
}

// Exercise the shared serving loops with an owned socket, without a port handoff.
func startProxyReplyTest(
	t *testing.T,
	transport string,
	forward func(context.Context, []byte, string) ([]byte, string, string, error),
) (*ProxyService, string) {
	t.Helper()
	service := &ProxyService{
		logger:  nil,
		work:    netutil.NewWork(netutil.Limits{RequestTimeout: 100 * time.Millisecond, IOTimeout: 3 * time.Second}),
		forward: forward,
		failed:  make(chan error, 1),
	}
	var address net.Addr
	var serve func()
	if transport == "tcp" {
		listener, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		service.tcpLn = listener
		address, serve = listener.Addr(), service.serveTCP
	} else {
		conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		service.udpConn = conn
		address, serve = conn.LocalAddr(), service.serveUDP
	}
	service.endpoint = &listeners.Endpoint{
		Service: "kerberos", Transport: transport, Address: netip.MustParseAddrPort(address.String()), Enabled: true,
	}
	t.Cleanup(func() {
		if err := service.Close(); err != nil {
			t.Error(err)
		}
	})
	service.wg.Add(1)
	go serve()
	return service, address.String()
}

func checkNoProxyDatagram(t *testing.T, client net.Conn) {
	t.Helper()
	if err := client.SetReadDeadline(time.Now().Add(50 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if got, err := readProxyDatagram(client); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("expired UDP request: got %q, %v; want read timeout with no reply", got, err)
	}
	if err := client.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
}

func waitProxyReplyWorker(t *testing.T, work *netutil.Work) {
	t.Helper()
	ticker := time.NewTicker(time.Millisecond)
	defer ticker.Stop()
	timer := time.NewTimer(3 * time.Second)
	defer timer.Stop()
	for {
		if _, workers, _ := work.Snapshot(); workers == 0 {
			return
		}
		select {
		case <-ticker.C:
		case <-timer.C:
			t.Fatal("expired UDP request still owns a worker")
		}
	}
}

func dialProxyReplyTest(t *testing.T, transport, address string) net.Conn {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	conn, err := (&net.Dialer{}).DialContext(ctx, transport, address)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := conn.Close(); err != nil {
			t.Error(err)
		}
	})
	if err := conn.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	return conn
}

func sendProxyReplyRequest(t *testing.T, conn net.Conn, transport, payload string) {
	t.Helper()
	if transport == "tcp" {
		if err := writeTCPFrame(conn, []byte(payload)); err != nil {
			t.Fatal(err)
		}
		return
	}
	if n, err := io.WriteString(conn, payload); err != nil || n != len(payload) {
		t.Fatalf("send UDP request: wrote %d bytes: %v", n, err)
	}
}

func readProxyDatagram(reader io.Reader) ([]byte, error) {
	buf := make([]byte, 65535)
	n, err := reader.Read(buf)
	if err != nil {
		return nil, fmt.Errorf("read proxy datagram: %w", err)
	}
	return buf[:n], nil
}
