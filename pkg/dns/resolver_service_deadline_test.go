package dns

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"math"
	"net"
	"net/netip"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/pkg/listeners"
	"github.com/otuschhoff/adbind/pkg/netutil"
)

func TestResolverServiceDropsExpiredReply(t *testing.T) {
	for _, transport := range []string{"udp", "tcp"} {
		t.Run(transport, func(t *testing.T) {
			const freshReply = "fresh answer"
			expired := make(chan error, 1)
			var calls atomic.Int32
			handler := func(ctx context.Context, packet []byte) ([]byte, error) {
				calls.Add(1)
				switch string(packet) {
				case "slow query":
					<-ctx.Done()
					expired <- ctx.Err()
					return []byte("late answer"), nil
				case "fresh query":
					return []byte(freshReply), nil
				default:
					return nil, errors.New("unexpected query")
				}
			}
			work := netutil.NewWork(netutil.Limits{
				RequestTimeout: 100 * time.Millisecond,
				IOTimeout:      5 * time.Second,
				MaxWorkers:     1,
			})
			service := &ResolverService{work: work, query: handler}
			address := bindDNSDeadlineFixture(t, service, transport)
			t.Cleanup(func() {
				if err := service.Close(); err != nil {
					t.Error(err)
				}
			})
			client := dialDNSDeadlineFixture(t, transport, address)
			writeDNSDeadlineQuery(t, client, transport, "slow query")
			select {
			case err := <-expired:
				if !errors.Is(err, context.DeadlineExceeded) {
					t.Fatalf("request ended with %v, want deadline", err)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("query did not observe its deadline")
			}
			if transport == "udp" {
				waitDNSDeadlineWorker(t, work)
				checkNoDNSDatagram(t, client)
			}
			writeDNSDeadlineQuery(t, client, transport, "fresh query")
			if got := readDNSDeadlineReply(t, client, transport); got != freshReply {
				t.Fatalf("first reply = %q, want %q (no reply to expired query)", got, freshReply)
			}
			if err := service.Close(); err != nil {
				t.Fatal(err)
			}
			if got := calls.Load(); got != 2 {
				t.Fatalf("handler called %d times, want 2", got)
			}
			if got := work.Admission(); got.Connections != 0 || got.Workers != 0 || got.ReservedBytes != 0 {
				t.Fatalf("proxy retained work after drain: %+v", got)
			}
		})
	}
}

func TestResolverServiceQueryPacketCancellation(t *testing.T) {
	for _, name := range []string{"before-handler", "late-success", "handler-error"} {
		t.Run(name, func(t *testing.T) {
			work := netutil.NewWork(netutil.Limits{})
			t.Cleanup(work.Stop)
			wantErr := context.Canceled
			if name == "before-handler" {
				work.Stop()
			}
			handlerErr := errors.New("resolver failed")
			if name == "handler-error" {
				wantErr = handlerErr
			}
			service := &ResolverService{work: work, query: func(ctx context.Context, _ []byte) ([]byte, error) {
				if name == "before-handler" {
					t.Fatal("canceled request reached the handler")
				}
				work.Stop()
				if !errors.Is(ctx.Err(), context.Canceled) {
					t.Fatalf("handler did not observe retirement: %v", ctx.Err())
				}
				if name == "handler-error" {
					return []byte("discarded answer"), handlerErr
				}
				return []byte("late answer"), nil
			}}
			if packet, err := service.queryPacket([]byte("query")); packet != nil || !errors.Is(err, wantErr) {
				t.Fatalf("got %q, %v; want no packet and %v", packet, err, wantErr)
			}
		})
	}
}

func bindDNSDeadlineFixture(t *testing.T, service *ResolverService, transport string) string {
	t.Helper()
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
		Service: "dns", Transport: transport, Address: netip.MustParseAddrPort(address.String()), Enabled: true,
	}
	service.failed = make(chan error, 1)
	service.wg.Add(1)
	go serve()
	return address.String()
}

func dialDNSDeadlineFixture(t *testing.T, transport, address string) net.Conn {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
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
	if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	return conn
}

func writeDNSDeadlineQuery(t *testing.T, conn net.Conn, transport, query string) {
	t.Helper()
	packet := []byte(query)
	if transport == "tcp" {
		n := len(packet)
		if n > math.MaxUint16 {
			t.Errorf("query too large for DNS TCP framing: %d bytes", n)
			return
		}
		packet = append(binary.BigEndian.AppendUint16(nil, uint16(n)), packet...)
	}
	if n, err := conn.Write(packet); err != nil || n != len(packet) {
		t.Fatalf("write %s query: %d bytes: %v", transport, n, err)
	}
}

func readDNSDeadlineReply(t *testing.T, conn net.Conn, transport string) string {
	t.Helper()
	if transport == "tcp" {
		var length [2]byte
		if _, err := io.ReadFull(conn, length[:]); err != nil {
			t.Fatal(err)
		}
		packet := make([]byte, binary.BigEndian.Uint16(length[:]))
		if _, err := io.ReadFull(conn, packet); err != nil {
			t.Fatal(err)
		}
		return string(packet)
	}
	var packet [512]byte
	n, err := conn.Read(packet[:])
	if err != nil {
		t.Fatal(err)
	}
	return string(packet[:n])
}

func waitDNSDeadlineWorker(t *testing.T, work *netutil.Work) {
	t.Helper()
	ticker := time.NewTicker(time.Millisecond)
	defer ticker.Stop()
	deadline := time.NewTimer(5 * time.Second)
	defer deadline.Stop()
	for work.Admission().Workers != 0 {
		select {
		case <-ticker.C:
		case <-deadline.C:
			t.Fatal("expired UDP query retained a worker")
		}
	}
}

func checkNoDNSDatagram(t *testing.T, conn net.Conn) {
	t.Helper()
	if err := conn.SetReadDeadline(time.Now().Add(25 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	var packet [512]byte
	if n, err := conn.Read(packet[:]); n != 0 || !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("expired query: got %q, %v; want no UDP reply", packet[:n], err)
	}
	if err := conn.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
}
