package netlogon_test

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"

	"github.com/otuschhoff/adbind/ad/discovery/netlogon"
)

type replyConn struct {
	net.Conn
	reply         []byte
	request       []byte
	deadline      time.Time
	writes, reads int
	closes        atomic.Int32
}

func (conn *replyConn) SetDeadline(deadline time.Time) error {
	conn.deadline = deadline
	return nil
}

func (conn *replyConn) Write(data []byte) (int, error) {
	conn.writes++
	conn.request = bytes.Clone(data)
	return len(data), nil
}

func (conn *replyConn) Read(data []byte) (int, error) {
	conn.reads++
	request, err := ber.DecodePacketErr(conn.request)
	if err != nil {
		return 0, err
	}
	reader := bytes.NewReader(conn.reply)
	var wire []byte
	for reader.Len() > 0 {
		reply, err := ber.ReadPacket(reader)
		if err != nil {
			return 0, err
		}
		message := ber.NewSequence("")
		message.AppendChild(request.Children[0])
		message.AppendChild(reply.Children[1])
		wire = append(wire, message.Bytes()...)
	}
	return copy(data, wire), nil
}
func (conn *replyConn) Close() error { conn.closes.Add(1); return nil }

func TestPingContextOptionsAreIndependent(t *testing.T) {
	wire, err := hex.DecodeString("306b020101646604003062306004084e65746c6f676f6e31540452" +
		"17000000fd03000000112233445566778899aabbccddeeff" +
		"076578616d706c6507696e76616c696400c01803646331c018" +
		"074558414d504c450003444331000006536974652d4100c040" +
		"05000000ffffffff300c02010165070a010004000400")
	if err != nil {
		t.Fatal(err)
	}
	var workers sync.WaitGroup
	for _, site := range []string{"Site-A", "Site-B"} {
		workers.Go(func() {
			conn := &replyConn{reply: bytes.ReplaceAll(wire, []byte("Site-A"), []byte(site))}
			lookups, dials := 0, 0
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			deadline, _ := ctx.Deadline()
			response, err := netlogon.PingContext(ctx, "dc.example.invalid", netlogon.Options{
				ClientAddress: "::ffff:127.0.0.1",
				LookupHost: func(ctx context.Context, name string) ([]string, error) {
					lookups++
					actual, ok := ctx.Deadline()
					if !ok || !actual.Equal(deadline) || name != "dc.example.invalid" {
						return nil, errors.New("resolver lost context or target")
					}
					return []string{"::ffff:127.0.0.1"}, nil
				},
				DialContext: func(ctx context.Context, address string, local netip.Addr) (net.Conn, error) {
					dials++
					actual, ok := ctx.Deadline()
					if !ok || !actual.Equal(deadline) || address != "127.0.0.1:389" || local.String() != "127.0.0.1" {
						return nil, errors.New("dialer lost context, target or source")
					}
					return conn, nil
				},
			})
			if err != nil || response == nil || response.ClientSite != site || lookups != 1 || dials != 1 ||
				conn.reads != 1 || conn.writes != 1 || conn.closes.Load() != 1 || !conn.deadline.Equal(deadline) {
				t.Errorf("options/state leak or changed bounds: response=%+v lookups=%d dials=%d conn=%+v err=%v",
					response, lookups, dials, conn, err)
			}
		})
	}
	workers.Wait()
}

func TestPingContextDefaultsAndErrors(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if response, err := netlogon.PingContext(ctx, "dc.example.invalid", netlogon.Options{}); response != nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("zero options lost cancellation: response=%+v err=%v", response, err)
	}
	for _, target := range []string{"", "dc.invalid:389", "0.0.0.0"} {
		if response, err := netlogon.PingContext(context.Background(), target, netlogon.Options{}); response != nil || err == nil {
			t.Fatalf("zero options accepted invalid target: %q %+v %v", target, response, err)
		}
	}
	sentinel := io.ErrClosedPipe
	response, err := netlogon.PingContext(context.Background(), "127.0.0.1", netlogon.Options{
		DialContext: func(ctx context.Context, address string, local netip.Addr) (net.Conn, error) {
			deadline, ok := ctx.Deadline()
			if !ok || time.Until(deadline) > 5*time.Second || address != "127.0.0.1:389" || local.IsValid() {
				t.Error("default operation bound or source changed")
			}
			return nil, sentinel
		},
	})
	if response != nil || !errors.Is(err, sentinel) {
		t.Fatalf("public API lost transport cause: %+v %v", response, err)
	}
	var nilCtx context.Context
	if response, err := netlogon.PingContext(nilCtx, "127.0.0.1", netlogon.Options{}); response != nil || err == nil {
		t.Fatalf("nil context accepted: %+v %v", response, err)
	}
	if response, err := netlogon.PingContext(context.Background(), "127.0.0.1", netlogon.Options{
		DialContext: func(context.Context, string, netip.Addr) (net.Conn, error) { return nil, nil },
	}); response != nil || err == nil {
		t.Fatalf("nil dialed net.Conn accepted: %+v %v", response, err)
	}
	if response, err := netlogon.PingContext(context.Background(), "127.0.0.1", netlogon.Options{
		DialContext: func(context.Context, string, netip.Addr) (net.Conn, error) { return &badReadConn{n: -1}, nil },
	}); response != nil || !errors.Is(err, netlogon.ErrCLDAPProtocol) {
		t.Fatalf("negative Read accepted: %+v %v", response, err)
	}
}

type badReadConn struct {
	net.Conn
	n int
}

func (c *badReadConn) SetDeadline(time.Time) error { return nil }
func (c *badReadConn) Write(p []byte) (int, error) { return len(p), nil }
func (c *badReadConn) Read([]byte) (int, error)    { return c.n, nil }
func (c *badReadConn) Close() error                { return nil }
