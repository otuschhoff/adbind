package wins

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func udpSource(t *testing.T, respond func([]byte) []byte) (netip.AddrPort, *atomic.Int32) {
	t.Helper()
	socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	calls := new(atomic.Int32)
	done := make(chan struct{})
	go func() {
		defer close(done)
		var packet [MaxPacket + 1]byte
		for {
			count, peer, err := socket.ReadFrom(packet[:])
			if err != nil {
				if !errors.Is(err, net.ErrClosed) {
					t.Error(err)
				}
				return
			}
			calls.Add(1)
			reply := respond(packet[:count])
			if reply != nil {
				if _, err := socket.WriteTo(reply, peer); err != nil && !errors.Is(err, net.ErrClosed) {
					t.Error(err)
				}
			}
		}
	}()
	t.Cleanup(func() {
		if closeErr := socket.Close(); closeErr != nil {
			t.Error(closeErr)
		}
		<-done
	})
	address, ok := socket.LocalAddr().(*net.UDPAddr)
	if !ok {
		t.Fatalf("expected UDP fixture address, got %T", socket.LocalAddr())
	}
	return address.AddrPort(), calls
}

func TestWINSRealUnicastForwardAndRestrictedDirectNodeStatus(t *testing.T) {
	server, calls := udpSource(t, func(packet []byte) []byte {
		var parser dnsmessage.Parser
		_, err := parser.Start(packet)
		if err != nil {
			t.Error(err)
			return nil
		}
		query, err := parser.Question()
		if err != nil {
			t.Error(err)
			return nil
		}
		data := addressData("192.0.2.8", "0.0.0.0", "192.0.2.7", "192.0.2.8")
		if query.Type == typeNBSTAT {
			data = nodeData(2)
		}
		return answer(t, packet, data, 0, true)
	})
	config := Config{Server: server, AllowedReverseNetworks: []netip.Prefix{netip.MustParsePrefix("192.0.2.7/32")}}
	client, err := New(config)
	if err != nil {
		t.Fatal(err)
	}
	config.AllowedReverseNetworks[0] = netip.MustParsePrefix("198.51.100.0/24")
	result, err := client.LookupName(t.Context(), "Server")
	if err != nil || len(result) != 2 || result[0].String() != "192.0.2.8" || result[1].String() != "192.0.2.7" || calls.Load() != 1 {
		t.Fatal(result, err, calls.Load())
	}
	// Only the test routes the permitted target to an ephemeral local peer.
	// Production must dial the requested numeric target at UDP/137, not WINS.
	client.dial = func(ctx context.Context, network, target string) (net.Conn, error) {
		if network != "udp4" || target != "192.0.2.7:137" {
			t.Error("reverse target escaped policy or contacted WINS", network, target)
			return nil, ErrDenied
		}
		return new(net.Dialer).DialContext(ctx, network, server.String())
	}
	names, err := client.LookupAddress(t.Context(), netip.MustParseAddr("192.0.2.7"))
	if err != nil || len(names) != 2 || names[0] != "MiXeD" || calls.Load() != 2 {
		t.Fatal("direct reverse/source detachment failed", names, err, calls.Load())
	}
	for _, raw := range []string{"192.0.2.8", "198.51.100.1", "127.0.0.1", "224.0.0.1", "255.255.255.255", "0.0.0.0", "::1", "::ffff:192.0.2.7"} {
		if _, err := client.LookupAddress(t.Context(), netip.MustParseAddr(raw)); err == nil {
			t.Fatal("unpermitted target caused successful network lookup", raw)
		}
	}
	if calls.Load() != 2 {
		t.Fatal("target denial performed network traffic", calls.Load())
	}
}

func TestWINSProviderNegativeMalformedTimeoutAndCancellation(t *testing.T) {
	for _, mode := range []string{"negative", "denied", "failure", "malformed", "oversized", "deadline", "cancel"} {
		t.Run(mode, func(t *testing.T) {
			received := make(chan struct{}, 1)
			server, calls := udpSource(t, func(packet []byte) []byte {
				select {
				case received <- struct{}{}:
				default:
				}
				code := dnsmessage.RCodeSuccess
				switch mode {
				case "negative":
					code = dnsmessage.RCodeNameError
				case "denied":
					code = dnsmessage.RCodeRefused
				case "failure":
					code = dnsmessage.RCodeServerFailure
				case "malformed":
					return []byte{0}
				case "oversized":
					return make([]byte, MaxPacket+1)
				case "deadline", "cancel":
					return nil
				}
				return answer(t, packet, addressData("192.0.2.7"), code, false)
			})
			client, err := New(Config{Server: server, AllowedReverseNetworks: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}})
			if err != nil {
				t.Fatal(err)
			}
			timeout := time.Second
			if mode == "deadline" {
				timeout = 50 * time.Millisecond
			}
			ctx, cancel := context.WithTimeout(t.Context(), timeout)
			defer cancel()
			if mode == "cancel" {
				go func() {
					select {
					case <-received:
						cancel()
					case <-ctx.Done():
					}
				}()
			}
			result, err := client.LookupName(ctx, "Server")
			want := map[string]error{
				"negative": ErrNotFound, "denied": ErrDenied, "failure": ErrUnavailable, "malformed": ErrMalformed,
				"oversized": ErrTooLarge, "deadline": context.DeadlineExceeded, "cancel": context.Canceled,
			}[mode]
			if result != nil || !errors.Is(err, want) || calls.Load() != 1 {
				t.Fatal("failure became success, absence or fallback traffic", result, err, want, calls.Load())
			}
		})
	}
}

func TestWINSConfigBoundsAndPreNetworkRefusals(t *testing.T) {
	for _, server := range []string{"", "wins.example.test:137", "192.0.2.1", "0.0.0.0:137", "224.0.0.1:137", "255.255.255.255:137", "[::1]:137", "192.0.2.1:0"} {
		if _, err := ParseConfig(server, []string{"192.0.2.0/24"}); err == nil {
			t.Fatal("invalid source", server)
		}
	}
	for _, networks := range [][]string{nil, {"192.0.2.1/24"}, {"::/0"}, {"garbage"}, {"192.0.2.0/24", "192.0.2.0/24"}, make([]string, MaxReverseNetworks+1)} {
		if _, err := ParseConfig("192.0.2.1:137", networks); err == nil {
			t.Fatal("invalid reverse authority", networks)
		}
	}
	config, err := ParseConfig("192.0.2.1:137", []string{"192.0.2.0/24"})
	if err != nil {
		t.Fatal(err)
	}
	client, err := New(config)
	if err != nil {
		t.Fatal(err)
	}
	client.dial = func(context.Context, string, string) (net.Conn, error) {
		t.Error("invalid/cancelled query dialed")
		return nil, ErrUnavailable
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := client.LookupName(ctx, "Server"); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if _, err := client.LookupName(t.Context(), ""); !errors.Is(err, ErrInvalid) {
		t.Fatal(err)
	}
	//lint:ignore SA1012 Verify explicit nil-context refusal.
	if _, err := client.LookupName(nil, "Server"); !errors.Is(err, ErrInvalid) { //nolint:staticcheck // SA1012: intentionally test nil-context refusal.
		t.Fatal(err)
	}
	if _, err := (*Client)(nil).LookupName(t.Context(), "Server"); !errors.Is(err, ErrInvalid) {
		t.Fatal(err)
	}
	if _, err := (*Client)(nil).LookupAddress(t.Context(), netip.MustParseAddr("192.0.2.7")); !errors.Is(err, ErrInvalid) {
		t.Fatal(err)
	}
}

func TestWINSClipsDeadlineWithoutExtendingCaller(t *testing.T) {
	for _, duration := range []time.Duration{time.Minute, 100 * time.Millisecond} {
		t.Run(duration.String(), func(t *testing.T) {
			client, err := New(Config{
				Server:                 netip.MustParseAddrPort("192.0.2.1:137"),
				AllowedReverseNetworks: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")},
			})
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(t.Context(), duration)
			defer cancel()
			callerDeadline, _ := ctx.Deadline()
			started := time.Now()
			client.dial = func(child context.Context, _, _ string) (net.Conn, error) {
				deadline, ok := child.Deadline()
				if !ok || deadline.After(callerDeadline) || deadline.After(time.Now().Add(MaxQueryDuration)) || !deadline.After(started) {
					t.Error("unbounded or extended source deadline", deadline, callerDeadline)
				}
				return nil, net.ErrClosed
			}
			if result, err := client.LookupName(ctx, "Server"); result != nil || !errors.Is(err, ErrUnavailable) {
				t.Fatal("dial failure became success or absence", result, err)
			}
		})
	}
}

func TestWINSRejectsOtherwiseValidReplyFromWrongPeer(t *testing.T) {
	source, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	rogue, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		if closeErr := source.Close(); closeErr != nil {
			t.Error(closeErr)
		}
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		var packet [MaxPacket]byte
		count, peer, readFromErr := source.ReadFrom(packet[:])
		if readFromErr != nil {
			if !errors.Is(readFromErr, net.ErrClosed) {
				t.Error(readFromErr)
			}
			return
		}
		reply := answer(t, packet[:count], addressData("192.0.2.7"), 0, true)
		if _, writeToErr := rogue.WriteTo(reply, peer); writeToErr != nil {
			t.Error(writeToErr)
		}
	}()
	t.Cleanup(func() {
		if closeErr := source.Close(); closeErr != nil {
			t.Error(closeErr)
		}
		<-done
		if closeErr := rogue.Close(); closeErr != nil {
			t.Error(closeErr)
		}
	})
	address, ok := source.LocalAddr().(*net.UDPAddr)
	if !ok {
		t.Fatalf("expected UDP fixture address, got %T", source.LocalAddr())
	}
	client, err := New(Config{
		Server:                 address.AddrPort(),
		AllowedReverseNetworks: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")},
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	if result, err := client.LookupName(ctx, "Server"); result != nil || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("unconfigured peer supplied a WINS answer", result, err)
	}
}
