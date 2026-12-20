package proxylisteners

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/otuschhoff/adbind/internal/nettest"
	"github.com/otuschhoff/adbind/pkg/config"
	"github.com/otuschhoff/adbind/pkg/listeners"
	"github.com/otuschhoff/adbind/pkg/netutil"
	kconfig "github.com/otuschhoff/gokrb5/v9/config"
	"github.com/otuschhoff/gokrb5/v9/messages"
	"github.com/otuschhoff/gokrb5/v9/types"
)

type (
	controlledClock struct{ timers chan *controlledTimer }
	controlledTimer struct {
		ch      chan time.Time
		delay   time.Duration
		stopped atomic.Bool
	}
)

func (c *controlledClock) Now() time.Time { return time.Now() }
func (c *controlledClock) Wait(ctx context.Context, d time.Duration) bool {
	timer := &controlledTimer{ch: make(chan time.Time, 1), delay: d}
	defer timer.stopped.Store(true)
	c.timers <- timer
	select {
	case <-ctx.Done():
		return false
	case <-timer.ch:
		return true
	}
}
func clock() *controlledClock { return &controlledClock{timers: make(chan *controlledTimer, 32)} }

func (c *controlledClock) next(t *testing.T) *controlledTimer {
	t.Helper()
	select {
	case timer := <-c.timers:
		return timer
	case <-time.After(3 * time.Second):
		t.Fatal("missing endpoint retry")
		return nil
	}
}

func plan(t *testing.T, host string, dnsPort, krbPort int) *config.Config {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.yaml")
	body := fmt.Sprintf("runtime:\n  profile: windows_proxy\ndomain:\n  dns_domain: example.test\nlisteners:\n  dns:\n    address: '%s'\n    port: %d\n  kerberos:\n    address: '%s'\n    port: %d\n  ldap:\n    enabled: false\n", host, dnsPort, host, krbPort)
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.LoadConfigPlan(nil, path)
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

func forwarders() Forwarders {
	return Forwarders{
		DNS: func(_ context.Context, packet []byte) ([]byte, error) {
			var request dnsmessage.Message
			if err := request.Unpack(packet); err != nil {
				return nil, err
			}
			if len(request.Questions) != 1 {
				return nil, fmt.Errorf("expected one question")
			}
			request.Response = true
			request.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: request.Questions[0].Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 30}, Body: &dnsmessage.AResource{A: [4]byte{192, 0, 2, 10}}}}
			return request.Pack()
		},
		Kerberos: func(_ context.Context, packet []byte, _ string) ([]byte, string, string, error) {
			var request messages.ASReq
			if err := request.Unmarshal(packet); err != nil {
				return nil, "", "", err
			}
			response := messages.NewKRBError(types.NewPrincipalName(2, "krbtgt/EXAMPLE.TEST"), request.ReqBody.Realm, 29, "synthetic upstream unavailable")
			packet, err := response.Marshal()
			return packet, request.ReqBody.Realm, "AS-REQ", err
		},
	}
}

func waitHealth(t *testing.T, s *Service, readiness string) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for s.Snapshot().Readiness != readiness {
		if time.Now().After(deadline) {
			t.Fatalf("want %s, got %+v", readiness, s.Snapshot())
		}
		time.Sleep(time.Millisecond)
	}
}

func request(t *testing.T, service, transport, address string) {
	t.Helper()
	var payload []byte
	var err error
	if service == "dns" {
		name, _ := dnsmessage.NewName("dc.example.test.")
		query := dnsmessage.Message{Header: dnsmessage.Header{ID: 123}, Questions: []dnsmessage.Question{{Name: name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}}}
		payload, err = query.Pack()
	} else {
		cfg, e := kconfig.NewFromString("[libdefaults]\n default_realm = EXAMPLE.TEST\n")
		if e != nil {
			t.Fatal(e)
		}
		query, e := messages.NewASReqForTGT("EXAMPLE.TEST", cfg, types.NewPrincipalName(1, "synthetic"))
		if e != nil {
			t.Fatal(e)
		}
		payload, err = query.Marshal()
	}
	if err != nil {
		t.Fatal(err)
	}
	conn, err := net.DialTimeout(transport, address, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closeSocket(t, conn) })
	if deadlineErr := conn.SetDeadline(time.Now().Add(2 * time.Second)); deadlineErr != nil {
		t.Fatal(deadlineErr)
	}
	var response []byte
	if transport == "tcp" {
		response, err = requestTCPFrame(t, conn, payload, service == "kerberos")
	} else {
		_, err = conn.Write(payload)
		if err == nil {
			response = make([]byte, 65535)
			var n int
			n, err = conn.Read(response)
			response = response[:n]
		}

	}
	if err != nil {
		t.Fatal(err)
	}
	if service == "dns" {
		var message dnsmessage.Message
		if err = message.Unpack(response); err != nil || !message.Response || message.ID != 123 || len(message.Answers) != 1 {
			t.Fatalf("invalid DNS response %v %+v", err, message)
		}
	} else {
		var message messages.KRBError
		if err = message.Unmarshal(response); err != nil || message.Realm != "EXAMPLE.TEST" || message.ErrorCode != 29 {
			t.Fatalf("invalid KRB response %v %+v", err, message)
		}
	}
}

func requestTCPFrame(t *testing.T, conn net.Conn, payload []byte, kerberos bool) ([]byte, error) {
	t.Helper()
	length := len(payload)
	var header []byte
	if kerberos {
		wireLength := uint64(length)
		if wireLength > math.MaxUint32 {
			t.Fatalf("Kerberos fixture payload exceeds frame limit: %d", length)
			return nil, nil
		}
		header = make([]byte, 4)
		binary.BigEndian.PutUint32(header, uint32(wireLength))
	} else {
		if length < 0 || length > math.MaxUint16 {
			t.Fatalf("DNS fixture payload exceeds frame limit: %d", length)
			return nil, nil
		}
		header = make([]byte, 2)
		binary.BigEndian.PutUint16(header, uint16(length))
	}
	if _, err := io.Copy(conn, bytes.NewReader(append(header, payload...))); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(conn, header); err != nil {
		t.Fatal(err)
	}
	length = int(binary.BigEndian.Uint16(header))
	if kerberos {
		length = int(binary.BigEndian.Uint32(header))
	}
	if length < 1 || length > 1<<20 {
		t.Fatalf("invalid frame length %d", length)
	}
	response := make([]byte, length)
	_, err := io.ReadFull(conn, response)
	return response, err
}

func reserve(t *testing.T, transport, address string) io.Closer {
	t.Helper()
	if transport == "tcp" {
		ln, err := net.Listen("tcp", address)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { closeSocket(t, ln) })
		return ln
	}
	udp, err := net.ListenPacket("udp", address)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closeSocket(t, udp) })
	return udp
}

func closeSocket(t *testing.T, socket io.Closer) {
	t.Helper()
	if err := socket.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
		t.Error(err)
	}
}

func TestCustomPortsPartialConflictRecoveryAndDrain(t *testing.T) {
	for _, conflict := range []string{"tcp", "udp"} {
		t.Run(conflict, func(t *testing.T) {
			dnsAddr, krbAddr := "127.0.0.1:1053", "127.0.0.1:1088"
			first, second := reserve(t, conflict, dnsAddr), reserve(t, conflict, krbAddr)
			c := clock()
			fwd := forwarders()
			fwd.LoopGuard = new(netutil.LoopGuard)
			s, err := Start(context.Background(), nil, plan(t, "127.0.0.1", 1053, 1088), fwd, listeners.Options{Clock: c, Jitter: func() float64 { return .5 }, Event: func(listeners.Event) {}})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := s.Close(); err != nil {
					t.Error(err)
				}
			})
			timers := []*controlledTimer{c.next(t), c.next(t)}
			waitHealth(t, s, "degraded")
			working := "tcp"
			if conflict == "tcp" {
				working = "udp"
			}
			deadline := time.Now().Add(3 * time.Second)
			for {
				bound := 0
				for _, endpoint := range s.Snapshot().Endpoints {
					if endpoint.Transport == working && endpoint.State == "bound" {
						bound++
					}
				}
				if bound == 2 {
					break
				}
				if time.Now().After(deadline) {
					t.Fatal("working transports did not bind", s.Snapshot())
				}
				time.Sleep(time.Millisecond)
			}
			request(t, "dns", working, dnsAddr)
			request(t, "kerberos", working, krbAddr)
			closeSocket(t, first)
			closeSocket(t, second)
			for _, timer := range timers {
				if timer.delay != 5*time.Second {
					t.Fatalf("initial retry not five seconds: %s", timer.delay)
				}
				timer.ch <- time.Now().Add(timer.delay)
			}
			waitHealth(t, s, "ready")
			for _, transport := range []string{"udp", "tcp"} {
				request(t, "dns", transport, dnsAddr)
				request(t, "kerberos", transport, krbAddr)
			}
			if err := s.Close(); err != nil {
				t.Fatal(err)
			}
			for _, addr := range []string{dnsAddr, krbAddr} {
				for _, transport := range []string{"tcp", "udp"} {
					closeSocket(t, reserve(t, transport, addr))
				}
			}
			for _, timer := range timers {
				if !timer.stopped.Load() {
					t.Fatal("retry timer leaked")
				}
			}
			if err := fwd.LoopGuard.Control("tcp4", dnsAddr, nil); err != nil {
				t.Fatalf("exclusion retained after drain: %v", err)
			}
		})
	}
}

func TestAllPortsOccupiedCancellationIsResponsive(t *testing.T) {
	for _, addr := range []string{"127.0.0.1:1053", "127.0.0.1:1088"} {
		for _, transport := range []string{"tcp", "udp"} {
			reserve(t, transport, addr)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c := clock()
	s, err := Start(ctx, nil, plan(t, "127.0.0.1", 1053, 1088), forwarders(), listeners.Options{Clock: c, Event: func(listeners.Event) {}})
	if err != nil {
		t.Fatal(err)
	}
	var timers []*controlledTimer
	for i := 0; i < 4; i++ {
		timers = append(timers, c.next(t))
	}
	if s.Snapshot().Readiness != "unavailable" {
		t.Fatal("false readiness with all ports occupied")
	}
	start := time.Now()
	cancel()
	if err := s.Wait(); err != nil {
		t.Fatal(err)
	}
	if time.Since(start) > time.Second {
		t.Fatal("stop during retry was not responsive")
	}
	for _, timer := range timers {
		if !timer.stopped.Load() {
			t.Fatal("uncancelled retry")
		}
	}
}

func TestIPv6ExplicitTransportWire(t *testing.T) {
	ln, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Skipf("IPv6 loopback unavailable: %v", err)
	}
	if closeErr := ln.Close(); closeErr != nil {
		t.Fatal(closeErr)
	}
	dnsTCP, dnsUDP := nettest.ListenPairIPv6(t)
	krbTCP, krbUDP := nettest.ListenPairIPv6(t)
	dnsPort := socketPort(t, dnsUDP.LocalAddr())
	krbPort := socketPort(t, krbUDP.LocalAddr())
	for _, socket := range []io.Closer{dnsTCP, dnsUDP, krbTCP, krbUDP} {
		if closeErr := socket.Close(); closeErr != nil {
			t.Fatal(closeErr)
		}
	}
	s, err := Start(context.Background(), nil, plan(t, "::1", dnsPort, krbPort), forwarders(), listeners.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := s.Close(); err != nil {
			t.Error(err)
		}
	}()
	waitHealth(t, s, "ready")
	for _, transport := range []string{"tcp", "udp"} {
		request(t, "dns", transport, fmt.Sprintf("[::1]:%d", dnsPort))
		request(t, "kerberos", transport, fmt.Sprintf("[::1]:%d", krbPort))
	}
}

func TestRejectInvalidConfigurationBeforeBinding(t *testing.T) {
	cfg := plan(t, "127.0.0.1", 1053, 1088)
	if _, err := Start(context.Background(), nil, cfg, Forwarders{}, listeners.Options{}); err == nil {
		t.Fatal("missing forwarders accepted")
	}
	port := 0
	cfg.Listeners.DNS.Port = &port
	if _, err := Start(context.Background(), nil, cfg, forwarders(), listeners.Options{}); err == nil {
		t.Fatal("port zero accepted")
	}
	cfg = plan(t, "127.0.0.1", 1053, 1088)
	cfg.ServiceLimits.MaxWorkers = -1
	if _, err := Start(context.Background(), nil, cfg, forwarders(), listeners.Options{}); err == nil {
		t.Fatal("invalid work policy accepted")
	}
}

func TestConfiguredCustomPortRecursionIsRejected(t *testing.T) {
	fwd := forwarders()
	fwd.LoopGuard = new(netutil.LoopGuard)
	s, err := Start(context.Background(), nil, plan(t, "127.0.0.1", 1053, 1088), fwd, listeners.Options{})
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() {
		if closeErr := s.Close(); closeErr != nil {
			t.Error(closeErr)
		}
	})
	waitHealth(t, s, "ready")
	for _, address := range []string{"127.0.0.1:1053", "127.0.0.1:1088", "localhost:1053"} {
		dialer := net.Dialer{Timeout: time.Second, Control: fwd.LoopGuard.Control}
		conn, err := dialer.DialContext(context.Background(), "tcp4", address)
		if conn != nil {
			closeSocket(t, conn)
		}
		if err == nil || !strings.Contains(err.Error(), "recurse") {
			t.Fatalf("recursion was not rejected after resolution: %s %v", address, err)
		}
	}
}

func TestRealClockBindRecovery(t *testing.T) {
	occupied, err := listenNonEphemeralLoopback()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closeSocket(t, occupied) })
	port := socketPort(t, occupied.Addr())
	cfg := plan(t, "127.0.0.1", port, 1088)
	cfg.Listeners.DNS.Transports = []string{"tcp"}
	disabled := false
	cfg.Listeners.Kerberos.Enabled = &disabled
	events := make(chan listeners.Event, 4)
	s, err := Start(context.Background(), nil, cfg, forwarders(), listeners.Options{Jitter: func() float64 { return 1 }, Event: func(event listeners.Event) { events <- event }})
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() {
		if closeErr := s.Close(); closeErr != nil {
			t.Error(closeErr)
		}
	})
	select {
	case event := <-events:
		if event.Kind != "bind_failed" || event.ErrorCode == 0 || time.Until(event.NextRetry) > 6*time.Second {
			t.Fatalf("invalid scheduled failure: %+v", event)
		}
	case <-time.After(time.Second):
		t.Fatal("initial occupied bind was not reported")
	}
	started := time.Now()
	closeSocket(t, occupied)
	select {
	case event := <-events:
		if event.Kind != "recovered" {
			t.Fatalf("unexpected event: %+v", event)
		}
	case <-time.After(8 * time.Second):
		t.Fatalf("real timer did not recover within retry budget plus scheduling allowance: %+v", s.Snapshot())
	}
	waitHealth(t, s, "ready")
	request(t, "dns", "tcp", net.JoinHostPort("127.0.0.1", fmt.Sprint(port)))
	t.Logf("Real clock recovery at maximum initial jitter: %s (6s retry + 2s allowance)", time.Since(started))
}

func listenNonEphemeralLoopback() (net.Listener, error) {
	// Bind outside Linux (32768-60999) and Windows (49152-65535) ephemeral ranges
	// so parallel tests calling 127.0.0.1:0 cannot steal the port during the
	// 6-second real-clock retry window after occupied is closed.
	const (
		basePort = 20000
		span     = 10000
		attempts = 64
	)
	start := int((time.Now().UnixNano() / int64(time.Microsecond)) % span)
	for i := range attempts {
		port := basePort + (start+i*131)%span
		ln, err := net.Listen("tcp4", fmt.Sprintf("127.0.0.1:%d", port))
		if err == nil {
			return ln, nil
		}
	}
	return net.Listen("tcp4", "127.0.0.1:0")
}

func socketPort(t *testing.T, addr net.Addr) int {
	t.Helper()
	switch addr := addr.(type) {
	case *net.TCPAddr:
		return addr.Port
	case *net.UDPAddr:
		return addr.Port
	default:
		t.Fatalf("expected a TCP or UDP address, got %T", addr)
		return 0
	}
}
