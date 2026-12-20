package dns_test

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/netip"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/otuschhoff/adbind/ad/dns"
)

func TestSetServersValidationIsAtomicAndCopiesInput(t *testing.T) {
	f := newWireFixture(t, func(_ context.Context, request wireRequest) ([]byte, error) {
		return positive(t, request), nil
	})
	client := fixtureClient(t, f, func(o *dns.Options) { o.MaxServers = 2 })
	initial := client.Snapshot()
	for _, endpoints := range [][]netip.AddrPort{nil, {{}}, {netip.MustParseAddrPort("192.0.2.1:0")}} {
		requireError(t, client.SetServers(endpoints), dns.ErrInvalidOptions)
		if !reflect.DeepEqual(initial, client.Snapshot()) {
			t.Fatal("invalid replacement changed topology")
		}
	}
	requireError(t, client.SetServers([]netip.AddrPort{serverOne, serverTwo, serverThree}), dns.ErrCapacity)
	if !reflect.DeepEqual(initial, client.Snapshot()) {
		t.Fatal("overflow replacement changed/truncated topology")
	}
	replacement := []netip.AddrPort{serverTwo}
	if err := client.SetServers(replacement); err != nil {
		t.Fatal(err)
	}
	replacement[0] = serverThree
	snapshot := client.Snapshot()
	if snapshot.Generation <= initial.Generation || len(snapshot.Servers) != 1 || snapshot.Servers[0].Server != serverTwo {
		t.Fatalf("replacement not copied/published atomically: %+v", snapshot)
	}
	if f.calls.Load() != 0 {
		t.Fatal("SetServers performed wire I/O")
	}
	result, err := client.Query(t.Context(), "new.test", dnsmessage.TypeA)
	requirePositive(t, queryOutcome{result, err})
	if result.Metadata.Answers[0].Server != serverTwo {
		t.Fatal("new query used removed endpoint")
	}
}

// This fixture deliberately returns a late successful reply after cancellation.
// Retirement publication must rely on endpoint tokens, not dialer cooperation.
func TestSetServersRetainedRemovedAndReintroducedTokensWithoutReplay(t *testing.T) {
	for _, mode := range []string{"retained", "removed", "reintroduced"} {
		t.Run(mode, func(t *testing.T) {
			release := make(chan struct{})
			started := make(chan struct{})
			var calls atomic.Int32
			var workers sync.WaitGroup
			var connsMu sync.Mutex
			var conns []net.Conn
			t.Cleanup(func() {
				select {
				case <-release:
				default:
					close(release)
				}
				connsMu.Lock()
				for _, conn := range conns {
					_ = conn.Close()
				}
				connsMu.Unlock()
				workers.Wait()
			})
			dial := func(_ context.Context, network, address string) (net.Conn, error) {
				if network != "udp" || address != serverOne.String() {
					t.Errorf("pinned query replayed on %s %s", network, address)
					return nil, errors.New("unexpected replay")
				}
				calls.Add(1)
				raw, peer := net.Pipe()
				connsMu.Lock()
				conns = append(conns, raw, peer)
				connsMu.Unlock()
				workers.Go(func() {
					defer func() { _ = peer.Close() }()
					packet := make([]byte, 4096)
					n, err := peer.Read(packet)
					if err != nil {
						return
					}
					var query dnsmessage.Message
					if err := query.Unpack(packet[:n]); err != nil {
						t.Error(err)
						return
					}
					close(started)
					<-release
					_, _ = peer.Write(positive(t, wireRequest{Message: query, Server: serverOne, Network: "udp"}))
				})
				return raw, nil
			}
			client, err := dns.New(dns.Options{Servers: []netip.AddrPort{serverOne}, DialContext: dial, Timeout: fixtureTimeout})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				select {
				case <-release:
				default:
					close(release)
				}
				ctx, cancel := context.WithTimeout(context.Background(), fixtureTimeout)
				defer cancel()
				if err := client.Close(ctx); err != nil {
					t.Error(err)
				}
			})
			oldGeneration := client.Snapshot().Generation
			done := startAQuery(t.Context(), client, "pinned.test")
			waitSignal(t, started, "blocked old-generation reply")
			endpoints := []netip.AddrPort{serverOne, serverTwo}
			if mode != "retained" {
				endpoints = []netip.AddrPort{serverTwo}
			}
			if err := client.SetServers(endpoints); err != nil {
				t.Fatal(err)
			}
			if mode == "reintroduced" {
				if err := client.SetServers([]netip.AddrPort{serverOne, serverTwo}); err != nil {
					t.Fatal(err)
				}
			}
			close(release)
			outcome := finishQuery(t, done)
			if mode == "retained" {
				requirePositive(t, outcome)
				if outcome.result.Generation != oldGeneration {
					t.Fatalf("retained result relabeled with new plan: %+v", outcome.result.Metadata)
				}
			} else {
				requireError(t, outcome.err, dns.ErrTopologyChanged)
				if outcome.result.Message != nil {
					t.Fatal("removed/reintroduced endpoint published stale payload")
				}
			}
			if calls.Load() != 1 {
				t.Fatalf("topology replacement transparently replayed query: %d", calls.Load())
			}
			requireHealthy(t, client)
			requireDrained(t, client)
		})
	}
}

func TestCloseExpiredContextThenRetryUncooperativeBorrowedDial(t *testing.T) {
	entered := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	t.Cleanup(func() { once.Do(func() { close(release) }) })
	client, err := dns.New(dns.Options{
		Servers: []netip.AddrPort{serverOne},
		DialContext: func(context.Context, string, string) (net.Conn, error) {
			close(entered)
			<-release
			return nil, errors.New("borrowed dial released")
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() {
		once.Do(func() { close(release) })
		ctx, cancel := context.WithTimeout(context.Background(), fixtureTimeout)
		defer cancel()
		if closeErr := client.Close(ctx); closeErr != nil {
			t.Error(closeErr)
		}
	})
	siblingFixture := newWireFixture(t, func(_ context.Context, request wireRequest) ([]byte, error) {
		return positive(t, request), nil
	})
	sibling := fixtureClient(t, siblingFixture, nil)
	done := startAQuery(t.Context(), client, "blocked.test")
	waitSignal(t, entered, "uncooperative borrowed dial")
	expired, cancel := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
	defer cancel()
	err = client.Close(expired)
	requireError(t, err, dns.ErrCleanupIncomplete)
	requireError(t, err, context.DeadlineExceeded)
	if !client.Snapshot().Closed {
		t.Fatal("incomplete cleanup did not stop admission")
	}
	_, err = client.Query(t.Context(), "new.test", dnsmessage.TypeA)
	requireError(t, err, dns.ErrClosed)
	result, err := sibling.Query(t.Context(), "sibling.test", dnsmessage.TypeA)
	requirePositive(t, queryOutcome{result, err})
	once.Do(func() { close(release) })
	outcome := finishQuery(t, done)
	if outcome.err == nil || outcome.result.Message != nil {
		t.Fatal("closed owner published blocked query")
	}
	ctx, cancelDrain := context.WithTimeout(t.Context(), fixtureTimeout)
	defer cancelDrain()
	if closeErr := client.Close(ctx); closeErr != nil {
		t.Fatalf("retry failed to finish drain: %v", closeErr)
	}
	requireDrained(t, client)
	if closeErr := client.Close(ctx); closeErr != nil {
		t.Fatal("Close is not idempotent:", closeErr)
	}
	result, err = sibling.Query(t.Context(), "sibling.test", dnsmessage.TypeA)
	requirePositive(t, queryOutcome{result, err})
}

func TestIncompleteTCPFrameCannotReturnUDPSubset(t *testing.T) {
	f := newWireFixture(t, func(_ context.Context, request wireRequest) ([]byte, error) {
		if request.Network == "udp" {
			message := reply(request)
			message.Truncated = true
			return pack(t, message), nil
		}
		return positive(t, request), nil
	})
	f.shortTCP = true
	client := fixtureClient(t, f, nil)
	result, err := client.Query(t.Context(), "short.test", dnsmessage.TypeA)
	if err == nil || result.Message != nil {
		t.Fatalf("short length-prefixed TCP frame yielded response: %+v %v", result, err)
	}
	requireError(t, err, dns.ErrUnavailable)
	if f.calls.Load() != 2 {
		t.Fatalf("short frame did not exercise UDP/TCP: calls=%d", f.calls.Load())
	}
	requireDrained(t, client)
}

type stubbornConn struct {
	entered chan struct{}
	release <-chan struct{}
	once    sync.Once
	closed  atomic.Int32
}

func (c *stubbornConn) Read([]byte) (int, error) {
	c.once.Do(func() { close(c.entered) })
	<-c.release
	return 0, io.EOF
}

func (c *stubbornConn) Write(packet []byte) (int, error) { return len(packet), nil }
func (c *stubbornConn) Close() error                     { c.closed.Add(1); return nil }
func (c *stubbornConn) LocalAddr() net.Addr {
	return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 12345}
}

func (c *stubbornConn) RemoteAddr() net.Addr {
	return &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 53}
}
func (c *stubbornConn) SetDeadline(time.Time) error      { return nil }
func (c *stubbornConn) SetReadDeadline(time.Time) error  { return nil }
func (c *stubbornConn) SetWriteDeadline(time.Time) error { return nil }

func TestCloseExpiredContextThenRetryUncooperativeBorrowedConnection(t *testing.T) {
	release := make(chan struct{})
	var releaseOnce sync.Once
	conn := &stubbornConn{entered: make(chan struct{}), release: release}
	client, err := dns.New(dns.Options{
		Servers: []netip.AddrPort{serverOne},
		DialContext: func(context.Context, string, string) (net.Conn, error) {
			return conn, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		releaseOnce.Do(func() { close(release) })
		ctx, cancel := context.WithTimeout(context.Background(), fixtureTimeout)
		defer cancel()
		if err := client.Close(ctx); err != nil {
			t.Error(err)
		}
	})
	done := startAQuery(t.Context(), client, "blocked.test")
	waitSignal(t, conn.entered, "borrowed connection read")
	expired, cancelExpired := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
	defer cancelExpired()
	requireError(t, client.Close(expired), dns.ErrCleanupIncomplete)
	if !client.Snapshot().Closed {
		t.Fatal("incomplete connection drain left admission open")
	}
	releaseOnce.Do(func() { close(release) })
	outcome := finishQuery(t, done)
	if outcome.err == nil || outcome.result.Message != nil {
		t.Fatalf("closed owner returned borrowed connection data: %+v %v", outcome.result, outcome.err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), fixtureTimeout)
	defer cancel()
	if err := client.Close(ctx); err != nil {
		t.Fatalf("retry could not join borrowed connection: %v", err)
	}
	if conn.closed.Load() == 0 {
		t.Fatal("owner never closed its acquired connection")
	}
	requireDrained(t, client)
}

func TestNativeLoopbackUDPAndTCPFallback(t *testing.T) {
	var tcp net.Listener
	var udp net.PacketConn
	var listenErr error
	for range 64 {
		number, randomErr := rand.Int(rand.Reader, big.NewInt(40000))
		if randomErr != nil {
			t.Fatal(randomErr)
		}
		address := fmt.Sprintf("127.0.0.1:%d", 20000+number.Int64())
		udp, listenErr = net.ListenPacket("udp4", address)
		if listenErr != nil {
			t.Logf("retrying paired fixture UDP reservation: %v", listenErr)
			continue
		}
		tcp, listenErr = net.Listen("tcp4", address)
		if listenErr == nil {
			break
		}
		if cleanupErr := udp.Close(); cleanupErr != nil {
			t.Fatal(cleanupErr)
		}
		t.Logf("retrying paired fixture TCP reservation: %v", listenErr)
	}
	if listenErr != nil || tcp == nil || udp == nil {
		t.Fatalf("no common loopback TCP/UDP port after 64 randomized attempts: %v", listenErr)
	}
	endpoint := netip.MustParseAddrPort(tcp.Addr().String())
	var workers sync.WaitGroup
	var acceptedMu sync.Mutex
	var accepted net.Conn
	t.Cleanup(func() {
		_ = tcp.Close()
		_ = udp.Close()
		acceptedMu.Lock()
		if accepted != nil {
			_ = accepted.Close()
		}
		acceptedMu.Unlock()
		done := make(chan struct{})
		go func() { workers.Wait(); close(done) }()
		waitSignal(t, done, "native UDP/TCP fixture cleanup")
	})
	workers.Go(func() {
		packet := make([]byte, 65535)
		n, source, err := udp.ReadFrom(packet)
		if err != nil {
			return
		}
		var query dnsmessage.Message
		if err := query.Unpack(packet[:n]); err != nil {
			t.Error(err)
			return
		}
		request := wireRequest{Network: "udp", Server: endpoint, Message: query}
		message := reply(request)
		message.Truncated = true
		_, _ = udp.WriteTo(pack(t, message), source)
	})
	workers.Go(func() {
		conn, err := tcp.Accept()
		if err != nil {
			return
		}
		acceptedMu.Lock()
		accepted = conn
		acceptedMu.Unlock()
		defer func() { _ = conn.Close() }()
		_ = conn.SetDeadline(time.Now().Add(fixtureTimeout))
		packet, readErr := readFixtureTCPPacket(conn)
		if readErr != nil {
			return
		}
		var query dnsmessage.Message
		if err := query.Unpack(packet); err != nil {
			t.Error(err)
			return
		}
		response := positive(t, wireRequest{Network: "tcp", Server: endpoint, Message: query})
		size, ok := fixtureTCPSize(t, len(response))
		if !ok {
			return
		}
		_, _ = conn.Write(append(size[:], response...))
	})
	client, err := dns.New(dns.Options{Servers: []netip.AddrPort{endpoint}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), fixtureTimeout)
		defer cancel()
		if closeErr := client.Close(ctx); closeErr != nil {
			t.Error(closeErr)
		}
	})
	result, err := client.Query(t.Context(), "native.test", dnsmessage.TypeA)
	requirePositive(t, queryOutcome{result, err})
	if result.Metadata.Answers[0].Server != endpoint || result.Message.Truncated {
		t.Fatalf("native fallback lost endpoint or completeness: %+v", result)
	}
	requireDrained(t, client)
}

func TestAttemptTimeoutRetainsCauseAndIsHealthEvidence(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newWireFixture(t, func(ctx context.Context, request wireRequest) ([]byte, error) {
			if request.Server == serverOne {
				return negative(t, request, dnsmessage.RCodeNameError, true), nil
			}
			<-ctx.Done()
			return nil, ctx.Err()
		})
		client := fixtureClient(t, f, func(o *dns.Options) {
			o.Servers = []netip.AddrPort{serverOne, serverTwo}
			o.AttemptTimeout = 100 * time.Millisecond
			o.Timeout = time.Second
		})
		result, err := client.Query(t.Context(), "timeout.test", dnsmessage.TypeA)
		requireError(t, err, dns.ErrUnavailable)
		requireError(t, err, context.DeadlineExceeded)
		if result.Message != nil {
			t.Fatal("one timeout and one negative yielded absence")
		}
		var failure *dns.Failure
		if !errors.As(err, &failure) || failure.Stage == "" || !failure.Server.IsValid() {
			t.Fatalf("aggregate lost structured per-server causes: %v", err)
		}
		for _, endpoint := range client.Snapshot().Servers {
			if endpoint.Server == serverOne && endpoint.Failures != 0 {
				t.Fatal("definitive negative penalized healthy service")
			}
			if endpoint.Server == serverTwo && endpoint.Failures == 0 {
				t.Fatal("actual attempt deadline omitted health evidence")
			}
		}
		requireDrained(t, client)
	})
}

func TestNegativeResponsesAreAlsoFreshPerInvocation(t *testing.T) {
	f := newWireFixture(t, func(_ context.Context, request wireRequest) ([]byte, error) {
		return negative(t, request, dnsmessage.RCodeNameError, true), nil
	})
	client := fixtureClient(t, f, nil)
	for i := 0; i < 3; i++ {
		result, err := client.Query(t.Context(), "negative.test", dnsmessage.TypeA)
		requireError(t, err, dns.ErrNotFound)
		if result.Message != nil || f.calls.Load() != int32(i+1) {
			t.Fatalf("negative application answer reused: calls=%d err=%v", f.calls.Load(), err)
		}
	}
	requireHealthy(t, client)
}

func TestHostContributorsAreRecheckedAfterServerReplacement(t *testing.T) {
	for _, retained := range []bool{true, false} {
		t.Run(fmt.Sprintf("retained=%t", retained), func(t *testing.T) {
			aDelivered := make(chan struct{})
			releaseAAAA := make(chan struct{})
			var releaseOnce sync.Once
			t.Cleanup(func() { releaseOnce.Do(func() { close(releaseAAAA) }) })
			f := newWireFixture(t, func(ctx context.Context, request wireRequest) ([]byte, error) {
				if request.Message.Questions[0].Type == dnsmessage.TypeAAAA {
					select {
					case <-releaseAAAA:
					case <-ctx.Done():
						return nil, ctx.Err()
					}
				}

				return positive(t, request), nil
			})
			f.afterReply = func(request wireRequest) {
				if request.Message.Questions[0].Type == dnsmessage.TypeA {
					close(aDelivered)
				}
			}
			client := fixtureClient(t, f, nil)
			type hostOutcome struct {
				result dns.HostResult
				err    error
			}
			done := make(chan hostOutcome, 1)
			go func() {
				result, err := client.LookupHost(t.Context(), "host.test")
				done <- hostOutcome{result, err}
			}()
			waitSignal(t, aDelivered, "first family contribution")
			nextRequest(t, f)
			nextRequest(t, f)
			generation := client.Snapshot().Generation
			endpoints := []netip.AddrPort{serverTwo}
			if retained {
				endpoints = []netip.AddrPort{serverOne, serverTwo}
			}
			if err := client.SetServers(endpoints); err != nil {
				t.Fatal(err)
			}
			releaseOnce.Do(func() { close(releaseAAAA) })
			select {
			case outcome := <-done:
				if !retained {
					requireError(t, outcome.err, dns.ErrTopologyChanged)
					if len(outcome.result.Addresses) != 0 {
						t.Fatal("retired family contributor yielded partial host")
					}
					break
				}
				if outcome.err != nil || len(outcome.result.Addresses) != 2 || outcome.result.Generation != generation {
					t.Fatalf("retained family pool rejected or repinned: %+v %v", outcome.result, outcome.err)
				}
				for _, answer := range outcome.result.Answers {
					if answer.Generation != generation || answer.Server != serverOne {
						t.Fatalf("families used different topology pools: %+v", outcome.result.Metadata)
					}
				}
			case <-time.After(fixtureTimeout):
				t.Fatal("host replacement operation did not drain")
			}
			if f.calls.Load() != 2 {
				t.Fatalf("host replacement transparently replayed: %d", f.calls.Load())
			}
			requireHealthy(t, client)
			requireDrained(t, client)
		})
	}
}

func TestPositiveRRsetsFromDifferentServersAreNotMerged(t *testing.T) {
	release := make(chan struct{})
	f := newWireFixture(t, func(ctx context.Context, request wireRequest) ([]byte, error) {
		select {
		case <-release:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		last := byte(1)
		if request.Server == serverTwo {
			last = 2
		}
		message := reply(request)
		message.Answers = []dnsmessage.Resource{resource("view.test.", dnsmessage.TypeA,
			&dnsmessage.AResource{A: [4]byte{192, 0, 2, last}})}
		return pack(t, message), nil
	})
	client := fixtureClient(t, f, func(o *dns.Options) { o.Servers = []netip.AddrPort{serverOne, serverTwo} })
	done := startAQuery(t.Context(), client, "view.test")
	nextRequest(t, f)
	nextRequest(t, f)
	close(release)
	outcome := finishQuery(t, done)
	requirePositive(t, outcome)
	if len(outcome.result.Message.Answers) != 1 {
		t.Fatalf("competing DNS views were merged: %+v", outcome.result.Message.Answers)
	}
	last := byte(1)
	if outcome.result.Metadata.Answers[0].Server == serverTwo {
		last = 2
	}
	answer, ok := outcome.result.Message.Answers[0].Body.(*dnsmessage.AResource)
	if !ok || answer.A[3] != last {
		t.Fatal("answer data did not belong to reported winning endpoint")
	}
	requireDrained(t, client)
	requireHealthy(t, client)
}

func requireNoAbsenceSentinel(t *testing.T, err error) {
	t.Helper()
	for _, sentinel := range []error{dns.ErrNoData, dns.ErrNotFound} {
		if errors.Is(err, sentinel) {
			t.Errorf("non-absence result matches %v: %v", sentinel, err)
		}
	}
}

func TestNegativeReassessmentHostProvisionalNODATAAndFailedServer(t *testing.T) {
	for _, failure := range []string{"SERVFAIL", "timeout"} {
		t.Run(failure, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := newWireFixture(t, func(ctx context.Context, request wireRequest) ([]byte, error) {
					if request.Message.Questions[0].Type == dnsmessage.TypeAAAA {
						return positive(t, request), nil
					}
					if request.Server == serverOne {
						return negative(t, request, dnsmessage.RCodeSuccess, true), nil
					}
					if failure == "timeout" {
						<-ctx.Done()
						return nil, ctx.Err()
					}
					return negative(t, request, dnsmessage.RCodeServerFailure, false), nil
				})
				client := fixtureClient(t, f, func(o *dns.Options) {
					o.Servers = []netip.AddrPort{serverOne, serverTwo}
					o.AttemptTimeout = 100 * time.Millisecond
					o.Timeout = time.Second
				})
				result, err := client.LookupHost(t.Context(), "incomplete.test")
				if err != nil {
					t.Errorf("A provisional NODATA plus %s and AAAA positive: want success, got %v; addresses=%v",
						failure, err, result.Addresses)
				}
				if len(result.Addresses) != 1 || !result.Addresses[0].Is6() || len(result.Issues) == 0 {
					t.Errorf("lost IPv6 addresses or failed A evidence: %+v err=%v", result, err)
				}
				requireNoAbsenceSentinel(t, err)
				requireDrained(t, client)
			})
		})
	}
}

func TestNegativeReassessmentQueryMixedFailureHasNoAbsenceSentinel(t *testing.T) {
	for _, code := range []dnsmessage.RCode{dnsmessage.RCodeNameError, dnsmessage.RCodeSuccess} {
		for _, failure := range []string{"transport", "protocol"} {
			t.Run(fmt.Sprintf("negative=%d/%s", code, failure), func(t *testing.T) {
				negativeDelivered := make(chan struct{})
				f := newWireFixture(t, func(ctx context.Context, request wireRequest) ([]byte, error) {
					if request.Server == serverOne {
						return negative(t, request, code, true), nil
					}
					select {
					case <-negativeDelivered:
					case <-ctx.Done():
						return nil, ctx.Err()
					}
					if failure == "transport" {
						return nil, io.ErrUnexpectedEOF
					}
					message := reply(request)
					message.ID++
					return pack(t, message), nil
				})
				f.afterReply = func(request wireRequest) {
					if request.Server == serverOne {
						close(negativeDelivered)
					}
				}
				client := fixtureClient(t, f, func(o *dns.Options) {
					o.Servers = []netip.AddrPort{serverOne, serverTwo}
				})
				result, err := client.Query(t.Context(), "mixed.test", dnsmessage.TypeA)
				if !errors.Is(err, dns.ErrUnavailable) {
					t.Errorf("mixed negative and %s: want ErrUnavailable, got %v", failure, err)
				}
				requireNoAbsenceSentinel(t, err)
				if result.Message != nil {
					t.Errorf("mixed negative/failure returned payload: %+v", result.Message)
				}
				if f.calls.Load() != 2 {
					t.Errorf("mixed fixture did not examine both endpoints: calls=%d", f.calls.Load())
				}
				requireDrained(t, client)
			})
		}
	}
}

func TestIPv4FirstConflictingAAAANXDOMAINRemainsDiagnostic(t *testing.T) {
	f := newWireFixture(t, func(_ context.Context, request wireRequest) ([]byte, error) {
		if request.Message.Questions[0].Type == dnsmessage.TypeAAAA {
			return negative(t, request, dnsmessage.RCodeNameError, true), nil
		}
		return positive(t, request), nil
	})
	client := fixtureClient(t, f, nil)
	result, err := client.LookupHost(t.Context(), "conflicting.test")
	if err != nil {
		t.Errorf("A-positive/AAAA-NXDOMAIN: want IPv4-first success, got %v", err)
	}
	requireNoAbsenceSentinel(t, err)
	if len(result.Addresses) != 1 || !result.Addresses[0].Is4() || len(result.Issues) == 0 {
		t.Errorf("lost IPv4 result or conflicting negative evidence: %+v", result)
	}
	requireDrained(t, client)
}

func TestNegativeReassessmentRetiredNegativeContributorCannotPublishAbsence(t *testing.T) {
	for _, code := range []dnsmessage.RCode{dnsmessage.RCodeNameError, dnsmessage.RCodeSuccess} {
		t.Run(fmt.Sprintf("negative=%d", code), func(t *testing.T) {
			firstDelivered := make(chan struct{})
			releaseSecond := make(chan struct{})
			var releaseOnce sync.Once
			t.Cleanup(func() { releaseOnce.Do(func() { close(releaseSecond) }) })
			f := newWireFixture(t, func(ctx context.Context, request wireRequest) ([]byte, error) {
				if request.Server == serverTwo {
					select {
					case <-releaseSecond:
					case <-ctx.Done():
						return nil, ctx.Err()
					}
				}
				return negative(t, request, code, true), nil
			})
			f.afterReply = func(request wireRequest) {
				if request.Server == serverOne {
					close(firstDelivered)
				}
			}
			client := fixtureClient(t, f, func(o *dns.Options) {
				o.Servers = []netip.AddrPort{serverOne, serverTwo}
			})
			done := startAQuery(t.Context(), client, "retired.test")
			waitSignal(t, firstDelivered, "first provisional negative delivery")
			nextRequest(t, f)
			nextRequest(t, f)
			if err := client.SetServers([]netip.AddrPort{serverTwo}); err != nil {
				t.Fatal(err)
			}
			releaseOnce.Do(func() { close(releaseSecond) })
			outcome := finishQuery(t, done)
			if !errors.Is(outcome.err, dns.ErrTopologyChanged) {
				t.Errorf("retired negative contributor: want ErrTopologyChanged, got %v", outcome.err)
			}
			requireNoAbsenceSentinel(t, outcome.err)
			if outcome.result.Message != nil {
				t.Errorf("retired negative contributor returned payload: %+v", outcome.result.Message)
			}
			if f.calls.Load() != 2 {
				t.Errorf("retirement replayed pinned negative query: calls=%d", f.calls.Load())
			}
			requireHealthy(t, client)
			requireDrained(t, client)
		})
	}
}

func TestNegativeReassessmentSamePacketAliasChainUsesTerminalRecords(t *testing.T) {
	for _, lookup := range []string{"host", "SRV"} {
		t.Run(lookup, func(t *testing.T) {
			original := "inline.test."
			if lookup == "SRV" {
				original = "_service._tcp.inline.test."
			}
			terminal := "terminal.external.example."
			f := newWireFixture(t, func(_ context.Context, request wireRequest) ([]byte, error) {
				question := request.Message.Questions[0]
				if question.Name.String() != original {
					t.Errorf("same-packet terminal records caused extra target query: %s type=%d",
						question.Name.String(), question.Type)
					return positive(t, request), nil
				}
				var terminalMessage dnsmessage.Message
				if err := terminalMessage.Unpack(positive(t, request)); err != nil {
					t.Error(err)
					return nil, err
				}
				terminalRecord := terminalMessage.Answers[0]
				terminalRecord.Header.Name = name(terminal)
				message := reply(request)
				message.Answers = []dnsmessage.Resource{
					terminalRecord,
					resource(original, dnsmessage.TypeCNAME, &dnsmessage.CNAMEResource{CNAME: name("hop.external.example.")}),
					resource("hop.external.example.", dnsmessage.TypeCNAME, &dnsmessage.CNAMEResource{CNAME: name(terminal)}),
				}
				return pack(t, message), nil
			})
			client := fixtureClient(t, f, nil)
			wantCalls := int32(2)
			switch lookup {
			case "host":
				result, err := client.LookupHost(t.Context(), original)
				if err != nil || result.Canonical != terminal || len(result.Addresses) != 2 {
					t.Errorf("inline host chain/terminal records: want canonical=%s and 2 addresses; got %+v err=%v",
						terminal, result, err)
				}
			default:
				wantCalls = 1
				result, err := client.LookupSRV(t.Context(), original)
				if err != nil || result.Canonical != terminal || len(result.Records) != 1 {
					t.Errorf("inline SRV chain/terminal records: want canonical=%s and 1 record; got %+v err=%v",
						terminal, result, err)
				} else if record := result.Records[0]; record.Target != "service.test." ||
					record.Port != 1389 || record.Priority != 7 || record.Weight != 11 {
					t.Errorf("inline terminal SRV fields changed: %+v", record)
				}
			}
			if f.calls.Load() != wantCalls {
				t.Errorf("same-packet alias chain: want %d questions, got %d", wantCalls, f.calls.Load())
			}
			requireDrained(t, client)
		})
	}
}

func TestNegativeReassessmentExternalAliasNXDOMAINUsesTerminalSOA(t *testing.T) {
	for _, proofZone := range []string{"external.example.", "test."} {
		t.Run("proof="+proofZone, func(t *testing.T) {
			f := newWireFixture(t, func(_ context.Context, request wireRequest) ([]byte, error) {
				message := reply(request)
				message.RCode = dnsmessage.RCodeNameError
				message.Answers = []dnsmessage.Resource{
					resource("alias.test.", dnsmessage.TypeCNAME, &dnsmessage.CNAMEResource{CNAME: name("hop.external.example.")}),
					resource("hop.external.example.", dnsmessage.TypeCNAME,
						&dnsmessage.CNAMEResource{CNAME: name("missing.external.example.")}),
				}
				message.Authorities = []dnsmessage.Resource{resource(proofZone, dnsmessage.TypeSOA,
					&dnsmessage.SOAResource{NS: name("ns." + proofZone), MBox: name("admin." + proofZone), Serial: 1, MinTTL: 60})}
				return pack(t, message), nil
			})
			client := fixtureClient(t, f, nil)
			result, err := client.Query(t.Context(), "alias.test", dnsmessage.TypeA)
			if proofZone == "external.example." {
				if !errors.Is(err, dns.ErrNotFound) || errors.Is(err, dns.ErrUnavailable) || errors.Is(err, dns.ErrNoData) {
					t.Errorf("terminal SOA must prove external CNAME NXDOMAIN: got %v", err)
				}
			} else {
				if !errors.Is(err, dns.ErrUnavailable) {
					t.Errorf("origin SOA cannot prove missing external terminal: want ErrUnavailable, got %v", err)
				}
				requireNoAbsenceSentinel(t, err)
			}
			if result.Message != nil || f.calls.Load() != 1 {
				t.Errorf("NXDOMAIN alias query returned positive payload or followed target: payload=%+v calls=%d",
					result.Message, f.calls.Load())
			}
			requireDrained(t, client)
		})
	}
}

func TestSOANegativeProofRequiresLabelAncestryINETAndRecursion(t *testing.T) {
	for _, code := range []dnsmessage.RCode{dnsmessage.RCodeNameError, dnsmessage.RCodeSuccess} {
		for _, test := range []struct {
			label string
			zone  string
			class dnsmessage.Class
			ra    bool
			valid bool
		}{
			{"parent zone", "child.test.", dnsmessage.ClassINET, true, true},
			{"exact owner", "deep.child.test.", dnsmessage.ClassINET, true, true},
			{"root zone", ".", dnsmessage.ClassINET, true, true},
			{"text suffix not label ancestor", "ild.test.", dnsmessage.ClassINET, true, false},
			{"descendant not ancestor", "leaf.deep.child.test.", dnsmessage.ClassINET, true, false},
			{"non-IN SOA", "child.test.", dnsmessage.ClassCHAOS, true, false},
			{"recursion unavailable", "child.test.", dnsmessage.ClassINET, false, false},
		} {
			t.Run(fmt.Sprintf("negative=%d/%s", code, test.label), func(t *testing.T) {
				f := newWireFixture(t, func(_ context.Context, request wireRequest) ([]byte, error) {
					message := reply(request)
					message.RCode = code
					message.RecursionAvailable = test.ra
					proof := resource(test.zone, dnsmessage.TypeSOA, &dnsmessage.SOAResource{
						NS: name("ns.test."), MBox: name("admin.test."), Serial: 1, MinTTL: 60,
					})
					proof.Header.Class = test.class
					message.Authorities = []dnsmessage.Resource{proof}
					return pack(t, message), nil
				})
				client := fixtureClient(t, f, nil)
				result, err := client.Query(t.Context(), "deep.child.test", dnsmessage.TypeA)
				if test.valid {
					want := dns.ErrNoData
					if code == dnsmessage.RCodeNameError {
						want = dns.ErrNotFound
					}
					requireError(t, err, want)
					if errors.Is(err, dns.ErrUnavailable) {
						t.Errorf("valid negative proof matches unavailability: %v", err)
					}
					requireHealthy(t, client)
				} else {
					requireError(t, err, dns.ErrUnavailable)
					requireNoAbsenceSentinel(t, err)
				}
				if result.Message != nil || f.calls.Load() != 1 {
					t.Errorf("SOA proof validation returned payload or extra work: payload=%+v calls=%d",
						result.Message, f.calls.Load())
				}
				requireDrained(t, client)
			})
		}
	}
}

func TestIdenticalCNAMERecordsDoNotConsumeDuplicateAliasSteps(t *testing.T) {
	f := newWireFixture(t, func(_ context.Context, request wireRequest) ([]byte, error) {
		message := reply(request)
		alias := resource("duplicates.test.", dnsmessage.TypeCNAME,
			&dnsmessage.CNAMEResource{CNAME: name("terminal.test.")})
		var terminal dnsmessage.Resource
		if request.Message.Questions[0].Type == dnsmessage.TypeA {
			terminal = resource("terminal.test.", dnsmessage.TypeA, &dnsmessage.AResource{A: [4]byte{192, 0, 2, 80}})
		} else {
			terminal = resource("terminal.test.", dnsmessage.TypeAAAA,
				&dnsmessage.AAAAResource{AAAA: netip.MustParseAddr("2001:db8::80").As16()})
		}
		message.Answers = []dnsmessage.Resource{alias, alias, terminal}
		return pack(t, message), nil
	})
	client := fixtureClient(t, f, func(o *dns.Options) { o.MaxAliases = 2 })
	result, err := client.LookupHost(t.Context(), "duplicates.test")
	if err != nil || result.Canonical != "terminal.test." || len(result.Addresses) != 2 || f.calls.Load() != 2 {
		t.Fatalf("identical CNAME duplicates were conflicting, double charged, or requeried: %+v err=%v calls=%d",
			result, err, f.calls.Load())
	}
	requireDrained(t, client)
}

func TestInPacketAliasLoopsFailWithoutTargetQueriesOrSubsets(t *testing.T) {
	for _, lookup := range []string{"host", "SRV"} {
		t.Run(lookup, func(t *testing.T) {
			f := newWireFixture(t, func(_ context.Context, request wireRequest) ([]byte, error) {
				owner := request.Message.Questions[0].Name.String()
				message := reply(request)
				message.Answers = []dnsmessage.Resource{
					resource(owner, dnsmessage.TypeCNAME, &dnsmessage.CNAMEResource{CNAME: name("loop.test.")}),
					resource("loop.test.", dnsmessage.TypeCNAME, &dnsmessage.CNAMEResource{CNAME: name(owner)}),
				}
				return pack(t, message), nil
			})
			client := fixtureClient(t, f, nil)
			if lookup == "host" {
				result, err := client.LookupHost(t.Context(), "cyclic.test")
				if err == nil || len(result.Addresses) != 0 {
					t.Errorf("in-packet host cycle yielded subset/success: %+v err=%v", result, err)
				}
			} else {
				result, err := client.LookupSRV(t.Context(), "_service._tcp.cyclic.test")
				if err == nil || len(result.Records) != 0 {
					t.Errorf("in-packet SRV cycle yielded subset/success: %+v err=%v", result, err)
				}
			}
			for len(f.requests) > 0 {
				if request := nextRequest(t, f); request.Message.Questions[0].Name.String() == "loop.test." {
					t.Errorf("validated in-packet cycle caused extra target query: %+v", request.Message.Questions)
				}
			}
			if f.calls.Load() > 2 {
				t.Errorf("in-packet cycle used unbounded family/alias work: %d", f.calls.Load())
			}
			requireDrained(t, client)
		})
	}
}

func TestHostAliasBudgetIsSharedAcrossFamilies(t *testing.T) {
	for _, limit := range []int{3, 4} {
		t.Run(fmt.Sprintf("MaxAliases=%d", limit), func(t *testing.T) {
			f := newWireFixture(t, func(_ context.Context, request wireRequest) ([]byte, error) {
				message := reply(request)
				var terminal dnsmessage.Resource
				if request.Message.Questions[0].Type == dnsmessage.TypeA {
					terminal = resource("terminal.test.", dnsmessage.TypeA, &dnsmessage.AResource{A: [4]byte{192, 0, 2, 80}})
				} else {
					terminal = resource("terminal.test.", dnsmessage.TypeAAAA,
						&dnsmessage.AAAAResource{AAAA: netip.MustParseAddr("2001:db8::80").As16()})
				}
				message.Answers = []dnsmessage.Resource{
					resource("budget.test.", dnsmessage.TypeCNAME, &dnsmessage.CNAMEResource{CNAME: name("middle.test.")}),
					resource("middle.test.", dnsmessage.TypeCNAME, &dnsmessage.CNAMEResource{CNAME: name("terminal.test.")}),
					terminal,
				}
				return pack(t, message), nil
			})
			client := fixtureClient(t, f, func(o *dns.Options) { o.MaxAliases = limit })
			result, err := client.LookupHost(t.Context(), "budget.test")
			if limit == 3 {
				requireError(t, err, dns.ErrCapacity)
				if len(result.Addresses) != 0 {
					t.Errorf("shared alias budget returned partial host: %+v", result)
				}
			} else if err != nil || len(result.Addresses) != 2 || result.Canonical != "terminal.test." {
				t.Errorf("exact combined alias budget rejected complete families: %+v err=%v", result, err)
			}
			if f.calls.Load() != 2 {
				t.Errorf("in-packet family alias accounting added target wire work: calls=%d", f.calls.Load())
			}
			requireDrained(t, client)
		})
	}
}

func TestOldHealthCompletionCannotOverwriteNewerPositiveEvidence(t *testing.T) {
	for _, failure := range []string{"transport", "protocol", "timeout"} {
		t.Run(failure, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				oldStarted := make(chan struct{})
				releaseOld := make(chan struct{})
				var releaseOnce sync.Once
				t.Cleanup(func() { releaseOnce.Do(func() { close(releaseOld) }) })
				f := newWireFixture(t, func(ctx context.Context, request wireRequest) ([]byte, error) {
					if request.Message.Questions[0].Name.String() != "older.test." {
						return positive(t, request), nil
					}
					close(oldStarted)
					select {
					case <-releaseOld:
					case <-ctx.Done():
						return nil, ctx.Err()
					}
					if failure == "transport" {
						return nil, io.ErrUnexpectedEOF
					}
					if failure == "timeout" {
						<-ctx.Done()
						return nil, ctx.Err()
					}
					message := reply(request)
					message.ID++
					return pack(t, message), nil
				})
				client := fixtureClient(t, f, func(o *dns.Options) {
					if failure == "timeout" {
						o.AttemptTimeout = 100 * time.Millisecond
					}
				})
				old := startAQuery(t.Context(), client, "older.test")
				waitSignal(t, oldStarted, "older health-producing attempt")
				newer, err := client.Query(t.Context(), "newer.test", dnsmessage.TypeA)
				requirePositive(t, queryOutcome{newer, err})
				requireHealthy(t, client)
				releaseOnce.Do(func() { close(releaseOld) })
				outcome := finishQuery(t, old)
				requireError(t, outcome.err, dns.ErrUnavailable)
				if outcome.result.Message != nil {
					t.Fatal("older failing operation returned payload")
				}
				requireHealthy(t, client)
				if f.calls.Load() != 2 {
					t.Errorf("health ordering fixture did not perform independent operations: calls=%d", f.calls.Load())
				}
				requireDrained(t, client)
			})
		})
	}
}

func TestMalformedServerResponseNamesDoNotMatchInvalidOptions(t *testing.T) {
	for _, lookup := range []string{"host alias", "SRV alias", "SRV target"} {
		for _, target := range []string{"bad name.test.", "caf\u00e9.test."} {
			t.Run(fmt.Sprintf("%s/target=%q", lookup, target), func(t *testing.T) {
				f := newWireFixture(t, func(_ context.Context, request wireRequest) ([]byte, error) {
					question := request.Message.Questions[0]
					message := reply(request)
					if lookup == "SRV target" {
						message.Answers = []dnsmessage.Resource{resource(question.Name.String(), dnsmessage.TypeSRV,
							&dnsmessage.SRVResource{Target: name(target), Port: 1389, Priority: 7, Weight: 11})}
					} else {
						message.Answers = []dnsmessage.Resource{resource(question.Name.String(), dnsmessage.TypeCNAME,
							&dnsmessage.CNAMEResource{CNAME: name(target)})}
					}
					return pack(t, message), nil
				})
				client := fixtureClient(t, f, nil)
				var err error
				if lookup == "host alias" {
					var result dns.HostResult
					result, err = client.LookupHost(t.Context(), "valid.test")
					if len(result.Addresses) != 0 {
						t.Errorf("malformed server alias yielded host subset: %+v", result)
					}
				} else {
					var result dns.SRVResult
					result, err = client.LookupSRV(t.Context(), "_service._tcp.valid.test")
					if len(result.Records) != 0 {
						t.Errorf("malformed server alias/target yielded SRV subset: %+v", result)
					}
				}
				if !errors.Is(err, dns.ErrMalformed) {
					t.Errorf("invalid name originated in DNS response: want ErrMalformed, got %v", err)
				}
				if errors.Is(err, dns.ErrInvalidOptions) {
					t.Errorf("valid caller input misclassified as ErrInvalidOptions for server target %q: %v", target, err)
				}
				requireNoAbsenceSentinel(t, err)
				for len(f.requests) > 0 {
					request := nextRequest(t, f)
					if request.Message.Questions[0].Name.String() == target {
						t.Errorf("malformed server name was followed on wire: %+v", request.Message.Questions)
					}
				}
				requireDrained(t, client)
			})
		}
	}
}
