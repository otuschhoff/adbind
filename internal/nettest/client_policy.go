package nettest

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// CheckClientPolicy exercises the actual adapter sockets, including denial
// while admission is full. Only loopback addresses are bound or contacted.
func CheckClientPolicy(t *testing.T, start func(*testing.T, string, netip.AddrPort, []netip.Prefix, func([]byte) []byte) ListenerDrainFixture) {
	t.Helper()
	for _, family := range []struct {
		name, host, denied string
		bits               int
	}{
		{"ipv4", "127.0.0.1", "192.0.2.0/24", 32},
		{"ipv6", "::1", "2001:db8::/32", 128},
	} {
		for _, transport := range []string{"tcp", "udp"} {
			for _, policy := range []struct {
				name    string
				allowed []netip.Prefix
				accept  bool
				full    bool
			}{
				{name: "default-loopback", accept: true},
				{name: "explicit-allow", allowed: []netip.Prefix{netip.PrefixFrom(netip.MustParseAddr(family.host), family.bits)}, accept: true},
				{name: "explicit-deny", allowed: []netip.Prefix{netip.MustParsePrefix(family.denied)}},
				{name: "deny-before-admission", allowed: []netip.Prefix{netip.MustParsePrefix(family.denied)}, full: true},
			} {
				t.Run(family.name+"/"+transport+"/"+policy.name, func(t *testing.T) {
					network := transport + "4"
					if family.bits == 128 {
						network = transport + "6"
					}
					address := reserveClientPolicyAddress(t, network, family.host)
					var calls atomic.Int32
					fixture := start(t, transport, address, policy.allowed, func(packet []byte) []byte {
						calls.Add(1)
						return bytes.Clone(packet)
					})
					t.Cleanup(func() {
						if err := fixture.Close(); err != nil {
							t.Error("policy fixture drain failed", err)
						}
					})
					release := func() {}
					if policy.full {
						left, right := net.Pipe()
						connectionHeld, workerHeld := false, false
						release = func() {
							if workerHeld {
								fixture.Work.Release(1)
								workerHeld = false
							}
							if connectionHeld {
								fixture.Work.Remove(left)
								connectionHeld = false
							} else if err := left.Close(); err != nil {
								t.Error(err)
							}
							if err := right.Close(); err != nil {
								t.Error(err)
							}
						}
						t.Cleanup(release)
						if !fixture.Work.Add(left) {
							t.Fatal("cannot occupy connection budget")
						}
						connectionHeld = true
						if !fixture.Work.Acquire(1) {
							t.Fatal("cannot occupy worker budget")
						}
						workerHeld = true
					}
					before := fixture.Work.Admission()
					clientPolicyExchange(t, network, address, "", fixture.FrameBytes, policy.accept, []byte{7, 0, 9})
					if !policy.accept {
						if transport == "tcp" {
							clientPolicyExchange(t, network, address, "", fixture.FrameBytes, false, nil)
						}
						if got := fixture.Work.Admission(); got != before {
							t.Errorf("denied peer reached admission: before=%+v after=%+v", before, got)
						}
					}
					select {
					case err := <-fixture.Done:
						t.Fatal("client policy stopped the endpoint", err)
					default:
					}
					release()
					if err := fixture.Close(); err != nil {
						t.Fatal(err)
					}
					wantCalls := int32(0)
					if policy.accept {
						wantCalls = 1
					}
					if calls.Load() != wantCalls {
						t.Errorf("handler/upstream dispatch count=%d want=%d", calls.Load(), wantCalls)
					}
					final := fixture.Work.Admission()
					if !final.Stopped || final.Connections != 0 || final.Workers != 0 || final.ReservedBytes != 0 {
						t.Fatalf("client policy left owned work behind: %+v", final)
					}
				})
			}
		}
	}
	for _, transport := range []string{"tcp", "udp"} {
		t.Run("mixed-clients/"+transport, func(t *testing.T) {
			network := transport + "4"
			address := reserveClientPolicyAddress(t, network, "127.0.0.1")
			var calls atomic.Int32
			fixture := start(t, transport, address, []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}, func(packet []byte) []byte {
				calls.Add(1)
				if !bytes.Equal(packet, []byte{2}) {
					t.Error("denied payload reached handler/upstream", packet)
				}
				return bytes.Clone(packet)
			})
			t.Cleanup(func() {
				if err := fixture.Close(); err != nil {
					t.Error(err)
				}
			})
			before := fixture.Work.Admission()
			clientPolicyExchange(t, network, address, "127.0.0.2", fixture.FrameBytes, false, []byte{1})
			if got := fixture.Work.Admission(); got != before {
				t.Fatalf("denied peer changed endpoint admission: %+v", got)
			}
			clientPolicyExchange(t, network, address, "127.0.0.1", fixture.FrameBytes, true, []byte{2})
			if err := fixture.Close(); err != nil {
				t.Fatal(err)
			}
			if calls.Load() != 1 {
				t.Fatal("denial broke subsequent allowed traffic or dispatched denied work", calls.Load())
			}
		})
	}
}

func clientPolicyExchange(t *testing.T, network string, address netip.AddrPort, source string, frameBytes int, accept bool, packet []byte) {
	t.Helper()
	tcp := network == "tcp4" || network == "tcp6"
	dialer := net.Dialer{Timeout: time.Second}
	if source != "" {
		if tcp {
			dialer.LocalAddr = &net.TCPAddr{IP: net.ParseIP(source)}
		} else {
			dialer.LocalAddr = &net.UDPAddr{IP: net.ParseIP(source)}
		}
	}
	conn, err := dialer.DialContext(context.Background(), network, address.String())
	if err != nil {
		if source == "127.0.0.2" && errors.Is(err, syscall.EADDRNOTAVAIL) {
			t.Skipf("alternate loopback source unavailable: %v", err)
		}
		t.Fatal(err)
	}
	defer func() {
		if closeErr := conn.Close(); closeErr != nil {
			t.Error(closeErr)
		}
	}()
	if deadlineErr := conn.SetDeadline(time.Now().Add(3 * time.Second)); deadlineErr != nil {
		t.Fatal(deadlineErr)
	}
	wire := packet
	if tcp {
		wire = frameFixturePacket(t, packet, frameBytes)
	}
	if packet != nil {
		writeClientPolicyPacket(t, conn, wire, !accept && tcp)
	}
	reply := make([]byte, len(wire)+1)
	if accept {
		var n int
		if tcp {
			n, err = io.ReadFull(conn, reply[:len(wire)])
		} else {
			n, err = conn.Read(reply)
		}
		if err != nil || !bytes.Equal(reply[:n], wire) {
			t.Fatal("allowed request did not retain its payload/framing", reply[:n], err)
		}
		return
	}
	if readDeadlineErr := conn.SetReadDeadline(time.Now().Add(100 * time.Millisecond)); readDeadlineErr != nil {
		t.Fatal(readDeadlineErr)
	}
	n, err := conn.Read(reply)
	if tcp {
		if n != 0 || !clientPolicyClosed(err) {
			t.Error("denied TCP client was not closed before dispatch", n, err)
		}
	} else {
		var timeout net.Error
		if n != 0 || !errors.As(err, &timeout) || !timeout.Timeout() {
			t.Error("denied UDP packet was not silently dropped", n, err)
		}
	}
}

func writeClientPolicyPacket(t *testing.T, conn net.Conn, wire []byte, deniedTCP bool) {
	t.Helper()
	n, err := conn.Write(wire)
	if deniedTCP {
		if err != nil && !clientPolicyClosed(err) {
			t.Fatal("unexpected denied TCP write error", err)
		}
		return
	}
	if err != nil || n != len(wire) {
		t.Fatal("request publication failed", n, err)
	}
}

func reserveClientPolicyAddress(t *testing.T, network, host string) netip.AddrPort {
	t.Helper()
	if network == "tcp4" || network == "tcp6" {
		listener, err := net.Listen(network, net.JoinHostPort(host, "0"))
		if err != nil {
			failClientPolicyReservation(t, host, err)
			return netip.AddrPort{}
		}
		return releaseClientPolicyAddress(t, listener.Addr(), listener)
	}
	packet, err := net.ListenPacket(network, net.JoinHostPort(host, "0"))
	if err != nil {
		failClientPolicyReservation(t, host, err)
		return netip.AddrPort{}
	}
	return releaseClientPolicyAddress(t, packet.LocalAddr(), packet)
}

func failClientPolicyReservation(t *testing.T, host string, err error) {
	t.Helper()
	if host == "::1" && (errors.Is(err, syscall.EAFNOSUPPORT) || errors.Is(err, syscall.EADDRNOTAVAIL) || errors.Is(err, syscall.EPROTONOSUPPORT)) {
		t.Skipf("IPv6 loopback unavailable: %v", err)
	}
	t.Fatal(err)
}

func releaseClientPolicyAddress(t *testing.T, address net.Addr, closer io.Closer) netip.AddrPort {
	t.Helper()
	target, err := netip.ParseAddrPort(address.String())
	closeErr := closer.Close()
	if err != nil || closeErr != nil {
		t.Fatal("endpoint reservation failed", err, closeErr)
	}
	return target
}

func clientPolicyClosed(err error) bool {
	return errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) ||
		errors.Is(err, connectionReset) || errors.Is(err, connectionAborted) || errors.Is(err, syscall.EPIPE)
}
