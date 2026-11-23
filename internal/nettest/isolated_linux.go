package nettest

import (
	"crypto/rand"
	"net"
	"testing"
)

// ListenIsolatedPair keeps an executable's bind handoff out of the shared
// 127.0.0.1 namespace. Linux routes the entire 127/8 block without host changes.
func ListenIsolatedPair(t testing.TB) (net.Listener, *net.UDPConn) {
	t.Helper()
	return listenPair(t, isolatedAddress(t))
}

// ListenIsolatedTCP opens a TCP listener on a randomized loopback alias.
func ListenIsolatedTCP(t testing.TB) net.Listener {
	t.Helper()
	listener, err := net.Listen("tcp4", net.JoinHostPort(isolatedAddress(t).String(), "0"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closeReservation(t, listener, "TCP") })
	return listener
}

func isolatedAddress(t testing.TB) net.IP {
	t.Helper()
	var address [3]byte
	if _, err := rand.Read(address[:]); err != nil {
		t.Fatal(err)
	}
	return net.IPv4(127, 1+address[0]%254, 1+address[1]%254, 1+address[2]%254)
}
