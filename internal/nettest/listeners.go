// Package nettest provides owned loopback sockets for transport fixtures.
package nettest

import (
	"crypto/rand"
	"fmt"
	"math/big"
	"net"
	"testing"
)

// ListenPair reserves the same IPv4 loopback port in both transport namespaces.
func ListenPair(t testing.TB) (net.Listener, *net.UDPConn) {
	t.Helper()
	return listenPair(t, net.IPv4(127, 0, 0, 1))
}

func listenPair(t testing.TB, host net.IP) (net.Listener, *net.UDPConn) {
	t.Helper()
	var last error
	for range 64 {
		number, err := rand.Int(rand.Reader, big.NewInt(40000))
		if err != nil {
			t.Fatal(err)
		}
		port := 20000 + int(number.Int64())
		udp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: host, Port: port})
		if err != nil {
			last = err
			t.Logf("retrying paired fixture UDP reservation: %v", err)
			continue
		}
		tcp, err := net.Listen("tcp4", net.JoinHostPort(host.String(), fmt.Sprint(port)))
		if err != nil {
			udp.Close()
			last = err
			t.Logf("retrying paired fixture TCP reservation: %v", err)
			continue
		}
		t.Cleanup(func() { tcp.Close(); udp.Close() })
		return tcp, udp
	}
	t.Fatalf("no common loopback TCP/UDP port after 64 randomized attempts: %v", last)
	return nil, nil
}
