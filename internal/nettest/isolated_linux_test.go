package nettest

import (
	"net"
	"testing"
)

func TestIsolatedPairHandoffCannotBeStolenOnDefaultLoopback(t *testing.T) {
	competingTCP, competingUDP := ListenPair(t)
	tcp, udp := ListenIsolatedPair(t)
	if competingTCP == nil || competingUDP == nil || tcp == nil || udp == nil {
		t.Fatal("paired reservation returned a nil socket")
	}
	address := tcp.Addr().(*net.TCPAddr)
	if !address.IP.IsLoopback() || address.IP.Equal(net.IPv4(127, 0, 0, 1)) {
		t.Fatal("fixture did not select isolated loopback", address)
	}
	if err := tcp.Close(); err != nil {
		t.Fatal(err)
	}
	if err := udp.Close(); err != nil {
		t.Fatal(err)
	}
	address.Port = competingTCP.Addr().(*net.TCPAddr).Port
	if address.Port != competingUDP.LocalAddr().(*net.UDPAddr).Port {
		t.Fatal("competing transport namespaces differ")
	}
	replacementTCP, err := net.Listen("tcp4", address.String())
	if err != nil {
		t.Fatal("default-loopback competitor stole TCP handoff", err)
	}
	defer closeReservation(t, replacementTCP, "replacement TCP")
	replacementUDP, err := net.ListenPacket("udp4", address.String())
	if err != nil {
		t.Fatal("default-loopback competitor stole UDP handoff", err)
	}
	defer closeReservation(t, replacementUDP, "replacement UDP")
}

func TestIsolatedTCPHandoffCannotBeStolenOnDefaultLoopback(t *testing.T) {
	competing, _ := ListenPair(t)
	listener := ListenIsolatedTCP(t)
	if competing == nil || listener == nil {
		t.Fatal("TCP reservation returned a nil listener")
	}
	address := listener.Addr().(*net.TCPAddr)
	if !address.IP.IsLoopback() || address.IP.Equal(net.IPv4(127, 0, 0, 1)) {
		t.Fatal("fixture did not select isolated loopback", address)
	}
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}
	address.Port = competing.Addr().(*net.TCPAddr).Port
	replacement, err := net.Listen("tcp4", address.String())
	if err != nil {
		t.Fatal("default-loopback competitor stole TCP handoff", err)
	}
	defer closeReservation(t, replacement, "replacement TCP")
}
