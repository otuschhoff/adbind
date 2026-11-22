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
	address, ok := tcp.Addr().(*net.TCPAddr)
	if !ok {
		t.Fatal("expected TCP listener address")
	}
	if !address.IP.IsLoopback() || address.IP.Equal(net.IPv4(127, 0, 0, 1)) {
		t.Fatal("fixture did not select isolated loopback", address)
	}
	if err := tcp.Close(); err != nil {
		t.Fatal(err)
	}
	if err := udp.Close(); err != nil {
		t.Fatal(err)
	}
	competingTCPAddress, ok := competingTCP.Addr().(*net.TCPAddr)
	if !ok {
		t.Fatal("expected competing TCP listener address")
	}
	competingUDPAddress, ok := competingUDP.LocalAddr().(*net.UDPAddr)
	if !ok {
		t.Fatal("expected competing UDP listener address")
	}
	address.Port = competingTCPAddress.Port
	if address.Port != competingUDPAddress.Port {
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
	address, ok := listener.Addr().(*net.TCPAddr)
	if !ok {
		t.Fatal("expected TCP listener address")
	}
	if !address.IP.IsLoopback() || address.IP.Equal(net.IPv4(127, 0, 0, 1)) {
		t.Fatal("fixture did not select isolated loopback", address)
	}
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}
	competingAddress, ok := competing.Addr().(*net.TCPAddr)
	if !ok {
		t.Fatal("expected competing TCP listener address")
	}
	address.Port = competingAddress.Port
	replacement, err := net.Listen("tcp4", address.String())
	if err != nil {
		t.Fatal("default-loopback competitor stole TCP handoff", err)
	}
	defer closeReservation(t, replacement, "replacement TCP")
}
