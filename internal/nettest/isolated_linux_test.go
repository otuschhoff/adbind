package nettest

import (
	"net"
	"testing"
)

func TestIsolatedPairHandoffCannotBeStolenOnDefaultLoopback(t *testing.T) {
	competingTCP, competingUDP := ListenPair(t)
	tcp, udp := ListenIsolatedPair(t)
	address := tcp.Addr().(*net.TCPAddr)
	if !address.IP.IsLoopback() || address.IP.Equal(net.IPv4(127, 0, 0, 1)) {
		t.Fatal("fixture did not select isolated loopback", address)
	}
	tcp.Close()
	udp.Close()
	address.Port = competingTCP.Addr().(*net.TCPAddr).Port
	if address.Port != competingUDP.LocalAddr().(*net.UDPAddr).Port {
		t.Fatal("competing transport namespaces differ")
	}
	replacementTCP, err := net.Listen("tcp4", address.String())
	if err != nil {
		t.Fatal("default-loopback competitor stole TCP handoff", err)
	}
	defer replacementTCP.Close()
	replacementUDP, err := net.ListenPacket("udp4", address.String())
	if err != nil {
		t.Fatal("default-loopback competitor stole UDP handoff", err)
	}
	defer replacementUDP.Close()
}

func TestIsolatedTCPHandoffCannotBeStolenOnDefaultLoopback(t *testing.T) {
	competing, _ := ListenPair(t)
	listener := ListenIsolatedTCP(t)
	address := listener.Addr().(*net.TCPAddr)
	if !address.IP.IsLoopback() || address.IP.Equal(net.IPv4(127, 0, 0, 1)) {
		t.Fatal("fixture did not select isolated loopback", address)
	}
	listener.Close()
	address.Port = competing.Addr().(*net.TCPAddr).Port
	replacement, err := net.Listen("tcp4", address.String())
	if err != nil {
		t.Fatal("default-loopback competitor stole TCP handoff", err)
	}
	defer replacement.Close()
}
