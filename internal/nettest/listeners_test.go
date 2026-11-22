package nettest

import (
	"net"
	"testing"
)

func TestListenPairOwnsBothTransportsAndReleases(t *testing.T) {
	tcp, udp := ListenPair(t)
	if tcp == nil || udp == nil {
		t.Fatal("paired reservation returned a nil socket")
	}
	address := tcp.Addr().String()
	if udp.LocalAddr().String() != address {
		t.Fatal("fixture ports differ", address, udp.LocalAddr())
	}
	if duplicate, err := net.Listen("tcp4", address); err == nil {
		closeReservation(t, duplicate, "duplicate TCP")
		t.Fatal("TCP reservation did not exclude duplicate owner")
	}
	if duplicate, err := net.ListenPacket("udp4", address); err == nil {
		closeReservation(t, duplicate, "duplicate UDP")
		t.Fatal("UDP reservation did not exclude duplicate owner")
	}
	if err := tcp.Close(); err != nil {
		t.Fatal(err)
	}
	if err := udp.Close(); err != nil {
		t.Fatal(err)
	}
	reopenedTCP, err := net.Listen("tcp4", address)
	if err != nil {
		t.Fatal("TCP fixture retained ownership", err)
	}
	defer closeReservation(t, reopenedTCP, "reopened TCP")
	reopenedUDP, err := net.ListenPacket("udp4", address)
	if err != nil {
		t.Fatal("UDP fixture retained ownership", err)
	}
	defer closeReservation(t, reopenedUDP, "reopened UDP")
}
