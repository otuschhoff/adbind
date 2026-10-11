package nettest

import (
	"net"
	"testing"
)

func TestListenPairOwnsBothTransportsAndReleases(t *testing.T) {
	tcp, udp := ListenPair(t)
	address := tcp.Addr().String()
	if udp.LocalAddr().String() != address {
		t.Fatal("fixture ports differ", address, udp.LocalAddr())
	}
	if duplicate, err := net.Listen("tcp4", address); err == nil {
		duplicate.Close()
		t.Fatal("TCP reservation did not exclude duplicate owner")
	}
	if duplicate, err := net.ListenPacket("udp4", address); err == nil {
		duplicate.Close()
		t.Fatal("UDP reservation did not exclude duplicate owner")
	}
	tcp.Close()
	udp.Close()
	reopenedTCP, err := net.Listen("tcp4", address)
	if err != nil {
		t.Fatal("TCP fixture retained ownership", err)
	}
	defer reopenedTCP.Close()
	reopenedUDP, err := net.ListenPacket("udp4", address)
	if err != nil {
		t.Fatal("UDP fixture retained ownership", err)
	}
	defer reopenedUDP.Close()
}
