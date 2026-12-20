//go:build linux

package adbind

import (
	"errors"
	"net"
	"syscall"
	"testing"
)

func TestLinuxChildReservationsExcludeForksUntilRelease(t *testing.T) {
	ldap, observe, release := reserveLinuxChildEndpoints(t)
	if syscall.ForkLock.TryLock() {
		syscall.ForkLock.Unlock()
		t.Error("child reservations allow unrelated forks to inherit their sockets")
	}

	release()
	release()
	if !syscall.ForkLock.TryLock() {
		t.Fatal("released child reservations retained the fork lock")
	}
	syscall.ForkLock.Unlock()
	for _, address := range []string{ldap.Addr().String(), observe.Addr().String()} {
		listener, err := net.Listen("tcp4", address)
		if err != nil {
			t.Fatal("released reservation is still bound", err)
		}
		if err := listener.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

func TestLinuxChildProxyReservationsExcludeForksUntilRelease(t *testing.T) {
	pairs, release := reserveLinuxChildProxyEndpoints(t)
	if syscall.ForkLock.TryLock() {
		syscall.ForkLock.Unlock()
		t.Error("proxy reservations allow concurrent forks to inherit TCP/UDP sockets")
	}
	release()
	release()
	if !syscall.ForkLock.TryLock() {
		t.Fatal("released proxy reservations retained the fork lock")
	}
	syscall.ForkLock.Unlock()
	if len(pairs) != 3 {
		t.Fatal("proxy reservations must own all three transport pairs")
	}
	for name, pair := range pairs {
		tcp, err := net.Listen("tcp4", pair.tcp.Addr().String())
		if err != nil {
			t.Fatal("released TCP reservation is still bound", name, err)
		}
		udpAddress, ok := pair.udp.LocalAddr().(*net.UDPAddr)
		if !ok {
			t.Fatal("UDP reservation has unexpected address type")
		}
		udp, err := net.ListenUDP("udp4", udpAddress)
		if err != nil {
			t.Fatal("released UDP reservation is still bound", name, errors.Join(err, tcp.Close()))
		}
		if err := tcp.Close(); err != nil {
			t.Fatal(err)
		}
		if err := udp.Close(); err != nil {
			t.Fatal(err)
		}
	}
}
