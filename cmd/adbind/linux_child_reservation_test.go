//go:build linux

package main

import (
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
