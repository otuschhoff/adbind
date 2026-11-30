// Package nettest provides isolated-network and listener lifecycle test fixtures.
package nettest

import (
	"context"
	"encoding/binary"
	"errors"
	"math"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/pkg/netutil"
)

func frameFixturePacket(t *testing.T, packet []byte, headerBytes int) []byte {
	t.Helper()
	var header [4]byte
	size := len(packet)
	switch headerBytes {
	case 2:
		if size > math.MaxUint16 {
			t.Fatalf("fixture payload too large for 16-bit framing: %d bytes", size)
			return nil
		}
		binary.BigEndian.PutUint16(header[:2], uint16(size))
	case 4:
		if uint64(size) > math.MaxUint32 {
			t.Fatalf("fixture payload too large for 32-bit framing: %d bytes", size)
			return nil
		}
		binary.BigEndian.PutUint32(header[:], uint32(size))
	default:
		t.Fatal("unsupported fixture framing")
		return nil
	}
	return append(header[:headerBytes:headerBytes], packet...)
}

// ListenerDrainFixture captures one adapter listener lifecycle for contract tests.
type ListenerDrainFixture struct {
	Guard        *netutil.LoopGuard
	Address      string
	Close        func() error
	Done         <-chan error
	Work         *netutil.Work
	FrameBytes   int
	RequestBytes int64
}

// CheckListenerDrain runs the same lifecycle contract through real adapter
// sockets. Frame width and retained bytes are deliberately protocol-specific.
func CheckListenerDrain(t *testing.T, start func(*testing.T, string, netutil.Limits, func(context.Context)) ListenerDrainFixture) {
	t.Helper()
	for _, transport := range []string{"udp", "tcp", "legacy"} {
		for _, cooperative := range []bool{true, false} {
			name := transport + "/cooperative"
			if !cooperative {
				name = transport + "/late-worker"
			}
			t.Run(name, func(t *testing.T) {
				checkListenerDrain(t, start, transport, cooperative)
			})
		}
	}
}

func checkListenerDrain(
	t *testing.T,
	start func(*testing.T, string, netutil.Limits, func(context.Context)) ListenerDrainFixture,
	transport string,
	cooperative bool,
) {
	t.Helper()
	entered, released := make(chan struct{}), make(chan struct{})
	var release sync.Once
	unblock := func() { release.Do(func() { close(released) }) }
	limits := netutil.Limits{MaxConnections: 1, MaxWorkers: 1, MaxBytes: 32 << 20, ShutdownTimeout: 50 * time.Millisecond}
	fixture := start(t, transport, limits, func(ctx context.Context) {
		close(entered)
		if cooperative {
			<-ctx.Done()
		} else {
			<-released
		}
	})
	t.Cleanup(func() {
		unblock()
		if err := fixture.Close(); err != nil {
			t.Error("cleanup drain failed", err)
		}
	})
	network := transport
	if network == "legacy" {
		network = "udp"
	}
	conn := publishDrainRequest(t, fixture, network, entered)
	rejectedBeforeDrain := checkDrainAdmission(t, fixture, transport, network, limits.MaxBytes)
	checkConcurrentDrain(t, fixture, cooperative)
	checkDrainTermination(t, fixture, transport, network, cooperative)
	if network == "tcp" {
		if _, err := conn.Read(make([]byte, 1)); !clientPolicyClosed(err) {
			t.Fatal("shutdown retained the client socket", err)
		}
	}
	unblock()
	checkDrainRejoin(t, fixture, transport, network, rejectedBeforeDrain)
}

func publishDrainRequest(t *testing.T, fixture ListenerDrainFixture, network string, entered <-chan struct{}) net.Conn {
	t.Helper()
	conn, err := net.DialTimeout(network, fixture.Address, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := conn.Close(); err != nil {
			t.Error(err)
		}
	})
	if err := conn.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	packet := []byte{1}
	if network == "tcp" {
		packet = frameFixturePacket(t, packet, fixture.FrameBytes)
	}
	if n, err := conn.Write(packet); err != nil || n != len(packet) {
		t.Fatal("request publication failed", n, err)
	}
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		t.Fatal("adapter did not admit request")
	}
	return conn
}

func checkDrainAdmission(t *testing.T, fixture ListenerDrainFixture, transport, network string, maxBytes int64) uint64 {
	t.Helper()
	admitted := fixture.Work.Admission()
	wantConnections := 0
	if network == "tcp" {
		wantConnections = 1
	}
	if admitted.Connections != wantConnections || admitted.Workers != 1 || admitted.ReservedBytes != fixture.RequestBytes || admitted.QueueDepth != 0 {
		t.Fatalf("admission changed: %+v", admitted)
	}
	if fixture.Work.Acquire(maxBytes) {
		fixture.Work.Release(maxBytes)
		t.Fatal("retention budget exceeded")
	}
	if transport != "legacy" && fixture.Guard.Control(network, fixture.Address, nil) == nil {
		t.Fatal("live endpoint lost recursion exclusion")
	}
	return admitted.RejectedWork
}

func checkConcurrentDrain(t *testing.T, fixture ListenerDrainFixture, cooperative bool) {
	t.Helper()
	const callers = 4
	results := make(chan error, callers)
	for range callers {
		go func() { results <- fixture.Close() }()
	}
	for range callers {
		select {
		case err := <-results:
			if cooperative && err != nil || !cooperative && err == nil {
				t.Fatal("shutdown failure classification changed", err)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("concurrent Close did not return")
		}
	}
	if !errors.Is(fixture.Work.Context.Err(), context.Canceled) {
		t.Fatal("shutdown did not cancel work")
	}
}

func checkDrainTermination(t *testing.T, fixture ListenerDrainFixture, transport, network string, cooperative bool) {
	t.Helper()
	if transport == "legacy" {
		if fixture.Done != nil {
			t.Fatal("legacy caller gained endpoint supervision")
		}
		return
	}
	select {
	case err := <-fixture.Done:
		if !errors.Is(err, net.ErrClosed) {
			t.Fatal("socket termination classification changed", err)
		}
	default:
		t.Fatal("endpoint terminal signal missing after loop drain")
	}
	if !cooperative && fixture.Guard.Control(network, fixture.Address, nil) == nil {
		t.Fatal("timed-out owner released recursion exclusion")
	}
}

func checkDrainRejoin(t *testing.T, fixture ListenerDrainFixture, transport, network string, rejectedBeforeDrain uint64) {
	t.Helper()
	if err := fixture.Close(); err != nil {
		t.Fatal("late completion did not allow a clean rejoin", err)
	}
	if transport != "legacy" {
		if err := fixture.Guard.Control(network, fixture.Address, nil); err != nil {
			t.Fatal("clean drain retained recursion exclusion", err)
		}
	}
	if fixture.Work.Acquire(0) {
		fixture.Work.Release(0)
		t.Fatal("admission reopened after drain")
	}
	final := fixture.Work.Admission()
	if !final.Stopped || final.Connections != 0 || final.Workers != 0 || final.ReservedBytes != 0 ||
		final.RejectedWork != rejectedBeforeDrain+2 || final.QueueDepth != 0 {
		t.Fatalf("drained metrics changed: %+v", final)
	}
}
