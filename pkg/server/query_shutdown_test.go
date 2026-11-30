//go:build linux

package server

import (
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/pkg/netutil"
)

func TestQueryEndpointStopInterruptsIOAndJoinsWorker(t *testing.T) {
	entered, drained := make(chan struct{}), make(chan struct{})
	endpoints := queryFixture(t, 1, func(ctx context.Context, conn net.Conn) error {
		close(entered)
		_, err := io.ReadFull(conn, make([]byte, 1))
		if err == nil || ctx.Err() == nil {
			return errors.New("shutdown did not interrupt IO and cancel context")
		}
		close(drained)
		return nil
	})
	set := runQueryFixture(t, endpoints, netutil.Limits{})
	queryDial(t, endpoints[0].Path)
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("worker did not enter IO")
	}
	if err := set.Stop(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-drained:
	default:
		t.Fatal("stop returned before worker released its lease")
	}
	if status := set.Snapshot()[0]; status.ServeErrors != 0 || status.Bound || status.Admission.Workers != 0 {
		t.Fatal("stop hid IO/cancellation failure", status)
	}
}

func TestQueryEndpointDrainTimeoutDoesNotClaimReleasedWork(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	endpoints := queryFixture(t, 1, func(context.Context, net.Conn) error {
		close(entered)
		<-release
		return nil
	})
	set, err := PrepareQueryEndpoints(nil, endpoints, netutil.Limits{ShutdownTimeout: 20 * time.Millisecond}, nil)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- set.Run(t.Context()) }()
	t.Cleanup(func() {
		close(release)
		waitQuery(t, func() bool { return set.Admission().Workers == 0 })
		select {
		case err := <-done:
			if err == nil || !strings.Contains(err.Error(), "shutdown exceeded") {
				t.Error("missing run drain error", err)
			}
		case <-time.After(5 * time.Second):
			t.Error("timed-out run leaked")
		}
	})
	queryDial(t, endpoints[0].Path)
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("worker not admitted")
	}
	if err := set.Stop(); err == nil || !strings.Contains(err.Error(), "shutdown exceeded") {
		t.Fatal("hung adapter drain reported success", err)
	}
	if status := set.Admission(); status.Workers != 1 || status.ReservedBytes != 128 || !status.Stopped {
		t.Fatal("drain timeout forged released resources", status)
	}
}

func TestQueryEndpointPermanentAcceptFailureCancelsWholeSet(t *testing.T) {
	permanent := errors.New("query accept failed")
	listener := &failingListener{
		failures:  []error{transientAcceptError{}, transientAcceptError{}, permanent},
		exhausted: make(chan struct{}), closed: make(chan struct{}),
	}
	set := &QueryEndpoints{work: netutil.NewWork(netutil.Limits{}), listeners: []*queryListener{{
		endpoint: QueryEndpoint{Name: "fixture"}, listener: listener, work: netutil.NewWork(netutil.Limits{}),
	}}}
	if err := set.Run(t.Context()); !errors.Is(err, permanent) {
		t.Fatal("query accept cause lost or retried indefinitely", err)
	}
	if !set.Admission().Stopped || listener.calls != 3 {
		t.Fatal("accept failure did not stop admission", set.Admission(), listener.calls)
	}
}

func TestQueryPeerRequiresKernelUnixCredentials(t *testing.T) {
	left, right := net.Pipe()
	defer closeSocketFixture(t, left)
	defer closeSocketFixture(t, right)
	if _, err := queryPeer(left); err == nil {
		t.Fatal("accepted non-kernel peer metadata")
	}
	if _, ok := QueryPeerFromContext(context.Background()); ok {
		t.Fatal("invented peer credentials")
	}
}

func TestQueryEndpointsRejectNilActivationWithoutPanic(t *testing.T) {
	endpoints := queryFixture(t, 1, func(context.Context, net.Conn) error { return nil })
	endpoints[0].ActivationName = "missing"
	for _, listener := range []net.Listener{nil, (*net.UnixListener)(nil)} {
		set, err := PrepareQueryEndpoints(nil, endpoints, netutil.Limits{}, map[string]net.Listener{"missing": listener})
		if err == nil {
			if stopErr := set.Stop(); stopErr != nil {
				t.Error(stopErr)
			}
			t.Fatal("nil activation was accepted")
		}
	}
}
