//go:build !windows

package reconfigure

import (
	"context"
	"encoding/binary"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/pkg/config"
	"github.com/otuschhoff/adbind/pkg/protocol"
	"github.com/otuschhoff/adbind/pkg/stats"
)

type testHandler struct {
	entered chan struct{}
	release chan struct{}
	value   uint32
}

func (handler *testHandler) HandleRequest(*protocol.WinbinddRequest) (*protocol.WinbinddResponse, error) {
	if handler.entered != nil {
		close(handler.entered)
		<-handler.release
	}
	return &protocol.WinbinddResponse{Result: handler.value}, nil
}

func testSource(version *atomic.Uint32) Source {
	return snapshotTestSource(func() Snapshot {
		var fingerprint [32]byte
		binary.LittleEndian.PutUint32(fingerprint[:], version.Load())
		return Snapshot{Config: &config.Config{ProtocolVersion: 33, Domain: config.DomainConfig{DNSDomain: "example.test"}, LDAP: config.LDAPConfig{UseTLS: true, BindDN: "synthetic", BindPassword: "synthetic"}}, Fingerprint: fingerprint}
	})
}

func TestBoundedCloseRetainsBlockedOwnerAndReportsCleanupError(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	failure := errors.New("synthetic cleanup failure")
	manager := New(func(context.Context, *config.Config) (Candidate, error) {
		return Candidate{Handler: &testHandler{}, Close: func() error {
			close(entered)
			<-release
			return failure
		}}, nil
	})
	var version atomic.Uint32
	version.Store(1)
	if err := manager.Reload(t.Context(), testSource(&version), false); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		close(release)
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if err := manager.Close(ctx); !errors.Is(err, failure) {
			t.Error("completed drain lost cleanup failure", err)
		}
	})
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	started := time.Now()
	if err := manager.Close(ctx); !errors.Is(err, context.DeadlineExceeded) || time.Since(started) > time.Second {
		t.Fatal("blocking destructor escaped close budget", err)
	}
	<-entered
	if !manager.Status().Closed || manager.Status().Retired != 1 {
		t.Fatal("timed-out close forgot owned resources", manager.Status())
	}
	select {
	case <-manager.lifecycle.Done():
	default:
		t.Fatal("close did not cancel lifecycle")
	}
}

func TestUnimplementedWindowsProfileCannotPrepareOrReplaceGeneration(t *testing.T) {
	var prepares atomic.Int32
	manager := New(func(context.Context, *config.Config) (Candidate, error) {
		prepares.Add(1)
		return Candidate{Handler: &testHandler{}}, nil
	})
	t.Cleanup(func() {
		if err := manager.Close(context.Background()); err != nil {
			t.Error(err)
		}
	})
	source := func(context.Context) (Snapshot, error) {
		return Snapshot{Config: &config.Config{Runtime: config.RuntimeConfig{Profile: config.WindowsProxyProfile}}}, nil
	}
	if err := manager.Reload(context.Background(), source, false); !errors.Is(err, config.ErrRuntimeUnsupported) || prepares.Load() != 0 || manager.Status().Generation != 0 {
		t.Fatal("unfinished runtime prepared initial resources", err)
	}
	var version atomic.Uint32
	version.Store(1)
	if err := manager.Reload(context.Background(), testSource(&version), false); err != nil {
		t.Fatal(err)
	}
	if err := manager.Reload(context.Background(), source, true); !errors.Is(err, config.ErrRuntimeUnsupported) || prepares.Load() != 1 || manager.Status().Generation != 1 {
		t.Fatal("unfinished runtime replaced active generation", err)
	}
}

func TestFailedReloadPreservesGenerationAndBorrowersDrain(t *testing.T) {
	var version atomic.Uint32
	version.Store(1)
	var closed atomic.Uint32
	blocked := &testHandler{entered: make(chan struct{}), release: make(chan struct{}), value: 1}
	manager := New(func(context.Context, *config.Config) (Candidate, error) {
		if version.Load() == 2 {
			return Candidate{}, errors.New("probe failed")
		}
		handler := &testHandler{value: version.Load()}
		if version.Load() == 1 {
			handler = blocked
		}
		return Candidate{Handler: handler, Close: func() error { closed.Add(1); return nil }}, nil
	})
	source := testSource(&version)
	if err := manager.Reload(context.Background(), source, false); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		if _, err := manager.HandleRequest(&protocol.WinbinddRequest{}); err != nil {
			t.Errorf("handle request: %v", err)
		}
	}()
	<-blocked.entered
	version.Store(2)
	if err := manager.Reload(context.Background(), source, false); err == nil || manager.Status().Generation != 1 || closed.Load() != 0 {
		t.Fatal("failed reload changed working generation")
	}
	version.Store(3)
	if err := manager.Reload(context.Background(), source, false); err != nil {
		t.Fatal(err)
	}
	response, err := manager.HandleRequest(&protocol.WinbinddRequest{})
	if err != nil || response.Result != 3 || closed.Load() != 0 || manager.Status().Retired != 1 {
		t.Fatal("atomic publication or borrowed retention failed")
	}
	close(blocked.release)
	<-done
	if closed.Load() != 1 || manager.Status().Retired != 0 {
		t.Fatal("retired generation not drained")
	}
	if err := manager.Close(context.Background()); err != nil || closed.Load() != 2 {
		t.Fatal("shutdown leaked generation", err)
	}
}

func TestReadinessTracksHealthAndClosedLifecycle(t *testing.T) {
	var version atomic.Uint32
	version.Store(1)
	var healthy atomic.Bool
	healthy.Store(true)
	manager := New(func(context.Context, *config.Config) (Candidate, error) {
		return Candidate{Handler: &testHandler{}, Ready: healthy.Load}, nil
	})
	if manager.Ready() {
		t.Fatal("ready without generation")
	}
	if err := manager.Reload(context.Background(), testSource(&version), false); err != nil {
		t.Fatal(err)
	}
	if !manager.Ready() {
		t.Fatal("validated healthy generation not ready")
	}
	healthy.Store(false)
	if manager.Ready() {
		t.Fatal("unavailable backend remained ready")
	}
	healthy.Store(true)
	if !manager.Ready() {
		t.Fatal("recovery did not restore readiness")
	}
	if err := manager.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	if manager.Ready() || !manager.Status().Closed {
		t.Fatal("closed owner remained ready/live")
	}
}

func TestStalePreparationAndCommitFailureCannotPublish(t *testing.T) {
	for _, stale := range []bool{false, true} {
		var version atomic.Uint32
		version.Store(1)
		var closed atomic.Uint32
		manager := New(func(context.Context, *config.Config) (Candidate, error) {
			if stale {
				version.Add(1)
			}
			return Candidate{Handler: &testHandler{}, Commit: func(context.Context) error { return errors.New("injected host commit failure") }, Close: func() error { closed.Add(1); return nil }}, nil
		})
		if err := manager.Reload(context.Background(), testSource(&version), false); err == nil || closed.Load() != 1 || manager.Status().Generation != 0 {
			t.Fatal("failed or stale preparation published")
		}
		if err := manager.Close(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
}

func TestProxyRoutingRemainsOnValidatedGeneration(t *testing.T) {
	var version atomic.Uint32
	var counters stats.RequestCounters
	version.Store(1)
	manager := New(func(context.Context, *config.Config) (Candidate, error) {
		value := version.Load()
		if value == 2 {
			return Candidate{}, errors.New("replacement probe failed")
		}
		return Candidate{Handler: &testHandler{}, ForwardDNS: func(context.Context, []byte) ([]byte, error) {
			return binary.LittleEndian.AppendUint32(nil, value), nil
		}, ForwardKRB: func(context.Context, []byte, string) ([]byte, string, string, error) {
			return binary.LittleEndian.AppendUint32(nil, value), "EXAMPLE.TEST", "AS-REQ", nil
		}}, nil
	}, WithRequestCounters(&counters))
	defer func() {
		if err := manager.Close(context.Background()); err != nil {
			t.Errorf("close: %v", err)
		}
	}()
	source := testSource(&version)
	for _, next := range []uint32{1, 2, 3} {
		version.Store(next)
		err := manager.Reload(context.Background(), source, false)
		if (err != nil) != (next == 2) {
			t.Fatal("unexpected reload outcome", err)
		}
		want := next
		if next == 2 {
			want = 1
		}
		dns, err := manager.ForwardDNS(context.Background(), nil)
		if err != nil || len(dns) != 4 || binary.LittleEndian.Uint32(dns) != want {
			t.Fatal("DNS adopted unvalidated topology", err)
		}
		krb, _, _, err := manager.ForwardKRB(context.Background(), nil, "udp")
		if err != nil || len(krb) != 4 || binary.LittleEndian.Uint32(krb) != want {
			t.Fatal("Kerberos adopted unvalidated topology", err)
		}
	}
	for _, metric := range counters.Snapshot()[1:3] {
		if metric.Count != 3 || metric.Errors != 0 {
			t.Errorf("forwarding counters did not accumulate across generations: %+v", metric)
		}
	}
}

func TestRequestCancellationWhilePublicationIsBlocked(t *testing.T) {
	var version atomic.Uint32
	manager := New(func(context.Context, *config.Config) (Candidate, error) {
		return Candidate{Handler: &testHandler{}}, nil
	})
	defer func() {
		if err := manager.Close(context.Background()); err != nil {
			t.Errorf("close: %v", err)
		}
	}()
	if err := manager.Reload(context.Background(), testSource(&version), false); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Millisecond)
	defer cancel()
	manager.mu.Lock()
	defer manager.mu.Unlock()
	result := make(chan error, 1)
	go func() {
		_, _, err := manager.acquire(ctx)
		result <- err
	}()
	select {
	case err := <-result:
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("acquire returned %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("request cancellation blocked behind publication")
	}
}

func TestFailedHostCommitIsLatchedUntilExplicitReload(t *testing.T) {
	var version, attempts atomic.Uint32
	version.Store(1)
	manager := New(func(context.Context, *config.Config) (Candidate, error) {
		value := version.Load()
		return Candidate{Handler: &testHandler{}, Commit: func(context.Context) error {
			attempts.Add(1)
			if value == 2 {
				return errors.New("host write failure")
			}
			return nil
		}}, nil
	})
	defer func() {
		if err := manager.Close(context.Background()); err != nil {
			t.Errorf("close: %v", err)
		}
	}()
	source := testSource(&version)
	if err := manager.Reload(context.Background(), source, false); err != nil {
		t.Fatal(err)
	}
	version.Store(2)
	for index := 0; index < 3; index++ {
		if err := manager.Reload(context.Background(), source, false); err == nil {
			t.Fatal("commit failure hidden")
		}
	}
	if attempts.Load() != 2 || manager.Status().Generation != 1 {
		t.Fatal("destructive host failure was automatically retried")
	}
	if err := manager.Reload(context.Background(), source, true); err == nil || attempts.Load() != 3 {
		t.Fatal("explicit reload did not retry rejected snapshot")
	}
	version.Store(3)
	if err := manager.Reload(context.Background(), source, false); err != nil || manager.Status().Generation != 2 {
		t.Fatal("changed input did not recover", err)
	}
}

func TestRetiredGenerationCapacityIsBounded(t *testing.T) {
	var version, factories atomic.Uint32
	version.Store(1)
	first := &testHandler{entered: make(chan struct{}), release: make(chan struct{})}
	second := &testHandler{entered: make(chan struct{}), release: make(chan struct{})}
	blocked := map[uint32]*testHandler{1: first, 2: second}
	manager := New(func(context.Context, *config.Config) (Candidate, error) {
		factories.Add(1)
		handler := blocked[version.Load()]
		if handler == nil {
			handler = &testHandler{}
		}
		return Candidate{Handler: handler}, nil
	})
	defer func() {
		if err := manager.Close(context.Background()); err != nil {
			t.Errorf("close: %v", err)
		}
	}()
	source := testSource(&version)
	releaseFirst := sync.OnceFunc(func() { close(first.release) })
	releaseSecond := sync.OnceFunc(func() { close(second.release) })
	requests := make([]chan struct{}, 0, len(blocked))
	defer func() {
		releaseFirst()
		releaseSecond()
		for _, done := range requests {
			<-done
		}
	}()
	for _, next := range []uint32{1, 2, 3} {
		version.Store(next)
		if err := manager.Reload(context.Background(), source, false); err != nil {
			t.Fatal(err)
		}
		if handler := blocked[next]; handler != nil {
			done := make(chan struct{})
			requests = append(requests, done)
			go func() {
				defer close(done)
				if _, err := manager.HandleRequest(&protocol.WinbinddRequest{}); err != nil {
					t.Errorf("handle request: %v", err)
				}
			}()
			<-handler.entered
		}
	}
	version.Store(4)
	if err := manager.Reload(context.Background(), source, false); !errors.Is(err, ErrCapacity) || factories.Load() != 3 {
		t.Fatal("generation capacity exceeded", err)
	}
	if len(requests) != 2 {
		t.Fatalf("started %d blocked requests; want 2", len(requests))
	}
	releaseFirst()
	<-requests[0]
	if err := manager.Reload(context.Background(), source, true); err != nil || factories.Load() != 4 {
		t.Fatal("capacity did not recover after borrower release", err)
	}
	releaseSecond()
	<-requests[1]
}

func TestShutdownCancelsPreparationAndReportsBorrowedTimeout(t *testing.T) {
	var version atomic.Uint32
	version.Store(1)
	entered := make(chan struct{})
	manager := New(func(ctx context.Context, _ *config.Config) (Candidate, error) {
		close(entered)
		<-ctx.Done()
		return Candidate{}, ctx.Err()
	})
	done := make(chan error, 1)
	go func() { done <- manager.Reload(context.Background(), testSource(&version), false) }()
	<-entered
	if err := manager.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatal("prepare not canceled", err)
	}
	blocked := &testHandler{entered: make(chan struct{}), release: make(chan struct{})}
	manager = New(func(context.Context, *config.Config) (Candidate, error) { return Candidate{Handler: blocked}, nil })
	if err := manager.Reload(context.Background(), testSource(&version), false); err != nil {
		t.Fatal(err)
	}
	requestDone := make(chan struct{})
	go func() {
		defer close(requestDone)
		if _, err := manager.HandleRequest(&protocol.WinbinddRequest{}); err != nil {
			t.Errorf("handle request: %v", err)
		}
	}()
	<-blocked.entered
	ctx, cancel := context.WithTimeout(context.Background(), time.Millisecond)
	defer cancel()
	if err := manager.Close(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("borrowed shutdown timeout hidden", err)
	}
	close(blocked.release)
	<-requestDone
	if err := manager.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestReloadPreCanceledContextNeverEntersGate(t *testing.T) {
	var called atomic.Int32
	manager := New(func(context.Context, *config.Config) (Candidate, error) {
		called.Add(1)
		return Candidate{Handler: &testHandler{}}, nil
	})
	defer func() {
		if err := manager.Close(context.Background()); err != nil {
			t.Errorf("close: %v", err)
		}
	}()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	source := func(context.Context) (Snapshot, error) {
		called.Add(1)
		return Snapshot{}, nil
	}
	for range 20 {
		if err := manager.Reload(ctx, source, false); !errors.Is(err, context.Canceled) {
			t.Fatalf("Reload(pre-canceled) = %v, want context.Canceled", err)
		}
	}
	if called.Load() != 0 {
		t.Fatalf("pre-canceled Reload invoked source/prepare %d times, want 0", called.Load())
	}
}
