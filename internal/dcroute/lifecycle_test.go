package dcroute

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestCloseReportsPendingCallbackAndStopsNotificationAdmission(t *testing.T) {
	router := NewRouter()
	entered, release := make(chan struct{}), make(chan struct{})
	var released sync.Once
	releaseCallback := func() { released.Do(func() { close(release) }) }
	t.Cleanup(releaseCallback)
	router.SetOnDcAdd(func(string, *DC) { close(entered); <-release })
	router.upsertHost("first.test", []string{"192.0.2.1"}, false, "domain SRV")
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("owned callback did not start")
	}
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	if err := router.Close(canceled); !errors.Is(err, context.Canceled) {
		t.Fatal("pending callback disappeared from drain", err)
	}
	releaseCallback()
	ctx, stop := context.WithTimeout(t.Context(), time.Second)
	defer stop()
	if err := router.Close(ctx); err != nil {
		t.Fatal(err)
	}
	unexpected := make(chan struct{}, 1)
	router.SetOnDcAdd(func(string, *DC) { unexpected <- struct{}{} })
	router.upsertHost("second.test", []string{"192.0.2.2"}, false, "domain SRV")
	router.workers.mu.Lock()
	active, stopped := router.workers.active, router.workers.stopped
	router.workers.mu.Unlock()
	if active != 0 || !stopped || len(unexpected) != 0 {
		t.Fatal("close admitted an asynchronous notification")
	}
}

func TestRoleCheckCanonicalKeysAndDiagnosticFeedback(t *testing.T) {
	messages := make(chan string, 8)
	router := NewRouter(Options{Debug: true, Log: func(_ string, format string, arguments ...any) {
		messages <- fmt.Sprintf(format, arguments...)
	}})
	var calls atomic.Int32
	var workers sync.WaitGroup
	release := make(chan struct{})
	var released sync.Once
	releaseChecks := func() { released.Do(func() { close(release) }) }
	t.Cleanup(releaseChecks)
	for _, host := range []string{"DC.EXAMPLE.TEST", "dc.example.test"} {
		workers.Go(func() {
			router.CheckRole(t.Context(), host, 389, DCRoleLDAP, func(ctx context.Context, _ string, _ uint16) bool {
				calls.Add(1)
				select {
				case <-release:
				case <-ctx.Done():
				}
				return false
			})
		})
	}
	deadline := time.Now().Add(time.Second)
	for {
		_, waiters := router.roleFlights.Snapshot()
		if waiters == 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("case-equivalent hosts did not share their role check")
		}
		runtime.Gosched()
	}
	releaseChecks()
	workers.Wait()
	close(messages)
	reused, failed := false, false
	for message := range messages {
		reused = reused || strings.Contains(message, "Reused in-flight LDAP role check")
		failed = failed || strings.Contains(message, "Skipping LDAP role mark")
	}
	if calls.Load() != 1 || !reused || !failed {
		t.Fatal("canonical sharing or legacy debug feedback lost", calls.Load(), reused, failed)
	}
	if err := router.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
}

func TestRoleChecksBelongToTheirRouter(t *testing.T) {
	first, second := NewRouter(), NewRouter()
	entered, completed := make(chan struct{}), make(chan error, 1)
	go func() {
		_, err, _ := first.RoleCheck(t.Context(), "same-key", func(ctx context.Context) (any, error) {
			close(entered)
			<-ctx.Done()
			return nil, ctx.Err()
		})
		completed <- err
	}()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("role check did not start")
	}
	value, err, shared := second.RoleCheck(t.Context(), "same-key", func(context.Context) (any, error) { return "second", nil })
	if err != nil || shared || value != "second" {
		t.Fatal("routers shared role flight", value, err, shared)
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	if err := first.Close(ctx); err != nil {
		t.Fatal("role check not joined", err)
	}
	if err := <-completed; !errors.Is(err, context.Canceled) {
		t.Fatal("role worker lost cancellation", err)
	}
	if err := second.Close(ctx); err != nil {
		t.Fatal(err)
	}
}
