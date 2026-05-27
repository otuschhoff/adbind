package domain

import (
	"context"
	"sync"
	"testing"
	"time"
)

type testScannerStarter struct {
	mu    sync.Mutex
	count int
	ch    chan struct{}
}

func newTestScannerStarter() *testScannerStarter {
	return &testScannerStarter{ch: make(chan struct{}, 1)}
}

func (s *testScannerStarter) StartBackgroundScanners() {
	s.mu.Lock()
	s.count++
	s.mu.Unlock()
	select {
	case s.ch <- struct{}{}:
	default:
	}
}

func (s *testScannerStarter) Count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.count
}

func TestStartBackgroundScannersWhenReady_Immediate(t *testing.T) {
	d := newTestDomain(t)
	d.setState(StateLDAPOnline)

	starter := newTestScannerStarter()
	d.StartBackgroundScannersWhenReady(context.Background(), starter)

	select {
	case <-starter.ch:
	case <-time.After(time.Second):
		t.Fatal("expected scanner startup to happen immediately")
	}

	if got := starter.Count(); got != 1 {
		t.Fatalf("StartBackgroundScanners call count = %d, want 1", got)
	}
}

func TestStartBackgroundScannersWhenReady_WaitsForLDAPOnline(t *testing.T) {
	d := newTestDomain(t)
	starter := newTestScannerStarter()

	d.StartBackgroundScannersWhenReady(context.Background(), starter)

	select {
	case <-starter.ch:
		t.Fatal("scanner startup happened before LDAP online")
	default:
	}

	d.setState(StateLDAPOnline)

	select {
	case <-starter.ch:
	case <-time.After(time.Second):
		t.Fatal("expected scanner startup after LDAP online")
	}

	if got := starter.Count(); got != 1 {
		t.Fatalf("StartBackgroundScanners call count = %d, want 1", got)
	}
}
