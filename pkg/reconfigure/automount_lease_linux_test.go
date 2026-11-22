//go:build linux

package reconfigure

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/pkg/automount"
	"github.com/otuschhoff/adbind/pkg/config"
	"github.com/otuschhoff/adbind/pkg/dcrouter"
	"github.com/otuschhoff/adbind/pkg/ldapproxy"
	"github.com/otuschhoff/adbind/pkg/protocol"
)

func TestAutomountLeaseFencesPublicationWithoutBlockingIdentity(t *testing.T) {
	path, _, _ := linuxSourceFixture(t)
	snapshot, err := LinuxFileSource(path, nil, nil)(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	var disposed atomic.Int32
	manager := NewLinux(func(context.Context, *config.Config) (Candidate, error) {
		return Candidate{
			Handler: &testHandler{}, Ready: func() bool { return true }, Retire: func() {},
			Close:       func() error { disposed.Add(1); return nil },
			MachineRead: func(context.Context) (automount.Session, error) { return nil, automount.ErrSession },
			ProxyHealth: func() ([]dcrouter.HealthSnapshot, *ldapproxy.Metrics) { return nil, nil },
			ForwardDNS:  func(context.Context, []byte) ([]byte, error) { return nil, nil },
			ForwardKRB:  func(context.Context, []byte, string) ([]byte, string, string, error) { return nil, "", "", nil },
		}, nil
	})
	defer func() {
		if closeErr := manager.Close(context.Background()); closeErr != nil {
			t.Errorf("close: %v", closeErr)
		}
	}()
	source := func(context.Context) (Snapshot, error) { return snapshot, nil }
	if reloadErr := manager.Reload(t.Context(), source, false); reloadErr != nil {
		t.Fatal(reloadErr)
	}
	lease, err := manager.BorrowAutomount(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer lease.Close()
	entered, finish, published := make(chan struct{}), make(chan struct{}), make(chan error, 1)
	go func() {
		published <- lease.Publish(t.Context(), func(context.Context) error { close(entered); <-finish; return nil })
	}()
	<-entered
	reloaded := make(chan error, 1)
	go func() { reloaded <- manager.Reload(t.Context(), source, true) }()
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	if _, err := manager.HandleRequestContext(ctx, &protocol.WinbinddRequest{}); err != nil {
		t.Fatal("publication blocked identity", err)
	}
	select {
	case reloadErr := <-reloaded:
		t.Fatal("reload bypassed publication fence", reloadErr)
	default:
	}
	close(finish)
	if err := <-published; err != nil {
		t.Fatal(err)
	}
	if err := <-reloaded; err != nil {
		t.Fatal(err)
	}
	if lease.Context.Err() == nil || disposed.Load() != 0 {
		t.Fatal("retired lease not canceled/pinned")
	}
	if err := lease.Publish(t.Context(), func(context.Context) error { t.Fatal("obsolete generation published"); return nil }); !errors.Is(err, ErrChanged) {
		t.Fatal(err)
	}
	lease.Close()
	deadline := time.Now().Add(time.Second)
	for disposed.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if disposed.Load() != 1 {
		t.Fatal("generation not released")
	}
}
