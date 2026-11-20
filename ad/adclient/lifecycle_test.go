package adclient

import (
	"context"
	"errors"
	"net"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/ad/directory"
)

type blockedResolver struct {
	entered, release chan struct{}
	once             sync.Once
	calls            atomic.Int32
}

func (resolver *blockedResolver) LookupSRV(context.Context, string) (string, []*net.SRV, error) {
	resolver.calls.Add(1)
	resolver.once.Do(func() { close(resolver.entered) })
	<-resolver.release
	return "", nil, errors.New("released synthetic resolver")
}

func (*blockedResolver) LookupHost(context.Context, string) ([]string, error) {
	return nil, errors.New("unexpected host lookup")
}

func TestOwnedCloseCancelsActiveAndQueuedCallsAndReportsBorrowedWork(t *testing.T) {
	resolver := &blockedResolver{entered: make(chan struct{}), release: make(chan struct{})}
	var release sync.Once
	unblock := func() { release.Do(func() { close(resolver.release) }) }
	defer unblock()
	owner, err := NewKeytab(KeytabOptions{
		Discovery: DiscoveryOptions{Domain: "example.test", Resolver: resolver},
		Realm:     "EXAMPLE.TEST", Principal: "mailer@EXAMPLE.TEST", Keytab: filepath.Join(t.TempDir(), "missing.keytab"), Protection: "gss_seal",
	})
	if err != nil {
		t.Fatal(err)
	}
	first, second := make(chan error, 1), make(chan error, 1)
	go func() { _, err := owner.FindUnique(t.Context(), directory.Selector{}, nil); first <- err }()
	select {
	case <-resolver.entered:
	case err := <-first:
		t.Fatal("resolver not entered", err)
	}
	go func() { _, err := owner.FindUnique(t.Context(), directory.Selector{}, nil); second <- err }()
	deadline := time.Now().Add(time.Second)
	for {
		owner.mu.Lock()
		active := owner.active
		owner.mu.Unlock()
		if active == 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("second request not queued")
		}
		time.Sleep(time.Millisecond)
	}

	cleanup, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()
	if err := owner.Close(cleanup); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("unfinished resolver drain hidden", err)
	}
	select {
	case err := <-first:
		t.Fatal("active call returned before joining its resolver", err)
	default:
	}
	if err := <-second; !errors.Is(err, context.Canceled) {
		t.Fatal("queued call not canceled", err)
	}
	calls := resolver.calls.Load()
	if _, err := owner.FindUnique(t.Context(), directory.Selector{}, nil); !errors.Is(err, ErrClosed) {
		t.Fatal("admission remains open", err)
	}
	if resolver.calls.Load() != calls {
		t.Fatal("closed facade called resolver")
	}
	unblock()
	if err := <-first; !errors.Is(err, context.Canceled) {
		t.Fatal("active call not canceled", err)
	}
	if err := owner.Close(t.Context()); err != nil {
		t.Fatal("repeated drain failed", err)
	}
}
