package domain

import (
	"context"
	"testing"
	"testing/synctest"
	"time"

	"github.com/otuschhoff/adbind/pkg/ldapclient"
)

func TestDomainInfoCanceledRefreshDoesNotQueryOrPublish(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	domain := &Domain{domainState: &domainState{domainInfoCache: make(map[string]*DomainInfo)}}
	domain.refreshDomainInfoForDomain(ctx, &ldapclient.ADClient{}, domainInfoTarget{domain: "example.invalid", online: true, joined: true}, time.Hour, true)
	if _, present := domain.DomainInfoSnapshot("example.invalid"); present {
		t.Fatal("canceled refresh published a successful site scan")
	}
}

func TestDomainCloseCancelsAndJoinsSiteScanner(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		lifecycle, cancel := context.WithCancel(t.Context())
		defer cancel()
		d := &Domain{domainState: &domainState{
			stopCh: make(chan struct{}), lifecycleCtx: lifecycle, lifecycleCancel: cancel,
		}}
		started, canceled, release := make(chan struct{}), make(chan struct{}), make(chan struct{})
		d.startDomainInfoScanner(DomainInfoScannerOptions{}, func(ctx context.Context, _ time.Duration, _ bool) {
			close(started)
			<-ctx.Done()
			close(canceled)
			<-release
		})
		<-started
		closed := make(chan error, 1)
		go func() { closed <- d.Close() }()
		<-canceled
		synctest.Wait()
		select {
		case err := <-closed:
			t.Errorf("close returned before scanner released its work: %v", err)
			closed <- err
		default:
		}
		close(release)
		if err := <-closed; err != nil {
			t.Fatal(err)
		}
		d.startDomainInfoScanner(DomainInfoScannerOptions{}, func(context.Context, time.Duration, bool) {
			t.Error("closed domain started a site scan")
		})
	})
}
