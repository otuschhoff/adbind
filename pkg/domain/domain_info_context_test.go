package domain

import (
	"context"
	"testing"
	"time"
)

func TestDomainInfoCanceledRefreshDoesNotQueryOrPublish(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	domain := &Domain{domainState: &domainState{domainInfoCache: make(map[string]*DomainInfo)}}
	domain.refreshDomainInfoForDomain(ctx, nil, domainInfoTarget{domain: "example.invalid", online: true, joined: true}, time.Hour, true)
	if _, present := domain.DomainInfoSnapshot("example.invalid"); present {
		t.Fatal("canceled refresh published a successful site scan")
	}
}
