package dns

import (
	"context"
	"os"
	"os/exec"
	"sync"
	"testing"
	"time"
)

type initializingDNSProvider struct {
	entered chan struct{}
	proceed chan struct{}
	once    sync.Once
}

func (p *initializingDNSProvider) Domains() []string {
	_ = IsResolverInitialized() // Providers may inspect initialization while refreshing topology.
	p.once.Do(func() { close(p.entered) })
	<-p.proceed
	return nil
}

func (*initializingDNSProvider) DNSServers(string) []string { return nil }

func TestGlobalResolverConcurrentPublication(t *testing.T) {
	const childEnvironment = "ADBIND_TEST_DNS_PUBLICATION"
	if os.Getenv(childEnvironment) != "1" {
		// Exercise the real first initialization without resetting a process-wide sync.Once.
		executable, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
		defer cancel()
		command := exec.CommandContext(ctx, executable, "-test.run=^TestGlobalResolverConcurrentPublication$", "-test.count=1")
		command.Env = append(os.Environ(), childEnvironment+"=1")
		if output, err := command.CombinedOutput(); err != nil {
			t.Fatalf("fresh-process resolver publication: %v\n%s", err, output)
		}
		return
	}

	if IsResolverInitialized() {
		t.Fatal("fresh process already has a resolver")
	}
	RefreshGlobalResolverDomainServersFromTopology()
	InvalidateDiscoveryRecords([]string{"_ldap._tcp.publication.invalid"}, []string{"dc.publication.invalid"})

	provider := &initializingDNSProvider{entered: make(chan struct{}), proceed: make(chan struct{})}
	SetTopologyDNSProvider(provider)
	initialized := make(chan struct{})
	go func() {
		defer close(initialized)
		InitializeGlobalResolver(ResolverOptions{PrimaryDomain: "publication.invalid"})
	}()
	<-provider.entered
	if IsResolverInitialized() {
		t.Fatal("partially constructed resolver was published")
	}
	var readers sync.WaitGroup
	var started sync.WaitGroup
	started.Add(8)
	for range 8 {
		readers.Add(1)
		go func() {
			defer readers.Done()
			started.Done()
			for range 1000 {
				if IsResolverInitialized() && GetResolver().GetServerTierManager() == nil {
					t.Error("published resolver has no tier manager")
				}
				RefreshGlobalResolverDomainServersFromTopology()
				InvalidateDiscoveryRecords(nil, nil)
			}
		}()
	}
	started.Wait()
	close(provider.proceed)
	<-initialized
	readers.Wait()
	original := GetResolver()
	InitializeGlobalResolver(ResolverOptions{PrimaryDomain: "ignored.invalid"})
	if !IsResolverInitialized() || GetResolver() != original || GetPrimaryDNSDomain() != "publication.invalid" {
		t.Fatal("subsequent initialization replaced singleton configuration")
	}
}
