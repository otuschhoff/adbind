package dns

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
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
		ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
		defer cancel()
		command := resolverPublicationChild(ctx, t)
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

func resolverPublicationChild(ctx context.Context, t *testing.T) *exec.Cmd {
	t.Helper()
	const run = "-test.run=^TestGlobalResolverConcurrentPublication$"
	if runtime.GOOS == "linux" {
		// Re-exec the running image, even if its pathname has been replaced.
		return exec.CommandContext(ctx, "/proc/self/exe", run, "-test.count=1")
	}
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	// Platforms without procfs use a private copy rather than launching a
	// second pathname lookup against the original executable.
	dir := t.TempDir()
	const child = "resolver-publication.test.exe"
	sourceRoot, err := os.OpenRoot(filepath.Dir(executable))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if closeErr := sourceRoot.Close(); closeErr != nil {
			t.Error(closeErr)
		}
	})
	outputRoot, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if closeErr := outputRoot.Close(); closeErr != nil {
			t.Error(closeErr)
		}
	})
	source, err := sourceRoot.Open(filepath.Base(executable))
	if err != nil {
		t.Fatal(err)
	}
	destination, err := outputRoot.OpenFile(child, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o700)
	if err != nil {
		t.Fatal(errors.Join(err, source.Close()))
	}
	_, copyErr := io.Copy(destination, source)
	if err := errors.Join(copyErr, destination.Close(), source.Close()); err != nil {
		t.Fatal(err)
	}
	command := exec.CommandContext(ctx, "./"+child, run, "-test.count=1")
	command.Dir = dir
	return command
}
