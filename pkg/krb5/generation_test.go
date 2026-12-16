package krb5

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/internal/ldaptest"
	"github.com/otuschhoff/adbind/pkg/credentialbackend"
	"github.com/otuschhoff/gokrb5/v9/keytab"
)

func generationFixture(t *testing.T) (Config, *ldaptest.Machine) {
	t.Helper()
	kt := keytab.New()
	if err := kt.AddEntry("MACHINE$", "EXAMPLE.TEST", []byte("generation-only"), time.Unix(1, 0), 1, 18); err != nil {
		t.Fatal(err)
	}
	body, err := kt.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	defer clear(body)
	path := filepath.Join(t.TempDir(), "machine.keytab")
	if err := os.WriteFile(path, body, 0o600); err != nil {
		t.Fatal(err)
	}
	return Config{Keytab: path, Principal: "MACHINE$@EXAMPLE.TEST", DNSDomain: "example.test"}, ldaptest.StartMachine(nil, t, kt, nil)
}

func cleanupGenerationService(t *testing.T, owner *Service) {
	t.Helper()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if err := owner.Shutdown(ctx); err != nil {
			t.Error(err)
		}
	})
}

func TestGenerationMachineServiceSharesOneCredentialCacheAndClosesIndependently(t *testing.T) {
	cfg, peer := generationFixture(t)
	kerberos := NewOwner(nil, testTopologyProvider{servers: map[string][]string{"example.test": {peer.KDC}}})
	defaultOwner := kerberos.Service()
	cleanupGenerationService(t, defaultOwner)
	before, configured := defaultOwner.getClientConfig()
	owner, err := kerberos.NewMachineService(credentialbackend.Keytab, cfg, "")
	if err != nil {
		t.Fatal(err)
	}
	cleanupGenerationService(t, owner)
	if _, bounded := owner.operationCtx.Deadline(); bounded || peer.ASRequests.Load() != 0 {
		t.Fatal("generation construction retained an operation deadline or acquired credentials")
	}
	const callers = 8
	var work sync.WaitGroup
	leases := make(chan *ClientLease, callers)
	failures := make(chan error, callers)
	for range callers {
		work.Go(func() {
			lease, _, acquireClientErr := owner.AcquireClient(t.Context(), cfg, "", false)
			if acquireClientErr != nil {
				failures <- acquireClientErr
				return
			}
			leases <- lease
		})
	}
	work.Wait()
	close(leases)
	close(failures)
	for err := range failures {
		t.Error(err)
	}
	var first *ClientLease
	for lease := range leases {
		if first == nil {
			first = lease
		} else if first.Client != lease.Client {
			t.Error("same generation published another credential cache/client")
		}
		lease.Release()
	}
	if t.Failed() || first == nil || peer.ASRequests.Load() != 1 {
		t.Fatal("burst did not share exactly one AS exchange", peer.ASRequests.Load())
	}
	other, err := NewMachineService(nil, credentialbackend.Keytab, cfg, peer.KDC)
	if err != nil {
		t.Fatal(err)
	}
	cleanupGenerationService(t, other)
	second, hit, err := other.AcquireClient(t.Context(), cfg, "", false)
	if err != nil || hit || second == nil {
		t.Fatal("separate generation borrowed prior cache", err)
	}
	if second.Client == first.Client {
		t.Error("generations share a credential client")
	}
	second.Release()
	if shutdownErr := owner.Shutdown(t.Context()); shutdownErr != nil {
		t.Fatal(shutdownErr)
	}
	second, hit, err = other.AcquireClient(t.Context(), cfg, "", false)
	if err != nil || !hit {
		t.Fatal("closing one generation stopped another", err)
	}
	second.Release()
	after, stillConfigured := defaultOwner.getClientConfig()
	if before != after || configured != stillConfigured || kerberos.Service() != defaultOwner || peer.ASRequests.Load() != 2 {
		t.Fatal("generation adoption reconfigured default owner or repeated AS", peer.ASRequests.Load())
	}
}

func TestGenerationMachineServiceReportsIncompleteLeaseDrainAndCanFinish(t *testing.T) {
	cfg, peer := generationFixture(t)
	owner, err := NewMachineService(nil, credentialbackend.Keytab, cfg, peer.KDC)
	if err != nil {
		t.Fatal(err)
	}
	cleanupGenerationService(t, owner)
	lease, _, err := owner.AcquireClient(t.Context(), cfg, "", false)
	if err != nil {
		t.Fatal(err)
	}
	defer lease.Release()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if err := owner.Shutdown(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("unreleased lease was silently abandoned", err)
	}
	if _, _, err := owner.AcquireClient(t.Context(), cfg, "", false); !errors.Is(err, context.Canceled) {
		t.Fatal("closed generation admitted credentials", err)
	}
	lease.Release()
	if err := owner.Shutdown(t.Context()); err != nil {
		t.Fatal("repeat shutdown could not complete drain", err)
	}
	if err := owner.ValidateMachineConfig(cfg, peer.KDC); err == nil {
		t.Fatal("closed credential owner passed configuration validation")
	}
	previous := owner.getActiveCacheKey()
	owner.setActiveClientWithCacheKey(nil, "late-publication")
	if owner.getActiveCacheKey() != previous || owner.getActiveClient() != nil {
		t.Fatal("late credential publication escaped shutdown")
	}
}

func TestGenerationMachineServiceContextAndConfigurationBoundaries(t *testing.T) {
	cfg := Config{Keytab: "missing.keytab", Principal: "MACHINE$@EXAMPLE.TEST", DNSDomain: "example.test"}
	for _, backend := range []credentialbackend.Kind{credentialbackend.SSPI, "invalid"} {
		if owner, err := NewMachineService(nil, backend, cfg, ""); owner != nil || err == nil {
			t.Fatal("unsupported machine owner accepted", err)
		}
	}
	if owner, err := NewMachineService(nil, credentialbackend.Keytab, Config{}, ""); owner != nil || err == nil {
		t.Fatal("missing identity accepted")
	}
	owner, err := NewMachineService(nil, credentialbackend.Keytab, cfg, "127.0.0.1:88")
	if err != nil {
		t.Fatal(err)
	}
	cleanupGenerationService(t, owner)
	for _, change := range []func(*Config){
		func(c *Config) { c.Keytab = "other.keytab" },
		func(c *Config) { c.Principal = "OTHER$@EXAMPLE.TEST" },
		func(c *Config) { c.DNSDomain = "other.test" },
		func(c *Config) { c.ServiceSPN = "ldap/other.test" },
	} {
		next := cfg
		change(&next)
		if err := owner.ValidateMachineConfig(next, "127.0.0.1:88"); err == nil {
			t.Fatal("different identity/policy silently borrowed")
		}
	}
	if err := owner.ValidateMachineConfig(cfg, "127.0.0.2:88"); err == nil {
		t.Fatal("different endpoint policy silently borrowed")
	}
	first, cancelFirst := context.WithCancel(t.Context())
	a, finishA := owner.operationContext(first)
	defer finishA()
	b, finishB := owner.operationContext(t.Context())
	defer finishB()
	cancelFirst()
	<-a.Done()
	if b.Err() != nil {
		t.Fatal("one caller canceled its sibling")
	}
	if err := owner.Shutdown(t.Context()); err != nil {
		t.Fatal(err)
	}
	<-b.Done()
	var missing context.Context
	if _, err := owner.GetGSSAPIClientContext(missing, "ldap/dc@EXAMPLE.TEST"); err == nil {
		t.Fatal("missing operation context accepted")
	}
	if _, err := owner.MachineSecurityContextContext(missing, "ldap/dc@EXAMPLE.TEST"); err == nil {
		t.Fatal("missing machine security context accepted")
	}
}
