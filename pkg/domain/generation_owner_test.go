package domain

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/internal/ldaptest"
	"github.com/otuschhoff/adbind/pkg/dcrouter"
	"github.com/otuschhoff/adbind/pkg/krb5"
	"github.com/otuschhoff/adbind/pkg/ldapclient"
	"github.com/otuschhoff/gokrb5/v9/keytab"
)

func TestDomainsOwnOrBorrowOneGenerationCredentialOwner(t *testing.T) {
	cfg := Config{
		DNSDomain: "generation-owner.test", KerberosKeytab: "missing.keytab",
		KerberosPrincipal: "MACHINE$@GENERATION-OWNER.TEST", ExternalInfrastructure: true,
	}
	first, err := New(nil, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if closeErr := first.Close(); closeErr != nil {
			t.Error(closeErr)
		}
	})
	if !first.ownsMachineService || first.machineService == nil {
		t.Fatal("domain did not own its shared SDK credential cache")
	}
	cfg.MachineService = first.machineService
	second, err := New(nil, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if second.ownsMachineService || second.machineService != first.machineService {
		t.Fatal("borrowed domain introduced another credential cache")
	}
	if err := second.Close(); err != nil {
		t.Fatal(err)
	}
	if err := first.machineService.ValidateMachineConfig(first.machineConfig(), ""); err != nil {
		t.Fatal("closing a borrowed domain stopped owner", err)
	}
	if err := second.VerifyMachineCredentials(t.Context()); !errors.Is(err, ErrStopped) {
		t.Fatal("stopped domain admitted credential verification", err)
	}
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	if err := first.machineService.ValidateMachineConfig(first.machineConfig(), ""); err == nil {
		t.Fatal("owned domain left credential admission open")
	}
	cfg.KerberosPrincipal = "OTHER$@GENERATION-OWNER.TEST"
	if current, err := New(nil, cfg); current != nil || err == nil {
		t.Fatal("mismatched borrowed owner accepted")
	}
}

func TestDomainLDAPFactoryReceivesGenerationOwner(t *testing.T) {
	current, err := newFailoverDomain()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := current.Close(); err != nil {
			t.Error(err)
		}
	})
	var supplied *krb5.Service
	current.newLDAPClient = func(_ context.Context, cfg ldapclient.Config) (*ldapclient.ADClient, error) {
		supplied = cfg.MachineService
		return &ldapclient.ADClient{}, nil
	}
	current.router.SeedProtectedLDAP(dcrouter.DC{FQDN: "credential-owner.test", IPs: []netip.Addr{netip.MustParseAddr("127.0.0.1")}})
	current.connectLDAPDCContext(t.Context(), current.cfg, AdDC{FQDN: "credential-owner.test"})
	if supplied == nil || supplied != current.machineService {
		t.Fatal("LDAP pool constructed a competing credential cache")
	}
}

func TestDomainCredentialVerificationHonorsCancellation(t *testing.T) {
	current, err := newFailoverDomain()
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() {
		if err := current.Close(); err != nil {
			t.Error(err)
		}
	})
	ctx, cancel := context.WithTimeout(context.Background(), time.Nanosecond)
	defer cancel()
	<-ctx.Done()
	if err := current.VerifyMachineCredentials(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("expired verification read its keytab or admitted work", err)
	}
	var missing context.Context
	if err := current.VerifyMachineCredentials(missing); err == nil {
		t.Fatal("missing verification context accepted")
	}
}

func TestDomainVerificationReusesBorrowedGenerationCredentials(t *testing.T) {
	kt := keytab.New()
	if err := kt.AddEntry("MACHINE$", "EXAMPLE.TEST", []byte("verification-only"), time.Unix(1, 0), 1, 18); err != nil {
		t.Fatal(err)
	}
	body, err := kt.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	defer clear(body)
	path := filepath.Join(t.TempDir(), "machine.keytab")
	if writeErr := os.WriteFile(path, body, 0o600); writeErr != nil {
		t.Fatal(writeErr)
	}
	peer := ldaptest.StartMachine(nil, t, kt, nil)
	cfg := Config{
		DNSDomain: "example.test", KerberosKeytab: path, KerberosPrincipal: "MACHINE$@EXAMPLE.TEST",
		KerberosKDCOverride: peer.KDC, ExternalInfrastructure: true,
	}
	owner, err := krb5.NewMachineService(nil, cfg.CredentialBackend,
		krb5.Config{Keytab: path, Principal: cfg.KerberosPrincipal, DNSDomain: cfg.DNSDomain}, peer.KDC)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if shutdownErr := owner.Shutdown(ctx); shutdownErr != nil {
			t.Error(shutdownErr)
		}
	})
	cfg.MachineService = owner
	first, err := New(nil, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if closeErr := first.Close(); closeErr != nil {
			t.Error(closeErr)
		}
	})
	second, err := New(nil, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := second.Close(); err != nil {
			t.Error(err)
		}
	})
	var workers sync.WaitGroup
	failures := make(chan error, 8)
	for range 8 {
		workers.Go(func() {
			if err := first.VerifyMachineCredentials(t.Context()); err != nil {
				failures <- err
			}
		})
	}
	workers.Wait()
	close(failures)
	for err := range failures {
		t.Error(err)
	}
	if t.Failed() || peer.ASRequests.Load() != 1 {
		t.Fatal("verification introduced another credential cache", peer.ASRequests.Load())
	}
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	if err := second.VerifyMachineCredentials(t.Context()); err != nil || peer.ASRequests.Load() != 1 {
		t.Fatal("borrowed domain retirement closed shared credentials", err, peer.ASRequests.Load())
	}
}
