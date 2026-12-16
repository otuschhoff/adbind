package ldapclient

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"

	"github.com/otuschhoff/adbind/internal/ldaptest"
	"github.com/otuschhoff/adbind/pkg/krb5"
	"github.com/otuschhoff/gokrb5/v9/keytab"
	"github.com/otuschhoff/ldap/v3"
)

func TestGenerationLDAPBindingsBorrowOneOwnerAcrossTLSAndSealing(t *testing.T) {
	kt := keytab.New()
	if err := kt.AddEntry("MACHINE$", "EXAMPLE.TEST", []byte("generation-ldap-only"), time.Unix(1, 0), 1, 18); err != nil {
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
	peer := ldaptest.StartMachine(nil, t, kt, func(packet *ber.Packet, identity string) []byte {
		if packet.Children[1].Tag != ldap.ApplicationSearchRequest {
			return nil
		}
		if identity != "machine" {
			t.Error("directory read did not use machine authentication")
		}
		return ldaptest.Search(packet, ldap.NewEntry("", map[string][]string{"defaultNamingContext": {"DC=example,DC=test"}}))
	})
	cfg := Config{
		Server: peer.URL, DNSDomain: "example.test", KerberosKeytab: path,
		KerberosPrincipal: "MACHINE$@EXAMPLE.TEST", KerberosKDCOverride: peer.KDC, ProxySearch: true,
	}
	owner, err := krb5.NewMachineService(nil, cfg.CredentialBackend, toKrb5Config(cfg), peer.KDC)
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
	for _, protection := range []string{"tls", "gss_seal", "tls"} {
		cfg.Protection = protection
		cfg.Trust, err = peer.Trust.WithProtection(protection)
		if err != nil {
			t.Fatal(err)
		}
		client, clientErr := NewADClientContext(t.Context(), nil, cfg)
		if clientErr != nil {
			t.Fatal(protection, clientErr)
		}
		if client.credentialService() != owner {
			t.Fatal("warmup selected a second credential owner")
		}
		root := ldap.NewSearchRequest("", ldap.ScopeBaseObject, ldap.NeverDerefAliases, 1, 0, false,
			"(objectClass=*)", []string{"defaultNamingContext"}, nil)
		result, readErr := client.ProxyReadContext(t.Context(), root)
		client.Close()
		if readErr != nil || len(result.Entries) != 1 {
			t.Fatal("borrowed protected LDAP read failed", protection, readErr)
		}
		if validateErr := owner.ValidateMachineConfig(toKrb5Config(cfg), peer.KDC); validateErr != nil {
			t.Fatal("LDAP shutdown closed borrowed owner", validateErr)
		}
	}
	if peer.ASRequests.Load() != 1 || peer.TGSRequests.Load() != 1 ||
		peer.TLSMachines.Load() != 2 || peer.SealMachines.Load() != 1 {
		t.Fatal("LDAP variants created duplicate credential caches/exchanges",
			peer.ASRequests.Load(), peer.TGSRequests.Load(), peer.TLSMachines.Load(), peer.SealMachines.Load())
	}
	cfg.KerberosPrincipal = "OTHER$@EXAMPLE.TEST"
	if service, _, bindingErr := machineServiceForBind(t.Context(), nil, cfg); service != nil || bindingErr == nil {
		t.Fatal("private binding helper accepted another machine identity")
	}
	if client, clientErr := NewADClientContext(t.Context(), nil, cfg); client != nil || clientErr == nil {
		t.Fatal("mismatched borrowed machine identity was accepted")
	}
	cfg.KerberosPrincipal = "MACHINE$@EXAMPLE.TEST"
	cfg.AllowAnonymousRootBind = true
	if client, clientErr := NewADClientContext(t.Context(), nil, cfg); client != nil || clientErr == nil {
		t.Fatal("anonymous root scope borrowed authenticated owner")
	}
	cfg.AllowAnonymousRootBind, cfg.MachineService = false, nil
	standalone, cleanup, err := machineServiceForBind(t.Context(), nil, cfg)
	if err != nil || standalone == owner {
		t.Fatal("standalone binding did not retain operation-owned compatibility", err)
	}
	if err := cleanup(); err != nil {
		t.Fatal("standalone credential cleanup failed", err)
	}
	if service, _, err := machineServiceForBind(t.Context(), nil, Config{}); service != nil || err == nil {
		t.Fatal("incomplete standalone identity accepted")
	}
}

func TestWarmupServiceOwnership(t *testing.T) {
	cfg := Config{KerberosKeytab: "machine.keytab", KerberosPrincipal: "MACHINE$@EXAMPLE.TEST"}
	var standalone, other, borrowed, isolated ADClient
	standalone.prepareWarmupService(cfg)
	t.Cleanup(standalone.Close)
	other.prepareWarmupService(cfg)
	t.Cleanup(other.Close)
	if standalone.credentialService() == nil || standalone.credentialService() == other.credentialService() {
		t.Fatal("standalone clients did not get independent credential services")
	}
	cfg.KerberosOwner = new(krb5.Owner)
	t.Cleanup(cfg.KerberosOwner.Service().Close)
	borrowed.prepareWarmupService(cfg)
	t.Cleanup(borrowed.Close)
	if borrowed.credentialService() != cfg.KerberosOwner.Service() || borrowed.ownsWarmupService {
		t.Fatal("application client did not borrow its owner's service")
	}
	cfg.Isolated = true
	isolated.prepareWarmupService(cfg)
	if isolated.credentialService() != nil {
		t.Fatal("isolated client borrowed the reusable application service")
	}
}
