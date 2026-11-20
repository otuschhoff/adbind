package ldapclient

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"
	"github.com/go-ldap/ldap/v3"

	"github.com/otuschhoff/adbind/internal/ldaptest"
	"github.com/otuschhoff/adbind/pkg/krb5"
	"github.com/otuschhoff/gokrb5/v8/keytab"
)

func TestGenerationLDAPBindingsBorrowOneOwnerAcrossTLSAndSealing(t *testing.T) {
	kt := keytab.New()
	if err := kt.AddEntry("MACHINE$", "EXAMPLE.TEST", "generation-ldap-only", time.Unix(1, 0), 1, 18); err != nil {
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
	peer := ldaptest.StartMachine(t, kt, func(packet *ber.Packet, identity string) []byte {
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
	owner, err := krb5.NewMachineService(cfg.CredentialBackend, toKrb5Config(cfg), peer.KDC)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if err := owner.Shutdown(ctx); err != nil {
			t.Error(err)
		}
	})
	cfg.MachineService = owner
	for _, protection := range []string{"tls", "gss_seal", "tls"} {
		cfg.Protection = protection
		cfg.Trust, err = peer.Trust.WithProtection(protection)
		if err != nil {
			t.Fatal(err)
		}
		client, err := NewADClientContext(t.Context(), cfg)
		if err != nil {
			t.Fatal(protection, err)
		}
		if client.credentialService() != owner {
			t.Fatal("warmup selected a second credential owner")
		}
		root := ldap.NewSearchRequest("", ldap.ScopeBaseObject, ldap.NeverDerefAliases, 1, 0, false,
			"(objectClass=*)", []string{"defaultNamingContext"}, nil)
		result, err := client.ProxyReadContext(t.Context(), root)
		client.Close()
		if err != nil || len(result.Entries) != 1 {
			t.Fatal("borrowed protected LDAP read failed", protection, err)
		}
		if err := owner.ValidateMachineConfig(toKrb5Config(cfg), peer.KDC); err != nil {
			t.Fatal("LDAP shutdown closed borrowed owner", err)
		}
	}
	if peer.ASRequests.Load() != 1 || peer.TGSRequests.Load() != 1 ||
		peer.TLSMachines.Load() != 2 || peer.SealMachines.Load() != 1 {
		t.Fatal("LDAP variants created duplicate credential caches/exchanges",
			peer.ASRequests.Load(), peer.TGSRequests.Load(), peer.TLSMachines.Load(), peer.SealMachines.Load())
	}
	cfg.KerberosPrincipal = "OTHER$@EXAMPLE.TEST"
	if service, _, err := machineServiceForBind(t.Context(), cfg); service != nil || err == nil {
		t.Fatal("private binding helper accepted another machine identity")
	}
	if client, err := NewADClientContext(t.Context(), cfg); client != nil || err == nil {
		t.Fatal("mismatched borrowed machine identity was accepted")
	}
	cfg.KerberosPrincipal = "MACHINE$@EXAMPLE.TEST"
	cfg.AllowAnonymousRootBind = true
	if client, err := NewADClientContext(t.Context(), cfg); client != nil || err == nil {
		t.Fatal("anonymous root scope borrowed authenticated owner")
	}
	cfg.AllowAnonymousRootBind, cfg.MachineService = false, nil
	standalone, cleanup, err := machineServiceForBind(t.Context(), cfg)
	if err != nil || standalone == owner {
		t.Fatal("standalone binding did not retain operation-owned compatibility", err)
	}
	if err := cleanup(); err != nil {
		t.Fatal("standalone credential cleanup failed", err)
	}
	if service, _, err := machineServiceForBind(t.Context(), Config{}); service != nil || err == nil {
		t.Fatal("incomplete standalone identity accepted")
	}
	if (&ADClient{}).credentialService() != krb5.DefaultService() {
		t.Fatal("legacy default credential adapter changed")
	}
}
