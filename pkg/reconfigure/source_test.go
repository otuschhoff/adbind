//go:build !windows

package reconfigure

import (
	"context"
	"crypto/x509"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/otuschhoff/adbind/internal/testcert"
	"github.com/otuschhoff/adbind/pkg/config"
	"github.com/otuschhoff/adbind/pkg/protocol"
)

func TestPinnedTrustAndInvalidTrustReloadPreserveActiveGeneration(t *testing.T) {
	root := t.TempDir()
	path, ca := filepath.Join(root, "config.yaml"), filepath.Join(root, "ca.pem")
	authority := testcert.NewAuthority(t, nil)
	if err := os.WriteFile(ca, authority.PEM(), 0o600); err != nil {
		t.Fatal(err)
	}
	yaml := fmt.Sprintf("domain:\n  dns_domain: example.test\nldap:\n  bind_dn: synthetic\n  bind_password: synthetic\n  tls_ca_file: %s\n", ca)
	if err := os.WriteFile(path, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	source := FileSource(nil, path, nil, nil)
	pinned, err := source(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if writeErr := os.WriteFile(ca, []byte("invalid replacement"), 0o600); writeErr != nil {
		t.Fatal(writeErr)
	}
	if validateErr := pinned.Config.Validate(); validateErr != nil {
		t.Fatal("validated snapshot reread replaced CA bytes", validateErr)
	}
	tlsConfig, err := pinned.Config.LDAPTrust().TLSConfig("dc.example.test")
	if err != nil {
		t.Fatal(err)
	}
	leaf := authority.Server(t, "dc.example.test", nil).Leaf
	if _, verifyErr := leaf.Verify(x509.VerifyOptions{DNSName: tlsConfig.ServerName, Roots: tlsConfig.RootCAs}); verifyErr != nil {
		t.Fatal("pinned generation lost validated CA", verifyErr)
	}
	prepares := 0
	manager := New(func(_ context.Context, cfg *config.Config) (Candidate, error) {
		prepares++
		if cfg.LDAPTrust() == nil {
			t.Fatal("preparation did not inherit immutable trust")
		}
		return Candidate{Handler: &testHandler{value: 17}}, nil
	})
	t.Cleanup(func() {
		if closeErr := manager.Close(context.Background()); closeErr != nil {
			t.Error(closeErr)
		}
	})
	if writeFileErr := os.WriteFile(ca, authority.PEM(), 0o600); writeFileErr != nil {
		t.Fatal(writeFileErr)
	}
	if reloadErr := manager.Reload(context.Background(), source, false); reloadErr != nil {
		t.Fatal(reloadErr)
	}
	if writeInvalidCAErr := os.WriteFile(ca, []byte("invalid replacement"), 0o600); writeInvalidCAErr != nil {
		t.Fatal(writeInvalidCAErr)
	}
	if reloadInvalidCAErr := manager.Reload(context.Background(), source, false); reloadInvalidCAErr == nil || prepares != 1 || manager.Status().Generation != 1 {
		t.Fatal("invalid trust entered preparation or replaced active generation", reloadInvalidCAErr)
	}
	response, err := manager.HandleRequest(&protocol.WinbinddRequest{})
	if err != nil || response.Result != 17 {
		t.Fatal("invalid trust disabled active handler", err)
	}
	if err := os.WriteFile(ca, testcert.NewAuthority(t, nil).PEM(), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := manager.Reload(context.Background(), source, false); err != nil || prepares != 2 || manager.Status().Generation != 2 {
		t.Fatal("valid trust rotation was not published", err)
	}
}

func TestFileSourceTracksCredentialCertificateAndTopologyContent(t *testing.T) {
	root := t.TempDir()
	path, keytab, ca := filepath.Join(root, "config.yaml"), filepath.Join(root, "synthetic.keytab"), filepath.Join(root, "ca.pem")
	if err := os.WriteFile(keytab, []byte("synthetic generation one"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(ca, testcert.NewAuthority(t, nil).PEM(), 0o600); err != nil {
		t.Fatal(err)
	}
	yaml := fmt.Sprintf("domain:\n  dns_domain: example.test\nldap:\n  use_tls: true\n  tls_ca_file: %s\nkerberos:\n  keytab: %s\n  principal: machine@EXAMPLE.TEST\n", ca, keytab)
	if err := os.WriteFile(path, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	topology := "dc1/192.0.2.1/site1"
	source := FileSource(nil, path, nil, func() any { return topology })
	previous, err := source(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, change := range []func(){
		func() {
			if writeErr := os.WriteFile(keytab, []byte("synthetic generation two"), 0o600); writeErr != nil {
				t.Fatal(writeErr)
			}
		},
		func() {
			if writeErr := os.WriteFile(ca, testcert.NewAuthority(t, nil).PEM(), 0o600); writeErr != nil {
				t.Fatal(writeErr)
			}
		},
		func() { topology = "dc1/192.0.2.2/site2/trusted.test" },
	} {
		change()
		next, sourceErr := source(context.Background())
		if sourceErr != nil || next.Fingerprint == previous.Fingerprint {
			t.Fatal("changed input retained stale generation identity", sourceErr)
		}
		previous = next
	}
	if writeFormattingErr := os.WriteFile(path, []byte(yaml+"# formatting only\n"), 0o600); writeFormattingErr != nil {
		t.Fatal(writeFormattingErr)
	}
	next, err := source(context.Background())
	if err != nil || next.Fingerprint != previous.Fingerprint {
		t.Fatal("formatting changed semantic snapshot", err)
	}
	if err := os.Remove(keytab); err != nil {
		t.Fatal(err)
	}
	if _, err := source(context.Background()); err == nil {
		t.Fatal("missing credentials silently accepted")
	}
}
