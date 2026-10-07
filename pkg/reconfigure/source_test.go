//go:build !windows

package reconfigure

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func TestFileSourceTracksCredentialCertificateAndTopologyContent(t *testing.T) {
	root := t.TempDir()
	path, keytab, ca := filepath.Join(root, "config.yaml"), filepath.Join(root, "synthetic.keytab"), filepath.Join(root, "ca.pem")
	if err := os.WriteFile(keytab, []byte("synthetic generation one"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(ca, []byte("synthetic CA generation one"), 0600); err != nil {
		t.Fatal(err)
	}
	yaml := fmt.Sprintf("domain:\n  dns_domain: example.test\nldap:\n  use_tls: true\n  tls_ca_file: %s\nkerberos:\n  keytab: %s\n  principal: machine@EXAMPLE.TEST\n", ca, keytab)
	if err := os.WriteFile(path, []byte(yaml), 0600); err != nil {
		t.Fatal(err)
	}
	topology := "dc1/192.0.2.1/site1"
	source := FileSource(path, nil, func() any { return topology })
	previous, err := source(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, change := range []func(){
		func() {
			if err := os.WriteFile(keytab, []byte("synthetic generation two"), 0600); err != nil {
				t.Fatal(err)
			}
		},
		func() {
			if err := os.WriteFile(ca, []byte("synthetic CA generation two"), 0600); err != nil {
				t.Fatal(err)
			}
		},
		func() { topology = "dc1/192.0.2.2/site2/trusted.test" },
	} {
		change()
		next, err := source(context.Background())
		if err != nil || next.Fingerprint == previous.Fingerprint {
			t.Fatal("changed input retained stale generation identity", err)
		}
		previous = next
	}
	if err := os.WriteFile(path, []byte(yaml+"# formatting only\n"), 0600); err != nil {
		t.Fatal(err)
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
