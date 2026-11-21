//go:build !windows

package adclient_test

import (
	"log"
	"os"
	"path/filepath"
	"testing"
)

func TestMain(m *testing.M) {
	// Synthetic peers supply their own trust anchors. Keep host trust loading
	// exercised without rescanning the machine's CA store for every owner.
	const roots = "testdata/host-trust"
	if err := os.Setenv("SSL_CERT_FILE", filepath.Join(roots, "root.pem")); err != nil {
		log.Fatalf("set adclient test CA bundle: %v", err)
	}
	if err := os.Setenv("SSL_CERT_DIR", roots); err != nil {
		log.Fatalf("set adclient test CA directory: %v", err)
	}
	m.Run()
}
