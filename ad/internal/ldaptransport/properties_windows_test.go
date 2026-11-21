package ldaptransport

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"strings"
	"testing"
)

func TestNativeStoreEKUPropertiesSurviveSnapshotAndAdditionalDuplicates(t *testing.T) {
	authority := newTestAuthority(t, nil)
	certificate := authority.Server(t, "dc.example.test", nil)
	plain, restricted := nativeEKUFixture(t, authority.Certificate.Raw)
	for _, duplicate := range []bool{false, true} {
		trust, err := NewTrust(Policy{})
		if err != nil {
			t.Fatal(err)
		}
		trust.roots.AddCert(authority.Certificate)
		trust.machineRoots = append(trust.machineRoots, authority.Certificate)
		trust.nativeRoots = append(trust.nativeRoots, restricted)
		if duplicate {
			trust.additional = append(trust.additional, authority.Certificate)
		}
		state := tls.ConnectionState{PeerCertificates: []*x509.Certificate{certificate.Leaf, authority.Certificate}}
		if err := trust.verify(state, "dc.example.test"); err == nil || !strings.Contains(err.Error(), "Windows LDAP chain") {
			t.Fatalf("machine root EKU restriction lost (additional duplicate=%v): %v", duplicate, err)
		}
	}
	for _, serialized := range [][]byte{plain, restricted} {
		trust, err := NewTrustFromPEM(Policy{CAFile: "synthetic.pem"}, authority.PEM())
		if err != nil {
			t.Fatal(err)
		}
		trust.machineIntermediates = append(trust.machineIntermediates, authority.Certificate)
		trust.nativeIntermediates = append(trust.nativeIntermediates, serialized)
		state := tls.ConnectionState{PeerCertificates: []*x509.Certificate{certificate.Leaf, authority.Certificate}}
		err = trust.verify(state, "dc.example.test")
		if (err == nil) != bytes.Equal(serialized, plain) {
			t.Fatalf("explicit root from machine CA store lost additive trust/EKU policy: %v", err)
		}
	}
}
