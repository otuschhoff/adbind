package kerberos

import (
	"context"
	"crypto"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/ad/adtls"
	"github.com/otuschhoff/adbind/ad/internal/testkdc"
	"github.com/otuschhoff/adbind/ad/internal/testpki"
	"github.com/otuschhoff/gokrb5/v9/iana/errorcode"
	"github.com/otuschhoff/gokrb5/v9/iana/patype"
	"github.com/otuschhoff/gokrb5/v9/messages"
	"github.com/otuschhoff/gokrb5/v9/pkinit"
	"github.com/otuschhoff/gokrb5/v9/types"
)

const asn1TagASReq = 0x6a

func issueTestKDCCert(t *testing.T, ca *testpki.CA, realm string) *pkinit.Identity {
	t.Helper()
	kdcCert, _, _ := ca.IssueLeaf(t, "dc.example.test", func(c *x509.Certificate) {
		c.ExtKeyUsage = nil
		c.UnknownExtKeyUsage = []asn1.ObjectIdentifier{{1, 3, 6, 1, 5, 2, 3, 5}} // id-pkinit-KPKdc
		c.ExtraExtensions = []pkix.Extension{testpki.PKINITSANExtension(t, realm, "krbtgt", realm)}
	})
	signer, ok := kdcCert.PrivateKey.(crypto.Signer)
	if !ok {
		t.Fatal("test KDC private key is not a crypto.Signer")
	}
	id, err := pkinit.NewIdentity(kdcCert.Leaf, nil, signer, false)
	if err != nil {
		t.Fatalf("pkinit.NewIdentity KDC: %v", err)
	}
	return id
}

func issueTestPKINITClientCert(t *testing.T, ca *testpki.CA, upn string, eku asn1.ObjectIdentifier) (*tls.Certificate, []byte, []byte) {
	t.Helper()
	return ca.IssueLeaf(t, upn, func(c *x509.Certificate) {
		c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
		c.UnknownExtKeyUsage = []asn1.ObjectIdentifier{eku}
		c.ExtraExtensions = []pkix.Extension{testpki.UPNSANExtension(t, upn)}
	})
}

func newPKINITFixture(t *testing.T, ca *testpki.CA, realm string) *fixture {
	t.Helper()
	kdcID := issueTestKDCCert(t, ca, realm)
	preauthMethods, err := asn1.Marshal(types.PADataSequence{
		{PADataType: patype.PA_PK_AS_REQ},
	})
	if err != nil {
		t.Fatalf("marshal preauth methods: %v", err)
	}
	peer := &fixture{t: t}
	peer.reply = func(body []byte, clientKey, serviceKey types.EncryptionKey) ([]byte, error) {
		if body[0] != asn1TagASReq {
			return testkdc.Reply(body, clientKey, serviceKey, time.Hour)
		}
		var req messages.ASReq
		if err := req.Unmarshal(body); err != nil {
			return nil, err
		}
		hasPKINIT := false
		for _, pa := range req.PAData {
			if pa.PADataType == patype.PA_PK_AS_REQ {
				hasPKINIT = true
				break
			}
		}
		if !hasPKINIT {
			errReply := messages.NewKRBError(req.ReqBody.SName, req.ReqBody.Realm, errorcode.KDC_ERR_PREAUTH_REQUIRED, "PKINIT preauth required")
			errReply.EData = preauthMethods
			return errReply.Marshal()
		}
		accepted, err := pkinit.AcceptExchange(&req, pkinit.AcceptorOptions{
			Identity: kdcID,
			ValidateSigner: func(_ *pkinit.VerifiedSignedData) error {
				return nil
			},
		})
		if err != nil {
			return nil, err
		}
		replyBody, err := testkdc.Reply(body, accepted.ReplyKey, serviceKey, time.Hour)
		if err != nil {
			return nil, err
		}
		var reply messages.ASRep
		if err := reply.Unmarshal(replyBody); err != nil {
			return nil, err
		}
		reply.PAData = append(reply.PAData, types.PAData{
			PADataType:  patype.PA_PK_AS_REP,
			PADataValue: accepted.ReplyPAData,
		})
		return reply.Marshal()
	}
	t.Cleanup(peer.workers.Wait)
	return peer
}

func TestPKINITAcquisitionFromMemoryAndFiles(t *testing.T) {
	pki := testpki.NewCA(t, "PKINIT Test CA")
	trust, err := adtls.PrepareTrust(adtls.ServerTrust{
		Mode:         adtls.RootsReplace,
		Certificates: [][]byte{pki.DER},
	})
	if err != nil {
		t.Fatalf("PrepareTrust: %v", err)
	}

	// 1. In-memory client cert with AD UPN SAN and id-pkinit-KPClientAuth EKU.
	clientCert, certPEM, keyPEM := issueTestPKINITClientCert(t, pki, "alice@EXAMPLE.TEST", asn1.ObjectIdentifier{1, 3, 6, 1, 5, 2, 3, 4})
	peer := newPKINITFixture(t, pki, "EXAMPLE.TEST")
	owner := sourceOwner(t, Options{
		Source:            SourcePKINIT,
		ClientCertificate: clientCert,
		PKINITTrust:       trust,
		DialContext:       peer.dial,
		KDCProvider: KDCProviderFunc(func(context.Context, string) ([]string, error) {
			return []string{"dc.example.test:88"}, nil
		}),
	})

	lease, err := owner.Acquire(t.Context())
	if err != nil {
		t.Fatalf("PKINIT Acquire (in-memory): %v", err)
	}
	defer lease.Release()

	id, err := lease.Identity()
	if err != nil || id != (Identity{Source: SourcePKINIT, Principal: "alice@EXAMPLE.TEST", Realm: "EXAMPLE.TEST"}) {
		t.Fatalf("unexpected PKINIT identity: %+v err=%v", id, err)
	}
	ticket, err := lease.ServiceTicket(t.Context(), "ldap/dc.example.test")
	if err != nil || ticket.Service != "ldap/dc.example.test" || !ticket.Expires.After(time.Now()) {
		t.Fatalf("PKINIT ServiceTicket failed: %+v err=%v", ticket, err)
	}

	// 2. On-disk cert/key with MS Smartcard Logon EKU.
	dir := t.TempDir()
	certFile := filepath.Join(dir, "pkinit.pem")
	keyFile := filepath.Join(dir, "pkinit.key")
	if writeErr := os.WriteFile(certFile, certPEM, 0o600); writeErr != nil {
		t.Fatal(writeErr)
	}
	if writeErr := os.WriteFile(keyFile, keyPEM, 0o600); writeErr != nil {
		t.Fatal(writeErr)
	}
	fileOwner := sourceOwner(t, Options{
		Source:         SourcePKINIT,
		ClientCertFile: certFile,
		ClientKeyFile:  keyFile,
		PKINITTrust:    trust,
		DialContext:    peer.dial,
		KDCProvider: KDCProviderFunc(func(context.Context, string) ([]string, error) {
			return []string{"dc.example.test:88"}, nil
		}),
	})
	fileLease, err := fileOwner.Acquire(t.Context())
	if err != nil {
		t.Fatalf("PKINIT Acquire (file): %v", err)
	}
	defer fileLease.Release()
	fileID, err := fileLease.Identity()
	if err != nil || fileID.Principal != "alice@EXAMPLE.TEST" || fileID.Source != SourcePKINIT {
		t.Fatalf("unexpected file PKINIT identity: %+v err=%v", fileID, err)
	}

	// 3. Full-chain digest changes when intermediate chain changes.
	d1 := hashCertificateChain([][]byte{clientCert.Certificate[0]})
	d2 := hashCertificateChain([][]byte{clientCert.Certificate[0], pki.DER})
	if d1 == d2 {
		t.Fatal("expected hashCertificateChain to change when intermediate certificate is added")
	}
}

func TestPKINITRejectsUntrustedKDCAndInvalidOptions(t *testing.T) {
	pki := testpki.NewCA(t, "PKINIT Test CA")
	otherPKI := testpki.NewCA(t, "Other CA")
	untrusted, err := adtls.PrepareTrust(adtls.ServerTrust{
		Mode:         adtls.RootsReplace,
		Certificates: [][]byte{otherPKI.DER},
	})
	if err != nil {
		t.Fatalf("PrepareTrust other: %v", err)
	}
	clientCert, _, _ := issueTestPKINITClientCert(t, pki, "alice@EXAMPLE.TEST", asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 20, 2, 2})
	peer := newPKINITFixture(t, pki, "EXAMPLE.TEST")

	owner := sourceOwner(t, Options{
		Source:            SourcePKINIT,
		ClientCertificate: clientCert,
		PKINITTrust:       untrusted,
		DialContext:       peer.dial,
		KDCProvider: KDCProviderFunc(func(context.Context, string) ([]string, error) {
			return []string{"dc.example.test:88"}, nil
		}),
	})
	if _, acquireErr := owner.Acquire(t.Context()); acquireErr == nil {
		t.Fatal("expected PKINIT Acquire to fail when KDC certificate is not trusted by PKINITTrust")
	}

	// PKINITTrust with custom CA selectors must be rejected at New rather than silently ignored.
	caSum := sha256.Sum256(pki.DER)
	sel, selErr := adtls.ParseCASelector("cert-sha256:" + hex.EncodeToString(caSum[:]))
	if selErr != nil {
		t.Fatal(selErr)
	}
	customTrust, customErr := adtls.PrepareTrust(adtls.ServerTrust{
		Mode:         adtls.RootsReplace,
		Certificates: [][]byte{pki.DER},
		Allow:        []adtls.CASelector{sel},
	})
	if customErr != nil {
		t.Fatal(customErr)
	}

	// Constructor validation: relative paths, missing KDCProvider, both mem+file, custom PKINITTrust policy.
	kdcFn := KDCProviderFunc(func(context.Context, string) ([]string, error) { return nil, nil })
	for _, bad := range []Options{
		{Source: SourcePKINIT},
		{Source: SourcePKINIT, ClientCertFile: "rel.pem", ClientKeyFile: "rel.key", KDCProvider: kdcFn},
		{Source: SourcePKINIT, ClientCertificate: clientCert},
		{Source: SourcePKINIT, ClientCertificate: clientCert, ClientCertFile: "/abs/c.pem", ClientKeyFile: "/abs/k.key", KDCProvider: kdcFn},
		{Source: SourcePKINIT, ClientCertificate: clientCert, PKINITTrust: customTrust, KDCProvider: kdcFn},
	} {
		if _, newErr := New(bad); newErr == nil {
			t.Fatalf("expected invalid PKINIT options %+v to fail New", bad)
		}
	}
}
