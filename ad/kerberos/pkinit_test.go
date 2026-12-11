package kerberos

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/ad/adtls"
	"github.com/otuschhoff/adbind/ad/internal/testkdc"
	"github.com/otuschhoff/gokrb5/v9/iana/errorcode"
	"github.com/otuschhoff/gokrb5/v9/iana/patype"
	"github.com/otuschhoff/gokrb5/v9/messages"
	"github.com/otuschhoff/gokrb5/v9/pkinit"
	"github.com/otuschhoff/gokrb5/v9/types"
)

type pkinitTestPKI struct {
	caCert *x509.Certificate
	caKey  *ecdsa.PrivateKey
	caDER  []byte
}

func newPKINITTestPKI(t *testing.T) *pkinitTestPKI {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate PKINIT CA key: %v", err)
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "PKINIT Test CA"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create PKINIT CA cert: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse PKINIT CA cert: %v", err)
	}
	return &pkinitTestPKI{caCert: cert, caKey: key, caDER: der}
}

func marshalPKINITSANExt(t *testing.T, realm string, components ...string) pkix.Extension {
	t.Helper()
	type principalName struct {
		NameType   int32    `asn1:"explicit,tag:0"`
		NameString []string `asn1:"general,explicit,tag:1"`
	}
	type krb5Principal struct {
		Realm string        `asn1:"general,explicit,tag:0"`
		Name  principalName `asn1:"explicit,tag:1"`
	}
	kpBytes, err := asn1.Marshal(krb5Principal{
		Realm: realm,
		Name:  principalName{NameType: 2, NameString: components},
	})
	if err != nil {
		t.Fatalf("marshal krb5Principal: %v", err)
	}
	return marshalOtherNameSAN(t, asn1.ObjectIdentifier{1, 3, 6, 1, 5, 2, 2}, kpBytes)
}

func marshalUPNSANExt(t *testing.T, upn string) pkix.Extension {
	t.Helper()
	upnBytes, err := asn1.MarshalWithParams(upn, "utf8")
	if err != nil {
		t.Fatalf("marshal UPN: %v", err)
	}
	return marshalOtherNameSAN(t, asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 20, 2, 3}, upnBytes)
}

func marshalOtherNameSAN(t *testing.T, oid asn1.ObjectIdentifier, valBytes []byte) pkix.Extension {
	t.Helper()
	type otherName struct {
		OID   asn1.ObjectIdentifier
		Value asn1.RawValue `asn1:"explicit,tag:0"`
	}
	onBytes, err := asn1.Marshal(otherName{
		OID:   oid,
		Value: asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: valBytes},
	})
	if err != nil {
		t.Fatalf("marshal otherName: %v", err)
	}
	var seq asn1.RawValue
	if _, unmarshalErr := asn1.Unmarshal(onBytes, &seq); unmarshalErr != nil {
		t.Fatalf("unmarshal otherName: %v", unmarshalErr)
	}
	sanBytes, err := asn1.Marshal([]asn1.RawValue{{
		Class:      asn1.ClassContextSpecific,
		Tag:        0,
		IsCompound: true,
		Bytes:      seq.Bytes,
	}})
	if err != nil {
		t.Fatalf("marshal SAN: %v", err)
	}
	return pkix.Extension{Id: asn1.ObjectIdentifier{2, 5, 29, 17}, Value: sanBytes}
}

func (p *pkinitTestPKI) issueKDCCert(t *testing.T, realm string) *pkinit.Identity {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate KDC key: %v", err)
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber:       big.NewInt(10),
		Subject:            pkix.Name{CommonName: "dc.example.test"},
		NotBefore:          now.Add(-time.Hour),
		NotAfter:           now.Add(12 * time.Hour),
		KeyUsage:           x509.KeyUsageDigitalSignature,
		UnknownExtKeyUsage: []asn1.ObjectIdentifier{{1, 3, 6, 1, 5, 2, 3, 5}}, // id-pkinit-KPKdc
		ExtraExtensions:    []pkix.Extension{marshalPKINITSANExt(t, realm, "krbtgt", realm)},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, p.caCert, &key.PublicKey, p.caKey)
	if err != nil {
		t.Fatalf("create KDC cert: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse KDC cert: %v", err)
	}
	id, err := pkinit.NewIdentity(cert, nil, key, false)
	if err != nil {
		t.Fatalf("pkinit.NewIdentity KDC: %v", err)
	}
	return id
}

func (p *pkinitTestPKI) issueClientCert(t *testing.T, upn string, eku asn1.ObjectIdentifier) (*tls.Certificate, []byte, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate client key: %v", err)
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber:       big.NewInt(20),
		Subject:            pkix.Name{CommonName: upn},
		NotBefore:          now.Add(-time.Hour),
		NotAfter:           now.Add(12 * time.Hour),
		KeyUsage:           x509.KeyUsageDigitalSignature,
		ExtKeyUsage:        []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		UnknownExtKeyUsage: []asn1.ObjectIdentifier{eku},
		ExtraExtensions:    []pkix.Extension{marshalUPNSANExt(t, upn)},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, p.caCert, &key.PublicKey, p.caKey)
	if err != nil {
		t.Fatalf("create client cert: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse client cert: %v", err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatalf("marshal client key: %v", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	return &tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  key,
		Leaf:        cert,
	}, certPEM, keyPEM
}

func newPKINITFixture(t *testing.T, pki *pkinitTestPKI, realm string) *fixture {
	t.Helper()
	kdcID := pki.issueKDCCert(t, realm)
	preauthMethods, err := asn1.Marshal(types.PADataSequence{
		{PADataType: patype.PA_PK_AS_REQ},
	})
	if err != nil {
		t.Fatalf("marshal preauth methods: %v", err)
	}
	peer := &fixture{t: t}
	peer.reply = func(body []byte, clientKey, serviceKey types.EncryptionKey) ([]byte, error) {
		if body[0] != 0x6a {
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
	pki := newPKINITTestPKI(t)
	trust, err := adtls.PrepareTrust(adtls.ServerTrust{
		Mode:         adtls.RootsReplace,
		Certificates: [][]byte{pki.caDER},
	})
	if err != nil {
		t.Fatalf("PrepareTrust: %v", err)
	}

	// 1. In-memory client cert with AD UPN SAN and id-pkinit-KPClientAuth EKU.
	clientCert, certPEM, keyPEM := pki.issueClientCert(t, "alice@EXAMPLE.TEST", asn1.ObjectIdentifier{1, 3, 6, 1, 5, 2, 3, 4})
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
}

func TestPKINITRejectsUntrustedKDCAndInvalidOptions(t *testing.T) {
	pki := newPKINITTestPKI(t)
	otherPKI := newPKINITTestPKI(t)
	untrusted, err := adtls.PrepareTrust(adtls.ServerTrust{
		Mode:         adtls.RootsReplace,
		Certificates: [][]byte{otherPKI.caDER},
	})
	if err != nil {
		t.Fatalf("PrepareTrust other: %v", err)
	}
	clientCert, _, _ := pki.issueClientCert(t, "alice@EXAMPLE.TEST", asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 20, 2, 2})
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
	if _, err := owner.Acquire(t.Context()); err == nil {
		t.Fatal("expected PKINIT Acquire to fail when KDC certificate is not trusted by PKINITTrust")
	}

	// Constructor validation: relative paths, missing KDCProvider, both mem+file.
	for _, bad := range []Options{
		{Source: SourcePKINIT},
		{Source: SourcePKINIT, ClientCertFile: "rel.pem", ClientKeyFile: "rel.key", KDCProvider: KDCProviderFunc(func(context.Context, string) ([]string, error) { return nil, nil })},
		{Source: SourcePKINIT, ClientCertificate: clientCert},
		{Source: SourcePKINIT, ClientCertificate: clientCert, ClientCertFile: "/abs/c.pem", ClientKeyFile: "/abs/k.key", KDCProvider: KDCProviderFunc(func(context.Context, string) ([]string, error) { return nil, nil })},
	} {
		if _, err := New(bad); err == nil {
			t.Fatalf("expected invalid PKINIT options %+v to fail New", bad)
		}
	}
}
