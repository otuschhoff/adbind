// Package ldapcert provisions and validates bounded local TLS identity material for LDAP.
package ldapcert

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/otuschhoff/adbind/pkg/netutil"
)

const (
	maxPEM                 = 1 << 20
	maxCertificateChainLen = 16
	renewalLeadTime        = 14 * 24 * time.Hour
	minRSAKeyBits          = 2048
	minECDSAKeyBits        = 256
	maxHostnameLen         = 253
	maxHostnameLabelLen    = 63
	certSerialBits         = 128
	certBackdateWindow     = 5 * time.Minute
	certValidityDuration   = 90 * 24 * time.Hour
)

// Options selects certificate paths, local names, time, and renewal policy.
type Options struct {
	Directory, CertificateFile, KeyFile, Hostname string
	LoopbackAddresses                             []netip.Addr
	Now                                           time.Time
	Renew                                         bool
}

// Material contains a validated LDAP certificate and its publication metadata.
type Material struct {
	Certificate tls.Certificate
	PublicPEM   []byte
	Fingerprint string
	Expires     time.Time
	RenewalDue  bool
	Generated   bool
	Path        string
}

// TLSConfig returns a server configuration that rechecks certificate validity at handshake.
func (m Material) TLSConfig() *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		now := time.Now()
		if m.Certificate.Leaf == nil || now.Before(m.Certificate.Leaf.NotBefore) || !now.Before(m.Certificate.Leaf.NotAfter) {
			return nil, errors.New("inbound LDAP certificate is outside its validity period; explicit renewal is required")
		}
		return &m.Certificate, nil
	}}
}

// GeneratePEM produces local certificate material without filesystem mutations.
// The caller must erase the returned private key after secure publication.
func GeneratePEM(opts Options) ([]byte, []byte, error) {
	if opts.CertificateFile != "" || opts.KeyFile != "" || opts.Renew {
		return nil, nil, errors.New("certificate generation does not accept configured inputs or renewal")
	}
	now := opts.Now
	if now.IsZero() {
		now = time.Now()
	}
	return generate(opts, now)
}

// ValidatePEM applies the same certificate admission as Provision to a snapshot.
// Without configured certificate paths, generated local identity rules apply.
func ValidatePEM(public, key []byte, opts Options) error {
	now := opts.Now
	if now.IsZero() {
		now = time.Now()
	}
	generated := opts.CertificateFile == ""
	material, err := parse(public, key, now, generated, opts.CertificateFile)
	if err != nil || !generated {
		return err
	}
	return validateLocalNames(material, opts)
}

func validateLocalNames(material Material, opts Options) error {
	if material.Certificate.Leaf == nil {
		return errors.New("retained LDAP certificate leaf is missing")
	}
	host, addresses, err := localNames(opts)
	if err != nil {
		return err
	}
	names := make([]string, 0, 2+len(addresses))
	names = append(names, "localhost", host)
	for _, address := range addresses {
		names = append(names, address.String())
	}
	for _, name := range names {
		if err := material.Certificate.Leaf.VerifyHostname(name); err != nil {
			return fmt.Errorf("retained LDAP certificate lacks a required local SAN; explicitly renew it: %w", err)
		}
	}
	return nil
}

// Provision loads or generates local LDAP TLS material and validates its required names.
func Provision(opts Options) (Material, error) {
	now := opts.Now
	if now.IsZero() {
		now = time.Now()
	}
	if (opts.CertificateFile == "") != (opts.KeyFile == "") {
		return Material{}, errors.New("inbound LDAP TLS requires both certificate and key files")
	}
	if opts.CertificateFile != "" {
		return loadConfiguredMaterial(opts, now)
	}
	if err := privateDirectory(opts.Directory); err != nil {
		return Material{}, fmt.Errorf("LDAP certificate state directory: %w", err)
	}
	path := filepath.Join(opts.Directory, "ldap-server.pem")
	if !opts.Renew {
		material, found, err := loadRetainedMaterial(path, opts, now)
		if found || err != nil {
			return material, err
		}
	}
	return generateMaterial(path, opts, now)
}

func loadConfiguredMaterial(opts Options, now time.Time) (Material, error) {
	if opts.Renew {
		return Material{}, errors.New("configured inbound certificates must be renewed by their operator")
	}
	public, err := netutil.ReadRegularFile(opts.CertificateFile, maxPEM)
	if err != nil {
		return Material{}, fmt.Errorf("read configured LDAP certificate: %w", err)
	}
	defer clear(public)
	key, err := readPrivate(opts.KeyFile)
	if err != nil {
		return Material{}, fmt.Errorf("read configured LDAP private key: %w", err)
	}
	defer clear(key)
	return parse(public, key, now, false, opts.CertificateFile)
}

func loadRetainedMaterial(path string, opts Options, now time.Time) (Material, bool, error) {
	body, err := readPrivate(path)
	if errors.Is(err, os.ErrNotExist) {
		return Material{}, false, nil
	}
	if err != nil {
		return Material{}, false, fmt.Errorf("load retained LDAP certificate: %w", err)
	}
	defer clear(body)
	material, err := parse(body, body, now, true, path)
	if err != nil {
		return Material{}, false, err
	}
	if err := validateLocalNames(material, opts); err != nil {
		return Material{}, false, err
	}
	return material, true, nil
}

func generateMaterial(path string, opts Options, now time.Time) (Material, error) {
	public, key, err := generate(opts, now)
	if err != nil {
		return Material{}, err
	}
	defer clear(key)
	combined := append(append([]byte(nil), public...), key...)
	defer clear(combined)
	target := path
	if opts.Renew {
		var random [16]byte
		if _, randomErr := rand.Read(random[:]); randomErr != nil {
			return Material{}, fmt.Errorf("generate LDAP certificate staging suffix: %w", randomErr)
		}
		target = filepath.Join(opts.Directory, ".ldap-renew-"+hex.EncodeToString(random[:]))
	}
	file, err := privateFile(target, true)
	if err != nil {
		return Material{}, fmt.Errorf("create private LDAP certificate: %w", err)
	}
	n, writeErr := file.Write(combined)
	if writeErr == nil && n != len(combined) {
		writeErr = io.ErrShortWrite
	}
	syncErr := file.Sync()
	closeErr := file.Close()
	if err := errors.Join(writeErr, syncErr, closeErr); err != nil {
		return Material{}, errors.Join(fmt.Errorf("persist LDAP certificate: %w", err), os.Remove(target))
	}
	if opts.Renew {
		if err := os.Rename(target, path); err != nil {
			return Material{}, errors.Join(fmt.Errorf("replace LDAP certificate: %w", err), os.Remove(target))
		}
	}
	return parse(public, key, now, true, path)
}

func readPrivate(path string) ([]byte, error) {
	file, err := privateFile(path, false)
	if err != nil {
		return nil, err
	}
	info, err := file.Stat()
	if err != nil {
		return nil, errors.Join(fmt.Errorf("inspect inbound LDAP private key: %w", err), file.Close())
	}
	if info.Size() > maxPEM {
		return nil, errors.Join(errors.New("inbound LDAP private key must be a bounded regular file"), file.Close())
	}
	body, readErr := io.ReadAll(io.LimitReader(file, maxPEM+1))
	closeErr := file.Close()
	if readErr != nil || len(body) > maxPEM {
		clear(body)
		return nil, errors.Join(
			errors.New("inbound LDAP private key exceeds size limit or could not be read"),
			readErr,
			closeErr,
		)
	}
	if closeErr != nil {
		clear(body)
		return nil, fmt.Errorf("close inbound LDAP private key: %w", closeErr)
	}
	return body, nil
}

func parse(public, key []byte, now time.Time, generated bool, path string) (Material, error) {
	certificate, err := tls.X509KeyPair(public, key)
	if err != nil || len(certificate.Certificate) == 0 || len(certificate.Certificate) > maxCertificateChainLen {
		return Material{}, errors.New("inbound LDAP certificate/key pair is invalid")
	}
	leaf, err := x509.ParseCertificate(certificate.Certificate[0])
	if err != nil || leaf.IsCA || now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) || len(leaf.DNSNames)+len(leaf.IPAddresses) == 0 {
		return Material{}, errors.New("inbound LDAP server certificate is invalid, expired, not yet valid or has no SAN")
	}
	if !slices.Contains(leaf.ExtKeyUsage, x509.ExtKeyUsageServerAuth) {
		return Material{}, errors.New("inbound LDAP certificate requires serverAuth EKU")
	}
	if generated {
		public, ok := leaf.PublicKey.(*ecdsa.PublicKey)
		if !ok || public.Curve != elliptic.P256() || leaf.SignatureAlgorithm != x509.ECDSAWithSHA256 ||
			!bytes.Equal(leaf.RawIssuer, leaf.RawSubject) || leaf.CheckSignature(leaf.SignatureAlgorithm, leaf.RawTBSCertificate, leaf.Signature) != nil {
			return Material{}, errors.New("retained generated LDAP identity must be an intact self-signed P-256/SHA-256 certificate")
		}
	}
	if err := validatePublicKey(leaf); err != nil {
		return Material{}, err
	}
	if !modernSignature(leaf.SignatureAlgorithm) {
		return Material{}, errors.New("inbound LDAP certificate requires a modern signature algorithm")
	}
	for _, der := range certificate.Certificate[1:] {
		if _, err := x509.ParseCertificate(der); err != nil {
			return Material{}, errors.New("invalid inbound LDAP certificate chain")
		}
	}
	certificate.Leaf = leaf
	fingerprint := sha256.Sum256(leaf.Raw)
	return Material{
		Certificate: certificate, PublicPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Raw}), Fingerprint: hex.EncodeToString(fingerprint[:]), Expires: leaf.NotAfter,
		RenewalDue: !now.Before(leaf.NotAfter.Add(-renewalLeadTime)), Generated: generated, Path: path,
	}, nil
}

func validatePublicKey(leaf *x509.Certificate) error {
	switch public := leaf.PublicKey.(type) {
	case *rsa.PublicKey:
		if public.N.BitLen() < minRSAKeyBits {
			return errors.New("inbound LDAP RSA key must be at least 2048 bits")
		}
	case *ecdsa.PublicKey:
		if public.Curve.Params().BitSize < minECDSAKeyBits {
			return errors.New("inbound LDAP ECDSA key must be at least 256 bits")
		}
	case ed25519.PublicKey:
	default:
		return errors.New("unsupported inbound LDAP certificate public key")
	}
	return nil
}

func modernSignature(algorithm x509.SignatureAlgorithm) bool {
	switch algorithm { //nolint:exhaustive // Allowlist of modern signature algorithms.
	case x509.SHA256WithRSA, x509.SHA384WithRSA, x509.SHA512WithRSA,
		x509.SHA256WithRSAPSS, x509.SHA384WithRSAPSS, x509.SHA512WithRSAPSS,
		x509.ECDSAWithSHA256, x509.ECDSAWithSHA384, x509.ECDSAWithSHA512, x509.PureEd25519:
		return true
	default:
		return false
	}
}

func localNames(opts Options) (string, []net.IP, error) {
	host := opts.Hostname
	if host == "" {
		var err error
		host, err = os.Hostname()
		if err != nil {
			return "", nil, fmt.Errorf("determine local TLS hostname: %w", err)
		}
	}
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if len(host) == 0 || len(host) > maxHostnameLen {
		return "", nil, errors.New("invalid local TLS hostname")
	}
	for label := range strings.SplitSeq(host, ".") {
		if !validHostnameLabel(label) {
			return "", nil, errors.New("invalid local TLS hostname")
		}
	}
	addresses := make([]net.IP, 0, 2+len(opts.LoopbackAddresses))
	addresses = append(addresses, net.ParseIP("127.0.0.1"), net.ParseIP("::1"))
	for _, address := range opts.LoopbackAddresses {
		if !address.IsValid() || !address.IsLoopback() || address.Is4In6() || address.Zone() != "" {
			return "", nil, errors.New("generated certificate addresses must be unzoned loopback IPs")
		}
		addresses = append(addresses, net.IP(address.AsSlice()))
	}
	return host, addresses, nil
}

func validHostnameLabel(label string) bool {
	if len(label) == 0 || len(label) > maxHostnameLabelLen || label[0] == '-' || label[len(label)-1] == '-' {
		return false
	}
	for _, char := range label {
		letter := char >= 'a' && char <= 'z'
		digit := char >= '0' && char <= '9'
		if !letter && !digit && char != '-' {
			return false
		}
	}
	return true
}

func generate(opts Options, now time.Time) ([]byte, []byte, error) {
	host, addresses, err := localNames(opts)
	if err != nil {
		return nil, nil, err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("generate LDAP certificate private key: %w", err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), certSerialBits))
	if err != nil {
		return nil, nil, fmt.Errorf("generate LDAP certificate serial: %w", err)
	}
	template := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: "adbind local LDAP"}, NotBefore: now.Add(-certBackdateWindow), NotAfter: now.Add(certValidityDuration),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, DNSNames: []string{"localhost", host},
		IPAddresses: addresses,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return nil, nil, fmt.Errorf("create local LDAP certificate: %w", err)
	}
	encoded, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, nil, fmt.Errorf("encode LDAP certificate private key: %w", err)
	}
	defer clear(encoded)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: encoded}), nil
}
