package ldaptransport

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"runtime"
	"slices"
	"sync"
	"syscall"
	"unsafe"

	"github.com/otuschhoff/adbind/pkg/logging"
	"golang.org/x/sys/windows"
)

const (
	useMachineStore               = 0x00000008
	revocationChainExcludeRoot    = 0x40000000
	revocationAccumulativeTimeout = 0x08000000
	certificateContextFlag        = 1 << 1
)

// CERT_CHAIN_ENGINE_CONFIG layout from the Windows SDK. Exclusive roots keep
// installer/current-user trust out of the service's chain engine.
type chainEngineConfig struct {
	Size             uint32
	RestrictedRoot   windows.Handle
	RestrictedTrust  windows.Handle
	RestrictedOther  windows.Handle
	AdditionalCount  uint32
	AdditionalStores *windows.Handle
	Flags            uint32
	URLTimeout       uint32
	MaxCached        uint32
	CycleModulus     uint32
	ExclusiveRoot    windows.Handle
	ExclusivePeople  windows.Handle
	ExclusiveFlags   uint32
}

var crypt32 = windows.NewLazySystemDLL("crypt32.dll")
var createEngine = crypt32.NewProc("CertCreateCertificateChainEngine")
var freeEngine = crypt32.NewProc("CertFreeCertificateChainEngine")
var serializeCertificate = crypt32.NewProc("CertSerializeCertificateStoreElement")
var addSerializedCertificate = crypt32.NewProc("CertAddSerializedElementToStore")
var unsupportedMachineCertificates struct {
	sync.Mutex
	seen map[[32]byte]bool
	fifo [256][32]byte
	next int
}

func reportUnsupportedMachineCertificate(name string, encoded []byte, err error) {
	fingerprint := sha256.Sum256(encoded)
	cache := &unsupportedMachineCertificates
	cache.Lock()
	if cache.seen[fingerprint] {
		cache.Unlock()
		return
	}
	if cache.seen == nil {
		cache.seen = make(map[[32]byte]bool)
	}
	delete(cache.seen, cache.fifo[cache.next])
	cache.fifo[cache.next] = fingerprint
	cache.seen[fingerprint] = true
	cache.next = (cache.next + 1) % len(cache.fifo)
	cache.Unlock()
	logging.Warnf("[LDAP-TRUST] LocalMachine %s certificate SHA256=%x is unsupported and excluded from LDAP trust: %v", name, fingerprint, err)
}

type storedCertificate struct {
	certificate *x509.Certificate
	serialized  []byte
}

func serializeContext(context *windows.CertContext) ([]byte, error) {
	var size uint32
	ok, _, err := serializeCertificate.Call(uintptr(unsafe.Pointer(context)), 0, 0, uintptr(unsafe.Pointer(&size)))
	if ok == 0 {
		return nil, fmt.Errorf("measure Windows certificate properties: %w", err)
	}
	if size == 0 || size > 1<<20 {
		return nil, errors.New("Windows certificate properties exceed bounded snapshot size")
	}
	body := make([]byte, size)
	ok, _, err = serializeCertificate.Call(uintptr(unsafe.Pointer(context)), 0, uintptr(unsafe.Pointer(&body[0])), uintptr(unsafe.Pointer(&size)))
	if ok == 0 {
		return nil, fmt.Errorf("snapshot Windows certificate properties: %w", err)
	}
	return body[:size], nil
}

func readMachineStore(name string) (certs []storedCertificate, err error) {
	label, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return nil, err
	}
	store, err := windows.CertOpenStore(windows.CERT_STORE_PROV_SYSTEM_W, 0, 0, windows.CERT_SYSTEM_STORE_LOCAL_MACHINE|windows.CERT_STORE_READONLY_FLAG|windows.CERT_STORE_OPEN_EXISTING_FLAG, uintptr(unsafe.Pointer(label)))
	runtime.KeepAlive(label)
	if err != nil {
		return nil, fmt.Errorf("open LocalMachine %s certificate store: %w", name, err)
	}
	defer func() { err = errors.Join(err, windows.CertCloseStore(store, 0)) }()
	var previous *windows.CertContext
	defer func() {
		if previous != nil {
			err = errors.Join(err, windows.CertFreeCertificateContext(previous))
		}
	}()
	total := 0
	for count := 0; ; count++ {
		context, enumErr := windows.CertEnumCertificatesInStore(store, previous)
		previous = nil // Enumeration frees its previous context even at EOF.
		if enumErr != nil {
			if errors.Is(enumErr, syscall.Errno(windows.CRYPT_E_NOT_FOUND)) {
				break
			}
			return nil, enumErr
		}
		previous = context
		if count >= 10000 || context.Length > 1<<20 {
			return nil, errors.New("machine certificate store exceeds bounded snapshot size")
		}
		cert, parseErr := x509.ParseCertificate(bytes.Clone(unsafe.Slice(context.EncodedCert, context.Length)))
		if parseErr != nil {
			reportUnsupportedMachineCertificate(name, unsafe.Slice(context.EncodedCert, context.Length), parseErr)
			continue
		}
		serialized, serializeErr := serializeContext(context)
		if serializeErr != nil {
			return nil, serializeErr
		}
		total += len(serialized)
		if total > 64<<20 {
			return nil, errors.New("machine certificate properties exceed bounded snapshot size")
		}
		certs = append(certs, storedCertificate{certificate: cert, serialized: serialized})
	}
	slices.SortFunc(certs, func(a, b storedCertificate) int {
		if order := bytes.Compare(a.certificate.Raw, b.certificate.Raw); order != 0 {
			return order
		}
		return bytes.Compare(a.serialized, b.serialized)
	})
	return certs, nil
}

func systemRoots() (systemTrust, error) {
	roots, err := readMachineStore("ROOT")
	if err != nil {
		return systemTrust{}, err
	}
	intermediates, err := readMachineStore("CA")
	if err != nil {
		return systemTrust{}, err
	}
	pool := x509.NewCertPool()
	result := systemTrust{pool: pool}
	hash := sha256.New()
	for index, certs := range [][]storedCertificate{roots, intermediates} {
		var count [4]byte
		binary.LittleEndian.PutUint32(count[:], uint32(len(certs)))
		hash.Write([]byte{byte(index)})
		hash.Write(count[:])
		for _, cert := range certs {
			binary.LittleEndian.PutUint32(count[:], uint32(len(cert.serialized)))
			hash.Write(count[:])
			hash.Write(cert.serialized)
			if index == 0 {
				pool.AddCert(cert.certificate)
				result.roots = append(result.roots, cert.certificate)
				result.nativeRoots = append(result.nativeRoots, cert.serialized)
			} else {
				result.intermediates = append(result.intermediates, cert.certificate)
				result.nativeIntermediates = append(result.nativeIntermediates, cert.serialized)
			}
		}
	}
	copy(result.fingerprint[:], hash.Sum(nil))
	return result, nil
}

func memoryStore(certs []*x509.Certificate, serialized [][]byte) (store windows.Handle, err error) {
	store, err = windows.CertOpenStore(windows.CERT_STORE_PROV_MEMORY, 0, 0, 0, 0)
	if err != nil {
		return 0, err
	}
	for _, body := range serialized {
		ok, _, callErr := addSerializedCertificate.Call(uintptr(store), uintptr(unsafe.Pointer(&body[0])), uintptr(len(body)), windows.CERT_STORE_ADD_ALWAYS, 0, certificateContextFlag, 0, 0)
		if ok == 0 {
			return 0, errors.Join(fmt.Errorf("restore Windows certificate properties: %w", callErr), windows.CertCloseStore(store, 0))
		}
	}
	for _, cert := range certs {
		context, createErr := windows.CertCreateCertificateContext(windows.X509_ASN_ENCODING|windows.PKCS_7_ASN_ENCODING, &cert.Raw[0], uint32(len(cert.Raw)))
		if createErr != nil {
			err = createErr
			break
		}
		err = errors.Join(windows.CertAddCertificateContextToStore(store, context, windows.CERT_STORE_ADD_ALWAYS, nil), windows.CertFreeCertificateContext(context))
		if err != nil {
			break
		}
	}
	if err != nil {
		return 0, errors.Join(err, windows.CertCloseStore(store, 0))
	}
	return store, nil
}

func (t *Trust) verify(state tls.ConnectionState, host string) (err error) {
	if _, err := t.verifyFullChain(state, host); err != nil {
		return err
	}
	leaf := state.PeerCertificates[0]
	if err := leaf.VerifyHostname(host); err != nil {
		return err
	}
	var roots []*x509.Certificate
	nativeRoots := slices.Clone(t.nativeRoots)
	type storedPolicy struct {
		anchor     bool
		serialized []byte
	}
	stored := make(map[string]storedPolicy, len(t.machineRoots)+len(t.machineIntermediates))
	for group, certificates := range [][]*x509.Certificate{t.machineRoots, t.machineIntermediates} {
		for index, cert := range certificates {
			policy := storedPolicy{anchor: group == 0}
			if group == 1 {
				policy.serialized = t.nativeIntermediates[index]
			}
			if _, present := stored[string(cert.Raw)]; !present {
				stored[string(cert.Raw)] = policy
			}
		}
	}
	for _, cert := range t.additional {
		policy := stored[string(cert.Raw)]
		if !policy.anchor && bytes.Equal(cert.RawSubject, cert.RawIssuer) && cert.CheckSignatureFrom(cert) == nil {
			if policy.serialized != nil {
				nativeRoots = append(nativeRoots, policy.serialized)
			} else {
				roots = append(roots, cert)
			}
		}
	}
	rootStore, err := memoryStore(roots, nativeRoots)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, windows.CertCloseStore(rootStore, 0)) }()
	var chainMaterial []*x509.Certificate
	for _, certificates := range [][]*x509.Certificate{t.additional, state.PeerCertificates} {
		for _, cert := range certificates {
			if _, present := stored[string(cert.Raw)]; !present {
				chainMaterial = append(chainMaterial, cert)
			}
		}
	}
	extraStore, err := memoryStore(chainMaterial, t.nativeIntermediates)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, windows.CertCloseStore(extraStore, 0)) }()
	config := chainEngineConfig{Flags: useMachineStore, ExclusiveRoot: rootStore, AdditionalCount: 1, AdditionalStores: &extraStore, URLTimeout: 2000}
	config.Size = uint32(unsafe.Sizeof(config))
	var engine windows.Handle
	ok, _, callErr := createEngine.Call(uintptr(unsafe.Pointer(&config)), uintptr(unsafe.Pointer(&engine)))
	if ok == 0 {
		return fmt.Errorf("create machine certificate-chain engine: %w", callErr)
	}
	defer freeEngine.Call(uintptr(engine))
	context, err := windows.CertCreateCertificateContext(windows.X509_ASN_ENCODING|windows.PKCS_7_ASN_ENCODING, &leaf.Raw[0], uint32(len(leaf.Raw)))
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, windows.CertFreeCertificateContext(context)) }()
	oid, err := windows.BytePtrFromString("1.3.6.1.5.5.7.3.1")
	if err != nil {
		return err
	}
	para := windows.CertChainPara{URLRetrievalTimeout: 2000}
	para.Size = uint32(unsafe.Sizeof(para))
	para.RequestedUsage.Usage.Length = 1
	para.RequestedUsage.Usage.UsageIdentifiers = &oid
	flags := uint32(0)
	if t.revocation == "strict" {
		flags = revocationChainExcludeRoot | revocationAccumulativeTimeout
	}
	var chain *windows.CertChainContext
	if err := windows.CertGetCertificateChain(engine, context, nil, extraStore, &para, flags, 0, &chain); err != nil {
		return err
	}
	defer windows.CertFreeCertificateChain(chain)
	if code := chain.TrustStatus.ErrorStatus; code != 0 {
		return fmt.Errorf("Windows LDAP chain/revocation validation rejected certificate (trust status 0x%08x)", code)
	}
	label, err := windows.UTF16PtrFromString(host)
	if err != nil {
		return err
	}
	ssl := windows.SSLExtraCertChainPolicyPara{AuthType: windows.AUTHTYPE_SERVER, ServerName: label}
	ssl.Size = uint32(unsafe.Sizeof(ssl))
	policy := windows.CertChainPolicyPara{ExtraPolicyPara: windows.Pointer(unsafe.Pointer(&ssl))}
	policy.Size = uint32(unsafe.Sizeof(policy))
	status := windows.CertChainPolicyStatus{}
	status.Size = uint32(unsafe.Sizeof(status))
	if err := windows.CertVerifyCertificateChainPolicy(windows.CERT_CHAIN_POLICY_SSL, chain, &policy, &status); err != nil {
		return err
	}
	if status.Error != 0 {
		return fmt.Errorf("Windows LDAP SSL certificate policy rejected certificate (code 0x%08x)", status.Error)
	}
	if chain.ChainCount == 0 || chain.Chains == nil {
		return errors.New("native verifier returned an empty LDAP certificate chain")
	}
	simple := unsafe.Slice(chain.Chains, chain.ChainCount)[0]
	if simple.NumElements == 0 || simple.NumElements > 64 {
		return errors.New("native verifier returned an invalid LDAP chain length")
	}
	var certificates []*x509.Certificate
	for _, element := range unsafe.Slice(simple.Elements, simple.NumElements) {
		cert, err := x509.ParseCertificate(bytes.Clone(unsafe.Slice(element.CertContext.EncodedCert, element.CertContext.Length)))
		if err != nil {
			return err
		}
		certificates = append(certificates, cert)
	}
	for i := 0; i+1 < len(certificates); i++ {
		if err := certificates[i].CheckSignatureFrom(certificates[i+1]); err != nil {
			return fmt.Errorf("LDAP certificate signature policy: %w", err)
		}
	}
	return nil
}
