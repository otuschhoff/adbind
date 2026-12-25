package ldaptransport

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"runtime"
	"slices"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	useMachineStore               = 0x00000008
	revocationChainExcludeRoot    = 0x40000000
	revocationAccumulativeTimeout = 0x08000000
	certificateContextFlag        = 1 << 1
	ldapCertEncoding              = windows.X509_ASN_ENCODING | windows.PKCS_7_ASN_ENCODING
	maxSerializedCertBytes        = 1 << 20
	maxMachineStoreSnapshotBytes  = 64 << 20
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

//nolint:gochecknoglobals // Cache lazy system DLL procedure resolution for the process lifetime.
var crypt32Procedures = loadCrypt32Procedures()

type trustProcedures struct {
	createEngine             *windows.LazyProc
	freeEngine               *windows.LazyProc
	serializeCertificate     *windows.LazyProc
	addSerializedCertificate *windows.LazyProc
}

func loadCrypt32Procedures() trustProcedures {
	dll := windows.NewLazySystemDLL("crypt32.dll")
	return trustProcedures{
		createEngine:             dll.NewProc("CertCreateCertificateChainEngine"),
		freeEngine:               dll.NewProc("CertFreeCertificateChainEngine"),
		serializeCertificate:     dll.NewProc("CertSerializeCertificateStoreElement"),
		addSerializedCertificate: dll.NewProc("CertAddSerializedElementToStore"),
	}
}

type storedCertificate struct {
	certificate *x509.Certificate
	serialized  []byte
}

func serializeContext(context *windows.CertContext) ([]byte, error) {
	var size uint32
	//nolint:gosec // Crypt32 receives the live certificate context and writes the DWORD size during the call.
	ok, _, err := crypt32Procedures.serializeCertificate.Call(uintptr(unsafe.Pointer(context)), 0, 0, uintptr(unsafe.Pointer(&size)))
	if ok == 0 {
		return nil, fmt.Errorf("measure Windows certificate properties: %w", err)
	}
	if size == 0 || size > maxSerializedCertBytes {
		return nil, errors.New("Windows certificate properties exceed bounded snapshot size") //nolint:staticcheck // Preserve the existing diagnostic text.
	}
	body := make([]byte, size)
	//nolint:gosec // Crypt32 writes to the sized Go buffer only for the duration of the call.
	ok, _, err = crypt32Procedures.serializeCertificate.Call(uintptr(unsafe.Pointer(context)), 0, uintptr(unsafe.Pointer(&body[0])), uintptr(unsafe.Pointer(&size)))
	if ok == 0 {
		return nil, fmt.Errorf("snapshot Windows certificate properties: %w", err)
	}
	return body[:size], nil
}

func openMachineStore(name string) (windows.Handle, error) {
	label, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return 0, err //nolint:wrapcheck // Preserve the native input error.
	}
	//nolint:gosec // The system-store provider requires a UTF-16 name as its pointer-sized parameter.
	store, err := windows.CertOpenStore(windows.CERT_STORE_PROV_SYSTEM_W, 0, 0, windows.CERT_SYSTEM_STORE_LOCAL_MACHINE|windows.CERT_STORE_READONLY_FLAG|windows.CERT_STORE_OPEN_EXISTING_FLAG, uintptr(unsafe.Pointer(label)))
	runtime.KeepAlive(label)
	if err != nil {
		return 0, fmt.Errorf("open LocalMachine %s certificate store: %w", name, err)
	}
	return store, nil
}

// A named error lets the deferred store close report failure on every exit.
func readMachineStore(name string, diagnostic Diagnostic) (_ []storedCertificate, err error) {
	store, err := openMachineStore(name)
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, windows.CertCloseStore(store, 0)) }()
	certs, err := snapshotMachineStore(store, name, diagnostic)
	if err != nil {
		return nil, err
	}
	slices.SortFunc(certs, func(a, b storedCertificate) int {
		if order := bytes.Compare(a.certificate.Raw, b.certificate.Raw); order != 0 {
			return order
		}
		return bytes.Compare(a.serialized, b.serialized)
	})
	return certs, nil
}

// The outstanding context, if any, is released before the caller closes its store.
func snapshotMachineStore(store windows.Handle, name string, diagnostic Diagnostic) (_ []storedCertificate, err error) {
	var previous *windows.CertContext
	defer func() {
		if previous != nil {
			err = errors.Join(err, windows.CertFreeCertificateContext(previous))
		}
	}()
	var certs []storedCertificate
	total := 0
	for count := 0; ; count++ {
		context, enumErr := windows.CertEnumCertificatesInStore(store, previous)
		previous = nil // Enumeration frees its previous context even at EOF.
		if errors.Is(enumErr, syscall.Errno(windows.CRYPT_E_NOT_FOUND)) {
			return certs, nil
		}
		if enumErr != nil {
			return nil, enumErr //nolint:wrapcheck // Retain the CryptoAPI enumeration error.
		}
		previous = context
		if !machineCertWithinBounds(count, context) {
			return nil, errors.New("machine certificate store exceeds bounded snapshot size")
		}
		cert := parseMachineCertificate(context, name, diagnostic)
		if cert == nil {
			continue
		}
		serialized, serializeErr := serializeContext(context)
		if serializeErr != nil {
			return nil, serializeErr
		}
		total += len(serialized)
		if total > maxMachineStoreSnapshotBytes {
			return nil, errors.New("machine certificate properties exceed bounded snapshot size")
		}
		certs = append(certs, storedCertificate{certificate: cert, serialized: serialized})
	}
}

func machineCertWithinBounds(index int, context *windows.CertContext) bool {
	return index < 10000 && context.Length <= 1<<20
}

func parseMachineCertificate(context *windows.CertContext, name string, diagnostic Diagnostic) *x509.Certificate {
	der := nativeCertificateDER(context)
	cert, err := x509.ParseCertificate(bytes.Clone(der))
	if err != nil {
		if diagnostic != nil {
			fingerprint := sha256.Sum256(der)
			diagnostic("[LDAP-TRUST] LocalMachine %s certificate SHA256=%x is unsupported and excluded from LDAP trust: %v", name, fingerprint, err)
		}
		return nil
	}
	return cert
}

// nativeCertificateDER borrows the native bytes until the context is released.
func nativeCertificateDER(context *windows.CertContext) []byte {
	return unsafe.Slice(context.EncodedCert, context.Length) //nolint:gosec // Crypt32 supplies the backing pointer and the byte count.
}

func systemRoots(diagnostic Diagnostic) (systemTrust, error) {
	roots, err := readMachineStore("ROOT", diagnostic)
	if err != nil {
		return systemTrust{}, err
	}
	intermediates, err := readMachineStore("CA", diagnostic)
	if err != nil {
		return systemTrust{}, err
	}
	pool := x509.NewCertPool()
	result := systemTrust{pool: pool}
	hash := sha256.New()
	for index, certs := range [][]storedCertificate{roots, intermediates} {
		var count [4]byte
		binary.LittleEndian.PutUint32(count[:], uint32(len(certs))) //nolint:gosec // Snapshot enumeration caps each store at 10000 entries.
		hash.Write([]byte{byte(index)})
		hash.Write(count[:])
		for _, cert := range certs {
			binary.LittleEndian.PutUint32(count[:], uint32(len(cert.serialized))) //nolint:gosec // serializeContext caps the buffer at 1 MiB.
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

func createCertificateContext(encoding uint32, der []byte) (*windows.CertContext, error) {
	size := uint64(len(der))
	if size == 0 || size > math.MaxUint32 {
		return nil, errors.New("invalid DER length for Windows certificate context")
	}
	return windows.CertCreateCertificateContext(encoding, &der[0], uint32(size)) //nolint:wrapcheck // Retain the CryptoAPI certificate parsing error.
}

func memoryStore(certs []*x509.Certificate, serialized [][]byte) (windows.Handle, error) {
	store, err := windows.CertOpenStore(windows.CERT_STORE_PROV_MEMORY, 0, 0, 0, 0)
	if err != nil {
		return 0, err //nolint:wrapcheck // Retain the CryptoAPI store-open error.
	}
	for _, body := range serialized {
		//nolint:gosec // Crypt32 consumes the serialized byte buffer synchronously.
		ok, _, callErr := crypt32Procedures.addSerializedCertificate.Call(uintptr(store), uintptr(unsafe.Pointer(&body[0])), uintptr(len(body)), windows.CERT_STORE_ADD_ALWAYS, 0, certificateContextFlag, 0, 0)
		if ok == 0 {
			return 0, errors.Join(fmt.Errorf("restore Windows certificate properties: %w", callErr), windows.CertCloseStore(store, 0))
		}
	}
	for _, cert := range certs {
		context, createErr := createCertificateContext(ldapCertEncoding, cert.Raw)
		if createErr != nil {
			return 0, errors.Join(createErr, windows.CertCloseStore(store, 0))
		}
		addErr := errors.Join(windows.CertAddCertificateContextToStore(store, context, windows.CERT_STORE_ADD_ALWAYS, nil), windows.CertFreeCertificateContext(context))
		if addErr != nil {
			return 0, errors.Join(addErr, windows.CertCloseStore(store, 0))
		}
	}
	return store, nil
}

type storedPolicy struct {
	anchor     bool
	serialized []byte
}

func (t *Trust) storedPolicies() map[string]storedPolicy {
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
	return stored
}

func (t *Trust) nativeTrustAnchors(stored map[string]storedPolicy) ([]*x509.Certificate, [][]byte) {
	var roots []*x509.Certificate
	nativeRoots := slices.Clone(t.nativeRoots)
	for _, cert := range t.additional {
		policy := stored[string(cert.Raw)]
		if policy.anchor || !isSelfSignedCA(cert) {
			continue
		}
		if policy.serialized != nil {
			nativeRoots = append(nativeRoots, policy.serialized)
		} else {
			roots = append(roots, cert)
		}
	}
	return roots, nativeRoots
}

func (t *Trust) nativeChainMaterial(peers []*x509.Certificate, stored map[string]storedPolicy) []*x509.Certificate {
	var chainMaterial []*x509.Certificate
	for _, certificates := range [][]*x509.Certificate{t.additional, peers} {
		for _, cert := range certificates {
			if _, present := stored[string(cert.Raw)]; !present {
				chainMaterial = append(chainMaterial, cert)
			}
		}
	}
	return chainMaterial
}

// A named error preserves deferred cleanup failures in the verification result.
func (t *Trust) verify(state tls.ConnectionState, host string) (err error) {
	if _, verifyErr := t.verifyFullChain(state, host); verifyErr != nil {
		return verifyErr
	}
	leaf := state.PeerCertificates[0]
	if hostnameErr := leaf.VerifyHostname(host); hostnameErr != nil {
		return hostnameErr //nolint:wrapcheck // Preserve the original x509 hostname error in ProtectionError.
	}
	stored := t.storedPolicies()
	roots, nativeRoots := t.nativeTrustAnchors(stored)
	rootStore, err := memoryStore(roots, nativeRoots)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, windows.CertCloseStore(rootStore, 0)) }()
	chainMaterial := t.nativeChainMaterial(state.PeerCertificates, stored)
	extraStore, err := memoryStore(chainMaterial, t.nativeIntermediates)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, windows.CertCloseStore(extraStore, 0)) }()
	engine, err := createMachineChainEngine(rootStore, &extraStore)
	if err != nil {
		return err
	}
	defer releaseChainEngine(engine)
	context, err := createCertificateContext(ldapCertEncoding, leaf.Raw)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, windows.CertFreeCertificateContext(context)) }()
	return t.verifyNativeChain(engine, extraStore, context, host)
}

func createMachineChainEngine(rootStore windows.Handle, extraStore *windows.Handle) (windows.Handle, error) {
	config := chainEngineConfig{Flags: useMachineStore, ExclusiveRoot: rootStore, AdditionalCount: 1, AdditionalStores: extraStore, URLTimeout: 2000}
	config.Size = uint32(unsafe.Sizeof(config))
	var engine windows.Handle
	//nolint:gosec // The SDK config and output handle are passed by address for the duration of the call.
	ok, _, callErr := crypt32Procedures.createEngine.Call(uintptr(unsafe.Pointer(&config)), uintptr(unsafe.Pointer(&engine)))
	if ok == 0 {
		return 0, fmt.Errorf("create machine certificate-chain engine: %w", callErr)
	}
	return engine, nil
}

func releaseChainEngine(engine windows.Handle) {
	//nolint:errcheck,gosec // CertFreeCertificateChainEngine returns void; the last-error value is not meaningful.
	crypt32Procedures.freeEngine.Call(uintptr(engine))
}

func (t *Trust) verifyNativeChain(engine, extraStore windows.Handle, context *windows.CertContext, host string) error {
	oid, err := windows.BytePtrFromString("1.3.6.1.5.5.7.3.1")
	if err != nil {
		return err //nolint:wrapcheck // Retain the Windows OID conversion error.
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
	if chainErr := windows.CertGetCertificateChain(engine, context, nil, extraStore, &para, flags, 0, &chain); chainErr != nil {
		return chainErr //nolint:wrapcheck // Retain the CryptoAPI chain-building error.
	}
	if chain == nil {
		return errors.New("native verifier returned an empty LDAP certificate chain")
	}
	defer windows.CertFreeCertificateChain(chain)
	if code := chain.TrustStatus.ErrorStatus; code != 0 {
		return fmt.Errorf("Windows LDAP chain/revocation validation rejected certificate (trust status 0x%08x)", code) //nolint:staticcheck // Preserve the existing diagnostic text.
	}
	if policyErr := verifyNativeSSLPolicy(chain, host); policyErr != nil {
		return policyErr
	}
	return verifyNativeSignatures(chain)
}

func verifyNativeSSLPolicy(chain *windows.CertChainContext, host string) error {
	label, err := windows.UTF16PtrFromString(host)
	if err != nil {
		return err //nolint:wrapcheck // Retain the Windows server name conversion error.
	}
	ssl := windows.SSLExtraCertChainPolicyPara{AuthType: windows.AUTHTYPE_SERVER, ServerName: label}
	ssl.Size = uint32(unsafe.Sizeof(ssl))
	policy := windows.CertChainPolicyPara{ExtraPolicyPara: windows.Pointer(unsafe.Pointer(&ssl))} //nolint:gosec // CryptoAPI requires the SSL-specific policy via an untyped pointer.
	policy.Size = uint32(unsafe.Sizeof(policy))
	status := windows.CertChainPolicyStatus{}
	status.Size = uint32(unsafe.Sizeof(status))
	if policyErr := windows.CertVerifyCertificateChainPolicy(windows.CERT_CHAIN_POLICY_SSL, chain, &policy, &status); policyErr != nil {
		return policyErr //nolint:wrapcheck // Retain the CryptoAPI policy error.
	}
	if status.Error != 0 {
		return fmt.Errorf("Windows LDAP SSL certificate policy rejected certificate (code 0x%08x)", status.Error) //nolint:staticcheck // Preserve the existing diagnostic text.
	}
	return nil
}

func verifyNativeSignatures(chain *windows.CertChainContext) error {
	if chain.ChainCount == 0 || chain.Chains == nil {
		return errors.New("native verifier returned an empty LDAP certificate chain")
	}
	simple := *chain.Chains
	if simple == nil || simple.Elements == nil || simple.NumElements == 0 || simple.NumElements > 64 {
		return errors.New("native verifier returned an invalid LDAP chain length")
	}
	certificates := make([]*x509.Certificate, 0, simple.NumElements)
	for _, element := range unsafe.Slice(simple.Elements, simple.NumElements) { //nolint:gosec // Crypt32 owns this bounded array until the chain is freed.
		cert, err := x509.ParseCertificate(bytes.Clone(nativeCertificateDER(element.CertContext)))
		if err != nil {
			return err //nolint:wrapcheck // Preserve the original x509 parsing error.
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
