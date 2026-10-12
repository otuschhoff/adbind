package sspimachine

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"runtime"
	"strings"
	"time"
	"unicode/utf16"
	"unsafe"

	"github.com/otuschhoff/adbind/pkg/windowsplatform"
	"golang.org/x/sys/windows"
)

const (
	bufferData             = 1
	bufferToken            = 2
	bufferPadding          = 9
	bufferStream           = 10
	bufferBindings         = 14
	qopNoEncrypt           = 0x80000001
	requestMutual          = 2
	requestReplay          = 4
	requestSequence        = 8
	requestConfidential    = 16
	requestConnection      = 0x800
	requestIntegrity       = 0x10000
	statusContinue         = 0x90312
	statusComplete         = 0x90313
	statusCompleteContinue = 0x90314
)

var (
	secur32               = windows.NewLazySystemDLL("secur32.dll")
	acquireCredentials    = secur32.NewProc("AcquireCredentialsHandleW")
	initializeContext     = secur32.NewProc("InitializeSecurityContextW")
	completeToken         = secur32.NewProc("CompleteAuthToken")
	queryAttributes       = secur32.NewProc("QueryContextAttributesW")
	encryptMessage        = secur32.NewProc("EncryptMessage")
	decryptMessage        = secur32.NewProc("DecryptMessage")
	deleteContext         = secur32.NewProc("DeleteSecurityContext")
	freeCredentials       = secur32.NewProc("FreeCredentialsHandle")
	freeBuffer            = secur32.NewProc("FreeContextBuffer")
	netapi32              = windows.NewLazySystemDLL("netapi32.dll")
	domainInformation     = netapi32.NewProc("DsRoleGetPrimaryDomainInformation")
	freeDomainInformation = netapi32.NewProc("DsRoleFreeMemory")
)

type nativeError struct {
	stage  string
	status uint32
}

func (e *nativeError) Error() string {
	return fmt.Sprintf("SSPI native operation failed: stage=%s status=0x%08x", e.stage, e.status)
}

type secHandle struct{ lower, upper uintptr }
type secBuffer struct {
	size, kind uint32
	data       unsafe.Pointer
}
type secDescriptor struct {
	version, count uint32
	buffers        *secBuffer
}
type timestamp struct{ low, high uint32 }
type contextSizes struct{ token, signature, block, trailer uint32 }
type nativeNames struct{ client, server *uint16 }
type packageInfo struct {
	capabilities   uint32
	version, rpcID uint16
	maxToken       uint32
	name, comment  *uint16
}
type negotiationInfo struct {
	info  *packageInfo
	state uint32
}
type contextLifespan struct{ start, expiry timestamp }
type keyInfo struct {
	signature, encryption                         *uint16
	bits, signatureAlgorithm, encryptionAlgorithm uint32
}
type primaryDomain struct {
	role, flags       uint32
	flat, dns, forest *uint16
	guid              windows.GUID
}

type nativeProvider struct{}

type nativeSession struct {
	credential, context           secHandle
	credentialOwned, contextOwned bool
	sizes                         contextSizes
}

var _ provider = nativeProvider{}
var _ session = (*nativeSession)(nil)

func nativeStatus(stage string, status uintptr) error {
	if uint32(status) == 0 {
		return nil
	}
	return &nativeError{stage: stage, status: uint32(status)}
}

func nativeString(pointer *uint16) (string, error) {
	if pointer == nil {
		return "", errors.New("SSPI native identity is absent")
	}
	var units []uint16
	for offset := 0; offset < 4096; offset++ {
		unit := *(*uint16)(unsafe.Add(unsafe.Pointer(pointer), offset*2))
		if unit == 0 {
			return string(utf16.Decode(units)), nil
		}
		units = append(units, unit)
	}
	return "", errors.New("SSPI native identity exceeds its bound")
}

func inspectNativeIdentity(opts Options) (_ Identity, err error) {
	expectedSID, err := windowsplatform.ServiceSID(opts.ServiceName)
	if err != nil {
		return Identity{}, err
	}
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return Identity{}, err
	}
	if user.User.Sid.String() != expectedSID {
		return Identity{}, errors.New("SSPI requires the actual virtual service account; interactive or LocalSystem credentials are not machine proof")
	}
	var impersonation windows.Token
	err = windows.OpenThreadToken(windows.CurrentThread(), windows.TOKEN_QUERY, true, &impersonation)
	if err == nil {
		return Identity{}, errors.Join(errors.New("SSPI acquisition refuses thread impersonation"), impersonation.Close())
	}
	if !errors.Is(err, windows.ERROR_NO_TOKEN) {
		return Identity{}, err
	}
	var joinedName *uint16
	var joinStatus uint32
	if err := windows.NetGetJoinInformation(nil, &joinedName, &joinStatus); err != nil {
		return Identity{}, err
	}
	defer func() { err = errors.Join(err, windows.NetApiBufferFree((*byte)(unsafe.Pointer(joinedName)))) }()
	if joinStatus != 3 {
		return Identity{}, errors.New("SSPI machine transport requires an AD domain-joined host")
	}
	var domain *primaryDomain
	result, _, _ := domainInformation.Call(0, 1, uintptr(unsafe.Pointer(&domain)))
	if err := nativeStatus("domain_identity", result); err != nil {
		return Identity{}, err
	}
	if domain == nil {
		return Identity{}, errors.New("SSPI domain API returned no machine membership")
	}
	defer freeDomainInformation.Call(uintptr(unsafe.Pointer(domain)))
	if domain.role != 1 && domain.role != 3 && domain.role != 4 && domain.role != 5 {
		return Identity{}, errors.New("SSPI machine role is not domain joined")
	}
	dns, err := nativeString(domain.dns)
	if err != nil {
		return Identity{}, err
	}
	flat, err := nativeString(domain.flat)
	if err != nil {
		return Identity{}, err
	}
	if !strings.EqualFold(dns, opts.Domain) || flat == "" {
		return Identity{}, errors.New("SSPI machine domain differs from the configured authority")
	}
	var name [256]uint16
	length := uint32(len(name))
	if err := windows.GetComputerNameEx(0, &name[0], &length); err != nil {
		return Identity{}, err
	}
	if length == 0 || length >= uint32(len(name)) {
		return Identity{}, errors.New("SSPI machine account name is invalid")
	}
	return Identity{Domain: opts.Domain, FlatDomain: flat, Computer: windows.UTF16ToString(name[:length]), ServiceSID: expectedSID}, nil
}

func (nativeProvider) acquire(ctx context.Context, opts Options) (_ session, _ Identity, err error) {
	if err := validateOptions(opts); err != nil {
		return nil, Identity{}, err
	}
	if err := ctx.Err(); err != nil {
		return nil, Identity{}, err
	}
	// Default SSPI credentials are acquired on the same non-impersonating thread
	// whose actual token was verified. Subsequent calls use the explicit handle.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	identity, err := inspectNativeIdentity(opts)
	if err != nil {
		return nil, Identity{}, err
	}
	if err := ctx.Err(); err != nil {
		return nil, Identity{}, err
	}
	kerberos, err := windows.UTF16PtrFromString("Kerberos")
	if err != nil {
		return nil, Identity{}, err
	}
	owner := &nativeSession{}
	var expiry timestamp
	result, _, _ := acquireCredentials.Call(0, uintptr(unsafe.Pointer(kerberos)), 2, 0, 0, 0, 0,
		uintptr(unsafe.Pointer(&owner.credential)), uintptr(unsafe.Pointer(&expiry)))
	if err := nativeStatus("acquire", result); err != nil {
		return nil, Identity{}, err
	}
	owner.credentialOwned = true
	if err := ctx.Err(); err != nil {
		return nil, Identity{}, errors.Join(err, owner.close())
	}
	return owner, identity, nil
}

func descriptor(buffers []secBuffer) secDescriptor {
	return secDescriptor{count: uint32(len(buffers)), buffers: &buffers[0]}
}

func byteBuffer(kind uint32, body []byte) secBuffer {
	var pointer unsafe.Pointer
	if len(body) != 0 {
		pointer = unsafe.Pointer(&body[0])
	}
	return secBuffer{size: uint32(len(body)), kind: kind, data: pointer}
}

func bufferBytes(buffer secBuffer, allocation []byte) ([]byte, error) {
	if buffer.size == 0 {
		return nil, nil
	}
	if buffer.data == nil || len(allocation) == 0 || int(buffer.size) > len(allocation) {
		return nil, errors.New("SSPI native output buffer exceeds its allocation")
	}
	start, pointer := uintptr(unsafe.Pointer(&allocation[0])), uintptr(buffer.data)
	if pointer < start || pointer-start > uintptr(len(allocation))-uintptr(buffer.size) {
		return nil, errors.New("SSPI native output points outside its owned buffer")
	}
	return bytes.Clone(unsafe.Slice((*byte)(buffer.data), int(buffer.size))), nil
}

func (s *nativeSession) initialize(ctx context.Context, target string, input, bindings []byte, confidential bool) ([]byte, bool, error) {
	if err := ctx.Err(); err != nil {
		return nil, false, err
	}
	if !s.credentialOwned || len(input) > maxToken || len(bindings) > 128 {
		return nil, false, errors.New("invalid SSPI credential or input bound")
	}
	name, err := windows.UTF16PtrFromString(target)
	if err != nil {
		return nil, false, err
	}
	tokens := []secBuffer{}
	if len(input) != 0 {
		tokens = append(tokens, byteBuffer(bufferToken, input))
	}
	if len(bindings) != 0 {
		tokens = append(tokens, byteBuffer(bufferBindings, bindings))
	}
	var inputDesc *secDescriptor
	if len(tokens) != 0 {
		desc := descriptor(tokens)
		inputDesc = &desc
	}
	var previous *secHandle
	if s.contextOwned {
		previous = &s.context
	}
	output := make([]byte, maxToken)
	defer clear(output)
	outputBuffers := []secBuffer{byteBuffer(bufferToken, output)}
	outputDesc := descriptor(outputBuffers)
	request := uint32(requestMutual | requestReplay | requestSequence | requestIntegrity | requestConnection)
	if confidential {
		request |= requestConfidential
	}
	var returned uint32
	var expiry timestamp
	result, _, _ := initializeContext.Call(uintptr(unsafe.Pointer(&s.credential)), uintptr(unsafe.Pointer(previous)),
		uintptr(unsafe.Pointer(name)), uintptr(request), 0, 0, uintptr(unsafe.Pointer(inputDesc)), 0,
		uintptr(unsafe.Pointer(&s.context)), uintptr(unsafe.Pointer(&outputDesc)),
		uintptr(unsafe.Pointer(&returned)), uintptr(unsafe.Pointer(&expiry)))
	runtime.KeepAlive(tokens)
	runtime.KeepAlive(input)
	runtime.KeepAlive(bindings)
	code := uint32(result)
	if code == 0 || code == statusContinue || code == statusComplete || code == statusCompleteContinue {
		s.contextOwned = true
	} else {
		// A provider can return a partially initialized context on failure.
		s.contextOwned = s.contextOwned || s.context.lower != 0 || s.context.upper != 0
		return nil, false, nativeStatus("initialize", result)
	}
	if code == statusComplete || code == statusCompleteContinue {
		completed, _, _ := completeToken.Call(uintptr(unsafe.Pointer(&s.context)), uintptr(unsafe.Pointer(&outputDesc)))
		if err := nativeStatus("complete_token", completed); err != nil {
			return nil, false, err
		}
	}
	body, err := bufferBytes(outputBuffers[0], output)
	return body, code == statusContinue || code == statusCompleteContinue, err
}

func (s *nativeSession) query(attribute uint32, output unsafe.Pointer) error {
	if !s.contextOwned {
		return errors.New("SSPI context is not owned")
	}
	result, _, _ := queryAttributes.Call(uintptr(unsafe.Pointer(&s.context)), uintptr(attribute), uintptr(output))
	return nativeStatus("query_context", result)
}

func releaseNative(pointer unsafe.Pointer) error {
	if pointer == nil {
		return nil
	}
	result, _, _ := freeBuffer.Call(uintptr(pointer))
	return nativeStatus("free_buffer", result)
}

func (s *nativeSession) attributes(ctx context.Context) (_ attributes, err error) {
	if err := ctx.Err(); err != nil {
		return attributes{}, err
	}
	var names nativeNames
	defer func() {
		err = errors.Join(err, releaseNative(unsafe.Pointer(names.client)), releaseNative(unsafe.Pointer(names.server)))
	}()
	if err := s.query(13, unsafe.Pointer(&names)); err != nil {
		return attributes{}, err
	}
	client, err := nativeString(names.client)
	if err != nil {
		return attributes{}, err
	}
	server, err := nativeString(names.server)
	if err != nil {
		return attributes{}, err
	}
	var info negotiationInfo
	defer func() { err = errors.Join(err, releaseNative(unsafe.Pointer(info.info))) }()
	if err := s.query(12, unsafe.Pointer(&info)); err != nil {
		return attributes{}, err
	}
	if info.info == nil || info.state != 0 {
		return attributes{}, errors.New("SSPI package negotiation is incomplete")
	}
	name, err := nativeString(info.info.name)
	if err != nil {
		return attributes{}, err
	}
	var flags uint32
	if err := s.query(14, unsafe.Pointer(&flags)); err != nil {
		return attributes{}, err
	}
	if err := s.query(0, unsafe.Pointer(&s.sizes)); err != nil {
		return attributes{}, err
	}
	var key keyInfo
	defer func() {
		err = errors.Join(err, releaseNative(unsafe.Pointer(key.signature)), releaseNative(unsafe.Pointer(key.encryption)))
	}()
	if err := s.query(5, unsafe.Pointer(&key)); err != nil {
		return attributes{}, err
	}
	var life contextLifespan
	if err := s.query(2, unsafe.Pointer(&life)); err != nil {
		return attributes{}, err
	}
	ticks := uint64(life.expiry.high)<<32 | uint64(life.expiry.low)
	if ticks == 0 || ticks>>63 != 0 {
		return attributes{}, errors.New("SSPI context expiry is invalid")
	}
	expiry := time.Unix(int64(ticks/10000000)-11644473600, int64(ticks%10000000)*100)
	return attributes{Package: name, Client: client, Server: server, Expires: expiry,
		Mutual: flags&requestMutual != 0, Replay: flags&requestReplay != 0, Sequence: flags&requestSequence != 0,
		Delegated: flags&1 != 0,
		Integrity: flags&requestIntegrity != 0, Confidential: flags&requestConfidential != 0,
		Trailer: int(s.sizes.trailer), Block: int(s.sizes.block), KeyBits: key.bits}, nil
}

func (s *nativeSession) wrap(message []byte, confidential bool, sequence uint32) ([]byte, error) {
	if !s.contextOwned || len(message) == 0 || len(message) > maxToken ||
		s.sizes.trailer == 0 || s.sizes.trailer > maxToken/2 || s.sizes.block > maxToken/2 {
		return nil, errors.New("invalid SSPI encryption state or buffer limits")
	}
	trailer, data, padding := make([]byte, s.sizes.trailer), bytes.Clone(message), make([]byte, s.sizes.block)
	defer clear(trailer)
	defer clear(data)
	defer clear(padding)
	buffers := []secBuffer{byteBuffer(bufferToken, trailer), byteBuffer(bufferData, data), byteBuffer(bufferPadding, padding)}
	desc := descriptor(buffers)
	qop := uint32(qopNoEncrypt)
	if confidential {
		qop = 0
	}
	result, _, _ := encryptMessage.Call(uintptr(unsafe.Pointer(&s.context)), uintptr(qop), uintptr(unsafe.Pointer(&desc)), uintptr(sequence))
	if err := nativeStatus("encrypt", result); err != nil {
		return nil, err
	}
	var output []byte
	for index, allocation := range [][]byte{trailer, data, padding} {
		part, err := bufferBytes(buffers[index], allocation)
		if err != nil {
			clear(output)
			return nil, err
		}
		output = append(output, part...)
		clear(part)
	}
	if err := validateCFXToken(output, false); err != nil {
		clear(output)
		return nil, err
	}
	if (output[2]&2 != 0) != confidential {
		clear(output)
		return nil, errors.New("SSPI native record confidentiality differs from the requested protection")
	}
	return output, nil
}

func (s *nativeSession) unwrap(encoded []byte, sequence uint32) ([]byte, bool, error) {
	if !s.contextOwned || len(encoded) == 0 || len(encoded) > maxToken {
		return nil, false, errors.New("invalid SSPI decryption state or token limit")
	}
	if err := validateCFXToken(encoded, true); err != nil {
		return nil, false, err
	}
	token := bytes.Clone(encoded)
	defer clear(token)
	buffers := []secBuffer{byteBuffer(bufferStream, token), {kind: bufferData}}
	desc := descriptor(buffers)
	var qop uint32
	result, _, _ := decryptMessage.Call(uintptr(unsafe.Pointer(&s.context)), uintptr(unsafe.Pointer(&desc)), uintptr(sequence), uintptr(unsafe.Pointer(&qop)))
	if err := nativeStatus("decrypt", result); err != nil {
		return nil, false, err
	}
	if qop != 0 && qop != qopNoEncrypt {
		return nil, false, errors.New("SSPI returned an unsupported message protection level")
	}
	if (encoded[2]&2 != 0) != (qop == 0) {
		return nil, false, errors.New("SSPI native record confidentiality differs from its verified quality of protection")
	}
	body, err := bufferBytes(buffers[1], token)
	return body, qop == 0, err
}

func (s *nativeSession) close() error {
	var err error
	if s.contextOwned {
		result, _, _ := deleteContext.Call(uintptr(unsafe.Pointer(&s.context)))
		err = errors.Join(err, nativeStatus("delete_context", result))
		s.contextOwned, s.context = false, secHandle{}
	}
	if s.credentialOwned {
		result, _, _ := freeCredentials.Call(uintptr(unsafe.Pointer(&s.credential)))
		err = errors.Join(err, nativeStatus("free_credentials", result))
		s.credentialOwned, s.credential = false, secHandle{}
	}
	return err
}
