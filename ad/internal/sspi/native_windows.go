package sspi

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"runtime"
	"time"
	"unicode/utf16"
	"unsafe"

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

//nolint:gochecknoglobals // LazyDLL and LazyProc cache the system DLL and its fixed SSPI entry points.
var (
	secur32            = windows.NewLazySystemDLL("secur32.dll")
	acquireCredentials = secur32.NewProc("AcquireCredentialsHandleW")
	initializeContext  = secur32.NewProc("InitializeSecurityContextW")
	completeToken      = secur32.NewProc("CompleteAuthToken")
	queryAttributes    = secur32.NewProc("QueryContextAttributesW")
	encryptMessage     = secur32.NewProc("EncryptMessage")
	decryptMessage     = secur32.NewProc("DecryptMessage")
	deleteContext      = secur32.NewProc("DeleteSecurityContext")
	freeCredentials    = secur32.NewProc("FreeCredentialsHandle")
	freeBuffer         = secur32.NewProc("FreeContextBuffer")
)

type nativeError struct {
	stage  string
	status uint32
}

func (e *nativeError) Error() string {
	return fmt.Sprintf("SSPI native operation failed: stage=%s status=0x%08x", e.stage, e.status)
}

type (
	secHandle struct{ lower, upper uintptr }
	secBuffer struct {
		size, kind uint32
		data       unsafe.Pointer
	}
)

type secDescriptor struct {
	version, count uint32
	buffers        *secBuffer
}
type (
	timestamp    struct{ low, high uint32 }
	contextSizes struct {
		_, _           uint32 // Max token and signature sizes are not consumed.
		block, trailer uint32
	}
	nativeNames struct{ client, server *uint16 }
	packageInfo struct {
		capabilities   uint32
		version, rpcID uint16
		maxToken       uint32
		name, comment  *uint16
	}
)

type negotiationInfo struct {
	info  *packageInfo
	state uint32
}
type (
	contextLifespan struct{ start, expiry timestamp }
	keyInfo         struct {
		signature, encryption        *uint16
		bits, _, encryptionAlgorithm uint32 // The signature algorithm ID is not consumed.
	}
)

// Session owns the Windows SSPI credential and security context handles.
type Session struct {
	credential, context           secHandle
	credentialOwned, contextOwned bool
	sizes                         contextSizes
	expires                       time.Time
}

func securityStatus(result uintptr) uint32 {
	return uint32(result & 0xffffffff) // SECURITY_STATUS occupies only the low 32 bits of the return register.
}

// Status returns a native error for a nonzero result, reporting its low 32 bits.
func Status(stage string, status uintptr) error {
	if status == 0 {
		return nil
	}
	return &nativeError{stage: stage, status: securityStatus(status)}
}

// NativeString decodes a native UTF-16 string with a bounded search for its terminator.
func NativeString(pointer *uint16) (string, error) {
	if pointer == nil {
		return "", errors.New("SSPI native identity is absent")
	}
	var units []uint16
	for offset := range 4096 {
		unit := *(*uint16)(unsafe.Add(unsafe.Pointer(pointer), uintptr(offset)*unsafe.Sizeof(*pointer))) // #nosec G103 -- Read one UTF-16 unit at a time up to the terminator or bound.
		if unit == 0 {
			return string(utf16.Decode(units)), nil
		}
		units = append(units, unit)
	}
	return "", errors.New("SSPI native identity exceeds its bound")
}

// Default SSPI credentials are acquired on the same non-impersonating thread
// whose actual token was verified. Subsequent calls use the explicit handle.

func descriptor(buffers []secBuffer) secDescriptor {
	return secDescriptor{count: uint32(len(buffers)), buffers: &buffers[0]} // #nosec G115 -- Each SSPI call supplies a fixed set of one to three buffers.
}

func byteBuffer(kind uint32, body []byte) secBuffer {
	var pointer unsafe.Pointer
	if len(body) != 0 {
		pointer = unsafe.Pointer(&body[0]) // #nosec G103 -- SecBuffer requires a nullable void pointer to this slice's backing array.
	}
	return secBuffer{size: uint32(len(body)), kind: kind, data: pointer} // #nosec G115 -- All callers bound input and scratch slices to maxToken or less.
}

func bufferBytes(buffer secBuffer, allocation []byte) ([]byte, error) {
	if buffer.size == 0 {
		return nil, nil
	}
	if buffer.data == nil || len(allocation) == 0 || uintptr(buffer.size) > uintptr(len(allocation)) {
		return nil, errors.New("SSPI native output buffer exceeds its allocation")
	}
	start, pointer := uintptr(unsafe.Pointer(&allocation[0])), uintptr(buffer.data) // #nosec G103 -- Compare addresses only; read and copy through the original Go slice.
	size := uintptr(buffer.size)
	if pointer < start || pointer-start > uintptr(len(allocation))-size {
		return nil, errors.New("SSPI native output points outside its owned buffer")
	}
	offset := pointer - start
	return bytes.Clone(allocation[offset : offset+size]), nil
}

// Initialize advances one SSPI handshake step and reports whether another step is needed.
func (s *Session) Initialize(ctx context.Context, target string, input, bindings []byte, confidential bool) ([]byte, bool, error) {
	if err := ctx.Err(); err != nil {
		return nil, false, err //nolint:wrapcheck // Preserve the original cancellation error.
	}
	if !s.credentialOwned || len(input) > maxToken || len(bindings) > 128 {
		return nil, false, errors.New("invalid SSPI credential or input bound")
	}
	name, err := windows.UTF16PtrFromString(target)
	if err != nil {
		return nil, false, err //nolint:wrapcheck // Preserve the original Windows encoding error.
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
	//nolint:gosec // SSPI requires addresses of the handles, target, descriptors and writable outputs in the synchronous call.
	result, _, _ := initializeContext.Call(
		uintptr(unsafe.Pointer(&s.credential)),
		uintptr(unsafe.Pointer(previous)),
		uintptr(unsafe.Pointer(name)),
		uintptr(request),
		0,
		0,
		uintptr(unsafe.Pointer(inputDesc)),
		0,
		uintptr(unsafe.Pointer(&s.context)),
		uintptr(unsafe.Pointer(&outputDesc)),
		uintptr(unsafe.Pointer(&returned)),
		uintptr(unsafe.Pointer(&expiry)),
	)
	runtime.KeepAlive(tokens)
	runtime.KeepAlive(input)
	runtime.KeepAlive(bindings)
	more, stepErr := s.finishInitialize(result, &outputDesc)
	if stepErr != nil {
		return nil, false, stepErr
	}
	body, bufferErr := bufferBytes(outputBuffers[0], output)
	if expires, valid := expiry.time(); valid {
		s.expires = expires
	}
	return body, more, bufferErr
}

func (s *Session) finishInitialize(result uintptr, output *secDescriptor) (bool, error) {
	code := securityStatus(result)
	switch code {
	case 0, statusContinue, statusComplete, statusCompleteContinue:
		s.contextOwned = true
	default:
		// A provider can return a partially initialized context on failure.
		s.contextOwned = s.contextOwned || s.context.lower != 0 || s.context.upper != 0
		return false, Status("initialize", result)
	}
	if code == statusComplete || code == statusCompleteContinue {
		//nolint:gosec // CompleteAuthToken takes the owned context and writable output descriptor.
		completed, _, _ := completeToken.Call(uintptr(unsafe.Pointer(&s.context)), uintptr(unsafe.Pointer(output)))
		if err := Status("complete_token", completed); err != nil {
			return false, err
		}
	}
	return code == statusContinue || code == statusCompleteContinue, nil
}

func (stamp timestamp) time() (time.Time, bool) {
	ticks := uint64(stamp.high)<<32 | uint64(stamp.low)
	if ticks == 0 || ticks>>63 != 0 {
		return time.Time{}, false
	}
	return time.Unix(int64(ticks/10000000)-11644473600, int64(ticks%10000000)*100), true
}

func queryContext[T any](s *Session, attribute uint32, output *T) error {
	if !s.contextOwned {
		return errors.New("SSPI context is not owned")
	}
	//nolint:gosec // QueryContextAttributesW takes the native context and an attribute-specific writable output address.
	result, _, _ := queryAttributes.Call(uintptr(unsafe.Pointer(&s.context)), uintptr(attribute), uintptr(unsafe.Pointer(output)))
	return Status("query_context", result)
}

func releaseNative(pointer unsafe.Pointer) error {
	if pointer == nil {
		return nil
	}
	result, _, _ := freeBuffer.Call(uintptr(pointer))
	return Status("free_buffer", result)
}

// Attributes reads the negotiated context and releases provider-owned metadata before returning.
func (s *Session) Attributes(ctx context.Context) (_ Attributes, err error) {
	if cancelErr := ctx.Err(); cancelErr != nil {
		return Attributes{}, cancelErr //nolint:wrapcheck // Preserve the original cancellation error.
	}
	var names nativeNames
	defer func() {
		err = errors.Join(err, releaseNative(unsafe.Pointer(names.client)), releaseNative(unsafe.Pointer(names.server))) // #nosec G103 -- SSPI owns both returned names; FreeContextBuffer takes their addresses.
	}()
	if err = queryContext(s, 13, &names); err != nil {
		return Attributes{}, err
	}
	client, err := NativeString(names.client)
	if err != nil {
		return Attributes{}, err
	}
	server, err := NativeString(names.server)
	if err != nil {
		return Attributes{}, err
	}
	var info negotiationInfo
	defer func() {
		err = errors.Join(err, releaseNative(unsafe.Pointer(info.info))) // #nosec G103 -- FreeContextBuffer releases the returned package info and its embedded strings.
	}()
	if err = queryContext(s, 12, &info); err != nil {
		return Attributes{}, err
	}
	if info.info == nil || info.state != 0 {
		return Attributes{}, errors.New("SSPI package negotiation is incomplete")
	}
	name, err := NativeString(info.info.name)
	if err != nil {
		return Attributes{}, err
	}
	var flags uint32
	if err = queryContext(s, 14, &flags); err != nil {
		return Attributes{}, err
	}
	if err = queryContext(s, 0, &s.sizes); err != nil {
		return Attributes{}, err
	}
	var key keyInfo
	defer func() {
		err = errors.Join(err, releaseNative(unsafe.Pointer(key.signature)), releaseNative(unsafe.Pointer(key.encryption))) // #nosec G103 -- SSPI owns both returned algorithm names; FreeContextBuffer takes their addresses.
	}()
	if err = queryContext(s, 5, &key); err != nil {
		return Attributes{}, err
	}
	var life contextLifespan
	if err = queryContext(s, 2, &life); err != nil {
		return Attributes{}, err
	}
	expiry, valid := life.expiry.time()
	if !valid {
		return Attributes{}, errors.New("SSPI context expiry is invalid")
	}
	start, _ := life.start.time()
	// Optional display metadata must not alter proof acceptance. NativeString
	// is bounded; an absent/invalid name is exposed as unavailable.
	encryptionName, nameErr := NativeString(key.encryption)
	if nameErr != nil {
		encryptionName = ""
	}
	return Attributes{
		Package: name, Client: client, Server: server, Expires: expiry,
		Mutual: flags&requestMutual != 0, Replay: flags&requestReplay != 0, Sequence: flags&requestSequence != 0,
		Delegated: flags&1 != 0,
		Integrity: flags&requestIntegrity != 0, Confidential: flags&requestConfidential != 0,
		Trailer: int(s.sizes.trailer), Block: int(s.sizes.block), KeyBits: key.bits,
		Starts: start, EncryptionAlgorithm: key.encryptionAlgorithm, EncryptionName: encryptionName,
	}, nil
}

// Wrap protects a message and checks that the result has the requested confidentiality.
func (s *Session) Wrap(message []byte, confidential bool, sequence uint32) ([]byte, error) {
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
	//nolint:gosec // EncryptMessage takes the owned context and writable buffer descriptor.
	result, _, _ := encryptMessage.Call(
		uintptr(unsafe.Pointer(&s.context)),
		uintptr(qop),
		uintptr(unsafe.Pointer(&desc)),
		uintptr(sequence),
	)
	if err := Status("encrypt", result); err != nil {
		return nil, err
	}
	output := []byte{}
	for index, allocation := range [][]byte{trailer, data, padding} {
		part, err := bufferBytes(buffers[index], allocation)
		if err != nil {
			clear(output)
			return nil, err
		}
		if part != nil {
			output = append(output, part...)
			clear(part)
		}
	}
	if err := ValidateCFXToken(output, false); err != nil {
		clear(output)
		return nil, err
	}
	if (output[2]&2 != 0) != confidential {
		clear(output)
		return nil, errors.New("SSPI native record confidentiality differs from the requested protection")
	}
	return output, nil
}

// Unwrap verifies a peer message and reports whether it was encrypted.
func (s *Session) Unwrap(encoded []byte, sequence uint32) ([]byte, bool, error) {
	if !s.contextOwned || len(encoded) == 0 || len(encoded) > maxToken {
		return nil, false, errors.New("invalid SSPI decryption state or token limit")
	}
	if err := ValidateCFXToken(encoded, true); err != nil {
		return nil, false, err
	}
	token := bytes.Clone(encoded)
	defer clear(token)
	buffers := []secBuffer{byteBuffer(bufferStream, token), {kind: bufferData}}
	desc := descriptor(buffers)
	var qop uint32
	//nolint:gosec // DecryptMessage takes the owned context and writes to the descriptor and quality-of-protection output.
	result, _, _ := decryptMessage.Call(
		uintptr(unsafe.Pointer(&s.context)),
		uintptr(unsafe.Pointer(&desc)),
		uintptr(sequence),
		uintptr(unsafe.Pointer(&qop)),
	)
	if err := Status("decrypt", result); err != nil {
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

// Close releases the context before the credential and retains handles whose release failed.
func (s *Session) Close() error {
	var err error
	if s.contextOwned {
		result, _, _ := deleteContext.Call(uintptr(unsafe.Pointer(&s.context))) // #nosec G103 -- DeleteSecurityContext takes the address of the owned handle.
		cause := Status("delete_context", result)
		err = errors.Join(err, cause)
		if cause == nil {
			s.contextOwned, s.context = false, secHandle{}
		}
	}
	if s.credentialOwned {
		result, _, _ := freeCredentials.Call(uintptr(unsafe.Pointer(&s.credential))) // #nosec G103 -- FreeCredentialsHandle takes the address of the owned handle.
		cause := Status("free_credentials", result)
		err = errors.Join(err, cause)
		if cause == nil {
			s.credentialOwned, s.credential = false, secHandle{}
		}
	}
	return err
}
