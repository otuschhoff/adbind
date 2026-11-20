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
	contextSizes struct{ token, signature, block, trailer uint32 }
	nativeNames  struct{ client, server *uint16 }
	packageInfo  struct {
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
		signature, encryption                         *uint16
		bits, signatureAlgorithm, encryptionAlgorithm uint32
	}
)

type Session struct {
	credential, context           secHandle
	credentialOwned, contextOwned bool
	sizes                         contextSizes
	expires                       time.Time
}

func Status(stage string, status uintptr) error {
	if uint32(status) == 0 {
		return nil
	}
	return &nativeError{stage: stage, status: uint32(status)}
}

func NativeString(pointer *uint16) (string, error) {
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

// Default SSPI credentials are acquired on the same non-impersonating thread
// whose actual token was verified. Subsequent calls use the explicit handle.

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

func (s *Session) Initialize(ctx context.Context, target string, input, bindings []byte, confidential bool) ([]byte, bool, error) {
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
		return nil, false, Status("initialize", result)
	}
	if code == statusComplete || code == statusCompleteContinue {
		completed, _, _ := completeToken.Call(uintptr(unsafe.Pointer(&s.context)), uintptr(unsafe.Pointer(&outputDesc)))
		if err := Status("complete_token", completed); err != nil {
			return nil, false, err
		}
	}
	body, err := bufferBytes(outputBuffers[0], output)
	ticks := uint64(expiry.high)<<32 | uint64(expiry.low)
	if ticks != 0 && ticks>>63 == 0 {
		s.expires = time.Unix(int64(ticks/10000000)-11644473600, int64(ticks%10000000)*100)
	}
	return body, code == statusContinue || code == statusCompleteContinue, err
}

func (s *Session) query(attribute uint32, output unsafe.Pointer) error {
	if !s.contextOwned {
		return errors.New("SSPI context is not owned")
	}
	result, _, _ := queryAttributes.Call(uintptr(unsafe.Pointer(&s.context)), uintptr(attribute), uintptr(output))
	return Status("query_context", result)
}

func releaseNative(pointer unsafe.Pointer) error {
	if pointer == nil {
		return nil
	}
	result, _, _ := freeBuffer.Call(uintptr(pointer))
	return Status("free_buffer", result)
}

func (s *Session) Attributes(ctx context.Context) (_ Attributes, err error) {
	if err := ctx.Err(); err != nil {
		return Attributes{}, err
	}
	var names nativeNames
	defer func() {
		err = errors.Join(err, releaseNative(unsafe.Pointer(names.client)), releaseNative(unsafe.Pointer(names.server)))
	}()
	if err := s.query(13, unsafe.Pointer(&names)); err != nil {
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
	defer func() { err = errors.Join(err, releaseNative(unsafe.Pointer(info.info))) }()
	if err := s.query(12, unsafe.Pointer(&info)); err != nil {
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
	if err := s.query(14, unsafe.Pointer(&flags)); err != nil {
		return Attributes{}, err
	}
	if err := s.query(0, unsafe.Pointer(&s.sizes)); err != nil {
		return Attributes{}, err
	}
	var key keyInfo
	defer func() {
		err = errors.Join(err, releaseNative(unsafe.Pointer(key.signature)), releaseNative(unsafe.Pointer(key.encryption)))
	}()
	if err := s.query(5, unsafe.Pointer(&key)); err != nil {
		return Attributes{}, err
	}
	var life contextLifespan
	if err := s.query(2, unsafe.Pointer(&life)); err != nil {
		return Attributes{}, err
	}
	ticks := uint64(life.expiry.high)<<32 | uint64(life.expiry.low)
	if ticks == 0 || ticks>>63 != 0 {
		return Attributes{}, errors.New("SSPI context expiry is invalid")
	}
	expiry := time.Unix(int64(ticks/10000000)-11644473600, int64(ticks%10000000)*100)
	var start time.Time
	startTicks := uint64(life.start.high)<<32 | uint64(life.start.low)
	if startTicks != 0 && startTicks>>63 == 0 {
		start = time.Unix(int64(startTicks/10000000)-11644473600, int64(startTicks%10000000)*100)
	}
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
	result, _, _ := encryptMessage.Call(uintptr(unsafe.Pointer(&s.context)), uintptr(qop), uintptr(unsafe.Pointer(&desc)), uintptr(sequence))
	if err := Status("encrypt", result); err != nil {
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
	result, _, _ := decryptMessage.Call(uintptr(unsafe.Pointer(&s.context)), uintptr(unsafe.Pointer(&desc)), uintptr(sequence), uintptr(unsafe.Pointer(&qop)))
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

func (s *Session) Close() error {
	var err error
	if s.contextOwned {
		result, _, _ := deleteContext.Call(uintptr(unsafe.Pointer(&s.context)))
		cause := Status("delete_context", result)
		err = errors.Join(err, cause)
		if cause == nil {
			s.contextOwned, s.context = false, secHandle{}
		}
	}
	if s.credentialOwned {
		result, _, _ := freeCredentials.Call(uintptr(unsafe.Pointer(&s.credential)))
		cause := Status("free_credentials", result)
		err = errors.Join(err, cause)
		if cause == nil {
			s.credentialOwned, s.credential = false, secHandle{}
		}
	}
	return err
}
