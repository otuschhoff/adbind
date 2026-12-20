//go:build windows

package dcerpc

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	sspiSecPkgCredOutbound = 0x00000002
	sspiSecNativeDataRep   = 0x00000010

	sspiISCReqMutualAuth      = 0x00000002
	sspiISCReqReplayDetect    = 0x00000004
	sspiISCReqSequenceDetect  = 0x00000008
	sspiISCReqConfidentiality = 0x00000010
	sspiISCReqUseDCEStyle     = 0x00000200
	sspiISCReqIntegrity       = 0x00010000

	sspiSecEOK                = 0x00000000
	sspiSecIContinueNeeded    = 0x00090312
	sspiSecICompleteNeeded    = 0x00090313
	sspiSecICompleteAndCont   = 0x00090314
	sspiSecPkgAttrSizes       = 0
	sspiSecPkgAttrKeyInfo     = 5
	sspiSecBufferVersion      = 0
	sspiSecBufferData         = 1
	sspiSecBufferToken        = 2
	sspiSecBufferReadOnlyCsum = 0x10000000

	sspiMaxTokenBytes = 65536
	sspiETypeAES128   = 17
	sspiETypeAES256   = 18
	sspiETypeRC4HMAC  = 23
	sspiAESWrapSize   = 60
	sspiAESMICSize    = 28
	sspiRC4TokenSize  = 32
)

var (
	sspiDLL                  = windows.NewLazySystemDLL("secur32.dll")
	sspiAcquireCredentials   = sspiDLL.NewProc("AcquireCredentialsHandleW")
	sspiInitializeSecContext = sspiDLL.NewProc("InitializeSecurityContextW")
	sspiCompleteAuthToken    = sspiDLL.NewProc("CompleteAuthToken")
	sspiQueryContextAttrs    = sspiDLL.NewProc("QueryContextAttributesW")
	sspiMakeSignature        = sspiDLL.NewProc("MakeSignature")
	sspiVerifySignature      = sspiDLL.NewProc("VerifySignature")
	sspiEncryptMessage       = sspiDLL.NewProc("EncryptMessage")
	sspiDecryptMessage       = sspiDLL.NewProc("DecryptMessage")
	sspiDeleteSecContext     = sspiDLL.NewProc("DeleteSecurityContext")
	sspiFreeCredentials      = sspiDLL.NewProc("FreeCredentialsHandle")
	sspiFreeContextBuffer    = sspiDLL.NewProc("FreeContextBuffer")

	sspiTokenBufPool = sync.Pool{
		New: func() any {
			buf := make([]byte, sspiMaxTokenBytes)
			return &buf
		},
	}
)

type (
	sspiSecHandle struct{ lower, upper uintptr }
	sspiTimestamp struct{ low, high uint32 }
	sspiSecBuffer struct {
		size uint32
		kind uint32
		data unsafe.Pointer
	}
	sspiSecBufferDesc struct {
		version uint32
		count   uint32
		buffers *sspiSecBuffer
	}
	sspiContextSizes struct {
		maxToken        uint32
		maxSignature    uint32
		blockSize       uint32
		securityTrailer uint32
	}
	sspiKeyInfo struct {
		sigAlgName     *uint16
		encAlgName     *uint16
		keySize        uint32
		sigAlgorithm   uint32
		encryptAlgType uint32
	}
)

type sspiContext struct {
	cred        sspiSecHandle
	ctx         sspiSecHandle
	credOwned   bool
	ctxOwned    bool
	maxSigSize  int
	maxWrapSize int
	established bool
}

func newSSPIContext() (*sspiContext, error) {
	if err := sspiDLL.Load(); err != nil {
		return nil, fmt.Errorf("load secur32.dll: %w", err)
	}
	for _, proc := range []*windows.LazyProc{
		sspiAcquireCredentials,
		sspiInitializeSecContext,
		sspiCompleteAuthToken,
		sspiQueryContextAttrs,
		sspiMakeSignature,
		sspiVerifySignature,
		sspiEncryptMessage,
		sspiDecryptMessage,
		sspiDeleteSecContext,
		sspiFreeCredentials,
		sspiFreeContextBuffer,
	} {
		if err := proc.Find(); err != nil {
			return nil, fmt.Errorf("find %s in secur32.dll: %w", proc.Name, err)
		}
	}
	return &sspiContext{}, nil
}

func sspiStatus(r uintptr) uint32 {
	return uint32(r & 0xffffffff)
}

func (s *sspiContext) acquire(authType AuthType) error {
	if s.credOwned {
		return nil
	}
	pkgName := "Kerberos"
	if authType == AuthTypeGSSNegotiate {
		pkgName = "Negotiate"
	}
	pkgUTF16, err := windows.UTF16PtrFromString(pkgName)
	if err != nil {
		return fmt.Errorf("encode SSPI package %q: %w", pkgName, err)
	}
	var expiry sspiTimestamp
	ret, _, _ := sspiAcquireCredentials.Call(
		0,
		uintptr(unsafe.Pointer(pkgUTF16)),
		sspiSecPkgCredOutbound,
		0,
		0,
		0,
		0,
		uintptr(unsafe.Pointer(&s.cred)),
		uintptr(unsafe.Pointer(&expiry)),
	)
	runtime.KeepAlive(pkgUTF16)
	if st := sspiStatus(ret); st != sspiSecEOK {
		return fmt.Errorf("SSPI AcquireCredentialsHandleW(%s) failed: 0x%08x", pkgName, st)
	}
	s.credOwned = true
	return nil
}

func (s *sspiContext) init(ctx context.Context, authType AuthType, level AuthLevel, targetName string, inToken []byte) ([]byte, bool, error) {
	if err := ctx.Err(); err != nil {
		return nil, false, err
	}
	if err := s.acquire(authType); err != nil {
		return nil, false, err
	}
	if targetName == "" {
		return nil, false, errors.New("SSPI init: target SPN is required")
	}

	targetUTF16, err := windows.UTF16PtrFromString(targetName)
	if err != nil {
		return nil, false, fmt.Errorf("encode SSPI target SPN %q: %w", targetName, err)
	}

	flags := uint32(sspiISCReqMutualAuth | sspiISCReqReplayDetect | sspiISCReqSequenceDetect)
	if authType == AuthTypeKerberos {
		flags |= sspiISCReqUseDCEStyle
	}
	switch level {
	case AuthLevelPktPrivacy:
		flags |= sspiISCReqConfidentiality | sspiISCReqIntegrity
	case AuthLevelPktIntegrity, AuthLevelPkt, AuthLevelCall, AuthLevelDefault:
		flags |= sspiISCReqIntegrity
	}

	var inDescPtr uintptr
	var inBuf sspiSecBuffer
	var inDesc sspiSecBufferDesc
	if len(inToken) > sspiMaxTokenBytes {
		return nil, false, fmt.Errorf("SSPI init: input token size %d exceeds maximum %d", len(inToken), sspiMaxTokenBytes)
	}
	if len(inToken) > 0 {
		inBuf = sspiSecBuffer{
			size: uint32(len(inToken)),
			kind: sspiSecBufferToken,
			data: unsafe.Pointer(&inToken[0]),
		}
		inDesc = sspiSecBufferDesc{version: sspiSecBufferVersion, count: 1, buffers: &inBuf}
		inDescPtr = uintptr(unsafe.Pointer(&inDesc))
	}

	outBufPtr, _ := sspiTokenBufPool.Get().(*[]byte)
	if outBufPtr == nil || len(*outBufPtr) < sspiMaxTokenBytes {
		b := make([]byte, sspiMaxTokenBytes)
		outBufPtr = &b
	}
	outStorage := (*outBufPtr)[:sspiMaxTokenBytes]
	outBuf := sspiSecBuffer{
		size: uint32(len(outStorage)),
		kind: sspiSecBufferToken,
		data: unsafe.Pointer(&outStorage[0]),
	}
	defer func() {
		clear(outStorage[:min(int(outBuf.size), len(outStorage))])
		sspiTokenBufPool.Put(outBufPtr)
	}()
	outDesc := sspiSecBufferDesc{version: sspiSecBufferVersion, count: 1, buffers: &outBuf}

	var ctxPtr uintptr
	if s.ctxOwned {
		ctxPtr = uintptr(unsafe.Pointer(&s.ctx))
	}
	var attrs uint32
	var expiry sspiTimestamp

	ret, _, _ := sspiInitializeSecContext.Call(
		uintptr(unsafe.Pointer(&s.cred)),
		ctxPtr,
		uintptr(unsafe.Pointer(targetUTF16)),
		uintptr(flags),
		0,
		sspiSecNativeDataRep,
		inDescPtr,
		0,
		uintptr(unsafe.Pointer(&s.ctx)),
		uintptr(unsafe.Pointer(&outDesc)),
		uintptr(unsafe.Pointer(&attrs)),
		uintptr(unsafe.Pointer(&expiry)),
	)
	runtime.KeepAlive(targetUTF16)
	runtime.KeepAlive(inToken)
	runtime.KeepAlive(outStorage)

	st := sspiStatus(ret)
	switch st {
	case sspiSecEOK, sspiSecIContinueNeeded, sspiSecICompleteNeeded, sspiSecICompleteAndCont:
		s.ctxOwned = true
	default:
		return nil, false, fmt.Errorf("SSPI InitializeSecurityContextW(%s) failed: 0x%08x", targetName, st)
	}

	if st == sspiSecICompleteNeeded || st == sspiSecICompleteAndCont {
		cRet, _, _ := sspiCompleteAuthToken.Call(
			uintptr(unsafe.Pointer(&s.ctx)),
			uintptr(unsafe.Pointer(&outDesc)),
		)
		if cst := sspiStatus(cRet); cst != sspiSecEOK {
			return nil, false, fmt.Errorf("SSPI CompleteAuthToken failed: 0x%08x", cst)
		}
	}

	var outToken []byte
	if outBuf.size > 0 && int(outBuf.size) <= len(outStorage) {
		outToken = append([]byte(nil), outStorage[:outBuf.size]...)
	}

	if st == sspiSecEOK || st == sspiSecICompleteNeeded {
		if err := s.querySizes(); err != nil {
			return nil, false, err
		}
		s.established = true
	}
	return outToken, s.established, nil
}

func (s *sspiContext) querySizes() error {
	var sizes sspiContextSizes
	ret, _, _ := sspiQueryContextAttrs.Call(
		uintptr(unsafe.Pointer(&s.ctx)),
		sspiSecPkgAttrSizes,
		uintptr(unsafe.Pointer(&sizes)),
	)
	if st := sspiStatus(ret); st != sspiSecEOK {
		return fmt.Errorf("SSPI QueryContextAttributesW(SIZES) failed: 0x%08x", st)
	}
	s.maxSigSize = int(sizes.maxSignature)
	s.maxWrapSize = int(sizes.securityTrailer)

	var ki sspiKeyInfo
	kRet, _, _ := sspiQueryContextAttrs.Call(
		uintptr(unsafe.Pointer(&s.ctx)),
		sspiSecPkgAttrKeyInfo,
		uintptr(unsafe.Pointer(&ki)),
	)
	if sspiStatus(kRet) == sspiSecEOK {
		if ki.sigAlgName != nil {
			_, _, _ = sspiFreeContextBuffer.Call(uintptr(unsafe.Pointer(ki.sigAlgName)))
		}
		if ki.encAlgName != nil {
			_, _, _ = sspiFreeContextBuffer.Call(uintptr(unsafe.Pointer(ki.encAlgName)))
		}
		switch ki.encryptAlgType {
		case sspiETypeAES128, sspiETypeAES256:
			s.maxWrapSize = sspiAESWrapSize
			s.maxSigSize = sspiAESMICSize
		case sspiETypeRC4HMAC:
			s.maxWrapSize = sspiRC4TokenSize
			s.maxSigSize = sspiRC4TokenSize
		}
	}
	return nil
}

func (s *sspiContext) micSize() int  { return s.maxSigSize }
func (s *sspiContext) wrapSize() int { return s.maxWrapSize }

func sspiDataBuffer(kind uint32, b []byte) sspiSecBuffer {
	var ptr unsafe.Pointer
	if len(b) > 0 {
		ptr = unsafe.Pointer(&b[0])
	}
	return sspiSecBuffer{size: uint32(len(b)), kind: kind, data: ptr}
}

func buildSSPIPacketBuffers(pkt *Packet, signHeader bool, tokenBuf []byte) []sspiSecBuffer {
	if !signHeader {
		return []sspiSecBuffer{
			sspiDataBuffer(sspiSecBufferData, pkt.StubDataBytes()),
			sspiDataBuffer(sspiSecBufferToken, tokenBuf),
		}
	}
	return []sspiSecBuffer{
		sspiDataBuffer(sspiSecBufferData|sspiSecBufferReadOnlyCsum, pkt.HeaderBytes()),
		sspiDataBuffer(sspiSecBufferData, pkt.StubDataBytes()),
		sspiDataBuffer(sspiSecBufferData|sspiSecBufferReadOnlyCsum, pkt.SecurityTrailerBytes()),
		sspiDataBuffer(sspiSecBufferToken, tokenBuf),
	}
}

func (s *sspiContext) getMIC(pkt *Packet, signHeader bool) ([]byte, error) {
	if !s.established {
		return nil, errors.New("SSPI getMIC: security context not established")
	}
	sig := make([]byte, s.maxSigSize)
	bufs := buildSSPIPacketBuffers(pkt, signHeader, sig)
	desc := sspiSecBufferDesc{version: sspiSecBufferVersion, count: uint32(len(bufs)), buffers: &bufs[0]}
	ret, _, _ := sspiMakeSignature.Call(
		uintptr(unsafe.Pointer(&s.ctx)),
		0,
		uintptr(unsafe.Pointer(&desc)),
		0,
	)
	runtime.KeepAlive(bufs)
	runtime.KeepAlive(sig)
	if st := sspiStatus(ret); st != sspiSecEOK {
		return nil, fmt.Errorf("SSPI MakeSignature failed: 0x%08x", st)
	}
	tokenIdx := len(bufs) - 1
	return sig[:bufs[tokenIdx].size], nil
}

func (s *sspiContext) verifyMIC(pkt *Packet, signHeader bool, sig []byte) error {
	if !s.established {
		return errors.New("SSPI verifyMIC: security context not established")
	}
	sigCopy := append([]byte(nil), sig...)
	bufs := buildSSPIPacketBuffers(pkt, signHeader, sigCopy)
	desc := sspiSecBufferDesc{version: sspiSecBufferVersion, count: uint32(len(bufs)), buffers: &bufs[0]}
	var qop uint32
	ret, _, _ := sspiVerifySignature.Call(
		uintptr(unsafe.Pointer(&s.ctx)),
		uintptr(unsafe.Pointer(&desc)),
		0,
		uintptr(unsafe.Pointer(&qop)),
	)
	runtime.KeepAlive(bufs)
	runtime.KeepAlive(sigCopy)
	if st := sspiStatus(ret); st != sspiSecEOK {
		return fmt.Errorf("SSPI VerifySignature failed: 0x%08x", st)
	}
	return nil
}

func (s *sspiContext) wrap(pkt *Packet, signHeader bool) ([]byte, error) {
	if !s.established {
		return nil, errors.New("SSPI wrap: security context not established")
	}
	token := make([]byte, s.maxWrapSize)
	bufs := buildSSPIPacketBuffers(pkt, signHeader, token)
	desc := sspiSecBufferDesc{version: sspiSecBufferVersion, count: uint32(len(bufs)), buffers: &bufs[0]}
	ret, _, _ := sspiEncryptMessage.Call(
		uintptr(unsafe.Pointer(&s.ctx)),
		0,
		uintptr(unsafe.Pointer(&desc)),
		0,
	)
	runtime.KeepAlive(bufs)
	runtime.KeepAlive(token)
	if st := sspiStatus(ret); st != sspiSecEOK {
		return nil, fmt.Errorf("SSPI EncryptMessage failed: 0x%08x", st)
	}
	tokenIdx := len(bufs) - 1
	return token[:bufs[tokenIdx].size], nil
}

func (s *sspiContext) unwrap(pkt *Packet, signHeader bool, token []byte) error {
	if !s.established {
		return errors.New("SSPI unwrap: security context not established")
	}
	tokenCopy := append([]byte(nil), token...)
	bufs := buildSSPIPacketBuffers(pkt, signHeader, tokenCopy)
	desc := sspiSecBufferDesc{version: sspiSecBufferVersion, count: uint32(len(bufs)), buffers: &bufs[0]}
	var qop uint32
	ret, _, _ := sspiDecryptMessage.Call(
		uintptr(unsafe.Pointer(&s.ctx)),
		uintptr(unsafe.Pointer(&desc)),
		0,
		uintptr(unsafe.Pointer(&qop)),
	)
	runtime.KeepAlive(bufs)
	runtime.KeepAlive(tokenCopy)
	if st := sspiStatus(ret); st != sspiSecEOK {
		return fmt.Errorf("SSPI DecryptMessage failed: 0x%08x", st)
	}
	return nil
}

func (s *sspiContext) close() {
	if s == nil {
		return
	}
	if s.ctxOwned {
		_, _, _ = sspiDeleteSecContext.Call(uintptr(unsafe.Pointer(&s.ctx)))
		s.ctxOwned = false
	}
	if s.credOwned {
		_, _, _ = sspiFreeCredentials.Call(uintptr(unsafe.Pointer(&s.cred)))
		s.credOwned = false
	}
	s.established = false
}
