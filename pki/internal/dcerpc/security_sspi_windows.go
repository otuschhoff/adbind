//go:build windows

package dcerpc

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"sync"
	"unsafe"

	"github.com/alexbrainman/sspi"
	"golang.org/x/sys/windows"
)

const (
	// Win32 SSPI constants not exported by github.com/alexbrainman/sspi.
	sspiSecPkgAttrSizes       = 0
	sspiSecPkgAttrKeyInfo     = 5
	sspiSecBufferReadOnlyCsum = 0x10000000

	sspiMaxTokenBytes = 65536
	sspiETypeAES128   = 17
	sspiETypeAES256   = 18
	sspiETypeRC4HMAC  = 23
	sspiAESWrapSize   = 60
	sspiAESMICSize    = 28
	sspiRC4TokenSize  = 32
)

var sspiTokenBufPool = sync.Pool{
	New: func() any {
		buf := make([]byte, sspiMaxTokenBytes)
		return &buf
	},
}

type (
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
	cred        *sspi.Credentials
	ctx         *sspi.Context
	maxSigSize  int
	maxWrapSize int
	established bool
}

func newSSPIContext() (*sspiContext, error) {
	return &sspiContext{}, nil
}

func (s *sspiContext) acquire(authType AuthType) error {
	if s.cred != nil {
		return nil
	}
	pkgName := sspi.MICROSOFT_KERBEROS_NAME
	if authType == AuthTypeGSSNegotiate {
		pkgName = sspi.NEGOSSP_NAME
	}
	cred, err := sspi.AcquireCredentials("", pkgName, sspi.SECPKG_CRED_OUTBOUND, nil)
	if err != nil {
		return fmt.Errorf("SSPI AcquireCredentials(%s) failed: %w", pkgName, err)
	}
	s.cred = cred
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
	if len(inToken) > sspiMaxTokenBytes {
		return nil, false, fmt.Errorf("SSPI init: input token size %d exceeds maximum %d", len(inToken), sspiMaxTokenBytes)
	}

	targetUTF16, err := windows.UTF16PtrFromString(targetName)
	if err != nil {
		return nil, false, fmt.Errorf("encode SSPI target SPN %q: %w", targetName, err)
	}

	if s.ctx == nil {
		flags := uint32(sspi.ISC_REQ_MUTUAL_AUTH | sspi.ISC_REQ_REPLAY_DETECT | sspi.ISC_REQ_SEQUENCE_DETECT)
		if authType == AuthTypeKerberos {
			flags |= sspi.ISC_REQ_USE_DCE_STYLE
		}
		switch level {
		case AuthLevelPktPrivacy:
			flags |= sspi.ISC_REQ_CONFIDENTIALITY | sspi.ISC_REQ_INTEGRITY
		case AuthLevelPktIntegrity, AuthLevelPkt, AuthLevelCall, AuthLevelDefault:
			flags |= sspi.ISC_REQ_INTEGRITY
		}
		s.ctx = sspi.NewClientContext(s.cred, flags)
	}

	var inDescPtr *sspi.SecBufferDesc
	var inBuf sspi.SecBuffer
	var inDesc sspi.SecBufferDesc
	if len(inToken) > 0 {
		inBuf.Set(sspi.SECBUFFER_TOKEN, inToken)
		inDesc = sspi.SecBufferDesc{Version: sspi.SECBUFFER_VERSION, BuffersCount: 1, Buffers: &inBuf}
		inDescPtr = &inDesc
	}

	outBufPtr, _ := sspiTokenBufPool.Get().(*[]byte)
	if outBufPtr == nil || len(*outBufPtr) < sspiMaxTokenBytes {
		b := make([]byte, sspiMaxTokenBytes)
		outBufPtr = &b
	}
	outStorage := (*outBufPtr)[:sspiMaxTokenBytes]
	var outBuf sspi.SecBuffer
	outBuf.Set(sspi.SECBUFFER_TOKEN, outStorage)
	defer func() {
		clear(outStorage[:min(int(outBuf.BufferSize), len(outStorage))])
		sspiTokenBufPool.Put(outBufPtr)
	}()
	outDesc := sspi.SecBufferDesc{Version: sspi.SECBUFFER_VERSION, BuffersCount: 1, Buffers: &outBuf}

	st := s.ctx.Update(targetUTF16, &outDesc, inDescPtr)
	runtime.KeepAlive(targetUTF16)
	runtime.KeepAlive(inToken)
	runtime.KeepAlive(outStorage)

	switch st {
	case sspi.SEC_E_OK, sspi.SEC_I_CONTINUE_NEEDED, sspi.SEC_I_COMPLETE_NEEDED, sspi.SEC_I_COMPLETE_AND_CONTINUE:
	default:
		return nil, false, fmt.Errorf("SSPI InitializeSecurityContext(%s) failed: %w", targetName, st)
	}

	if st == sspi.SEC_I_COMPLETE_NEEDED || st == sspi.SEC_I_COMPLETE_AND_CONTINUE {
		if cst := sspi.CompleteAuthToken(s.ctx.Handle, &outDesc); cst != sspi.SEC_E_OK {
			return nil, false, fmt.Errorf("SSPI CompleteAuthToken failed: %w", cst)
		}
	}

	var outToken []byte
	if outBuf.BufferSize > 0 && int(outBuf.BufferSize) <= len(outStorage) {
		outToken = append([]byte(nil), outStorage[:outBuf.BufferSize]...)
	}

	if st == sspi.SEC_E_OK || st == sspi.SEC_I_COMPLETE_NEEDED {
		if err := s.querySizes(); err != nil {
			return nil, false, err
		}
		s.established = true
	}
	return outToken, s.established, nil
}

func (s *sspiContext) querySizes() error {
	var sizes sspiContextSizes
	if st := sspi.QueryContextAttributes(s.ctx.Handle, sspiSecPkgAttrSizes, (*byte)(unsafe.Pointer(&sizes))); st != sspi.SEC_E_OK {
		return fmt.Errorf("SSPI QueryContextAttributes(SIZES) failed: %w", st)
	}
	s.maxSigSize = int(sizes.maxSignature)
	s.maxWrapSize = int(sizes.securityTrailer)

	var ki sspiKeyInfo
	if st := sspi.QueryContextAttributes(s.ctx.Handle, sspiSecPkgAttrKeyInfo, (*byte)(unsafe.Pointer(&ki))); st == sspi.SEC_E_OK {
		if ki.sigAlgName != nil {
			_ = sspi.FreeContextBuffer((*byte)(unsafe.Pointer(ki.sigAlgName)))
		}
		if ki.encAlgName != nil {
			_ = sspi.FreeContextBuffer((*byte)(unsafe.Pointer(ki.encAlgName)))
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

func sspiDataBuffer(kind uint32, b []byte) sspi.SecBuffer {
	var buf sspi.SecBuffer
	buf.Set(kind, b)
	return buf
}

func buildSSPIPacketBuffers(pkt *Packet, signHeader bool, tokenBuf []byte) []sspi.SecBuffer {
	if !signHeader {
		return []sspi.SecBuffer{
			sspiDataBuffer(sspi.SECBUFFER_DATA, pkt.StubDataBytes()),
			sspiDataBuffer(sspi.SECBUFFER_TOKEN, tokenBuf),
		}
	}
	return []sspi.SecBuffer{
		sspiDataBuffer(sspi.SECBUFFER_DATA|sspiSecBufferReadOnlyCsum, pkt.HeaderBytes()),
		sspiDataBuffer(sspi.SECBUFFER_DATA, pkt.StubDataBytes()),
		sspiDataBuffer(sspi.SECBUFFER_DATA|sspiSecBufferReadOnlyCsum, pkt.SecurityTrailerBytes()),
		sspiDataBuffer(sspi.SECBUFFER_TOKEN, tokenBuf),
	}
}

func (s *sspiContext) getMIC(pkt *Packet, signHeader bool) ([]byte, error) {
	if !s.established {
		return nil, errors.New("SSPI getMIC: security context not established")
	}
	sig := make([]byte, s.maxSigSize)
	bufs := buildSSPIPacketBuffers(pkt, signHeader, sig)
	desc := sspi.SecBufferDesc{Version: sspi.SECBUFFER_VERSION, BuffersCount: uint32(len(bufs)), Buffers: &bufs[0]}
	st := sspi.MakeSignature(s.ctx.Handle, 0, &desc, 0)
	runtime.KeepAlive(bufs)
	runtime.KeepAlive(sig)
	if st != sspi.SEC_E_OK {
		return nil, fmt.Errorf("SSPI MakeSignature failed: %w", st)
	}
	return sig[:bufs[len(bufs)-1].BufferSize], nil
}

func (s *sspiContext) verifyMIC(pkt *Packet, signHeader bool, sig []byte) error {
	if !s.established {
		return errors.New("SSPI verifyMIC: security context not established")
	}
	sigCopy := append([]byte(nil), sig...)
	bufs := buildSSPIPacketBuffers(pkt, signHeader, sigCopy)
	desc := sspi.SecBufferDesc{Version: sspi.SECBUFFER_VERSION, BuffersCount: uint32(len(bufs)), Buffers: &bufs[0]}
	var qop uint32
	st := sspi.VerifySignature(s.ctx.Handle, &desc, 0, &qop)
	runtime.KeepAlive(bufs)
	runtime.KeepAlive(sigCopy)
	if st != sspi.SEC_E_OK {
		return fmt.Errorf("SSPI VerifySignature failed: %w", st)
	}
	return nil
}

func (s *sspiContext) wrap(pkt *Packet, signHeader bool) ([]byte, error) {
	if !s.established {
		return nil, errors.New("SSPI wrap: security context not established")
	}
	token := make([]byte, s.maxWrapSize)
	bufs := buildSSPIPacketBuffers(pkt, signHeader, token)
	desc := sspi.SecBufferDesc{Version: sspi.SECBUFFER_VERSION, BuffersCount: uint32(len(bufs)), Buffers: &bufs[0]}
	st := sspi.EncryptMessage(s.ctx.Handle, 0, &desc, 0)
	runtime.KeepAlive(bufs)
	runtime.KeepAlive(token)
	if st != sspi.SEC_E_OK {
		return nil, fmt.Errorf("SSPI EncryptMessage failed: %w", st)
	}
	return token[:bufs[len(bufs)-1].BufferSize], nil
}

func (s *sspiContext) unwrap(pkt *Packet, signHeader bool, token []byte) error {
	if !s.established {
		return errors.New("SSPI unwrap: security context not established")
	}
	tokenCopy := append([]byte(nil), token...)
	bufs := buildSSPIPacketBuffers(pkt, signHeader, tokenCopy)
	desc := sspi.SecBufferDesc{Version: sspi.SECBUFFER_VERSION, BuffersCount: uint32(len(bufs)), Buffers: &bufs[0]}
	var qop uint32
	st := sspi.DecryptMessage(s.ctx.Handle, &desc, 0, &qop)
	runtime.KeepAlive(bufs)
	runtime.KeepAlive(tokenCopy)
	if st != sspi.SEC_E_OK {
		return fmt.Errorf("SSPI DecryptMessage failed: %w", st)
	}
	return nil
}

func (s *sspiContext) close() {
	if s == nil {
		return
	}
	if s.ctx != nil {
		if s.ctx.Handle != nil {
			_ = s.ctx.Release()
		}
		s.ctx = nil
	}
	if s.cred != nil {
		_ = s.cred.Release()
		s.cred = nil
	}
	s.established = false
}
