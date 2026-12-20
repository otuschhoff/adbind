package dcerpc

// security.go contains the definitions and implementation
// for the DCE/RPC security context.

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
	"sync"
	"sync/atomic"

	"github.com/otuschhoff/adbind/pki/internal/ndr"
	"github.com/otuschhoff/adbind/pki/internal/spn"
	"github.com/otuschhoff/gokrb5/v9/client"
	"github.com/otuschhoff/gokrb5/v9/gssapi"
	"github.com/otuschhoff/gokrb5/v9/spnego"
)

// the security context id generator.
var sContextID = new(atomic.Uint32)

func init() {
	val := uint32(0)
	binary.Read(rand.Reader, binary.LittleEndian, &val)
	sContextID.Store(val & 0x0f0f0f0f /* use half of values */)
}

// SecurityContextID function returns the unique identifier for
// the next security context.
func SecurityContextID() uint32 {
	return sContextID.Add(1)
}

// The security provider underlying protocol and implementation
// defines the number of legs and whether the number of legs is
// odd or even that are used in the token exchange process that
// builds a security context.
type Legs int

const (
	// Even number of legs.
	LegsEven = 2
	// Odd number of legs.
	LegsOdd = 3
	// Unknown.
	LegsUnknown = 0
)

type ImpersonationLevel int

const (

	// The client is anonymous to the server. The server process
	// can impersonate the client, but the impersonation token does
	// not contain any information about the client. This level is
	// only supported over the local interprocess communication transport.
	// All other transports silently promote this level to identify.
	ImpersonationLevelAnonymous = 1

	// The system default level. The server can obtain the client's
	// identity, and the server can impersonate the client to do ACL
	// checks.
	ImpersonationLevelIdentify = 2

	// The server can impersonate the client's security context while
	// acting on behalf of the client. The server can access local
	// resources as the client. If the server is local, it can access
	// network resources as the client. If the server is remote, it can
	// access only resources that are on the same computer as the server.
	ImpersonationLevelImpersonate = 3

	// The most powerful impersonation level. When this level is selected,
	// the server (whether local or remote) can impersonate the client's
	// security context while acting on behalf of the client. During
	// impersonation, the client's credentials (both local and network) can
	// be passed to any number of computers.
	ImpersonationLevelDelegate = 4
)

type AuthType uint8

const (
	// No authentication.
	AuthTypeNone AuthType = 0x00 // 0
	// Use SPNEGO (RFC 4178) negotiation for Kerberos.
	AuthTypeGSSNegotiate AuthType = 0x09 // 9
	// Use the Microsoft Kerberos SSP (DCE-style 3-leg).
	AuthTypeKerberos AuthType = 0x10 // 16
)

type SecurityTrailer struct {
	AuthType      AuthType
	AuthLevel     AuthLevel
	AuthPadLength uint8
	_             uint8
	AuthContextID uint32
}

func (st *SecurityTrailer) ReadFrom(ctx context.Context, r ndr.Reader) error {
	r.ReadData((*uint8)(&st.AuthType))
	r.ReadData((*uint8)(&st.AuthLevel))
	r.ReadData(&st.AuthPadLength)
	_reserved := uint8(0)
	r.ReadData(&_reserved)
	r.ReadData(&st.AuthContextID)
	return r.Err()
}

func (st *SecurityTrailer) WriteTo(ctx context.Context, w ndr.Writer) error {
	w.WriteData(uint8(st.AuthType))
	w.WriteData(uint8(st.AuthLevel))
	w.WriteData(st.AuthPadLength)
	w.WriteData(uint8(0))
	w.WriteData(st.AuthContextID)
	return w.Err()
}

func (v AuthType) Legs() int {
	switch v {
	case AuthTypeNone, AuthTypeGSSNegotiate:
		return LegsEven
	case AuthTypeKerberos:
		return LegsOdd
	}

	return LegsUnknown
}

// The authentication-level constants represent authentication levels
// passed to various run-time functions. These levels are listed in
// order of increasing authentication. Each new level adds to the
// authentication provided by the previous level.
type AuthLevel uint8

const (
	// Uses the default authentication level for the specified
	// authentication service.
	AuthLevelDefault AuthLevel = 0x00
	// Performs no authentication.
	AuthLevelNone AuthLevel = 0x01
	// Authenticates only when the client establishes a relationship
	// with a server.
	AuthLevelConnect AuthLevel = 0x02
	// Authenticates only at the beginning of each remote procedure call
	// when the server receives the request. Does not apply to remote
	// procedure calls made using the connection-based protocol sequences.
	AuthLevelCall AuthLevel = 0x03
	// Authenticates only that all data received is from the expected client.
	// Does not validate the data itself.
	AuthLevelPkt AuthLevel = 0x04
	// Authenticates and verifies that none of the data transferred between
	// client and server has been modified.
	AuthLevelPktIntegrity AuthLevel = 0x05
	// Includes all previous levels, and ensures clear text data can only
	// be seen by the sender and the receiver. This involves encrypting
	// the argument value of each remote procedure call.
	AuthLevelPktPrivacy AuthLevel = 0x06
)

// The DCE/RPC Security Context.
type Security struct {
	// The security mutex.
	mu sync.Mutex
	// The security context identifier.
	id uint32
	// The flag that indicates whether the security context
	// is established.
	established bool
	// The Kerberos client.
	client *client.Client
	// Optional Kerberos AP-REQ options.
	krbOpts spnego.KRB5TokenAPREQOptions
	// Use native Windows SSPI instead of gokrb5.
	useSSPI bool
	sspiCtx *sspiContext
	// The SPNEGO/Kerberos initiator state.
	spnego *spnego.SPNEGO
	// The established RFC 4121 GSS-API security context.
	gssCtx gssapi.Context
	// The impersonation level.
	Impersonation ImpersonationLevel
	// SupportHeaderSign.
	RequestHeaderSign PacketFlag
	// The security context authentication type.
	Type AuthType
	// The security context authentication level.
	Level AuthLevel
	// The flag that indicates whether the header signing is
	// supported.
	SignHeader bool
	// The flag that indicates whether the security context
	// multiplexing is supported.
	Multiplexing bool
	// The target name (SPN).
	TargetName string
}

// ID returns the security context identifier.
func (o *Security) ID() uint32 {
	return o.id
}

// NewSecurity returns a new Kerberos-backed DCE/RPC security context.
func NewSecurity() *Security {
	return &Security{
		id:                SecurityContextID(),
		Impersonation:     ImpersonationLevelImpersonate,
		Type:              AuthTypeKerberos,
		RequestHeaderSign: PacketFlagSupportHeaderSign,
	}
}

// SecurityTrailer function returns the DCE/RPC security trailer.
func (cc *Security) SecurityTrailer() SecurityTrailer {
	return SecurityTrailer{
		AuthType:      cc.Type,
		AuthLevel:     cc.Level,
		AuthContextID: cc.id,
	}
}

// Established function returns `true` if the security context was established
// and can be used for Wrap/Unwrap functions.
func (cc *Security) Established() bool {
	if cc == nil {
		return false
	}

	cc.mu.Lock()
	defer cc.mu.Unlock()

	return cc.established
}

// Init advances the Kerberos/SPNEGO security context establishment.
func (cc *Security) Init(ctx context.Context, b []byte) ([]byte, error) {
	if cc == nil {
		return []byte{}, nil
	}

	cc.mu.Lock()
	defer cc.mu.Unlock()

	if cc.established {
		return []byte{}, nil
	}

	if cc.Level == AuthLevelNone || cc.Type == AuthTypeNone {
		cc.established = true
		return []byte{}, nil
	}

	if cc.Type != AuthTypeKerberos && cc.Type != AuthTypeGSSNegotiate {
		return nil, fmt.Errorf("init security context: unsupported auth type %d", cc.Type)
	}

	if cc.useSSPI {
		if cc.sspiCtx == nil {
			var err error
			if cc.sspiCtx, err = newSSPIContext(); err != nil {
				return nil, fmt.Errorf("init security context: %w", err)
			}
		}
		tok, established, err := cc.sspiCtx.init(ctx, cc.Type, cc.Level, cc.TargetName, b)
		if err != nil {
			return nil, fmt.Errorf("init security context: %w", err)
		}
		cc.established = established
		return tok, nil
	}

	if cc.spnego == nil {
		if cc.client == nil {
			return nil, errors.New("init security context: kerberos client is required")
		}
		if cc.TargetName == "" {
			return nil, errors.New("init security context: target SPN is required")
		}
		opts := cc.apReqOptions()
		spnCtx, tok, resolvedSPN, err := spn.InitSPNEGO(ctx, cc.client, cc.TargetName, opts)
		if err != nil {
			return nil, fmt.Errorf("init security context: %w", err)
		}
		cc.spnego = spnCtx
		cc.TargetName = resolvedSPN
		payload, err := tok.Marshal()
		if err != nil {
			return nil, fmt.Errorf("init security context: marshal token: %w", err)
		}
		if secCtx := cc.spnego.SecurityContext(); secCtx != nil {
			cc.gssCtx = secCtx
			cc.established = true
		}
		return payload, nil
	}

	var inTok gssapi.ContextToken
	if cc.Type == AuthTypeKerberos {
		var krbTok spnego.KRB5Token
		if err := krbTok.Unmarshal(b); err != nil {
			return nil, fmt.Errorf("init security context: unmarshal KRB5 token: %w", err)
		}
		inTok = &krbTok
	} else {
		var spnegoTok spnego.SPNEGOToken
		if err := spnegoTok.Unmarshal(b); err != nil {
			return nil, fmt.Errorf("init security context: unmarshal SPNEGO token: %w", err)
		}
		inTok = &spnegoTok
	}

	ok, _, status := cc.spnego.ContinueSecContext(inTok)
	if !ok && status.Code != gssapi.StatusContinueNeeded {
		return nil, fmt.Errorf("init security context: %w", status)
	}

	var payload []byte
	if resp := cc.spnego.ResponseToken(); resp != nil {
		var err error
		if payload, err = resp.Marshal(); err != nil {
			return nil, fmt.Errorf("init security context: marshal response token: %w", err)
		}
	}

	if ok {
		cc.gssCtx = cc.spnego.SecurityContext()
		cc.established = true
	}

	return payload, nil
}

// AuthLength function returns the expected length for the authentication
// trailer.
func (cc *Security) AuthLength(ctx context.Context, pkt *Packet) int {
	if !cc.Established() {
		return 0
	}

	cc.mu.Lock()
	defer cc.mu.Unlock()

	return cc.authLength(ctx, pkt)
}

// Close releases any native security context handles (such as Windows SSPI).
func (cc *Security) Close() {
	if cc == nil {
		return
	}
	cc.mu.Lock()
	defer cc.mu.Unlock()
	if cc.sspiCtx != nil {
		cc.sspiCtx.close()
		cc.sspiCtx = nil
	}
	cc.established = false
}

// authLength function returns the expected length for the authentication
// trailer.
func (cc *Security) authLength(_ context.Context, pkt *Packet) int {
	if cc.sspiCtx != nil {
		switch cc.Level {
		case AuthLevelNone, AuthLevelConnect, AuthLevelDefault:
			return 0
		case AuthLevelCall:
			if !pkt.Header.PacketFlags.IsSet(PacketFlagFirstFrag) {
				return 0
			}
			return cc.sspiCtx.micSize()
		case AuthLevelPktPrivacy:
			return cc.sspiCtx.wrapSize()
		default:
			return cc.sspiCtx.micSize()
		}
	}

	ext, ok := cc.extendedProtector()
	if !ok {
		return 0
	}

	switch cc.Level {
	case AuthLevelNone, AuthLevelConnect, AuthLevelDefault:
		return 0
	case AuthLevelCall:
		if !pkt.Header.PacketFlags.IsSet(PacketFlagFirstFrag) {
			return 0
		}
		return ext.MICSize()
	case AuthLevelPktPrivacy:
		return ext.WrapExSize()
	default:
		return ext.MICSize()
	}
}

func (cc *Security) extendedProtector() (gssapi.ExtendedMessageProtector, bool) {
	if cc.gssCtx == nil {
		return nil, false
	}
	ext, ok := cc.gssCtx.(gssapi.ExtendedMessageProtector)
	return ext, ok
}

// CanWrap function returns true if security context can be applied to the
// packet (context is established and packet is request or response).
func (cc *Security) CanWrap(ctx context.Context, pkt *Packet) bool {
	return cc.Established() && (pkt.Header.PacketType == PacketTypeRequest || pkt.Header.PacketType == PacketTypeResponse)
}

// Wrap function depending on the security level encrypts and computes the
// checksum for the packet.
func (cc *Security) Wrap(ctx context.Context, pkt *Packet) error {
	cc.mu.Lock()
	defer cc.mu.Unlock()

	switch raw, l := pkt.Bytes(), cc.authLength(ctx, pkt); cc.Level {

	case AuthLevelCall:

		if !pkt.Header.PacketFlags.IsSet(PacketFlagFirstFrag) {
			// call level applies only to the first frag.
			break
		}

		fallthrough

	case AuthLevelPktIntegrity, AuthLevelPkt:

		var sig []byte
		var err error
		if cc.sspiCtx != nil {
			sig, err = cc.sspiCtx.getMIC(pkt, cc.SignHeader)
		} else {
			if cc.gssCtx == nil {
				return errors.New("make signature: security context is not established")
			}
			sig, err = cc.gssCtx.GetMIC(signedPayload(pkt, cc.SignHeader))
		}
		if err != nil {
			return fmt.Errorf("make signature: %w", err)
		}
		if len(sig) != l {
			return fmt.Errorf("make signature: length mismatch %d != %d", len(sig), l)
		}

		copy(raw[len(raw)-l:], sig)

	case AuthLevelPktPrivacy:

		var trailer []byte
		var err error
		if cc.sspiCtx != nil {
			trailer, err = cc.sspiCtx.wrap(pkt, cc.SignHeader)
		} else {
			ext, ok := cc.extendedProtector()
			if !ok {
				return errors.New("wrap_ex: security context does not support extended wrapping")
			}
			trailer, err = ext.WrapEx(privacyBuffers(pkt, cc.SignHeader))
		}
		if err != nil {
			return fmt.Errorf("wrap_ex: %w", err)
		}
		if len(trailer) != l {
			return fmt.Errorf("wrap_ex: trailer length mismatch %d != %d", len(trailer), l)
		}

		copy(raw[len(raw)-l:], trailer)
	}

	return nil
}

// Unwrap function unwraps the packet and verifies the signature. The `afterLock` parameter
// is to ensure that any lock that must be released, will be released once the Security lock
// will be acquired.
func (cc *Security) Unwrap(ctx context.Context, pkt *Packet, afterLock func(context.Context)) error {
	cc.mu.Lock()
	defer cc.mu.Unlock()

	afterLock(ctx)

	switch cc.Level {

	case AuthLevelCall:

		if !pkt.Header.PacketFlags.IsSet(PacketFlagFirstFrag) {
			break
		}

		fallthrough

	case AuthLevelPktIntegrity, AuthLevelPkt:

		if cc.sspiCtx != nil {
			if err := cc.sspiCtx.verifyMIC(pkt, cc.SignHeader, pkt.AuthDataBytes()); err != nil {
				return fmt.Errorf("verify signature: %w", err)
			}
			break
		}
		if cc.gssCtx == nil {
			return errors.New("verify signature: security context is not established")
		}

		if err := cc.gssCtx.VerifyMIC(signedPayload(pkt, cc.SignHeader), pkt.AuthDataBytes()); err != nil {
			return fmt.Errorf("verify signature: %w", err)
		}

	case AuthLevelPktPrivacy:

		if cc.sspiCtx != nil {
			if err := cc.sspiCtx.unwrap(pkt, cc.SignHeader, pkt.AuthDataBytes()); err != nil {
				return fmt.Errorf("unwrap_ex: %w", err)
			}
			break
		}
		ext, ok := cc.extendedProtector()
		if !ok {
			return errors.New("unwrap_ex: security context does not support extended unwrapping")
		}

		if err := ext.UnwrapEx(privacyBuffers(pkt, cc.SignHeader), pkt.AuthDataBytes()); err != nil {
			return fmt.Errorf("unwrap_ex: %w", err)
		}
	}

	return nil
}

func privacyBuffers(pkt *Packet, signHeader bool) []gssapi.IOVBuffer {
	if !signHeader {
		return []gssapi.IOVBuffer{
			{Type: gssapi.IOVBufferData, Data: pkt.StubDataBytes()},
		}
	}
	return []gssapi.IOVBuffer{
		{Type: gssapi.IOVBufferSignOnly, Data: pkt.HeaderBytes()},
		{Type: gssapi.IOVBufferData, Data: pkt.StubDataBytes()},
		{Type: gssapi.IOVBufferSignOnly, Data: pkt.SecurityTrailerBytes()},
	}
}

func signedPayload(pkt *Packet, signHeader bool) []byte {
	stub := pkt.StubDataBytes()
	if !signHeader {
		return stub
	}
	hdr := pkt.HeaderBytes()
	trailer := pkt.SecurityTrailerBytes()
	buf := make([]byte, 0, len(hdr)+len(stub)+len(trailer))
	buf = append(buf, hdr...)
	buf = append(buf, stub...)
	buf = append(buf, trailer...)
	return buf
}

func (cc *Security) apReqOptions() spnego.KRB5TokenAPREQOptions {
	opts := cc.krbOpts
	opts.GSSAPIFlags = appendUniqueFlags(opts.GSSAPIFlags, gssapi.ContextFlagMutual)

	if cc.Type == AuthTypeKerberos {
		opts.GSSAPIFlags = appendUniqueFlags(opts.GSSAPIFlags, gssapi.ContextFlagDCEStyle)
	} else if cc.Type == AuthTypeGSSNegotiate && slices.Contains(opts.GSSAPIFlags, gssapi.ContextFlagDCEStyle) {
		opts.SPNEGOFramedDCE = true
	}

	switch cc.Level {
	case AuthLevelPktPrivacy:
		opts.GSSAPIFlags = appendUniqueFlags(
			opts.GSSAPIFlags,
			gssapi.ContextFlagConf,
			gssapi.ContextFlagInteg,
			gssapi.ContextFlagReplay,
			gssapi.ContextFlagSequence,
		)
	case AuthLevelPktIntegrity, AuthLevelPkt, AuthLevelCall, AuthLevelDefault:
		opts.GSSAPIFlags = appendUniqueFlags(
			opts.GSSAPIFlags,
			gssapi.ContextFlagInteg,
			gssapi.ContextFlagReplay,
			gssapi.ContextFlagSequence,
		)
	}

	switch cc.Impersonation {
	case ImpersonationLevelDelegate:
		opts.GSSAPIFlags = appendUniqueFlags(opts.GSSAPIFlags, gssapi.ContextFlagDeleg)
		if len(opts.DelegatedCredential) == 0 {
			opts.Delegate = true
		}
	case ImpersonationLevelIdentify:
		opts.GSSAPIFlags = appendUniqueFlags(opts.GSSAPIFlags, gssapi.ContextFlagIdentify)
	case ImpersonationLevelAnonymous:
		opts.GSSAPIFlags = appendUniqueFlags(opts.GSSAPIFlags, gssapi.ContextFlagAnon)
	}

	return opts
}

func appendUniqueFlags(existing []int, add ...int) []int {
	out := slices.Clone(existing)
	for _, f := range add {
		if !slices.Contains(out, f) {
			out = append(out, f)
		}
	}
	return out
}
