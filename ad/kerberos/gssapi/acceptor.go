package gssapi

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"strings"
	"sync"
	"time"

	"github.com/otuschhoff/gokrb5/v9/crypto"
	krb5gssapi "github.com/otuschhoff/gokrb5/v9/gssapi"
	"github.com/otuschhoff/gokrb5/v9/iana/etypeid"
	"github.com/otuschhoff/gokrb5/v9/iana/keyusage"
	"github.com/otuschhoff/gokrb5/v9/keytab"
	"github.com/otuschhoff/gokrb5/v9/messages"
	"github.com/otuschhoff/gokrb5/v9/spnego"
	"github.com/otuschhoff/gokrb5/v9/types"
)

const (
	defaultAcceptorClockSkew = 5 * time.Minute
	acceptorStateNew         = uint8(0)
	acceptorStateEstablished = uint8(1)
	acceptorStateOfferSent   = uint8(2)
	acceptorStateNegotiated  = uint8(3)
	acceptorStateClosed      = uint8(4)
	gssFlagSentByAcceptor    = byte(1)
	bitsPerByte              = 8
	saslPayloadHeaderLen     = 4
)

// Acceptor verifies incoming Kerberos GSSAPI AP-REQ tokens against a service
// keytab, emits mutual-authentication AP-REP replies, and completes RFC 4752
// SASL security-layer negotiation (layer none, for use over TLS).
//
// Acceptor is single-use per connection and does not maintain a cross-session
// AP-REQ replay cache; callers should pair it with TLS or external replay
// protection.
type Acceptor struct {
	mu               sync.Mutex
	decryptTicket    func(*messages.Ticket) error
	servicePrincipal string
	clockSkew        time.Duration
	now              func() time.Time
	state            uint8
	ekey             types.EncryptionKey
	saslKey          types.EncryptionKey
	principal        string
	realm            string
	senderSeq        uint64
	receiverSeq      uint64
}

// NewAcceptor constructs a single-use server-side GSSAPI acceptor borrowing kt.
// The caller retains ownership of kt and must keep it valid until Close returns.
// servicePrincipal optionally restricts the ticket's SName (e.g. "smtp/mail.example.com").
func NewAcceptor(kt *keytab.Keytab, servicePrincipal string, clockSkew time.Duration) (*Acceptor, error) {
	if kt == nil {
		return nil, errors.New("GSSAPI acceptor requires a non-nil keytab")
	}
	return NewAcceptorWithDecryptor(func(ticket *messages.Ticket) error {
		return ticket.DecryptEncPart(kt, nil)
	}, servicePrincipal, clockSkew)
}

// NewAcceptorWithDecryptor constructs a single-use server-side GSSAPI acceptor
// that delegates service-ticket decryption to decryptTicket (allowing callers
// to synchronize keytab lifetime and erasure across concurrent sessions).
func NewAcceptorWithDecryptor(
	decryptTicket func(*messages.Ticket) error,
	servicePrincipal string,
	clockSkew time.Duration,
) (*Acceptor, error) {
	if decryptTicket == nil {
		return nil, errors.New("GSSAPI acceptor requires a non-nil ticket decryptor")
	}
	if clockSkew <= 0 {
		clockSkew = defaultAcceptorClockSkew
	}
	return &Acceptor{
		decryptTicket:    decryptTicket,
		servicePrincipal: strings.TrimSpace(servicePrincipal),
		clockSkew:        clockSkew,
		now:              time.Now,
		state:            acceptorStateNew,
	}, nil
}

// Accept verifies an incoming KRB5 AP-REQ token and returns the mutual-auth
// AP-REP reply token along with established=true on success.
func (a *Acceptor) Accept(input []byte) ([]byte, bool, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.state != acceptorStateNew {
		return nil, false, errors.New("GSSAPI acceptor: unexpected Accept call")
	}
	if len(input) == 0 || len(input) > maxContextTokenBytes {
		a.disposeLocked()
		return nil, false, errors.New("GSSAPI acceptor: invalid AP-REQ token length")
	}
	var token spnego.KRB5Token
	if err := token.Unmarshal(input); err != nil || !token.IsAPReq() {
		a.disposeLocked()
		return nil, false, errors.New("GSSAPI acceptor: expected KRB5 AP-REQ token")
	}
	if err := a.decryptAndVerifyAPReqLocked(&token.APReq); err != nil {
		a.disposeLocked()
		return nil, false, err
	}
	reply, err := a.buildAPRepLocked(token.APReq.Authenticator)
	if err != nil {
		a.disposeLocked()
		return nil, false, err
	}
	a.state = acceptorStateEstablished
	return reply, true, nil
}

func (a *Acceptor) decryptAndVerifyAPReqLocked(req *messages.APReq) error {
	if err := a.decryptTicket(&req.Ticket); err != nil {
		return fmt.Errorf("GSSAPI acceptor: decrypt service ticket: %w", err)
	}
	if err := a.verifyTargetSPN(req.Ticket); err != nil {
		return err
	}
	ticketPart := req.Ticket.DecryptedEncPart
	if !isSupportedAcceptorEnctype(ticketPart.Key.KeyType) {
		return errors.New("GSSAPI acceptor: unsupported ticket session key enctype")
	}
	if err := req.DecryptAuthenticator(ticketPart.Key); err != nil {
		return fmt.Errorf("GSSAPI acceptor: decrypt authenticator: %w", err)
	}
	if err := a.verifyTicketAndAuthTimes(ticketPart, req.Authenticator); err != nil {
		return err
	}
	if req.Authenticator.CRealm != ticketPart.CRealm ||
		req.Authenticator.CName.PrincipalNameString() != ticketPart.CName.PrincipalNameString() {
		return errors.New("GSSAPI acceptor: authenticator principal does not match ticket")
	}
	if req.Authenticator.SeqNumber < 0 || req.Authenticator.SeqNumber > math.MaxUint32 {
		return errors.New("GSSAPI acceptor: invalid authenticator sequence number")
	}
	a.ekey = types.EncryptionKey{
		KeyType:  ticketPart.Key.KeyType,
		KeyValue: append([]byte(nil), ticketPart.Key.KeyValue...),
	}
	if len(req.Authenticator.SubKey.KeyValue) > 0 {
		if !isSupportedAcceptorEnctype(req.Authenticator.SubKey.KeyType) {
			return errors.New("GSSAPI acceptor: unsupported authenticator subkey enctype")
		}
		a.saslKey = types.EncryptionKey{
			KeyType:  req.Authenticator.SubKey.KeyType,
			KeyValue: append([]byte(nil), req.Authenticator.SubKey.KeyValue...),
		}
	} else {
		a.saslKey = types.EncryptionKey{
			KeyType:  ticketPart.Key.KeyType,
			KeyValue: append([]byte(nil), ticketPart.Key.KeyValue...),
		}
	}
	a.realm = ticketPart.CRealm
	a.principal = ticketPart.CName.PrincipalNameString() + "@" + ticketPart.CRealm
	a.receiverSeq = uint64(req.Authenticator.SeqNumber)
	return nil
}

func isSupportedAcceptorEnctype(keyType int32) bool {
	return keyType == etypeid.AES128_CTS_HMAC_SHA1_96 || keyType == etypeid.AES256_CTS_HMAC_SHA1_96
}

func (a *Acceptor) verifyTargetSPN(ticket messages.Ticket) error {
	if a.servicePrincipal == "" {
		return nil
	}
	gotSPN := ticket.SName.PrincipalNameString()
	wantSPN, wantRealm := splitTarget(a.servicePrincipal)
	if !strings.EqualFold(gotSPN, wantSPN) ||
		(wantRealm != "" && !strings.EqualFold(ticket.Realm, wantRealm)) {
		return fmt.Errorf("GSSAPI acceptor: ticket SPN %q@%s does not match %q", gotSPN, ticket.Realm, a.servicePrincipal)
	}
	return nil
}

func (a *Acceptor) verifyTicketAndAuthTimes(ticketPart messages.EncTicketPart, auth types.Authenticator) error {
	now := a.now().UTC()
	if now.After(ticketPart.EndTime.Add(a.clockSkew)) {
		return errors.New("GSSAPI acceptor: service ticket has expired")
	}
	if !ticketPart.StartTime.IsZero() && now.Before(ticketPart.StartTime.Add(-a.clockSkew)) {
		return errors.New("GSSAPI acceptor: service ticket is not yet valid")
	}
	authTime := auth.CTime
	if now.Sub(authTime) > a.clockSkew || authTime.Sub(now) > a.clockSkew {
		return errors.New("GSSAPI acceptor: authenticator timestamp outside allowed clock skew")
	}
	return nil
}

func (a *Acceptor) buildAPRepLocked(auth types.Authenticator) ([]byte, error) {
	var seqBytes [4]byte
	if _, err := rand.Read(seqBytes[:]); err != nil {
		return nil, fmt.Errorf("GSSAPI acceptor: generate sequence number: %w", err)
	}
	seq := int64(binary.BigEndian.Uint32(seqBytes[:]) & math.MaxInt32)
	a.senderSeq = uint64(seq)
	reply, err := messages.NewAPRepFromAuthenticator(auth, a.ekey, types.EncryptionKey{}, seq)
	if err != nil {
		return nil, fmt.Errorf("GSSAPI acceptor: build AP-REP: %w", err)
	}
	token := spnego.NewKRB5TokenAPREP(reply, false)
	encoded, err := token.Marshal()
	if err != nil {
		return nil, fmt.Errorf("GSSAPI acceptor: marshal AP-REP: %w", err)
	}
	return encoded, nil
}

// NegotiateSASL performs the two-step RFC 4752 SASL security-layer exchange
// after [Acceptor.Accept] succeeds:
//   - On the first call (with empty input after AP-REP), it returns the
//     server's WrapToken security-layer offer (layer none).
//   - On the second call (with the client's WrapToken response), it verifies
//     integrity and sequence numbers and returns (nil, principal, realm, nil).
func (a *Acceptor) NegotiateSASL(input []byte) ([]byte, string, string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	switch a.state {
	case acceptorStateEstablished:
		if len(input) != 0 {
			a.disposeLocked()
			return nil, "", "", errors.New("GSSAPI acceptor: expected empty continuation before SASL offer")
		}
		offer, err := a.buildSASLOfferLocked()
		if err != nil {
			a.disposeLocked()
			return nil, "", "", err
		}
		a.state = acceptorStateOfferSent
		a.senderSeq++
		return offer, "", "", nil
	case acceptorStateOfferSent:
		if err := a.verifySASLResponseLocked(input); err != nil {
			a.disposeLocked()
			return nil, "", "", err
		}
		a.state = acceptorStateNegotiated
		a.receiverSeq++
		return nil, a.principal, a.realm, nil
	default:
		return nil, "", "", errors.New("GSSAPI acceptor: unexpected NegotiateSASL state")
	}
}

func (a *Acceptor) buildSASLOfferLocked() ([]byte, error) {
	etype, err := crypto.GetEtype(a.saslKey.KeyType)
	if err != nil {
		return nil, fmt.Errorf("GSSAPI acceptor: resolve enctype: %w", err)
	}
	checksumBytes := etype.GetHMACBitLength() / bitsPerByte
	if checksumBytes <= 0 || checksumBytes > math.MaxUint16 {
		return nil, errors.New("GSSAPI acceptor: invalid checksum length")
	}
	token := krb5gssapi.WrapToken{
		Flags:     gssFlagSentByAcceptor,
		EC:        uint16(checksumBytes),
		SndSeqNum: a.senderSeq,
		Payload:   []byte{saslLayerNone, 0, 0, 0},
	}
	if signErr := token.SetCheckSum(a.saslKey, keyusage.GSSAPI_ACCEPTOR_SEAL); signErr != nil {
		return nil, fmt.Errorf("GSSAPI acceptor: sign SASL offer: %w", signErr)
	}
	encoded, err := token.Marshal()
	if err != nil {
		return nil, fmt.Errorf("GSSAPI acceptor: marshal SASL offer: %w", err)
	}
	return encoded, nil
}

func (a *Acceptor) verifySASLResponseLocked(input []byte) error {
	if len(input) == 0 || len(input) > maxContextTokenBytes {
		return errors.New("GSSAPI acceptor: invalid SASL response length")
	}
	var token krb5gssapi.WrapToken
	if err := unmarshalWrapToken(&token, input, false); err != nil {
		return fmt.Errorf("GSSAPI acceptor: invalid SASL wrap token: %w", err)
	}
	etype, err := crypto.GetEtype(a.saslKey.KeyType)
	if err != nil {
		return fmt.Errorf("GSSAPI acceptor: resolve SASL enctype: %w", err)
	}
	if int(token.EC) != etype.GetHMACBitLength()/bitsPerByte {
		return errors.New("GSSAPI acceptor: invalid SASL checksum length")
	}
	if token.SndSeqNum != a.receiverSeq {
		return errors.New("GSSAPI acceptor: SASL sequence number mismatch")
	}
	if ok, verifyErr := token.Verify(a.saslKey, keyusage.GSSAPI_INITIATOR_SEAL); verifyErr != nil {
		return fmt.Errorf("GSSAPI acceptor: SASL integrity verification failed: %w", verifyErr)
	} else if !ok {
		return errors.New("GSSAPI acceptor: SASL integrity verification failed")
	}
	if len(token.Payload) != saslPayloadHeaderLen ||
		token.Payload[0] != saslLayerNone ||
		token.Payload[1] != 0 || token.Payload[2] != 0 || token.Payload[3] != 0 {
		return errors.New("GSSAPI acceptor: unsupported client SASL security layer or authzid")
	}
	return nil
}

// Close clears key material and invalidates the acceptor session.
func (a *Acceptor) Close() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.disposeLocked()
	return nil
}

func (a *Acceptor) disposeLocked() {
	clear(a.ekey.KeyValue)
	a.ekey = types.EncryptionKey{}
	clear(a.saslKey.KeyValue)
	a.saslKey = types.EncryptionKey{}
	a.decryptTicket = nil
	a.state = acceptorStateClosed
}
