// Package gssapi implements the Kerberos GSSAPI initiator protocol for LDAP SASL.
package gssapi

import (
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/otuschhoff/gokrb5/v9/client"
	"github.com/otuschhoff/gokrb5/v9/crypto"
	krb5gssapi "github.com/otuschhoff/gokrb5/v9/gssapi"
	"github.com/otuschhoff/gokrb5/v9/iana/keyusage"
	"github.com/otuschhoff/gokrb5/v9/messages"
	"github.com/otuschhoff/gokrb5/v9/spnego"
	"github.com/otuschhoff/gokrb5/v9/types"
)

// Initiator negotiates and protects an LDAP SASL security context.
type Initiator struct {
	mu               sync.Mutex
	krbClient        *client.Client
	ticket           messages.Ticket
	ekey, subkey     types.EncryptionKey
	auth             types.Authenticator
	sender, receiver uint64
	state            uint8
	releaseClient    func()
	confidential     bool
	sendLimit        int
}

const (
	gssNew uint8 = iota
	gssAwaitReply
	gssEstablished
	gssNegotiated
	gssDeleted
)

// NewInitiator takes an already selected service ticket and copies its session
// key. It performs no KDC exchange and exposes no client or key. The caller
// must keep the client and ticket valid until releaseClient is
// called: on deletion, terminal failure, or completed confidentiality setup.
// releaseClient may be nil and must not call back into the initiator.
func NewInitiator(value *client.Client, ticket messages.Ticket, key types.EncryptionKey, releaseClient func()) *Initiator {
	key.KeyValue = append([]byte(nil), key.KeyValue...)
	return &Initiator{krbClient: value, ticket: ticket, ekey: key, releaseClient: releaseClient}
}

// InitSecContext advances the handshake without additional GSS flags.
func (c *Initiator) InitSecContext(target string, input []byte) ([]byte, bool, error) {
	return c.InitSecContextWithOptions(target, input, nil)
}

// InitSecContextWithOptions sends the initial token or verifies the peer reply.
// The second result reports whether a further handshake step is required.
func (c *Initiator) InitSecContextWithOptions(target string, input []byte, options []int) ([]byte, bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.state == gssNew && input == nil {
		output, err := c.startContext(target, options)
		if err != nil {
			c.dispose()
			return nil, false, err
		}
		c.state = gssAwaitReply
		return output, true, nil
	}
	if err := c.acceptContextReply(input); err != nil {
		c.dispose()
		return nil, false, err
	}
	c.state = gssEstablished
	return []byte{}, false, nil
}

// NegotiateSaslAuth verifies the server's layer offer and encodes the client's selection.
func (c *Initiator) NegotiateSaslAuth(input []byte, authzid string) ([]byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	encoded, err := c.saslResponse(input, authzid)
	if err != nil {
		c.dispose()
		return nil, err
	}
	if c.confidential {
		c.releaseSealSetup()
	}
	c.state = gssNegotiated
	c.sender++
	c.receiver++
	return encoded, nil
}

// DeleteSecContext clears the context's key material and releases its setup state.
func (c *Initiator) DeleteSecContext() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.dispose()
	return nil
}

// Deleted reports whether the context was deleted explicitly or by a terminal failure.
func (c *Initiator) Deleted() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.state == gssDeleted
}

func (c *Initiator) startContext(target string, options []int) ([]byte, error) {
	request, realm := splitTarget(target)
	if c.ekey.KeyType != 17 && c.ekey.KeyType != 18 {
		return nil, errors.New("GSSAPI: unsupported context enctype")
	}
	if realm != "" && !strings.EqualFold(realm, c.ticket.Realm) {
		return nil, errors.New("GSSAPI: ticket realm does not match target")
	}
	if c.krbClient == nil || c.krbClient.Credentials() == nil || c.krbClient.Credentials().UserName() == "" || request == "" || request != strings.Join(c.ticket.SName.NameString, "/") {
		return nil, errors.New("GSSAPI: invalid ticket or target")
	}
	contextFlags := []int{
		krb5gssapi.ContextFlagInteg, krb5gssapi.ContextFlagMutual,
		krb5gssapi.ContextFlagReplay, krb5gssapi.ContextFlagSequence,
	}
	if c.confidential {
		contextFlags = append(contextFlags, krb5gssapi.ContextFlagConf)
	}
	token, err := spnego.NewKRB5TokenAPREQ(c.krbClient, c.ticket, c.ekey, contextFlags, options)
	if err != nil {
		return nil, errors.New("GSSAPI: AP-REQ construction failed")
	}
	if adjustErr := c.adjustAPRequestTime(&token); adjustErr != nil {
		return nil, adjustErr
	}
	c.auth = token.APReq.Authenticator
	sequence := c.auth.SeqNumber
	if sequence < 0 {
		return nil, errors.New("GSSAPI: invalid initiator sequence")
	}
	c.sender = uint64(sequence)
	output, err := token.Marshal()
	if err != nil {
		return nil, errors.New("GSSAPI: AP-REQ encoding failed")
	}
	return output, nil
}

const (
	nanosPerMicrosecond      = 1000
	maxContextTokenBytes     = 1 << 20
	saslLayerMask            = byte(7)
	saslLayerConfidentiality = byte(4)
	saslLayerNone            = byte(1)
	saslSizeHighShift        = 16
	saslSizeMidShift         = 8
	saslByteMask             = 255
	cfxFlagSealed            = byte(2)
	cfxFlagAcceptorSubkey    = byte(4)
	cfxUnsealedFlagsMask     = byte(5)
)

// The vendor SPNEGO constructor does not apply the client's KDC offset.
func (c *Initiator) adjustAPRequestTime(token *spnego.KRB5Token) error {
	offset := c.krbClient.KDCTimeOffset()
	if offset == 0 {
		return nil
	}
	auth := token.APReq.Authenticator
	adjusted := auth.CTime.Add(time.Duration(auth.Cusec)*time.Microsecond + offset)
	auth.CTime = adjusted.Truncate(time.Second)
	auth.Cusec = adjusted.Nanosecond() / nanosPerMicrosecond
	request, err := messages.NewAPReq(c.ticket, c.ekey, auth)
	if err != nil {
		return errors.New("GSSAPI: clock-adjusted AP-REQ construction failed")
	}
	request.APOptions = token.APReq.APOptions
	request.Authenticator = auth
	token.APReq = request
	return nil
}

func (c *Initiator) acceptContextReply(input []byte) error {
	if c.state != gssAwaitReply || len(input) == 0 || len(input) > maxContextTokenBytes {
		return errors.New("GSSAPI: unexpected context token")
	}
	var token spnego.KRB5Token
	if err := token.Unmarshal(input); err != nil || !token.IsAPRep() {
		return errors.New("GSSAPI: expected AP-REP")
	}
	if err := token.APRep.Verify(c.auth, c.ekey); err != nil {
		return errors.New("GSSAPI: AP-REP verification failed")
	}
	part := token.APRep.DecryptedEncPart
	if part.SequenceNumber < 0 || part.SequenceNumber > 0xffffffff {
		return errors.New("GSSAPI: invalid acceptor sequence")
	}
	if len(part.Subkey.KeyValue) > 0 {
		if part.Subkey.KeyType != 17 && part.Subkey.KeyType != 18 {
			return errors.New("GSSAPI: unsupported acceptor enctype")
		}
		etype, err := crypto.GetEtype(part.Subkey.KeyType)
		if err != nil || len(part.Subkey.KeyValue) != etype.GetKeyByteSize() {
			return errors.New("GSSAPI: invalid acceptor subkey")
		}
		c.subkey = part.Subkey
	}
	c.receiver = uint64(part.SequenceNumber)
	return nil
}

func (c *Initiator) saslResponse(input []byte, authzid string) ([]byte, error) {
	if c.state != gssEstablished || len(input) > maxContextTokenBytes || len(authzid) > 1024 || strings.ContainsRune(authzid, 0) {
		return nil, errors.New("GSSAPI: unexpected SASL negotiation")
	}
	var token krb5gssapi.WrapToken
	if err := unmarshalWrapToken(&token, input, true); err != nil {
		return nil, errors.New("GSSAPI: invalid SASL wrap token")
	}
	key, flags := c.messageKey()
	if token.Flags&4 != flags {
		return nil, errors.New("GSSAPI: SASL token does not match the negotiated context key")
	}
	etype, err := crypto.GetEtype(key.KeyType)
	if err != nil || int(token.EC) != etype.GetHMACBitLength()/8 || token.SndSeqNum != c.receiver {
		return nil, errors.New("GSSAPI: invalid SASL checksum or sequence")
	}
	if ok, verifyErr := token.Verify(key, keyusage.GSSAPI_ACCEPTOR_SEAL); verifyErr != nil || !ok {
		return nil, errors.New("GSSAPI: SASL integrity verification failed")
	}
	selection, err := c.selectSASLLayer(token.Payload)
	if err != nil {
		return nil, err
	}
	// The offer's EC was verified against the checksum size for this same key.
	output := krb5gssapi.WrapToken{Flags: flags, EC: token.EC, SndSeqNum: c.sender, Payload: append(selection, authzid...)}
	if checksumErr := output.SetCheckSum(key, keyusage.GSSAPI_INITIATOR_SEAL); checksumErr != nil {
		return nil, errors.New("GSSAPI: SASL response integrity failed")
	}
	encoded, err := output.Marshal()
	if err != nil {
		return nil, errors.New("GSSAPI: SASL response encoding failed")
	}
	return encoded, nil
}

func (c *Initiator) selectSASLLayer(offer []byte) ([]byte, error) {
	layer := saslLayerNone
	if c.confidential {
		layer = saslLayerConfidentiality
	}
	if len(offer) != 4 || offer[0]&layer == 0 || offer[0]&^saslLayerMask != 0 {
		return nil, errors.New("GSSAPI: no supported SASL security layer")
	}
	selection := []byte{layer, 0, 0, 0}
	if !c.confidential {
		return selection, nil
	}
	c.sendLimit = min(int(offer[1])<<saslSizeHighShift|int(offer[2])<<saslSizeMidShift|int(offer[3]), MaxSASLToken)
	if c.sendLimit <= sealedOverhead {
		return nil, errors.New("GSSAPI: server SASL receive limit cannot carry a sealed message")
	}
	selection[1], selection[2], selection[3] = byte(MaxSASLToken>>saslSizeHighShift), byte((MaxSASLToken>>saslSizeMidShift)&saslByteMask), byte(MaxSASLToken&saslByteMask)
	return selection, nil
}

func (c *Initiator) releaseSealSetup() {
	c.krbClient = nil
	c.ticket = messages.Ticket{}
	if len(c.subkey.KeyValue) != 0 {
		clear(c.auth.SubKey.KeyValue)
		c.auth = types.Authenticator{}
	}
	if len(c.subkey.KeyValue) != 0 || len(c.auth.SubKey.KeyValue) != 0 {
		clear(c.ekey.KeyValue)
		c.ekey = types.EncryptionKey{}
	}
	c.releaseSetupClient()
}

func (c *Initiator) dispose() {
	for _, secret := range [][]byte{c.ekey.KeyValue, c.subkey.KeyValue, c.auth.SubKey.KeyValue} {
		for index := range secret {
			secret[index] = 0
		}
	}
	c.ekey, c.subkey = types.EncryptionKey{}, types.EncryptionKey{}
	c.auth = types.Authenticator{}
	c.ticket = messages.Ticket{}
	c.krbClient = nil
	c.state = gssDeleted
	c.sendLimit = 0
	c.sender, c.receiver = 0, 0
	c.confidential = false
	c.releaseSetupClient()
}

func (c *Initiator) releaseSetupClient() {
	if release := c.releaseClient; release != nil {
		c.releaseClient = nil
		release()
	}
}

func splitTarget(target string) (string, string) {
	target = strings.TrimSpace(target)
	if index := strings.LastIndex(target, "@"); index >= 0 {
		return strings.TrimSpace(target[:index]), strings.ToUpper(strings.TrimSpace(target[index+1:]))
	}
	return target, ""
}

func unmarshalWrapToken(token *krb5gssapi.WrapToken, input []byte, acceptor bool) error {
	if len(input) < krb5gssapi.HdrLen || input[2]&^cfxUnsealedFlagsMask != 0 {
		return errors.New("invalid unsealed wrap token")
	}
	encoded := append([]byte(nil), input...)
	body := encoded[krb5gssapi.HdrLen:]
	if len(body) == 0 {
		return errors.New("empty wrap token")
	}
	rotation := int(binary.BigEndian.Uint16(encoded[6:8])) % len(body)
	if rotation != 0 {
		rotated := append(append([]byte(nil), body[rotation:]...), body[:rotation]...)
		copy(body, rotated)
	}
	encoded[6], encoded[7] = 0, 0
	if err := token.Unmarshal(encoded, acceptor); err != nil {
		return fmt.Errorf("decode unsealed wrap token: %w", err)
	}
	return nil
}
