package krb5

import (
	"encoding/binary"
	"fmt"
	"strings"
	"sync"

	"github.com/otuschhoff/gokrb5/v8/client"
	"github.com/otuschhoff/gokrb5/v8/crypto"
	krb5gssapi "github.com/otuschhoff/gokrb5/v8/gssapi"
	"github.com/otuschhoff/gokrb5/v8/iana/keyusage"
	"github.com/otuschhoff/gokrb5/v8/messages"
	"github.com/otuschhoff/gokrb5/v8/spnego"
	"github.com/otuschhoff/gokrb5/v8/types"
)

type gssapiClient struct {
	mu               sync.Mutex
	krbClient        *client.Client
	ticket           messages.Ticket
	ekey, subkey     types.EncryptionKey
	auth             types.Authenticator
	sender, receiver uint64
	state            uint8
	lease            *ClientLease
}

const (
	gssNew uint8 = iota
	gssAwaitReply
	gssEstablished
	gssNegotiated
	gssDeleted
)

type GSSAPIClient = gssapiClient

func NewGSSAPIClient(value *client.Client, ticket messages.Ticket, key types.EncryptionKey, debug bool) *gssapiClient {
	key.KeyValue = append([]byte(nil), key.KeyValue...)
	return &gssapiClient{krbClient: value, ticket: ticket, ekey: key}
}

func (c *gssapiClient) InitSecContext(target string, input []byte) ([]byte, bool, error) {
	return c.InitSecContextWithOptions(target, input, nil)
}

func (c *gssapiClient) InitSecContextWithOptions(target string, input []byte, options []int) ([]byte, bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	fail := func(message string) ([]byte, bool, error) {
		c.dispose()
		return nil, false, fmt.Errorf("GSSAPI: %s", message)
	}
	if c.state == gssNew && input == nil {
		request, realm := splitSPNRealm(target)
		if c.ekey.KeyType != 17 && c.ekey.KeyType != 18 {
			return fail("unsupported context enctype")
		}
		if realm != "" && !strings.EqualFold(realm, c.ticket.Realm) {
			return fail("ticket realm does not match target")
		}
		if c.krbClient == nil || c.krbClient.Credentials == nil || c.krbClient.Credentials.UserName() == "" || request == "" || request != strings.Join(c.ticket.SName.NameString, "/") {
			return fail("invalid ticket or target")
		}
		token, err := spnego.NewKRB5TokenAPREQ(c.krbClient, c.ticket, c.ekey, []int{krb5gssapi.ContextFlagInteg, krb5gssapi.ContextFlagMutual, krb5gssapi.ContextFlagReplay, krb5gssapi.ContextFlagSequence}, options)
		if err != nil {
			return fail("AP-REQ construction failed")
		}
		c.auth = token.APReq.Authenticator
		c.sender = uint64(c.auth.SeqNumber)
		output, err := token.Marshal()
		if err != nil {
			return fail("AP-REQ encoding failed")
		}
		c.state = gssAwaitReply
		return output, true, nil
	}
	if c.state != gssAwaitReply || len(input) == 0 || len(input) > maxKRBFrame {
		return fail("unexpected context token")
	}
	var token spnego.KRB5Token
	if err := token.Unmarshal(input); err != nil || !token.IsAPRep() {
		return fail("expected AP-REP")
	}
	if err := token.APRep.Verify(c.auth, c.ekey); err != nil {
		return fail("AP-REP verification failed")
	}
	part := token.APRep.DecryptedEncPart
	if part.SequenceNumber < 0 || part.SequenceNumber > 0xffffffff {
		return fail("invalid acceptor sequence")
	}
	if len(part.Subkey.KeyValue) > 0 {
		if part.Subkey.KeyType != 17 && part.Subkey.KeyType != 18 {
			return fail("unsupported acceptor enctype")
		}
		etype, err := crypto.GetEtype(part.Subkey.KeyType)
		if err != nil || len(part.Subkey.KeyValue) != etype.GetKeyByteSize() {
			return fail("invalid acceptor subkey")
		}
		c.subkey = part.Subkey
	}
	c.receiver = uint64(part.SequenceNumber)
	c.state = gssEstablished
	return []byte{}, false, nil
}

func (c *gssapiClient) NegotiateSaslAuth(input []byte, authzid string) ([]byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	fail := func(message string) ([]byte, error) { c.dispose(); return nil, fmt.Errorf("GSSAPI: %s", message) }
	if c.state != gssEstablished || len(input) > maxKRBFrame || len(authzid) > 1024 || strings.ContainsRune(authzid, 0) {
		return fail("unexpected SASL negotiation")
	}
	var token krb5gssapi.WrapToken
	if err := unmarshalWrapToken(&token, input, true); err != nil {
		return fail("invalid SASL wrap token")
	}
	key := c.auth.SubKey
	if len(key.KeyValue) == 0 {
		key = c.ekey
	}
	if token.Flags&4 != 0 {
		if len(c.subkey.KeyValue) == 0 {
			return fail("acceptor subkey unavailable")
		}
		key = c.subkey
	}
	etype, err := crypto.GetEtype(key.KeyType)
	if err != nil || int(token.EC) != etype.GetHMACBitLength()/8 || token.SndSeqNum != c.receiver {
		return fail("invalid SASL checksum or sequence")
	}
	if ok, err := token.Verify(key, keyusage.GSSAPI_ACCEPTOR_SEAL); err != nil || !ok {
		return fail("SASL integrity verification failed")
	}
	if len(token.Payload) != 4 || token.Payload[0]&1 == 0 || token.Payload[0]&^byte(7) != 0 {
		return fail("no supported SASL security layer")
	}
	flags := byte(0)
	if len(c.subkey.KeyValue) > 0 {
		flags = 4
		key = c.subkey
	}
	output := krb5gssapi.WrapToken{Flags: flags, EC: uint16(etype.GetHMACBitLength() / 8), SndSeqNum: c.sender, Payload: append([]byte{1, 0, 0, 0}, []byte(authzid)...)}
	if err := output.SetCheckSum(key, keyusage.GSSAPI_INITIATOR_SEAL); err != nil {
		return fail("SASL response integrity failed")
	}
	encoded, err := output.Marshal()
	if err != nil {
		return fail("SASL response encoding failed")
	}
	c.state = gssNegotiated
	return encoded, nil
}

func (c *gssapiClient) DeleteSecContext() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.dispose()
	return nil
}

func (c *gssapiClient) dispose() {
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
	if c.lease != nil {
		c.lease.Release()
		c.lease = nil
	}
}

func unmarshalWrapToken(token *krb5gssapi.WrapToken, input []byte, acceptor bool) error {
	if len(input) < krb5gssapi.HdrLen || input[2]&^byte(5) != 0 {
		return fmt.Errorf("invalid unsealed wrap token")
	}
	encoded := append([]byte(nil), input...)
	body := encoded[krb5gssapi.HdrLen:]
	if len(body) == 0 {
		return fmt.Errorf("empty wrap token")
	}
	rotation := int(binary.BigEndian.Uint16(encoded[6:8])) % len(body)
	if rotation != 0 {
		rotated := append(append([]byte(nil), body[rotation:]...), body[:rotation]...)
		copy(body, rotated)
	}
	encoded[6], encoded[7] = 0, 0
	return token.Unmarshal(encoded, acceptor)
}
