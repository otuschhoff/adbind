package krb5

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"

	"github.com/otuschhoff/adbind/pkg/logging"
	"github.com/otuschhoff/gokrb5/v8/client"
	"github.com/otuschhoff/gokrb5/v8/crypto"
	krb5gssapi "github.com/otuschhoff/gokrb5/v8/gssapi"
	"github.com/otuschhoff/gokrb5/v8/iana/keyusage"
	"github.com/otuschhoff/gokrb5/v8/messages"
	"github.com/otuschhoff/gokrb5/v8/spnego"
	"github.com/otuschhoff/gokrb5/v8/types"
)

// gssapiClient implements ldap.GSSAPIClient interface for Kerberos GSSAPI authentication.
type gssapiClient struct {
	krbClient *client.Client
	ticket    messages.Ticket
	ekey      types.EncryptionKey
	subkey    types.EncryptionKey
	debug     bool
}

// NewGSSAPIClient creates a new GSSAPI client for LDAP binding.
func NewGSSAPIClient(krbClient *client.Client, ticket messages.Ticket, ekey types.EncryptionKey, debug bool) *gssapiClient {
	return &gssapiClient{
		krbClient: krbClient,
		ticket:    ticket,
		ekey:      ekey,
		debug:     debug,
	}
}

// InitSecContext initializes a security context for GSSAPI.
func (c *gssapiClient) InitSecContext(target string, input []byte) ([]byte, bool, error) {
	return c.InitSecContextWithOptions(target, input, []int{})
}

// InitSecContextWithOptions initializes a security context with AP options.
func (c *gssapiClient) InitSecContextWithOptions(target string, input []byte, APOptions []int) ([]byte, bool, error) {
	gssapiFlags := []int{krb5gssapi.ContextFlagInteg, krb5gssapi.ContextFlagConf, krb5gssapi.ContextFlagMutual}

	switch input {
	case nil:
		if c.debug {
			logging.Infof("[GSSAPI] Building AP-REQ for %s", target)
		}
		token, err := spnego.NewKRB5TokenAPREQ(c.krbClient, c.ticket, c.ekey, gssapiFlags, APOptions)
		if err != nil {
			return nil, false, err
		}

		output, err := token.Marshal()
		if err != nil {
			return nil, false, err
		}

		return output, true, nil
	default:
		var token spnego.KRB5Token
		if err := token.Unmarshal(input); err != nil {
			return nil, false, err
		}

		var completed bool
		if token.IsAPRep() {
			completed = true
			encpart, err := crypto.DecryptEncPart(token.APRep.EncPart, c.ekey, keyusage.AP_REP_ENCPART)
			if err != nil {
				return nil, false, err
			}

			part := &messages.EncAPRepPart{}
			if err := part.Unmarshal(encpart); err != nil {
				return nil, false, err
			}
			c.subkey = part.Subkey
		}

		if token.IsKRBError() {
			return nil, false, token.KRBError
		}

		return make([]byte, 0), !completed, nil
	}
}

// NegotiateSaslAuth performs SASL authentication negotiation.
// This method is required by the ldap.GSSAPIClient interface but is typically not used
// for LDAP GSSAPI binds, which use the standard SASL mechanism instead.
func (c *gssapiClient) NegotiateSaslAuth(input []byte, authzid string) ([]byte, error) {
	token := &krb5gssapi.WrapToken{}
	if err := unmarshalWrapToken(token, input, true); err != nil {
		return nil, err
	}

	if (token.Flags & 0b1) == 0 {
		return nil, fmt.Errorf("got a Wrapped token that's not from the server")
	}

	key := c.ekey
	if (token.Flags & 0b100) != 0 {
		key = c.subkey
	}

	if _, err := token.Verify(key, keyusage.GSSAPI_ACCEPTOR_SEAL); err != nil {
		return nil, err
	}

	pl := token.Payload
	if len(pl) != 4 {
		return nil, fmt.Errorf("server sent bad final token for SASL GSSAPI handshake")
	}

	b := [4]byte{0, 0, 0, 0}
	payload := append(b[:], []byte(authzid)...)

	encType, err := crypto.GetEtype(key.KeyType)
	if err != nil {
		return nil, err
	}

	token = &krb5gssapi.WrapToken{
		Flags:     0b100,
		EC:        uint16(encType.GetHMACBitLength() / 8),
		RRC:       0,
		SndSeqNum: 1,
		Payload:   payload,
	}

	if err := token.SetCheckSum(key, keyusage.GSSAPI_INITIATOR_SEAL); err != nil {
		return nil, err
	}

	output, err := token.Marshal()
	if err != nil {
		return nil, err
	}

	return output, nil
}

// DeleteSecContext cleans up the security context.
func (c *gssapiClient) DeleteSecContext() error {
	c.ekey = types.EncryptionKey{}
	c.subkey = types.EncryptionKey{}
	return nil
}

func getGssWrapTokenId() *[2]byte {
	return &[2]byte{0x05, 0x04}
}

func unmarshalWrapToken(wt *krb5gssapi.WrapToken, b []byte, expectFromAcceptor bool) error {
	if len(b) < 16 {
		return errors.New("bytes shorter than header length")
	}
	if !bytes.Equal(getGssWrapTokenId()[:], b[0:2]) {
		return fmt.Errorf("wrong Token ID. Expected %s, was %s",
			hex.EncodeToString(getGssWrapTokenId()[:]),
			hex.EncodeToString(b[0:2]))
	}
	flags := b[2]
	isFromAcceptor := flags&0x01 == 1
	if isFromAcceptor && !expectFromAcceptor {
		return errors.New("unexpected acceptor flag is set: not expecting a token from the acceptor")
	}
	if !isFromAcceptor && expectFromAcceptor {
		return errors.New("expected acceptor flag is not set: expecting a token from the acceptor, not the initiator")
	}
	if b[3] != krb5gssapi.FillerByte {
		return fmt.Errorf("unexpected filler byte: expecting 0xFF, was %s ", hex.EncodeToString(b[3:4]))
	}
	checksumL := binary.BigEndian.Uint16(b[4:6])
	if int(checksumL) > len(b)-krb5gssapi.HdrLen {
		return fmt.Errorf("inconsistent checksum length: %d bytes to parse, checksum length is %d", len(b), checksumL)
	}

	payloadStart := 16 + checksumL

	wt.Flags = flags
	wt.EC = checksumL
	wt.RRC = binary.BigEndian.Uint16(b[6:8])
	wt.SndSeqNum = binary.BigEndian.Uint64(b[8:16])
	wt.CheckSum = b[16:payloadStart]
	wt.Payload = b[payloadStart:]

	return nil
}
