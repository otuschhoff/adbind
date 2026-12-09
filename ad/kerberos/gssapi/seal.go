package gssapi

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"math"

	"github.com/otuschhoff/gokrb5/v8/crypto"
	"github.com/otuschhoff/gokrb5/v8/iana/keyusage"
	"github.com/otuschhoff/gokrb5/v8/types"
)

const (
	// MaxSASLToken bounds the size of a sealed SASL token in bytes.
	MaxSASLToken   = 1 << 20
	sealedOverhead = 60 // CFX header, AES confounder, encrypted header, SHA1-96.
)

// RequireConfidentiality selects the sealed SASL layer before starting the handshake.
func (c *Initiator) RequireConfidentiality() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.state != gssNew {
		return errors.New("GSSAPI confidentiality must be selected before context establishment")
	}
	c.confidential = true
	return nil
}

// SealLimits returns the send plaintext limit and the receive token limit, in bytes.
func (c *Initiator) SealLimits() (int, int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.state != gssNegotiated || !c.confidential || c.sendLimit <= sealedOverhead {
		return 0, 0, errors.New("GSSAPI confidentiality was not negotiated")
	}
	return c.sendLimit - sealedOverhead, MaxSASLToken, nil
}

func (c *Initiator) messageKey() (types.EncryptionKey, byte) {
	if len(c.subkey.KeyValue) != 0 {
		return c.subkey, cfxFlagAcceptorSubkey
	}
	if len(c.auth.SubKey.KeyValue) != 0 {
		return c.auth.SubKey, 0
	}
	return c.ekey, 0
}

func (c *Initiator) sealFailure(message string) error {
	c.dispose()
	return fmt.Errorf("GSSAPI sealed context: %s", message)
}

// Wrap seals the next outbound record using the negotiated sequence and size limit.
func (c *Initiator) Wrap(message []byte) ([]byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.state != gssNegotiated || !c.confidential || len(message) == 0 || len(message) > c.sendLimit-sealedOverhead || c.sender == math.MaxUint64 {
		return nil, c.sealFailure("invalid state, message size or exhausted sender sequence")
	}
	key, flags := c.messageKey()
	var header [16]byte
	header[0], header[1], header[2], header[3] = 5, 4, flags|cfxFlagSealed, 255
	binary.BigEndian.PutUint64(header[8:], c.sender)
	plaintext := make([]byte, len(message)+len(header))
	copy(plaintext, message)
	copy(plaintext[len(message):], header[:])
	defer clear(plaintext)
	etype, err := crypto.GetEtype(key.KeyType)
	if err != nil {
		return nil, c.sealFailure("unsupported message enctype")
	}
	_, ciphertext, err := etype.EncryptMessage(key.KeyValue, plaintext, keyusage.GSSAPI_INITIATOR_SEAL)
	if err != nil {
		return nil, c.sealFailure("message encryption failed")
	}
	c.sender++
	sealed := make([]byte, len(header)+len(ciphertext))
	copy(sealed, header[:])
	copy(sealed[len(header):], ciphertext)
	return sealed, nil
}

func (c *Initiator) Unwrap(encoded []byte) ([]byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.state != gssNegotiated || !c.confidential || len(encoded) < sealedOverhead+1 || len(encoded) > MaxSASLToken || c.receiver == math.MaxUint64 {
		return nil, c.sealFailure("invalid state, token size or exhausted receiver sequence")
	}
	key, flags := c.messageKey()
	header := encoded[:16]
	if header[0] != 5 || header[1] != 4 || header[2] != flags|3 || header[3] != 255 || binary.BigEndian.Uint64(header[8:]) != c.receiver {
		return nil, c.sealFailure("invalid confidentiality, direction, subkey or sequence")
	}
	body := bytes.Clone(encoded[16:])
	defer clear(body)
	rotation := int(binary.BigEndian.Uint16(header[6:8])) % len(body)
	if rotation != 0 {
		copy(body, append(bytes.Clone(body[rotation:]), body[:rotation]...))
	}
	plaintext, err := crypto.DecryptMessage(body, key, keyusage.GSSAPI_ACCEPTOR_SEAL)
	defer clear(plaintext)
	if err != nil {
		return nil, c.sealFailure("message integrity verification failed")
	}
	extra := int(binary.BigEndian.Uint16(header[4:6]))
	expected := bytes.Clone(header)
	expected[6], expected[7] = 0, 0
	if len(plaintext) <= 16+extra || !bytes.Equal(plaintext[len(plaintext)-16:], expected) {
		return nil, c.sealFailure("encrypted header or padding mismatch")
	}
	c.receiver++
	return bytes.Clone(plaintext[:len(plaintext)-16-extra]), nil
}
