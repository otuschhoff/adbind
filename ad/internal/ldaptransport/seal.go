package ldaptransport

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"

	ber "github.com/go-asn1-ber/asn1-ber"

	"github.com/otuschhoff/ldap/v3"
)

const (
	maxSASLFrame            = 1 << 20
	maxPooledSealedWriteBuf = 64 << 10
	saslLengthPrefixSize    = 4
	saslStepFirst           = 1
	saslStepSecond          = 2
	saslStepThird           = 3
	saslMechGSSAPI          = "GSSAPI"
	saslMechExternal        = "EXTERNAL"
)

// RFC 4120 section 5.5.1 APOptions bit 2 requests mutual authentication.
const apOptionMutualRequired = 2

// SealingClient establishes and applies the SASL confidentiality layer.
type SealingClient interface {
	ldap.GSSAPIClient
	SealLimits() (send, receive int, err error)
	Wrap([]byte) ([]byte, error)
	Unwrap([]byte) ([]byte, error)
}

// SASLResultError reports an unexpected LDAP result during SASL negotiation.
type SASLResultError struct {
	MessageID    byte
	ResultCode   uint32
	ExpectedCode byte
}

func (e *SASLResultError) Error() string {
	return fmt.Sprintf("DC refused SASL confidentiality at message %d (LDAP result code %d, expected %d)", e.MessageID, e.ResultCode, e.ExpectedCode)
}

func negotiateSealedBind(conn net.Conn, client SealingClient, spn string) (net.Conn, error) {
	token, more, err := client.InitSecContextWithOptions(spn, nil, []int{apOptionMutualRequired})
	if err != nil || !more {
		clear(token)
		return nil, errors.Join(err, errors.New("sealed LDAP requires mutual context establishment"))
	}
	reply, err := saslExchange(conn, saslStepFirst, token, ldapResultSASLInProg)
	clear(token)
	if err != nil {
		clear(reply)
		return nil, err
	}
	token, more, err = client.InitSecContextWithOptions(spn, reply, []int{apOptionMutualRequired})
	clear(reply)
	if err != nil || more {
		clear(token)
		return nil, errors.Join(err, errors.New("sealed LDAP mutual context did not complete"))
	}
	offer, err := saslExchange(conn, saslStepSecond, token, ldapResultSASLInProg)
	clear(token)
	if err != nil {
		clear(offer)
		return nil, err
	}
	selection, err := client.NegotiateSaslAuth(offer, "")
	clear(offer)
	if err != nil {
		clear(selection)
		return nil, err //nolint:wrapcheck // Expose the SASL client's typed negotiation error unchanged.
	}
	_, exchangeErr := saslExchange(conn, saslStepThird, selection, ldapResultSuccess)
	clear(selection)
	if exchangeErr != nil {
		return nil, exchangeErr
	}
	send, receive, err := client.SealLimits()
	if err != nil || send <= 0 || send > maxSASLFrame || receive <= 0 || receive > maxSASLFrame {
		return nil, errors.Join(err, errors.New("invalid negotiated SASL confidentiality limits"))
	}
	return &sealedConn{Conn: handshakeTransport(conn), client: client, send: send, receive: receive}, nil
}

func negotiateExternalBind(conn net.Conn) error {
	_, err := saslExchangeMechanism(conn, saslStepFirst, saslMechExternal, nil, false, ldapResultSuccess)
	return err
}

func saslExchange(conn net.Conn, id byte, token []byte, expected byte) ([]byte, error) {
	return saslExchangeMechanism(conn, id, saslMechGSSAPI, token, true, expected)
}

func saslExchangeMechanism(conn net.Conn, id byte, mechanism string, token []byte, includeCreds bool, expected byte) ([]byte, error) {
	if len(token) > maxSASLFrame {
		return nil, errors.New("SASL token exceeds handshake limit")
	}
	request := ber.NewSequence("LDAPMessage")
	request.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, int64(id), "messageID"))
	bind := ber.Encode(ber.ClassApplication, ber.TypeConstructed, 0, nil, "BindRequest")
	bind.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, ldapVersion3, "version"))
	bind.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", "name"))
	sasl := ber.Encode(ber.ClassContext, ber.TypeConstructed, ldapBindAuthSASL, nil, "SASL")
	sasl.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, mechanism, "mechanism"))
	if includeCreds {
		credentials := ber.Encode(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, nil, "credentials")
		credentials.Data.Write(token)
		sasl.AppendChild(credentials)
	}
	bind.AppendChild(sasl)
	request.AppendChild(bind)
	frame := request.Bytes()
	finish := startExchange(conn, "bind")
	response := false
	var resultErr error
	defer func() { finish(response, resultErr) }()
	body, received, err := exchangeSASLFrame(conn, frame)
	response = received
	if err != nil {
		resultErr = err
		return nil, err
	}
	reply, resultErr := saslResponse(body, id, expected)
	return reply, resultErr
}

func exchangeSASLFrame(conn net.Conn, frame []byte) ([]byte, bool, error) {
	n, err := conn.Write(frame)
	if err != nil {
		return nil, false, err //nolint:wrapcheck // Preserve the bind write error for the caller and exchange observer.
	}
	if n != len(frame) {
		return nil, false, io.ErrShortWrite
	}
	body, err := readLDAPFrame(conn, maxSASLFrame)
	if err != nil {
		return nil, false, fmt.Errorf("SASL reply: %w", err)
	}
	return body, true, nil
}

func saslResponse(body []byte, id, expected byte) ([]byte, error) {
	messageID, rest, err := takeElement(body, berTagInteger)
	value, integerErr := responseInteger(messageID)
	if err != nil || integerErr != nil || value != uint32(id) {
		return nil, errors.New("unexpected SASL message ID")
	}
	response, rest, err := takeElement(rest, berTagBindResp)
	if err != nil {
		return nil, err
	}
	if !validSASLControls(rest) {
		return nil, errors.New("invalid SASL response controls")
	}
	code, response, err := takeElement(response, berTagEnumerated)
	result, integerErr := responseInteger(code)
	if err != nil || integerErr != nil {
		return nil, errors.New("invalid SASL result code")
	}
	if result != uint32(expected) {
		return nil, &SASLResultError{MessageID: id, ResultCode: result, ExpectedCode: expected}
	}
	return saslServerCredentials(response, expected)
}

func validSASLControls(rest []byte) bool {
	if len(rest) == 0 {
		return true
	}
	_, remaining, err := takeElement(rest, berTagControls)
	return err == nil && len(remaining) == 0
}

func saslServerCredentials(response []byte, expected byte) ([]byte, error) {
	var err error
	for range 2 {
		_, response, err = takeElement(response, berTagOctetString)
		if err != nil {
			return nil, err
		}
	}
	var token []byte
	if len(response) > 0 {
		token, response, err = takeElement(response, berTagSASLCreds)
		if err != nil {
			return nil, err
		}
	}
	if len(response) != 0 || (expected == ldapResultSASLInProg && len(token) == 0) || (expected == ldapResultSuccess && len(token) != 0) {
		return nil, errors.New("unexpected SASL server credentials")
	}
	return token, nil
}

type sealedConn struct {
	net.Conn
	client        SealingClient
	send, receive int
	readMu        sync.Mutex
	writeMu       sync.Mutex
	pending       []byte
	writeBuf      []byte
	closed        atomic.Bool
	closeOnce     sync.Once
	closeErr      error
}

func (c *sealedConn) Close() error {
	err := c.closeTransport()
	c.readMu.Lock()
	clear(c.pending)
	c.pending = nil
	c.readMu.Unlock()
	c.writeMu.Lock()
	clear(c.writeBuf)
	c.writeBuf = nil
	c.writeMu.Unlock()
	return err
}

func (c *sealedConn) closeTransport() error {
	c.closeOnce.Do(func() {
		c.closed.Store(true)
		c.closeErr = errors.Join(c.Conn.Close(), c.client.DeleteSecContext())
	})
	return c.closeErr
}

func (c *sealedConn) Read(p []byte) (int, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()
	if c.closed.Load() {
		clear(c.pending)
		c.pending = nil
		return 0, net.ErrClosed
	}
	if len(p) == 0 {
		return 0, nil
	}
	if len(c.pending) == 0 {
		if err := c.readRecord(); err != nil {
			_ = c.closeTransport()
			return 0, err
		}
	}
	n := copy(p, c.pending)
	clear(c.pending[:n])
	c.pending = c.pending[n:]
	if len(c.pending) == 0 {
		// Release the backing array immediately once drained so idle sessions do
		// not pin large decrypted records in heap memory.
		c.pending = nil
	}
	return n, nil
}

func (c *sealedConn) readRecord() error {
	var header [4]byte
	if _, err := io.ReadFull(c.Conn, header[:]); err != nil {
		return err //nolint:wrapcheck // Preserve socket errors and exact EOF before reading a record.
	}
	length := binary.BigEndian.Uint32(header[:])
	if length == 0 || length > maxSASLFrame || int64(length) > int64(c.receive) {
		return &ProtectionError{Err: errors.New("sealed LDAP record exceeds negotiated receive limit")}
	}
	token := make([]byte, int(length))
	if _, err := io.ReadFull(c.Conn, token); err != nil {
		return err //nolint:wrapcheck // Preserve the socket error or truncation sentinel.
	}
	plaintext, err := c.client.Unwrap(token)
	clear(token)
	if err != nil || len(plaintext) == 0 || len(plaintext) > c.receive {
		clear(plaintext)
		return &ProtectionError{Err: errors.Join(err, errors.New("sealed LDAP record verification failed"))}
	}
	c.pending = plaintext
	return nil
}

func (c *sealedConn) Write(p []byte) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.closed.Load() {
		return 0, net.ErrClosed
	}
	written := 0
	for len(p) > 0 {
		size := min(len(p), c.send)
		token, err := c.client.Wrap(p[:size])
		length := len(token)
		if err != nil || length == 0 || length > maxSASLFrame {
			clear(token)
			_ = c.closeTransport()
			return written, &ProtectionError{Err: errors.Join(err, errors.New("sealed LDAP record encryption failed"))}
		}
		// Reuse c.writeBuf (serialized by c.writeMu) to prepend the 4-byte SASL
		// length prefix in one atomic Write without per-write slices.Concat allocations.
		c.writeBuf = append(c.writeBuf[:0], 0, 0, 0, 0)
		binary.BigEndian.PutUint32(c.writeBuf[:saslLengthPrefixSize], uint32(length))
		c.writeBuf = append(c.writeBuf, token...)
		clear(token)
		n, writeErr := c.Conn.Write(c.writeBuf)
		recordLen := len(c.writeBuf)
		clear(c.writeBuf)
		if cap(c.writeBuf) <= maxPooledSealedWriteBuf {
			c.writeBuf = c.writeBuf[:0]
		} else {
			c.writeBuf = nil
		}
		if writeErr != nil || n != recordLen {
			c.writeBuf = nil
			_ = c.closeTransport()
			if writeErr == nil {
				writeErr = io.ErrShortWrite
			}
			return written, writeErr
		}
		written += size
		p = p[size:]
	}
	return written, nil
}
