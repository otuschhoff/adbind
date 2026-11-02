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
	"github.com/go-ldap/ldap/v3"
)

const maxSASLFrame = 1 << 20

// RFC 4120 section 5.5.1 APOptions bit 2 requests mutual authentication.
const apOptionMutualRequired = 2

type SealingClient interface {
	ldap.GSSAPIClient
	SealLimits() (send, receive int, err error)
	Wrap([]byte) ([]byte, error)
	Unwrap([]byte) ([]byte, error)
}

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
		return nil, errors.Join(err, errors.New("sealed LDAP requires mutual context establishment"))
	}
	reply, err := saslExchange(conn, 1, token, 14)
	if err != nil {
		return nil, err
	}
	token, more, err = client.InitSecContextWithOptions(spn, reply, []int{apOptionMutualRequired})
	if err != nil || more {
		return nil, errors.Join(err, errors.New("sealed LDAP mutual context did not complete"))
	}
	offer, err := saslExchange(conn, 2, token, 14)
	if err != nil {
		return nil, err
	}
	selection, err := client.NegotiateSaslAuth(offer, "")
	if err != nil {
		return nil, err
	}
	if _, err := saslExchange(conn, 3, selection, 0); err != nil {
		return nil, err
	}
	send, receive, err := client.SealLimits()
	if err != nil || send <= 0 || send > maxSASLFrame || receive <= 0 || receive > maxSASLFrame {
		return nil, errors.Join(err, errors.New("invalid negotiated SASL confidentiality limits"))
	}
	return &sealedConn{Conn: handshakeTransport(conn), client: client, send: send, receive: receive}, nil
}

func saslExchange(conn net.Conn, id byte, token []byte, expected byte) (_ []byte, resultErr error) {
	if len(token) > maxSASLFrame {
		return nil, errors.New("SASL token exceeds handshake limit")
	}
	request := ber.NewSequence("LDAPMessage")
	request.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, int64(id), "messageID"))
	bind := ber.Encode(ber.ClassApplication, ber.TypeConstructed, 0, nil, "BindRequest")
	bind.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, 3, "version"))
	bind.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", "name"))
	sasl := ber.Encode(ber.ClassContext, ber.TypeConstructed, 3, nil, "SASL")
	sasl.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "GSSAPI", "mechanism"))
	credentials := ber.Encode(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, nil, "credentials")
	credentials.Data.Write(token)
	sasl.AppendChild(credentials)
	bind.AppendChild(sasl)
	request.AppendChild(bind)
	body := request.Bytes()
	finish := startExchange(conn, "bind")
	response := false
	defer func() { finish(response, resultErr) }()
	if n, err := conn.Write(body); err != nil {
		return nil, err
	} else if n != len(body) {
		return nil, io.ErrShortWrite
	}
	body, err := readLDAPFrame(conn, maxSASLFrame)
	if err != nil {
		return nil, fmt.Errorf("SASL reply: %w", err)
	}
	response = true
	return saslResponse(body, id, expected)
}

func saslResponse(body []byte, id, expected byte) ([]byte, error) {
	messageID, rest, err := takeElement(body, 2)
	value, integerErr := responseInteger(messageID)
	if err != nil || integerErr != nil || value != uint32(id) {
		return nil, errors.New("unexpected SASL message ID")
	}
	response, rest, err := takeElement(rest, 0x61)
	if err != nil {
		return nil, err
	}
	if len(rest) > 0 {
		_, rest, err = takeElement(rest, 0xa0)
		if err != nil || len(rest) != 0 {
			return nil, errors.New("invalid SASL response controls")
		}
	}
	code, response, err := takeElement(response, 0x0a)
	result, integerErr := responseInteger(code)
	if err != nil || integerErr != nil {
		return nil, errors.New("invalid SASL result code")
	}
	if result != uint32(expected) {
		return nil, &SASLResultError{MessageID: id, ResultCode: result, ExpectedCode: expected}
	}
	for range 2 {
		_, response, err = takeElement(response, 4)
		if err != nil {
			return nil, err
		}
	}
	var token []byte
	if len(response) > 0 {
		token, response, err = takeElement(response, 0x87)
		if err != nil {
			return nil, err
		}
	}
	if len(response) != 0 || (expected == 14 && len(token) == 0) || (expected == 0 && len(token) != 0) {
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
		var header [4]byte
		if _, err := io.ReadFull(c.Conn, header[:]); err != nil {
			_ = c.closeTransport()
			return 0, err
		}
		length := binary.BigEndian.Uint32(header[:])
		if length == 0 || length > uint32(c.receive) {
			_ = c.closeTransport()
			return 0, &ProtectionError{Err: errors.New("sealed LDAP record exceeds negotiated receive limit")}
		}
		token := make([]byte, int(length))
		if _, err := io.ReadFull(c.Conn, token); err != nil {
			_ = c.closeTransport()
			return 0, err
		}
		var err error
		c.pending, err = c.client.Unwrap(token)
		clear(token)
		if err != nil || len(c.pending) == 0 || len(c.pending) > c.receive {
			clear(c.pending)
			c.pending = nil
			_ = c.closeTransport()
			return 0, &ProtectionError{Err: errors.Join(err, errors.New("sealed LDAP record verification failed"))}
		}
	}
	n := copy(p, c.pending)
	clear(c.pending[:n])
	c.pending = c.pending[n:]
	return n, nil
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
		if err != nil || len(token) == 0 || len(token) > maxSASLFrame {
			_ = c.Close()
			return written, &ProtectionError{Err: errors.Join(err, errors.New("sealed LDAP record encryption failed"))}
		}
		record := make([]byte, 4+len(token))
		binary.BigEndian.PutUint32(record, uint32(len(token)))
		copy(record[4:], token)
		if n, err := c.Conn.Write(record); err != nil || n != len(record) {
			_ = c.Close()
			if err == nil {
				err = io.ErrShortWrite
			}
			return written, err
		}
		written += size
		p = p[size:]
	}
	return written, nil
}
