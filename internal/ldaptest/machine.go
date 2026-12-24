// Package ldaptest provides loopback LDAP and Kerberos fixtures and LDAP response encoders for tests.
package ldaptest

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"

	"github.com/otuschhoff/adbind/internal/kdctest"
	"github.com/otuschhoff/adbind/internal/nettest"
	"github.com/otuschhoff/adbind/pkg/logging"
	krbgss "github.com/otuschhoff/gokrb5/v9/gssapi"
	"github.com/otuschhoff/gokrb5/v9/iana/keyusage"
	"github.com/otuschhoff/gokrb5/v9/iana/msgtype"
	"github.com/otuschhoff/gokrb5/v9/keytab"
	"github.com/otuschhoff/gokrb5/v9/messages"
	"github.com/otuschhoff/gokrb5/v9/spnego"
	"github.com/otuschhoff/gokrb5/v9/types"
	"github.com/otuschhoff/ldap/v3"
)

// Machine is a loopback-only synthetic KDC/LDAP peer for shipped-daemon tests.
// It issues real encrypted tickets and verifies mutual/confidential GSS records;
// it is not an AD server or a production credential service.
type Machine struct {
	*Server
	KDC          string
	TLSMachines  atomic.Int32
	SealMachines atomic.Int32
	UserBinds    atomic.Int32
	SealedReads  atomic.Int32
	ASRequests   atomic.Int32
	TGSRequests  atomic.Int32
	serviceKey   types.EncryptionKey
}

// StartMachine starts the machine fixture with 127.0.0.1 as its LDAP URL
// and certificate host. See [StartMachineHost] for the keytab and handler contracts.
func StartMachine(appLogger *logging.Logger, t testing.TB, kt *keytab.Keytab, handler func(*ber.Packet, string) []byte) *Machine {
	t.Helper()
	return StartMachineHost(appLogger, t, kt, "127.0.0.1", handler)
}

const (
	aes256EtypeID           = 18
	aes256KeySize           = 32
	kdcWorkerCount          = 2
	maxUDPPacketSize        = 65535
	kdcTCPDeadline          = 5 * time.Second
	saslBindFieldCount      = 2
	saslStepSelection       = 2
	saslOfferFlags          = 5
	saslOfferEC             = 12
	saslInitialSeqNum       = 23
	saslBindInProgress      = 14
	saslSealedSSF           = 4
	gssChecksumMinLen       = 24
	berTagServerSASLCreds   = 7
	sealedChunkSize         = 64 << 10
	sealedRecordHeaderBytes = 4
)

// StartMachineHost starts loopback KDC and LDAP fixtures and registers test
// cleanup. Host selects the LDAP URL and certificate name, not the bind address.
// The keytab must contain the MACHINE$ key for EXAMPLE.TEST (KVNO 1, enctype 18);
// setup failures fail the test. The handler receives the connection's current
// identity (empty before bind) and may return nil to send no reply. It may be
// called concurrently for different connections.
func StartMachineHost(appLogger *logging.Logger, t testing.TB, kt *keytab.Keytab, host string, handler func(*ber.Packet, string) []byte) *Machine {
	t.Helper()
	m := &Machine{serviceKey: types.EncryptionKey{KeyType: aes256EtypeID, KeyValue: bytes.Repeat([]byte{19}, aes256KeySize)}}
	clientKey, _, err := kt.GetEncryptionKey(types.PrincipalName{NameType: 1, NameString: []string{"MACHINE$"}}, "EXAMPLE.TEST", 1, aes256EtypeID)
	if err != nil {
		t.Fatal(err)
	}
	m.KDC = machineKDC(t, clientKey, m.serviceKey, func(body []byte) {
		switch body[0] & 0x1f {
		case msgtype.KRB_AS_REQ:
			m.ASRequests.Add(1)
		case msgtype.KRB_TGS_REQ:
			m.TGSRequests.Add(1)
		}
	})
	m.Server = startMachineServer(appLogger, t, m, host, handler)
	return m
}

func machineKDC(t testing.TB, clientKey, serviceKey types.EncryptionKey, observers ...func([]byte)) string {
	t.Helper()
	reply := func(body []byte) ([]byte, error) {
		response, err := machineKDCReply(body, clientKey, serviceKey)
		if err == nil {
			for _, observe := range observers {
				observe(body)
			}
		}
		return response, err
	}
	listener, packet := nettest.ListenPair(t)
	if listener == nil || packet == nil {
		t.Fatal("paired KDC fixture reservation returned a nil socket")
	}
	var wg sync.WaitGroup
	wg.Add(kdcWorkerCount)
	go func() {
		defer wg.Done()
		serveMachineKDCUDP(t, packet, reply)
	}()
	go func() {
		defer wg.Done()
		acceptMachineKDCTCP(t, listener, &wg, reply)
	}()
	t.Cleanup(func() {
		for _, socket := range []io.Closer{listener, packet} {
			if err := socket.Close(); err != nil {
				t.Error(err)
			}
		}
		wg.Wait()
	})
	return listener.Addr().String()
}

func acceptMachineKDCTCP(t testing.TB, listener net.Listener, wg *sync.WaitGroup, reply func([]byte) ([]byte, error)) {
	for {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		wg.Go(func() {
			serveMachineKDCTCP(t, conn, reply)
		})
	}
}

func serveMachineKDCUDP(t testing.TB, packet *net.UDPConn, reply func([]byte) ([]byte, error)) {
	body := make([]byte, maxUDPPacketSize)
	for {
		n, remote, err := packet.ReadFromUDP(body)
		if err != nil {
			if !errors.Is(err, net.ErrClosed) {
				t.Error("synthetic KDC UDP read", err)
			}
			return
		}
		response, err := reply(body[:n])
		if err != nil {
			t.Error("synthetic KDC UDP request", err)
			continue
		}
		if n, err := packet.WriteToUDP(response, remote); err != nil || n != len(response) {
			t.Error("synthetic KDC UDP response", n, err)
		}
	}
}

func serveMachineKDCTCP(t testing.TB, conn net.Conn, reply func([]byte) ([]byte, error)) {
	defer func() {
		if err := conn.Close(); err != nil {
			t.Error(err)
		}
	}()
	if err := conn.SetDeadline(time.Now().Add(kdcTCPDeadline)); err != nil {
		t.Error(err)
		return
	}
	var header [sealedRecordHeaderBytes]byte
	if _, err := io.ReadFull(conn, header[:]); err != nil {
		return
	}
	length := binary.BigEndian.Uint32(header[:])
	if length == 0 || length > 1<<20 {
		t.Error("invalid synthetic KDC request size")
		return
	}
	body := make([]byte, length)
	if _, err := io.ReadFull(conn, body); err != nil {
		return
	}
	response, err := reply(body)
	if err != nil {
		t.Error(err)
		return
	}
	responseLength, err := syntheticRecordLength(len(response))
	if err != nil {
		t.Error(err)
		return
	}
	binary.BigEndian.PutUint32(header[:], responseLength)
	payload := append(header[:], response...)
	if n, err := conn.Write(payload); err != nil || n != len(payload) {
		t.Error("synthetic KDC TCP response", n, err)
	}
}

func machineKDCReply(body []byte, clientKey, serviceKey types.EncryptionKey) ([]byte, error) {
	response, err := kdctest.Reply(body, clientKey, serviceKey, time.Hour)
	if err != nil {
		return response, fmt.Errorf("build synthetic KDC reply: %w", err)
	}
	return response, nil
}

func syntheticRecordLength(size int) (uint32, error) {
	if size < 1 || size > 1<<20 {
		return 0, errors.New("synthetic record length is outside the supported range")
	}
	return uint32(size), nil
}

type machineNegotiation struct {
	step int
	key  types.EncryptionKey
	auth types.Authenticator
}

func (s *machineNegotiation) reply(m *Machine, request *ber.Packet) ([]byte, bool, error) {
	var token []byte
	if s.step != 1 {
		fields := request.Children[1].Children[2].Children
		if len(fields) != saslBindFieldCount {
			return nil, false, errors.New("synthetic SASL token is missing")
		}
		token = fields[1].Data.Bytes()
	}
	switch s.step {
	case 0:
		reply, err := s.replyToAPRequest(m, request, token)
		return reply, false, err
	case 1:
		offer := krbgss.WrapToken{Flags: saslOfferFlags, EC: saslOfferEC, SndSeqNum: saslInitialSeqNum, Payload: []byte{7, 16, 0, 0}}
		if err := offer.SetCheckSum(s.key, keyusage.GSSAPI_ACCEPTOR_SEAL); err != nil {
			return nil, false, fmt.Errorf("checksum synthetic SASL offer: %w", err)
		}
		body, err := offer.Marshal()
		s.step++
		return saslMachineResult(request, saslBindInProgress, body), false, err
	case saslStepSelection:
		var selection krbgss.WrapToken
		if err := selection.Unmarshal(token, false); err != nil {
			return nil, false, fmt.Errorf("decode synthetic SASL selection: %w", err)
		}
		ok, err := selection.Verify(s.key, keyusage.GSSAPI_INITIATOR_SEAL)
		if err != nil || !ok || len(selection.Payload) != sealedRecordHeaderBytes {
			return nil, false, fmt.Errorf("synthetic SASL selection failed: %w", err)
		}
		sealed := selection.Payload[0] == saslSealedSSF
		s.step++
		return Result(request, ldap.ApplicationBindResponse, 0), sealed, nil
	}
	return nil, false, errors.New("unexpected synthetic machine bind continuation")
}

func (s *machineNegotiation) replyToAPRequest(m *Machine, request *ber.Packet, token []byte) ([]byte, error) {
	var ap spnego.KRB5Token
	if err := ap.Unmarshal(token); err != nil {
		return nil, fmt.Errorf("decode synthetic AP request: %w", err)
	}
	if err := ap.APReq.Ticket.Decrypt(m.serviceKey); err != nil {
		return nil, fmt.Errorf("decrypt synthetic service ticket: %w", err)
	}
	s.key = ap.APReq.Ticket.DecryptedEncPart.Key
	if err := ap.APReq.DecryptAuthenticator(s.key); err != nil {
		return nil, fmt.Errorf("decrypt synthetic authenticator: %w", err)
	}
	s.auth = ap.APReq.Authenticator
	confidential := len(s.auth.Cksum.Checksum) >= gssChecksumMinLen &&
		binary.LittleEndian.Uint32(s.auth.Cksum.Checksum[20:gssChecksumMinLen])&uint32(krbgss.ContextFlagConf) != 0
	if confidential {
		m.SealMachines.Add(1)
	} else {
		m.TLSMachines.Add(1)
	}
	subkey := types.EncryptionKey{KeyType: aes256EtypeID, KeyValue: bytes.Repeat([]byte{37}, aes256KeySize)}
	aprep, err := messages.NewAPRepFromAuthenticator(s.auth, s.key, subkey, saslInitialSeqNum)
	if err != nil {
		return nil, fmt.Errorf("build synthetic AP reply: %w", err)
	}
	s.key = subkey
	encoded := spnego.NewKRB5TokenAPREP(aprep, false)
	reply, err := encoded.Marshal()
	s.step++
	return saslMachineResult(request, saslBindInProgress, reply), err
}

func saslMachineResult(request *ber.Packet, code uint16, token []byte) []byte {
	body := Result(request, ldap.ApplicationBindResponse, code)
	packet, err := ber.DecodePacketErr(body)
	if err != nil {
		return nil
	}
	credentials := ber.Encode(ber.ClassContext, ber.TypePrimitive, berTagServerSASLCreds, nil, "")
	credentials.Data.Write(token)
	packet.Children[1].AppendChild(credentials)
	envelope := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "")
	envelope.AppendChild(packet.Children[0])
	envelope.AppendChild(packet.Children[1])
	return envelope.Bytes()
}

type machineSealedConn struct {
	net.Conn
	context *krbgss.SecurityContext
	pending []byte
	machine *Machine
}

func (c *machineSealedConn) Read(p []byte) (int, error) {
	if len(c.pending) == 0 {
		if err := c.readRecord(); err != nil {
			return 0, err
		}
	}
	n := copy(p, c.pending)
	c.pending = c.pending[n:]
	return n, nil
}

func (c *machineSealedConn) readRecord() error {
	var header [sealedRecordHeaderBytes]byte
	if _, err := io.ReadFull(c.Conn, header[:]); err != nil {
		if errors.Is(err, io.EOF) {
			return io.EOF // Preserve the Reader contract at a record boundary.
		}
		return fmt.Errorf("read synthetic sealed record header: %w", err)
	}
	length := binary.BigEndian.Uint32(header[:])
	if length == 0 || length > 1<<20 {
		return errors.New("oversized synthetic sealed record")
	}
	record := make([]byte, length)
	if _, err := io.ReadFull(c.Conn, record); err != nil {
		return fmt.Errorf("read synthetic sealed record body: %w", err)
	}
	plain, confidential, err := c.context.Unwrap(record)
	if err != nil || !confidential {
		return errors.Join(err, errors.New("LDAP request was not confidential"))
	}
	c.pending = plain
	c.machine.SealedReads.Add(1)
	return nil
}

func (c *machineSealedConn) Write(p []byte) (int, error) {
	written := 0
	for len(p) > 0 {
		chunk := p[:min(len(p), sealedChunkSize)]
		record, err := c.context.Wrap(chunk, true)
		if err != nil {
			return written, err
		}
		length, err := syntheticRecordLength(len(record))
		if err != nil {
			return written, err
		}
		frame := binary.BigEndian.AppendUint32(make([]byte, 0, sealedRecordHeaderBytes+len(record)), length)
		frame = append(frame, record...)
		if _, err := c.Conn.Write(frame); err != nil {
			return written, fmt.Errorf("write synthetic sealed record: %w", err)
		}
		written += len(chunk)
		p = p[len(chunk):]
	}
	return written, nil
}
