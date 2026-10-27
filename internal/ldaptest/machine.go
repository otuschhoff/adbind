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
	"github.com/go-ldap/ldap/v3"
	"github.com/jcmturner/gofork/encoding/asn1"
	"github.com/otuschhoff/adbind/internal/nettest"
	"github.com/otuschhoff/gokrb5/v8/crypto"
	krbgss "github.com/otuschhoff/gokrb5/v8/gssapi"
	"github.com/otuschhoff/gokrb5/v8/iana/flags"
	"github.com/otuschhoff/gokrb5/v8/iana/keyusage"
	"github.com/otuschhoff/gokrb5/v8/iana/patype"
	"github.com/otuschhoff/gokrb5/v8/keytab"
	"github.com/otuschhoff/gokrb5/v8/messages"
	"github.com/otuschhoff/gokrb5/v8/spnego"
	"github.com/otuschhoff/gokrb5/v8/types"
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
	serviceKey   types.EncryptionKey
}

func StartMachine(t testing.TB, kt *keytab.Keytab, handler func(*ber.Packet, string) []byte) *Machine {
	t.Helper()
	m := &Machine{serviceKey: types.EncryptionKey{KeyType: 18, KeyValue: bytes.Repeat([]byte{19}, 32)}}
	clientKey, _, err := kt.GetEncryptionKey(types.PrincipalName{NameType: 1, NameString: []string{"MACHINE$"}}, "EXAMPLE.TEST", 1, 18)
	if err != nil {
		t.Fatal(err)
	}
	m.KDC = machineKDC(t, clientKey, m.serviceKey)
	m.Server = startMachineServer(t, m, handler)
	return m
}

func machineKDC(t testing.TB, clientKey, serviceKey types.EncryptionKey) string {
	t.Helper()
	listener, packet := nettest.ListenPair(t)
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		body := make([]byte, 65535)
		for {
			n, remote, err := packet.ReadFromUDP(body)
			if err != nil {
				if !errors.Is(err, net.ErrClosed) {
					t.Error("synthetic KDC UDP read", err)
				}
				return
			}
			response, err := machineKDCReply(body[:n], clientKey, serviceKey)
			if err != nil {
				t.Error("synthetic KDC UDP request", err)
				continue
			}
			if n, err := packet.WriteToUDP(response, remote); err != nil || n != len(response) {
				t.Error("synthetic KDC UDP response", n, err)
			}
		}
	}()
	go func() {
		defer wg.Done()
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer func() {
					if err := conn.Close(); err != nil {
						t.Error(err)
					}
				}()
				if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
					t.Error(err)
					return
				}
				var header [4]byte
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
				response, err := machineKDCReply(body, clientKey, serviceKey)
				if err != nil {
					t.Error(err)
					return
				}
				binary.BigEndian.PutUint32(header[:], uint32(len(response)))
				payload := append(header[:], response...)
				if n, err := conn.Write(payload); err != nil || n != len(payload) {
					t.Error("synthetic KDC TCP response", n, err)
				}
			}()
		}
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

func machineKDCReply(body []byte, clientKey, serviceKey types.EncryptionKey) ([]byte, error) {
	if len(body) == 0 {
		return nil, errors.New("empty synthetic KDC request")
	}
	replyKey, usage := clientKey, uint32(keyusage.AS_REP_ENCPART)
	var request messages.KDCReqBody
	cname := types.PrincipalName{NameType: 1, NameString: []string{"MACHINE$"}}
	as := body[0] == 0x6a
	if as {
		var req messages.ASReq
		if err := req.Unmarshal(body); err != nil {
			return nil, err
		}
		request, cname = req.ReqBody, req.ReqBody.CName
	} else {
		var req messages.TGSReq
		if err := req.Unmarshal(body); err != nil {
			return nil, err
		}
		request = req.ReqBody
		found := false
		for _, pa := range req.PAData {
			if pa.PADataType != patype.PA_TGS_REQ {
				continue
			}
			var ap messages.APReq
			if err := ap.Unmarshal(pa.PADataValue); err != nil {
				return nil, err
			}
			if err := ap.Ticket.Decrypt(serviceKey); err != nil {
				return nil, err
			}
			replyKey = ap.Ticket.DecryptedEncPart.Key
			if err := ap.DecryptAuthenticatorWithKeyUsage(replyKey, keyusage.TGS_REQ_PA_TGS_REQ_AP_REQ_AUTHENTICATOR); err != nil {
				return nil, err
			}
			cname = ap.Authenticator.CName
			usage = keyusage.TGS_REP_ENCPART_SESSION_KEY
			if len(ap.Authenticator.SubKey.KeyValue) > 0 {
				replyKey, usage = ap.Authenticator.SubKey, keyusage.TGS_REP_ENCPART_AUTHENTICATOR_SUB_KEY
			}
			found = true
		}
		if !found {
			return nil, errors.New("synthetic TGS request has no authenticator")
		}
	}
	now := time.Now().UTC()
	ticketFlags := types.NewKrbFlags()
	ticket, session, err := messages.NewTicketWithKey(cname, request.Realm, request.SName, request.Realm, ticketFlags, serviceKey, 1,
		now, now, now.Add(time.Hour), now.Add(2*time.Hour))
	if err != nil {
		return nil, err
	}
	part := messages.EncKDCRepPart{Key: session, Nonce: request.Nonce, Flags: ticketFlags,
		AuthTime: now, StartTime: now, EndTime: now.Add(time.Hour), RenewTill: now.Add(2 * time.Hour), SRealm: request.Realm, SName: request.SName}
	if as {
		etype, err := crypto.GetEtype(replyKey.KeyType)
		if err != nil {
			return nil, err
		}
		checksum, err := etype.GetChecksumHash(replyKey.KeyValue, body, keyusage.KEY_USAGE_AS_REQ)
		if err != nil {
			return nil, err
		}
		value, err := asn1.Marshal(types.PAReqEncPARep{ChksumType: etype.GetHashID(), Chksum: checksum})
		if err != nil {
			return nil, err
		}
		types.SetFlag(&part.Flags, flags.EncPARep)
		part.EncPAData = types.PADataSequence{{PADataType: patype.PA_REQ_ENC_PA_REP, PADataValue: value}}
	}
	encoded, err := part.Marshal()
	if err != nil {
		return nil, err
	}
	encrypted, err := crypto.GetEncryptedData(encoded, replyKey, usage, 1)
	if err != nil {
		return nil, err
	}
	fields := messages.KDCRepFields{PVNO: 5, CName: cname, CRealm: request.Realm, Ticket: ticket, EncPart: encrypted}
	if as {
		fields.MsgType = 11
		rep := messages.ASRep{KDCRepFields: fields}
		return rep.Marshal()
	}
	fields.MsgType = 13
	rep := messages.TGSRep{KDCRepFields: fields}
	return rep.Marshal()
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
		if len(fields) != 2 {
			return nil, false, errors.New("synthetic SASL token is missing")
		}
		token = fields[1].Data.Bytes()
	}
	switch s.step {
	case 0:
		var ap spnego.KRB5Token
		if err := ap.Unmarshal(token); err != nil {
			return nil, false, err
		}
		if err := ap.APReq.Ticket.Decrypt(m.serviceKey); err != nil {
			return nil, false, err
		}
		s.key = ap.APReq.Ticket.DecryptedEncPart.Key
		if err := ap.APReq.DecryptAuthenticator(s.key); err != nil {
			return nil, false, err
		}
		s.auth = ap.APReq.Authenticator
		confidential := len(s.auth.Cksum.Checksum) >= 24 &&
			binary.LittleEndian.Uint32(s.auth.Cksum.Checksum[20:24])&uint32(krbgss.ContextFlagConf) != 0
		if confidential {
			m.SealMachines.Add(1)
		} else {
			m.TLSMachines.Add(1)
		}
		subkey := types.EncryptionKey{KeyType: 18, KeyValue: bytes.Repeat([]byte{37}, 32)}
		aprep, err := messages.NewAPRepFromAuthenticator(s.auth, s.key, subkey, 23)
		if err != nil {
			return nil, false, err
		}
		s.key = subkey
		encoded := spnego.NewKRB5TokenAPREP(aprep, false)
		reply, err := encoded.Marshal()
		s.step++
		return saslMachineResult(request, 14, reply), false, err
	case 1:
		offer := krbgss.WrapToken{Flags: 5, EC: 12, SndSeqNum: 23, Payload: []byte{7, 16, 0, 0}}
		if err := offer.SetCheckSum(s.key, keyusage.GSSAPI_ACCEPTOR_SEAL); err != nil {
			return nil, false, err
		}
		body, err := offer.Marshal()
		s.step++
		return saslMachineResult(request, 14, body), false, err
	case 2:
		var selection krbgss.WrapToken
		if err := selection.Unmarshal(token, false); err != nil {
			return nil, false, err
		}
		ok, err := selection.Verify(s.key, keyusage.GSSAPI_INITIATOR_SEAL)
		if err != nil || !ok || len(selection.Payload) != 4 {
			return nil, false, fmt.Errorf("synthetic SASL selection failed: %w", err)
		}
		sealed := selection.Payload[0] == 4
		s.step++
		return Result(request, ldap.ApplicationBindResponse, 0), sealed, nil
	}
	return nil, false, errors.New("unexpected synthetic machine bind continuation")
}

func saslMachineResult(request *ber.Packet, code uint16, token []byte) []byte {
	body := Result(request, ldap.ApplicationBindResponse, code)
	packet, err := ber.DecodePacketErr(body)
	if err != nil {
		return nil
	}
	credentials := ber.Encode(ber.ClassContext, ber.TypePrimitive, 7, nil, "")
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
		var header [4]byte
		if _, err := io.ReadFull(c.Conn, header[:]); err != nil {
			return 0, err
		}
		length := binary.BigEndian.Uint32(header[:])
		if length == 0 || length > 1<<20 {
			return 0, errors.New("oversized synthetic sealed record")
		}
		record := make([]byte, length)
		if _, err := io.ReadFull(c.Conn, record); err != nil {
			return 0, err
		}
		plain, confidential, err := c.context.Unwrap(record)
		if err != nil || !confidential {
			return 0, errors.Join(err, errors.New("LDAP request was not confidential"))
		}
		c.pending = plain
		c.machine.SealedReads.Add(1)
	}
	n := copy(p, c.pending)
	c.pending = c.pending[n:]
	return n, nil
}

func (c *machineSealedConn) Write(p []byte) (int, error) {
	written := 0
	for len(p) > 0 {
		chunk := p[:min(len(p), 64<<10)]
		record, err := c.context.Wrap(chunk, true)
		if err != nil {
			return written, err
		}
		header := make([]byte, 4)
		binary.BigEndian.PutUint32(header, uint32(len(record)))
		if _, err := c.Conn.Write(append(header, record...)); err != nil {
			return written, err
		}
		written += len(chunk)
		p = p[len(chunk):]
	}
	return written, nil
}
