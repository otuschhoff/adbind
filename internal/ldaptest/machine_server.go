package ldaptest

import (
	"crypto/tls"
	"net"
	"testing"

	ber "github.com/go-asn1-ber/asn1-ber"

	"github.com/otuschhoff/adbind/pkg/logging"
	krbgss "github.com/otuschhoff/gokrb5/v9/gssapi"
	"github.com/otuschhoff/ldap/v3"
)

func startMachineServer(appLogger *logging.Logger, t testing.TB, m *Machine, host string, handler func(*ber.Packet, string) []byte) *Server {
	return startProtocolServer(appLogger, t, host, func(s *Server, raw net.Conn, certificate tls.Certificate) {
		session := machineServerSession{conn: raw, server: s, machine: m}
		request := session.firstRequest(certificate)
		for request != nil {
			if !session.handleRequest(t, request, handler) {
				return
			}
			next, err := ber.ReadPacket(session.conn)
			if err != nil {
				return
			}
			request = next
		}
	})
}

type machineServerSession struct {
	conn        net.Conn
	server      *Server
	machine     *Machine
	secure      bool
	identity    string
	negotiation machineNegotiation
}

func (s *machineServerSession) firstRequest(certificate tls.Certificate) *ber.Packet {
	request, err := ber.ReadPacket(s.conn)
	if err != nil {
		return nil
	}
	if request.Children[1].Tag != ldap.ApplicationExtendedRequest {
		return request
	}
	if _, writeErr := s.conn.Write(Result(request, ldap.ApplicationExtendedResponse, 0)); writeErr != nil {
		return nil
	}
	tlsConn := tls.Server(s.conn, &tls.Config{Certificates: []tls.Certificate{certificate}, MinVersion: tls.VersionTLS12})
	if handshakeErr := tlsConn.Handshake(); handshakeErr != nil {
		return nil
	}
	s.conn, s.secure = tlsConn, true
	request, err = ber.ReadPacket(s.conn)
	if err != nil {
		return nil
	}
	return request
}

func (s *machineServerSession) handleRequest(t testing.TB, request *ber.Packet, handler func(*ber.Packet, string) []byte) bool {
	if request.Children[1].Tag == ldap.ApplicationBindRequest {
		if request.Children[1].Children[2].Tag == 3 {
			return s.bindMachine(t, request)
		}
		if !s.secure {
			s.server.PlainOperations.Add(1)
			t.Error("password Bind preceded verified TLS")
			return false
		}
		name, _, err := BindPassword(request)
		if err != nil {
			t.Error(err)
			return false
		}
		s.identity = name
		s.machine.UserBinds.Add(1)
	}
	response := handler(request, s.identity)
	if response == nil {
		return true
	}
	_, err := s.conn.Write(response)
	return err == nil
}

func (s *machineServerSession) bindMachine(t testing.TB, request *ber.Packet) bool {
	response, sealed, err := s.negotiation.reply(s.machine, request)
	if err != nil {
		t.Error("synthetic mutual machine negotiation", err)
		return false
	}
	if _, writeErr := s.conn.Write(response); writeErr != nil {
		return false
	}
	if s.negotiation.step != 3 {
		return true
	}
	s.identity = "machine"
	if !s.secure && !sealed {
		s.server.PlainOperations.Add(1)
		t.Error("machine authenticated without confidentiality")
		return false
	}
	if !sealed {
		return true
	}
	seq := s.negotiation.auth.SeqNumber
	if seq < 0 {
		t.Error("synthetic authenticator has a negative sequence number")
		return false
	}
	state, err := krbgss.NewSecurityContext(s.negotiation.key, false, 24, uint64(seq)+1, true)
	if err != nil {
		t.Error(err)
		return false
	}
	s.conn = &machineSealedConn{Conn: s.conn, context: state, machine: s.machine}
	return true
}
