package ldaptest

import (
	"crypto/tls"
	"net"
	"testing"

	ber "github.com/go-asn1-ber/asn1-ber"
	"github.com/go-ldap/ldap/v3"

	krbgss "github.com/otuschhoff/gokrb5/v8/gssapi"
)

func startMachineServer(t testing.TB, m *Machine, host string, handler func(*ber.Packet, string) []byte) *Server {
	return startProtocolServer(t, host, func(s *Server, raw net.Conn, certificate tls.Certificate) {
		request, err := ber.ReadPacket(raw)
		if err != nil {
			return
		}
		conn, secure := raw, false
		if request.Children[1].Tag == ldap.ApplicationExtendedRequest {
			if _, writeErr := raw.Write(Result(request, ldap.ApplicationExtendedResponse, 0)); writeErr != nil {
				return
			}
			tlsConn := tls.Server(raw, &tls.Config{Certificates: []tls.Certificate{certificate}, MinVersion: tls.VersionTLS12})
			if handshakeErr := tlsConn.Handshake(); handshakeErr != nil {
				return
			}
			conn, secure = tlsConn, true
			request, err = ber.ReadPacket(conn)
			if err != nil {
				return
			}
		}
		identity := ""
		var negotiation machineNegotiation
		for {
			if request.Children[1].Tag == ldap.ApplicationBindRequest {
				fields := request.Children[1].Children
				if fields[2].Tag == 3 {
					response, sealed, replyErr := negotiation.reply(m, request)
					if replyErr != nil {
						t.Error("synthetic mutual machine negotiation", replyErr)
						return
					}
					if _, writeErr := conn.Write(response); writeErr != nil {
						return
					}
					if negotiation.step == 3 {
						identity = "machine"
						if !secure && !sealed {
							s.PlainOperations.Add(1)
							t.Error("machine authenticated without confidentiality")
							return
						}
						if sealed {
							seq := negotiation.auth.SeqNumber
							if seq < 0 {
								t.Error("synthetic authenticator has a negative sequence number")
								return
							}
							state, contextErr := krbgss.NewSecurityContext(negotiation.key, false, 24, uint64(seq)+1, true)
							if contextErr != nil {
								t.Error(contextErr)
								return
							}
							conn = &machineSealedConn{Conn: conn, context: state, machine: m}
						}
					}
				} else {
					if !secure {
						s.PlainOperations.Add(1)
						t.Error("password Bind preceded verified TLS")
						return
					}
					name, _, bindErr := BindPassword(request)
					if bindErr != nil {
						t.Error(bindErr)
						return
					}
					identity = name
					m.UserBinds.Add(1)
					if response := handler(request, identity); response != nil {
						if _, writeErr := conn.Write(response); writeErr != nil {
							return
						}
					}
				}
			} else if response := handler(request, identity); response != nil {
				if _, writeErr := conn.Write(response); writeErr != nil {
					return
				}
			}
			request, err = ber.ReadPacket(conn)
			if err != nil {
				return
			}
		}
	})
}
