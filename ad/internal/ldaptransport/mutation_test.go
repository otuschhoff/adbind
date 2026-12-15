package ldaptransport

import (
	"bytes"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"

	"github.com/otuschhoff/adbind/ad/internal/testldap"
	"github.com/otuschhoff/ldap/v3"
)

func mutationTestRequest(tag ber.Tag) []byte {
	var op *ber.Packet
	if tag == ldap.ApplicationDelRequest {
		op = ber.NewString(ber.ClassApplication, ber.TypePrimitive, tag, "CN=x", "DN")
	} else {
		op = ber.Encode(ber.ClassApplication, ber.TypeConstructed, tag, nil, "request")
		op.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "CN=x", "DN"))
		attrs := ber.NewSequence("attributes")
		attr := ber.NewSequence("attribute")
		attr.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "a", "name"))
		values := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSet, nil, "values")
		values.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, string([]byte{0, 0xff, 0x80}), "binary"))
		values.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", "empty"))
		attr.AppendChild(values)
		if tag == ldap.ApplicationModifyRequest {
			change := ber.NewSequence("change")
			change.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagEnumerated, int64(2), "replace"))
			change.AppendChild(attr)
			attrs.AppendChild(change)
		} else {
			attrs.AppendChild(attr)
		}
		op.AppendChild(attrs)
	}
	controls := ber.Encode(ber.ClassContext, ber.TypeConstructed, 0, nil, "controls")
	for index, oid := range []string{"1.2", "1.3", "1.4"} {
		control := ber.NewSequence("control")
		control.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, oid, "OID"))
		control.AppendChild(ber.NewBoolean(ber.ClassUniversal, ber.TypePrimitive, ber.TagBoolean, true, "critical"))
		if index != 1 {
			value := ""
			if index == 0 {
				value = string([]byte{0, 0xff, 0x80})
			}
			control.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, value, "value"))
		}
		controls.AppendChild(control)
	}
	return testldap.Message(7, op, controls)
}

func mutationTestReply(id int64, tag ber.Tag, code int64) *ber.Packet {
	packet := decodeMutationFixture(testldap.Done(id, code, nil))
	packet.Children[1].Tag = tag
	return decodeMutationFixture(testldap.Message(id, packet.Children[1], nil))
}

func decodeMutationFixture(body []byte) *ber.Packet {
	packet, err := ber.DecodePacketErr(body)
	if err != nil || packet == nil {
		panic("invalid mutation test fixture")
	}
	return packet
}

func mutationTestEncode(packet *ber.Packet) []byte {
	if len(packet.Children) == 0 {
		return packet.Bytes()
	}
	rebuilt := ber.Encode(packet.ClassType, packet.TagType, packet.Tag, nil, packet.Description)
	for _, child := range packet.Children {
		encoded := decodeMutationFixture(mutationTestEncode(child))
		rebuilt.AppendChild(encoded)
	}
	return rebuilt.Bytes()
}

func mutationTestControls(oid string, critical bool, value []byte) *ber.Packet {
	controls := ber.Encode(ber.ClassContext, ber.TypeConstructed, 0, nil, "controls")
	control := ber.NewSequence("control")
	control.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, oid, "OID"))
	if critical {
		control.AppendChild(ber.NewBoolean(ber.ClassUniversal, ber.TypePrimitive, ber.TagBoolean, true, "critical"))
	}
	if value != nil {
		control.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, string(value), "value"))
	}
	controls.AppendChild(control)
	return controls
}

func TestMutationGSSProtectedExactOperationBytes(t *testing.T) {
	for _, tag := range []ber.Tag{ldap.ApplicationAddRequest, ldap.ApplicationModifyRequest, ldap.ApplicationDelRequest} {
		t.Run(map[ber.Tag]string{ldap.ApplicationAddRequest: "add", ldap.ApplicationModifyRequest: "modify", ldap.ApplicationDelRequest: "delete"}[tag], func(t *testing.T) {
			protected, peer, _, server := framePair(t, 128, 4096)
			tracker := &MutationTracker{}
			protected.Conn = &mutationPhysicalConn{Conn: protected.Conn, tracker: tracker}
			bounded := profileFrames(protected, 4096, 8192, nil, tracker)
			tracker.Begin(tag, tag+1, map[string]struct{}{"1.2": {}, "1.3": {}, "1.4": {}})
			request := mutationTestRequest(tag)
			done := make(chan error, 1)
			go func() {
				var received []byte
				for len(received) < len(request) {
					var header [4]byte
					if _, err := io.ReadFull(peer, header[:]); err != nil {
						done <- err
						return
					}
					token := make([]byte, binary.BigEndian.Uint32(header[:]))
					if _, err := io.ReadFull(peer, token); err != nil {
						done <- err
						return
					}
					plain, confidential, err := server.Unwrap(token)
					if err != nil || !confidential {
						done <- errors.Join(err, errors.New("mutation not confidential"))
						return
					}
					received = append(received, plain...)
				}
				if !bytes.Equal(received, request) {
					done <- errors.New("binary attributes or critical nil/empty controls changed under GSS")
					return
				}
				response := mutationTestReply(7, tag+1, 0).Bytes()
				_, err := peer.Write(sealedRecord(t, server, response))
				done <- err
			}()
			if n, err := bounded.Write(request); n != len(request) || err != nil {
				t.Fatal("protected mutation write", n, err)
			}
			want := mutationTestReply(7, tag+1, 0).Bytes()
			got := make([]byte, len(want))
			if _, err := io.ReadFull(bounded, got); err != nil || !bytes.Equal(got, want) {
				t.Fatal("protected mutation response", err)
			}
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			sent, replied, code, cause := tracker.Finish()
			if !sent || !replied || code != 0 || cause != nil {
				t.Fatal("protected write tracking lost", sent, replied, code, cause)
			}
		})
	}
}

type mutationTestPhysicalWriter struct {
	net.Conn
	count  int
	err    error
	writes atomic.Int32
}

func (writer *mutationTestPhysicalWriter) Write(body []byte) (int, error) {
	writer.writes.Add(1)
	n := writer.count
	if n < 0 {
		n = len(body)
	}
	return n, writer.err
}

func TestMutationGSSPhysicalTransmissionDespiteZeroPlaintext(t *testing.T) {
	for _, tag := range []ber.Tag{ldap.ApplicationAddRequest, ldap.ApplicationModifyRequest, ldap.ApplicationDelRequest} {
		for _, kind := range []string{"before", "partial", "after", "short-without-error"} {
			t.Run(map[ber.Tag]string{ldap.ApplicationAddRequest: "add", ldap.ApplicationModifyRequest: "modify", ldap.ApplicationDelRequest: "delete"}[tag]+"/"+kind, func(t *testing.T) {
				protected, _, _, _ := framePair(t, 128, 256)
				tracker := &MutationTracker{}
				physical := &mutationTestPhysicalWriter{Conn: protected.Conn, count: -1, err: io.ErrUnexpectedEOF}
				switch kind {
				case "before":
					physical.count = 0
				case "partial":
					physical.count = 1
				case "short-without-error":
					physical.count, physical.err = 1, nil
				}
				protected.Conn = &mutationPhysicalConn{Conn: physical, tracker: tracker}
				tracker.Begin(tag, tag+1, nil)
				n, err := tracker.write(protected, mutationTestRequest(tag))
				if n != 0 || err == nil {
					t.Fatal("fixture did not fail before reporting plaintext", n, err)
				}
				sent, replied, _, cause := tracker.Finish()
				if sent != (kind != "before") || replied || physical.writes.Load() != 1 || cause == nil {
					t.Fatal("physical write/replay/error tracking failed", sent, replied, cause, physical.writes.Load())
				}
				want := io.ErrUnexpectedEOF
				if kind == "short-without-error" {
					want = io.ErrShortWrite
				}
				if !errors.Is(cause, want) {
					t.Fatal("typed physical error lost", cause)
				}
			})
		}
	}
}

func TestMutationCorrelatedReplyShapesAndKnownOutcome(t *testing.T) {
	for _, tag := range []ber.Tag{ldap.ApplicationAddResponse, ldap.ApplicationModifyResponse, ldap.ApplicationDelResponse} {
		for _, kind := range []string{"success", "denied", "max-code", "negative-code", "overflow-code", "wrong-id", "zero-id", "wrong-operation", "malformed", "missing-result", "invalid-matched", "invalid-diagnostic", "nil-control", "empty-control", "binary-control", "unknown-control", "duplicate-control", "malformed-control", "referral", "malformed-referral", "extra-field", "duplicate-reply"} {
			t.Run(map[ber.Tag]string{ldap.ApplicationAddResponse: "add", ldap.ApplicationModifyResponse: "modify", ldap.ApplicationDelResponse: "delete"}[tag]+"/"+kind, func(t *testing.T) {
				tracker := &MutationTracker{}
				tracker.Begin(tag-1, tag, map[string]struct{}{"1.2": {}, "1.3": {}})
				physical := &mutationTestPhysicalWriter{count: -1}
				if _, err := tracker.write(&mutationPhysicalConn{Conn: physical, tracker: tracker}, mutationTestRequest(tag-1)); err != nil {
					t.Fatal(err)
				}
				reply := mutationTestReply(7, tag, 0)
				valid, wantErr, code := true, false, uint16(0)
				switch kind {
				case "denied":
					reply = mutationTestReply(7, tag, ldap.LDAPResultInsufficientAccessRights)
					code = ldap.LDAPResultInsufficientAccessRights
				case "max-code":
					reply = mutationTestReply(7, tag, 65535)
					code = 65535
				case "negative-code":
					reply = mutationTestReply(7, tag, -1)
					valid, wantErr = false, true
				case "overflow-code":
					reply = mutationTestReply(7, tag, 65536)
					valid, wantErr = false, true
				case "wrong-id":
					reply = mutationTestReply(8, tag, 0)
					valid, wantErr = false, true
				case "zero-id":
					reply = mutationTestReply(0, tag, 0)
					valid, wantErr = false, true
				case "wrong-operation":
					reply = mutationTestReply(7, ldap.ApplicationBindResponse, 0)
					valid, wantErr = false, true
				case "missing-result":
					reply.Children[1].Children = nil
					reply.Children[1].Data.Reset()
					valid, wantErr = false, true
				case "invalid-matched":
					reply.Children[1].Children[1].Tag = ber.TagInteger
					valid, wantErr = false, true
				case "invalid-diagnostic":
					reply.Children[1].Children[2].Tag = ber.TagBoolean
					valid, wantErr = false, true
				case "nil-control":
					reply.AppendChild(mutationTestControls("1.2", true, nil))
				case "empty-control":
					reply.AppendChild(mutationTestControls("1.2", true, []byte{}))
				case "binary-control":
					reply.AppendChild(mutationTestControls("1.2", true, []byte{0, 0xff, 0x80}))
				case "unknown-control":
					reply.AppendChild(mutationTestControls("9.9", true, nil))
					wantErr = true
				case "duplicate-control":
					controls := mutationTestControls("1.2", false, nil)
					controls.AppendChild(controls.Children[0])
					reply.AppendChild(controls)
					wantErr = true
				case "malformed-control":
					controls := mutationTestControls("1.2", false, nil)
					controls.Children[0].AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, int64(1), "not octet"))
					reply.AppendChild(controls)
					wantErr = true
				case "referral", "malformed-referral":
					reply = mutationTestReply(7, tag, ldap.LDAPResultReferral)
					code, wantErr = ldap.LDAPResultReferral, true
					referral := ber.Encode(ber.ClassContext, ber.TypeConstructed, 3, nil, "referral")
					if kind == "referral" {
						referral.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "ldap://foreign.test", "URL"))
					}
					reply.Children[1].AppendChild(referral)
				case "extra-field":
					reply.Children[1].AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "extra", "extra"))
					wantErr = true
				case "duplicate-reply":
					if handled, err := tracker.responseShape(reply.Bytes()); !handled || err != nil {
						t.Fatal("first reply rejected", err)
					}
					wantErr = true
				case "malformed":
					valid, wantErr = false, true
				}
				frame := mutationTestEncode(reply)
				// BER Packet.Data caches constructed content: reconstruct after altering
				// an existing child, so the fixture transmits the changed tag.
				if kind == "invalid-matched" || kind == "invalid-diagnostic" {
					op := ber.Encode(ber.ClassApplication, ber.TypeConstructed, tag, nil, "result")
					for _, child := range reply.Children[1].Children {
						op.AppendChild(child)
					}
					frame = testldap.Message(7, op, nil)
				}
				if kind == "malformed" {
					frame = []byte{0x30, 3, 2, 1, 7}
				}
				handled, err := tracker.responseShape(frame)
				if !handled || (err != nil) != wantErr {
					t.Fatal("unexpected reply acceptance", handled, err)
				}
				sent, replied, gotCode, cause := tracker.Finish()
				if !sent || replied != valid || valid && gotCode != code {
					t.Fatal("known correlated base result lost or invalid reply accepted", sent, replied, gotCode, cause)
				}
				if kind == "referral" && !errors.Is(err, ErrMutationReferral) {
					t.Fatal("referral rejection lost", err)
				}
			})
		}
	}
}

func TestMutationGSSKnownRepliesSurviveLaterReadFailures(t *testing.T) {
	for _, tag := range []ber.Tag{ldap.ApplicationAddRequest, ldap.ApplicationModifyRequest, ldap.ApplicationDelRequest} {
		for _, code := range []uint16{0, ldap.LDAPResultInsufficientAccessRights} {
			for _, kind := range []string{"eof", "duplicate", "wrong-id", "malformed", "unknown-control", "tampered-record", "first-wrong-id", "first-malformed", "referral"} {
				t.Run(map[ber.Tag]string{ldap.ApplicationAddRequest: "add", ldap.ApplicationModifyRequest: "modify", ldap.ApplicationDelRequest: "delete"}[tag]+"/"+map[uint16]string{0: "applied", ldap.LDAPResultInsufficientAccessRights: "rejected"}[code]+"/"+kind, func(t *testing.T) {
					protected, peer, _, server := framePair(t, 128, 4096)
					tracker := &MutationTracker{}
					protected.Conn = &mutationPhysicalConn{Conn: protected.Conn, tracker: tracker}
					bounded := profileFrames(protected, 4096, 8192, nil, tracker)
					tracker.Begin(tag, tag+1, map[string]struct{}{"1.2": {}})
					request := mutationTestRequest(tag)
					var requests atomic.Int32
					done := make(chan error, 1)
					go func() {
						defer func() { _ = peer.Close() }()
						var received []byte
						for len(received) < len(request) {
							var header [4]byte
							if _, err := io.ReadFull(peer, header[:]); err != nil {
								done <- err
								return
							}
							token := make([]byte, binary.BigEndian.Uint32(header[:]))
							if _, err := io.ReadFull(peer, token); err != nil {
								done <- err
								return
							}
							plain, confidential, err := server.Unwrap(token)
							if err != nil || !confidential {
								done <- errors.Join(err, errors.New("not confidential"))
								return
							}
							received = append(received, plain...)
						}
						if !bytes.Equal(received, request) {
							done <- errors.New("mutation request changed")
							return
						}
						requests.Add(1)
						reply := mutationTestReply(7, tag+1, int64(code))
						if kind == "unknown-control" {
							reply.AppendChild(mutationTestControls("9.9", true, nil))
						}
						if kind == "first-wrong-id" {
							reply = mutationTestReply(8, tag+1, int64(code))
						}
						if kind == "referral" {
							reply = mutationTestReply(7, tag+1, ldap.LDAPResultReferral)
							urls := ber.Encode(ber.ClassContext, ber.TypeConstructed, 3, nil, "referral")
							urls.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "ldap://foreign.test", "URL"))
							reply.Children[1].AppendChild(urls)
						}
						first := mutationTestEncode(reply)
						if kind == "first-malformed" {
							first = []byte{0x30, 3, 2, 1, 7}
						}
						if _, err := peer.Write(sealedRecord(t, server, first)); err != nil {
							done <- err
							return
						}
						var later []byte
						switch kind {
						case "duplicate":
							later = reply.Bytes()
						case "wrong-id":
							later = mutationTestReply(8, tag+1, 0).Bytes()
						case "malformed":
							later = []byte{0x30, 3, 2, 1, 7}
						case "tampered-record":
							later = mutationTestReply(7, tag+1, 0).Bytes()
						}
						if later != nil {
							record := sealedRecord(t, server, later)
							if kind == "tampered-record" {
								record[len(record)-1] ^= 1
							}
							if _, err := peer.Write(record); err != nil {
								done <- err
								return
							}
						}
						done <- nil
					}()
					if n, err := bounded.Write(request); n != len(request) || err != nil {
						t.Fatal("protected dispatch failed", n, err)
					}
					reply := make([]byte, len(mutationTestReply(7, tag+1, int64(code)).Bytes()))
					_, err := io.ReadFull(bounded, reply)
					if kind != "unknown-control" && kind != "first-wrong-id" && kind != "first-malformed" && kind != "referral" {
						if err != nil {
							t.Fatal("known reply rejected", err)
						}
						var next [1]byte
						_, err = bounded.Read(next[:])
					}
					if err == nil {
						t.Fatal("later malformed/transport error accepted")
					}
					sent, replied, gotCode, cause := tracker.Finish()
					wantReply, wantCode := true, code
					if kind == "first-wrong-id" || kind == "first-malformed" {
						wantReply, wantCode = false, 0
					}
					if kind == "referral" {
						wantCode = ldap.LDAPResultReferral
					}
					if !sent || replied != wantReply || gotCode != wantCode || cause == nil || requests.Load() != 1 {
						t.Fatal("later read/protection failure overwrote authoritative result", sent, replied, gotCode, cause)
					}
					want := ErrProxyProtocol
					switch kind {
					case "eof":
						want = io.EOF
					case "unknown-control":
						want = ErrUnsupportedResponseControl
					case "tampered-record":
						want = ErrProtection
					case "referral":
						want = ErrMutationReferral
					}
					if !errors.Is(cause, want) || !errors.Is(err, want) {
						t.Fatal("typed read/protection error lost", err, cause)
					}
					if err := <-done; err != nil {
						t.Fatal(err)
					}
				})
			}
		}
	}
}

type mutationPendingWriter struct {
	net.Conn
	tracker *MutationTracker
	started chan struct{}
	release chan struct{}
}

func (writer *mutationPendingWriter) Write(_ []byte) (int, error) {
	writer.tracker.sent.Store(true)
	close(writer.started)
	<-writer.release
	return 0, io.ErrUnexpectedEOF
}

func TestMutationFinishJoinsPendingProtectedWriteAndRetainsReply(t *testing.T) {
	for _, tag := range []ber.Tag{ldap.ApplicationAddRequest, ldap.ApplicationModifyRequest, ldap.ApplicationDelRequest} {
		for _, code := range []uint16{0, ldap.LDAPResultInsufficientAccessRights} {
			tracker := &MutationTracker{}
			tracker.Begin(tag, tag+1, nil)
			writer := &mutationPendingWriter{tracker: tracker, started: make(chan struct{}), release: make(chan struct{})}
			writeDone := make(chan error, 1)
			go func() {
				_, err := tracker.write(writer, mutationTestRequest(tag))
				writeDone <- err
			}()
			<-writer.started
			if _, err := tracker.responseShape(mutationTestReply(7, tag+1, int64(code)).Bytes()); err != nil {
				t.Fatal(err)
			}
			type finishResult struct {
				sent, replied bool
				code          uint16
				cause         error
			}
			finishDone := make(chan finishResult, 1)
			go func() {
				sent, replied, resultCode, cause := tracker.Finish()
				finishDone <- finishResult{sent, replied, resultCode, cause}
			}()
			select {
			case got := <-finishDone:
				t.Fatal("Finish returned before pending write", got)
			case <-time.After(20 * time.Millisecond):
			}
			close(writer.release)
			got := <-finishDone
			if !got.sent || !got.replied || got.code != code || !errors.Is(got.cause, io.ErrUnexpectedEOF) {
				t.Fatal("later write error overwrote known outcome", got)
			}
			if err := <-writeDone; !errors.Is(err, io.ErrUnexpectedEOF) {
				t.Fatal(err)
			}
			tracker.Begin(ldap.ApplicationDelRequest, ldap.ApplicationDelResponse, nil)
			sent, replied, code, cause := tracker.Finish()
			if sent || replied || code != 0 || cause != nil {
				t.Fatal("tracker reused stale outcome", sent, replied, code, cause)
			}
		}
	}
}

func TestMutationTrackerRejectsSecondDispatchWithoutReplay(t *testing.T) {
	for _, tag := range []ber.Tag{ldap.ApplicationAddRequest, ldap.ApplicationModifyRequest, ldap.ApplicationDelRequest} {
		tracker := &MutationTracker{}
		tracker.Begin(tag, tag+1, nil)
		physical := &mutationTestPhysicalWriter{count: -1}
		raw := &mutationPhysicalConn{Conn: physical, tracker: tracker}
		body := mutationTestRequest(tag)
		if _, err := tracker.write(raw, body); err != nil {
			t.Fatal(err)
		}
		if n, err := tracker.write(raw, body); n != 0 || !errors.Is(err, ErrProxyProtocol) {
			t.Fatal("second dispatch accepted", n, err)
		}
		if physical.writes.Load() != 1 {
			t.Fatal("physical mutation replayed", physical.writes.Load())
		}
		_, _, _, _ = tracker.Finish()
	}
}

func TestMutationTLSProtectedReplyMatrix(t *testing.T) {
	for _, tag := range []ber.Tag{ldap.ApplicationAddRequest, ldap.ApplicationModifyRequest, ldap.ApplicationDelRequest} {
		for _, kind := range []string{"wrong-id", "malformed", "duplicate", "referral", "after-applied", "after-rejected"} {
			t.Run(map[ber.Tag]string{ldap.ApplicationAddRequest: "add", ldap.ApplicationModifyRequest: "modify", ldap.ApplicationDelRequest: "delete"}[tag]+"/"+kind, func(t *testing.T) {
				var requests atomic.Int32
				request := mutationTestRequest(tag)
				peer := testldap.New(t, func(packet *ber.Packet) ([][]byte, error) {
					requests.Add(1)
					if !bytes.Equal(packet.Bytes(), request) {
						t.Error("TLS changed exact request bytes")
					}
					reply := mutationTestReply(7, tag+1, 0)
					switch kind {
					case "wrong-id":
						reply = mutationTestReply(8, tag+1, 0)
					case "malformed":
						return [][]byte{{0x30, 3, 2, 1, 7}}, nil
					case "referral":
						reply = mutationTestReply(7, tag+1, ldap.LDAPResultReferral)
						urls := ber.Encode(ber.ClassContext, ber.TypeConstructed, 3, nil, "referral")
						urls.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "ldaps://foreign.test", "URL"))
						reply.Children[1].AppendChild(urls)
					case "after-rejected":
						reply = mutationTestReply(7, tag+1, ldap.LDAPResultInsufficientAccessRights)
					}
					response := mutationTestEncode(reply)
					if kind == "duplicate" {
						response = append(response, response...)
					}
					return [][]byte{response}, nil
				})
				trust, err := NewTrustFromPEM(Policy{}, peer.CA)
				if err != nil {
					t.Fatal(err)
				}
				config, err := trust.TLSConfig("dc.example.test")
				if err != nil {
					t.Fatal(err)
				}
				var dials atomic.Int32
				dials.Add(1)
				raw, err := peer.DialContext(t.Context(), "tcp", "dc.example.test:636")
				if err != nil {
					t.Fatal(err)
				}
				tracker := &MutationTracker{}
				secure := tls.Client(&mutationPhysicalConn{Conn: raw, tracker: tracker}, config)
				t.Cleanup(func() { _ = secure.Close() })
				if handshakeErr := secure.HandshakeContext(t.Context()); handshakeErr != nil {
					t.Fatal(handshakeErr)
				}
				bounded := profileFrames(secure, 4096, 8192, nil, tracker)
				tracker.Begin(tag, tag+1, nil)
				if n, writeErr := bounded.Write(request); n != len(request) || writeErr != nil {
					t.Fatal(n, writeErr)
				}
				wantReply := kind != "wrong-id" && kind != "malformed"
				wantCode := uint16(0)
				if kind == "referral" {
					wantCode = ldap.LDAPResultReferral
				}
				if kind == "after-rejected" {
					wantCode = ldap.LDAPResultInsufficientAccessRights
				}
				body := make([]byte, len(mutationTestReply(7, tag+1, int64(wantCode)).Bytes()))
				_, err = io.ReadFull(bounded, body)
				if kind == "duplicate" || kind == "after-applied" || kind == "after-rejected" {
					if err != nil {
						t.Fatal("known initial reply rejected", err)
					}
					if kind != "duplicate" {
						peer.Close()
					}
					var next [1]byte
					_, err = bounded.Read(next[:])
				}
				if err == nil {
					t.Fatal("invalid/closed protected reply accepted")
				}
				sent, replied, code, cause := tracker.Finish()
				if !sent || replied != wantReply || code != wantCode || cause == nil || requests.Load() != 1 || dials.Load() != 1 {
					t.Fatal("TLS outcome or exact wire counts lost", sent, replied, code, cause, requests.Load(), dials.Load())
				}
				wantCause := ErrProxyProtocol
				if kind == "referral" {
					wantCause = ErrMutationReferral
				}
				if kind == "after-applied" || kind == "after-rejected" {
					wantCause = io.EOF
				}
				if !errors.Is(cause, wantCause) {
					t.Fatal("TLS typed cause lost", cause)
				}
			})
		}
	}
}

type mutationAfterPhysicalConn struct{ net.Conn }

func (connection *mutationAfterPhysicalConn) Write(body []byte) (int, error) {
	n, err := connection.Conn.Write(body)
	if err != nil {
		return n, err
	}
	return n, io.ErrUnexpectedEOF
}

func TestMutationGSSCompletePhysicalTransmissionReturnsZeroPlaintext(t *testing.T) {
	for _, tag := range []ber.Tag{ldap.ApplicationAddRequest, ldap.ApplicationModifyRequest, ldap.ApplicationDelRequest} {
		t.Run(map[ber.Tag]string{ldap.ApplicationAddRequest: "add", ldap.ApplicationModifyRequest: "modify", ldap.ApplicationDelRequest: "delete"}[tag], func(t *testing.T) {
			protected, peer, _, server := framePair(t, 4096, 4096)
			tracker := &MutationTracker{}
			protected.Conn = &mutationPhysicalConn{Conn: &mutationAfterPhysicalConn{Conn: protected.Conn}, tracker: tracker}
			tracker.Begin(tag, tag+1, nil)
			request := mutationTestRequest(tag)
			var requests atomic.Int32
			done := make(chan error, 1)
			go func() {
				var header [4]byte
				if _, err := io.ReadFull(peer, header[:]); err != nil {
					done <- err
					return
				}
				token := make([]byte, binary.BigEndian.Uint32(header[:]))
				if _, err := io.ReadFull(peer, token); err != nil {
					done <- err
					return
				}
				plain, confidential, err := server.Unwrap(token)
				if err != nil || !confidential || !bytes.Equal(plain, request) {
					done <- errors.Join(err, errors.New("complete physical request did not arrive intact and confidential"))
					return
				}
				requests.Add(1)
				done <- nil
			}()
			n, err := tracker.write(protected, request)
			if n != 0 || !errors.Is(err, io.ErrUnexpectedEOF) {
				t.Fatal("expected zero plaintext despite complete physical transmission", n, err)
			}
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			sent, replied, _, cause := tracker.Finish()
			if !sent || replied || !errors.Is(cause, io.ErrUnexpectedEOF) || requests.Load() != 1 {
				t.Fatal("complete zero-plaintext request lost unknown outcome or replayed", sent, replied, cause, requests.Load())
			}
		})
	}
}

type mutationWaitingReadConn struct {
	net.Conn
	waiting chan struct{}
	once    sync.Once
}

func (connection *mutationWaitingReadConn) Read(body []byte) (int, error) {
	connection.once.Do(func() { close(connection.waiting) })
	return connection.Conn.Read(body)
}

func TestMutationReaderWaitingBeforeBeginUsesCurrentControlNodeBudget(t *testing.T) {
	const controlsLimit = 128
	const readNodes = 8 + controlsLimit*3 + 1
	raw, peer := net.Pipe()
	t.Cleanup(func() { _ = raw.Close(); _ = peer.Close() })
	_ = raw.SetDeadline(time.Now().Add(2 * time.Second))
	_ = peer.SetDeadline(time.Now().Add(2 * time.Second))
	tracker := &MutationTracker{}
	waiting := &mutationWaitingReadConn{Conn: &mutationPhysicalConn{Conn: raw, tracker: tracker}, waiting: make(chan struct{})}
	bounded := profileFrames(waiting, 8192, readNodes, nil, tracker)
	controls := ber.Encode(ber.ClassContext, ber.TypeConstructed, 0, nil, "controls")
	requested := make(map[string]struct{}, controlsLimit)
	for index := range controlsLimit {
		oid := "1.2." + strconv.Itoa(index)
		requested[oid] = struct{}{}
		control := mutationTestControls(oid, true, []byte{0, 0xff})
		controls.AppendChild(control.Children[0])
	}
	reply := mutationTestReply(7, ldap.ApplicationDelResponse, 0)
	reply.AppendChild(controls)
	response := mutationTestEncode(reply)
	readDone := make(chan error, 1)
	go func() {
		body := make([]byte, len(response))
		_, err := io.ReadFull(bounded, body)
		if err == nil && !bytes.Equal(body, response) {
			err = errors.New("response control bytes changed")
		}
		readDone <- err
	}()
	<-waiting.waiting
	// The envelope reader is already in the underlying Read before mutation
	// authority is installed, reproducing the stale pre-read node calculation.
	tracker.Begin(ldap.ApplicationDelRequest, ldap.ApplicationDelResponse, requested)
	writeDone := make(chan error, 1)
	go func() {
		packet, err := ber.ReadPacket(peer)
		if err != nil {
			writeDone <- err
			return
		}
		if packet.Children[1].Tag != ldap.ApplicationDelRequest {
			writeDone <- errors.New("wrong mutation request")
			return
		}
		_, err = peer.Write(response)
		writeDone <- err
	}()
	if _, err := bounded.Write(mutationTestRequest(ldap.ApplicationDelRequest)); err != nil {
		t.Fatal(err)
	}
	if err := <-readDone; err != nil {
		t.Fatal("waiting reader used stale value-only node budget", err)
	}
	if err := <-writeDone; err != nil {
		t.Fatal(err)
	}
	sent, replied, code, cause := tracker.Finish()
	if !sent || !replied || code != 0 || cause != nil {
		t.Fatal(sent, replied, code, cause)
	}
	if got := tracker.responseNodes(readNodes); got != readNodes {
		t.Fatal("mutation node allowance widened subsequent read-only budget", got)
	}
}
