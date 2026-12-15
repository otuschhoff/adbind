package ldaptransport

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"

	krbgss "github.com/otuschhoff/gokrb5/v9/gssapi"
	"github.com/otuschhoff/gokrb5/v9/types"
	"github.com/otuschhoff/ldap/v3"
)

type frameCodec struct {
	ldap.GSSAPIClient
	context *krbgss.SecurityContext
	deleted atomic.Int32
}

func (c *frameCodec) Wrap(p []byte) ([]byte, error) { return c.context.Wrap(p, true) }
func (c *frameCodec) Unwrap(p []byte) ([]byte, error) {
	plain, sealed, err := c.context.Unwrap(p)
	if err == nil && !sealed {
		err = errors.New("unsealed test record")
	}
	return plain, err
}
func (c *frameCodec) SealLimits() (int, int, error) { return 128, 256, nil }
func (c *frameCodec) DeleteSecContext() error {
	c.deleted.Add(1)
	return nil
}

func framePair(t *testing.T, send, receive int) (*sealedConn, net.Conn, *frameCodec, *krbgss.SecurityContext) {
	t.Helper()
	key := types.EncryptionKey{KeyType: 18, KeyValue: bytes.Repeat([]byte{42}, 32)}
	clientContext, err := krbgss.NewSecurityContext(key, true, 0, 0, false)
	if err != nil {
		t.Fatal(err)
	}
	serverContext, err := krbgss.NewSecurityContext(key, false, 0, 0, false)
	if err != nil {
		t.Fatal(err)
	}
	raw, peer := net.Pipe()
	_ = raw.SetDeadline(time.Now().Add(2 * time.Second))
	_ = peer.SetDeadline(time.Now().Add(2 * time.Second))
	codec := &frameCodec{context: clientContext}
	conn := &sealedConn{Conn: raw, client: codec, send: send, receive: receive}
	t.Cleanup(func() { _ = conn.Close(); _ = peer.Close() })
	return conn, peer, codec, serverContext
}

func sealedRecord(t *testing.T, server *krbgss.SecurityContext, plaintext []byte) []byte {
	t.Helper()
	token, err := server.Wrap(plaintext, true)
	if err != nil {
		t.Fatal(err)
	}
	length := len(token)
	if length > maxSASLFrame {
		t.Fatal("sealed test token exceeds frame limit")
		return nil
	}
	record := make([]byte, length+4)
	binary.BigEndian.PutUint32(record, uint32(length))
	copy(record[4:], token)
	return record
}

func TestSealedRecordReceiveLimitsAndFailures(t *testing.T) {
	for _, kind := range []string{"exact", "oversized", "zero", "huge", "truncated", "tamper", "replay"} {
		t.Run(kind, func(t *testing.T) {
			conn, peer, codec, server := framePair(t, 128, 61)
			frame := sealedRecord(t, server, []byte("x"))
			switch kind {
			case "oversized":
				frame = sealedRecord(t, server, []byte("xx"))
			case "zero":
				frame = []byte{0, 0, 0, 0}
			case "huge":
				frame = []byte{255, 255, 255, 255}
			case "truncated":
				frame = frame[:5]
			case "tamper":
				frame[len(frame)-1] ^= 1
			case "replay":
				frame = append(bytes.Clone(frame), frame...)
			}
			done := make(chan struct{})
			go func() { defer close(done); defer func() { _ = peer.Close() }(); _, _ = peer.Write(frame) }()
			var decoded [1]byte
			_, err := conn.Read(decoded[:])
			if kind == "exact" || kind == "replay" {
				if err != nil || decoded[0] != 'x' {
					t.Fatal("exact receive limit rejected", err)
				}
				if kind == "replay" {
					_, err = conn.Read(decoded[:])
				} else {
					_ = conn.Close()
				}
			}
			if kind != "exact" {
				if err == nil || codec.deleted.Load() != 1 {
					t.Fatal("bad frame retained live context", err)
				}
				if kind != "truncated" && !errors.Is(err, ErrProtection) {
					t.Fatal("verification failure lost classification", err)
				}
			}
			<-done
			_ = conn.Close()
			if codec.deleted.Load() != 1 {
				t.Fatal("context was disposed more than once")
			}
		})
	}
}

func TestSealedCloseInterruptsReadAndClearsResiduals(t *testing.T) {
	conn, peer, codec, server := framePair(t, 128, 256)
	frame := sealedRecord(t, server, bytes.Repeat([]byte("x"), 128))
	done := make(chan struct{})
	go func() { _, _ = peer.Write(frame); close(done) }()
	var first [1]byte
	if _, err := conn.Read(first[:]); err != nil || len(conn.pending) != 127 {
		t.Fatal("residual record handling", err)
	}
	residual := conn.pending
	_ = conn.Close()
	if conn.pending != nil || !bytes.Equal(residual, make([]byte, len(residual))) || codec.deleted.Load() != 1 {
		t.Fatal("close retained plaintext residuals or context")
	}
	<-done
	conn, _, codec, _ = framePair(t, 128, 256)
	read := make(chan error, 1)
	go func() { _, err := conn.Read(first[:]); read <- err }()
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-read:
		if err == nil || codec.deleted.Load() != 1 {
			t.Fatal("blocked read survived close", err)
		}
	case <-time.After(time.Second):
		t.Fatal("close deadlocked behind read")
	}
}

func TestSealedWriteSplitsAtExactPeerLimit(t *testing.T) {
	conn, peer, _, server := framePair(t, 1, 256)
	done := make(chan error, 1)
	go func() {
		for range 3 {
			frame := make([]byte, 65)
			if _, err := io.ReadFull(peer, frame); err != nil {
				done <- err
				return
			}
			if binary.BigEndian.Uint32(frame[:4]) != 61 {
				done <- errors.New("incorrect exact peer record size")
				return
			}
			plain, confidential, err := server.Unwrap(frame[4:])
			if err != nil || !confidential || string(plain) != "x" {
				done <- errors.Join(err, errors.New("incorrect sealed fragment"))
				return
			}
		}
		done <- nil
	}()
	if n, err := conn.Write([]byte("xxx")); err != nil || n != 3 {
		t.Fatal("fragmented write", n, err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestSASLResponseParserAndSetupCancellation(t *testing.T) {
	valid := result(int64(3), ldap.ApplicationBindResponse, 0)
	length, header, err := elementLength(valid)
	if err != nil || length != len(valid)-header {
		t.Fatal(err)
	}
	body := valid[header:]
	if _, responseErr := saslResponse(body, 3, 0); responseErr != nil {
		t.Fatal(responseErr)
	}
	refused := result(int64(3), ldap.ApplicationBindResponse, 49)
	_, refusedHeader, err := elementLength(refused)
	if err != nil {
		t.Fatal(err)
	}
	_, err = saslResponse(refused[refusedHeader:], 3, 0)
	var refusal *SASLResultError
	if !errors.As(err, &refusal) || refusal.MessageID != 3 || refusal.ResultCode != 49 || refusal.ExpectedCode != 0 {
		t.Fatal("server refusal lost typed, bounded result evidence", err)
	}
	paddedID := append([]byte{2, 4, 0, 0, 0, 3}, body[3:]...)
	if _, err := saslResponse(paddedID, 3, 0); err != nil {
		t.Fatal("valid fixed-width BER integer rejected", err)
	}
	for _, input := range [][]byte{nil, body[:1], append(bytes.Clone(body), 0), append([]byte{2, 1, 2}, body[3:]...), append(bytes.Clone(body[:len(body)-1]), 1)} {
		if _, err := saslResponse(input, 3, 0); err == nil {
			t.Fatal("invalid SASL response accepted")
		}
	}
	for _, encoded := range [][]byte{{0x30, 0x84, 0, 0, 0, 1}, {0x30, 0x84, 0, 16, 0, 0}} {
		if _, _, err := elementLength(encoded); err != nil {
			t.Fatal("legal bounded AD fixed-width BER rejected", err)
		}
	}
	for _, encoded := range [][]byte{{0x30, 0x84, 255, 255, 255, 255}, {0x30, 0x84, 0, 16, 0, 1}, {0x30, 0x85, 0, 0, 0, 0, 1}} {
		if _, _, err := elementLength(encoded); err == nil {
			t.Fatal("unbounded BER accepted")
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	codec := &frameCodec{}
	if _, _, err := DialSealed(ctx, "ldap://dc.example.test", nil, nil, nil, SealedBind{Client: codec, SPN: "ldap/dc.example.test@EXAMPLE.TEST"}); !errors.Is(err, context.Canceled) || codec.deleted.Load() != 1 {
		t.Fatal("canceled preparation retained context", err)
	}
}

type handshakeCodec struct{ frameCodec }

func TestLDAPFrameAllocationBoundary(t *testing.T) {
	const bodyLength = maxStartTLSResponse - 6
	body := make([]byte, bodyLength)
	frame := make([]byte, 6)
	frame[0], frame[1] = 0x30, 0x84
	binary.BigEndian.PutUint32(frame[2:], bodyLength)
	frame = append(frame, body...)
	if decoded, err := readLDAPFrame(bytes.NewReader(frame), maxStartTLSResponse); err != nil || len(decoded) != len(body) {
		t.Fatal("exact shared frame limit rejected", err)
	}
	binary.BigEndian.PutUint32(frame[2:], bodyLength+1)
	if _, err := readLDAPFrame(bytes.NewReader(frame), maxStartTLSResponse); err == nil {
		t.Fatal("shared frame limit permitted one excess byte")
	}
	for _, integer := range [][]byte{nil, {128}, {0, 0, 0, 0, 1}} {
		if _, err := responseInteger(integer); err == nil {
			t.Fatal("invalid LDAP integer accepted")
		}
	}
}

func (c *handshakeCodec) InitSecContextWithOptions(string, []byte, []int) ([]byte, bool, error) {
	return []byte("synthetic-AP-REQ"), true, nil
}

func TestSealedHandshakeCancellationAndBadWireDisposeContext(t *testing.T) {
	for _, kind := range []string{"active-cancel", "negative", "oversized-length", "indefinite", "wrong-id"} {
		t.Run(kind, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
			defer cancel()
			raw, peer := net.Pipe()
			defer func() { _ = peer.Close() }()
			codec := &handshakeCodec{}
			done := make(chan struct{})
			go func() {
				defer close(done)
				defer func() { _ = peer.Close() }()
				if _, err := ber.ReadPacket(peer); err != nil {
					return
				}
				var response []byte
				switch kind {
				case "active-cancel":
					cancel()
					<-ctx.Done()
					return
				case "negative":
					response = result(int64(1), ldap.ApplicationBindResponse, 49)
				case "oversized-length":
					response = []byte{0x30, 0x84, 255, 255, 255, 255}
				case "indefinite":
					response = []byte{0x30, 0x80}
				case "wrong-id":
					response = result(int64(2), ldap.ApplicationBindResponse, 14)
				}
				_, _ = peer.Write(response)
			}()
			conn, _, err := DialSealed(ctx, "ldap://dc.example.test", nil, pipeDialer{raw}, nil, SealedBind{Client: codec, SPN: "ldap/dc.example.test@EXAMPLE.TEST"})
			if conn != nil || err == nil || codec.deleted.Load() != 1 {
				t.Fatal("invalid handshake exposed an LDAP connection or retained context", err)
			}
			if kind == "active-cancel" {
				if !errors.Is(err, context.Canceled) {
					t.Fatal("setup cancellation lost cause", err)
				}
			} else if !errors.Is(err, ErrProtection) {
				t.Fatal("protocol protection failure lost cause", err)
			}
			<-done
		})
	}
}
