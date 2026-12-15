package dcerpc

import (
	"bytes"
	"context"
	"slices"
	"testing"

	"github.com/otuschhoff/gokrb5/v9/gssapi"
	"github.com/otuschhoff/gokrb5/v9/iana/etypeid"
	"github.com/otuschhoff/gokrb5/v9/types"
)

func newTestSecurityPair(t *testing.T, etype int32, keyLen int, signHeader bool) (*Security, *Security) {
	t.Helper()
	key := types.EncryptionKey{
		KeyType:  etype,
		KeyValue: make([]byte, keyLen),
	}
	for i := range key.KeyValue {
		key.KeyValue[i] = byte(i + 1)
	}
	initCtx, err := gssapi.NewSecurityContext(key, true, 10, 20, true)
	if err != nil {
		t.Fatalf("NewSecurityContext(initiator): %v", err)
	}
	accCtx, err := gssapi.NewSecurityContext(key, false, 20, 10, true)
	if err != nil {
		t.Fatalf("NewSecurityContext(acceptor): %v", err)
	}
	initSec := NewSecurity()
	initSec.Level = AuthLevelPktIntegrity
	initSec.SignHeader = signHeader
	initSec.established = true
	initSec.gssCtx = initCtx

	accSec := NewSecurity()
	accSec.Level = AuthLevelPktIntegrity
	accSec.SignHeader = signHeader
	accSec.established = true
	accSec.gssCtx = accCtx
	return initSec, accSec
}

func makeTestRequestPacket(stub []byte, authLen int) *Packet {
	// Layout: 16-byte header + 8-byte request header + stub + 8-byte trailer + authLen
	headerLen := HeaderSize + 8
	total := headerLen + len(stub) + SecurityTrailerSize + authLen
	raw := make([]byte, total)
	raw[0] = 5 // RPC version
	raw[2] = byte(PacketTypeRequest)
	copy(raw[headerLen:headerLen+len(stub)], stub)
	return &Packet{
		Header: Header{
			PacketType:  PacketTypeRequest,
			PacketFlags: PacketFlagFirstFrag | PacketFlagLastFrag,
			FragLength:  uint16(total),
			AuthLength:  uint16(authLen),
		},
		raw:   raw,
		start: headerLen,
		end:   headerLen + len(stub),
	}
}

func TestSecurityIntegrityWrapUnwrap(t *testing.T) {
	for _, tc := range []struct {
		name       string
		etype      int32
		keyLen     int
		wantMicLen int
		signHeader bool
	}{
		{"aes128_sha1_header_sign", etypeid.AES128_CTS_HMAC_SHA1_96, 16, 28, true},
		{"aes256_sha1_no_header_sign", etypeid.AES256_CTS_HMAC_SHA1_96, 32, 28, false},
		{"aes256_sha384_header_sign", etypeid.AES256_CTS_HMAC_SHA384_192, 32, 40, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			initSec, accSec := newTestSecurityPair(t, tc.etype, tc.keyLen, tc.signHeader)

			probe := &Packet{Header: Header{PacketType: PacketTypeRequest, PacketFlags: PacketFlagFirstFrag}}
			if got := initSec.AuthLength(ctx, probe); got != tc.wantMicLen {
				t.Fatalf("AuthLength() = %d, want %d", got, tc.wantMicLen)
			}

			pkt := makeTestRequestPacket([]byte("hello wcce"), tc.wantMicLen)
			if err := initSec.Wrap(ctx, pkt); err != nil {
				t.Fatalf("Wrap: %v", err)
			}
			unlocked := false
			if err := accSec.Unwrap(ctx, pkt, func(context.Context) { unlocked = true }); err != nil {
				t.Fatalf("Unwrap: %v", err)
			}
			if !unlocked {
				t.Fatal("afterLock callback was not invoked")
			}

			// Tampering with stub must fail verification.
			pkt2 := makeTestRequestPacket([]byte("hello wcce"), tc.wantMicLen)
			if err := initSec.Wrap(ctx, pkt2); err != nil {
				t.Fatalf("Wrap(2): %v", err)
			}
			pkt2.StubDataBytes()[0] ^= 0xff
			if err := accSec.Unwrap(ctx, pkt2, func(context.Context) {}); err == nil {
				t.Fatal("Unwrap succeeded on tampered stub")
			}
		})
	}
}

func TestSecurityPrivacyWrapUnwrap(t *testing.T) {
	for _, tc := range []struct {
		name           string
		etype          int32
		keyLen         int
		wantTrailerLen int
		signHeader     bool
	}{
		{"aes128_sha1_header_sign", etypeid.AES128_CTS_HMAC_SHA1_96, 16, 76, true},
		{"aes256_sha1_no_header_sign", etypeid.AES256_CTS_HMAC_SHA1_96, 32, 76, false},
		{"aes128_sha256_header_sign", etypeid.AES128_CTS_HMAC_SHA256_128, 16, 80, true},
		{"aes256_sha384_header_sign", etypeid.AES256_CTS_HMAC_SHA384_192, 32, 88, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			initSec, accSec := newTestSecurityPair(t, tc.etype, tc.keyLen, tc.signHeader)
			initSec.Level = AuthLevelPktPrivacy
			accSec.Level = AuthLevelPktPrivacy

			probe := &Packet{Header: Header{PacketType: PacketTypeRequest, PacketFlags: PacketFlagFirstFrag}}
			if got := initSec.AuthLength(ctx, probe); got != tc.wantTrailerLen {
				t.Fatalf("AuthLength() = %d, want %d", got, tc.wantTrailerLen)
			}

			plaintext := []byte("ms-wcce secret request payload")
			pkt := makeTestRequestPacket(plaintext, tc.wantTrailerLen)
			if err := initSec.Wrap(ctx, pkt); err != nil {
				t.Fatalf("Wrap: %v", err)
			}
			if bytes.Equal(pkt.StubDataBytes(), plaintext) {
				t.Fatal("expected stub data to be encrypted in-place")
			}

			unlocked := false
			if err := accSec.Unwrap(ctx, pkt, func(context.Context) { unlocked = true }); err != nil {
				t.Fatalf("Unwrap: %v", err)
			}
			if !unlocked {
				t.Fatal("afterLock callback was not invoked")
			}
			if !bytes.Equal(pkt.StubDataBytes(), plaintext) {
				t.Fatalf("Unwrap stub = %q, want %q", pkt.StubDataBytes(), plaintext)
			}

			// Tampering with header (when signed) or ciphertext must fail verification.
			pkt2 := makeTestRequestPacket(plaintext, tc.wantTrailerLen)
			if err := initSec.Wrap(ctx, pkt2); err != nil {
				t.Fatalf("Wrap(2): %v", err)
			}
			if tc.signHeader {
				pkt2.HeaderBytes()[0] ^= 0xff
			} else {
				pkt2.StubDataBytes()[0] ^= 0xff
			}
			if err := accSec.Unwrap(ctx, pkt2, func(context.Context) {}); err == nil {
				t.Fatal("Unwrap succeeded on tampered packet")
			}
		})
	}
}

func TestSecurityAPReqOptionsDCEStyle(t *testing.T) {
	sec := NewSecurity()
	sec.Type = AuthTypeKerberos
	sec.Level = AuthLevelPktIntegrity
	opts := sec.apReqOptions()
	if !slices.Contains(opts.GSSAPIFlags, gssapi.ContextFlagDCEStyle) {
		t.Fatal("expected ContextFlagDCEStyle for AuthTypeKerberos")
	}

	sec.Type = AuthTypeGSSNegotiate
	opts = sec.apReqOptions()
	if slices.Contains(opts.GSSAPIFlags, gssapi.ContextFlagDCEStyle) {
		t.Fatal("did not expect ContextFlagDCEStyle for AuthTypeGSSNegotiate")
	}
}
