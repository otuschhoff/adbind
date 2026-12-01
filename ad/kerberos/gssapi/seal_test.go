package gssapi

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"math"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/ad/internal/credential"
	"github.com/otuschhoff/gokrb5/v8/client"
	krb5gssapi "github.com/otuschhoff/gokrb5/v8/gssapi"
	"github.com/otuschhoff/gokrb5/v8/iana/keyusage"
	"github.com/otuschhoff/gokrb5/v8/types"
)

func negotiatedSeal(t *testing.T, enctype int32, acceptor bool, limit uint32) (*Initiator, *krb5gssapi.SecurityContext) {
	t.Helper()
	adapter, key := testGSSContext(t)
	// testGSSContext already constructs AP-REQ; set the test-only mode directly.
	adapter.confidential = true
	contextKey := types.EncryptionKey{KeyType: enctype, KeyValue: bytes.Repeat([]byte{73}, map[int32]int{17: 16, 18: 32}[enctype])}
	subkey := types.EncryptionKey{}
	if acceptor {
		subkey = contextKey
	} else {
		adapter.auth.SubKey = contextKey
	}
	if _, _, err := adapter.InitSecContext("ldap/dc.example.test", testAPReply(t, adapter, key, subkey, 0)); err != nil {
		t.Fatal(err)
	}
	if limit > 0xffffff {
		t.Fatalf("SASL receive limit does not fit in three bytes: %d", limit)
	}
	var payload [4]byte
	binary.BigEndian.PutUint32(payload[:], limit)
	payload[0] = 7
	flags := byte(1)
	if acceptor {
		flags |= 4
	}
	response, err := adapter.NegotiateSaslAuth(testSASLOffer(t, contextKey, flags, payload[:], 12), "")
	if err != nil {
		t.Fatal(err)
	}
	var selected krb5gssapi.WrapToken
	if decodeErr := selected.Unmarshal(response, false); decodeErr != nil {
		t.Fatal(decodeErr)
	}
	if ok, verifyErr := selected.Verify(contextKey, keyusage.GSSAPI_INITIATOR_SEAL); verifyErr != nil || !ok || !bytes.Equal(selected.Payload, []byte{4, 16, 0, 0}) {
		t.Fatal("invalid protected confidentiality selection", verifyErr)
	}
	server, err := krb5gssapi.NewSecurityContext(contextKey, false, adapter.receiver, adapter.sender, acceptor)
	if err != nil {
		t.Fatal(err)
	}
	return adapter, server
}

func TestGSSAPISealedInteroperability(t *testing.T) {
	for _, enctype := range []int32{17, 18} {
		for _, acceptor := range []bool{false, true} {
			t.Run(fmt.Sprintf("AES%d/acceptor=%t", enctype, acceptor), func(t *testing.T) {
				adapter, server := negotiatedSeal(t, enctype, acceptor, 512)
				for _, size := range []int{1, 15, 16, 17, 452} {
					message := bytes.Repeat([]byte{42}, size)
					token, err := adapter.Wrap(message)
					if err != nil || len(token) != size+sealedOverhead || bytes.Contains(token, message) && size > 16 {
						t.Fatal("confidential token size/content", err)
					}
					decoded, confidential, err := server.Unwrap(token)
					if err != nil || !confidential || !bytes.Equal(decoded, message) {
						t.Fatal("server could not unwrap", err)
					}
					reply, err := server.Wrap(message, true)
					if err != nil {
						t.Fatal(err)
					}
					body := reply[16:]
					copy(body, append(bytes.Clone(body[len(body)-12:]), body[:len(body)-12]...))
					binary.BigEndian.PutUint16(reply[6:8], 12)
					decoded, err = adapter.Unwrap(reply)
					if err != nil || !bytes.Equal(decoded, message) {
						t.Fatal("client could not unwrap rotated reply", err)
					}
				}
			})
		}
	}
}

func TestGSSAPISealRejectsAndErases(t *testing.T) {
	for _, kind := range []string{"tamper", "replay", "unsealed", "unknown-flags", "direction", "subkey", "sequence", "filler", "padding", "rotation", "oversized", "send-overflow", "receive-overflow", "deleted"} {
		t.Run(kind, func(t *testing.T) {
			adapter, server := negotiatedSeal(t, 18, true, 256)
			key := adapter.subkey.KeyValue
			token, err := server.Wrap([]byte("protected LDAP response"), kind != "unsealed")
			if err != nil {
				t.Fatal(err)
			}
			switch kind {
			case "tamper":
				token[len(token)-1] ^= 1
			case "replay":
				if _, unwrapErr := adapter.Unwrap(token); unwrapErr != nil {
					t.Fatal(unwrapErr)
				}
			case "unknown-flags":
				token[2] |= 8
			case "direction":
				token[2] &^= 1
			case "subkey":
				token[2] &^= 4
			case "sequence":
				token[15]++
			case "filler":
				token[3] = 0
			case "padding":
				binary.BigEndian.PutUint16(token[4:6], 65535)
			case "rotation":
				binary.BigEndian.PutUint16(token[6:8], 1)
			case "oversized":
				token = make([]byte, MaxSASLToken+1)
			case "send-overflow":
				adapter.sender = math.MaxUint64
				_, err = adapter.Wrap([]byte("x"))
			case "receive-overflow":
				adapter.receiver = math.MaxUint64
			case "deleted":
				_ = adapter.DeleteSecContext()
			}
			if kind != "send-overflow" {
				_, err = adapter.Unwrap(token)
			}
			if err == nil || adapter.state != gssDeleted || !bytes.Equal(key, make([]byte, len(key))) {
				t.Fatal("invalid token retained a usable context")
			}
		})
	}
}

func TestGSSAPISealNegotiationLimits(t *testing.T) {
	for _, payload := range [][]byte{{1, 16, 0, 0}, {2, 16, 0, 0}, {4, 0, 0, 0}, {4, 0, 0, 60}, {12, 16, 0, 0}} {
		adapter, key := testGSSContext(t)
		adapter.confidential = true
		if _, _, err := adapter.InitSecContext("ldap/dc.example.test", testAPReply(t, adapter, key, types.EncryptionKey{}, 0)); err != nil {
			t.Fatal(err)
		}

		if _, err := adapter.NegotiateSaslAuth(testSASLOffer(t, adapter.auth.SubKey, 1, payload, 0), ""); err == nil {
			t.Fatal("unsafe confidentiality offer accepted")
		}
	}
	adapter, _ := negotiatedSeal(t, 18, false, 0xffffff)
	send, receive, err := adapter.SealLimits()
	if err != nil || send != MaxSASLToken-sealedOverhead || receive != MaxSASLToken {
		t.Fatal("record limits were not clamped", err)
	}
	if err := adapter.RequireConfidentiality(); err == nil {
		t.Fatal("context mode changed after establishment")
	}
	if _, err := adapter.Wrap(make([]byte, send+1)); err == nil {
		t.Fatal("oversized plaintext accepted")
	}
}

func TestGSSAPISealDoesNotRetainSetupLease(t *testing.T) {
	adapter, key := testGSSContext(t)
	adapter.confidential = true
	cache, err := credential.NewMemoryClientCacheWithOptions(credential.ClientCacheOptions{})
	if err != nil {
		t.Fatal(err)
	}
	lease, _, err := cache.Acquire(context.Background(), "sealed", func(context.Context) (*client.Client, error) { return adapter.krbClient, nil })
	if err != nil {
		t.Fatal(err)
	}
	adapter.releaseClient = lease.Release
	if _, _, initErr := adapter.InitSecContext("ldap/dc.example.test", testAPReply(t, adapter, key, types.EncryptionKey{}, 0)); initErr != nil {
		t.Fatal(initErr)
	}
	contextKey := adapter.auth.SubKey
	server, err := krb5gssapi.NewSecurityContext(contextKey, false, testAcceptorSequence+1, adapter.sender+1, false)
	if err != nil {
		t.Fatal(err)
	}
	cache.Clear()
	if _, negotiateErr := adapter.NegotiateSaslAuth(testSASLOffer(t, contextKey, 1, []byte{4, 0, 1, 0}, 0), ""); negotiateErr != nil {
		t.Fatal(negotiateErr)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if closeErr := cache.Close(ctx); closeErr != nil || !lease.Released() || adapter.krbClient != nil || len(adapter.ekey.KeyValue) != 0 {
		t.Fatal("sealed connection retained operation-owned credentials", closeErr)
	}
	token, err := adapter.Wrap([]byte("still protected"))
	if err != nil {
		t.Fatal(err)
	}
	plain, sealed, err := server.Unwrap(token)
	if err != nil || !sealed || string(plain) != "still protected" {
		t.Fatal("credential shutdown invalidated retained message key", err)
	}
}
