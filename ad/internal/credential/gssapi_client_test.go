package credential

import (
	"bytes"
	"context"
	"encoding/binary"
	"strings"
	"testing"
	"time"

	"github.com/otuschhoff/gokrb5/v8/client"
	krbconfig "github.com/otuschhoff/gokrb5/v8/config"
	"github.com/otuschhoff/gokrb5/v8/crypto"
	krb5gssapi "github.com/otuschhoff/gokrb5/v8/gssapi"
	"github.com/otuschhoff/gokrb5/v8/iana/keyusage"
	"github.com/otuschhoff/gokrb5/v8/keytab"
	"github.com/otuschhoff/gokrb5/v8/messages"
	"github.com/otuschhoff/gokrb5/v8/spnego"
	"github.com/otuschhoff/gokrb5/v8/types"
)

func testGSSContext(t *testing.T) (*gssapiClient, types.EncryptionKey) {
	t.Helper()
	value := client.NewWithKeytab("machine$", "EXAMPLE.TEST", keytab.New(), krbconfig.New())
	t.Cleanup(value.Destroy)
	key := types.EncryptionKey{KeyType: 18, KeyValue: bytes.Repeat([]byte{42}, 32)}
	ticket := messages.Ticket{TktVNO: 5, Realm: "EXAMPLE.TEST", SName: types.PrincipalName{NameType: 2, NameString: []string{"ldap", "dc.example.test"}}, EncPart: types.EncryptedData{EType: 18, KVNO: 263, Cipher: []byte{1, 2, 3}}}
	adapter := NewGSSAPIClient(value, ticket, key, false)
	t.Cleanup(func() { _ = adapter.DeleteSecContext() })
	if _, more, err := adapter.InitSecContext("ldap/dc.example.test", nil); err != nil || !more {
		t.Fatalf("AP-REQ: %v", err)
	}
	return adapter, key
}

func testAPReply(t *testing.T, adapter *gssapiClient, key, subkey types.EncryptionKey, offset time.Duration) []byte {
	t.Helper()
	auth := adapter.auth
	auth.CTime = auth.CTime.Add(offset)
	reply, err := messages.NewAPRepFromAuthenticator(auth, key, subkey, 23)
	if err != nil {
		t.Fatal(err)
	}
	token := spnego.NewKRB5TokenAPREP(reply, false)
	encoded, err := token.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	return encoded
}

func testSASLOffer(t *testing.T, key types.EncryptionKey, flags byte, sequence uint64, payload []byte, rotation int) []byte {
	t.Helper()
	etype, err := crypto.GetEtype(key.KeyType)
	if err != nil {
		t.Fatal(err)
	}
	token := krb5gssapi.WrapToken{Flags: flags, EC: uint16(etype.GetHMACBitLength() / 8), SndSeqNum: sequence, Payload: payload}
	if err := token.SetCheckSum(key, keyusage.GSSAPI_ACCEPTOR_SEAL); err != nil {
		t.Fatal(err)
	}
	encoded, err := token.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if rotation > 0 {
		body := encoded[16:]
		rotated := append(append([]byte(nil), body[len(body)-rotation:]...), body[:len(body)-rotation]...)
		copy(body, rotated)
		binary.BigEndian.PutUint16(encoded[6:8], uint16(rotation))
	}
	return encoded
}

func TestGSSAPIMutualAuthenticationAndSASL(t *testing.T) {
	for _, acceptorSubkey := range []bool{false, true} {
		for _, rotation := range []int{0, 12} {
			t.Run(strings.Join([]string{map[bool]string{false: "initiator-key", true: "acceptor-key"}[acceptorSubkey], map[int]string{0: "plain", 12: "rotated"}[rotation]}, "/"), func(t *testing.T) {
				adapter, key := testGSSContext(t)
				subkey := types.EncryptionKey{}
				if acceptorSubkey {
					subkey = types.EncryptionKey{KeyType: 18, KeyValue: bytes.Repeat([]byte{73}, 32)}
				}
				if _, more, err := adapter.InitSecContext("ldap/dc.example.test", testAPReply(t, adapter, key, subkey, 0)); err != nil || more {
					t.Fatalf("AP-REP: %v", err)
				}
				contextKey, flags := adapter.auth.SubKey, byte(1)
				if acceptorSubkey {
					contextKey, flags = subkey, 5
				}
				response, err := adapter.NegotiateSaslAuth(testSASLOffer(t, contextKey, flags, 23, []byte{7, 0, 1, 0}, rotation), "machine")
				if err != nil {
					t.Fatal(err)
				}
				var token krb5gssapi.WrapToken
				if err := token.Unmarshal(response, false); err != nil {
					t.Fatal(err)
				}
				if ok, err := token.Verify(contextKey, keyusage.GSSAPI_INITIATOR_SEAL); err != nil || !ok {
					t.Fatal("invalid response integrity", err)
				}
				if !bytes.Equal(token.Payload, []byte{1, 0, 0, 0, 'm', 'a', 'c', 'h', 'i', 'n', 'e'}) || token.SndSeqNum != adapter.sender-1 {
					t.Fatal("invalid layer selection or sequence")
				}
				if _, err := adapter.NegotiateSaslAuth(response, ""); err == nil {
					t.Fatal("replayed negotiation accepted")
				}
			})
		}
	}
}

func TestGSSAPIRejectsUntrustedTokens(t *testing.T) {
	for _, kind := range []string{"empty", "malformed", "timestamp", "cipher", "sequence", "checksum", "layer", "sealed", "subkey", "unknown-flags", "before-mutual"} {
		t.Run(kind, func(t *testing.T) {
			adapter, key := testGSSContext(t)
			switch kind {
			case "empty", "malformed", "timestamp", "cipher":
				input := []byte{}
				if kind == "malformed" {
					input = []byte{1, 2, 3}
				}
				if kind == "timestamp" {
					input = testAPReply(t, adapter, key, types.EncryptionKey{}, time.Second)
				}
				if kind == "cipher" {
					bad := key
					bad.KeyValue = bytes.Repeat([]byte{1}, 32)
					input = testAPReply(t, adapter, bad, types.EncryptionKey{}, 0)
				}
				if _, _, err := adapter.InitSecContext("ldap/dc.example.test", input); err == nil {
					t.Fatal("untrusted AP-REP accepted")
				}
			default:
				if kind != "before-mutual" {
					if _, _, err := adapter.InitSecContext("ldap/dc.example.test", testAPReply(t, adapter, key, types.EncryptionKey{}, 0)); err != nil {
						t.Fatal(err)
					}
				}
				input := testSASLOffer(t, adapter.auth.SubKey, 1, 23, []byte{1, 0, 0, 0}, 0)
				switch kind {
				case "sequence":
					input[15]++
				case "checksum":
					input[len(input)-1] ^= 1
				case "layer":
					input = testSASLOffer(t, adapter.auth.SubKey, 1, 23, []byte{2, 0, 0, 0}, 0)
				case "sealed":
					input[2] |= 2
				case "subkey":
					input[2] |= 4
				case "unknown-flags":
					input[2] |= 8
				}
				if _, err := adapter.NegotiateSaslAuth(input, ""); err == nil {
					t.Fatal("untrusted SASL token accepted")
				}
			}
			if adapter.state != gssDeleted || len(adapter.ekey.KeyValue) != 0 {
				t.Fatal("failed context retained secrets")
			}
			if _, _, err := adapter.InitSecContext("ldap/dc.example.test", nil); err == nil {
				t.Fatal("failed context restarted")
			}
		})
	}
}

func TestGSSAPILeaseReleaseOnDeleteAndFailure(t *testing.T) {
	for _, failure := range []bool{false, true} {
		t.Run(map[bool]string{false: "delete", true: "unexpected-AP-REQ"}[failure], func(t *testing.T) {
			cache := NewMemoryClientCache()
			t.Cleanup(func() {
				ctx, cancel := context.WithTimeout(context.Background(), time.Second)
				defer cancel()
				if err := cache.Close(ctx); err != nil {
					t.Error(err)
				}
			})
			value, _ := testCredentialClient(t, "leased$", time.Now().Add(time.Hour))
			lease, _, err := cache.Acquire(context.Background(), "leased", func(context.Context) (*client.Client, error) { return value, nil })
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(lease.Release)
			ticket, key, hit := value.GetCachedTicket("ldap/dc.example.test")
			if !hit {
				t.Fatal("fixture ticket missing")
			}
			adapter := NewGSSAPIClient(value, ticket, key, false)
			adapter.lease = lease
			request, _, err := adapter.InitSecContext("ldap/dc.example.test", nil)
			if err != nil {
				t.Fatal(err)
			}
			ownedKey := adapter.ekey.KeyValue
			cache.Clear()
			if value.Credentials.UserName() == "" {
				t.Fatal("retired adapter client destroyed before deletion")
			}
			if failure {
				if _, _, err := adapter.InitSecContext("ldap/dc.example.test", request); err == nil {
					t.Fatal("unexpected AP-REQ accepted")
				}
			} else {
				_ = adapter.DeleteSecContext()
			}
			if !lease.Released() || value.Credentials.UserName() != "" {
				t.Fatal("GSSAPI context retained retired lease")
			}
			for _, value := range ownedKey {
				if value != 0 {
					t.Fatal("context key bytes not erased")
				}
			}
			if key.KeyValue[0] != 42 {
				t.Fatal("adapter erased caller-owned key")
			}
			if err := adapter.DeleteSecContext(); err != nil {
				t.Fatal("deletion not idempotent", err)
			}
		})
	}
}
