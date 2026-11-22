package krb5

import (
	"encoding/binary"
	"testing"

	"github.com/otuschhoff/gokrb5/v8/crypto"
	krb5gssapi "github.com/otuschhoff/gokrb5/v8/gssapi"
	"github.com/otuschhoff/gokrb5/v8/iana/keyusage"
	"github.com/otuschhoff/gokrb5/v8/types"
)

func testSASLOffer(t *testing.T, key types.EncryptionKey, flags byte, sequence uint64, payload []byte, rotation int) []byte {
	t.Helper()
	etype, err := crypto.GetEtype(key.KeyType)
	if err != nil {
		t.Fatal(err)
	}
	token := krb5gssapi.WrapToken{Flags: flags, EC: uint16(etype.GetHMACBitLength() / 8), SndSeqNum: sequence, Payload: payload}
	if setCheckSumErr := token.SetCheckSum(key, keyusage.GSSAPI_ACCEPTOR_SEAL); setCheckSumErr != nil {
		t.Fatal(setCheckSumErr)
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
