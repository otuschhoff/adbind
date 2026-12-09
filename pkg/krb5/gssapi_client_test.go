package krb5

import (
	"encoding/binary"
	"math"
	"testing"

	"github.com/otuschhoff/gokrb5/v9/crypto"
	krb5gssapi "github.com/otuschhoff/gokrb5/v9/gssapi"
	"github.com/otuschhoff/gokrb5/v9/iana/keyusage"
	"github.com/otuschhoff/gokrb5/v9/types"
)

func testSASLOffer(t *testing.T, key types.EncryptionKey, flags byte, sequence uint64, payload []byte, rotation int) []byte {
	t.Helper()
	etype, err := crypto.GetEtype(key.KeyType)
	if err != nil {
		t.Fatal(err)
	}
	ec := etype.GetHMACBitLength() / 8
	if ec < 0 || ec > math.MaxUint16 {
		t.Fatalf("checksum length %d does not fit in token field", ec)
		return nil
	}
	token := krb5gssapi.WrapToken{Flags: flags, EC: uint16(ec), SndSeqNum: sequence, Payload: payload}
	if setCheckSumErr := token.SetCheckSum(key, keyusage.GSSAPI_ACCEPTOR_SEAL); setCheckSumErr != nil {
		t.Fatal(setCheckSumErr)
	}
	encoded, err := token.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if rotation > 0 {
		body := encoded[16:]
		if rotation > math.MaxUint16 || rotation > len(body) {
			t.Fatalf("rotation %d is out of range for token body of %d bytes", rotation, len(body))
			return nil
		}
		rotated := append(append([]byte(nil), body[len(body)-rotation:]...), body[:len(body)-rotation]...)
		copy(body, rotated)
		binary.BigEndian.PutUint16(encoded[6:8], uint16(rotation))
	}
	return encoded
}
