package sspi

import (
	"bytes"
	"testing"

	krbgss "github.com/otuschhoff/gokrb5/v8/gssapi"
	"github.com/otuschhoff/gokrb5/v8/types"
)

func TestValidateCFXToken(t *testing.T) {
	t.Parallel()

	for _, initiator := range []bool{true, false} {
		key := types.EncryptionKey{KeyType: 18, KeyValue: bytes.Repeat([]byte{42}, 32)}
		codec, err := krbgss.NewSecurityContext(key, initiator, 0, 0, false)
		if err != nil {
			t.Fatal(err)
		}
		for _, confidential := range []bool{true, false} {
			token, err := codec.Wrap([]byte("synthetic payload"), confidential)
			if err != nil {
				t.Fatal(err)
			}
			if err := ValidateCFXToken(token, !initiator); err != nil {
				t.Fatal("valid CFX envelope rejected", err)
			}
			for _, mutate := range []func([]byte){
				func(body []byte) { body[0], body[1] = 2, 1 },
				func(body []byte) { body[2] ^= 1 },
				func(body []byte) { body[2] |= 128 },
				func(body []byte) { body[3] = 0 },
			} {
				invalid := bytes.Clone(token)
				mutate(invalid)
				if err := ValidateCFXToken(invalid, !initiator); err == nil {
					t.Fatal("legacy or invalid native CFX envelope accepted")
				}
			}
		}
	}
	for _, invalid := range [][]byte{nil, make([]byte, 15), make([]byte, maxToken+1)} {
		if err := ValidateCFXToken(invalid, true); err == nil {
			t.Fatal("unbounded native envelope accepted")
		}
	}
}
