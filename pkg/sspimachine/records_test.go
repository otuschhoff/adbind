package sspimachine

import (
	"bytes"
	"testing"
)

func TestSSPINativeCFXRefusesLegacyTokensAndWrongDirections(t *testing.T) {
	for _, initiator := range []bool{true, false} {
		_, source := fakeMachine(t)
		codec := source.session.peer
		if initiator {
			codec = source.session.codec
		}
		for _, confidential := range []bool{true, false} {
			token, err := codec.Wrap([]byte("synthetic payload"), confidential)
			if err != nil {
				t.Fatal(err)
			}
			if err := validateCFXToken(token, !initiator); err != nil {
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
				if err := validateCFXToken(invalid, !initiator); err == nil {
					t.Fatal("legacy or invalid native CFX envelope accepted")
				}
			}
		}
	}
	for _, invalid := range [][]byte{nil, make([]byte, 15), make([]byte, maxToken+1)} {
		if err := validateCFXToken(invalid, true); err == nil {
			t.Fatal("unbounded native envelope accepted")
		}
	}
}
