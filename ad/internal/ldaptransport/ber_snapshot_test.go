package ldaptransport

import (
	"bytes"
	"testing"
)

func TestValidateBERSnapshotBounds(t *testing.T) {
	for _, input := range [][]byte{nil, {0x30, 0x80}, {0x30, 0x84, 0xff, 0xff, 0xff, 0xff}, make([]byte, ProxyFrameLimit+1)} {
		if err := ValidateBER(input); err == nil {
			t.Fatal("invalid BER snapshot accepted")
		}
	}
	for _, input := range [][]byte{
		{0x30, 0},
		{0x30, 0, 0x30, 0},
		{0x30, 0x84, 0, 0, 0, 0},
		append([]byte{4, 0x83, 0x0f, 0xff, 0xfb}, bytes.Repeat([]byte{0}, ProxyFrameLimit-5)...),
	} {
		if err := ValidateBER(input); err != nil {
			t.Fatalf("valid bounded BER rejected: %v", err)
		}
	}
	nested := []byte{0x30, 0}
	for length := byte(2); length <= 18; length += 2 {
		nested = append([]byte{0x30, length}, nested...)
	}
	if err := ValidateBER(nested); err == nil {
		t.Fatal("deeply nested BER accepted")
	}
}
