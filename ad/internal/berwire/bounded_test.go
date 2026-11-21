package berwire

import (
	"bytes"
	"errors"
	"io"
	"testing"
)

func TestSnapshotAndBodyBounds(t *testing.T) {
	if Validate(nil) == nil || Bounded(nil) != nil {
		t.Fatal("snapshot/body empty-input distinction changed")
	}
	limit := append([]byte{4, 0x84, 0, 0x0f, 0xff, 0xfa}, make([]byte, SnapshotLimit-6)...)
	if len(limit) != SnapshotLimit || Validate(limit) != nil || Validate(append(limit, 0)) == nil {
		t.Fatal("snapshot size threshold changed")
	}
	for _, wire := range [][]byte{
		{4}, {0x1f, 0}, {0x30, 0x80}, {4, 0x85, 0, 0, 0, 0, 0}, {4, 0x82, 0},
	} {
		if err := Validate(wire); err == nil {
			t.Fatalf("malformed BER accepted: %x", wire)
		}
	}
	if err := Validate([]byte{4, 2, 1}); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("truncation identity lost: %v", err)
	}
	if err := Validate([]byte{4, 0x84, 0, 0, 0, 1, 0}); err != nil {
		t.Fatalf("legal long-form length rejected: %v", err)
	}
	if Validate(bytes.Repeat([]byte{4, 0}, 8192)) != nil || Validate(bytes.Repeat([]byte{4, 0}, 8193)) == nil {
		t.Fatal("node threshold changed")
	}
	nested := []byte{4, 0}
	for depth, length := 1, byte(2); depth <= 8; depth, length = depth+1, length+2 {
		nested = append([]byte{0x30, length}, nested...)
		err := Validate(nested)
		if (err != nil) != (depth == 8) {
			t.Fatalf("nesting threshold changed at %d: %v", depth, err)
		}
	}
}

func TestBoundedLengthAndNodePrecedence(t *testing.T) {
	t.Parallel()
	body := []byte{4, 0x84, 0xff, 0xff, 0xff, 0xff}
	if err := BoundedWithLimit(body, 1); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("maximum declared length: got %v, want unexpected EOF", err)
	}
	if err := BoundedWithLimit(body, 0); err == nil || err.Error() != "upstream LDAP BER node limit exceeded" {
		t.Fatalf("exhausted node budget: got %v, want node limit error", err)
	}
}

func FuzzValidate(f *testing.F) {
	f.Add([]byte{0x30, 2, 4, 0})
	f.Add([]byte{4, 0x84, 255, 255, 255, 255})
	f.Fuzz(func(t *testing.T, input []byte) {
		if len(input) > SnapshotLimit {
			return
		}
		spare := make([]byte, len(input), len(input)+16)
		copy(spare, input)
		original, cloned := Validate(input), Validate(spare)
		if (original == nil) != (cloned == nil) || original != nil && original.Error() != cloned.Error() {
			t.Fatal("validation depends on backing capacity")
		}
	})
}
