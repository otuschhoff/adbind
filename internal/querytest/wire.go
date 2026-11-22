package querytest

import (
	"math"
	"testing"
)

// WireSize32 checks a fixture length and its framing overhead before encoding.
func WireSize32(t testing.TB, size int, overhead uint32) uint32 {
	t.Helper()
	value, ok := wireSize32(size, overhead)
	if !ok {
		t.Fatalf("wire fixture length %d plus overhead %d exceeds uint32", size, overhead)
	}
	return value
}

func wireSize32(size int, overhead uint32) (uint32, bool) {
	if size < 0 {
		return 0, false
	}
	value := uint64(size)
	if value > math.MaxUint32 {
		return 0, false
	}
	length := uint32(value)
	if length > math.MaxUint32-overhead {
		return 0, false
	}
	return length + overhead, true
}
