package querytest

import (
	"math"
	"strconv"
	"testing"
)

func TestWireSize32(t *testing.T) {
	type testCase struct {
		name     string
		size     int
		overhead uint32
		want     uint32
		ok       bool
	}
	tests := []testCase{
		{name: "zero", ok: true},
		{name: "payload and overhead", size: 12, overhead: 16, want: 28, ok: true},
		{name: "exact maximum from overhead", overhead: math.MaxUint32, want: math.MaxUint32, ok: true},
		{name: "negative", size: -1},
		{name: "overflow from overhead", size: 1, overhead: math.MaxUint32},
	}
	if strconv.IntSize > 32 {
		maximum := uint64(math.MaxUint32)
		tests = append(tests,
			testCase{name: "exact maximum", size: int(maximum), want: math.MaxUint32, ok: true},
			testCase{name: "over maximum", size: int(maximum + 1)},
			testCase{name: "exact maximum with overhead", size: int(maximum - 7), overhead: 7, want: math.MaxUint32, ok: true},
			testCase{name: "overflow with overhead", size: int(maximum - 6), overhead: 7},
		)
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := wireSize32(tt.size, tt.overhead)
			if got != tt.want || ok != tt.ok {
				t.Fatalf("wireSize32(%d, %d) = %d, %t; want %d, %t", tt.size, tt.overhead, got, ok, tt.want, tt.ok)
			}
			if ok && WireSize32(t, tt.size, tt.overhead) != tt.want {
				t.Fatal("wire fixture helper returned the wrong size")
			}
		})
	}
}
