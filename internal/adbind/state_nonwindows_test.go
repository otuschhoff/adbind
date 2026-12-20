//go:build !windows

package adbind

import (
	"math"
	"strconv"
	"testing"
)

func TestSameLinuxUID(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name      string
		owner     uint32
		effective int
		want      bool
	}
	cases := []testCase{
		{name: "root", owner: 0, effective: 0, want: true},
		{name: "matching owner", owner: 1000, effective: 1000, want: true},
		{name: "different owner", owner: 1000, effective: 1001},
		{name: "negative does not wrap", owner: math.MaxUint32, effective: -1},
	}
	if strconv.IntSize == 64 {
		aboveMax := int(1)
		aboveMax <<= 32
		cases = append(cases,
			testCase{name: "maximum matches", owner: math.MaxUint32, effective: aboveMax - 1, want: true},
			testCase{name: "above maximum does not wrap", owner: 0, effective: aboveMax},
		)
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := sameLinuxUID(tc.owner, tc.effective); got != tc.want {
				t.Errorf("sameLinuxUID(%d, %d) = %t, want %t", tc.owner, tc.effective, got, tc.want)
			}
		})
	}
}
