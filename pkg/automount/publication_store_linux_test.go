//go:build linux

package automount

import (
	"errors"
	"strings"
	"testing"
)

func TestStrictJSONMemberTracking(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		body string
		want error
	}{
		{name: "keys are scoped to each object", body: `{"name":[{"id":1},{"id":2}],"id":3}`},
		{name: "duplicate after a composite value", body: `{"name":{"id":1},"name":2}`, want: ErrRecoveryRequired},
		{name: "duplicate within an array element", body: `{"name":[{"id":1,"id":2}]}`, want: ErrRecoveryRequired},
		{name: "trailing value", body: `{} {}`, want: ErrRecoveryRequired},
		{name: "nesting limit", body: strings.Repeat("[", 65) + "0" + strings.Repeat("]", 65), want: ErrLimit},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var state any
			if err := strictJSON([]byte(tt.body), &state); !errors.Is(err, tt.want) {
				t.Fatalf("strictJSON() error = %v, want %v", err, tt.want)
			}
		})
	}
}
