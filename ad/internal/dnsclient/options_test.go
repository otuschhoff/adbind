package dnsclient

import (
	"errors"
	"fmt"
	"net"
	"testing"
)

func TestNegativeCacheableChecksEveryCause(t *testing.T) {
	t.Parallel()

	absent := &net.DNSError{IsNotFound: true}
	temporary := &net.DNSError{IsTemporary: true, UnwrapErr: ErrNotFound}
	for _, tt := range []struct {
		name string
		err  error
		want bool
	}{
		{name: "wrapped sentinel", err: fmt.Errorf("lookup: %w", ErrNotFound), want: true},
		{name: "all absent", err: errors.Join(absent, ErrNotFound), want: true},
		{name: "mixed causes", err: fmt.Errorf("lookup: %w", errors.Join(absent, temporary))},
		{name: "sentinel does not override mixed causes", err: errors.Join(ErrNotFound, temporary)},
		{name: "outer DNS flags win", err: fmt.Errorf("lookup: %w", temporary)},
		{name: "nil"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := NegativeCacheable(tt.err); got != tt.want {
				t.Errorf("NegativeCacheable(%v) = %t, want %t", tt.err, got, tt.want)
			}
		})
	}
}
