package dnswire

import (
	"fmt"
	"time"
)

// ValidateClientLimits also permits zero defaults, so an on-demand control
// owner can validate before it has discovered any configured server endpoints.
func ValidateClientLimits(operations, attempts, concurrent, servers, aliases, records, addresses, bytes int, timeout, attemptTimeout time.Duration) error {
	for _, bound := range []struct{ value, maximum int }{
		{operations, 1024},
		{attempts, 128},
		{concurrent, 32},
		{servers, 128},
		{aliases, 16},
		{records, 8192},
		{addresses, 4096},
		{bytes, 65535},
	} {
		if bound.value < 0 || bound.value > bound.maximum {
			return fmt.Errorf("%w: numeric limit outside supported bounds", ErrInvalidOptions)
		}
	}
	if bytes != 0 && bytes < 12 {
		return fmt.Errorf("%w: message limit smaller than DNS header", ErrInvalidOptions)
	}
	if timeout < 0 || timeout > 30*time.Second || attemptTimeout < 0 || attemptTimeout > 10*time.Second {
		return fmt.Errorf("%w: timeout outside supported bounds", ErrInvalidOptions)
	}
	return nil
}
