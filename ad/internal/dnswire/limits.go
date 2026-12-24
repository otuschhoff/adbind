package dnswire

import (
	"fmt"
	"math"
	"time"
)

// Supported client ceiling bounds shared across DNS and topology owners.
const (
	MaxOperations     = 1024
	MaxAttempts       = 128
	MaxConcurrent     = 32
	MaxServers        = 128
	MaxAliases        = 16
	MaxRecords        = 8192
	MaxAddresses      = 4096
	MaxMessageBytes   = math.MaxUint16
	MinMessageBytes   = dnsHeaderBytes
	MaxQueryTimeout   = 30 * time.Second
	MaxAttemptTimeout = 10 * time.Second
)

// ValidateClientLimits also permits zero defaults, so an on-demand control
// owner can validate before it has discovered any configured server endpoints.
func ValidateClientLimits(operations, attempts, concurrent, servers, aliases, records, addresses, bytes int, timeout, attemptTimeout time.Duration) error {
	for _, bound := range []struct{ value, maximum int }{
		{operations, MaxOperations},
		{attempts, MaxAttempts},
		{concurrent, MaxConcurrent},
		{servers, MaxServers},
		{aliases, MaxAliases},
		{records, MaxRecords},
		{addresses, MaxAddresses},
		{bytes, MaxMessageBytes},
	} {
		if bound.value < 0 || bound.value > bound.maximum {
			return fmt.Errorf("%w: numeric limit outside supported bounds", ErrInvalidOptions)
		}
	}
	if bytes != 0 && bytes < MinMessageBytes {
		return fmt.Errorf("%w: message limit smaller than DNS header", ErrInvalidOptions)
	}
	if timeout < 0 || timeout > MaxQueryTimeout || attemptTimeout < 0 || attemptTimeout > MaxAttemptTimeout {
		return fmt.Errorf("%w: timeout outside supported bounds", ErrInvalidOptions)
	}
	return nil
}
