// Package berwire is a pre-release migration bridge for the daemon's BER
// validator. SDK consumers should not import this compatibility package.
package berwire

import "github.com/otuschhoff/adbind/ad/internal/berwire"

// SnapshotLimit bounds the bytes retained for BER validation.
const SnapshotLimit = berwire.SnapshotLimit

// Validate checks BER framing.
func Validate(frame []byte) error {
	return berwire.Validate(frame) //nolint:wrapcheck // Pass through the original validation error.
}

// Bounded checks BER framing and the snapshot size limit.
func Bounded(body []byte) error {
	return berwire.Bounded(body) //nolint:wrapcheck // Pass through the original validation error.
}
