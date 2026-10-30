// Package berwire is a pre-release migration bridge for the daemon's BER
// validator. SDK consumers should not import this compatibility package.
package berwire

import "github.com/otuschhoff/adbind/ad/internal/berwire"

const SnapshotLimit = berwire.SnapshotLimit

func Validate(frame []byte) error { return berwire.Validate(frame) }

func Bounded(body []byte) error { return berwire.Bounded(body) }
