// Package flight is an unpublished compatibility bridge for the application's
// existing netutil.Flights API. New SDK packages use the private implementation
// directly. This bridge exists because Go internal visibility excludes the
// parent application module; it does not compose or import SDK feature packages.
package flight

import "github.com/otuschhoff/adbind/ad/internal/flight"

// Group preserves the zero-value Do and Snapshot contracts. It must not be
// copied after first use. New code should use a feature's owned lifecycle.
type Group = flight.Group
