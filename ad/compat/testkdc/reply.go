// Package testkdc bridges application test fixtures to shared private fixtures.
// It is not a production credential service.
package testkdc

import core "github.com/otuschhoff/adbind/ad/internal/testkdc"

// Reply generates the shared KDC fixture response.
var Reply = core.Reply //nolint:gochecknoglobals // Preserve assignability for fixture callers.
