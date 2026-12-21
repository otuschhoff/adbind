// Package hostconfig plans, validates, and journals owned host configuration files.
package hostconfig

import "os"

const (
	maxFileBytes        = 1 << 20
	maxReadFileBytes    = 32 * maxFileBytes
	maxJournalRecords   = 8
	maxTrustedDomains   = 64
	maxDomainLen        = 253
	maxDomainLabelLen   = 63
	journalDirMode      = os.FileMode(0o700)
	journalFileMode     = os.FileMode(0o600)
	managedFileMode     = os.FileMode(0o644)
	groupOtherWriteMask = os.FileMode(0o022)
)

// Change describes one bounded host file publication and its required mode.
type Change struct {
	Path      string
	Content   []byte
	Mode      os.FileMode
	Exclusive bool
}
