// Package hostconfig plans, validates, and journals owned host configuration files.
package hostconfig

import "os"

const maxFileBytes = 1 << 20

// Change describes one bounded host file publication and its required mode.
type Change struct {
	Path      string
	Content   []byte
	Mode      os.FileMode
	Exclusive bool
}
