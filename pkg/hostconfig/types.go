package hostconfig

import "os"

const maxFileBytes = 1 << 20

type Change struct {
	Path      string
	Content   []byte
	Mode      os.FileMode
	Exclusive bool
}
