package utf16le

import (
	"golang.org/x/text/encoding/unicode"
)

var UTF16LE = unicode.UTF16(unicode.LittleEndian, unicode.IgnoreBOM)

func Encode(s string) ([]byte, error) {
	return UTF16LE.NewEncoder().Bytes([]byte(s))
}

func Decode(b []byte) (string, error) {
	out, err := UTF16LE.NewDecoder().Bytes(b)
	return string(out), err
}
