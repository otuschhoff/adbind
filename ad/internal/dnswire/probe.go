package dnswire

import (
	"crypto/rand"
	"encoding/hex"
)

func RandomLabel() (string, error) {
	var bytes [12]byte
	if _, err := rand.Read(bytes[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(bytes[:]), nil
}
