package dnswire

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
)

// RandomLabel produces a fresh hexadecimal label for a recursion probe.
func RandomLabel() (string, error) {
	var bytes [12]byte
	if _, err := rand.Read(bytes[:]); err != nil {
		return "", fmt.Errorf("generate dns probe label: %w", err)
	}
	return hex.EncodeToString(bytes[:]), nil
}
