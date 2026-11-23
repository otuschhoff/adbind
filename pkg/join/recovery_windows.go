package join

import (
	"errors"
	"os"
)

func lockJoinArtifact(string) (*os.File, error) {
	return nil, errors.New("host join recovery is unavailable on Windows; use dedicated Windows provisioning")
}

func syncJoinDirectory(string) error {
	return errors.New("host join directory synchronization is unavailable on Windows")
}
