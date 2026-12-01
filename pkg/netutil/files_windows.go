package netutil

import (
	"errors"
	"fmt"
	"os"

	"github.com/otuschhoff/adbind/internal/fileguard"
	"github.com/otuschhoff/adbind/pkg/windowsplatform"
)

func openRegularInput(path string) (*os.File, error) {
	file, err := windowsplatform.OpenRegularFile(path)
	if err != nil {
		return nil, fmt.Errorf("open regular input: %w", err)
	}
	return file, nil
}

// OpenPrivateInput opens a local file for reading after checking for reparse
// points and enforcing Windows owner and access-control rules. The caller
// must close the returned file.
func OpenPrivateInput(path string) (*os.File, error) {
	file, err := fileguard.OpenPrivateInput(path)
	if err != nil {
		return nil, fmt.Errorf("open private input: %w", err)
	}
	return file, nil
}

func openControlledInput(path string) (*os.File, error) {
	return OpenPrivateInput(path)
}

func openTrustedInput(path string) (*os.File, error) {
	return openRegularInput(path)
}

func openRootControlledInput(string) (*os.File, error) {
	return nil, errors.New("root-controlled Unix join metadata is unavailable on Windows")
}

func openRootPrivateInput(string) (*os.File, error) {
	return nil, errors.New("root-owned Unix private-file access is unavailable on Windows")
}

// ValidateRootControlledParents always returns an error on Windows because
// Unix root-controlled directory validation is unavailable.
func ValidateRootControlledParents(string) error {
	return errors.New("root-controlled Unix join metadata is unavailable on Windows")
}

// ValidateOwnedParents always returns an error on Windows because Unix
// directory ownership validation is unavailable.
func ValidateOwnedParents(string) error {
	return errors.New("directory ownership validation for Unix is unavailable on Windows")
}
