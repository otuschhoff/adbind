package netutil

import (
	"errors"
	"os"

	"github.com/otuschhoff/adbind/pkg/windowsplatform"
)

func openRegularInput(path string) (*os.File, error) {
	return windowsplatform.OpenRegularFile(path)
}

func OpenPrivateInput(path string) (*os.File, error) {
	return windowsplatform.OpenPrivateFile(path, false)
}

func openControlledInput(path string) (*os.File, error) {
	return OpenPrivateInput(path)
}

func openTrustedInput(path string) (*os.File, error) {
	return openRegularInput(path)
}

func ValidateOwnedParents(string) error {
	return errors.New("Unix directory ownership validation is unavailable on Windows")
}
