package netutil

import (
	"os"

	"github.com/otuschhoff/adbind/pkg/windowsplatform"
)

func openRegularInput(path string) (*os.File, error) {
	return windowsplatform.OpenRegularFile(path)
}

func OpenPrivateInput(path string) (*os.File, error) {
	return windowsplatform.OpenPrivateFile(path, false)
}
