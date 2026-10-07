package ldapcert

import (
	"os"

	"github.com/otuschhoff/adbind/pkg/windowsplatform"
)

func privateDirectory(path string) error {
	return windowsplatform.PreparePrivateDirectory(path)
}

func privateFile(path string, create bool) (*os.File, error) {
	return windowsplatform.OpenPrivateFile(path, create)
}
