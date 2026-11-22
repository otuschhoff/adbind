package ldapcert

import (
	"fmt"
	"os"

	"github.com/otuschhoff/adbind/pkg/windowsplatform"
)

func privateDirectory(path string) error {
	if err := windowsplatform.PreparePrivateDirectory(path); err != nil {
		return fmt.Errorf("prepare certificate state directory: %w", err)
	}
	return nil
}

func privateFile(path string, create bool) (*os.File, error) {
	file, err := windowsplatform.OpenPrivateFile(path, create)
	if err != nil {
		return nil, fmt.Errorf("open certificate private file: %w", err)
	}
	return file, nil
}
