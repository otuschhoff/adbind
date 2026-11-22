package logging

import (
	"fmt"

	"github.com/otuschhoff/adbind/pkg/windowsplatform"
)

func prepareRecordDir(dir string) error {
	if err := windowsplatform.PreparePrivateDirectory(dir); err != nil {
		return fmt.Errorf("prepare private recording directory: %w", err)
	}
	return nil
}
