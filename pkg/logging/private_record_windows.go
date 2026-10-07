package logging

import "github.com/otuschhoff/adbind/pkg/windowsplatform"

func prepareRecordDir(dir string) error {
	return windowsplatform.PreparePrivateDirectory(dir)
}
