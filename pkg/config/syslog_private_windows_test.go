package config

import (
	"os"

	"github.com/otuschhoff/adbind/pkg/windowsplatform"
)

func openSyslogTestPrivate(path string) (*os.File, error) {
	return windowsplatform.OpenPrivateFile(path, true)
}
