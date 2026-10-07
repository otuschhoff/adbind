package config

import (
	"github.com/otuschhoff/adbind/pkg/windowsplatform"
	"os"
)

func openSyslogTestPrivate(path string) (*os.File, error) {
	return windowsplatform.OpenPrivateFile(path, true)
}
