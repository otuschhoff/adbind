package ldapclient

import (
	"testing"

	"github.com/otuschhoff/adbind/pkg/windowsplatform"
)

func assertPrivateCaptureFile(t *testing.T, path string) {
	t.Helper()
	file, err := windowsplatform.OpenPrivateFile(path, false)
	if err != nil {
		t.Fatalf("capture file failed native owner/DACL/reparse validation: %v", err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
}
