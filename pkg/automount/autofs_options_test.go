package automount

import (
	"errors"
	"testing"
)

func TestAutofsPseudoOptionsAreNeverForwardedAsFilesystemOptions(t *testing.T) {
	for _, name := range []string{"strict", "browse", "nobrowse", "ghost", "nobind", "symlink", "strictexpire", "timeout=30", "use-weight-only", "use-random-multimount"} {
		if _, err := ParseMaster("CN=fixture", "auto.data "+name); !errors.Is(err, ErrUnsupported) {
			t.Fatal("master pseudo-option forwarded", name, err)
		}
		if _, err := ParseMount("CN=fixture", "-"+name+" host:/a"); !errors.Is(err, ErrUnsupported) {
			t.Fatal("entry pseudo-option forwarded", name, err)
		}
	}
	for _, name := range []string{"-r", "-w", "-t", "-t=30"} {
		if _, err := ParseMaster("CN=fixture", "auto.data "+name); !errors.Is(err, ErrUnsupported) {
			t.Fatal("short autofs master option forwarded", name, err)
		}
	}
	if _, err := ParseMaster("CN=fixture", "auto.data --timeout"); !errors.Is(err, ErrSyntax) {
		t.Fatal("incomplete supported timeout miscategorized", err)
	}
}
