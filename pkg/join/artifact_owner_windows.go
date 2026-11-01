package join

import (
	"errors"
	"os"
)

func artifactOwner(os.FileInfo) (int, int, error) {
	return 0, 0, errors.New("Linux artifact ownership is unavailable on Windows")
}

func preserveArtifactOwner(*os.File, string) error {
	return errors.New("Linux artifact ownership is unavailable on Windows")
}
