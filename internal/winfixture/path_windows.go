// Package winfixture validates subprocess inputs for Windows test fixtures.
package winfixture

import (
	"debug/buildinfo"
	"debug/pe"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/otuschhoff/adbind/pkg/windowsplatform"
)

// LocalPath requires an unambiguous absolute local path before passing it as a CLI value.
func LocalPath(path string) error {
	if filepath.Clean(path) != filepath.FromSlash(path) || strings.ContainsAny(path, "\"<>|*?\t") {
		return fmt.Errorf("invalid fixture path %q", path)
	}
	if err := windowsplatform.ValidateLocalPath(path); err != nil {
		return fmt.Errorf("validate fixture path %q: %w", path, err)
	}
	return nil
}

// Executable checks the identity of an explicitly operator-approved build.
// The operator must trust the executable and its location through launch.
// Build metadata distinguishes the commands; it does not authenticate the artifact.
func Executable(path, command string) (resultErr error) {
	if err := LocalPath(path); err != nil {
		return err
	}
	if !strings.EqualFold(filepath.Ext(path), ".exe") {
		return fmt.Errorf("expected a Windows executable: %q", path)
	}
	parent, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return fmt.Errorf("open qualification executable directory: %w", err)
	}
	defer func() { resultErr = errors.Join(resultErr, parent.Close()) }()
	file, err := parent.Open(filepath.Base(path))
	if err != nil {
		return fmt.Errorf("open qualification executable: %w", err)
	}
	defer func() { resultErr = errors.Join(resultErr, file.Close()) }()
	stat, err := file.Stat()
	if err != nil {
		return fmt.Errorf("stat qualification executable: %w", err)
	}
	if !stat.Mode().IsRegular() {
		return fmt.Errorf("expected a regular executable file: %q", path)
	}
	return checkProcessImage(file, path, command)
}

func checkProcessImage(file *os.File, path, command string) error {
	image, err := pe.NewFile(file)
	if err != nil {
		return fmt.Errorf("read qualification PE image: %w", err)
	}
	if image.OptionalHeader == nil || image.Characteristics&pe.IMAGE_FILE_EXECUTABLE_IMAGE == 0 ||
		image.Characteristics&pe.IMAGE_FILE_DLL != 0 {
		return fmt.Errorf("expected a Windows process image: %q", path)
	}
	info, err := buildinfo.Read(file)
	if err != nil {
		return fmt.Errorf("read qualification executable build information: %w", err)
	}
	if info.Path == "github.com/otuschhoff/adbind/cmd/"+command {
		for _, setting := range info.Settings {
			if setting.Key == "GOOS" && setting.Value == "windows" {
				return nil
			}
		}
	}
	return fmt.Errorf("expected the Windows %s build at %q", command, path)
}
