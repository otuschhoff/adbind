package windowsplatform

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"
)

// DefaultPaths resolves adbind's managed paths beneath Windows known folders.
func DefaultPaths() (Paths, error) {
	data, err := windows.KnownFolderPath(windows.FOLDERID_ProgramData, 0)
	if err != nil {
		return Paths{}, fmt.Errorf("resolve ProgramData known folder: %w", err)
	}
	programs, err := windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, 0)
	if err != nil {
		return Paths{}, fmt.Errorf("resolve ProgramFiles known folder: %w", err)
	}
	if err := ValidateLocalPath(data); err != nil {
		return Paths{}, err
	}
	if err := ValidateLocalPath(programs); err != nil {
		return Paths{}, err
	}
	root := filepath.Join(data, "adbind")
	return Paths{
		InstallDir: filepath.Join(programs, "adbind"), DataDir: root,
		Config: filepath.Join(root, "config.yaml"), StateDir: filepath.Join(root, "state"),
		Keytab: filepath.Join(root, "secrets", "adbind.keytab"), LogFile: filepath.Join(root, "logs", "adbind.jsonl"),
	}, nil
}

// ValidateLocalPath accepts only canonical non-reparse paths on a local fixed drive.
func ValidateLocalPath(path string) error {
	volume := filepath.VolumeName(path)
	if !filepath.IsAbs(path) || len(volume) != 2 || volume[1] != ':' ||
		!((volume[0] >= 'A' && volume[0] <= 'Z') || (volume[0] >= 'a' && volume[0] <= 'z')) {
		return errors.New("Windows paths must be absolute local-drive paths, not UNC or device paths")
	}
	if strings.ContainsAny(path[2:], ":\x00\r\n") {
		return errors.New("Windows paths cannot contain alternate streams or control characters")
	}
	clean := filepath.Clean(path)
	root, err := windows.UTF16PtrFromString(clean[:3])
	if err != nil {
		return fmt.Errorf("encode local volume root: %w", err)
	}
	drive := windows.GetDriveType(root)
	if drive != windows.DRIVE_FIXED && drive != windows.DRIVE_RAMDISK {
		return errors.New("Windows private paths require a fixed local drive or RAM disk")
	}
	parts := strings.Split(clean[3:], string(filepath.Separator))
	for _, part := range parts {
		if part == "" {
			continue
		}
		if strings.TrimRight(part, ". ") != part || deviceName(part) {
			return errors.New("Windows paths cannot contain ambiguous or reserved device names")
		}
	}
	current := clean[:3]
	for _, part := range parts {
		current = filepath.Join(current, part)
		pointer, err := windows.UTF16PtrFromString(current)
		if err != nil {
			return fmt.Errorf("encode local path component: %w", err)
		}
		attributes, err := windows.GetFileAttributes(pointer)
		if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || errors.Is(err, windows.ERROR_PATH_NOT_FOUND) {
			break
		}
		if err != nil {
			return fmt.Errorf("query local path component attributes: %w", err)
		}
		if attributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
			return errors.New("Windows paths cannot traverse reparse points")
		}
	}
	return nil
}

func deviceName(part string) bool {
	name := strings.ToUpper(strings.SplitN(part, ".", 2)[0])
	switch name {
	case "CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$":
		return true
	}
	for _, prefix := range []string{"COM", "LPT"} {
		if strings.HasPrefix(name, prefix) {
			number := []rune(strings.TrimPrefix(name, prefix))
			if len(number) == 1 && strings.ContainsRune("123456789\u00b9\u00b2\u00b3", number[0]) {
				return true
			}
		}
	}
	return false
}
