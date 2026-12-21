package windowsplatform

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"unicode/utf8"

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
	if !filepath.IsAbs(path) || !isDriveVolume(volume) {
		return errors.New("expected an absolute Windows local-drive path, not a UNC or device path")
	}
	if strings.ContainsAny(path[2:], ":\x00\r\n") {
		return errors.New("alternate streams or control characters are not permitted in Windows paths")
	}
	clean := filepath.Clean(path)
	root, err := windows.UTF16PtrFromString(clean[:3])
	if err != nil {
		return fmt.Errorf("encode local volume root: %w", err)
	}
	drive := windows.GetDriveType(root)
	if drive != windows.DRIVE_FIXED && drive != windows.DRIVE_RAMDISK {
		return errors.New("private Windows paths require a fixed local drive or RAM disk")
	}
	parts := strings.Split(clean[3:], string(filepath.Separator))
	for _, part := range parts {
		if part != "" && (strings.TrimRight(part, ". ") != part || deviceName(part)) {
			return errors.New("ambiguous or reserved device names are not permitted in Windows paths")
		}
	}
	return rejectReparseComponents(clean[:3], parts)
}

func rejectReparseComponents(current string, parts []string) error {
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
			return errors.New("reparse points are not permitted in Windows paths")
		}
	}
	return nil
}

func isDriveVolume(volume string) bool {
	if len(volume) != 2 || volume[1] != ':' {
		return false
	}
	letter := volume[0]
	return letter >= 'A' && letter <= 'Z' || letter >= 'a' && letter <= 'z'
}

func deviceName(part string) bool {
	base, _, _ := strings.Cut(part, ".")
	name := strings.ToUpper(base)
	switch name {
	case "CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$":
		return true
	}
	for _, prefix := range [...]string{"COM", "LPT"} {
		if suffix, ok := strings.CutPrefix(name, prefix); ok {
			r, size := utf8.DecodeRuneInString(suffix)
			if size > 0 && size == len(suffix) && strings.ContainsRune("123456789\u00b9\u00b2\u00b3", r) {
				return true
			}
		}
	}
	return false
}
