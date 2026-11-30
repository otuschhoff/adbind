package windowsinstall

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path/filepath"

	"golang.org/x/sys/windows"

	"github.com/otuschhoff/adbind/pkg/config"
	"github.com/otuschhoff/adbind/pkg/logging"
	"github.com/otuschhoff/adbind/pkg/windowsplatform"
)

// ManagedServiceConfig verifies the actual virtual-account token and immutable
// files before the service consumes its provisioned configuration.
func ManagedServiceConfig(appLogger *logging.Logger, name, configPath, stateDir string, generation uint64) (*config.Config, string, error) {
	sid, err := windowsplatform.ServiceSID(name)
	if err != nil {
		return nil, "", fmt.Errorf("derive managed service identity: %w", err)
	}
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, "", fmt.Errorf("read managed service process token: %w", err)
	}
	if user.User.Sid.String() != sid {
		return nil, "", errors.New("managed service must run as its own virtual service account")
	}
	paths, err := instancePaths(name)
	if err != nil {
		return nil, "", err
	}
	if configPath != paths.Config || stateDir != paths.StateDir || generation == 0 {
		return nil, "", errors.New("service arguments do not identify the managed installation")
	}
	dir, _, err := windowsplatform.OpenManagedDirectory(paths.DataDir, sid, false, false)
	if err != nil {
		return nil, "", fmt.Errorf("open managed service data directory: %w", err)
	}
	var metadata managedConfigBuffers
	defer func() {
		clear(metadata.body)
		clear(metadata.manifest)
	}()
	cfg, manifest, err := metadata.load(dir, paths, name, sid, generation)
	if err != nil {
		return nil, "", err
	}
	immutable, err := inspectImmutableInputs(appLogger, paths, sid, manifest)
	if err != nil {
		return nil, "", err
	}
	for _, path := range immutable {
		if err := verifyImmutableInputAccess(path); err != nil {
			return nil, "", err
		}
	}
	return cfg, sid, nil
}

func readManagedServiceMetadata(dir *windowsplatform.ManagedDirectory, name string) ([]byte, error) {
	file, openFileErr := dir.OpenFile(name, false, false)
	if openFileErr != nil {
		return nil, fmt.Errorf("open managed service metadata: %w", openFileErr)
	}
	data, readErr := io.ReadAll(io.LimitReader(file, (1<<20)+1))
	readCloseErr := errors.Join(readErr, file.Close())
	if readCloseErr != nil || len(data) > 1<<20 {
		clear(data)
		return nil, errors.Join(errors.New("managed metadata exceeds its read bound"), readCloseErr)
	}
	return data, nil
}

type managedConfigBuffers struct {
	logger *logging.Logger

	manifest, body []byte
}

func (buffers *managedConfigBuffers) load(dir *windowsplatform.ManagedDirectory, paths windowsplatform.Paths, name, sid string, generation uint64) (*config.Config, installation, error) {
	data, err := readManagedServiceMetadata(dir, "installation.json")
	if err != nil {
		return nil, installation{}, errors.Join(err, dir.Close())
	}
	buffers.manifest = data
	var manifest installation
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if decodeManifestErr := decoder.Decode(&manifest); decodeManifestErr != nil || decoder.Decode(new(any)) != io.EOF ||
		manifest.Owner != owner || manifest.Name != name || manifest.SID != sid || manifest.Generation != generation {
		return nil, installation{}, errors.Join(errors.New("managed service ownership or generation is invalid"), dir.Close())
	}
	if credentialsErr := validateStoredCredentials(manifest.Credentials); credentialsErr != nil {
		return nil, installation{}, errors.Join(credentialsErr, dir.Close())
	}
	body, err := readManagedServiceMetadata(dir, filepath.Base(paths.Config))
	if err != nil {
		return nil, installation{}, errors.Join(err, dir.Close())
	}
	buffers.body = body
	if digest(body) != manifest.Files[paths.Config] {
		return nil, installation{}, errors.Join(errors.New("managed configuration changed outside enable"), dir.Close())
	}
	if closeDirErr := dir.Close(); closeDirErr != nil {
		return nil, installation{}, fmt.Errorf("close managed service data directory: %w", closeDirErr)
	}
	cfg, err := config.ParseConfigPlan(buffers.logger, body)
	if err != nil {
		return nil, installation{}, fmt.Errorf("parse managed service configuration: %w", err)
	}
	if err := validateCredentialManifest(manifest.Credentials, cfg); err != nil {
		return nil, installation{}, err
	}
	if cfg.Kerberos == nil || cfg.Kerberos.Keytab != paths.Keytab {
		return nil, installation{}, errors.New("managed configuration references an unprovisioned keytab")
	}
	return cfg, manifest, nil
}

func inspectImmutableInputs(appLogger *logging.Logger, paths windowsplatform.Paths, sid string, manifest installation) ([]string, error) {
	immutable := []string{paths.DataDir, paths.InstallDir, filepath.Dir(paths.Keytab)}
	for path, expected := range manifest.Files {
		inspection := nativeInstall{logger: appLogger, plan: &Plan{Paths: paths}, next: installation{SID: sid}}
		if !inspection.allowedFile(path) || len(expected) != 64 {
			return nil, errors.New("managed service manifest references an unprovisioned input")
		}
		input, err := inspection.readManaged(path, path == filepath.Join(paths.InstallDir, "adbind.exe"))
		if err != nil {
			return nil, fmt.Errorf("encode immutable service input path: %w", err)
		}
		actual := digest(input)
		clear(input)
		if actual != expected {
			return nil, errors.New("managed service input changed outside enable")
		}
		immutable = append(immutable, path)
	}
	if manifest.Files[paths.Keytab] == "" || manifest.Files[filepath.Join(paths.InstallDir, "adbind.exe")] == "" {
		return nil, errors.New("managed service manifest omits required inputs")
	}
	return immutable, nil
}

func verifyImmutableInputAccess(path string) error {
	pointer, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return fmt.Errorf("encode protected installation path: %w", err)
	}
	for _, right := range []uint32{windows.FILE_WRITE_DATA, windows.FILE_APPEND_DATA, windows.DELETE, windows.WRITE_DAC, windows.WRITE_OWNER} {
		handle, err := windows.CreateFile(pointer, right,
			windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING,
			windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
		if err == nil {
			return errors.Join(errors.New("service identity unexpectedly has immutable-input replacement rights"), windows.CloseHandle(handle))
		}
		if !errors.Is(err, windows.ERROR_ACCESS_DENIED) {
			return errors.Join(errors.New("unable to verify actual-identity immutable-input access"), err)
		}
	}
	return nil
}
