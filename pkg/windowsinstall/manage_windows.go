package windowsinstall

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"

	"github.com/otuschhoff/adbind/pkg/config"
	"github.com/otuschhoff/adbind/pkg/keytabutil"
	"github.com/otuschhoff/adbind/pkg/logging"
	"github.com/otuschhoff/adbind/pkg/windowsplatform"
	"github.com/otuschhoff/adbind/pkg/windowsservice"
	"github.com/otuschhoff/gokrb5/v9/keytab"
)

type ownedService struct {
	service *mgr.Service
	base    ServiceView
}

// Inspect returns a bounded snapshot of the owned Windows service.
func Inspect(ctx context.Context, appLogger *logging.Logger, opts ManageOptions) (ServiceView, error) {
	return manageNative(ctx, appLogger, opts, "")
}

// Disable stops and disables the owned Windows service.
func Disable(ctx context.Context, appLogger *logging.Logger, opts ManageOptions) (ServiceView, error) {
	return manageNative(ctx, appLogger, opts, "disable")
}

// Restart restarts the owned Windows service and verifies its resulting state.
func Restart(ctx context.Context, appLogger *logging.Logger, opts ManageOptions) (ServiceView, error) {
	return manageNative(ctx, appLogger, opts, "restart")
}

const (
	maxManifestBytes = 64 << 10
	minManifestFiles = 3
	maxManifestFiles = 12
	sha256HexLen     = 64
)

func manageNative(ctx context.Context, appLogger *logging.Logger, opts ManageOptions, operation string) (_ ServiceView, err error) {
	if ctx == nil {
		return ServiceView{}, errors.New("service management requires a context")
	}
	opts, err = normalizeManage(opts)
	if err != nil {
		return ServiceView{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, opts.Timeout)
	defer cancel()
	if contextErr := ctx.Err(); contextErr != nil {
		return ServiceView{}, fmt.Errorf("start Windows service management: %w", contextErr)
	}
	mutating := operation != ""
	if mutating {
		if !windows.GetCurrentProcessToken().IsElevated() {
			return ServiceView{}, errors.New("service " + operation + " requires elevation")
		}
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		release, lockErr := installationLock(ctx, opts.Name)
		if lockErr != nil {
			return ServiceView{}, lockErr
		}
		defer func() { err = errors.Join(err, release()) }()
	}
	service, err := openOwnedService(ctx, appLogger, opts.Name, mutating)
	if err != nil {
		return ServiceView{}, err
	}
	if service.service == nil {
		if mutating {
			return ServiceView{}, errors.New("owned service is not installed")
		}
		return service.base, nil
	}
	defer func() { err = errors.Join(err, service.service.Close()) }()
	if !mutating {
		return inspectService(ctx, opts, service)
	}
	if operation == "restart" && service.base.Startup == "disabled" {
		return ServiceView{}, errors.New("service is disabled; enable it explicitly before restart")
	}
	return mutateService(ctx, opts, operation, service)
}

func openOwnedService(ctx context.Context, appLogger *logging.Logger, name string, mutating bool) (_ *ownedService, err error) {
	paths, err := instancePaths(name)
	if err != nil {
		return nil, err
	}
	access := uint32(windows.SERVICE_QUERY_CONFIG | windows.SERVICE_QUERY_STATUS)
	if mutating {
		access |= windows.SERVICE_STOP | windows.SERVICE_START | windows.SERVICE_CHANGE_CONFIG
	}
	service, err := openServiceAccess(name, access)
	if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		return absentOwnedService(name, paths)
	}
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, service.Close())
		}
	}()
	sid, err := windowsplatform.ServiceSID(name)
	if err != nil {
		return nil, fmt.Errorf("resolve installed service SID: %w", err)
	}
	reader := nativeInstall{logger: appLogger, plan: &Plan{Name: name, Paths: paths}, next: installation{SID: sid}}
	manifest, err := readOwnedManifest(&reader)
	if err != nil {
		return nil, err
	}
	view, err := inspectOwnedServiceConfig(service, name, sid, paths, manifest)
	if err != nil {
		return nil, err
	}
	if err = inspectOwnedServiceInputs(ctx, appLogger, &reader, manifest, &view); err != nil {
		return nil, err
	}
	if err = inspectOwnedServiceDirectories(paths, sid, &view); err != nil {
		return nil, err
	}
	view.Recovery, err = inspectOwnedServiceRecovery(service)
	if err != nil {
		return nil, err
	}
	slices.SortFunc(view.ACLs, func(a, b ACLCheck) int { return strings.Compare(a.Path, b.Path) })
	return &ownedService{service: service, base: view}, nil
}

func absentOwnedService(name string, paths windowsplatform.Paths) (*ownedService, error) {
	for _, root := range []string{paths.DataDir, paths.InstallDir} {
		if _, err := os.Lstat(root); !errors.Is(err, os.ErrNotExist) {
			return nil, errors.Join(errors.New("service missing but installation roots remain; inspect the incomplete installation"), err)
		}
	}
	return &ownedService{base: ServiceView{SchemaVersion: installSchemaVersion, Name: name, SCMState: "not-installed", Readiness: "unavailable"}}, nil
}

func readOwnedManifest(reader *nativeInstall) (installation, error) {
	name, paths, sid := reader.plan.Name, reader.plan.Paths, reader.next.SID
	body, err := reader.readManaged(filepath.Join(paths.DataDir, "installation.json"), false)
	if err != nil {
		return installation{}, fmt.Errorf("inspect managed ownership: %w", err)
	}
	defer clear(body)
	if len(body) > maxManifestBytes {
		return installation{}, errors.New("managed ownership manifest exceeds its size bound")
	}
	var manifest installation
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	if decodeManifestErr := decoder.Decode(&manifest); decodeManifestErr != nil || decoder.Decode(new(any)) != io.EOF ||
		manifest.Owner != owner || manifest.Name != name || manifest.SID != sid || manifest.Generation == 0 ||
		len(manifest.Files) < minManifestFiles || len(manifest.Files) > maxManifestFiles {
		return installation{}, errors.New("invalid or unrelated managed installation ownership")
	}
	reader.next.Generation = manifest.Generation
	if storedCredentialsErr := validateStoredCredentials(manifest.Credentials); storedCredentialsErr != nil {
		return installation{}, storedCredentialsErr
	}
	if manifest.Command != reader.command(false) {
		return installation{}, errors.New("managed command does not match the owned paths and generation")
	}
	return manifest, nil
}

func inspectOwnedServiceConfig(service *mgr.Service, name, sid string, paths windowsplatform.Paths, manifest installation) (ServiceView, error) {
	sc, err := service.Config()
	if err != nil {
		return ServiceView{}, fmt.Errorf("read owned service configuration: %w", err)
	}
	if sc.Description != owner || sc.BinaryPathName != manifest.Command ||
		!strings.EqualFold(sc.ServiceStartName, `NT SERVICE\`+name) ||
		sc.ServiceType != windows.SERVICE_WIN32_OWN_PROCESS || sc.SidType != windows.SERVICE_SID_TYPE_UNRESTRICTED {
		return ServiceView{}, errors.New("refusing an unrelated or modified service configuration")
	}
	view := ServiceView{
		SchemaVersion: installSchemaVersion, Name: name, Installed: true, Readiness: "unavailable",
		Executable: filepath.Join(paths.InstallDir, "adbind.exe"), Account: sc.ServiceStartName,
		ServiceSID: sid, Generation: manifest.Generation, Paths: &paths, DelayedStart: sc.DelayedAutoStart,
	}
	view.ACLs = append(view.ACLs, ACLCheck{
		Path:   filepath.Join(paths.DataDir, "installation.json"),
		Policy: "immutable-service-read", Verified: true,
	})
	switch sc.StartType {
	case mgr.StartAutomatic:
		view.Startup = "automatic"
	case mgr.StartManual:
		view.Startup = "manual"
	case mgr.StartDisabled:
		view.Startup = "disabled"
	default:
		return ServiceView{}, errors.New("owned service has an unexpected startup policy")
	}
	return view, nil
}

type ownedServiceInputs struct {
	config, keytab []byte
}

func (inputs *ownedServiceInputs) clear() {
	clear(inputs.config)
	clear(inputs.keytab)
}

func readOwnedServiceInputs(ctx context.Context, reader *nativeInstall, manifest installation, view *ServiceView, inputs *ownedServiceInputs) error {
	paths := reader.plan.Paths
	for path, expected := range manifest.Files {
		if contextErr := ctx.Err(); contextErr != nil {
			return fmt.Errorf("verify installed service file digests: %w", contextErr)
		}
		if !reader.allowedFile(path) || len(expected) != sha256HexLen {
			return errors.New("ownership manifest contains an unmanaged input")
		}
		data, readManagedErr := reader.readManaged(path, path == view.Executable)
		if readManagedErr != nil {
			return fmt.Errorf("inspect managed input %s: %w", path, readManagedErr)
		}
		actual := digest(data)
		switch path {
		case paths.Config:
			inputs.config = bytes.Clone(data)
		case paths.Keytab:
			inputs.keytab = bytes.Clone(data)
		}
		clear(data)
		if actual != expected {
			return errors.New("managed input changed outside enable: " + path)
		}
		view.ACLs = append(view.ACLs, ACLCheck{Path: path, Policy: "immutable-service-read", Verified: true})
	}
	if len(inputs.config) == 0 || len(inputs.keytab) == 0 || manifest.Files[view.Executable] == "" {
		return errors.New("managed manifest omits required configuration, executable or keytab")
	}
	return nil
}

func inspectOwnedServiceInputs(ctx context.Context, appLogger *logging.Logger, reader *nativeInstall, manifest installation, view *ServiceView) error {
	var inputs ownedServiceInputs
	defer inputs.clear()
	if err := readOwnedServiceInputs(ctx, reader, manifest, view, &inputs); err != nil {
		return err
	}
	paths := reader.plan.Paths
	cfg, err := config.ParseConfigPlan(appLogger, inputs.config)
	if err != nil {
		return fmt.Errorf("parse installed service configuration: %w", err)
	}
	if credentialManifestErr := validateCredentialManifest(manifest.Credentials, cfg); credentialManifestErr != nil {
		return credentialManifestErr
	}
	if cfg.Kerberos == nil || cfg.Kerberos.Keytab != paths.Keytab || cfg.Kerberos.Principal == "" {
		return errors.New("managed configuration does not identify the owned keytab and principal")
	}
	return inspectOwnedServiceKeytab(cfg, inputs.keytab, paths, view)
}

func inspectOwnedServiceKeytab(cfg *config.Config, keytabBody []byte, paths windowsplatform.Paths, view *ServiceView) error {
	kt := keytab.New()
	defer func() {
		for i := range kt.Entries {
			clear(kt.Entries[i].Key.KeyValue)
		}
	}()
	if unmarshalKeytabErr := kt.Unmarshal(keytabBody); unmarshalKeytabErr != nil {
		return errors.New("managed keytab is corrupt or unsupported")
	}
	shortName, err := os.Hostname()
	if err != nil {
		return fmt.Errorf("read managed service host name: %w", err)
	}
	cfg, selection, err := cfg.ResolveWindowsPrincipal(shortName, keytabutil.Metadata(kt))
	if err != nil {
		return fmt.Errorf("resolve managed service principal: %w", err)
	}
	settings, err := cfg.EffectiveWindowsSettings()
	if err != nil {
		return fmt.Errorf("resolve managed service Windows settings: %w", err)
	}
	if settings.Logging.FilePath != paths.LogFile {
		return errors.New("managed log family differs from the owned log path")
	}
	view.Settings, view.Keytab = &settings, &KeytabSummary{State: "valid-aes", Identity: selection}
	view.Configuration = nonSecretConfig(cfg)
	if settings.Logging.EventLogEnabled {
		info, inspectEventLogErr := logging.InspectEventLogSource(view.Name)
		if inspectEventLogErr != nil {
			return fmt.Errorf("inspect configured Event Log source: %w", inspectEventLogErr)
		}
		if !strings.EqualFold(info.MessageFile, view.Executable) {
			return errors.New("configured Event Log provider points outside the owned executable")
		}
		view.EventLog = &info
	}
	return nil
}

func inspectOwnedServiceDirectories(paths windowsplatform.Paths, sid string, view *ServiceView) error {
	for _, item := range []struct {
		path     string
		writable bool
	}{
		{paths.InstallDir, false},
		{paths.DataDir, false},
		{filepath.Dir(paths.Keytab), false},
		{paths.StateDir, true},
		{filepath.Dir(paths.LogFile), true},
	} {
		dir, _, openDirectoryErr := windowsplatform.OpenManagedDirectory(item.path, sid, item.writable, false)
		if openDirectoryErr != nil {
			return fmt.Errorf("inspect managed directory %s: %w", item.path, openDirectoryErr)
		}
		if closeDirectoryErr := dir.Close(); closeDirectoryErr != nil {
			return fmt.Errorf("close owned service directory after validation: %w", closeDirectoryErr)
		}
		policy := "immutable-service-read"
		if item.writable {
			policy = "service-writable"
		}
		view.ACLs = append(view.ACLs, ACLCheck{Path: item.path, Policy: policy, Verified: true})
	}
	return nil
}

func inspectOwnedServiceRecovery(service *mgr.Service) (*RecoveryPolicy, error) {
	recovery := &RecoveryPolicy{}
	actions, err := service.RecoveryActions()
	if err != nil {
		return nil, fmt.Errorf("read managed service recovery actions: %w", err)
	}
	for _, action := range actions {
		kind := "none"
		if action.Type == mgr.ServiceRestart {
			kind = "restart"
		} else if action.Type != mgr.NoAction {
			return nil, errors.New("owned service has an unexpected reboot or command recovery action")
		}
		recovery.Steps = append(recovery.Steps, RecoveryStep{Action: kind, Delay: action.Delay})
	}
	recovery.ResetSeconds, err = service.ResetPeriod()
	if err != nil {
		return nil, fmt.Errorf("read managed service recovery reset period: %w", err)
	}
	recovery.OnNonCrashFailures, err = service.RecoveryActionsOnNonCrashFailures()
	if err != nil {
		return nil, fmt.Errorf("read managed service non-crash recovery policy: %w", err)
	}
	recovery.Command, err = service.RecoveryCommand()
	if err != nil || recovery.Command != "" {
		return nil, errors.Join(errors.New("owned service has an unexpected recovery command"), err)
	}
	recovery.RebootMessage, err = service.RebootMessage()
	if err != nil {
		return nil, fmt.Errorf("read managed service reboot message: %w", err)
	}
	return recovery, nil
}

func openServiceAccess(name string, access uint32) (*mgr.Service, error) {
	text, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return nil, fmt.Errorf("encode managed service name: %w", err)
	}
	scm, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return nil, fmt.Errorf("open service control manager for managed service: %w", err)
	}
	handle, openErr := windows.OpenService(scm, text, access)
	err = errors.Join(openErr, windows.CloseServiceHandle(scm))
	if err != nil {
		if handle != 0 {
			err = errors.Join(err, windows.CloseServiceHandle(handle))
		}
		return nil, err
	}
	return &mgr.Service{Name: name, Handle: handle}, nil
}

func (s *ownedService) snapshot(ctx context.Context) (ServiceView, error) {
	if err := ctx.Err(); err != nil {
		return ServiceView{}, fmt.Errorf("read owned Windows service status: %w", err)
	}
	view := s.base
	native, err := nativeStatus(s.service)
	if err != nil {
		return ServiceView{}, err
	}
	view.ProcessID, view.Win32ExitCode, view.ServiceExitCode = native.ProcessId, native.Win32ExitCode, native.ServiceSpecificExitCode
	switch native.State {
	case svc.Stopped:
		view.SCMState = "stopped"
	case svc.StartPending:
		view.SCMState = "starting"
	case svc.StopPending:
		view.SCMState = "stopping"
	case svc.Running:
		view.SCMState = "running"
		response, err := windowsservice.Call(ctx, view.Name, native.ProcessId, windowsservice.Request{SchemaVersion: 1, Operation: "status"})
		if err != nil {
			return ServiceView{}, fmt.Errorf("owned service control channel: %w", err)
		}
		if !response.OK || response.Status == nil {
			return ServiceView{}, errors.New("owned service control status rejected: " + response.ErrorCode)
		}
		status := response.Status
		if status.Generation != view.Generation || status.ServiceSID != view.ServiceSID || status.ProcessState != "running" {
			return ServiceView{}, errors.New("control status does not attest the installed identity and running generation")
		}
		if status.Readiness != "ready" && status.Readiness != "degraded" && status.Readiness != "unavailable" {
			return ServiceView{}, errors.New("control status returned an invalid readiness state")
		}
		view.Daemon, view.Readiness = status, status.Readiness
	case svc.ContinuePending, svc.PausePending, svc.Paused:
		return ServiceView{}, fmt.Errorf("unexpected owned SCM state %d", native.State)
	default:
		return ServiceView{}, fmt.Errorf("unexpected owned SCM state %d", native.State)
	}
	return view, nil
}

func (s *ownedService) stop(ctx context.Context) error { return stopService(ctx, s.service) }
func (s *ownedService) start(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("start owned Windows service: %w", err)
	}
	if err := s.service.Start(); err != nil {
		return fmt.Errorf("start owned Windows service: %w", err)
	}
	return nil
}

func (s *ownedService) disable(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("disable owned Windows service: %w", err)
	}
	if err := windows.ChangeServiceConfig(s.service.Handle, windows.SERVICE_NO_CHANGE, mgr.StartDisabled,
		windows.SERVICE_NO_CHANGE, nil, nil, nil, nil, nil, nil, nil); err != nil {
		return fmt.Errorf("disable managed service startup: %w", err)
	}
	s.base.Startup = "disabled"
	return nil
}
