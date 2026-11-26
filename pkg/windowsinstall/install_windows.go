package windowsinstall

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"

	"github.com/otuschhoff/adbind/pkg/config"
	"github.com/otuschhoff/adbind/pkg/credentialbackend"
	"github.com/otuschhoff/adbind/pkg/ldapcert"
	"github.com/otuschhoff/adbind/pkg/logging"
	"github.com/otuschhoff/adbind/pkg/netutil"
	"github.com/otuschhoff/adbind/pkg/windowsplatform"
	"github.com/otuschhoff/adbind/pkg/windowsservice"
)

type installation struct {
	Credentials *credentialbackend.Identity `json:"credentials,omitempty"`
	Owner       string                      `json:"owner"`
	Name        string                      `json:"name"`
	SID         string                      `json:"service_sid"`
	Generation  uint64                      `json:"generation"`
	Files       map[string]string           `json:"files"`
	Command     string                      `json:"command"`
	Firewall    map[string]firewallRule     `json:"firewall,omitempty"`
}

type nativeInstall struct {
	plan          *Plan
	manager       *mgr.Mgr
	service       *mgr.Service
	prior         *installation
	next          installation
	directories   map[string]*windowsplatform.ManagedDirectory
	oldConfig     mgr.Config
	oldRunning    bool
	oldRecovery   []mgr.RecoveryAction
	oldReset      uint32
	oldNonCrash   bool
	backups       [][]byte
	finalStatus   windowsservice.Status
	requireReady  bool
	afterMutation func(string) error
}

func instancePaths(name string) (windowsplatform.Paths, error) {
	paths, err := windowsplatform.DefaultPaths()
	if err != nil {
		return paths, fmt.Errorf("resolve default installation paths: %w", err)
	}
	if name == "adbind" {
		return paths, nil
	}
	paths.InstallDir = filepath.Join(filepath.Dir(paths.InstallDir), name)
	paths.DataDir = filepath.Join(filepath.Dir(paths.DataDir), name)
	paths.Config = filepath.Join(paths.DataDir, "config.yaml")
	paths.Keytab = filepath.Join(paths.DataDir, "secrets", "adbind.keytab")
	paths.StateDir = filepath.Join(paths.DataDir, "state")
	paths.LogFile = filepath.Join(paths.DataDir, "logs", "adbind.jsonl")
	return paths, nil
}

// Enable only uses trusted known-folder roots. A nondefault name selects a
// distinct sibling installation, never an arbitrary directory to ACL-repair.
func Enable(ctx context.Context, opts Options) (Result, error) {
	if opts.Name == "" {
		opts.Name = "adbind"
	}
	if optionsErr := ValidateOptions(opts); optionsErr != nil {
		return Result{}, optionsErr
	}
	if !windows.GetCurrentProcessToken().IsElevated() {
		return Result{}, errors.New("service enable, including ownership inspection, requires elevation")
	}
	paths, err := instancePaths(opts.Name)
	if err != nil {
		return Result{}, err
	}
	return enableNative(ctx, opts, paths, nil)
}

func enableNative(ctx context.Context, opts Options, paths windowsplatform.Paths, after func(string) error) (_ Result, err error) {
	timeout := opts.Timeout
	if timeout == 0 {
		timeout = 30 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	if pathErr := validateInstallInputs(opts); pathErr != nil {
		return Result{}, pathErr
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	release, err := installationLock(ctx, opts.Name)
	if err != nil {
		return Result{}, err
	}
	defer func() { err = errors.Join(err, release()) }()
	sid, err := windowsplatform.ServiceSID(opts.Name)
	if err != nil {
		return Result{}, fmt.Errorf("resolve installation service SID: %w", err)
	}
	shortName, err := os.Hostname()
	if err != nil {
		return Result{}, fmt.Errorf("read installation host name: %w", err)
	}
	read := func(path string, limit int64) ([]byte, error) {
		if isManagedPrivateInput(path, paths.Keytab) {
			return readManagedInstallInput(path, sid, limit)
		}
		return netutil.ReadPrivateFile(path, limit)
	}
	plan, err := Prepare(opts, paths, shortName, read)
	if err != nil {
		return Result{}, err
	}
	defer plan.Close()
	manager, err := mgr.Connect()
	if err != nil {
		return Result{}, fmt.Errorf("connect to service control manager: %w", err)
	}
	defer func() { err = errors.Join(err, manager.Disconnect()) }()
	n := &nativeInstall{
		plan: plan, manager: manager, directories: make(map[string]*windowsplatform.ManagedDirectory),
		requireReady: opts.RequireReady, afterMutation: after,
		next: installation{
			Owner: owner, Name: opts.Name, SID: sid, Generation: 1, Files: make(map[string]string),
			Credentials: &credentialbackend.Identity{Backend: plan.config.CredentialBackend(), Principal: plan.config.Kerberos.Principal},
		},
	}
	defer func() {
		err = n.close(err)
	}()
	firewallActions, err := n.prepareActions(ctx, opts.Binary, shortName)
	if err != nil {
		return Result{}, err
	}
	if opts.DryRun {
		return Result{SchemaVersion: 1, DryRun: true, Plan: plan}, nil
	}
	tx := n.transaction(paths, firewallActions)
	if err := tx.Run(ctx); err != nil {
		return Result{}, err
	}
	return Result{SchemaVersion: 1, Status: &n.finalStatus}, nil
}

func validateInstallInputs(opts Options) error {
	for _, path := range []string{opts.Config, opts.Binary, opts.Keytab} {
		if path == "" {
			continue
		}
		if err := windowsplatform.ValidateLocalPath(path); err != nil {
			return fmt.Errorf("validate installation path: %w", err)
		}
	}
	return nil
}

func isManagedPrivateInput(path, keytab string) bool {
	clean := filepath.Clean(path)
	return strings.EqualFold(clean, keytab) ||
		strings.EqualFold(clean, filepath.Join(filepath.Dir(keytab), "ldap-server.key")) ||
		strings.EqualFold(clean, filepath.Join(filepath.Dir(keytab), "syslog-client.key"))
}

func readManagedInstallInput(path, sid string, limit int64) ([]byte, error) {
	dir, _, err := windowsplatform.OpenManagedDirectory(filepath.Dir(path), sid, false, false)
	if err != nil {
		return nil, fmt.Errorf("open managed input directory: %w", err)
	}
	file, err := dir.OpenFile(filepath.Base(path), false, false)
	if err != nil {
		return nil, errors.Join(err, dir.Close())
	}
	body, readErr := io.ReadAll(io.LimitReader(file, limit+1))
	readCloseErr := errors.Join(readErr, file.Close(), dir.Close())
	if readCloseErr != nil || int64(len(body)) > limit {
		clear(body)
		return nil, errors.Join(errors.New("managed keytab exceeds its read bound or cannot be read"), readCloseErr)
	}
	return body, nil
}

func (n *nativeInstall) close(err error) error {
	for _, body := range n.backups {
		clear(body)
	}
	for _, directory := range n.directories {
		err = errors.Join(err, directory.Close())
	}
	if n.service != nil {
		err = errors.Join(err, n.service.Close())
	}
	return err
}

func (n *nativeInstall) prepareActions(ctx context.Context, binary, shortName string) ([]Action, error) {
	if err := n.inspect(ctx); err != nil {
		return nil, err
	}
	plan := n.plan
	if n.prior != nil && len(n.prior.Firewall) != 0 {
		plan.Firewall = true
	}
	if eventLogErr := logging.ValidateEventLogMessageFile(binary); eventLogErr != nil {
		return nil, fmt.Errorf("validate installer binary as event log message file: %w", eventLogErr)
	}
	if certificateErr := n.certificate(shortName); certificateErr != nil {
		return nil, certificateErr
	}
	input, err := plan.configInput()
	if err != nil {
		return nil, err
	}
	plan.files = append(plan.files, input)
	plan.Settings, err = plan.config.EffectiveWindowsSettings()
	if err != nil {
		return nil, fmt.Errorf("resolve effective Windows installation settings: %w", err)
	}
	for _, file := range plan.files {
		n.next.Files[file.path] = digest(file.body)
	}
	if !plan.Firewall {
		return nil, nil
	}
	firewallActions, err := n.firewallActions()
	if err != nil {
		return nil, err
	}
	return firewallActions, n.inspectFirewall()
}

func (n *nativeInstall) transaction(paths windowsplatform.Paths, firewallActions []Action) Transaction {
	plan := n.plan
	tx := Transaction{Verify: n.verifyCommitted, AfterMutation: n.afterMutation}
	tx.Actions = append(tx.Actions, n.stopAction())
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
		tx.Actions = append(tx.Actions, n.directoryAction(item.path, item.writable))
	}
	for _, file := range plan.files {
		tx.Actions = append(tx.Actions, n.fileAction(file))
	}
	for _, path := range n.obsoleteFiles() {
		tx.Actions = append(tx.Actions, n.removeFileAction(path))
	}
	if plan.Settings.Logging.EventLogEnabled {
		tx.Actions = append(tx.Actions, n.providerAction())
	}
	tx.Actions = append(tx.Actions, n.serviceAction(), n.recoveryAction())
	if plan.Firewall {
		tx.Actions = append(tx.Actions, firewallActions...)
	} else if n.prior != nil {
		n.next.Firewall = n.prior.Firewall
	}
	tx.Actions = append(tx.Actions, n.manifestAction(), n.startAction(),
		Action{Name: "verify-actual-service-identity", Apply: func(ctx context.Context) (Undo, error) {
			return func(context.Context) error { return nil }, n.verify(ctx)
		}},
		Action{Name: "commit-service-command", Apply: func(context.Context) (Undo, error) {
			config, err := n.service.Config()
			if err != nil {
				return func(context.Context) error { return nil }, fmt.Errorf("read installed service configuration: %w", err)
			}
			previous := config
			config.BinaryPathName = n.command(false)
			return func(context.Context) error { return n.service.UpdateConfig(previous) }, n.service.UpdateConfig(config)
		}})
	return tx
}

func (n *nativeInstall) obsoleteFiles() []string {
	if n.prior == nil {
		return nil
	}
	var obsolete []string
	for path := range n.prior.Files {
		if n.next.Files[path] == "" {
			obsolete = append(obsolete, path)
		}
	}
	sort.Strings(obsolete)
	return obsolete
}

func (n *nativeInstall) verifyCommitted(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("verify committed Windows installation: %w", err)
	}
	config, err := n.service.Config()
	if err != nil {
		return fmt.Errorf("read committed service configuration: %w", err)
	}
	if config.BinaryPathName != n.next.Command || config.Description != owner ||
		config.StartType != mgr.StartAutomatic || !config.DelayedAutoStart ||
		config.ServiceStartName != `NT SERVICE\`+n.plan.Name || config.SidType != windows.SERVICE_SID_TYPE_UNRESTRICTED {
		return errors.New("committed SCM settings differ from the owned plan")
	}
	status, err := nativeStatus(n.service)
	if err != nil {
		return err
	}
	if status.CurrentState != uint32(svc.Running) {
		return errors.New("committed service is no longer running")
	}
	response, err := windowsservice.Call(ctx, n.plan.Name, status.ProcessId,
		windowsservice.Request{SchemaVersion: 1, Operation: "status"})
	if err != nil {
		return fmt.Errorf("query committed service status: %w", err)
	}
	if !response.OK || response.Status == nil || response.Status.ProcessState != "running" ||
		response.Status.Generation != n.next.Generation || !response.Status.CredentialsVerified || response.Status.ServiceSID != n.next.SID {
		return errors.New("committed service is not responsive with the verified identity")
	}
	n.finalStatus = *response.Status
	return nil
}

func (n *nativeInstall) inspect(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("inspect existing Windows installation: %w", err)
	}
	marker := filepath.Join(n.plan.Paths.DataDir, "installation.json")
	_, err := os.Lstat(marker)
	switch {
	case err == nil:
		data, readMarkerErr := n.readManaged(marker, false)
		if readMarkerErr != nil {
			return readMarkerErr
		}
		defer clear(data)
		if len(data) > 64<<10 {
			return errors.New("installation manifest exceeds its size bound")
		}
		decoder := json.NewDecoder(bytes.NewReader(data))
		decoder.DisallowUnknownFields()
		var previous installation
		if decodeManifestErr := decoder.Decode(&previous); decodeManifestErr != nil {
			return errors.New("invalid installation ownership manifest")
		}
		if decoder.Decode(new(any)) != io.EOF || previous.Owner != owner || previous.Name != n.plan.Name ||
			previous.SID != n.next.SID || previous.Generation == 0 || len(previous.Files) < 3 || len(previous.Files) > 12 {
			return errors.New("refusing an unrelated or invalid installation manifest")
		}
		if storedCredentialsErr := validateStoredCredentials(previous.Credentials); storedCredentialsErr != nil {
			return storedCredentialsErr
		}
		for _, required := range []string{n.plan.Paths.Config, n.plan.Paths.Keytab, filepath.Join(n.plan.Paths.InstallDir, "adbind.exe")} {
			if previous.Files[required] == "" {
				return errors.New("installation ownership omits required credential, configuration or executable input")
			}
		}
		n.prior, n.next.Generation = &previous, previous.Generation+1
		if n.next.Generation == 0 {
			return errors.New("installation generation exhausted")
		}
		for path, expected := range previous.Files {
			if !n.allowedFile(path) || len(expected) != 64 {
				return errors.New("installation manifest contains an unmanaged file")
			}
			body, readManagedErr := n.readManaged(path, strings.EqualFold(path, filepath.Join(n.plan.Paths.InstallDir, "adbind.exe")))
			if readManagedErr != nil {
				return readManagedErr
			}
			actual := digest(body)
			if path == n.plan.Paths.Config {
				cfg, parseConfigErr := config.ParseConfigPlan(body)
				if parseConfigErr != nil {
					clear(body)
					return fmt.Errorf("parse previously installed configuration: %w", parseConfigErr)
				}
				if credentialManifestErr := validateCredentialManifest(previous.Credentials, cfg); credentialManifestErr != nil {
					clear(body)
					return credentialManifestErr
				}
			}
			clear(body)
			if actual != expected {
				return errors.New("managed file differs from the owned installation generation")
			}
		}
	case !errors.Is(err, os.ErrNotExist):
		return fmt.Errorf("inspect installation ownership: %w", err)
	default:
		for _, path := range []string{n.plan.Paths.DataDir, n.plan.Paths.InstallDir} {
			if _, statErr := os.Lstat(path); statErr == nil || !errors.Is(statErr, os.ErrNotExist) {
				return errors.Join(errors.New("refusing an existing root without installation ownership"), statErr)
			}
		}
	}
	provider, providerErr := logging.InspectEventLogSource(n.plan.Name)
	if providerErr == nil {
		if n.prior == nil || !strings.EqualFold(provider.MessageFile, filepath.Join(n.plan.Paths.InstallDir, "adbind.exe")) {
			return errors.New("refusing an unrelated Event Log provider")
		}
	} else if !errors.Is(providerErr, windows.ERROR_FILE_NOT_FOUND) {
		return fmt.Errorf("inspect installed event log source: %w", providerErr)
	}
	service, err := n.manager.OpenService(n.plan.Name)
	if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		if n.prior != nil {
			return errors.New("owned installation is missing its service; refusing implicit repair")
		}
		return nil
	}
	if err != nil {
		return fmt.Errorf("open installed service for inspection: %w", err)
	}
	n.service = service
	if n.prior == nil {
		return errors.New("refusing an unrelated existing service")
	}
	n.oldConfig, err = service.Config()
	if err != nil {
		return fmt.Errorf("read previous service configuration: %w", err)
	}
	if n.oldConfig.Description != owner || n.oldConfig.BinaryPathName != n.prior.Command ||
		!strings.EqualFold(n.oldConfig.ServiceStartName, `NT SERVICE\`+n.plan.Name) ||
		n.oldConfig.ServiceType != windows.SERVICE_WIN32_OWN_PROCESS || n.oldConfig.SidType != windows.SERVICE_SID_TYPE_UNRESTRICTED {
		return errors.New("refusing service configuration outside the owned virtual-account installation")
	}
	status, err := nativeStatus(service)
	if err != nil {
		return err
	}
	if status.CurrentState != uint32(svc.Running) && status.CurrentState != uint32(svc.Stopped) {
		return errors.New("service is transitioning; retry enable after it settles")
	}
	n.oldRunning = status.CurrentState == uint32(svc.Running)
	n.oldRecovery, err = service.RecoveryActions()
	if err != nil {
		return fmt.Errorf("read previous service recovery actions: %w", err)
	}
	for _, action := range n.oldRecovery {
		if action.Type != mgr.ServiceRestart && action.Type != mgr.NoAction {
			return errors.New("owned service has an unexpected recovery command or reboot action")
		}
	}
	command, err := service.RecoveryCommand()
	if err != nil || command != "" {
		return errors.Join(errors.New("owned service has an unexpected recovery command"), err)
	}
	n.oldReset, err = service.ResetPeriod()
	if err != nil {
		return fmt.Errorf("read previous service recovery reset period: %w", err)
	}
	n.oldNonCrash, err = service.RecoveryActionsOnNonCrashFailures()
	if err != nil {
		return fmt.Errorf("read previous service non-crash recovery policy: %w", err)
	}
	return nil
}

func (n *nativeInstall) allowedFile(path string) bool {
	if path == n.plan.Paths.Config || path == n.plan.Paths.Keytab ||
		path == filepath.Join(n.plan.Paths.InstallDir, "adbind.exe") {
		return true
	}
	if filepath.Dir(path) != filepath.Dir(n.plan.Paths.Keytab) {
		return false
	}
	switch filepath.Base(path) {
	case "ldap-ca.pem", "syslog-ca.pem", "syslog-client.pem", "syslog-client.key", "ldap-server.crt", "ldap-server.key":
		return true
	}
	return false
}

func (n *nativeInstall) readManaged(path string, executable bool) ([]byte, error) {
	dir, _, err := windowsplatform.OpenManagedDirectory(filepath.Dir(path), n.next.SID, false, false)
	if err != nil {
		return nil, fmt.Errorf("open managed installation directory: %w", err)
	}
	var file *os.File
	if executable {
		file, err = dir.OpenExecutable(filepath.Base(path), false)
	} else {
		file, err = dir.OpenFile(filepath.Base(path), false, false)
	}
	if err != nil {
		return nil, errors.Join(err, dir.Close())
	}
	limit := int64(1 << 20)
	if executable {
		limit = 64 << 20
	}
	body, readErr := io.ReadAll(io.LimitReader(file, limit+1))
	err = errors.Join(readErr, file.Close(), dir.Close())
	if err != nil || int64(len(body)) > limit {
		clear(body)
		return nil, errors.Join(errors.New("managed input exceeds its bound or cannot be read"), err)
	}
	return body, nil
}

func (n *nativeInstall) certificate(hostname string) error {
	cfg := n.plan.config
	settings, err := cfg.EffectiveWindowsSettings()
	if err != nil {
		return fmt.Errorf("resolve LDAP certificate settings: %w", err)
	}
	if !settings.LDAP.Enabled || settings.LDAP.TLSCertificate != "" {
		return nil
	}
	certPath, keyPath := filepath.Join(filepath.Dir(n.plan.Paths.Keytab), "ldap-server.crt"),
		filepath.Join(filepath.Dir(n.plan.Paths.Keytab), "ldap-server.key")
	var public, private []byte
	if n.prior != nil && n.prior.Files[certPath] != "" && n.prior.Files[keyPath] != "" {
		public, private, err = n.retainedCertificate(certPath, keyPath, hostname)
	} else {
		public, private, err = generateListenerCertificate(settings.LDAP.Address, hostname)
	}
	if err != nil {
		return err
	}
	n.plan.files = append(n.plan.files, inputFile{path: certPath, body: public}, inputFile{path: keyPath, body: private})
	if cfg.Listeners == nil {
		cfg.Listeners = &config.ListenersConfig{}
	}
	if cfg.Listeners.LDAP == nil {
		cfg.Listeners.LDAP = &config.ListenerConfig{}
	}
	cfg.Listeners.LDAP.TLSCertificate, cfg.Listeners.LDAP.TLSPrivateKey = certPath, keyPath
	return nil
}

func (n *nativeInstall) retainedCertificate(certPath, keyPath, hostname string) ([]byte, []byte, error) {
	public, err := n.readManaged(certPath, false)
	if err != nil {
		return nil, nil, err
	}
	private, err := n.readManaged(keyPath, false)
	if err != nil {
		clear(public)
		return nil, nil, err
	}
	if err := ldapcert.ValidatePEM(public, private, ldapcert.Options{Hostname: hostname}); err != nil {
		clear(public)
		clear(private)
		return nil, nil, errors.New("retained LDAP certificate is invalid; supply explicit replacement material")
	}
	return public, private, nil
}

func generateListenerCertificate(listenerAddress, hostname string) ([]byte, []byte, error) {
	address, err := netip.ParseAddr(listenerAddress)
	if err != nil {
		return nil, nil, fmt.Errorf("parse LDAP listener address for certificate: %w", err)
	}
	var loopback []netip.Addr
	if address.IsLoopback() {
		loopback = []netip.Addr{address}
	}
	public, private, err := ldapcert.GeneratePEM(ldapcert.Options{Hostname: hostname, LoopbackAddresses: loopback})
	if err != nil {
		return nil, nil, fmt.Errorf("generate LDAP listener certificate: %w", err)
	}
	return public, private, nil
}

func (n *nativeInstall) directoryAction(path string, writable bool) Action {
	return Action{Name: "directory:" + path, Apply: func(context.Context) (Undo, error) {
		dir, created, err := windowsplatform.OpenManagedDirectory(path, n.next.SID, writable, true)
		if dir != nil {
			n.directories[path] = dir
		}
		undo := func(ctx context.Context) error {
			var cleanup error
			if current := n.directories[path]; current != nil {
				delete(n.directories, path)
				cleanup = current.Close()
			}
			for _, path := range slices.Backward(created) {
				cleanup = errors.Join(cleanup, removeCreatedDirectory(ctx, path))
			}
			return cleanup
		}
		if err != nil {
			return undo, fmt.Errorf("prepare managed installation directory: %w", err)
		}
		return undo, nil
	}}
}

func (n *nativeInstall) publish(file inputFile) (err error) {
	dir := n.directories[filepath.Dir(file.path)]
	if dir == nil {
		return errors.New("publication parent is not anchored")
	}
	var random [16]byte
	if _, randomErr := rand.Read(random[:]); randomErr != nil {
		return fmt.Errorf("generate staging file name: %w", randomErr)
	}
	name := ".adbind-stage-" + hex.EncodeToString(random[:])
	stage := filepath.Join(filepath.Dir(file.path), name)
	var handle *os.File
	if file.executable {
		handle, err = dir.OpenExecutable(name, true)
	} else {
		handle, err = dir.OpenFile(name, true, false)
	}
	if err != nil {
		return fmt.Errorf("open staged installation file: %w", err)
	}
	defer func() {
		if _, statErr := os.Lstat(stage); statErr == nil {
			err = errors.Join(err, os.Remove(stage))
		} else if !errors.Is(statErr, os.ErrNotExist) {
			err = errors.Join(err, statErr)
		}
	}()
	_, writeErr := io.Copy(handle, bytes.NewReader(file.body))
	err = errors.Join(writeErr, handle.Sync(), handle.Close())
	if err != nil {
		return err
	}
	source, err := windows.UTF16PtrFromString(stage)
	if err != nil {
		return fmt.Errorf("encode staging file path: %w", err)
	}
	target, err := windows.UTF16PtrFromString(file.path)
	if err != nil {
		return fmt.Errorf("encode installation target path: %w", err)
	}
	if moveErr := windows.MoveFileEx(source, target, windows.MOVEFILE_REPLACE_EXISTING|windows.MOVEFILE_WRITE_THROUGH); moveErr != nil {
		return fmt.Errorf("replace installed file with staged file: %w", moveErr)
	}
	body, err := n.readManaged(file.path, file.executable)
	if err != nil {
		return err
	}
	defer clear(body)
	if !bytes.Equal(body, file.body) {
		return errors.New("published file does not match its validated input snapshot")
	}
	return nil
}

func (n *nativeInstall) fileAction(file inputFile) Action {
	return Action{Name: "file:" + filepath.Base(file.path), Apply: func(context.Context) (Undo, error) {
		var previous []byte
		existed := n.prior != nil && n.prior.Files[file.path] != ""
		if existed {
			var err error
			previous, err = n.readManaged(file.path, file.executable)
			if err != nil {
				return func(context.Context) error { return nil }, err
			}
			n.backups = append(n.backups, previous)
		} else if _, err := os.Lstat(file.path); err == nil || !errors.Is(err, os.ErrNotExist) {
			return func(context.Context) error { return nil }, errors.Join(errors.New("refusing an unowned destination file"), err)
		}
		undo := func(ctx context.Context) error {
			if existed {
				return n.publish(inputFile{path: file.path, body: previous, executable: file.executable})
			}
			return removeManagedFile(ctx, file.path)
		}
		return undo, n.publishAndCheckMessageFile(file)
	}}
}

func (n *nativeInstall) publishAndCheckMessageFile(file inputFile) error {
	if err := n.publish(file); err != nil {
		return err
	}
	if !file.executable {
		return nil
	}
	if err := logging.ValidateEventLogMessageFile(file.path); err != nil {
		return fmt.Errorf("validate published event log message file: %w", err)
	}
	return nil
}

func (n *nativeInstall) providerAction() Action {
	return Action{Name: "eventlog-provider", Apply: func(context.Context) (Undo, error) {
		previous, err := logging.InspectEventLogSource(n.plan.Name)
		existed := err == nil
		if err != nil && !errors.Is(err, windows.ERROR_FILE_NOT_FOUND) {
			return func(context.Context) error { return nil }, fmt.Errorf("read event log source before updating it: %w", err)
		}
		undo := func(context.Context) error {
			if existed {
				return logging.InstallEventLogSource(n.plan.Name, previous.MessageFile)
			}
			return logging.RemoveEventLogSource(n.plan.Name)
		}
		if err := logging.InstallEventLogSource(n.plan.Name, filepath.Join(n.plan.Paths.InstallDir, "adbind.exe")); err != nil {
			return undo, fmt.Errorf("install event log source: %w", err)
		}
		return undo, nil
	}}
}

func (n *nativeInstall) command(verify bool) string {
	args := []string{
		filepath.Join(n.plan.Paths.InstallDir, "adbind.exe"), "--service", "--config", n.plan.Paths.Config,
		"--state-dir", n.plan.Paths.StateDir, "--name", n.plan.Name, "--generation", fmt.Sprint(n.next.Generation),
	}
	if verify {
		args = append(args, "--verify-credentials")
	}
	var quoted []string
	for _, argument := range args {
		quoted = append(quoted, windows.EscapeArg(argument))
	}
	return strings.Join(quoted, " ")
}

func (n *nativeInstall) stopAction() Action {
	return Action{Name: "stop-existing-service", Apply: func(ctx context.Context) (Undo, error) {
		undo := func(ctx context.Context) error {
			if !n.oldRunning {
				return nil
			}
			if err := n.service.Start(); err != nil && !errors.Is(err, windows.ERROR_SERVICE_ALREADY_RUNNING) {
				return fmt.Errorf("restart service during rollback: %w", err)
			}
			return waitService(ctx, n.service, svc.Running)
		}
		if !n.oldRunning {
			return undo, nil
		}
		return undo, stopService(ctx, n.service)
	}}
}

func (n *nativeInstall) serviceAction() Action {
	return Action{Name: "scm-configuration", Apply: func(context.Context) (Undo, error) {
		desired := mgr.Config{
			ServiceType: windows.SERVICE_WIN32_OWN_PROCESS, StartType: mgr.StartAutomatic,
			ErrorControl: mgr.ErrorNormal, BinaryPathName: n.command(true), ServiceStartName: `NT SERVICE\` + n.plan.Name,
			DisplayName: n.plan.Name, Description: owner, SidType: windows.SERVICE_SID_TYPE_UNRESTRICTED, DelayedAutoStart: true,
		}
		undo := n.undoServiceConfig
		if n.prior != nil {
			return undo, n.service.UpdateConfig(desired)
		}
		creation := desired
		creation.SidType, creation.Description, creation.DelayedAutoStart = windows.SERVICE_SID_TYPE_NONE, "", false
		service, err := n.manager.CreateService(n.plan.Name, filepath.Join(n.plan.Paths.InstallDir, "adbind.exe"), creation)
		if service != nil {
			n.service = service
		}
		if err != nil {
			return undo, fmt.Errorf("create managed Windows service: %w", err)
		}
		if err := service.UpdateConfig(desired); err != nil {
			return undo, fmt.Errorf("configure newly created Windows service: %w", err)
		}
		return undo, nil
	}}
}

func (n *nativeInstall) undoServiceConfig(ctx context.Context) error {
	if n.prior != nil {
		if err := n.service.UpdateConfig(n.oldConfig); err != nil {
			return fmt.Errorf("restore prior Windows service configuration: %w", err)
		}
		return nil
	}
	if n.service == nil {
		return nil
	}
	if err := stopService(ctx, n.service); err != nil {
		return err
	}
	err := errors.Join(n.service.Delete(), n.service.Close())
	n.service = nil
	return err
}

func (n *nativeInstall) recoveryAction() Action {
	return Action{Name: "scm-recovery", Apply: func(context.Context) (Undo, error) {
		undo := func(context.Context) error {
			if n.prior == nil {
				return nil
			}
			var err error
			if len(n.oldRecovery) == 0 {
				err = n.service.ResetRecoveryActions()
			} else {
				err = n.service.SetRecoveryActions(n.oldRecovery, n.oldReset)
			}
			return errors.Join(err, n.service.SetRecoveryActionsOnNonCrashFailures(n.oldNonCrash))
		}
		err := n.service.SetRecoveryActions([]mgr.RecoveryAction{
			{Type: mgr.ServiceRestart, Delay: 5 * time.Second},
			{Type: mgr.ServiceRestart, Delay: 30 * time.Second},
			{Type: mgr.ServiceRestart, Delay: 60 * time.Second},
		}, 86400)
		if err != nil {
			return undo, fmt.Errorf("configure Windows service recovery actions: %w", err)
		}
		if err := n.service.SetRecoveryActionsOnNonCrashFailures(false); err != nil {
			return undo, fmt.Errorf("restrict Windows service recovery to crashes: %w", err)
		}
		return undo, nil
	}}
}

func (n *nativeInstall) manifestAction() Action {
	return Action{Name: "installation-ownership", Apply: func(context.Context) (Undo, error) {
		n.next.Command = n.command(false)
		data, err := json.Marshal(n.next)
		if err != nil {
			return func(context.Context) error { return nil }, fmt.Errorf("encode new installation manifest: %w", err)
		}
		defer clear(data)
		path := filepath.Join(n.plan.Paths.DataDir, "installation.json")
		var previous []byte
		if n.prior != nil {
			previous, err = json.Marshal(n.prior)
			if err != nil {
				return func(context.Context) error { return nil }, fmt.Errorf("encode previous installation manifest: %w", err)
			}
			n.backups = append(n.backups, previous)
		}
		undo := func(context.Context) error {
			if n.prior != nil {
				return n.publish(inputFile{path: path, body: previous})
			}
			err := os.Remove(path)
			if err != nil && !errors.Is(err, os.ErrNotExist) {
				return fmt.Errorf("remove installation manifest during rollback: %w", err)
			}
			return nil
		}
		return undo, n.publish(inputFile{path: path, body: data})
	}}
}

func (n *nativeInstall) startAction() Action {
	return Action{Name: "start-and-verify-service", Apply: func(_ context.Context) (Undo, error) {
		undo := func(ctx context.Context) error { return stopService(ctx, n.service) }
		return undo, n.service.Start()
	}}
}

func (n *nativeInstall) verify(ctx context.Context) error {
	if err := waitService(ctx, n.service, svc.Running); err != nil {
		return err
	}
	ticker := time.NewTicker(50 * time.Millisecond)
	defer ticker.Stop()
	for {
		pid, err := runningProcessID(n.service)
		if err != nil {
			return err
		}
		response, err := windowsservice.Call(ctx, n.plan.Name, pid, windowsservice.Request{SchemaVersion: 1, Operation: "status"})
		if err != nil && ctx.Err() != nil {
			return n.verificationTimeout(ctx)
		}
		if err == nil {
			verified, verifyErr := n.acceptStatus(response)
			if verifyErr != nil || verified {
				return verifyErr
			}
		}
		select {
		case <-ctx.Done():
			return n.verificationTimeout(ctx)
		case <-ticker.C:
		}
	}
}

func runningProcessID(service *mgr.Service) (uint32, error) {
	status, err := nativeStatus(service)
	if err != nil {
		return 0, err
	}
	if status.CurrentState != uint32(svc.Running) {
		return 0, errors.New("service stopped before protected credential verification completed")
	}
	return status.ProcessId, nil
}

func (n *nativeInstall) acceptStatus(response windowsservice.Response) (bool, error) {
	report := response.Status
	if !response.OK || report == nil || report.ProcessState != "running" {
		return false, nil
	}
	if report.Generation != n.next.Generation || !report.CredentialsVerified || report.ServiceSID != n.next.SID {
		return false, errors.New("service did not attest the expected actual identity and credential generation")
	}
	n.finalStatus = *report
	return !n.requireReady || report.Readiness == "ready", nil
}

const installationMutexACECount = 2

func installationLock(ctx context.Context, name string) (func() error, error) {
	descriptor, err := windows.SecurityDescriptorFromString("O:BAD:P(A;;GA;;;SY)(A;;GA;;;BA)")
	if err != nil {
		return nil, fmt.Errorf("build installation mutex security descriptor: %w", err)
	}
	attributes := windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: descriptor}
	text, err := windows.UTF16PtrFromString(`Global\` + name + ".install.v1")
	if err != nil {
		return nil, fmt.Errorf("encode installation mutex name: %w", err)
	}
	handle, err := windows.CreateMutexEx(&attributes, text, 0, windows.SYNCHRONIZE|windows.MUTEX_MODIFY_STATE|windows.READ_CONTROL)
	if err != nil && !errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
		return nil, fmt.Errorf("create or open installation mutex: %w", err)
	}
	actual, err := windows.GetSecurityInfo(handle, windows.SE_KERNEL_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return nil, errors.Join(err, windows.CloseHandle(handle))
	}
	ownerSID, _, err := actual.Owner()
	if err != nil || ownerSID == nil || ownerSID.String() != "S-1-5-32-544" && ownerSID.String() != "S-1-5-18" {
		return nil, errors.Join(errors.New("installer mutex is not administratively owned"), err, windows.CloseHandle(handle))
	}
	acl, _, err := actual.DACL()
	if err != nil || acl == nil || acl.AceCount != installationMutexACECount {
		return nil, errors.Join(errors.New("installer mutex has an unexpected DACL"), err, windows.CloseHandle(handle))
	}
	if err := validateInstallationMutexACEs(acl, handle); err != nil {
		return nil, err
	}
	return waitInstallationMutex(ctx, handle)
}

func validateInstallationMutexACEs(acl *windows.ACL, handle windows.Handle) error {
	seen := make(map[string]bool)
	for i := range uint32(installationMutexACECount) {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(acl, i, &ace); err != nil {
			return errors.Join(err, windows.CloseHandle(handle))
		}
		if ace == nil || ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			return errors.Join(errors.New("installer mutex grants unexpected access"), windows.CloseHandle(handle))
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		if !sid.IsValid() || ace.Header.AceFlags != 0 || ace.Mask != windows.GENERIC_ALL && ace.Mask != 0x1f0001 ||
			sid.String() != "S-1-5-18" && sid.String() != "S-1-5-32-544" || seen[sid.String()] {
			return errors.Join(errors.New("installer mutex grants unexpected access"), windows.CloseHandle(handle))
		}
		seen[sid.String()] = true
	}
	return nil
}

func waitInstallationMutex(ctx context.Context, handle windows.Handle) (func() error, error) {
	for {
		if err := ctx.Err(); err != nil {
			return nil, errors.Join(err, windows.CloseHandle(handle))
		}
		result, err := windows.WaitForSingleObject(handle, 50)
		if err != nil {
			return nil, errors.Join(err, windows.CloseHandle(handle))
		}
		switch result {
		case windows.WAIT_OBJECT_0:
			return func() error { return errors.Join(windows.ReleaseMutex(handle), windows.CloseHandle(handle)) }, nil
		case windows.WAIT_ABANDONED:
			return nil, errors.Join(errors.New("previous installer abandoned its transaction; inspect ownership before retrying"),
				windows.ReleaseMutex(handle), windows.CloseHandle(handle))
		}
	}
}

func removeManagedFile(ctx context.Context, path string) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	ticker := time.NewTicker(50 * time.Millisecond)
	defer ticker.Stop()
	var lastErr error
	for {
		if err := ctx.Err(); err != nil {
			return errors.Join(lastErr, err)
		}
		err := os.Remove(path)
		if err == nil || errors.Is(err, os.ErrNotExist) {
			return nil
		}
		// Windows can retain an executable image mapping briefly after SCM
		// deletion or process exit, reporting access denied rather than sharing.
		if !errors.Is(err, windows.ERROR_ACCESS_DENIED) && !errors.Is(err, windows.ERROR_SHARING_VIOLATION) {
			return fmt.Errorf("remove managed installation file: %w", err)
		}
		lastErr = err
		select {
		case <-ctx.Done():
			return errors.Join(err, ctx.Err())
		case <-ticker.C:
		}
	}
}

func removeCreatedDirectory(ctx context.Context, path string) error {
	paths, err := createdDirectoryPaths(ctx, path)
	if err != nil {
		return err
	}
	for _, path := range slices.Backward(paths) {
		if err := removeManagedFile(ctx, path); err != nil {
			return err
		}
	}
	return nil
}

func createdDirectoryPaths(ctx context.Context, path string) ([]string, error) {
	paths := []string{}
	var bytes int64
	err := filepath.WalkDir(path, func(current string, entry os.DirEntry, err error) error {
		if contextErr := ctx.Err(); contextErr != nil {
			return fmt.Errorf("enumerate created installation directory for cleanup: %w", contextErr)
		}
		if err != nil {
			return err
		}
		if current != path && !strings.HasPrefix(current, path+string(filepath.Separator)) {
			return errors.New("created-directory cleanup escaped its owned root")
		}
		size, err := createdDirectoryEntrySize(current, entry)
		if err != nil {
			return err
		}
		bytes += size
		paths = append(paths, current)
		if len(paths) > 1000 || bytes > 128<<20 {
			return errors.New("created-directory cleanup exceeds its bounded object/size budget")
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("walk created installation directory for cleanup: %w", err)
	}
	return paths, nil
}

func createdDirectoryEntrySize(path string, entry os.DirEntry) (int64, error) {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return 0, fmt.Errorf("encode managed tree entry path: %w", err)
	}
	attributes, err := windows.GetFileAttributes(name)
	if err != nil {
		return 0, fmt.Errorf("read managed tree entry attributes: %w", err)
	}
	if attributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return 0, errors.New("created-directory cleanup refuses reparse objects")
	}
	info, err := entry.Info()
	if err != nil {
		return 0, fmt.Errorf("stat managed tree entry: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return 0, errors.New("created-directory cleanup refuses reparse objects")
	}
	return info.Size(), nil
}

func nativeStatus(service *mgr.Service) (windows.SERVICE_STATUS_PROCESS, error) {
	var status windows.SERVICE_STATUS_PROCESS
	var needed uint32
	err := windows.QueryServiceStatusEx(service.Handle, windows.SC_STATUS_PROCESS_INFO,
		(*byte)(unsafe.Pointer(&status)), uint32(unsafe.Sizeof(status)), &needed)
	if err != nil {
		return status, fmt.Errorf("query service process status: %w", err)
	}
	return status, nil
}

func waitService(ctx context.Context, service *mgr.Service, want svc.State) error {
	ticker := time.NewTicker(50 * time.Millisecond)
	defer ticker.Stop()
	for {
		status, err := nativeStatus(service)
		if err != nil {
			return err
		}
		if status.CurrentState == uint32(want) {
			return nil
		}
		if want == svc.Running && status.CurrentState == uint32(svc.Stopped) {
			return fmt.Errorf("service startup failed (win32=%d service_specific=%d)", status.Win32ExitCode, status.ServiceSpecificExitCode)
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("wait for Windows service state %d: %w", want, ctx.Err())
		case <-ticker.C:
		}
	}
}

func stopService(ctx context.Context, service *mgr.Service) (err error) {
	ticker := time.NewTicker(50 * time.Millisecond)
	defer ticker.Stop()
	var process windows.Handle
	defer func() {
		if process != 0 {
			err = errors.Join(err, windows.CloseHandle(process))
		}
	}()
	for {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("stop Windows service: %w", err)
		}
		status, err := nativeStatus(service)
		if err != nil {
			return err
		}
		process, err = shutdownProcessHandle(process, status.ProcessId)
		if err != nil {
			return err
		}
		stopped, err := advanceServiceStop(service, status.CurrentState, process)
		if err != nil || stopped {
			return err
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("wait for Windows service to stop: %w", ctx.Err())
		case <-ticker.C:
		}
	}
}

func shutdownProcessHandle(process windows.Handle, pid uint32) (windows.Handle, error) {
	if process != 0 || pid == 0 {
		return process, nil
	}
	process, err := windows.OpenProcess(windows.SYNCHRONIZE, false, pid)
	if err != nil && !errors.Is(err, windows.ERROR_INVALID_PARAMETER) {
		return process, fmt.Errorf("open service process for shutdown wait: %w", err)
	}
	return process, nil
}

func advanceServiceStop(service *mgr.Service, state uint32, process windows.Handle) (bool, error) {
	if state == uint32(svc.Stopped) {
		return serviceProcessExited(process)
	}
	if state == uint32(svc.Running) {
		if _, err := service.Control(svc.Stop); err != nil && !errors.Is(err, windows.ERROR_SERVICE_NOT_ACTIVE) {
			return false, fmt.Errorf("send stop control to service: %w", err)
		}
	}
	return false, nil
}

func serviceProcessExited(process windows.Handle) (bool, error) {
	if process == 0 {
		return true, nil
	}
	result, err := windows.WaitForSingleObject(process, 0)
	if err != nil {
		return false, fmt.Errorf("check service process exit: %w", err)
	}
	return result == windows.WAIT_OBJECT_0, nil
}
