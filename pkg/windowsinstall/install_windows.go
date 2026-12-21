package windowsinstall

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"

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
	logger *logging.Logger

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
func Enable(ctx context.Context, appLogger *logging.Logger, opts Options) (Result, error) {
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
	return enableNative(ctx, appLogger, opts, paths, nil)
}

func enableNative(ctx context.Context, appLogger *logging.Logger, opts Options, paths windowsplatform.Paths, after func(string) error) (_ Result, err error) {
	if ctx == nil {
		return Result{}, errors.New("service enable requires a context")
	}
	timeout := opts.Timeout
	if timeout == 0 {
		timeout = maxProvisioningTimeout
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
	plan, err := Prepare(appLogger, opts, paths, shortName, read)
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
		logger: appLogger,
		plan:   plan, manager: manager, directories: make(map[string]*windowsplatform.ManagedDirectory),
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
	if status.State != svc.Running {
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
		if inspectErr := n.inspectPreviousInstallation(marker); inspectErr != nil {
			return inspectErr
		}
	case !errors.Is(err, os.ErrNotExist):
		return fmt.Errorf("inspect installation ownership: %w", err)
	default:
		for _, path := range []string{n.plan.Paths.DataDir, n.plan.Paths.InstallDir} {
			if _, statErr := os.Lstat(path); !errors.Is(statErr, os.ErrNotExist) {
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
	return n.inspectPreviousService()
}

func (n *nativeInstall) inspectPreviousInstallation(marker string) error {
	data, err := n.readManaged(marker, false)
	if err != nil {
		return err
	}
	defer clear(data)
	if len(data) > 64<<10 {
		return errors.New("installation manifest exceeds its size bound")
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	var previous installation
	if err := decoder.Decode(&previous); err != nil {
		return errors.New("invalid installation ownership manifest")
	}
	if decoder.Decode(new(any)) != io.EOF || previous.Owner != owner || previous.Name != n.plan.Name ||
		previous.SID != n.next.SID || previous.Generation == 0 || len(previous.Files) < 3 || len(previous.Files) > 12 {
		return errors.New("refusing an unrelated or invalid installation manifest")
	}
	if err := validateStoredCredentials(previous.Credentials); err != nil {
		return err
	}
	executable := filepath.Join(n.plan.Paths.InstallDir, "adbind.exe")
	for _, required := range []string{n.plan.Paths.Config, n.plan.Paths.Keytab, executable} {
		if previous.Files[required] == "" {
			return errors.New("installation ownership omits required credential, configuration or executable input")
		}
	}
	n.prior, n.next.Generation = &previous, previous.Generation+1
	if n.next.Generation == 0 {
		return errors.New("installation generation exhausted")
	}
	for path, expected := range previous.Files {
		if err := n.inspectPreviousFile(path, expected, executable, previous.Credentials); err != nil {
			return err
		}
	}
	return nil
}

func (n *nativeInstall) inspectPreviousFile(path, expected, executable string, credentials *credentialbackend.Identity) error {
	if !n.allowedFile(path) || len(expected) != 64 {
		return errors.New("installation manifest contains an unmanaged file")
	}
	body, err := n.readManaged(path, strings.EqualFold(path, executable))
	if err != nil {
		return err
	}
	defer clear(body)
	actual := digest(body)
	if path == n.plan.Paths.Config {
		cfg, err := config.ParseConfigPlan(n.logger, body)
		if err != nil {
			return fmt.Errorf("parse previously installed configuration: %w", err)
		}
		if err := validateCredentialManifest(credentials, cfg); err != nil {
			return err
		}
	}
	if actual != expected {
		return errors.New("managed file differs from the owned installation generation")
	}
	return nil
}

func (n *nativeInstall) inspectPreviousService() error {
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
	if status.State != svc.Running && status.State != svc.Stopped {
		return errors.New("service is transitioning; retry enable after it settles")
	}
	n.oldRunning = status.State == svc.Running
	return n.inspectPreviousRecovery(service)
}

func (n *nativeInstall) inspectPreviousRecovery(service *mgr.Service) error {
	var err error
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
