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
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"

	"github.com/otuschhoff/adbind/pkg/logging"
	"github.com/otuschhoff/adbind/pkg/windowsplatform"
	"github.com/otuschhoff/adbind/pkg/windowsservice"
)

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
	if writeErr := writeStagedFile(handle, file.body); writeErr != nil {
		return writeErr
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

func writeStagedFile(handle *os.File, body []byte) error {
	nWritten, writeErr := handle.Write(body)
	if writeErr == nil && nWritten != len(body) {
		writeErr = io.ErrShortWrite
	}
	return errors.Join(writeErr, handle.Sync(), handle.Close())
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
		"--state-dir", n.plan.Paths.StateDir, "--name", n.plan.Name, "--generation", strconv.FormatUint(n.next.Generation, 10),
	}
	if verify {
		args = append(args, "--verify-credentials")
	}
	quoted := make([]string, 0, len(args))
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
	if status.State != svc.Running {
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
