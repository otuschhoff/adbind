package windowsinstall

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"

	"github.com/otuschhoff/adbind/pkg/windowsplatform"
)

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
	if err := validateInstallationMutexDACL(actual); err != nil {
		return nil, errors.Join(err, windows.CloseHandle(handle))
	}
	return waitInstallationMutex(ctx, handle)
}

func validateInstallationMutexDACL(actual *windows.SECURITY_DESCRIPTOR) error {
	acl, _, err := actual.DACL()
	if err != nil || acl == nil || acl.AceCount != installationMutexACECount {
		return errors.Join(errors.New("installer mutex has an unexpected DACL"), err)
	}
	grants, err := windowsplatform.ExplicitAllowGrants(acl)
	if err != nil {
		return fmt.Errorf("read installation mutex grants: %w", err)
	}
	for _, sid := range [...]string{"S-1-5-18", "S-1-5-32-544"} {
		grant, ok := grants[sid]
		if !ok || grant.Flags != 0 || grant.Mask != windows.GENERIC_ALL && grant.Mask != 0x1f0001 {
			return errors.New("installer mutex grants unexpected access")
		}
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

func nativeStatus(service *mgr.Service) (svc.Status, error) {
	status, err := service.Query()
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
		if status.State == want {
			return nil
		}
		if want == svc.Running && status.State == svc.Stopped {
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
		stopped, err := advanceServiceStop(service, status.State, process)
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

func advanceServiceStop(service *mgr.Service, state svc.State, process windows.Handle) (bool, error) {
	if state == svc.Stopped {
		return serviceProcessExited(process)
	}
	if state == svc.Running {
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
