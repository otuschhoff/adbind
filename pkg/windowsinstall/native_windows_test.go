package windowsinstall

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc/mgr"

	"github.com/otuschhoff/adbind/pkg/logging"
	"github.com/otuschhoff/adbind/pkg/netutil"
	"github.com/otuschhoff/adbind/pkg/windowsplatform"
)

var (
	nativeBinary = flag.String("w14-binary", "", "Explicit isolated qualifier adbind executable")
	nativeKeytab = flag.String("w14-keytab", "", "Explicit secured temporary lab-keytab copy")
	nativeDomain = flag.String("w14-domain", "", "Approved read-only lab AD domain")
	privateStage = flag.String("w14-stage", "", "Private temporary SSH staging directory to prepare")
)

func TestW14PrepareStage(t *testing.T) {
	if *privateStage == "" {
		t.Skip("explicit staging path required")
	}
	if err := windowsplatform.PreparePrivateDirectory(*privateStage); err != nil {
		t.Fatal(err)
	}
}

func nativeName(t *testing.T) string {
	t.Helper()
	var value [8]byte
	if _, err := rand.Read(value[:]); err != nil {
		t.Fatal(err)
	}
	return "adbind-w14-" + hex.EncodeToString(value[:])
}

func nativeCleanup(t *testing.T, name string) {
	t.Helper()
	manager, err := mgr.Connect()
	if err != nil {
		t.Error(err)
		return
	}
	defer checkFixtureClose(t, "disconnect fixture SCM manager", manager.Disconnect)
	service, err := manager.OpenService(name)
	if err == nil {
		ctx, cancel := context.WithTimeout(context.Background(), 35*time.Second)
		err = stopService(ctx, service)
		cancel()
		if err != nil {
			checkFixtureClose(t, "close fixture service handle", service.Close)
			t.Error("cleanup stop", err)
			return
		}
		err = errors.Join(service.Delete(), service.Close())
		if err != nil {
			t.Error("cleanup delete", err)
			return
		}
	} else if !errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		t.Error(err)
		return
	}
	if _, inspectEventLogErr := logging.InspectEventLogSource(name); inspectEventLogErr == nil {
		if removeEventLogErr := logging.RemoveEventLogSource(name); removeEventLogErr != nil {
			t.Error(removeEventLogErr)
			return
		}
	} else if !errors.Is(inspectEventLogErr, windows.ERROR_FILE_NOT_FOUND) {
		t.Error(inspectEventLogErr)
		return
	}
	paths, err := instancePaths(name)
	if err != nil {
		t.Error(err)
		return
	}
	for _, path := range []string{paths.InstallDir, paths.DataDir} {
		if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		err := removeCreatedDirectory(ctx, path)
		cancel()
		if err != nil {
			t.Error("cleanup owned root", err)
		}
	}
}

func TestW14NativeInstallUpdateRollbackAndLiveIdentity(t *testing.T) {
	if *nativeBinary == "" || *nativeKeytab == "" || *nativeDomain == "" {
		t.Skip("explicit isolated live qualification inputs required")
	}
	if !windows.GetCurrentProcessToken().IsElevated() {
		t.Fatal("native qualification requires elevation")
	}
	if filepath.Base(*nativeKeytab) != "lab.keytab" || !strings.Contains(filepath.Dir(*nativeKeytab), "adbind-w14-") {
		t.Fatal("qualification requires a task-owned temporary lab-keytab copy")
	}
	current, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	descriptor, err := windows.SecurityDescriptorFromString("O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;" + current.User.Sid.String() + ")")
	if err != nil {
		t.Fatal(err)
	}
	ownerSID, _, err := descriptor.Owner()
	if err != nil {
		t.Fatal(err)
	}
	acl, _, err := descriptor.DACL()
	if err != nil {
		t.Fatal(err)
	}
	if setSecurityErr := windows.SetNamedSecurityInfo(*nativeKeytab, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		ownerSID, nil, acl, nil); setSecurityErr != nil {
		t.Fatal("secure qualification source copy", setSecurityErr)
	}
	source, err := netutil.ReadPrivateFile(*nativeKeytab, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(source)
	root := filepath.Join(t.TempDir(), "private")
	if prepareDirectoryErr := windowsplatform.PreparePrivateDirectory(root); prepareDirectoryErr != nil {
		t.Fatal(prepareDirectoryErr)
	}
	path := filepath.Join(root, "source.yaml")
	body := "runtime:\n  profile: windows_proxy\ndomain:\n  dns_domain: " + *nativeDomain +
		"\nldap:\n  use_tls: false\n  protection: gss_seal\nlisteners:\n  dns:\n    port: 10053\n  kerberos:\n    port: 10088\n  ldap:\n    port: 10389\n"
	if writeFileErr := os.WriteFile(path, []byte(body), 0o600); writeFileErr != nil {
		t.Fatal(writeFileErr)
	}
	name := nativeName(t)
	originalName := name
	t.Cleanup(func() { nativeCleanup(t, name) })
	opts := Options{Name: name, Config: path, Binary: *nativeBinary, Keytab: *nativeKeytab, Timeout: 30 * time.Second, RequireReady: true}
	t.Logf("isolated service/provider: %s", name)
	paths, err := instancePaths(name)
	if err != nil {
		t.Fatal(err)
	}
	qualifyNativeNegativeInputs(t, opts, root, body)
	qualifyNativeDegradedReadiness(t, opts)
	var stages []string
	start := time.Now()
	result, err := enableNative(t.Context(), nil, opts, paths, func(stage string) error { stages = append(stages, stage); return nil })
	if err != nil {
		t.Fatal("initial enable", err)
	}
	if result.Status == nil || !result.Status.CredentialsVerified || result.Status.Generation != 1 || result.Status.Readiness != "ready" {
		t.Fatal("initial service did not verify actual-identity credentials")
	}
	if time.Since(start) > 30*time.Second {
		t.Fatal("initial identity verification exceeded the provisioning budget")
	}
	sid, err := windowsplatform.ServiceSID(name)
	if err != nil || result.Status.ServiceSID != sid {
		t.Fatal("wrong actual virtual-account SID", err)
	}
	if readDeniedErr := ordinaryReadDenied([]string{
		paths.Config, paths.Keytab, filepath.Join(paths.InstallDir, "adbind.exe"),
		filepath.Join(filepath.Dir(paths.Keytab), "ldap-server.key"), paths.DataDir, paths.InstallDir, filepath.Dir(paths.Keytab),
	}); readDeniedErr != nil {
		t.Fatal("ordinary-user ACL qualification", readDeniedErr)
	}
	opts.Keytab = ""
	opts.Config = paths.Config
	result, err = enableNative(t.Context(), nil, opts, paths, nil)
	if err != nil || result.Status == nil || result.Status.Generation != 2 || !result.Status.CredentialsVerified {
		t.Fatalf("owned reenable failed: %v", err)
	}
	opts.Config = path
	priorConfig, err := netutil.ReadRegularFile(paths.Config, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(priorConfig)
	priorState := captureNativeInstallation(t, name, paths)
	cause := errors.New("native injected mutation failure")
	for _, stage := range stages {
		t.Run("update-rollback-"+filepath.Base(stage), func(t *testing.T) {
			_, enableErr := enableNative(t.Context(), nil, opts, paths, func(current string) error {
				if current == stage {
					return cause
				}
				return nil
			})
			var incomplete *RollbackError
			if !errors.Is(enableErr, cause) || errors.As(enableErr, &incomplete) {
				t.Fatalf("incomplete native update rollback: %v", enableErr)
			}
			actual, readConfigErr := netutil.ReadRegularFile(paths.Config, 1<<20)
			if readConfigErr != nil {
				t.Fatal(readConfigErr)
			}
			defer clear(actual)
			if !bytes.Equal(actual, priorConfig) {
				t.Fatal("update rollback changed prior configuration")
			}
			assertNativeInstallation(t, priorState, captureNativeInstallation(t, name, paths))
		})
	}
	qualifyNativeObsoleteInputs(t, opts, paths, root, body)
	nativeCleanup(t, name)
	for _, stage := range stages {
		t.Run("new-install-rollback-"+filepath.Base(stage), func(t *testing.T) {
			name := nativeName(t)
			t.Cleanup(func() { nativeCleanup(t, name) })
			opts := Options{Name: name, Config: path, Binary: *nativeBinary, Keytab: *nativeKeytab, Timeout: 30 * time.Second}
			paths, instancePathsErr := instancePaths(name)
			if instancePathsErr != nil {
				t.Fatal(instancePathsErr)
			}
			// Directory stage names include the instance root; match their suffix.
			point := strings.Replace(stage, originalName, name, 1)
			_, enableErr := enableNative(t.Context(), nil, opts, paths, func(current string) error {
				if current == point {
					return cause
				}
				return nil
			})
			var incomplete *RollbackError
			if !errors.Is(enableErr, cause) || errors.As(enableErr, &incomplete) {
				t.Fatalf("incomplete new-install rollback at %s: %v", point, enableErr)
			}
			for _, root := range []string{paths.InstallDir, paths.DataDir} {
				if _, statRootErr := os.Lstat(root); !errors.Is(statRootErr, os.ErrNotExist) {
					t.Fatal("new root survived rollback", root, statRootErr)
				}
			}
		})
	}
	after, err := netutil.ReadPrivateFile(*nativeKeytab, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(after)
	if !bytes.Equal(source, after) {
		t.Fatal("source credential bytes changed")
	}
}

func ordinaryReadDenied(paths []string) (err error) {
	var original windows.Token
	err = windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_DUPLICATE|windows.TOKEN_QUERY, &original)
	if err != nil {
		return err
	}
	defer func() {
		if closeErr := original.Close(); closeErr != nil {
			err = errors.Join(err, fmt.Errorf("close original fixture token: %w", closeErr))
		}
	}()
	administrators, err := windows.StringToSid("S-1-5-32-544")
	if err != nil {
		return err
	}
	disabled := windows.SIDAndAttributes{Sid: administrators}
	var linked windows.Token
	procedure := windows.NewLazySystemDLL("advapi32.dll").NewProc("CreateRestrictedToken")
	// #nosec G103 -- CreateRestrictedToken reads one typed SID entry and writes one token handle.
	ok, _, callErr := procedure.Call(uintptr(original), 1, 1, uintptr(unsafe.Pointer(&disabled)), 0, 0, 0, 0, uintptr(unsafe.Pointer(&linked)))
	if ok == 0 {
		return callErr
	}
	defer func() {
		if closeErr := linked.Close(); closeErr != nil {
			err = errors.Join(err, fmt.Errorf("close linked fixture token: %w", closeErr))
		}
	}()
	var impersonation windows.Token
	if duplicateErr := windows.DuplicateTokenEx(linked, windows.TOKEN_QUERY|windows.TOKEN_IMPERSONATE, nil,
		windows.SecurityImpersonation, windows.TokenImpersonation, &impersonation); duplicateErr != nil {
		return duplicateErr
	}
	defer func() {
		if closeErr := impersonation.Close(); closeErr != nil {
			err = errors.Join(err, fmt.Errorf("close fixture impersonation token: %w", closeErr))
		}
	}()
	done := make(chan error, 1)
	go func() {
		runtime.LockOSThread()
		if err := windows.SetThreadToken(nil, impersonation); err != nil {
			done <- err
			runtime.UnlockOSThread()
			return
		}
		var failure error
		for _, path := range paths {
			text, err := windows.UTF16PtrFromString(path)
			if err != nil {
				failure = err
				break
			}
			for _, right := range []uint32{
				windows.GENERIC_READ, windows.FILE_WRITE_DATA, windows.FILE_APPEND_DATA,
				windows.DELETE, windows.WRITE_DAC, windows.WRITE_OWNER,
			} {
				handle, err := windows.CreateFile(text, right,
					windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING,
					windows.FILE_FLAG_OPEN_REPARSE_POINT|windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
				if err == nil {
					failure = errors.Join(errors.New("ordinary user could read or replace a managed input"), windows.CloseHandle(handle))
					break
				}
				if !errors.Is(err, windows.ERROR_ACCESS_DENIED) {
					failure = err
					break
				}
			}
			if failure != nil {
				break
			}
		}
		if err := windows.RevertToSelf(); err != nil {
			done <- errors.Join(failure, err)
			return // A locked impersonated thread must not return to the pool.
		}
		runtime.UnlockOSThread()
		done <- failure
	}()
	return <-done
}
