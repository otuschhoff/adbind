package sspimachine

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"

	"github.com/otuschhoff/adbind/pkg/credentialbackend"
	"github.com/otuschhoff/adbind/pkg/ldaptransport"
	"github.com/otuschhoff/adbind/pkg/stats"
	"github.com/otuschhoff/adbind/pkg/windowsplatform"
	"github.com/otuschhoff/ldap/v3"
)

const qualificationConsent = "temporary-service-and-read-only-ad"

var (
	qualificationLive    = flag.String("w19-consent", "", "Explicit temporary-service-and-read-only-ad qualification consent")
	qualificationDomain  = flag.String("w19-domain", "", "Approved canonical AD DNS domain")
	qualificationDCs     = flag.String("w19-dcs", "", "Comma-separated explicitly approved DC DNS names")
	qualificationHash    = flag.String("w19-exe-sha256", "", "Trusted SHA-256 of this qualification executable")
	qualificationService = flag.String("w19-service", "", "Internal SCM helper identity; never a production instance")
	qualificationData    = flag.String("w19-data", "", "Internal SCM helper evidence directory")
)

func qualificationHandles() (uint32, error) {
	snapshot, err := stats.Process()
	return snapshot.Handles, err
}

type qualificationObserver struct {
	mu       sync.Mutex
	record   qualificationRecord
	last     []byte
	native   *nativeSession
	closeErr error
}

func (o *qualificationObserver) timed(stage string, started time.Time) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.record.Calls = append(o.record.Calls, qualificationTiming{Stage: stage, Nanoseconds: int64(time.Since(started))})
}

func (o *qualificationObserver) acquire(ctx context.Context, opts Options) (*qualificationSession, Identity, error) {
	started := time.Now()
	defer func() { o.timed("acquire", started) }()
	owned, identity, err := (nativeProvider{}).acquire(ctx, opts)
	if owned != nil {
		o.native = owned
		o.record.Acquired = true
		o.record.Machine = identity
		return &qualificationSession{observer: o}, identity, err
	}
	return nil, identity, err
}

type qualificationSession struct{ observer *qualificationObserver }

func (s *qualificationSession) initialize(ctx context.Context, target string, input, binding []byte, seal bool) ([]byte, bool, error) {
	o := s.observer
	o.mu.Lock()
	o.record.InitializeCalls++
	mode := o.record.Case.Binding
	o.mu.Unlock()
	copyBinding := bytes.Clone(binding)
	defer clear(copyBinding)
	switch mode {
	case "missing":
		copyBinding = nil
	case "wrong":
		if len(copyBinding) == 0 {
			return nil, false, errors.New("wrong-binding fixture did not receive actual TLS bindings")
		}
		copyBinding[len(copyBinding)-1] ^= 1
	}
	if len(copyBinding) != 0 {
		o.mu.Lock()
		o.record.BindingsProvided++
		o.mu.Unlock()
	}
	started := time.Now()
	defer func() { o.timed("initialize", started) }()
	return o.native.initialize(ctx, target, input, copyBinding, seal)
}

func (s *qualificationSession) attributes(ctx context.Context) (attributes, error) {
	started := time.Now()
	defer func() { s.observer.timed("attributes", started) }()
	proof, err := s.observer.native.attributes(ctx)
	s.observer.mu.Lock()
	s.observer.record.Proof = proof
	s.observer.mu.Unlock()
	return proof, err
}

func (s *qualificationSession) wrap(body []byte, sealed bool, sequence uint32) ([]byte, error) {
	started := time.Now()
	defer func() { s.observer.timed("encrypt", started) }()
	output, err := s.observer.native.wrap(body, sealed, sequence)
	if err == nil && sealed {
		s.observer.mu.Lock()
		s.observer.record.EncryptedWrites++
		s.observer.mu.Unlock()
	}
	return output, err
}

func (s *qualificationSession) unwrap(body []byte, sequence uint32) ([]byte, bool, error) {
	started := time.Now()
	defer func() { s.observer.timed("decrypt", started) }()
	output, sealed, err := s.observer.native.unwrap(body, sequence)
	if err == nil && sealed {
		s.observer.mu.Lock()
		s.observer.record.EncryptedReads++
		clear(s.observer.last)
		s.observer.last = bytes.Clone(body)
		s.observer.mu.Unlock()
	}
	return output, sealed, err
}

func (s *qualificationSession) close() error {
	started := time.Now()
	defer func() { s.observer.timed("close", started) }()
	err := s.observer.native.close()
	s.observer.mu.Lock()
	s.observer.closeErr = errors.Join(s.observer.closeErr, err)
	s.observer.record.Closed = s.observer.closeErr == nil && s.observer.native.closed()
	clear(s.observer.last)
	s.observer.last = nil
	s.observer.mu.Unlock()
	return s.observer.closeErr
}

func runNativeQualificationCase(ctx context.Context, domain, name string, baseline uint32, test qualificationCase) qualificationRecord {
	started := time.Now()
	observer := &qualificationObserver{record: qualificationRecord{Case: test, HandlesBefore: baseline}}
	var failure error
	opts := Options{Domain: domain, DC: test.DC, ServiceName: name, Protection: "tls"}
	server := "ldap://" + test.DC + ":389"
	switch test.Transport {
	case "gss_seal":
		opts.Protection = "gss_seal"
	case "ldaps":
		server = "ldaps://" + test.DC + ":636"
	}
	var trust *tls.Config
	if opts.Protection == "tls" {
		roots, err := ldaptransport.NewTrust(nil, ldaptransport.Policy{Protection: "tls", Revocation: "none"})
		if err != nil {
			failure = err
		} else {
			trust, failure = roots.TLSConfig(test.DC)
		}
	}
	var owner *Client
	var connection *ldap.Conn
	var raw net.Conn
	if failure == nil {
		bounded, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		connection, raw, failure = dialWithFactory(bounded, opts, server, trust, nil, false,
			func(ctx context.Context, opts Options, state *tls.ConnectionState) (*Client, error) {
				observer.record.TLSVerified = state != nil && state.HandshakeComplete && len(state.VerifiedChains) > 0
				client, err := acquire(ctx, opts, state, observer)
				owner = client
				return client, err
			})
		switch {
		case test.Binding != "valid":
			var refusal *ldaptransport.SASLResultError
			switch {
			case errors.As(failure, &refusal) && refusal.ResultCode == 49:
				observer.record.RefusalCode = refusal.ResultCode
				failure = nil
			case failure == nil:
				failure = errors.New("DC accepted absent or incorrect TLS channel binding")
			}
		case failure == nil && owner != nil && connection != nil:
			failure = observer.checkProtectedRead(bounded, owner, connection, test)
		case failure == nil:
			failure = errors.New("native dial did not return its context owner and LDAP connection")
		}
	}
	if raw != nil {
		failure = errors.Join(failure, raw.Close())
	}
	if owner != nil {
		failure = errors.Join(failure, owner.DeleteSecContext())
	}
	if observer.native != nil && !observer.record.Closed {
		failure = errors.Join(failure, (&qualificationSession{observer: observer}).close())
	}
	count, err := qualificationHandles()
	failure = errors.Join(failure, err)
	observer.mu.Lock()
	defer observer.mu.Unlock()
	observer.record.Duration = time.Since(started)
	observer.record.HandlesAfter = count
	failure = errors.Join(failure, observer.closeErr)
	if failure != nil {
		observer.record.Error = failure.Error()
	}
	return observer.record
}

func (o *qualificationObserver) checkProtectedRead(ctx context.Context, owner *Client, connection *ldap.Conn, test qualificationCase) error {
	identity, err := owner.Identity()
	o.record.Identity = identity
	if err != nil {
		return err
	}
	if readErr := qualificationReadDC(ctx, connection, test.DC); readErr != nil || test.Probe == "" {
		return readErr
	}
	o.mu.Lock()
	token := bytes.Clone(o.last)
	o.mu.Unlock()
	defer clear(token)
	if len(token) < 16 {
		return errors.New("native confidentiality probe has no verified encrypted response")
	}
	if test.Probe == "tamper" {
		token[len(token)-1] ^= 1
	}
	body, err := owner.Unwrap(token)
	clear(body)
	stage, status, native := nativeFailure(err)
	o.record.ProbeRejected = native && stage == "decrypt" && (status == 0x8009030f || status == 0x80090310)
	if !o.record.ProbeRejected {
		return errors.Join(err, errors.New("native context did not prove cryptographic replay/tamper refusal"))
	}
	return nil
}

type qualificationHandler struct {
	domain, name, data string
	dcs                []string
}

func (h *qualificationHandler) Execute(_ []string, requests <-chan svc.ChangeRequest, updates chan<- svc.Status) (bool, uint32) {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	current := svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	updates <- current
	done := make(chan error, 1)
	go func() {
		cold, err := qualificationHandles()
		report := qualificationReport{ServiceName: h.name, Domain: h.domain, Error: "native handle baseline unavailable"}
		if err == nil {
			warmup, baseline, warmErr := qualificationWarmup(ctx, h.domain, h.dcs,
				func(ctx context.Context, test qualificationCase) qualificationRecord {
					return runNativeQualificationCase(ctx, h.domain, h.name, cold, test)
				})
			if warmErr != nil {
				report.Error = warmErr.Error()
			} else {
				report = runQualification(ctx, h.domain, h.name, h.dcs, func(ctx context.Context, test qualificationCase) qualificationRecord {
					return runNativeQualificationCase(ctx, h.domain, h.name, baseline, test)
				})
			}
			report.Warmup, report.BaselineHandles = warmup, baseline
		}
		key, keyErr := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows NT\CurrentVersion`, registry.QUERY_VALUE)
		if keyErr == nil {
			report.OS, _, keyErr = key.GetStringValue("ProductName")
			if keyErr == nil {
				report.Version, _, keyErr = key.GetStringValue("CurrentBuildNumber")
			}
			keyErr = errors.Join(keyErr, key.Close())
		}
		if keyErr != nil {
			report.Passed = false
			report.Error = errors.Join(errors.New("native OS evidence unavailable"), keyErr).Error()
		}
		file, fileErr := windowsplatform.OpenPrivateWritableFile(filepath.Join(h.data, "report.json"), false)
		if fileErr == nil {
			fileErr = errors.Join(json.NewEncoder(file).Encode(report), file.Sync(), file.Close())
		}
		if !report.Passed {
			err = errors.Join(err, errors.New(report.Error))
		}
		done <- errors.Join(err, fileErr)
	}()
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	checkpoint := uint32(1)
	for {
		select {
		case request := <-requests:
			switch request.Cmd {
			case svc.Stop, svc.Shutdown:
				cancel()
				current = svc.Status{State: svc.StopPending, CheckPoint: checkpoint, WaitHint: 10000}
				updates <- current
			case svc.Interrogate:
				updates <- current
			case svc.Pause, svc.Continue, svc.ParamChange, svc.NetBindAdd, svc.NetBindRemove,
				svc.NetBindEnable, svc.NetBindDisable, svc.DeviceEvent, svc.HardwareProfileChange,
				svc.PowerEvent, svc.SessionChange, svc.PreShutdown:
				// The qualification service only handles stop, shutdown, and interrogation.
			}
		case <-tick.C:
			if ctx.Err() != nil {
				checkpoint++
				current = svc.Status{State: svc.StopPending, CheckPoint: checkpoint, WaitHint: 10000}
				updates <- current
			}
		case err := <-done:
			if err != nil {
				return true, 1
			}
			return false, 0
		}
	}
}

func TestW19SCMProcess(t *testing.T) {
	if *qualificationService == "" {
		t.Skip("qualification helper requires its isolated SCM parent")
	}
	if *qualificationLive != qualificationConsent {
		t.Fatal("explicit qualification consent required")
	}
	dcs := strings.Split(*qualificationDCs, ",")
	if _, err := qualificationPlan(*qualificationDomain, *qualificationService, dcs); err != nil {
		t.Fatal(err)
	}
	if filepath.Base(*qualificationData) != "data" || filepath.Base(filepath.Dir(*qualificationData)) != *qualificationService {
		t.Fatal("qualification evidence directory differs from the isolated service")
	}
	service, err := svc.IsWindowsService()
	if err != nil || !service {
		t.Fatal("qualification helper requires actual SCM execution", err)
	}
	opts := Options{Domain: *qualificationDomain, DC: dcs[0], ServiceName: *qualificationService, Protection: "gss_seal"}
	if _, err := New(t.Context(), opts, nil); !errors.Is(err, credentialbackend.ErrUnavailable) {
		t.Fatal("qualification opened the public production gate", err)
	}
	handler := &qualificationHandler{domain: opts.Domain, name: opts.ServiceName, data: *qualificationData, dcs: dcs}
	if err := svc.Run(opts.ServiceName, handler); err != nil {
		t.Fatal(err)
	}
}

func waitForQualificationServiceDeletion(t *testing.T, manager *mgr.Mgr, name string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		check, err := manager.OpenService(name)
		if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
			return
		}
		if check != nil {
			if closeErr := check.Close(); closeErr != nil {
				t.Error(closeErr)
			}
		}
		if (err != nil && !errors.Is(err, windows.ERROR_SERVICE_MARKED_FOR_DELETE)) || time.Now().After(deadline) {
			t.Error("SCM deletion not confirmed", name, err)
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
}

func qualificationProcess(pid uint32, image, sid string) (_ windows.Handle, err error) {
	process, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.PROCESS_TERMINATE|windows.SYNCHRONIZE, false, pid)
	if err != nil {
		return 0, err
	}
	owned := process
	defer func() {
		if err != nil {
			err = errors.Join(err, windows.CloseHandle(owned))
		}
	}()
	var path [1024]uint16
	size := uint32(len(path))
	if imageNameErr := windows.QueryFullProcessImageName(process, 0, &path[0], &size); imageNameErr != nil {
		return 0, imageNameErr
	}
	if !strings.EqualFold(windows.UTF16ToString(path[:size]), image) {
		return 0, errors.New("SCM PID image differs from the task-owned executable")
	}
	var token windows.Token
	if openTokenErr := windows.OpenProcessToken(process, windows.TOKEN_QUERY, &token); openTokenErr != nil {
		return 0, openTokenErr
	}
	user, userErr := token.GetTokenUser()
	err = errors.Join(userErr, token.Close())
	if err != nil {
		return 0, err
	}
	if user == nil || user.User.Sid == nil || user.User.Sid.String() != sid {
		return 0, errors.New("SCM PID token is not the exact virtual service account")
	}
	return process, nil
}

func TestQualificationProcessOwnershipRefusesOtherImageAndToken(t *testing.T) {
	const probeEnv = "ADBIND_NATIVE_PROCESS_OWNERSHIP_PROBE"
	const measured = "Process ownership handle counts before/after 100 rejection cycles:"
	if os.Getenv(probeEnv) != "1" {
		executable, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		defer cancel()
		// Isolate process-wide counters from unrelated tests without losing race instrumentation.
		//nolint:gosec // Re-exec only the current test binary with test-runner arguments.
		command := exec.CommandContext(ctx, executable, "-test.run=^"+t.Name()+"$", "-test.count=1", "-test.v=true", "-test.timeout=30s")
		command.Env = append(os.Environ(), probeEnv+"=1", "GOMAXPROCS=1")
		output, err := command.CombinedOutput()
		if err != nil || !bytes.Contains(output, []byte(measured)) {
			t.Fatalf("isolated process ownership handle probe: %v\n%s", err, output)
		}
		t.Logf("%s", output)
		return
	}
	var path [1024]uint16
	size := uint32(len(path))
	if err := windows.QueryFullProcessImageName(windows.CurrentProcess(), 0, &path[0], &size); err != nil {
		t.Fatal(err)
	}
	image := windows.UTF16ToString(path[:size])
	sid, err := windowsplatform.ServiceSID("adbind-w19-pid-negative")
	if err != nil {
		t.Fatal(err)
	}
	checkRefusals := func() {
		for _, test := range []struct{ image, want string }{
			{image + "-other", "SCM PID image differs from the task-owned executable"},
			{image, "SCM PID token is not the exact virtual service account"},
		} {
			process, processErr := qualificationProcess(windows.GetCurrentProcessId(), test.image, sid)
			if process != 0 || processErr == nil || processErr.Error() != test.want {
				if process != 0 {
					if closeErr := windows.CloseHandle(process); closeErr != nil {
						t.Error(closeErr)
					}
				}
				t.Fatalf("want ownership rejection %q, got %v", test.want, processErr)
			}
		}
	}
	// Initialize native process/token APIs and Go runtime background handles before measuring.
	for range 10 {
		checkRefusals()
	}
	runtime.GC()
	// Sample only handles; the full process snapshot also stops the Go runtime
	// to collect heap statistics, which is not part of this test.
	proc := windows.NewLazySystemDLL("kernel32.dll").NewProc("GetProcessHandleCount")
	count := func() uint32 {
		var handles uint32
		// #nosec G103 -- The native API writes one DWORD and does not retain the pointer.
		if ok, _, countErr := proc.Call(uintptr(windows.CurrentProcess()), uintptr(unsafe.Pointer(&handles))); ok == 0 {
			t.Fatal(countErr)
		}
		return handles
	}
	// Each cycle opens two process handles and one token handle; even a single
	// leaked handle per cycle adds >=100 handles, far above transient runtime/OS
	// handle drift under -race on Windows CI runners.
	const (
		rejectionCycles       = 100
		maxRuntimeHandleDrift = 16
	)
	before := count()
	for range rejectionCycles {
		checkRefusals()
	}
	runtime.GC()
	after := count()
	if after > before+maxRuntimeHandleDrift {
		t.Fatal("refused ownership checks leaked process/token handles", before, after)
	}
	t.Logf("%s %d/%d", measured, before, after)
}

func TestW19NativeMachineQualification(t *testing.T) {
	if *qualificationLive == "" && *qualificationDomain == "" && *qualificationDCs == "" && *qualificationHash == "" {
		t.Skip("explicit elevated temporary-service/read-only-AD qualification consent required")
	}
	if *qualificationLive != qualificationConsent || !windows.GetCurrentProcessToken().IsElevated() {
		t.Fatal("qualification requires explicit scoped consent and manual elevation")
	}
	dcs := strings.Split(*qualificationDCs, ",")
	name := fmt.Sprintf("adbind-w19-%d-%d", os.Getpid(), time.Now().UnixNano())
	if _, err := qualificationPlan(*qualificationDomain, name, dcs); err != nil {
		t.Fatal(err)
	}
	wantHash, err := hex.DecodeString(*qualificationHash)
	if err != nil || len(wantHash) != sha256.Size {
		t.Fatal("trusted qualification executable SHA-256 required")
	}
	programData, err := windows.KnownFolderPath(windows.FOLDERID_ProgramData, 0)
	if err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(programData, name)
	sid, err := windowsplatform.ServiceSID(name)
	if err != nil {
		t.Fatal(err)
	}
	dir, created, err := windowsplatform.OpenManagedDirectory(root, sid, false, true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if closeDirErr := dir.Close(); closeDirErr != nil {
			t.Error(closeDirErr)
		}
	})
	if len(created) != 1 || created[0] != root {
		t.Fatal("qualification requires exclusive fresh staging ownership")
	}
	data, _, err := windowsplatform.OpenManagedDirectory(filepath.Join(root, "data"), sid, true, true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if closeDataErr := data.Close(); closeDataErr != nil {
			t.Error(closeDataErr)
		}
	})
	reportFile, err := data.OpenFile("report.json", true, true)
	if err != nil {
		t.Fatal(err)
	}
	if closeReportErr := reportFile.Close(); closeReportErr != nil {
		t.Fatal(closeReportErr)
	}
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	sourceDir, err := os.OpenRoot(filepath.Dir(executable))
	if err != nil {
		t.Fatal(err)
	}
	source, openErr := sourceDir.Open(filepath.Base(executable))
	err = errors.Join(openErr, sourceDir.Close())
	if err != nil {
		if source != nil {
			err = errors.Join(err, source.Close())
		}
		t.Fatal(err)
	}
	target, err := dir.OpenExecutable("qualification.test.exe", true)
	if err != nil {
		t.Fatal(errors.Join(err, source.Close()))
	}
	image := filepath.Join(root, "qualification.test.exe")
	safeImageCleanup := true
	t.Cleanup(func() {
		if !safeImageCleanup {
			t.Error("preserving owned executable for explicit SCM recovery", image)
			return
		}
		deadline := time.Now().Add(5 * time.Second)
		for {
			removeImageErr := os.Remove(image)
			if removeImageErr == nil || errors.Is(removeImageErr, os.ErrNotExist) {
				return
			}
			if (!errors.Is(removeImageErr, windows.ERROR_SHARING_VIOLATION) && !errors.Is(removeImageErr, windows.ERROR_ACCESS_DENIED)) || time.Now().After(deadline) {
				t.Error("owned executable cleanup", image, removeImageErr)
				return
			}
			time.Sleep(25 * time.Millisecond)
		}
	})
	hash := sha256.New()
	count, copyErr := io.Copy(io.MultiWriter(target, hash), io.LimitReader(source, 64<<20+1))
	err = errors.Join(copyErr, source.Close(), target.Sync(), target.Close())
	if err != nil || count > 64<<20 || !bytes.Equal(hash.Sum(nil), wantHash) {
		t.Fatal("task-owned executable copy failed trusted-hash verification", err)
	}
	manager, err := mgr.Connect()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if disconnectErr := manager.Disconnect(); disconnectErr != nil {
			t.Error(disconnectErr)
		}
	})
	service, err := manager.CreateService(name, image, mgr.Config{
		ServiceType: windows.SERVICE_WIN32_OWN_PROCESS,
		StartType:   mgr.StartManual, ErrorControl: mgr.ErrorNormal, ServiceStartName: `NT SERVICE\` + name,
	},
		"-test.run=^TestW19SCMProcess$", "-test.timeout=120s", "-w19-consent="+qualificationConsent,
		"-w19-domain="+*qualificationDomain, "-w19-dcs="+*qualificationDCs, "-w19-service="+name,
		"-w19-data="+filepath.Join(root, "data"))
	if err != nil {
		t.Fatal(err)
	}
	safeImageCleanup = false
	var process windows.Handle
	t.Cleanup(func() {
		deadline := time.Now().Add(10 * time.Second)
		stopped := false
		for time.Now().Before(deadline) {
			status, statusErr := service.Query()
			if statusErr != nil {
				t.Error("cleanup SCM query", name, statusErr)
				break
			}
			if process == 0 && status.ProcessId != 0 && status.State != svc.Stopped {
				var processErr error
				process, processErr = qualificationProcess(status.ProcessId, image, sid)
				if processErr != nil {
					t.Error("refusing cleanup of an unverified SCM PID", processErr)
					break
				}
			}
			if status.State == svc.Stopped {
				stopped = true
				break
			}
			if status.State == svc.Running {
				if _, stopErr := service.Control(svc.Stop); stopErr != nil {
					t.Error("cleanup SCM stop", name, stopErr)
					break
				}
			}
			time.Sleep(50 * time.Millisecond)
		}
		if !stopped && process != 0 {
			t.Error("qualification watchdog required forced termination; native shutdown is not qualified")
			if terminateErr := windows.TerminateProcess(process, 1); terminateErr != nil {
				t.Error(terminateErr)
			}
			if result, waitErr := windows.WaitForSingleObject(process, 5000); waitErr != nil || result != windows.WAIT_OBJECT_0 {
				t.Error("forced owned-process shutdown failed", result, waitErr)
			}
		}
		if !stopped {
			status, statusAfterStopErr := service.Query()
			stopped = statusAfterStopErr == nil && status.State == svc.Stopped
		}
		if stopped {
			if deleteServiceErr := service.Delete(); deleteServiceErr != nil {
				t.Error("cleanup SCM delete", name, deleteServiceErr)
			} else {
				safeImageCleanup = true
			}
		} else {
			t.Error("SCM recovery required; preserve evidence and remove only this instance", name)
		}
		if process != 0 {
			if result, waitProcessErr := windows.WaitForSingleObject(process, 5000); waitProcessErr != nil || result != windows.WAIT_OBJECT_0 {
				t.Error("owned service process did not exit", result, waitProcessErr)
			}
			if closeProcessErr := windows.CloseHandle(process); closeProcessErr != nil {
				t.Error(closeProcessErr)
			}
		}
		if closeServiceErr := service.Close(); closeServiceErr != nil {
			t.Error(closeServiceErr)
		}
		if safeImageCleanup {
			waitForQualificationServiceDeletion(t, manager, name)
		}
		t.Log("qualification evidence retained", filepath.Join(root, "data", "report.json"))
	})
	config, err := service.Config()
	if err != nil {
		t.Fatal(err)
	}
	config.SidType = windows.SERVICE_SID_TYPE_UNRESTRICTED
	config.Description = "adbind W19 isolated read-only qualification"
	if updateConfigErr := service.UpdateConfig(config); updateConfigErr != nil {
		t.Fatal(updateConfigErr)
	}
	if startServiceErr := service.Start(); startServiceErr != nil {
		t.Fatal(startServiceErr)
	}
	deadline := time.Now().Add(150 * time.Second)
	var finalStatus svc.Status
	for {
		status, startStatusErr := service.Query()
		if startStatusErr != nil {
			t.Fatal(startStatusErr)
		}
		if status.ProcessId != 0 && process == 0 && status.State != svc.Stopped {
			var processErr error
			process, processErr = qualificationProcess(status.ProcessId, image, sid)
			if processErr != nil {
				t.Fatal(processErr)
			}
		}
		if status.State == svc.Stopped {
			finalStatus = status
			if status.Win32ExitCode != 0 || status.ServiceSpecificExitCode != 0 {
				t.Log("native service returned failure", status.Win32ExitCode, status.ServiceSpecificExitCode)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("qualification wall-clock watchdog expired")
		}
		time.Sleep(25 * time.Millisecond)
	}
	file, err := data.OpenFile("report.json", false, true)
	if err != nil {
		t.Fatal(err)
	}
	var report qualificationReport
	decoder := json.NewDecoder(io.LimitReader(file, 1<<20))
	decoder.DisallowUnknownFields()
	decodeErr := decoder.Decode(&report)
	if decodeErr == nil {
		var extra json.RawMessage
		if decodeExtraErr := decoder.Decode(&extra); !errors.Is(decodeExtraErr, io.EOF) {
			decodeErr = errors.Join(decodeExtraErr, errors.New("native evidence contains trailing data"))
		}
	}
	if closeReportErr := errors.Join(decodeErr, file.Close()); closeReportErr != nil {
		t.Fatal("native evidence unavailable", closeReportErr)
	}
	body, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	t.Log(string(body))
	if !report.Passed || report.ServiceName != name || report.Domain != *qualificationDomain || report.OS == "" || report.Version == "" ||
		finalStatus.Win32ExitCode != 0 || finalStatus.ServiceSpecificExitCode != 0 {
		t.Fatal("native qualification failed; review retained evidence", report.Error)
	}
	plan, _ := qualificationPlan(*qualificationDomain, name, dcs)
	if len(report.Warmup) != len(dcs)*9 {
		t.Fatal("native evidence omitted required cold-initialization settlement")
	}
	index := 0
	var firstCycleHandles uint32
	for cycle := 0; cycle < 3; cycle++ {
		for _, dc := range dcs {
			for _, transport := range []string{"starttls", "ldaps", "gss_seal"} {
				record := report.Warmup[index]
				index++
				expected := qualificationCase{DC: dc, Transport: transport, Binding: "valid", Repeat: cycle}
				if record.Case != expected || record.Machine.ServiceSID != sid {
					t.Fatal("native warmup did not preserve exact case and virtual-account ownership")
				}
				check := record
				check.HandlesBefore = check.HandlesAfter
				if err := validateQualificationRecord(check, report.Domain); err != nil {
					t.Fatal(err)
				}
			}
		}
		end := report.Warmup[index-1].HandlesAfter
		if cycle == 0 {
			firstCycleHandles = end
		} else if uint64(end) > uint64(firstCycleHandles)+16 {
			t.Fatal("native initialization did not settle within its fixed warmup bound")
		}
	}
	if report.BaselineHandles != report.Warmup[len(report.Warmup)-1].HandlesAfter {
		t.Fatal("native evidence moved the measured campaign baseline")
	}
	if len(report.Records) != len(plan) {
		t.Fatal("native evidence omitted required cases")
	}
	for index, record := range report.Records {
		if record.Case != plan[index] {
			t.Fatal("native evidence reordered or replaced a required case")
		}
		if record.Machine.ServiceSID != sid {
			t.Fatal("native evidence did not retain the exact virtual-account identity")
		}
		if record.HandlesBefore != report.BaselineHandles {
			t.Fatal("native evidence moved the fixed campaign handle baseline")
		}
		if record.Case.Binding == "valid" && record.Identity != report.Warmup[len(report.Warmup)-1].Identity {
			t.Fatal("native evidence transferred computer-object authority after warmup")
		}
		if err := validateQualificationRecord(record, report.Domain); err != nil {
			t.Fatal(err)
		}
	}
}
