//go:build linux

package adbind

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/internal/querytest"
	"github.com/otuschhoff/adbind/pkg/config"
	"github.com/otuschhoff/adbind/pkg/reconfigure"
)

type deploymentFixture struct {
	engine      *linuxEngine
	calls       atomic.Int64
	unavailable atomic.Bool
}

func deploymentRuntime(t *testing.T, profile, kind, path string, conflict bool) *deploymentFixture {
	t.Helper()
	cfg, _ := runtimeFixture(t, false, false)
	cfg.IdentityQueries = &config.IdentityQueriesConfig{Endpoints: []config.QueryEndpointConfig{
		{Name: "deployment", Kind: kind, Enabled: true, Profile: profile, Path: path, Mode: "0666"},
	}}
	if kind == "userdb" {
		cfg.IdentityQueries.Endpoints[0].Name = "userdb"
	}
	source := &linuxFixtureSource{cfg: cfg.Snapshot(), version: 1}
	fixture := &deploymentFixture{}
	factory := func(engine *linuxEngine) reconfigure.Prepare {
		return func(_ context.Context, candidate *config.Config) (reconfigure.Candidate, error) {
			result, err := fixtureGeneration(engine, candidate, true)
			if err != nil {
				return result, err
			}
			service, backend := querytest.New(t)
			backend.Calls = &fixture.calls
			backend.Users[0].Gecos = "adbind-candidate"
			backend.Before = func(ctx context.Context) error {
				if fixture.unavailable.Load() {
					return errors.New("deployment synthetic source unavailable")
				}
				return ctx.Err()
			}
			result.Queries = service
			return result, nil
		}
	}
	var err error
	fixture.engine, err = startLinuxEngine(t.Context(), cfg, linuxRuntimeOptions{
		StateDirectory: filepath.Join(privateFixtureDirectory(t), "instance"), Source: source.read, Factory: factory,
	})
	if conflict {
		if err == nil {
			deploymentClose(t, fixture)
			t.Fatal("candidate took over an original provider's socket")
		}
		if !strings.Contains(err.Error(), "path already exists; refusing ownership") {
			t.Fatal("candidate conflict did not fail at the ownership fence", err)
		}
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if err := fixture.engine.Close(ctx); err != nil {
			t.Error(err)
		}
	})
	waitLinux(t, func() bool { return fixture.engine.Snapshot().Readiness == "ready" }, "deployment candidate readiness")
	return fixture
}

func deploymentWrite(t *testing.T, root *os.Root, name, body string) {
	t.Helper()
	if err := root.WriteFile(name, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func deploymentNSSConfig(t *testing.T, provider string) {
	t.Helper()
	deploymentWrite(t, openLinuxFixtureRoot(t, "/etc"), "nsswitch.conf",
		"passwd: "+provider+"\ngroup: "+provider+"\nshadow: files\nhosts: files\nservices: files\n")
}

func deploymentNSSCommand(ctx context.Context, kind, name string) (*exec.Cmd, error) {
	if kind == "passwd" {
		return deploymentPasswdCommand(ctx, name)
	}
	if kind == "group" {
		switch name {
		case "extra@example.test":
			return exec.CommandContext(ctx, "/work/nss-client", "group", "extra@example.test"), nil
		case `EXAMPLE\extra`:
			return exec.CommandContext(ctx, "/work/nss-client", "group", `EXAMPLE\extra`), nil
		}
	}
	return nil, fmt.Errorf("unsupported deployment NSS lookup %q %q", kind, name)
}

func deploymentPasswdCommand(ctx context.Context, name string) (*exec.Cmd, error) {
	switch name {
	case "alice@example.test":
		return exec.CommandContext(ctx, "/work/nss-client", "passwd", "alice@example.test"), nil
	case "bob@example.test":
		return exec.CommandContext(ctx, "/work/nss-client", "passwd", "bob@example.test"), nil
	case "lq-fallback@example.test":
		return exec.CommandContext(ctx, "/work/nss-client", "passwd", "lq-fallback@example.test"), nil
	case "absent@example.test":
		return exec.CommandContext(ctx, "/work/nss-client", "passwd", "absent@example.test"), nil
	case `EXAMPLE\alice`:
		return exec.CommandContext(ctx, "/work/nss-client", "passwd", `EXAMPLE\alice`), nil
	case `EXAMPLE\bob`:
		return exec.CommandContext(ctx, "/work/nss-client", "passwd", `EXAMPLE\bob`), nil
	case `EXAMPLE\lq-fallback`:
		return exec.CommandContext(ctx, "/work/nss-client", "passwd", `EXAMPLE\lq-fallback`), nil
	default:
		return nil, fmt.Errorf("unsupported deployment passwd lookup %q", name)
	}
}

func TestDeploymentNSSCommandAllowsOnlyFixtureLookups(t *testing.T) {
	for _, pair := range [][2]string{
		{"passwd", "alice@example.test"},
		{"passwd", "bob@example.test"},
		{"passwd", "lq-fallback@example.test"},
		{"passwd", "absent@example.test"},
		{"passwd", `EXAMPLE\alice`},
		{"passwd", `EXAMPLE\bob`},
		{"passwd", `EXAMPLE\lq-fallback`},
		{"group", "extra@example.test"},
		{"group", `EXAMPLE\extra`},
	} {
		cmd, err := deploymentNSSCommand(t.Context(), pair[0], pair[1])
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(cmd.Args, []string{"/work/nss-client", pair[0], pair[1]}) {
			t.Fatalf("incorrect command for %q: %q", pair, cmd.Args)
		}
	}
	for _, pair := range [][2]string{
		{"passwd", "unknown@example.test"}, {"group", "alice@example.test"}, {"unknown", "alice@example.test"},
	} {
		if cmd, err := deploymentNSSCommand(t.Context(), pair[0], pair[1]); cmd != nil || err == nil {
			t.Fatalf("unexpected command for %q: %v, %v", pair, cmd, err)
		}
	}
}

func deploymentNSS(t *testing.T, kind, name string, uid uint32, bypass bool) deploymentNSSResult {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	command, err := deploymentNSSCommand(ctx, kind, name)
	if err != nil {
		t.Fatal(err)
	}
	command.Env = append(os.Environ(), "SSS_NSS_USE_MEMCACHE=YES")
	if bypass {
		command.Env = append(command.Env, "SSS_NSS_USE_MEMCACHE=NO")
	}
	command.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uid, Gid: uid}}
	output, err := command.CombinedOutput()
	if err != nil {
		t.Fatalf("public libc %s %q uid=%d: %v\n%s", kind, name, uid, err, output)
	}
	var result deploymentNSSResult
	if err := json.Unmarshal(output, &result); err != nil {
		t.Fatalf("invalid public libc reply: %v: %s", err, output)
	}
	return result
}

func deploymentStream(t *testing.T) func(string) deploymentNSSResult {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	command := exec.CommandContext(ctx, "/work/nss-client", "passwd", "alice@example.test", "stream")
	command.Stderr = os.Stderr
	command.Env = append(os.Environ(), "SSS_NSS_USE_MEMCACHE=YES")
	command.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 65534, Gid: 65534}}
	input, err := command.StdinPipe()
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	output, err := command.StdoutPipe()
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	if err := command.Start(); err != nil {
		cancel()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		defer cancel()
		if err := input.Close(); err != nil {
			t.Errorf("close input: %v", err)
		}
		done := make(chan error, 1)
		go func() { done <- command.Wait() }()
		select {
		case err := <-done:
			if err != nil {
				t.Error("persistent NSS caller", err)
			}
		case <-time.After(2 * time.Second):
			cancel()
			if err := <-done; err != nil {
				t.Error("persistent NSS caller after cancellation", err)
			}
			t.Error("persistent NSS caller failed to drain")
		}
	})
	decoder := json.NewDecoder(output)
	return func(operation string) deploymentNSSResult {
		t.Helper()
		if _, err := io.WriteString(input, operation+"\n"); err != nil {
			t.Fatal(err)
		}
		var result deploymentNSSResult
		done := make(chan error, 1)
		go func() { done <- decoder.Decode(&result) }()
		select {
		case err := <-done:
			if err != nil {
				t.Fatal("persistent NSS result", err)
			}
		case <-time.After(3 * time.Second):
			cancel()
			if err := <-done; err != nil {
				t.Error("persistent NSS result after cancellation", err)
			}
			t.Fatal("persistent NSS lookup exceeded its deadline")
		}
		return result
	}
}

func deploymentSocketAbsent(t *testing.T, path string) {
	t.Helper()
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatal("expected an unowned, absent deployment socket", path, err)
	}
}

func deploymentRestoreSocket(t *testing.T, parked, stock string) {
	t.Helper()
	deploymentSocketAbsent(t, stock)
	if err := os.Rename(parked, stock); err != nil {
		t.Fatal(err)
	}
}

func deploymentWaitSocket(t *testing.T, path string) {
	t.Helper()
	waitLinux(t, func() bool {
		connection, err := net.DialTimeout("unix", path, 100*time.Millisecond)
		if err != nil {
			return false
		}
		if err := connection.Close(); err != nil {
			t.Fatal(err)
		}
		return true
	}, "live deployment provider listener")
}

func deploymentOriginalDirectories(t *testing.T, id string) {
	t.Helper()
	passwd, err := os.ReadFile("/etc/passwd")
	if err != nil {
		t.Fatal(err)
	}
	uid, gid := -1, -1
	for _, line := range strings.Split(string(passwd), "\n") {
		fields := strings.Split(line, ":")
		if len(fields) != 7 || fields[0] != "sssd" {
			continue
		}
		uid, err = strconv.Atoi(fields[2])
		if err != nil {
			t.Fatal(err)
		}
		gid, err = strconv.Atoi(fields[3])
		if err != nil {
			t.Fatal(err)
		}
	}
	if uid < 0 || gid < 0 {
		t.Fatal("original SSSD service account was not provisioned")
	}
	if id != "rocky9-amd64" {
		// This frozen Rocky build opens ConfDB as its package service user;
		// the other frozen monitors use the explicitly configured root user.
		uid, gid = 0, 0
	}
	for _, path := range []string{
		"/var/lib/sss", "/var/lib/sss/db", "/var/lib/sss/mc",
		"/var/lib/sss/pipes", "/var/lib/sss/pipes/private", "/var/log/sssd", "/run/sssd",
	} {
		if err := os.MkdirAll(path, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chown(path, uid, gid); err != nil {
			t.Fatal(err)
		}
	}
}

func deploymentWaitOriginal(t *testing.T, path string) {
	t.Helper()
	deploymentWaitSocket(t, path)
	waitLinux(t, func() bool {
		result := deploymentNSS(t, "passwd", "bob@example.test", 65534, true)
		return result.Found && result.Error == 0 && result.UID == 20002 && result.Gecos == "original-provider"
	}, "original public NSS readiness with local bootstrap accounts available")
}

func deploymentNSSRehearsal(t *testing.T, id, kind, provider, path string) {
	t.Helper()
	name, group := "alice@example.test", "extra@example.test"
	members := []string{"alice@example.test", "bob@example.test"}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if kind == "winbind" {
		name, group = `EXAMPLE\alice`, `EXAMPLE\extra`
		members = []string{`EXAMPLE\alice`, `EXAMPLE\bob`}
	}
	candidate := deploymentRuntime(t, id, kind, path, false)
	if candidate == nil {
		t.Fatal("deployment candidate fixture was not created")
	}
	deploymentNSSConfig(t, provider+" [UNAVAIL=return TRYAGAIN=return] files")
	before := candidate.calls.Load()
	deploymentExpectUser(t, deploymentNSS(t, "passwd", name, 65534, true), name, "adbind-candidate", 20001, 21001)
	if candidate.calls.Load() <= before {
		t.Fatal("public passwd lookup did not reach the candidate")
	}
	before = candidate.calls.Load()
	deploymentExpectGroup(t, deploymentNSS(t, "group", group, 65534, true), group, members)
	if candidate.calls.Load() <= before {
		t.Fatal("public libc did not reach the candidate")
	}
	before = candidate.calls.Load()
	deploymentExpectUser(t, deploymentNSS(t, "passwd", name, 0, true), name, "adbind-candidate", 20001, 21001)
	deploymentExpectGroup(t, deploymentNSS(t, "group", group, 0, true), group, members)
	if candidate.calls.Load() <= before {
		t.Fatal("root public libc lookups skipped the candidate")
	}
	deploymentNSSConfig(t, "files "+provider)
	before = candidate.calls.Load()
	deploymentExpectUser(t, deploymentNSS(t, "passwd", name, 65534, true), name, "local-collision", 40001, 40002)
	localGroup := deploymentNSS(t, "group", group, 65534, true)
	if !localGroup.Found || localGroup.Error != 0 || localGroup.GID != 40002 ||
		localGroup.Name != group || len(localGroup.Members) != 1 || localGroup.Members[0] != "lq-local" ||
		candidate.calls.Load() != before {
		t.Fatal("files-first ordering did not avoid directory work", localGroup)
	}
	deploymentNSSConfig(t, "files [NOTFOUND=return] "+provider)
	before = candidate.calls.Load()
	blockedName := "bob@example.test"
	if kind == "winbind" {
		blockedName = `EXAMPLE\bob`
	}
	blocked := deploymentNSS(t, "passwd", blockedName, 65534, true)
	if blocked.Found || blocked.Error != 0 || candidate.calls.Load() != before {
		t.Fatal("deliberately broken ordering did not block the candidate", blocked)
	}
	deploymentNSSConfig(t, provider+" files")
	missing := "lq-fallback@example.test"
	if kind == "winbind" {
		missing = `EXAMPLE\lq-fallback`
	}
	before = candidate.calls.Load()
	deploymentExpectUser(t, deploymentNSS(t, "passwd", missing, 65534, true), missing, "local-fallback", 40003, 40002)
	if candidate.calls.Load() <= before {
		t.Fatal("fallback did not follow a directory miss")
	}
	absent := deploymentNSS(t, "passwd", "absent@example.test", 65534, true)
	if absent.Found || absent.Error != 0 {
		t.Fatal("authoritative miss was not a clean negative", absent)
	}
	candidate.unavailable.Store(true)
	deploymentNSSConfig(t, provider+" [UNAVAIL=return TRYAGAIN=return] files")
	before = candidate.calls.Load()
	failure := deploymentNSS(t, "passwd", name, 65534, true)
	collapses := kind == "winbind" || (kind == "sssd-nss" && (id == "rocky9-amd64" || id == "fedora44-amd64"))
	if collapses {
		deploymentExpectUser(t, failure, name, "local-collision", 40001, 40002)
	} else if failure.Found {
		t.Fatal("unexpected source-failure NSS mapping", failure)
	}
	if candidate.calls.Load() <= before {
		t.Fatal("source-failure control skipped the provider")
	}
	deploymentNSSConfig(t, provider+" [!SUCCESS=return] files")
	before = candidate.calls.Load()
	if failure := deploymentNSS(t, "passwd", name, 65534, true); failure.Found || candidate.calls.Load() <= before {
		t.Fatal("fail-closed NSS ordering masked a source failure", failure)
	}
	deploymentNSSConfig(t, provider+" files")
	before = candidate.calls.Load()
	deploymentExpectUser(t, deploymentNSS(t, "passwd", name, 65534, true), name, "local-collision", 40001, 40002)
	if candidate.calls.Load() <= before {
		t.Fatal("configured UNAVAIL continuation skipped the provider")
	}
	candidate.unavailable.Store(false)
	deploymentNSSConfig(t, provider+" [!SUCCESS=return] files")
	deploymentExpectUser(t, deploymentNSS(t, "passwd", name, 65534, true), name, "adbind-candidate", 20001, 21001)
	deploymentClose(t, candidate)
	deploymentSocketAbsent(t, path)
	if result := deploymentNSS(t, "passwd", name, 65534, true); result.Found {
		t.Fatal("stopped provider was silently replaced by files", result)
	}
	deploymentNSSConfig(t, provider+" files")
	deploymentExpectUser(t, deploymentNSS(t, "passwd", name, 65534, true), name, "local-collision", 40001, 40002)
	restarted := deploymentRuntime(t, id, kind, path, false)
	if restarted == nil {
		t.Fatal("restarted deployment fixture was not created")
	}
	deploymentNSSConfig(t, provider+" [!SUCCESS=return] files")
	deploymentExpectUser(t, deploymentNSS(t, "passwd", name, 65534, true), name, "adbind-candidate", 20001, 21001)
	if restarted.calls.Load() == 0 {
		t.Fatal("restart lookup did not reach the new candidate")
	}
	deploymentClose(t, restarted)
	deploymentSocketAbsent(t, path)
}

func TestLinuxQueryDeploymentProcess(t *testing.T) {
	if os.Getenv("ADBIND_QUERY_DEPLOYMENT_CHILD") != "1" {
		t.Skip("runs only as an owned child of the disposable deployment supervisor")
	}
	_, dockerErr := os.Stat("/.dockerenv")
	_, contractErr := os.Stat("/deployment-contract.json")
	if os.Getppid() != 1 || dockerErr != nil || contractErr != nil {
		t.Fatal("refusing deployment child outside the marked container supervisor")
	}
	var contract deploymentContract
	deploymentReadJSON(t, "/deployment-contract.json", &contract)
	if err := deploymentValidateContract(contract); err != nil {
		t.Fatal(err)
	}
	id := os.Getenv("ADBIND_QUERY_DEPLOYMENT_PROFILE")
	if contract.Images[id] == "" {
		t.Fatal("unknown child deployment profile")
	}
	deploymentRace(t)
	ctx, stop := signal.NotifyContext(t.Context(), syscall.SIGTERM)
	defer stop()
	fixture := deploymentRuntime(t, id, "sssd-nss", "/var/lib/sss/pipes/nss", false)
	if fixture == nil {
		t.Fatal("deployment fixture was not created")
	}
	work := openLinuxFixtureRoot(t, "/work")
	ready := fmt.Sprintf("candidate-ready-%d", os.Getpid())
	file, err := work.OpenFile(ready, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	_, writeErr := io.WriteString(file, strconv.Itoa(os.Getpid()))
	closeErr := file.Close()
	if err := errors.Join(writeErr, closeErr); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := work.Remove(ready); err != nil {
			t.Error("remove owned child readiness marker", err)
		}
	})
	<-ctx.Done()
	deploymentClose(t, fixture)
	if fixture.calls.Load() == 0 {
		t.Fatal("candidate process stopped without serving actual source work")
	}
	t.Logf("candidate child served %d source calls and drained before exit", fixture.calls.Load())
}

func deploymentProcessRestart(t *testing.T) {
	t.Helper()
	t.Setenv("ADBIND_QUERY_DEPLOYMENT_CHILD", "1")
	path := "/var/lib/sss/pipes/nss"
	deploymentNSSConfig(t, "sss [!SUCCESS=return] files")
	for range 2 {
		deploymentSocketAbsent(t, path)
		process := launchLinuxProcess(t, "/candidate",
			[]string{"-test.run=^TestLinuxQueryDeploymentProcess$", "-test.v", "-test.timeout=20s"},
			nil, "")
		work := openLinuxFixtureRoot(t, "/work")
		ready := fmt.Sprintf("candidate-ready-%d", process.cmd.Process.Pid)
		waitLinux(t, func() bool {
			select {
			case <-process.done:
				t.Fatal("candidate process exited before readiness", process.err)
			default:
			}
			data, err := work.ReadFile(ready)
			if os.IsNotExist(err) {
				return false
			}
			if err != nil {
				t.Fatal(err)
			}
			return string(data) == strconv.Itoa(process.cmd.Process.Pid)
		}, "actual ready generation in the candidate child")
		deploymentWaitSocket(t, path)
		deploymentExpectUser(t, deploymentNSS(t, "passwd", "alice@example.test", 65534, true),
			"alice@example.test", "adbind-candidate", 20001, 21001)
		process.stop(t, syscall.SIGTERM)
		deploymentSocketAbsent(t, path)
		if result := deploymentNSS(t, "passwd", "alice@example.test", 65534, true); result.Found {
			t.Fatal("stopped candidate process retained a successful NSS route", result)
		}
	}
}

func deploymentClose(t *testing.T, fixture *deploymentFixture) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	if err := fixture.engine.Close(ctx); err != nil {
		t.Fatal(err)
	}
	usage := fixture.engine.queryWork.Admission()
	if usage.Connections != 0 || usage.Workers != 0 || usage.ReservedBytes != 0 ||
		fixture.engine.manager.Status().Retired != 0 {
		t.Fatal("deployment candidate retained ownership", usage)
	}
}

const deploymentUserDBCTL = "/original/usr/bin/userdbctl"

type deploymentUserDBLookup bool

const (
	deploymentLookupUser  deploymentUserDBLookup = false
	deploymentLookupGroup deploymentUserDBLookup = true
)

func deploymentUserDB(t *testing.T, tuple deploymentOriginalTuple, lookup deploymentUserDBLookup, success bool) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	const userName, groupName = "alice@example.test", "extra@example.test"
	var command *exec.Cmd
	if lookup == deploymentLookupGroup {
		command = exec.CommandContext(ctx, deploymentUserDBCTL,
			"--no-pager", "--no-legend", "--output=json", "-N", "--with-dropin=no", "--multiplexer=no", "group", groupName)
	} else {
		command = exec.CommandContext(ctx, deploymentUserDBCTL,
			"--no-pager", "--no-legend", "--output=json", "-N", "--with-dropin=no", "--multiplexer=no", "user", userName)
	}
	command.Env = append(os.Environ(), "LD_LIBRARY_PATH="+tuple.LibraryPath)
	command.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 65534, Gid: 65534}}
	var stdout, stderr bytes.Buffer
	command.Stdout, command.Stderr = &stdout, &stderr
	err := command.Run()
	if ctx.Err() != nil {
		t.Fatal("default userdb discovery exceeded deadline", ctx.Err(), stderr.String())
	}
	if !success {
		var exit *exec.ExitError
		if !errors.As(err, &exit) || len(bytes.TrimSpace(stdout.Bytes())) != 0 {
			t.Fatal("unavailable discovery returned success or failed to execute", err, stdout.String(), stderr.String())
		}
		return
	}
	if err != nil {
		t.Fatal("default userdb discovery", err, stderr.String())
	}
	var record struct {
		UserName, GroupName, RealName, Service string
		UID, GID                               uint32
		Members                                []string
		Privileged, Secret                     json.RawMessage
	}
	decoder := json.NewDecoder(bytes.NewReader(bytes.ReplaceAll(stdout.Bytes(), []byte{0x1e}, nil)))
	if err := decoder.Decode(&record); err != nil {
		t.Fatal("default discovery returned invalid JSON", err, stdout.String())
	}
	var extra json.RawMessage
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		t.Fatal("default discovery returned extra records", err, stdout.String())
	}
	if record.Service != "io.adbind.UserDatabase" || record.Privileged != nil || record.Secret != nil {
		t.Fatal("default discovery returned an unexpected or private provider record", stdout.String())
	}
	if lookup == deploymentLookupUser {
		if record.UserName != userName || record.UID != 20001 || record.GID != 21001 || record.RealName != "adbind-candidate" {
			t.Fatal("default discovery returned the wrong user", stdout.String())
		}
	} else if record.GroupName != groupName || record.GID != 21002 ||
		!reflect.DeepEqual(record.Members, []string{"alice@example.test", "bob@example.test"}) {
		t.Fatal("default discovery returned the wrong group", stdout.String())
	}
}

func deploymentExtensions(t *testing.T, id string, receipt *deploymentReceipt) {
	t.Helper()
	if _, err := os.Stat("/nslcd-profile.json"); err == nil {
		var inventory deploymentOriginalInventory
		deploymentReadJSON(t, "/nslcd-profile.json", &inventory)
		tuple, ok := deploymentTuple(inventory, id)
		if !ok {
			t.Fatal("missing original nslcd deployment tuple")
		}
		deploymentHash(t, filepath.Join("/nslcd-original", tuple.ModulePath), tuple.ModuleSHA256, tuple.ELFClass)
		receipt.ExtensionHashes["nslcd"] = tuple.ModuleSHA256
		t.Setenv("LD_LIBRARY_PATH", filepath.Join("/nslcd-original", filepath.Dir(tuple.ModulePath)))
		deploymentNSSRehearsal(t, id, "nslcd", "ldap", "/run/nslcd/socket")
		receipt.Checks = append(receipt.Checks, "nslcd-nss-order-failure-restart")
	} else if !os.IsNotExist(err) {
		t.Fatal(err)
	}
	if _, err := os.Stat("/userdb-profile.json"); err != nil {
		if !os.IsNotExist(err) {
			t.Fatal(err)
		}
		return
	}
	deploymentUserDBExtension(t, id, receipt)
}

func deploymentUserDBExtension(t *testing.T, id string, receipt *deploymentReceipt) {
	t.Helper()
	var inventory deploymentOriginalInventory
	deploymentReadJSON(t, "/userdb-profile.json", &inventory)
	tuple, ok := deploymentTuple(inventory, id)
	if !ok {
		t.Fatal("missing original userdb deployment tuple")
	}
	if "/original"+tuple.UserDBCTL.Path != deploymentUserDBCTL {
		t.Fatal("unexpected original userdbctl path", tuple.UserDBCTL.Path)
	}
	deploymentHash(t, deploymentUserDBCTL, tuple.UserDBCTL.SHA256, tuple.ELFClass)
	for _, library := range tuple.Libraries {
		deploymentHash(t, "/original"+library.Path, library.SHA256, 0)
	}
	receipt.ExtensionHashes["userdbctl"] = tuple.UserDBCTL.SHA256
	path := "/run/systemd/userdb/io.adbind.UserDatabase"
	if mkdirAllErr := os.MkdirAll(filepath.Dir(path), 0o700); mkdirAllErr != nil {
		t.Fatal(mkdirAllErr)
	}
	deploymentSocketAbsent(t, path)
	deploymentUserDB(t, tuple, deploymentLookupUser, false)
	candidate := deploymentRuntime(t, id, "userdb", path, false)
	if candidate == nil {
		t.Fatal("userdb candidate fixture was not created")
	}
	before := candidate.calls.Load()
	deploymentUserDB(t, tuple, deploymentLookupUser, true)
	deploymentUserDB(t, tuple, deploymentLookupGroup, true)
	if candidate.calls.Load() <= before {
		t.Fatal("default provider discovery did not reach the candidate")
	}
	candidate.unavailable.Store(true)
	before = candidate.calls.Load()
	deploymentUserDB(t, tuple, deploymentLookupUser, false)
	if candidate.calls.Load() <= before {
		t.Fatal("default discovery unavailable control skipped the provider")
	}
	candidate.unavailable.Store(false)
	deploymentUserDB(t, tuple, deploymentLookupUser, true)
	deploymentClose(t, candidate)
	deploymentCheckUserDBRestart(t, id, path, tuple)
	receipt.Checks = append(receipt.Checks, "userdb-default-discovery-failure-restart")
}

func deploymentCheckUserDBRestart(t *testing.T, id, path string, tuple deploymentOriginalTuple) {
	t.Helper()
	deploymentSocketAbsent(t, path)
	deploymentUserDB(t, tuple, deploymentLookupUser, false)
	restarted := deploymentRuntime(t, id, "userdb", path, false)
	if restarted == nil {
		t.Fatal("restarted userdb fixture was not created")
	}
	deploymentUserDB(t, tuple, deploymentLookupUser, true)
	if restarted.calls.Load() == 0 {
		t.Fatal("default discovery failed to rediscover the restarted candidate")
	}
	deploymentClose(t, restarted)
	deploymentSocketAbsent(t, path)
}

func TestLinuxQueryDeploymentContainer(t *testing.T) {
	id := os.Getenv("ADBIND_QUERY_DEPLOYMENT_PROFILE")
	if id == "" {
		t.Skip("runs only as PID 1 inside a marked disposable client container")
	}
	_, dockerErr := os.Stat("/.dockerenv")
	_, contractErr := os.Stat("/deployment-contract.json")
	if err := deploymentValidateIsolation(os.Getpid(), dockerErr == nil, contractErr == nil); err != nil {
		t.Fatal(err)
	}
	var contract deploymentContract
	deploymentReadJSON(t, "/deployment-contract.json", &contract)
	if err := deploymentValidateContract(contract); err != nil {
		t.Fatal(err)
	}
	if contract.Images[id] == "" {
		t.Fatal("unrecognized disposable deployment profile")
	}
	for _, path := range []string{"/var/run/nscd/socket", "/run/nscd/socket", "/var/run/.nscd_socket"} {
		deploymentSocketAbsent(t, path)
	}
	race := deploymentRace(t)
	var frozen struct {
		Binaries map[string]deploymentBinary `json:"binaries"`
	}
	deploymentReadJSON(t, "/deployment-profile.json", &frozen)
	const originalSSSD = "/usr/sbin/sssd"
	if got := frozen.Binaries["sssd"].Path; got != originalSSSD {
		t.Fatalf("frozen SSSD path = %q, want %q", got, originalSSSD)
	}
	for _, name := range []string{"sssd", "nss_sss", "nss_winbind", "libc"} {
		binary := frozen.Binaries[name]
		if binary.Path == "" || len(binary.SHA256) != 64 {
			t.Fatal("missing frozen deployment binary", name)
		}
		deploymentHash(t, binary.Path, binary.SHA256, binary.ELFClass)
	}
	class := frozen.Binaries["nss_sss"].ELFClass
	args := []string{"-std=c11", "-Wall", "-Wextra", "-Werror", "-fuse-ld=bfd", "/deployment-client.c", "-o", "/work/nss-client"}
	if class == 1 {
		args = append([]string{"-m32"}, args...)
	}
	command := exec.CommandContext(t.Context(), "/usr/bin/gcc", args...)
	command.Env = append(os.Environ(), "TMPDIR=/work")
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("compile public libc deployment caller: %v\n%s", err, output)
	}
	receipt := deploymentReceipt{
		Schema: 1, Scope: contract.Scope, Profile: id, ImageID: contract.Images[id],
		CandidateSHA256: deploymentHash(t, "/candidate", "", 2),
		ClientSHA256:    deploymentHash(t, "/work/nss-client", "", class), ELFClass: class, Race: race,
		SourceSHA256: deploymentHash(t, "/deployment-client.c", "", 0), Toolchain: runtime.Version(),
		ExtensionHashes: make(map[string]string),
	}

	originals := make(map[string][]byte)
	modes := make(map[string]os.FileMode)
	etc := openLinuxFixtureRoot(t, "/etc")
	for _, path := range []string{"/etc/passwd", "/etc/group", "/etc/nsswitch.conf"} {
		name := filepath.Base(path)
		body, err := etc.ReadFile(name)
		if os.IsNotExist(err) && path == "/etc/nsswitch.conf" {
			originals[path] = nil
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		originals[path] = body
		info, err := etc.Stat(name)
		if err != nil {
			t.Fatal(err)
		}
		modes[path] = info.Mode().Perm()
	}
	restore := func() {
		for path, body := range originals {
			name := filepath.Base(path)
			if modes[path] == 0 {
				if err := etc.Remove(name); err != nil && !os.IsNotExist(err) {
					t.Error("restore original configuration absence", err)
				}
				continue
			}
			if err := etc.WriteFile(name, body, modes[path]); err != nil {
				t.Error("restore disposable original", path, err)
			}
			if err := etc.Chmod(name, modes[path]); err != nil {
				t.Error(err)
			}
		}
	}
	t.Cleanup(restore)
	for _, name := range []string{"alice", "bob", "lq-local"} {
		if bytes.Contains(originals["/etc/passwd"], []byte("\n"+name+":")) {
			t.Fatal("disposable seed conflicts with an image account", name)
		}
	}
	deploymentWrite(t, etc, "passwd", string(originals["/etc/passwd"])+
		"alice:x:20001:21001:original-provider:/home/alice:/bin/bash\n"+
		"bob:x:20002:21001:original-provider:/home/bob:/bin/sh\n"+
		"lq-local:x:30001:30001:local-files:/nonexistent:/bin/false\n"+
		"alice@example.test:x:40001:40002:local-collision:/nonexistent:/bin/false\n"+
		"EXAMPLE\\alice:x:40001:40002:local-collision:/nonexistent:/bin/false\n"+
		"lq-fallback@example.test:x:40003:40002:local-fallback:/nonexistent:/bin/false\n"+
		"EXAMPLE\\lq-fallback:x:40003:40002:local-fallback:/nonexistent:/bin/false\n")
	deploymentWrite(t, etc, "group", string(originals["/etc/group"])+
		"primary:x:21001:alice,bob\nextra:x:21002:alice,bob\nlq-local:x:30001:\n"+
		"extra@example.test:x:40002:lq-local\nEXAMPLE\\extra:x:40002:lq-local\n")
	// Extracted vendor client images may lack the service account normally
	// created by the original SSSD package's installation scripts.
	for _, entry := range []struct{ path, line string }{
		{"/etc/passwd", "sssd:x:49000:49000:SSSD daemon:/var/lib/sss:/usr/sbin/nologin\n"},
		{"/etc/group", "sssd:x:49000:\n"},
	} {
		name := filepath.Base(entry.path)
		current, err := etc.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Contains(append([]byte{'\n'}, current...), []byte("\nsssd:")) {
			if bytes.Contains(current, []byte(":49000:")) {
				t.Fatal("synthetic SSSD service ID conflicts with an image account")
			}
			deploymentWrite(t, etc, name, string(current)+entry.line)
		}
	}
	deploymentNSSConfig(t, "files")
	const configDir = "/run/lq082-original"
	const configName = "sssd.conf"
	if err := os.MkdirAll(configDir, 0o700); err != nil {
		t.Fatal(err)
	}
	originalConfig := openLinuxFixtureRoot(t, configDir)
	configPath := filepath.Join(configDir, configName)
	deploymentWrite(t, originalConfig, configName, "[sssd]\nconfig_file_version = 2\nuser = root\nservices = nss\ndomains = example.test\n"+
		"[nss]\nmemcache_timeout = 600\n[domain/example.test]\nid_provider = proxy\nproxy_lib_name = files\n"+
		"auth_provider = none\naccess_provider = permit\nresolver_provider = none\nuse_fully_qualified_names = true\n")
	deploymentOriginalDirectories(t, id)
	version := exec.CommandContext(t.Context(), originalSSSD, "--version")
	output, err := version.CombinedOutput()
	if err != nil {
		t.Fatal("original provider version", err, string(output))
	}
	receipt.OriginalVersion = strings.TrimSpace(string(output))
	if !strings.HasPrefix(receipt.OriginalVersion, "2.6.") &&
		!strings.HasPrefix(receipt.OriginalVersion, "2.8.") &&
		!strings.HasPrefix(receipt.OriginalVersion, "2.9.") {
		body, readFileErr := originalConfig.ReadFile(configName)
		if readFileErr != nil {
			t.Fatal(readFileErr)
		}
		deploymentWrite(t, originalConfig, configName, strings.ReplaceAll(string(body), "config_file_version = 2\n", ""))
	}
	original := launchLinuxProcess(t, originalSSSD,
		[]string{"-i", "-c", configPath, "--logger=stderr"}, nil, "")
	waitLinux(t, func() bool {
		if _, statErr := os.Stat("/var/lib/sss/pipes/nss"); statErr == nil {
			return true
		}
		select {
		case <-original.done:
			t.Fatal("original SSSD exited before readiness", original.err)
		default:
		}
		return false
	}, "original SSSD NSS listener")
	deploymentNSSConfig(t, "files sss")
	deploymentWaitOriginal(t, "/var/lib/sss/pipes/nss")
	deploymentNSSConfig(t, "sss [UNAVAIL=return TRYAGAIN=return] files")
	deploymentExpectUser(t, deploymentNSS(t, "passwd", "alice@example.test", 0, true),
		"alice@example.test", "original-provider", 20001, 21001)
	receipt.Checks = append(receipt.Checks, "original-sssd-public-libc")
	stockPath := "/var/lib/sss/pipes/nss"
	sssdRoot := openLinuxFixtureRoot(t, "/var/lib")
	for _, directory := range []string{"sss", "sss/pipes"} {
		if chownErr := sssdRoot.Chown(directory, 0, 0); chownErr != nil {
			t.Fatal(chownErr)
		}
		if chmodErr := sssdRoot.Chmod(directory, 0o700); chmodErr != nil {
			t.Fatal(chmodErr)
		}
	}
	owned, err := os.Lstat(stockPath)
	if err != nil {
		t.Fatal(err)
	}
	deploymentRuntime(t, id, "sssd-nss", stockPath, true)
	after, err := os.Lstat(stockPath)
	if err != nil || !os.SameFile(owned, after) {
		t.Fatal("failed candidate changed the original listener", err)
	}
	deploymentExpectUser(t, deploymentNSS(t, "passwd", "alice@example.test", 0, true),
		"alice@example.test", "original-provider", 20001, 21001)
	receipt.Checks = append(receipt.Checks, "live-socket-takeover-refused")
	deploymentExpectUser(t, deploymentNSS(t, "passwd", "alice@example.test", 65534, false),
		"alice@example.test", "original-provider", 20001, 21001)
	stream := deploymentStream(t)
	deploymentExpectUser(t, stream("lookup"), "alice@example.test", "original-provider", 20001, 21001)
	parked := stockPath + ".lq082-original"
	deploymentSocketAbsent(t, parked)
	if renameErr := os.Rename(stockPath, parked); renameErr != nil {
		t.Fatal(renameErr)
	}
	// Keep the original provider alive only for this isolated stale-cache control.
	// Fresh processes cannot reach its renamed listener or inherit its connections.
	cached := deploymentRuntime(t, id, "sssd-nss", stockPath, false)
	if cached == nil {
		t.Fatal("cached deployment fixture was not created")
	}
	deploymentExpectUser(t, deploymentNSS(t, "passwd", "alice@example.test", 65534, false),
		"alice@example.test", "original-provider", 20001, 21001)
	deploymentExpectUser(t, stream("lookup"), "alice@example.test", "original-provider", 20001, 21001)
	if cached.calls.Load() != 0 {
		t.Fatal("positive stale-cache controls unexpectedly used the new provider")
	}
	deploymentExpectUser(t, deploymentNSS(t, "passwd", "alice@example.test", 65534, true),
		"alice@example.test", "adbind-candidate", 20001, 21001)
	if cached.calls.Load() == 0 {
		t.Fatal("fresh-process memcache bypass did not reach the new provider")
	}
	before := cached.calls.Load()
	persistent := stream("bypass")
	if persistent.Gecos == "adbind-candidate" {
		deploymentExpectUser(t, persistent, "alice@example.test", "adbind-candidate", 20001, 21001)
		if cached.calls.Load() <= before {
			t.Fatal("persistent bypass claimed a candidate result without source work")
		}
		receipt.PersistentBypass = "candidate"
	} else {
		deploymentExpectUser(t, persistent, "alice@example.test", "original-provider", 20001, 21001)
		if cached.calls.Load() != before {
			t.Fatal("stale persistent lookup unexpectedly used the candidate")
		}
		receipt.PersistentBypass = "original-restart-required"
	}
	deploymentClose(t, cached)
	deploymentRestoreSocket(t, parked, stockPath)
	receipt.Checks = append(receipt.Checks, "positive-mmap-cache", "fresh-process-cache-bypass", "persistent-client-bypass-observed")
	original.stop(t, syscall.SIGTERM)
	parkedSocket := false
	if after, lstatErr := os.Lstat(stockPath); lstatErr == nil {
		if !os.SameFile(owned, after) || after.Mode()&os.ModeSocket == 0 {
			t.Fatal("original socket changed before authorized handoff")
		}
		if renameErr := os.Rename(stockPath, parked); renameErr != nil {
			t.Fatal(renameErr)
		}
		parkedSocket = true
	} else if !os.IsNotExist(lstatErr) {
		t.Fatal(lstatErr)
	}
	deploymentNSSRehearsal(t, id, "sssd-nss", "sss", stockPath)
	receipt.Checks = append(receipt.Checks, "sssd-nss-order-failure-restart")
	deploymentProcessRestart(t)
	receipt.Checks = append(receipt.Checks, "candidate-process-restart")
	deploymentNSSRehearsal(t, id, "winbind", "winbind", "/run/samba/winbindd/pipe")
	receipt.Checks = append(receipt.Checks, "winbind-nss-order-failure-restart")
	deploymentExtensions(t, id, &receipt)
	if parkedSocket {
		deploymentRestoreSocket(t, parked, stockPath)
	}
	deploymentNSSConfig(t, "files sss")
	deploymentOriginalDirectories(t, id)
	rollback := launchLinuxProcess(t, originalSSSD,
		[]string{"-i", "-c", configPath, "--logger=stderr"}, nil, "")
	deploymentWaitOriginal(t, stockPath)
	deploymentNSSConfig(t, "sss [!SUCCESS=return] files")
	deploymentExpectUser(t, deploymentNSS(t, "passwd", "alice@example.test", 65534, true),
		"alice@example.test", "original-provider", 20001, 21001)
	rollback.stop(t, syscall.SIGTERM)
	receipt.Checks = append(receipt.Checks, "original-sssd-rollback")
	restore()
	for path, expected := range originals {
		if modes[path] == 0 {
			deploymentSocketAbsent(t, path)
			continue
		}
		name := filepath.Base(path)
		actual, readFileErr := etc.ReadFile(name)
		info, statErr := etc.Stat(name)
		if readFileErr != nil || statErr != nil || !bytes.Equal(actual, expected) || info.Mode().Perm() != modes[path] {
			t.Fatal("disposable configuration rollback was not exact", path, readFileErr, statErr)
		}
	}
	receipt.Checks = append(receipt.Checks, "exact-container-configuration-rollback")
	body, err := json.Marshal(receipt)
	if err != nil {
		t.Fatal(err)
	}
	fmt.Printf("LQ082_RECEIPT=%s\n", body)
}
