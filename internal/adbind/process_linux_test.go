//go:build linux

package adbind

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"gopkg.in/yaml.v3"

	"github.com/otuschhoff/adbind/internal/nettest"
	"github.com/otuschhoff/ldap/v3"
)

const linuxVerboseTestFlag = "-test.v"

// Exec preserves the helper PID so signals and activation metadata refer to
// the daemon. The executable is already open in the parent.
func TestLinuxActivationExecHelper(t *testing.T) {
	if os.Getenv("ADBIND_L02_EXEC") != "1" {
		return
	}
	var args []string
	if err := json.Unmarshal([]byte(os.Getenv("ADBIND_L02_ARGS")), &args); err != nil {
		t.Fatal(err)
	}
	if len(args) == 0 {
		t.Fatal("activation helper requires a daemon argument vector")
	}
	fd := 3
	env := os.Environ()
	// With activation, fd 3 belongs to the socket, not the executable.
	if os.Getenv("LISTEN_FDS") != "" {
		fd = 4
		env = append(env, "LISTEN_PID="+strconv.Itoa(os.Getpid()))
	} else {
		env = slices.DeleteFunc(env, func(entry string) bool { return strings.HasPrefix(entry, "ADBIND_L02_") })
	}
	syscall.CloseOnExec(fd)
	// #nosec G204 -- exec the fixture's inherited executable without changing its PID
	if err := syscall.Exec("/proc/self/fd/"+strconv.Itoa(fd), args, env); err != nil {
		t.Fatal(err)
	}
}

func TestLinuxActivationExecHandoff(t *testing.T) {
	const payload = "argument with spaces"
	if os.Getenv("ADBIND_L02_EXEC") == "1" {
		if os.Getenv("LISTEN_PID") != strconv.Itoa(os.Getpid()) || os.Getenv("LISTEN_FDS") != "1" {
			t.Fatal("activation metadata does not identify this process")
		}
		if flag.NArg() != 1 || flag.Arg(0) != payload {
			t.Fatalf("unexpected forwarded arguments: %q", flag.Args())
		}
		var stat syscall.Stat_t
		if err := syscall.Fstat(3, &stat); err != nil || stat.Mode&syscall.S_IFMT != syscall.S_IFSOCK {
			t.Fatalf("activation socket not inherited on fd 3: %v", err)
		}
		t.Log("verified activation handoff")
		return
	}
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: "@", Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer closeLinuxFixture(t, listener)
	socket, err := listener.File()
	if err != nil {
		t.Fatal(err)
	}
	defer closeLinuxFixture(t, socket)
	process := launchLinuxProcess(t, "/proc/self/exe",
		[]string{"-test.run=^TestLinuxActivationExecHandoff$", linuxVerboseTestFlag, "--", payload}, socket, "1")
	select {
	case <-process.done:
		if process.err != nil {
			t.Fatal(process.err)
		}
		log, err := os.ReadFile(process.output)
		if err != nil || !strings.Contains(string(log), "verified activation handoff") {
			t.Fatalf("activation child did not verify handoff: %v\n%s", err, log)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("activation helper did not exit")
	}
}

func TestLinuxOrdinaryExecHandoff(t *testing.T) {
	const payload = "ordinary argument with spaces"
	if flag.Arg(0) == payload {
		if os.Getenv("LISTEN_FDS") != "" || os.Getenv("LISTEN_PID") != "" || os.Getenv("ADBIND_L02_EXEC") != "" {
			t.Fatal("ordinary child inherited activation or bootstrap metadata")
		}
		t.Log("verified ordinary handoff")
		return
	}
	process := launchLinuxProcess(t, "/proc/self/exe",
		[]string{"-test.run=^TestLinuxOrdinaryExecHandoff$", linuxVerboseTestFlag, "--", payload}, nil, "")
	select {
	case <-process.done:
		if process.err != nil {
			t.Fatal(process.err)
		}
		log, err := os.ReadFile(process.output)
		if err != nil || !strings.Contains(string(log), "verified ordinary handoff") {
			t.Fatalf("ordinary child did not verify handoff: %v\n%s", err, log)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("ordinary child did not exit")
	}
}

type linuxProcess struct {
	cmd      *exec.Cmd
	done     chan struct{}
	err      error
	closeErr error
	output   string
}

func closeLinuxFixture(t testing.TB, closer io.Closer) {
	t.Helper()
	if err := closer.Close(); err != nil {
		t.Error(err)
	}
}

func closeLinuxSocketFixture(t testing.TB, closer io.Closer) {
	t.Helper()
	if err := closer.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
		t.Error(err)
	}
}

func openLinuxFixtureRoot(t testing.TB, dir string) *os.Root {
	t.Helper()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closeLinuxFixture(t, root) })
	return root
}

func launchLinuxProcess(t testing.TB, binary string, args []string, activation *os.File, count string) *linuxProcess {
	return launchLinuxProcessAs(t, binary, args, activation, count, nil)
}

func launchLinuxProcessAs(t testing.TB, binary string, args []string, activation *os.File, count string, identity *syscall.Credential) *linuxProcess {
	t.Helper()
	env := []string{}
	for _, entry := range os.Environ() {
		if !strings.HasPrefix(entry, "LISTEN_") && !strings.HasPrefix(entry, "ADBIND_L02_") &&
			!strings.HasPrefix(entry, "INVOCATION_ID=") && !strings.HasPrefix(entry, "JOURNAL_STREAM=") {
			env = append(env, entry)
		}
	}
	// Pin the private fixture inode for both normal and socket-activated
	// launches, without requiring read access or another PATH lookup.
	if !filepath.IsAbs(binary) {
		t.Fatalf("fixture executable must be an absolute path: %q", binary)
	}
	fd, err := unix.Open(binary, unix.O_PATH|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	executable := os.NewFile(uintptr(fd), binary)
	defer closeLinuxFixture(t, executable)
	body, err := json.Marshal(append([]string{binary}, args...))
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("/proc/self/exe", "-test.run=^TestLinuxActivationExecHelper$")
	env = append(env, "ADBIND_L02_EXEC=1", "ADBIND_L02_ARGS="+string(body))
	cmd.ExtraFiles = []*os.File{executable}
	if activation != nil {
		env = append(env, "LISTEN_FDS="+count)
		cmd.ExtraFiles = []*os.File{activation, executable}
	}
	cmd.Env = env
	if identity != nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{Credential: identity}
	}
	root := openLinuxFixtureRoot(t, privateFixtureDirectory(t))
	path := filepath.Join(root.Name(), "process.log")
	output, err := root.OpenFile("process.log", os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stdout, cmd.Stderr = output, output
	process := &linuxProcess{cmd: cmd, done: make(chan struct{}), output: path}
	if err := cmd.Start(); err != nil {
		closeLinuxFixture(t, output)
		t.Fatal(err)
	}
	go func() {
		process.err = cmd.Wait()
		process.closeErr = output.Close()
		close(process.done)
	}()
	t.Cleanup(func() {
		select {
		case <-process.done:
		default:
			if signalErr := cmd.Process.Signal(syscall.SIGTERM); signalErr != nil && !errors.Is(signalErr, os.ErrProcessDone) {
				t.Error(signalErr)
			}
			select {
			case <-process.done:
			case <-time.After(5 * time.Second):
				if killErr := cmd.Process.Kill(); killErr != nil && !errors.Is(killErr, os.ErrProcessDone) {
					t.Error(killErr)
				}
				<-process.done
				t.Error("daemon required forced cleanup")
			}
		}
		if process.closeErr != nil {
			t.Error(process.closeErr)
		}
		if t.Failed() {
			body, err := root.ReadFile("process.log")
			if err != nil {
				t.Errorf("read daemon log: %v", err)
			} else {
				t.Log(string(body))
			}
		}
	})
	return process
}

func (process *linuxProcess) stop(t *testing.T, signal os.Signal) {
	t.Helper()
	started := time.Now()
	if err := process.cmd.Process.Signal(signal); err != nil {
		t.Fatal(err)
	}
	select {
	case <-process.done:
		if process.err != nil || time.Since(started) > 5*time.Second {
			t.Fatal("daemon failed bounded signal shutdown", process.err, time.Since(started))
		}
	case <-time.After(6 * time.Second):
		t.Fatal("daemon exceeded configured shutdown budget")
	}
}

func (process *linuxProcess) rejects(t *testing.T, message string) {
	t.Helper()
	select {
	case <-process.done:
		body, err := os.ReadFile(process.output)
		if err != nil || process.err == nil || !strings.Contains(string(body), message) {
			t.Fatal("incorrect refusal", process.err, err, string(body))
		}
	case <-time.After(5 * time.Second):
		t.Fatal("invalid startup did not fail promptly")
	}
}

func TestLinuxShippedDNSAndKerberosEnablement(t *testing.T) {
	binary := buildLinuxDaemon(t)
	for _, dns := range []bool{false, true} {
		for _, kerberos := range []bool{false, true} {
			t.Run(fmt.Sprintf("dns%t-kerberos%t", dns, kerberos), func(t *testing.T) {
				t.Parallel()
				_, path := runtimeFixture(t, false, false)
				root := openLinuxFixtureRoot(t, filepath.Dir(path))
				body, err := root.ReadFile(filepath.Base(path))
				if err != nil {
					t.Fatal(err)
				}
				var settings map[string]any
				if yamlUnmarshalErr := yaml.Unmarshal(body, &settings); yamlUnmarshalErr != nil {
					t.Fatal(yamlUnmarshalErr)
				}
				rawListeners := make(map[string]any)
				pairs, release := reserveLinuxChildProxyEndpoints(t)
				dnsAddress, ok := pairs["dns"].tcp.Addr().(*net.TCPAddr)
				if !ok {
					t.Fatal("DNS endpoint has unexpected address type")
				}
				kerberosAddress, ok := pairs["kerberos"].tcp.Addr().(*net.TCPAddr)
				if !ok {
					t.Fatal("Kerberos endpoint has unexpected address type")
				}
				ports := map[string]int{"dns": dnsAddress.Port, "kerberos": kerberosAddress.Port}
				addresses := map[string]string{"dns": dnsAddress.IP.String(), "kerberos": kerberosAddress.IP.String()}
				for name, enabled := range map[string]bool{"dns": dns, "kerberos": kerberos} {
					listener := map[string]any{"address": addresses[name], "port": ports[name]}
					if !enabled {
						listener["enabled"] = false
					}
					rawListeners[name] = listener
				}
				settings["listeners"] = rawListeners
				settings["ldap"] = map[string]any{"server": fmt.Sprintf("ldaps://127.0.0.1:%d", availableLoopbackFixturePort(t))}
				body, err = yaml.Marshal(settings)
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, body, 0o600); err != nil {
					t.Fatal(err)
				}
				f := &linuxDirectoryFixture{
					observe: pairs["observe"].tcp.Addr().String(),
				}
				f.http = newLinuxMetricsClient(t, f.observe, 200*time.Millisecond)
				// The executable cannot inherit proxy descriptors. Hold both namespaces
				// until startup, then classify any handoff collision without retrying.
				release()
				process := launchLinuxProcess(t, binary, []string{
					"--config", path, "--state-directory", filepath.Join(filepath.Dir(path), "state"),
					"--observe-addr", f.observe,
				}, nil, "")
				waitLinux(t, func() bool {
					status := f.snapshot(t)
					if status.Generation == 0 || len(status.Listeners.Endpoints) != 5 {
						return false
					}
					for _, endpoint := range status.Listeners.Endpoints {
						enabled := endpoint.Service == "dns" && dns || endpoint.Service == "kerberos" && kerberos
						if err := fixtureBindFailure(enabled, endpoint.ErrorCode, endpoint.Error); err != nil {
							t.Fatalf("daemon listener startup %s/%s: %v", endpoint.Service, endpoint.Transport, err)
						}
						if enabled && endpoint.State != "bound" || !enabled && (endpoint.State != "disabled" || endpoint.RetryCount != 0) {
							return false
						}
					}
					return true
				}, "independent actual DNS/Kerberos listeners")
				status := f.snapshot(t)
				if status.Policy.Proxy.DNS.Enabled != dns || status.Policy.Proxy.Kerberos.Enabled != kerberos ||
					status.Policy.Proxy.LDAP.Enabled || status.WinbindEnabled {
					t.Fatal("shipped daemon did not preserve independent listener policy", status)
				}
				process.stop(t, syscall.SIGTERM)
				// Reaping this exact child releases its descriptors. A global
				// rebind probe may instead encounter another fixture's new owner.
				if state := process.cmd.ProcessState; state == nil || !state.Exited() || !state.Success() {
					t.Fatal("daemon retained process/descriptor ownership after shutdown", state)
				}
			})
		}
	}
}

func fixtureBindFailure(enabled bool, code uint64, diagnostic string) error {
	if !enabled || diagnostic == "" {
		return nil
	}
	if code == uint64(syscall.EADDRINUSE) {
		return fmt.Errorf("paired reservation/startup handoff collision (no test retry): %w", syscall.EADDRINUSE)
	}
	return fmt.Errorf("listener startup failed: %s", diagnostic)
}

func TestLinuxFixtureBindFailureClassification(t *testing.T) {
	if err := fixtureBindFailure(true, uint64(syscall.EADDRINUSE), "bind failed"); !errors.Is(err, syscall.EADDRINUSE) {
		t.Fatalf("handoff collision lost cause: %v", err)
	}
	if err := fixtureBindFailure(true, uint64(syscall.EACCES), "permission denied"); err == nil || errors.Is(err, syscall.EADDRINUSE) {
		t.Fatalf("unrelated startup failure hidden/reclassified: %v", err)
	}
	if err := fixtureBindFailure(false, uint64(syscall.EADDRINUSE), "disabled"); err != nil {
		t.Fatal(err)
	}
}

func TestLinuxFixturePairedPortsUnderPressure(t *testing.T) {
	for worker := range 16 {
		t.Run(strconv.Itoa(worker), func(t *testing.T) {
			t.Parallel()
			tcp, udp := nettest.ListenPair(t)
			if tcp.Addr().String() != udp.LocalAddr().String() {
				t.Fatal("reservation namespaces disagree")
			}
			if duplicate, err := net.ListenPacket("udp4", tcp.Addr().String()); err == nil {
				closeLinuxFixture(t, duplicate)
				t.Fatal("paired fixture did not retain UDP ownership")
			}
			if duplicate, err := net.Listen("tcp4", tcp.Addr().String()); err == nil {
				closeLinuxFixture(t, duplicate)
				t.Fatal("paired fixture did not retain TCP ownership")
			}
		})
	}
}

func TestLinuxShippedDaemonLifecycle(t *testing.T) {
	t.Setenv("INVOCATION_ID", "synthetic-parent-systemd-service")
	t.Setenv("JOURNAL_STREAM", "synthetic-parent-journal")
	binary := buildLinuxDaemon(t)
	for _, pair := range [][2]bool{{true, false}, {true, true}, {false, true}, {false, false}} {
		t.Run(fmt.Sprintf("foreground-wb%t-ldap%t", pair[0], pair[1]), func(t *testing.T) {
			cfg, path := runtimeFixture(t, pair[0], pair[1])
			root := openLinuxFixtureRoot(t, filepath.Dir(path))
			name := filepath.Base(path)
			body, err := root.ReadFile(name)
			if err != nil {
				t.Fatal(err)
			}
			body = append(body, []byte(fmt.Sprintf("ldap: {server: 'ldaps://127.0.0.1:%d'}\n", availableLoopbackFixturePort(t)))...)
			if err := root.WriteFile(name, body, 0o600); err != nil {
				t.Fatal(err)
			}
			state := filepath.Join(filepath.Dir(path), "state")
			observe := fmt.Sprintf("127.0.0.1:%d", availableLoopbackFixturePort(t))
			args := []string{"--config", path, "--state-directory", state, "--observe-addr", observe}
			process := launchLinuxProcess(t, binary, args, nil, "")
			client := &http.Client{Timeout: 200 * time.Millisecond}
			metrics := func() linuxRuntimeSnapshot {
				response, err := client.Get("http://" + observe + "/metrics")
				if err != nil {
					return linuxRuntimeSnapshot{}
				}
				defer closeLinuxFixture(t, response.Body)
				var status struct {
					Runtime linuxRuntimeSnapshot `json:"runtime"`
				}
				if err := json.NewDecoder(response.Body).Decode(&status); err != nil {
					t.Fatal(err)
				}
				return status.Runtime
			}
			waitLinux(t, func() bool { return metrics().Generation == 1 }, "actual executable observer")
			waitLinux(t, func() bool { return metrics().ReloadError != "" }, "outage preparation failure")
			status := metrics()
			if status.DirectoryReady || status.Readiness == "ready" || status.WinbindBound != pair[0] {
				t.Fatal("false shipped runtime readiness", status)
			}
			for _, route := range []struct {
				path string
				code int
			}{{"/livez", 200}, {"/readyz", 503}} {
				response, err := client.Get("http://" + observe + route.path)
				if err != nil {
					t.Fatal(err)
				}
				if closeErr := response.Body.Close(); closeErr != nil {
					t.Fatal(closeErr)
				}
				if response.StatusCode != route.code {
					t.Fatal("incorrect health endpoint", route.path, response.StatusCode)
				}
			}
			if pair[1] {
				settings, err := cfg.EffectiveProxySettings()
				if err != nil {
					t.Fatal(err)
				}
				connection, err := ldap.DialURL(fmt.Sprintf("ldap://127.0.0.1:%d", settings.LDAP.Port))
				if err != nil {
					t.Fatal(err)
				}
				connection.SetTimeout(time.Second)
				if err := connection.UnauthenticatedBind(""); err != nil {
					t.Fatal("shipped LDAP boundary unavailable", err)
				}
				closeLinuxFixture(t, connection)
			}
			duplicate := launchLinuxProcess(t, binary, args, nil, "")
			duplicate.rejects(t, "instance is already owned")
			if err := root.WriteFile(name, append(body, []byte("logging: {max_queue_events: 23}\n")...), 0o600); err != nil {
				t.Fatal(err)
			}
			if signalErr := process.cmd.Process.Signal(syscall.SIGHUP); signalErr != nil {
				t.Fatal(signalErr)
			}
			waitLinux(t, func() bool { return strings.Contains(metrics().ReloadError, "restart required") }, "SIGHUP static-policy refusal")
			if metrics().Generation != 1 {
				t.Fatal("failed reload replaced outage generation")
			}
			if pair[1] {
				if err := root.WriteFile(name, append(body, []byte("ldap_proxy: {auth: {mode: race}}\n")...), 0o600); err != nil {
					t.Fatal(err)
				}
				if err := process.cmd.Process.Signal(syscall.SIGHUP); err != nil {
					t.Fatal(err)
				}
				waitLinux(t, func() bool { return strings.Contains(metrics().ReloadError, "acknowledge-auth-race-risk") }, "unacknowledged reload refusal")
				if metrics().Generation != 1 {
					t.Fatal("unacknowledged policy replaced protected owner")
				}
			}
			signal := syscall.SIGTERM
			if !pair[0] {
				signal = syscall.SIGINT
			}
			process.stop(t, signal)
			if pair[0] {
				if _, err := os.Lstat(cfg.SocketPath); !os.IsNotExist(err) {
					t.Fatal("foreground-owned socket survived shutdown", err)
				}
			}
		})
	}
	t.Run("systemd-descriptor", func(t *testing.T) {
		cfg, path := runtimeFixture(t, true, false)
		listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: cfg.SocketPath, Net: "unix"})
		if err != nil {
			t.Fatal(err)
		}
		defer closeLinuxFixture(t, listener)
		file, err := listener.File()
		if err != nil {
			t.Fatal(err)
		}
		defer closeLinuxFixture(t, file)
		state := filepath.Join(filepath.Dir(path), "state")
		args := []string{"--config", path, "--state-directory", state}
		invalid := launchLinuxProcess(t, binary, args, file, "2")
		invalid.rejects(t, "exactly one winbind listener")
		process := launchLinuxProcess(t, binary, args, file, "1")
		waitLinux(t, func() bool {
			body, _ := os.ReadFile(process.output)
			return strings.Contains(string(body), "Linux runtime running")
		}, "activated actual executable")
		connection, err := net.DialTimeout("unix", cfg.SocketPath, time.Second)
		if err != nil {
			t.Fatal(err)
		}
		closeLinuxFixture(t, connection)
		process.stop(t, syscall.SIGTERM)
		if _, lstatErr := os.Lstat(cfg.SocketPath); lstatErr != nil {
			t.Fatal("daemon unlinked unit-owned socket", lstatErr)
		}
		_, disabledPath := runtimeFixture(t, false, false)
		disabledArgs := []string{"--config", disabledPath, "--state-directory", state}
		disabled := launchLinuxProcess(t, binary, disabledArgs, file, "1")
		disabled.rejects(t, "disabled or does not match socket_path")
		_, mismatchPath := runtimeFixture(t, true, false)
		mismatch := launchLinuxProcess(t, binary, []string{"--config", mismatchPath, "--state-directory", state}, file, "1")
		mismatch.rejects(t, "disabled or does not match socket_path")
		tcp, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.ParseIP("127.0.0.1")})
		if err != nil {
			t.Fatal(err)
		}
		defer closeLinuxFixture(t, tcp)
		tcpFile, err := tcp.File()
		if err != nil {
			t.Fatal(err)
		}
		defer closeLinuxFixture(t, tcpFile)
		wrongType := launchLinuxProcess(t, binary, args, tcpFile, "1")
		wrongType.rejects(t, "Unix stream socket")
	})
	t.Run("risk-acknowledgments", func(t *testing.T) {
		_, path := runtimeFixture(t, false, true)
		root := openLinuxFixtureRoot(t, filepath.Dir(path))
		name := filepath.Base(path)
		body, err := root.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		body = append(body, []byte("ldap_proxy: {auth: {mode: race, password_cache: {enabled: true}}}\n")...)
		if err := root.WriteFile(name, body, 0o600); err != nil {
			t.Fatal(err)
		}
		state := filepath.Join(filepath.Dir(path), "state")
		args := []string{"--config", path, "--state-directory", state}
		unacknowledged := launchLinuxProcess(t, binary, args, nil, "")
		unacknowledged.rejects(t, "--acknowledge-auth-race-risk")
		raceOnly := launchLinuxProcess(t, binary, append(args, "--acknowledge-auth-race-risk"), nil, "")
		raceOnly.rejects(t, "--acknowledge-password-cache-risk")
		if _, err := os.Lstat(state); !os.IsNotExist(err) {
			t.Fatal("risk refusal created runtime state", err)
		}
		process := launchLinuxProcess(t, binary, append(args, "--acknowledge-auth-race-risk", "--acknowledge-password-cache-risk"), nil, "")
		waitLinux(t, func() bool {
			log, _ := os.ReadFile(process.output)
			return strings.Contains(string(log), "Linux runtime running")
		}, "acknowledged actual executable")
		process.stop(t, syscall.SIGTERM)
	})
}
