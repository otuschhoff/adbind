//go:build linux

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"
	"github.com/otuschhoff/adbind/internal/nettest"
	"gopkg.in/yaml.v3"
)

// Exec preserves the helper PID so activation metadata describes the daemon,
// rather than a parent pretending to be systemd.
func TestLinuxActivationExecHelper(t *testing.T) {
	if os.Getenv("ADBIND_L02_EXEC") != "1" {
		return
	}
	var args []string
	if err := json.Unmarshal([]byte(os.Getenv("ADBIND_L02_ARGS")), &args); err != nil {
		t.Fatal(err)
	}
	env := append(os.Environ(), "LISTEN_PID="+strconv.Itoa(os.Getpid()))
	if err := syscall.Exec(args[0], args, env); err != nil {
		t.Fatal(err)
	}
}

type linuxProcess struct {
	cmd    *exec.Cmd
	done   chan struct{}
	err    error
	output string
}

func launchLinuxProcess(t *testing.T, binary string, args []string, activation *os.File, count string) *linuxProcess {
	return launchLinuxProcessAs(t, binary, args, activation, count, nil)
}

func launchLinuxProcessAs(t *testing.T, binary string, args []string, activation *os.File, count string, identity *syscall.Credential) *linuxProcess {
	t.Helper()
	cmd := exec.Command(binary, args...)
	env := []string{}
	for _, entry := range os.Environ() {
		if !strings.HasPrefix(entry, "LISTEN_") && !strings.HasPrefix(entry, "ADBIND_L02_") {
			env = append(env, entry)
		}
	}
	if activation != nil {
		executable, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		cmd = exec.Command(executable, "-test.run=^TestLinuxActivationExecHelper$")
		body, err := json.Marshal(append([]string{binary}, args...))
		if err != nil {
			t.Fatal(err)
		}
		env = append(env, "ADBIND_L02_EXEC=1", "ADBIND_L02_ARGS="+string(body), "LISTEN_FDS="+count)
		cmd.ExtraFiles = []*os.File{activation}
	}
	cmd.Env = env
	if identity != nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{Credential: identity}
	}
	path := filepath.Join(privateFixtureDirectory(t), "process.log")
	output, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stdout, cmd.Stderr = output, output
	process := &linuxProcess{cmd: cmd, done: make(chan struct{}), output: path}
	if err := cmd.Start(); err != nil {
		output.Close()
		t.Fatal(err)
	}
	go func() {
		process.err = cmd.Wait()
		output.Close()
		close(process.done)
	}()
	t.Cleanup(func() {
		select {
		case <-process.done:
		default:
			cmd.Process.Signal(syscall.SIGTERM)
			select {
			case <-process.done:
			case <-time.After(5 * time.Second):
				cmd.Process.Kill()
				<-process.done
				t.Error("daemon required forced cleanup")
			}
		}
		if t.Failed() {
			body, _ := os.ReadFile(path)
			t.Log(string(body))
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
		if process.err != nil || time.Since(started) > 2*time.Second {
			t.Fatal("daemon failed bounded signal shutdown", process.err, time.Since(started))
		}
	case <-time.After(3 * time.Second):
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
				body, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				var settings map[string]any
				if err := yaml.Unmarshal(body, &settings); err != nil {
					t.Fatal(err)
				}
				rawListeners := make(map[string]any)
				dnsTCP, dnsUDP := nettest.ListenPair(t)
				kerberosTCP, kerberosUDP := nettest.ListenPair(t)
				ports := map[string]int{"dns": dnsTCP.Addr().(*net.TCPAddr).Port, "kerberos": kerberosTCP.Addr().(*net.TCPAddr).Port}
				for name, enabled := range map[string]bool{"dns": dns, "kerberos": kerberos} {
					listener := map[string]any{"port": ports[name]}
					if !enabled {
						listener["enabled"] = false
					}
					rawListeners[name] = listener
				}
				settings["listeners"] = rawListeners
				settings["ldap"] = map[string]any{"server": fmt.Sprintf("ldaps://127.0.0.1:%d", availableFixturePort(t, "127.0.0.1"))}
				body, err = yaml.Marshal(settings)
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, body, 0600); err != nil {
					t.Fatal(err)
				}
				f := &linuxDirectoryFixture{observe: fmt.Sprintf("127.0.0.1:%d", availableFixturePort(t, "127.0.0.1")),
					http: &http.Client{Timeout: 200 * time.Millisecond}}
				// The executable cannot inherit proxy descriptors. Hold both namespaces
				// until startup, then classify any handoff collision without retrying.
				for _, reservation := range []interface{ Close() error }{dnsTCP, dnsUDP, kerberosTCP, kerberosUDP} {
					if err := reservation.Close(); err != nil {
						t.Fatal(err)
					}
				}
				process := launchLinuxProcess(t, binary, []string{"--config", path, "--state-directory", filepath.Join(filepath.Dir(path), "state"),
					"--observe-addr", f.observe}, nil, "")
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
				duplicate.Close()
				t.Fatal("paired fixture did not retain UDP ownership")
			}
			if duplicate, err := net.Listen("tcp4", tcp.Addr().String()); err == nil {
				duplicate.Close()
				t.Fatal("paired fixture did not retain TCP ownership")
			}
		})
	}
}

func TestLinuxShippedDaemonLifecycle(t *testing.T) {
	root := privateFixtureDirectory(t)
	binary := filepath.Join(root, "adbind")
	buildCtx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	build := exec.CommandContext(buildCtx, "go", "build", "-o", binary, ".")
	if body, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build actual Linux entry point: %v\n%s", err, body)
	}
	for _, pair := range [][2]bool{{true, false}, {true, true}, {false, true}, {false, false}} {
		t.Run(fmt.Sprintf("foreground-wb%t-ldap%t", pair[0], pair[1]), func(t *testing.T) {
			cfg, path := runtimeFixture(t, pair[0], pair[1])
			body, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			body = append(body, []byte(fmt.Sprintf("ldap: {server: 'ldaps://127.0.0.1:%d'}\n", availableFixturePort(t, "127.0.0.1")))...)
			if err := os.WriteFile(path, body, 0600); err != nil {
				t.Fatal(err)
			}
			state := filepath.Join(filepath.Dir(path), "state")
			observe := fmt.Sprintf("127.0.0.1:%d", availableFixturePort(t, "127.0.0.1"))
			args := []string{"--config", path, "--state-directory", state, "--observe-addr", observe}
			process := launchLinuxProcess(t, binary, args, nil, "")
			client := &http.Client{Timeout: 200 * time.Millisecond}
			metrics := func() linuxRuntimeSnapshot {
				response, err := client.Get("http://" + observe + "/metrics")
				if err != nil {
					return linuxRuntimeSnapshot{}
				}
				defer response.Body.Close()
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
				response.Body.Close()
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
				connection.Close()
			}
			duplicate := launchLinuxProcess(t, binary, args, nil, "")
			duplicate.rejects(t, "instance is already owned")
			if err := os.WriteFile(path, append(body, []byte("logging: {max_queue_events: 23}\n")...), 0600); err != nil {
				t.Fatal(err)
			}
			process.cmd.Process.Signal(syscall.SIGHUP)
			waitLinux(t, func() bool { return strings.Contains(metrics().ReloadError, "restart required") }, "SIGHUP static-policy refusal")
			if metrics().Generation != 1 {
				t.Fatal("failed reload replaced outage generation")
			}
			if pair[1] {
				if err := os.WriteFile(path, append(body, []byte("ldap_proxy: {auth: {mode: race}}\n")...), 0600); err != nil {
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
		defer listener.Close()
		file, err := listener.File()
		if err != nil {
			t.Fatal(err)
		}
		defer file.Close()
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
		connection.Close()
		process.stop(t, syscall.SIGTERM)
		if _, err := os.Lstat(cfg.SocketPath); err != nil {
			t.Fatal("daemon unlinked unit-owned socket", err)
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
		defer tcp.Close()
		tcpFile, err := tcp.File()
		if err != nil {
			t.Fatal(err)
		}
		defer tcpFile.Close()
		wrongType := launchLinuxProcess(t, binary, args, tcpFile, "1")
		wrongType.rejects(t, "Unix stream socket")
	})
	t.Run("risk-acknowledgments", func(t *testing.T) {
		_, path := runtimeFixture(t, false, true)
		body, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		body = append(body, []byte("ldap_proxy: {auth: {mode: race, password_cache: {enabled: true}}}\n")...)
		if err := os.WriteFile(path, body, 0600); err != nil {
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
