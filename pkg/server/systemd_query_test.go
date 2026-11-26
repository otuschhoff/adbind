//go:build linux

package server

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
)

func runActivationChild(t *testing.T) {
	t.Helper()
	if err := os.Setenv("LISTEN_PID", strconv.Itoa(os.Getpid())); err != nil {
		t.Fatal(err)
	}
	var expected map[string]QueryActivation
	if err := json.Unmarshal([]byte(os.Getenv("ADBIND_QUERY_EXPECTED")), &expected); err != nil {
		t.Fatal(err)
	}
	var guard *os.File
	guardCalls := 0
	missingFD := os.Getenv("ADBIND_QUERY_MISSING_FD") == "1"
	if missingFD {
		if err := syscall.Close(4); err != nil {
			t.Fatal(err)
		}
	}
	listeners, err := SystemdQueryListenersWithGuard(expected, os.Getenv("ADBIND_QUERY_UNNAMED") == "1", func() error {
		guardCalls++
		var err error
		guard, err = os.Open(os.DevNull)
		if err == nil && os.Getenv("ADBIND_QUERY_GUARD_FAILURE") == "1" {
			return fmt.Errorf("ownership guard unavailable")
		}
		return err
	})
	if !missingFD && (guardCalls != 1 || guard == nil) || missingFD && (guardCalls != 0 || guard != nil) {
		t.Fatal("ownership guard was not acquired")
	}
	if guard != nil {
		defer closeSocketFixture(t, guard)
		if _, statErr := guard.Stat(); statErr != nil {
			t.Fatal("activation consumed the guard's descriptor", statErr)
		}
	}
	wantError := os.Getenv("ADBIND_QUERY_ERROR") == "1"
	if (err != nil) != wantError {
		t.Fatalf("activation error = %v, expected failure = %v", err, wantError)
	}
	checkActivationCleanup(t, listeners)
}

func checkActivationCleanup(t *testing.T, listeners map[string]net.Listener) {
	t.Helper()
	for _, name := range []string{"LISTEN_PID", "LISTEN_FDS", "LISTEN_FDNAMES"} {
		if _, present := os.LookupEnv(name); present {
			t.Fatal("activation environment was not consumed", name)
		}
	}
	count, err := strconv.Atoi(os.Getenv("ADBIND_QUERY_CLAIMED"))
	if err != nil {
		t.Fatal(err)
	}
	for fd := 3; fd < 3+count; fd++ {
		var stat syscall.Stat_t
		if err := syscall.Fstat(fd, &stat); err != syscall.EBADF {
			t.Fatal("inherited descriptor leaked", fd, err)
		}
	}
	for _, listener := range listeners {
		if err := listener.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

func TestSystemdQueryActivationDescriptors(t *testing.T) {
	if os.Getenv("ADBIND_QUERY_ACTIVATION_CHILD") == "1" {
		runActivationChild(t)
		return
	}
	for _, variant := range []string{"valid", "legacy-unnamed", "unnamed-new", "missing", "duplicate", "unknown", "name-count", "address", "type", "not-listening", "duplicate-fd", "missing-fd", "guard-failure"} {
		t.Run(variant, func(t *testing.T) {
			root := t.TempDir()
			expected := make(map[string]QueryActivation)
			files := make([]*os.File, 2)
			for index, name := range []string{"first", "second"} {
				path := filepath.Join(root, name)
				expected[name] = QueryActivation{Path: path, Required: true}
				listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { closeSocketFixture(t, listener) })
				files[index], err = listener.File()
				if err != nil {
					t.Fatal(err)
				}
				file := files[index]
				t.Cleanup(func() { closeSocketFixture(t, file) })
			}
			names, count, unnamed := "first:second", 2, false
			switch variant {
			case "legacy-unnamed":
				delete(expected, "second")
				count, names, unnamed = 1, "", true
			case "unnamed-new":
				names = ""
			case "missing":
				count, names = 1, "first"
			case "duplicate":
				names = "first:first"
			case "unknown":
				names = "first:other"
			case "name-count":
				names = "first"
			case "address":
				expected["second"] = QueryActivation{Path: filepath.Join(root, "wrong"), Required: true}
			case "type":
				tcp, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { closeSocketFixture(t, tcp) })
				file, err := tcp.File()
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { closeSocketFixture(t, file) })
				files[1] = file
			case "not-listening":
				fd, err := syscall.Socket(syscall.AF_UNIX, syscall.SOCK_STREAM|syscall.SOCK_CLOEXEC, 0)
				if err != nil {
					t.Fatal(err)
				}
				file := os.NewFile(uintptr(fd), "not-listening")
				t.Cleanup(func() { closeSocketFixture(t, file) })
				files[1] = file
			case "duplicate-fd":
				files[1] = files[0]
			}
			body, err := json.Marshal(expected)
			if err != nil {
				t.Fatal(err)
			}
			command := exec.CommandContext(t.Context(), "/proc/self/exe", "-test.run=^TestSystemdQueryActivationDescriptors$")
			command.ExtraFiles = files
			failure := variant != "valid" && variant != "legacy-unnamed"
			command.Env = append(os.Environ(), "ADBIND_QUERY_ACTIVATION_CHILD=1",
				"ADBIND_QUERY_EXPECTED="+string(body), "LISTEN_FDNAMES="+names,
				fmt.Sprintf("LISTEN_FDS=%d", count), fmt.Sprintf("ADBIND_QUERY_CLAIMED=%d", count),
				"ADBIND_QUERY_MISSING_FD="+strconv.Itoa(boolInt(variant == "missing-fd")),
				"ADBIND_QUERY_GUARD_FAILURE="+strconv.Itoa(boolInt(variant == "guard-failure")),
				"ADBIND_QUERY_ERROR="+strconv.Itoa(boolInt(failure)), "ADBIND_QUERY_UNNAMED="+strconv.Itoa(boolInt(unnamed)))
			if body, err := command.CombinedOutput(); err != nil {
				t.Fatalf("activation child: %v\n%s", err, body)
			}
			for _, name := range []string{"first", "second"} {
				if _, err := os.Lstat(filepath.Join(root, name)); err != nil {
					t.Fatal("activation removed externally owned socket", err)
				}
			}
		})
	}
}

func boolInt(value bool) int {
	if value {
		return 1
	}
	return 0
}

func TestSystemdQueryMissingRequiredAndForeignPID(t *testing.T) {
	t.Setenv("LISTEN_PID", "")
	t.Setenv("LISTEN_FDS", "")
	expected := map[string]QueryActivation{"needed": {Path: "/unused", Required: true}}
	if _, err := SystemdQueryListeners(expected, false); err == nil || !strings.Contains(err.Error(), "missing required") {
		t.Fatal("missing descriptor was accepted", err)
	}
	t.Setenv("LISTEN_PID", strconv.Itoa(os.Getpid()+1))
	t.Setenv("LISTEN_FDS", "1")
	listeners, err := SystemdQueryListeners(nil, false)
	if err != nil || len(listeners) != 0 || os.Getenv("LISTEN_FDS") != "1" {
		t.Fatal("consumed foreign activation environment", listeners, err)
	}
}
