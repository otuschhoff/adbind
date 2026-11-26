package sssdifp

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/godbus/dbus/v5"

	"github.com/otuschhoff/adbind/internal/querytest"
	"github.com/otuschhoff/adbind/pkg/identityquery"
	"github.com/otuschhoff/adbind/pkg/queryaccess"
)

// socketDirectory keeps local Unix socket paths short, regardless of TMPDIR.
func socketDirectory(t testing.TB) string {
	t.Helper()
	dir, err := os.MkdirTemp(".", ".ifp-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if removeAllErr := os.RemoveAll(dir); removeAllErr != nil {
			t.Error(removeAllErr)
		}
	})
	path, err := filepath.Abs(dir)
	if err != nil {
		t.Fatal(err)
	}
	return path
}

func privateBus(b testing.TB) string {
	b.Helper()
	dir := socketDirectory(b)
	cmd := exec.Command("dbus-daemon", "--session", "--nofork", "--address=unix:path=bus", "--print-address=1")
	cmd.Dir = dir
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		b.Fatal(err)
	}
	cmd.Stderr = os.Stderr
	if startErr := cmd.Start(); startErr != nil {
		b.Fatal(startErr)
	}
	b.Cleanup(func() {
		if signalErr := cmd.Process.Signal(os.Interrupt); signalErr != nil && !errors.Is(signalErr, os.ErrProcessDone) {
			b.Error(signalErr)
		}
		done := make(chan error, 1)
		go func() { done <- cmd.Wait() }()
		select {
		case clientExitErr := <-done:
			if clientExitErr != nil {
				var exit *exec.ExitError
				if !errors.As(clientExitErr, &exit) {
					b.Error(clientExitErr)
					break
				}
				if status, ok := exit.Sys().(syscall.WaitStatus); !ok || status.Signal() != syscall.SIGINT {
					b.Error(clientExitErr)
				}
			}
		case <-time.After(3 * time.Second):
			if killErr := cmd.Process.Kill(); killErr != nil && !errors.Is(killErr, os.ErrProcessDone) {
				b.Errorf("kill private capacity bus: %v", killErr)
			}
			b.Errorf("private capacity bus did not stop before deadline (wait: %v)", <-done)
		}
	})
	reader, ok := stdout.(interface{ SetReadDeadline(time.Time) error })
	if !ok {
		b.Fatal("private bus startup pipe has no deadline")
	}
	if setReadDeadlineErr := reader.SetReadDeadline(time.Now().Add(3 * time.Second)); setReadDeadlineErr != nil {
		b.Fatal(setReadDeadlineErr)
	}
	address, err := bufio.NewReader(stdout).ReadString('\n')
	const prefix = "unix:path=bus,"
	if err != nil || !strings.HasPrefix(address, prefix) {
		b.Fatalf("private capacity bus startup: %q %v", address, err)
	}
	return filepath.Join(dir, "bus")
}

// Synthetic fixture-backed public InfoPipe requests over an isolated local bus.
// Includes client marshalling, bus UID authentication, public handler and reply,
// but is not stock-client, AD, host/system-bus or full transport certification.
func BenchmarkQueryCapacity(b *testing.B) {
	pathBytes := len(userPath("example.test", 30000))
	memberCount := (MaxProjectionBytes - len("users") - 64) / (pathBytes + 16)
	largeName := fmt.Sprintf("group_users%d_near_projection64KiB", memberCount)
	for _, scenario := range []string{
		"user_getall_repeated_warm_fixture_users2_groups2",
		largeName,
		"denied_users2_groups2",
		"unavailable_users2_groups2",
	} {
		b.Run(scenario, func(b *testing.B) {
			source, backend := querytest.New(b)
			b.Cleanup(source.Retire)
			want := map[string]dbus.Variant{
				"name": dbus.MakeVariant("alice@example.test"), "uidNumber": dbus.MakeVariant(uint32(20001)),
				"gidNumber": dbus.MakeVariant(uint32(21001)), "gecos": dbus.MakeVariant("Alice Example"),
				"homeDirectory": dbus.MakeVariant("/home/alice"), "loginShell": dbus.MakeVariant("/bin/bash"),
				"domain": dbus.MakeVariant(domainPath("example.test")), "domainname": dbus.MakeVariant("example.test"),
				"groups": dbus.MakeVariant([]dbus.ObjectPath{groupPath("example.test", 21001), groupPath("example.test", 21002)}),
			}
			large := scenario == largeName
			var wantPaths []dbus.ObjectPath
			projectionBytes := 0
			if large {
				if memberCount > MaxMembers {
					b.Fatal("projection fixture exceeds maintained member ceiling")
				}
				backend.Groups[0].Members = nil
				for i := range memberCount {
					user := *backend.Users[0]
					user.Username, user.UID = fmt.Sprintf("member%04d", i), uint32(30000+i)
					user.SID = querytest.SID + "-" + strconv.Itoa(30000+i)
					user.DN = "CN=" + user.Username + ",DC=example,DC=test"
					backend.Users = append(backend.Users, &user)
					backend.Groups[0].Members = append(backend.Groups[0].Members, user.Username)
					wantPaths = append(wantPaths, userPath("example.test", user.UID))
				}
				projectionBytes = len("users") + 64 + memberCount*(pathBytes+16)
				b.Logf("synthetic group users=%d accounted projection=%d/%d bytes", memberCount, projectionBytes, MaxProjectionBytes)
			}
			if scenario == "unavailable_users2_groups2" {
				backend.Fail = &identityquery.Error{Code: identityquery.Unavailable, Cause: errors.New("synthetic source unavailable")}
			}
			uids := []uint32{}
			if scenario != "denied_users2_groups2" {
				uids = append(uids, effectiveUID(b))
			}
			policy, err := queryaccess.NewPolicy(queryaccess.InfoPipe, uids)
			if err != nil {
				b.Fatal(err)
			}
			socket := privateBus(b)
			service, err := Start(b.Context(), Options{Socket: socket, Profile: "debian12-amd64", Policy: policy, Borrow: querytest.Borrow(source)})
			if err != nil {
				b.Fatal(err)
			}
			b.Cleanup(func() {
				ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
				defer cancel()
				if closeErr := service.Close(ctx); closeErr != nil {
					b.Error(closeErr)
				}
			})
			client, err := dbus.Connect("unix:path=" + socket)
			if err != nil {
				b.Fatal(err)
			}
			b.Cleanup(func() {
				if err := client.Close(); err != nil {
					b.Error(err)
				}
			})
			if !service.Snapshot().Connected {
				b.Fatal("private capacity bus not responsive")
			}
			run := func() {
				ctx, cancel := context.WithTimeout(b.Context(), 3*time.Second)
				defer cancel()
				if large {
					var value dbus.Variant
					err := client.Object(Name, groupPath("example.test", 21001)).CallWithContext(ctx, properties+".Get", 0, Name+".Groups.Group", "users").Store(&value)
					if err != nil || !reflect.DeepEqual(value.Value(), wantPaths) {
						b.Fatalf("complete group member content/count mismatch: %v", err)
					}
					return
				}
				var actual map[string]dbus.Variant
				call := client.Object(Name, userPath("example.test", 20001)).CallWithContext(ctx, properties+".GetAll", 0, Name+".Users.User")
				if scenario == "denied_users2_groups2" || scenario == "unavailable_users2_groups2" {
					wantError := "org.freedesktop.DBus.Error.AccessDenied"
					if scenario == "unavailable_users2_groups2" {
						wantError = "org.freedesktop.DBus.Error.Failed"
					}
					if busName(b, call.Err) != wantError {
						b.Fatal("public error classification", call.Err)
					}
					return
				}
				if err := call.Store(&actual); err != nil || !reflect.DeepEqual(actual, want) {
					b.Fatalf("complete user projection mismatch: %v %v", actual, err)
				}
			}
			backend.Calls.Store(0)
			run()
			work := backend.Calls.Load()
			if (scenario == "denied_users2_groups2" && work != 0) || (scenario != "denied_users2_groups2" && work == 0) {
				b.Fatal("unexpected preflight source work", work)
			}
			backend.Calls.Store(0)
			beforeDenials := service.Snapshot().AccessDenials
			b.ReportAllocs()
			b.ResetTimer()
			for range b.N {
				run()
			}
			b.StopTimer()
			if backend.Calls.Load() != work*int64(b.N) {
				b.Fatal("source work changed", backend.Calls.Load(), work, b.N)
			}
			if scenario == "denied_users2_groups2" {
				iterations := b.N
				denials := service.Snapshot().AccessDenials - beforeDenials
				if iterations < 0 || denials != uint64(iterations) {
					b.Fatalf("denial accounting: got %d denials for %d benchmark iterations", denials, iterations)
				}
			}
			b.ReportMetric(float64(work), "backend_calls/op")
			properties, records := len(fieldsFor(object{kind: "user"})), 1
			if large {
				properties = 1
				b.ReportMetric(float64(len(wantPaths)), "members/op")
				b.ReportMetric(float64(projectionBytes), "projection_bytes/op")
			} else if scenario == "denied_users2_groups2" || scenario == "unavailable_users2_groups2" {
				properties, records = 0, 0
			}
			b.ReportMetric(float64(properties), "properties/op")
			b.ReportMetric(float64(records), "records/op")
		})
	}
}
