//go:build linux

package adbind

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/internal/querytest"
	"github.com/otuschhoff/adbind/pkg/config"
	"github.com/otuschhoff/adbind/pkg/netutil"
	"github.com/otuschhoff/adbind/pkg/protocol"
	"github.com/otuschhoff/adbind/pkg/reconfigure"
)

func TestLinuxUserDBPublicProviderStatusAndCrossFamilyAdmission(t *testing.T) {
	cfg, path := runtimeFixture(t, false, false)
	cfg.ServiceLimits.MaxBytes = netutil.UserDBConnectionBytes
	cfg.ServiceLimits.IOTimeout = 3 * time.Second
	cfg.ServiceLimits.RequestTimeout = time.Second
	socket := filepath.Join(filepath.Dir(path), protocol.UserDBService)
	nss := filepath.Join(filepath.Dir(path), "nss")
	cfg.IdentityQueries = &config.IdentityQueriesConfig{Endpoints: []config.QueryEndpointConfig{
		{Name: "directory", Enabled: true, Kind: "userdb", Profile: "fedora44-amd64", Path: socket},
		{Name: "nss", Enabled: true, Kind: "sssd-nss", Profile: "debian12-amd64", Path: nss},
	}}
	cfg.IdentityQueries.Enumeration.Enabled = true
	service, backend := querytest.New(t)
	defer service.Retire()
	source := &linuxFixtureSource{cfg: cfg.Snapshot(), version: 1}
	engine := fixtureEngine(t, cfg, source.read, func(engine *linuxEngine) reconfigure.Prepare {
		return func(_ context.Context, candidate *config.Config) (reconfigure.Candidate, error) {
			result, err := fixtureGeneration(engine, candidate, true)
			result.Queries = service
			return result, err
		}
	})
	waitLinux(t, func() bool { return engine.Snapshot().Readiness == "ready" }, "userdb generation readiness")
	status := engine.Snapshot()
	if status.WinbindEnabled || status.WinbindBound || engine.automount != nil || len(status.IdentityQueries) != 2 {
		t.Fatal("userdb activated legacy/authentication/mutation services", status)
	}
	found := false
	for _, endpoint := range status.IdentityQueries {
		if endpoint.Name != "directory" {
			continue
		}
		found = true
		if endpoint.Kind != "userdb" || !endpoint.Bound || endpoint.Service != protocol.UserDBService ||
			!endpoint.Enumeration || endpoint.Netgroups || endpoint.Services || endpoint.Hosts || endpoint.Networks ||
			endpoint.SSHUsers || endpoint.Sudo || endpoint.SubIDs || endpoint.Certificates ||
			!slices.Contains(endpoint.Capabilities, "GetMemberships") || !slices.Contains(endpoint.Capabilities, "EnumerateUsers") ||
			slices.Contains(endpoint.Capabilities, "SetPassword") {
			t.Fatal("userdb status misrepresents effective public provider", endpoint)
		}
	}
	if !found {
		t.Fatal("userdb endpoint absent from status")
	}
	dial := func(path string) net.Conn {
		t.Helper()
		conn, err := net.DialTimeout("unix", path, time.Second)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { closeLinuxSocketFixture(t, conn) })
		if err := conn.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
			t.Fatal(err)
		}
		return conn
	}
	held := dial(socket)
	waitLinux(t, func() bool { return engine.observation().Admission.ReservedBytes == netutil.UserDBConnectionBytes }, "userdb complete working-set reservation")
	before := engine.observation().Admission.RejectedWork
	rejected := dial(nss)
	var one [1]byte
	if n, err := rejected.Read(one[:]); n != 0 || !errors.Is(err, io.EOF) {
		t.Fatal("shared admission did not reject before provider work", n, err)
	}
	waitLinux(t, func() bool { return engine.observation().Admission.RejectedWork > before }, "userdb cross-family rejection accounting")
	if backend.Calls.Load() != 0 {
		t.Fatal("admission rejection borrowed identity source")
	}
	closeLinuxSocketFixture(t, held)
	waitLinux(t, func() bool { return engine.observation().Admission.ReservedBytes == 0 }, "abandoned userdb framing drain")
	conn := dial(socket)
	reader := bufio.NewReader(conn)
	for _, test := range []struct {
		method, selector, expected string
		more                       bool
		count                      int
	}{
		{"GetUserRecord", `"uid":20001`, "alice@example.test", false, 1},
		{"GetGroupRecord", `"groupName":"extra@example.test"`, "bob@example.test", false, 1},
		{"GetMemberships", `"userName":"alice@example.test"`, "alice@example.test", true, 2},
		{"GetMemberships", `"groupName":"extra@example.test"`, "extra@example.test", true, 2},
		{"GetUserRecord", "", "alice@example.test", true, 2},
		{"GetMemberships", "", "example.test", true, 3},
	} {
		body := `{"method":"io.systemd.UserDatabase.` + test.method + `","parameters":{"service":"io.adbind.UserDatabase"`
		if test.selector != "" {
			body += "," + test.selector
		}
		body += "}"
		if test.more {
			body += `,"more":true`
		}
		if _, err := conn.Write([]byte(body + "}\x00")); err != nil {
			t.Fatal(err)
		}
		for i := range test.count {
			reply, err := reader.ReadBytes(0)
			if err != nil {
				t.Fatal("daemon userdb stream failed", test, err)
			}
			var frame struct {
				Parameters json.RawMessage `json:"parameters"`
				Continues  bool            `json:"continues"`
				Error      string          `json:"error"`
			}
			if err := json.Unmarshal(reply[:len(reply)-1], &frame); err != nil || frame.Error != "" ||
				frame.Continues != (i < test.count-1) || i == 0 && !bytes.Contains(frame.Parameters, []byte(test.expected)) {
				t.Fatal("daemon bypassed shared identity or Varlink stream semantics", test, string(reply), err)
			}
		}
	}
	closeLinuxSocketFixture(t, conn)
	waitLinux(t, func() bool { return engine.observation().Admission.ReservedBytes == 0 }, "persistent userdb peer drain")
	closeCtx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := engine.Close(closeCtx); err != nil {
		t.Fatal(err)
	}
	if usage := engine.observation().Admission; usage.Workers != 0 || usage.ReservedBytes != 0 {
		t.Fatal("userdb left live admission ownership", usage)
	}
}
