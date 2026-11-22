//go:build linux

package main

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/internal/querytest"
	"github.com/otuschhoff/adbind/pkg/config"
	"github.com/otuschhoff/adbind/pkg/identityquery"
	"github.com/otuschhoff/adbind/pkg/protocol"
	"github.com/otuschhoff/adbind/pkg/reconfigure"
	"github.com/otuschhoff/adbind/pkg/sudorules"
)

func TestLinuxSudoKernelPeerDefaultDenyAndExplicitAdmission(t *testing.T) {
	for _, allowed := range []bool{false, true} {
		t.Run(map[bool]string{false: "default-deny", true: "explicit-admission"}[allowed], func(t *testing.T) {
			cfg, path := runtimeFixture(t, false, false)
			socket := filepath.Join(filepath.Dir(path), "sudo")
			cfg.IdentityQueries = &config.IdentityQueriesConfig{
				Sudo:      config.QueryDatabaseConfig{Enabled: true, Schema: "sudo-ldap-ad", BaseDN: "OU=Sudo,DC=example,DC=test"},
				Endpoints: []config.QueryEndpointConfig{{Name: "sudo", Kind: "sssd-sudo", Enabled: true, Profile: "debian12-amd64", Path: socket}},
			}
			cfg.IdentityQueries.Access.SSH.AllowedUIDs = []uint32{uint32(os.Geteuid())}
			if allowed {
				cfg.IdentityQueries.Access.Sudo.AllowedUIDs = []uint32{uint32(os.Geteuid())}
			}
			base, backend := querytest.New(t)
			defer base.Retire()
			var calls atomic.Int32
			service, err := identityquery.New([]identityquery.Scope{{
				DNSName: "example.test",
				Sudo: func(context.Context) ([]sudorules.Rule, error) {
					calls.Add(1)
					return []sudorules.Rule{{Name: "rule", Attributes: []sudorules.Attribute{{Name: "sudoUser", Values: []string{"alice"}}, {Name: "sudoHost", Values: []string{"ALL"}}, {Name: "sudoCommand", Values: []string{"/bin/id"}}}}}, nil
				},
				DatabaseCheckpoint: func(context.Context) (func(context.Context) error, error) {
					return func(context.Context) error { return nil }, nil
				},
				Open: func(ctx context.Context) (identityquery.Backend, func() error) {
					view := *backend
					view.Context = ctx
					return &view, func() error { return nil }
				},
			}})
			if err != nil {
				t.Fatal(err)
			}
			defer service.Retire()
			source := &linuxFixtureSource{cfg: cfg.Snapshot(), version: 1}
			engine := fixtureEngine(t, cfg, source.read, func(engine *linuxEngine) reconfigure.Prepare {
				return func(_ context.Context, candidate *config.Config) (reconfigure.Candidate, error) {
					result, fixtureGenerationErr := fixtureGeneration(engine, candidate, true)
					result.Queries = service
					return result, fixtureGenerationErr
				}
			})
			waitLinux(t, func() bool { return engine.Snapshot().Readiness == "ready" }, "sudo endpoint readiness")
			status := engine.Snapshot()
			if engine.automount != nil || status.Policy.QuerySudo == nil || status.Policy.AutomountSync != nil || len(status.IdentityQueries) != 1 {
				t.Fatal("sudo coupled host mutation", status)
			}
			endpoint := status.IdentityQueries[0]
			if !endpoint.Sudo || endpoint.SSHUsers || endpoint.SSHHosts || endpoint.Enumeration || endpoint.Automount || endpoint.Netgroups || !slices.Equal(endpoint.Capabilities, []string{"GET_VERSION", "SUDO_GET_SUDORULES", "SUDO_GET_DEFAULTS"}) {
				t.Fatal("inaccurate sudo capabilities", endpoint)
			}
			conn, err := net.DialTimeout("unix", socket, time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer func() {
				if closeErr := conn.Close(); closeErr != nil {
					t.Errorf("close connection: %v", closeErr)
				}
			}()
			if connSetDeadlineErr := conn.SetDeadline(time.Now().Add(3 * time.Second)); connSetDeadlineErr != nil {
				t.Fatal(connSetDeadlineErr)
			}
			frame, err := protocol.MarshalSSSDResponse(1, 0, []byte{1, 0, 0, 0})
			if err != nil {
				t.Fatal(err)
			}
			_, writeErr := conn.Write(frame)
			var header [16]byte
			_, readErr := io.ReadFull(conn, header[:])
			if !allowed {
				if readErr == nil {
					t.Fatal("unlisted kernel UID admitted by unrelated SSH policy")
				}
				waitLinux(t, func() bool { return engine.Snapshot().IdentityQueries[0].AccessDenials == 1 }, "kernel peer denial")
				if calls.Load() != 0 || backend.Calls.Load() != 0 {
					t.Fatal("denied peer performed identity or sudo provider work")
				}
				return
			}
			if writeErr != nil || readErr != nil {
				t.Fatal(writeErr, readErr)
			}
			var version [4]byte
			if _, readFullErr := io.ReadFull(conn, version[:]); readFullErr != nil || binary.LittleEndian.Uint32(version[:]) != 1 {
				t.Fatal("version negotiation", version, readFullErr)
			}
			body := binary.LittleEndian.AppendUint32(nil, 20001)
			body = append(body, []byte("alice\x00")...)
			frame, err = protocol.MarshalSSSDResponse(0xc1, 0, body)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := conn.Write(frame); err != nil {
				t.Fatal(err)
			}
			if _, err := io.ReadFull(conn, header[:]); err != nil {
				t.Fatal(err)
			}
			reply := make([]byte, int(binary.LittleEndian.Uint32(header[:]))-16)
			if _, err := io.ReadFull(conn, reply); err != nil {
				t.Fatal(err)
			}
			if binary.LittleEndian.Uint32(header[8:]) != 0 || binary.LittleEndian.Uint32(reply) != 0 || reply[4] != 0 || binary.LittleEndian.Uint32(reply[5:]) != 1 || calls.Load() != 1 || backend.Calls.Load() == 0 {
				t.Fatal("real sudo socket query failed", header, reply, calls.Load())
			}
		})
	}
}
