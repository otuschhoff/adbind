//go:build linux

package adbind

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/internal/querytest"
	"github.com/otuschhoff/adbind/pkg/config"
	"github.com/otuschhoff/adbind/pkg/identityquery"
	"github.com/otuschhoff/adbind/pkg/protocol"
	"github.com/otuschhoff/adbind/pkg/reconfigure"
)

func TestLinuxSSSDOnlyMixedAndPendingEndpoints(t *testing.T) {
	for _, mode := range []string{"sssd-only", "all-three", "sssd-enumeration", "all-three-enumeration", "pending", "missing-provider"} {
		t.Run(mode, func(t *testing.T) {
			legacy, ready := strings.HasPrefix(mode, "all-three"), mode != "pending"
			enumeration := strings.HasSuffix(mode, "enumeration")
			cfg, path := runtimeFixture(t, legacy, false)
			socket := filepath.Join(filepath.Dir(path), "sss")
			cfg.IdentityQueries = &config.IdentityQueriesConfig{Endpoints: []config.QueryEndpointConfig{{
				Name: "sss", Enabled: true, Kind: "sssd-nss", Path: socket, Profile: "debian12-amd64",
			}}}
			cfg.IdentityQueries.Enumeration.Enabled = enumeration
			if legacy {
				cfg.IdentityQueries.Endpoints = append(cfg.IdentityQueries.Endpoints, config.QueryEndpointConfig{
					Name: "native", Enabled: true, Kind: "winbind", Path: filepath.Join(filepath.Dir(path), "native"), Profile: "ubuntu2204-amd64",
				})
			}
			source := &linuxFixtureSource{cfg: cfg.Snapshot(), version: 1}
			engine := fixtureEngine(t, cfg, source.read, func(engine *linuxEngine) reconfigure.Prepare {
				var service *identityquery.Service
				if ready && mode != "missing-provider" {
					// Use the runtime accounting owner, as production generations do.
					service, _ = querytest.NewWithEnumeration(t, &engine.enumeration)
				}
				return func(_ context.Context, candidate *config.Config) (reconfigure.Candidate, error) {
					result, err := fixtureGeneration(engine, candidate, ready)
					result.Queries = service
					return result, err
				}
			})
			if mode == "missing-provider" {
				waitLinux(t, func() bool {
					return strings.Contains(engine.manager.Status().LastError, "no read-only identity query provider")
				}, "SSSD provider validation")
			} else if ready {
				waitLinux(t, func() bool { return engine.Snapshot().Readiness == "ready" }, "SSSD generation readiness")
			}
			status := engine.Snapshot()
			if status.WinbindEnabled != legacy || status.WinbindBound != legacy || len(status.IdentityQueries) != 1+2*btoi(legacy) {
				t.Fatal("SSSD-only/mixed listener accounting is incorrect", status)
			}
			found := false
			for _, endpoint := range status.IdentityQueries {
				if endpoint.Name == "sss" {
					found = endpoint.Bound && endpoint.Enumeration == enumeration && endpoint.Kind == "sssd-nss" && len(endpoint.Capabilities) > 0
				}
			}
			if !found {
				t.Fatal("SSSD capabilities or lifecycle status missing")
			}
			conn, err := net.DialTimeout("unix", socket, time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer func() {
				if err := conn.Close(); err != nil {
					t.Errorf("close connection: %v", err)
				}
			}()
			if err := conn.SetDeadline(time.Now().Add(time.Second)); err != nil {
				t.Fatal(err)
			}
			exchange := func(command uint32, body []byte) []byte {
				t.Helper()
				request, err := protocol.MarshalSSSDResponse(command, 0, body)
				if err != nil {
					t.Fatal(err)
				}
				if n, err := conn.Write(request); err != nil || n != len(request) {
					t.Fatal("SSSD runtime write", n, err)
				}
				reply := make([]byte, 16)
				if _, err := io.ReadFull(conn, reply); err != nil {
					t.Fatal(err)
				}
				length := binary.LittleEndian.Uint32(reply)
				if length < 16 || length > protocol.SSSDMaxPacket {
					t.Fatal("unbounded runtime response")
				}
				payload := make([]byte, int(length)-16)
				if _, err := io.ReadFull(conn, payload); err != nil {
					t.Fatal(err)
				}
				return append(reply, payload...)
			}
			version := exchange(1, []byte{1, 0, 0, 0})
			if len(version) != 20 || binary.LittleEndian.Uint32(version[8:]) != 0 || binary.LittleEndian.Uint32(version[16:]) != 1 {
				t.Fatal("SSSD version depends on directory readiness")
			}
			reply := exchange(0x11, append([]byte("alice"), 0))
			if ready && mode != "missing-provider" {
				if len(reply) <= 24 || binary.LittleEndian.Uint32(reply[8:]) != 0 || binary.LittleEndian.Uint32(reply[16:]) != 1 {
					t.Fatal("SSSD did not borrow the published identity generation")
				}
			} else if len(reply) != 16 || binary.LittleEndian.Uint32(reply[8:]) == 0 || status.DirectoryReady {
				t.Fatal("unavailable SSSD provider became absence/success/readiness")
			}
			set := exchange(0x13, nil)
			if enumeration {
				checkSSSDEnumeration(t, engine, set, exchange)
			} else if binary.LittleEndian.Uint32(set[8:]) != 11 {
				t.Fatal("disabled enumeration became success/EOF", set)
			}
			closeCtx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			if err := engine.Close(closeCtx); err != nil {
				t.Fatal(err)
			}
			if admission := engine.observation().Admission; admission.Workers != 0 || admission.ReservedBytes != 0 {
				t.Fatal("SSSD endpoint did not drain admission", admission)
			}
			if usage := engine.Snapshot().Enumeration; usage.Leases != 0 || usage.Bytes != 0 {
				t.Fatal("shutdown leaked enumeration", usage)
			}
		})
	}
}

func checkSSSDEnumeration(t *testing.T, engine *linuxEngine, set []byte, exchange func(uint32, []byte) []byte) {
	t.Helper()
	if binary.LittleEndian.Uint32(set[8:]) != 0 {
		t.Fatal("enabled enumeration failed", set)
	}
	usage := engine.Snapshot().Enumeration
	if usage.Leases != 1 || usage.Bytes <= 0 {
		t.Fatal("enumeration was not accounted", usage)
	}
	page := exchange(0x14, []byte{1, 0, 0, 0})
	if binary.LittleEndian.Uint32(page[8:]) != 0 || binary.LittleEndian.Uint32(page[16:]) != 1 {
		t.Fatal("enumeration page", page)
	}
	if used := engine.observation().Admission; used.ReservedBytes < 4<<20 {
		t.Fatal("enumeration scratch was not reserved", used)
	}
}
