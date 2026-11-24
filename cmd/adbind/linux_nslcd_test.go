//go:build linux

package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"path/filepath"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/internal/querytest"
	"github.com/otuschhoff/adbind/pkg/config"
	"github.com/otuschhoff/adbind/pkg/identityquery"
	"github.com/otuschhoff/adbind/pkg/netgroup"
	"github.com/otuschhoff/adbind/pkg/nssdb"
	"github.com/otuschhoff/adbind/pkg/reconfigure"
)

func TestLinuxNSLCDPublicQueriesStatusAndCrossFamilyAdmission(t *testing.T) {
	cfg, path := runtimeFixture(t, false, false)
	cfg.ServiceLimits.MaxBytes = 12 << 20
	cfg.ServiceLimits.IOTimeout = 3 * time.Second
	socket := filepath.Join(filepath.Dir(path), "nslcd")
	nssSocket := filepath.Join(filepath.Dir(path), "nss")
	database := config.QueryDatabaseConfig{Enabled: true, Schema: "rfc2307-ad", BaseDN: "OU=DB,DC=example,DC=test"}
	cfg.IdentityQueries = &config.IdentityQueriesConfig{
		Services: database, Hosts: database, Networks: database,
		Netgroups: config.QueryNetgroupsConfig{Enabled: true, Schema: "rfc2307", BaseDN: "OU=NG,DC=example,DC=test"},
		Endpoints: []config.QueryEndpointConfig{
			{Name: "directory", Enabled: true, Kind: "nslcd", Profile: "debian12-amd64", Path: socket},
			{Name: "nss", Enabled: true, Kind: "sssd-nss", Profile: "debian12-amd64", Path: nssSocket},
		},
	}
	cfg.IdentityQueries.Enumeration.Enabled = true
	base, backend := querytest.New(t)
	defer base.Retire()
	var hosts atomic.Int32
	service, err := identityquery.New([]identityquery.Scope{{
		DNSName: "example.test", Primary: true,
		Checkpoint: func(context.Context) (func(context.Context) error, error) {
			return func(ctx context.Context) error { return ctx.Err() }, nil
		},
		DatabaseCheckpoint: func(context.Context) (func(context.Context) error, error) {
			return func(ctx context.Context) error { return ctx.Err() }, nil
		},
		Hosts: func(context.Context) ([]nssdb.Host, error) {
			hosts.Add(1)
			return []nssdb.Host{{Name: "host", Addresses: []netip.Addr{netip.MustParseAddr("192.0.2.10")}}}, nil
		},
		Services: func(context.Context) ([]nssdb.Service, error) {
			return []nssdb.Service{{Name: "https", Port: 443, Protocol: "tcp"}}, nil
		},
		Networks: func(context.Context) ([]nssdb.Network, error) {
			return []nssdb.Network{{Name: "net", Address: netip.MustParseAddr("192.0.2.0")}}, nil
		},
		Netgroups: func(context.Context, string) ([]netgroup.Triple, error) {
			return []netgroup.Triple{{User: "alice"}}, nil
		},
		Open: func(ctx context.Context) (identityquery.Backend, func() error) {
			bound := *backend
			bound.Context = ctx
			return &bound, func() error { return nil }
		},
	}})
	if err != nil {
		t.Fatal(err)
	}
	defer service.Retire()
	source := &linuxFixtureSource{cfg: cfg.Snapshot(), version: 1}
	engine := fixtureEngine(t, cfg, source.read, func(engine *linuxEngine) reconfigure.Prepare {
		return func(_ context.Context, candidate *config.Config) (reconfigure.Candidate, error) {
			result, err := fixtureGeneration(engine, candidate, true)
			result.Queries = service
			return result, err
		}
	})
	waitLinux(t, func() bool { return engine.Snapshot().Readiness == "ready" }, "nslcd generation readiness")
	status := engine.Snapshot()
	if status.WinbindEnabled || status.WinbindBound || engine.automount != nil || len(status.IdentityQueries) != 2 {
		t.Fatal("nslcd activated unrelated legacy or mutation services", status)
	}
	for _, endpoint := range status.IdentityQueries {
		if endpoint.Name != "directory" {
			continue
		}
		if !endpoint.Bound || endpoint.Kind != "nslcd" || !endpoint.Enumeration || !endpoint.Netgroups || !endpoint.Hosts ||
			!endpoint.Services || !endpoint.Networks || endpoint.Certificates || endpoint.SubIDs || endpoint.Sudo ||
			!slices.Contains(endpoint.Capabilities, "PASSWD_ALL") || !slices.Contains(endpoint.Capabilities, "GROUP_BYMEMBER") ||
			slices.Contains(endpoint.Capabilities, "SHADOW_ALL") {
			t.Fatal("nslcd status does not describe its actual query-only contract", endpoint)
		}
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
	waitLinux(t, func() bool { return engine.observation().Admission.ReservedBytes == 12<<20 }, "nslcd complete working-set admission")
	before := engine.observation().Admission.RejectedWork
	rejected := dial(nssSocket)
	var one [1]byte
	if n, err := rejected.Read(one[:]); n != 0 || !errors.Is(err, io.EOF) {
		t.Fatal("shared exhaustion did not reject before reading NSS request", n, err)
	}
	waitLinux(t, func() bool { return engine.observation().Admission.RejectedWork > before }, "cross-family rejection accounting")
	if backend.Calls.Load() != 0 || hosts.Load() != 0 {
		t.Fatal("admission rejection performed provider work")
	}
	closeLinuxSocketFixture(t, held)
	waitLinux(t, func() bool { return engine.observation().Admission.ReservedBytes == 0 }, "nslcd abandoned framing drain")
	for _, action := range []uint32{0x80001, 0x40006, 0x50001, 0x80008, 0x40008, 0xb0008, 0x70008, 0x60001} {
		conn := dial(socket)
		request := make([]byte, 8)
		binary.BigEndian.PutUint32(request, 2)
		binary.BigEndian.PutUint32(request[4:], action)
		if action == 0x80001 || action == 0x40006 || action == 0x50001 || action == 0x60001 {
			name := "alice"
			length := uint32(len("alice"))
			if action == 0x50001 {
				name = "host"
				length = uint32(len("host"))
			}
			request = binary.BigEndian.AppendUint32(request, length)
			request = append(request, name...)
		}
		if _, err := conn.Write(request); err != nil {
			t.Fatal(err)
		}
		reply, err := io.ReadAll(conn)
		closeLinuxSocketFixture(t, conn)
		if err != nil || len(reply) <= 12 || binary.BigEndian.Uint32(reply) != 2 || binary.BigEndian.Uint32(reply[4:]) != action ||
			binary.BigEndian.Uint32(reply[len(reply)-4:]) != 2 {
			t.Fatal("daemon did not dispatch bounded nslcd stream", action, reply, err)
		}
		if action == 0x80001 && !bytes.Contains(reply, []byte("alice@example.test")) {
			t.Fatal("daemon bypassed shared canonical identity projection")
		}
		waitLinux(t, func() bool { return engine.observation().Admission.ReservedBytes == 0 }, "one-shot nslcd admission release")
	}
	if hosts.Load() != 1 {
		t.Fatal("optional host provider was not independently dispatched", hosts.Load())
	}
	closeCtx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := engine.Close(closeCtx); err != nil {
		t.Fatal(err)
	}
	if admission := engine.observation().Admission; admission.Workers != 0 || admission.ReservedBytes != 0 {
		t.Fatal("nslcd did not fully drain", admission)
	}
	if usage := identityquery.EnumerationUsage(); usage.Leases != 0 || usage.Bytes != 0 {
		t.Fatal("nslcd leaked preflight snapshot", usage)
	}
}
