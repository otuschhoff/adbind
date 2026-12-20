//go:build linux

package adbind

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/pkg/config"
	"github.com/otuschhoff/adbind/pkg/identityquery"
	"github.com/otuschhoff/adbind/pkg/nssdb"
	"github.com/otuschhoff/adbind/pkg/protocol"
	"github.com/otuschhoff/adbind/pkg/reconfigure"
)

func TestLinuxDatabaseOptInsWirePolicyCapabilitiesAndSockets(t *testing.T) {
	cfg, path := runtimeFixture(t, false, false)
	socket := filepath.Join(filepath.Dir(path), "database-nss")
	policy := config.QueryDatabaseConfig{Enabled: true, Schema: "rfc2307-ad", BaseDN: "OU=DB,DC=example,DC=test"}
	cfg.IdentityQueries = &config.IdentityQueriesConfig{
		Services: policy, Hosts: policy, Networks: policy,
		Endpoints: []config.QueryEndpointConfig{{Name: "nss", Enabled: true, Kind: "sssd-nss", Profile: "debian12-amd64", Path: socket}},
	}
	service, err := identityquery.New([]identityquery.Scope{{
		DNSName: "example.test",
		Services: func(context.Context) ([]nssdb.Service, error) {
			return []nssdb.Service{{Name: "svc", Port: 443, Protocol: "tcp"}}, nil
		},
		Hosts: func(context.Context) ([]nssdb.Host, error) {
			return []nssdb.Host{{Name: "host", Addresses: []netip.Addr{netip.MustParseAddr("192.0.2.1")}}}, nil
		},
		Networks: func(context.Context) ([]nssdb.Network, error) {
			return []nssdb.Network{{Name: "net", Address: netip.MustParseAddr("192.0.2.0")}}, nil
		},
		Open: func(context.Context) (identityquery.Backend, func() error) {
			t.Error("database opened POSIX cache")
			return nil, nil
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
	waitLinux(t, func() bool { return engine.Snapshot().Readiness == "ready" }, "database endpoint readiness")
	status := engine.Snapshot()
	if len(status.IdentityQueries) != 1 {
		t.Fatal(status)
	}
	endpoint := status.IdentityQueries[0]
	if !endpoint.Services || !endpoint.Hosts || !endpoint.Networks || endpoint.Enumeration || endpoint.Netgroups ||
		!status.Policy.Databases.Services.Enabled || !status.Policy.Databases.Hosts.Enabled || !status.Policy.Databases.Networks.Enabled {
		t.Fatal("effective source policy lost at runtime", status)
	}
	for _, command := range []string{"GETSERVBYNAME", "GETHOSTBYNAME2", "GETNETBYNAME", "SETSERVENT", "SETHOSTENT", "SETNETENT"} {
		if !slices.Contains(endpoint.Capabilities, command) {
			t.Fatal("missing capability", command, endpoint)
		}
	}
	if slices.Contains(endpoint.Capabilities, "GETHOSTBYNAME") {
		t.Fatal("inactive host command falsely advertised")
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
	if err := conn.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	for _, query := range []struct {
		command uint32
		body    string
	}{{0xa1, "svc\x00tcp\x00"}, {0x52, "host\x00"}, {0x71, "net\x00"}} {
		packet, err := protocol.MarshalSSSDResponse(query.command, 0, []byte(query.body))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := conn.Write(packet); err != nil {
			t.Fatal(err)
		}
		header := make([]byte, protocol.SSSDHeaderSize)
		if _, err := io.ReadFull(conn, header); err != nil {
			t.Fatal(err)
		}
		body := make([]byte, int(binary.LittleEndian.Uint32(header))-protocol.SSSDHeaderSize)
		if _, err := io.ReadFull(conn, body); err != nil {
			t.Fatal(err)
		}
		if binary.LittleEndian.Uint32(header[8:]) != 0 || len(body) < 8 || binary.LittleEndian.Uint32(body) != 1 {
			t.Fatal("database runtime lookup failed", query, header, body)
		}
	}
}
