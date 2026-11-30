//go:build linux

package sssdquery

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/internal/querytest"
	"github.com/otuschhoff/adbind/pkg/identityquery"
	"github.com/otuschhoff/adbind/pkg/netutil"
	"github.com/otuschhoff/adbind/pkg/nssdb"
	"github.com/otuschhoff/adbind/pkg/persist"
	"github.com/otuschhoff/adbind/pkg/protocol"
	"github.com/otuschhoff/adbind/pkg/server"
)

func TestSSSDDatabaseSourceReceipt(t *testing.T) {
	const root = "../protocol/testdata/query_profiles/"
	data, err := os.ReadFile(root + "sssd_database_sources.json")
	if err != nil {
		t.Fatal(err)
	}
	var receipt struct {
		Schema  int `json:"schema"`
		Sources []struct {
			Commit, Version string
			Profiles        []string
			Files           []struct{ Path, SHA256 string }
		}
	}
	if decodeErr := json.Unmarshal(data, &receipt); decodeErr != nil {
		t.Fatal(decodeErr)
	}
	data, err = os.ReadFile(root + "catalog.json")
	if err != nil {
		t.Fatal(err)
	}
	var catalog struct {
		Profiles []struct {
			ID     string
			Source struct {
				Commit, Version string
				HeaderSHA256    string `json:"header_sha256"`
			} `json:"sssd_source"`
		}
	}
	if err := json.Unmarshal(data, &catalog); err != nil {
		t.Fatal(err)
	}
	seen, commits := make(map[string]bool), make(map[string]bool)
	for _, source := range receipt.Sources {
		commit, err := hex.DecodeString(source.Commit)
		if err != nil || len(commit) != 20 || commits[source.Commit] {
			t.Fatal("invalid or duplicate pinned source commit")
		}
		commits[source.Commit] = true
		hashes := make(map[string]string)
		for _, file := range source.Files {
			digest, err := hex.DecodeString(file.SHA256)
			if err != nil || len(digest) != 32 || hashes[file.Path] != "" {
				t.Fatal("invalid or duplicate pinned source hash")
			}
			hashes[file.Path] = file.SHA256
		}
		for _, path := range []string{
			"src/sss_client/nss_services.c", "src/sss_client/nss_hosts.c", "src/sss_client/nss_ipnetworks.c",
			"src/sss_client/sss_cli.h", "src/sss_client/common.c", "src/responder/nss/nss_cmd.c",
			"src/responder/nss/nss_protocol_svcent.c", "src/responder/nss/nss_protocol_hostent.c",
			"src/responder/nss/nss_protocol_netent.c",
		} {
			if hashes[path] == "" {
				t.Fatal("missing independent client/encoder/dispatch/transport evidence", path)
			}
		}
		for _, id := range source.Profiles {
			if seen[id] {
				t.Fatal("duplicate database source profile", id)
			}
			matched := false
			for _, profile := range catalog.Profiles {
				if profile.ID == id {
					matched = profile.Source.Commit == source.Commit && profile.Source.Version == source.Version &&
						profile.Source.HeaderSHA256 == hashes["src/sss_client/sss_cli.h"]
				}
			}
			if !matched {
				t.Fatal("database source receipt differs from frozen catalog", id)
			}
			seen[id] = true
		}
	}
	if receipt.Schema != 1 || len(commits) != 7 || len(seen) != len(protocol.SSSDProfiles()) {
		t.Fatal("incomplete database source receipt")
	}
	for _, profile := range protocol.SSSDProfiles() {
		if !seen[profile.ID()] {
			t.Fatal("unqualified frozen database profile", profile.ID())
		}
	}
}

func TestStockSSSDDatabaseContainer(t *testing.T) {
	id := os.Getenv("ADBIND_SSSD_QUERY_CONTAINER")
	if id == "" {
		t.Skip("isolated SSSD stock-database helper")
	}
	if _, err := os.Stat("/.dockerenv"); err != nil {
		t.Fatal("must never bind host NSS socket")
	}
	if os.Getenv("SSS_NSS_USE_MEMCACHE") != "NO" {
		t.Fatal("cache bypass is required")
	}
	data, err := os.ReadFile("/inventory.json")
	if err != nil {
		t.Fatal(err)
	}
	var inventory struct {
		Tuples []clientTuple `json:"tuples"`
	}
	if decodeErr := json.Unmarshal(data, &inventory); decodeErr != nil {
		t.Fatal(decodeErr)
	}
	var tuple clientTuple
	for _, candidate := range inventory.Tuples {
		if candidate.ID == id {
			tuple = candidate
		}
	}
	data, err = os.ReadFile("/frozen.json")
	if err != nil {
		t.Fatal(err)
	}
	var frozen struct {
		Binaries map[string]clientBinary `json:"binaries"`
	}
	if frozenErr := json.Unmarshal(data, &frozen); frozenErr != nil {
		t.Fatal(frozenErr)
	}
	client, pinned := tuple.Binaries["nss_sss"], frozen.Binaries["nss_sss"]
	if tuple.ID == "" || client.Path != pinned.Path || client.SHA256 != pinned.SHA256 || client.ELFClass != pinned.ELFClass {
		t.Fatal("unfrozen database NSS client")
	}
	verifyDigest(t, client.Path, client.SHA256, client.ELFClass)
	prepareStockClientDirectories(t, true)
	args := []string{"-std=c11", "-Wall", "-Wextra", "-Werror", "-fuse-ld=bfd", "/database-client.c", "-ldl", "-o", "/work/database-client"}
	if client.ELFClass == 1 {
		args = append([]string{"-m32"}, args...)
	}
	compile := exec.CommandContext(t.Context(), "/usr/bin/gcc", args...)
	compile.Env = append(os.Environ(), "TMPDIR=/work")
	if output, compileErr := compile.CombinedOutput(); compileErr != nil {
		t.Fatalf("compile independent database oracle: %v: %s", compileErr, output)
	}
	executable, err := os.ReadFile("/work/database-client")
	if err != nil || len(executable) < 5 || string(executable[:4]) != "\x7fELF" || int(executable[4]) != client.ELFClass {
		t.Fatal("database caller has wrong ABI", err)
	}

	unused, backend := querytest.New(t)
	unused.Retire()
	var failure atomic.Pointer[fixtureFailure]
	var empty, invalid, oversized atomic.Bool
	var borrows, rootPeers, userPeers atomic.Int64
	var services, hosts, networks atomic.Int64
	providerError := func(ctx context.Context) error {
		if failed := failure.Load(); failed != nil {
			if failed.timeout {
				<-ctx.Done()
				return ctx.Err()
			}
			return failed.err
		}
		return ctx.Err()
	}
	service, err := identityquery.New([]identityquery.Scope{{
		DNSName: "example.test", Aliases: []string{"EXAMPLE"}, Primary: true,
		Open: func(ctx context.Context) (identityquery.Backend, func() error) {
			view := *backend
			view.Context = ctx
			return &view, func() error { return ctx.Err() }
		},
		DatabaseCheckpoint: func(ctx context.Context) (func(context.Context) error, error) {
			if ctxErr := ctx.Err(); ctxErr != nil {
				return nil, ctxErr
			}
			return func(ctx context.Context) error { return ctx.Err() }, nil
		},
		Services: func(ctx context.Context) ([]nssdb.Service, error) {
			services.Add(1)
			if providerErr := providerError(ctx); providerErr != nil {
				return nil, providerErr
			}
			if empty.Load() {
				return []nssdb.Service{}, nil
			}
			if invalid.Load() {
				return []nssdb.Service{{Name: "invalid\x00service", Port: 4242, Protocol: "tcp"}}, nil
			}
			if oversized.Load() {
				return []nssdb.Service{{Name: strings.Repeat("x", 1<<20), Port: 4242, Protocol: "tcp"}}, nil
			}
			return []nssdb.Service{
				{Name: "lq-service", Aliases: []string{"lq-service-alias"}, Port: 4242, Protocol: "tcp"},
				{Name: "lq-service", Aliases: []string{"lq-service-alias"}, Port: 4242, Protocol: "udp"},
				{Name: "lq-other-service", Port: 5353, Protocol: "udp"},
			}, nil
		},
		Hosts: func(ctx context.Context) ([]nssdb.Host, error) {
			hosts.Add(1)
			if providerErr := providerError(ctx); providerErr != nil {
				return nil, providerErr
			}
			if empty.Load() {
				return []nssdb.Host{}, nil
			}
			if invalid.Load() {
				return []nssdb.Host{{Name: "invalid\x00host", Addresses: []netip.Addr{netip.MustParseAddr("192.0.2.17")}}}, nil
			}
			if oversized.Load() {
				return []nssdb.Host{{Name: strings.Repeat("x", 1<<20), Addresses: []netip.Addr{netip.MustParseAddr("192.0.2.17")}}}, nil
			}
			return []nssdb.Host{
				{
					Name: "lq-host", Aliases: []string{"lq-host-alias"},
					Addresses: []netip.Addr{netip.MustParseAddr("192.0.2.17"), netip.MustParseAddr("2001:db8::17")},
				},
				{
					Name: "lq-ipv6-only", Aliases: []string{"lq-ipv6-alias"},
					Addresses: []netip.Addr{netip.MustParseAddr("2001:db8::99")},
				},
				{Name: "lq-other-host", Addresses: []netip.Addr{netip.MustParseAddr("192.0.2.18")}},
			}, nil
		},
		Networks: func(ctx context.Context) ([]nssdb.Network, error) {
			networks.Add(1)
			if providerErr := providerError(ctx); providerErr != nil {
				return nil, providerErr
			}
			if empty.Load() {
				return []nssdb.Network{}, nil
			}
			if invalid.Load() {
				return []nssdb.Network{{Name: "invalid\x00network", Address: netip.MustParseAddr("192.0.2.0")}}, nil
			}
			if oversized.Load() {
				return []nssdb.Network{{Name: strings.Repeat("x", 1<<20), Address: netip.MustParseAddr("192.0.2.0")}}, nil
			}
			return []nssdb.Network{
				{Name: "lq-network", Aliases: []string{"lq-net-alias"}, Address: netip.MustParseAddr("192.0.2.0")},
				{Name: "lq-other-network", Address: netip.MustParseAddr("198.51.100.0")},
			}, nil
		},
	}})
	if err != nil {
		t.Fatal(err)
	}
	defer service.Retire()
	borrow := func(ctx context.Context, read func(context.Context, *identityquery.Service) error) error {
		borrows.Add(1)
		peer, ok := server.QueryPeerFromContext(ctx)
		if !ok || peer.PID <= 0 {
			t.Error("database request lost kernel peer")
		}
		switch peer.UID {
		case 0:
			rootPeers.Add(1)
		case 65534:
			userPeers.Add(1)
		}
		return read(ctx, service)
	}
	options := Options{Services: true, Hosts: true, Networks: true}
	responder, err := NewWithOptions(id, borrow, netutil.Limits{RequestTimeout: 250 * time.Millisecond}, options)
	if err != nil {
		t.Fatal(err)
	}
	var current atomic.Pointer[Responder]
	current.Store(responder)
	endpoints, err := server.PrepareQueryEndpoints(nil, []server.QueryEndpoint{{
		Name: "sss-databases", Kind: "sssd-nss", Profile: id, Path: "/var/lib/sss/pipes/nss", Mode: 0o666,
		Adapter: server.QueryAdapter{ConnectionBytes: responder.ConnectionReservation(), Serve: func(ctx context.Context, conn net.Conn) error {
			return current.Load().Serve(ctx, conn)
		}},
	}}, netutil.Limits{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- endpoints.Run(ctx) }()
	defer func() {
		cancel()
		if runErr := <-done; runErr != nil {
			t.Error(runErr)
		}
	}()
	run := func(t *testing.T, uid uint32, mode string) {
		t.Helper()
		var proc *exec.Cmd
		switch mode {
		case "full":
			proc = exec.CommandContext(ctx, "/work/database-client", "full")
		case "empty":
			proc = exec.CommandContext(ctx, "/work/database-client", "empty")
		case "failure":
			proc = exec.CommandContext(ctx, "/work/database-client", "failure")
		default:
			t.Fatalf("unknown database oracle mode %q", mode)
		}
		proc.Env = append(os.Environ(), "SSS_NSS_USE_MEMCACHE=NO")
		if uid != 0 {
			proc.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uid, Gid: uid}}
		}
		output, commandErr := proc.CombinedOutput()
		t.Logf("official database uid=%d mode=%s: %s", uid, mode, output)
		if commandErr != nil {
			t.Fatalf("official database oracle: %v", commandErr)
		}
	}
	for _, uid := range []uint32{0, 65534} {
		run(t, uid, "full")
	}
	t.Run("concurrent-client-processes", func(t *testing.T) {
		for _, uid := range []uint32{0, 65534, 65534} {
			t.Run("client", func(t *testing.T) {
				t.Parallel()
				run(t, uid, "full")
			})
		}
	})
	if rootPeers.Load() == 0 || userPeers.Load() == 0 || services.Load() == 0 || hosts.Load() == 0 || networks.Load() == 0 {
		t.Fatal("all providers and both root/unprivileged peers must be observed")
	}
	empty.Store(true)
	for _, uid := range []uint32{0, 65534} {
		run(t, uid, "empty")
	}
	empty.Store(false)
	for _, test := range []struct {
		name string
		fail fixtureFailure
	}{
		{"denied", fixtureFailure{err: queryError(identityquery.Denied, "denied")}},
		{"outage", fixtureFailure{err: errors.New("database provider unavailable")}},
		{"busy", fixtureFailure{err: queryError(identityquery.Busy, "busy")}},
		{"timeout", fixtureFailure{timeout: true}},
		{"corrupt", fixtureFailure{err: persist.ErrCorrupt}},
		{"oversize", fixtureFailure{err: queryError(identityquery.TooLarge, "too large")}},
	} {
		t.Run(test.name, func(t *testing.T) {
			failure.Store(&test.fail)
			for _, uid := range []uint32{0, 65534} {
				run(t, uid, "failure")
			}
		})
	}
	failure.Store(nil)
	invalid.Store(true)
	run(t, 0, "failure")
	invalid.Store(false)
	oversized.Store(true)
	run(t, 0, "failure")
	oversized.Store(false)
	restarted, err := NewWithOptions(id, borrow, responder.limits, options)
	if err != nil {
		t.Fatal(err)
	}
	current.Store(restarted)
	run(t, 65534, "full")
	disabled, err := New(id, borrow, responder.limits)
	if err != nil {
		t.Fatal(err)
	}
	current.Store(disabled)
	before := borrows.Load()
	for _, uid := range []uint32{0, 65534} {
		run(t, uid, "failure")
	}
	if borrows.Load() != before {
		t.Fatal("disabled databases borrowed provider")
	}
}
