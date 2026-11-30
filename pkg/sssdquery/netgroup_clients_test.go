//go:build linux

package sssdquery

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"os"
	"os/exec"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/internal/querytest"
	"github.com/otuschhoff/adbind/pkg/identityquery"
	"github.com/otuschhoff/adbind/pkg/netgroup"
	"github.com/otuschhoff/adbind/pkg/netutil"
	"github.com/otuschhoff/adbind/pkg/persist"
	"github.com/otuschhoff/adbind/pkg/protocol"
	"github.com/otuschhoff/adbind/pkg/server"
)

func TestSSSDNetgroupSourceReceipt(t *testing.T) {
	root := "../protocol/testdata/query_profiles/"
	data, err := os.ReadFile(root + "sssd_netgroup_sources.json")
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
	seen := make(map[string]bool)
	commits := make(map[string]bool)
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
		for _, path := range []string{"src/sss_client/nss_netgroup.c", "src/sss_client/nss_compat.h", "src/sss_client/sss_cli.h", "src/sss_client/common.c", "src/responder/nss/nss_protocol_netgr.c"} {
			if hashes[path] == "" {
				t.Fatal("missing parser/ABI/encoder/transport evidence", path)
			}
		}
		for _, id := range source.Profiles {
			if seen[id] {
				t.Fatal("duplicate source profile", id)
			}
			matched := false
			for _, profile := range catalog.Profiles {
				if profile.ID == id {
					matched = profile.Source.Commit == source.Commit && profile.Source.Version == source.Version &&
						profile.Source.HeaderSHA256 == hashes["src/sss_client/sss_cli.h"]
				}
			}
			if !matched {
				t.Fatal("receipt differs from frozen catalog", id)
			}
			seen[id] = true
		}
	}
	if receipt.Schema != 1 || len(commits) != 7 || len(seen) != len(protocol.SSSDProfiles()) {
		t.Fatal("incomplete source receipt")
	}
	for _, profile := range protocol.SSSDProfiles() {
		if !seen[profile.ID()] {
			t.Fatal("unqualified frozen profile", profile.ID())
		}
	}
}

func TestStockSSSDNetgroupContainer(t *testing.T) {
	id := os.Getenv("ADBIND_SSSD_QUERY_CONTAINER")
	if id == "" {
		t.Skip("isolated SSSD stock-netgroup helper")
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
	client := tuple.Binaries["nss_sss"]
	pinned := frozen.Binaries["nss_sss"]
	if tuple.ID == "" || client.Path != pinned.Path || client.SHA256 != pinned.SHA256 || client.ELFClass != pinned.ELFClass {
		t.Fatal("unfrozen netgroup NSS client")
	}
	verifyDigest(t, client.Path, client.SHA256, client.ELFClass)
	prepareStockClientDirectories(t, true)
	args := []string{"-std=c11", "-Wall", "-Wextra", "-Werror", "-fuse-ld=bfd", "/netgroup-client.c", "-ldl", "-o", "/work/netgroup-client"}
	if client.ELFClass == 1 {
		args = append([]string{"-m32"}, args...)
	}
	compile := exec.CommandContext(t.Context(), "/usr/bin/gcc", args...)
	compile.Env = append(os.Environ(), "TMPDIR=/work")
	if output, compileErr := compile.CombinedOutput(); compileErr != nil {
		t.Fatalf("compile independent netgroup oracle: %v: %s", compileErr, output)
	}
	executable, err := os.ReadFile("/work/netgroup-client")
	if err != nil || len(executable) < 5 || int(executable[4]) != client.ELFClass {
		t.Fatal("netgroup caller has wrong ABI", err)
	}

	unused, backend := querytest.New(t)
	unused.Retire()
	var failure atomic.Pointer[fixtureFailure]
	var invalid atomic.Bool
	var oversized atomic.Bool
	var borrows, providers, rootPeers, userPeers atomic.Int64
	triples := []netgroup.Triple{
		{Host: "host1", User: "alice", Domain: "example.test"},
		{},
		{Host: "-", User: "*", Domain: "-"},
		{Host: "host2", Domain: "*"},
	}
	service, err := identityquery.New([]identityquery.Scope{{
		DNSName: "example.test", Aliases: []string{"EXAMPLE"}, Primary: true,
		Open: func(ctx context.Context) (identityquery.Backend, func() error) {
			view := *backend
			view.Context = ctx
			return &view, func() error { return ctx.Err() }
		},
		Netgroups: func(ctx context.Context, name string) ([]netgroup.Triple, error) {
			providers.Add(1)
			if ctxErr := ctx.Err(); ctxErr != nil {
				return nil, ctxErr
			}
			if invalid.Load() {
				return []netgroup.Triple{{Host: "invalid\x00host"}}, nil
			}
			if oversized.Load() {
				return []netgroup.Triple{{Host: strings.Repeat("x", 1<<20)}}, nil
			}
			switch name {
			case "normal":
				return append([]netgroup.Triple(nil), triples...), nil
			case "nested":
				return append(append([]netgroup.Triple(nil), triples...), netgroup.Triple{Host: "nested-host", User: "bob", Domain: "nested.test"}), nil
			case "empty":
				return []netgroup.Triple{}, nil
			default:
				return nil, netgroup.ErrNotFound
			}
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
			t.Error("netgroup request lost kernel peer")
		}
		switch peer.UID {
		case 0:
			rootPeers.Add(1)
		case 65534:
			userPeers.Add(1)
		}
		if failed := failure.Load(); failed != nil {
			if failed.timeout {
				<-ctx.Done()
				return ctx.Err()
			}
			return failed.err
		}
		return read(ctx, service)
	}
	responder, err := NewWithOptions(id, borrow, netutil.Limits{RequestTimeout: 250 * time.Millisecond},
		Options{Enumeration: true, Netgroups: true})
	if err != nil {
		t.Fatal(err)
	}
	var current atomic.Pointer[Responder]
	current.Store(responder)
	endpoints, err := server.PrepareQueryEndpoints(nil, []server.QueryEndpoint{{
		Name: "sss-netgroup", Kind: "sssd-nss", Profile: id, Path: "/var/lib/sss/pipes/nss", Mode: 0o666,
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
			proc = exec.CommandContext(ctx, "/work/netgroup-client", "full")
		case "failure":
			proc = exec.CommandContext(ctx, "/work/netgroup-client", "failure")
		default:
			t.Fatalf("unknown netgroup oracle mode %q", mode)
		}
		proc.Env = append(os.Environ(), "SSS_NSS_USE_MEMCACHE=NO")
		if uid != 0 {
			proc.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uid, Gid: uid}}
		}
		output, commandErr := proc.CombinedOutput()
		t.Logf("official netgroup uid=%d mode=%s: %s", uid, mode, output)
		if commandErr != nil {
			t.Fatalf("official netgroup oracle: %v", commandErr)
		}
	}
	for _, uid := range []uint32{0, 65534} {
		before := providers.Load()
		run(t, uid, "full")
		// Each pass has five SETs; getter retries, EOF and END must stay local.
		if got := providers.Load() - before; got != 10 {
			t.Fatalf("netgroup SET/local operation contract: provider calls=%d, want 10", got)
		}
	}
	t.Run("concurrent-client-processes", func(t *testing.T) {
		for _, uid := range []uint32{0, 65534, 65534} {
			t.Run("client", func(t *testing.T) {
				t.Parallel()
				run(t, uid, "full")
			})
		}
	})
	if rootPeers.Load() == 0 || userPeers.Load() == 0 {
		t.Fatal("root and unprivileged netgroup peers not observed")
	}
	for _, test := range []struct {
		name string
		fail fixtureFailure
	}{
		{"denied", fixtureFailure{err: queryError(identityquery.Denied, "denied")}},
		{"outage", fixtureFailure{err: errors.New("backend unavailable")}},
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
	// A fresh responder must not retain failed state or another client's cursor.
	restarted, err := NewWithOptions(id, borrow, responder.limits, Options{Enumeration: true, Netgroups: true})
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
	run(t, 0, "failure")
	if borrows.Load() != before {
		t.Fatal("disabled netgroups borrowed provider")
	}
}
