//go:build linux

package sssdquery

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/internal/querytest"
	"github.com/otuschhoff/adbind/pkg/identityquery"
	"github.com/otuschhoff/adbind/pkg/netutil"
	"github.com/otuschhoff/adbind/pkg/protocol"
	"github.com/otuschhoff/adbind/pkg/server"
)

type clientBinary struct {
	Path     string `json:"path"`
	HostPath string `json:"host_path"`
	SHA256   string `json:"sha256"`
	ELFClass int    `json:"elf_class"`
}

type clientTuple struct {
	ID               string                  `json:"id"`
	ImageID          string                  `json:"image_id"`
	Probes           map[string]clientBinary `json:"probes"`
	Binaries         map[string]clientBinary `json:"binaries"`
	HeadersDirectory string                  `json:"headers_directory"`
	PublicHeader     clientBinary            `json:"public_header"`
}

func TestStockSSSDQueryMatrix(t *testing.T) {
	path := os.Getenv("ADBIND_SSSD_CLIENT_INVENTORY")
	if path == "" {
		t.Skip("requires restored hash-pinned isolated stock SSSD clients")
	}
	data, err := readFixtureFile(t, path)
	if err != nil {
		t.Fatal(err)
	}
	var inventory struct {
		Tuples []clientTuple `json:"tuples"`
	}
	if decodeErr := json.Unmarshal(data, &inventory); decodeErr != nil {
		t.Fatal(decodeErr)
	}
	if len(inventory.Tuples) != len(protocol.SSSDProfiles()) {
		t.Fatal("incomplete official SSSD matrix")
	}
	work, err := os.MkdirTemp(".", ".sssd-stock-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if removeErr := os.RemoveAll(work); removeErr != nil {
			t.Error(removeErr)
		}
	})
	binary, err := filepath.Abs(filepath.Join(work, "sssd-query.test"))
	if err != nil {
		t.Fatal(err)
	}
	build := exec.CommandContext(t.Context(), "go", "test", "-c", "-o", "sssd-query.test", "..")
	build.Dir = work
	build.Env = append(os.Environ(), "CGO_ENABLED=0")
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build isolated fixture: %v: %s", err, output)
	}
	for _, profile := range protocol.SSSDProfiles() {
		t.Run(profile.ID(), func(t *testing.T) {
			var tuple clientTuple
			found := 0
			for _, candidate := range inventory.Tuples {
				if candidate.ID == profile.ID() {
					tuple = candidate
					found++
				}
			}
			if found != 1 {
				t.Fatal("missing/duplicate stock-client tuple")
			}
			digest, err := hex.DecodeString(strings.TrimPrefix(tuple.ImageID, "sha256:"))
			if err != nil || len(digest) != 32 || !strings.HasPrefix(tuple.ImageID, "sha256:") {
				t.Fatal("mutable client image")
			}
			probe := tuple.Probes["nss-client"]
			verifyDigest(t, probe.HostPath, probe.SHA256, probe.ELFClass)
			verifyDigest(t, tuple.PublicHeader.HostPath, tuple.PublicHeader.SHA256, 0)
			frozen, err := filepath.Abs(filepath.Join("../protocol/testdata/query_profiles", profile.ID()+".json"))
			if err != nil {
				t.Fatal(err)
			}
			source, err := filepath.Abs("testdata/sss_native_client.c")
			if err != nil {
				t.Fatal(err)
			}
			enumSource, err := filepath.Abs("../../internal/querytest/testdata/nss_enumeration_client.c")
			if err != nil {
				t.Fatal(err)
			}
			netgroupSource, err := filepath.Abs("testdata/sss_netgroup_client.c")
			if err != nil {
				t.Fatal(err)
			}
			databaseSource, err := filepath.Abs("testdata/sss_database_client.c")
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
			defer cancel()
			command := exec.CommandContext(ctx, "sudo", "-n", "docker", "run", "--rm", "--network", "none")
			command.Args = append(command.Args,
				"--env", "ADBIND_SSSD_QUERY_CONTAINER="+profile.ID(),
				"--env", "SSS_NSS_USE_MEMCACHE=NO")
			for _, bind := range []struct{ source, target string }{
				{source: binary, target: "/candidate"},
				{source: filepath.Dir(probe.HostPath), target: "/lq03"},
				{source: tuple.HeadersDirectory, target: "/headers"},
				{source: path, target: "/inventory.json"},
				{source: frozen, target: "/frozen.json"},
				{source: source, target: "/sss-client.c"},
				{source: enumSource, target: "/enum-client.c"},
				{source: netgroupSource, target: "/netgroup-client.c"},
				{source: databaseSource, target: "/database-client.c"},
			} {
				if !filepath.IsAbs(bind.source) || strings.ContainsAny(bind.source, ",\"\r\n\x00") {
					t.Fatalf("invalid Docker bind source: %q", bind.source)
				}
				command.Args = append(command.Args, "--mount", "type=bind,src="+bind.source+",dst="+bind.target+",readonly")
			}
			command.Args = append(command.Args, "--",
				tuple.ImageID, "/candidate", "-test.run", "^TestStockSSSD(Query|Netgroup|Database)Container$", "-test.v", "-test.timeout=80s")
			output, err := command.CombinedOutput()
			t.Logf("immutable profile=%s image=%s\n%s", profile.ID(), tuple.ImageID, output)
			if err != nil {
				t.Fatalf("official SSSD clients rejected responder: %v", err)
			}
		})
	}
}

func verifyDigest(t *testing.T, path, digest string, elf int) {
	t.Helper()
	content, err := readFixtureFile(t, path)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(content)
	if hex.EncodeToString(sum[:]) != digest || !filepath.IsAbs(path) {
		t.Fatal("client differs from exact digest receipt", path)
	}
	if elf != 0 && (len(content) < 5 || string(content[:4]) != "\x7fELF" || int(content[4]) != elf) {
		t.Fatal("wrong qualified client ELF class", path)
	}
}

type fixtureFailure struct {
	err     error
	timeout bool
}

func TestStockSSSDQueryContainer(t *testing.T) {
	id := os.Getenv("ADBIND_SSSD_QUERY_CONTAINER")
	if id == "" {
		t.Skip("isolated SSSD stock-client helper")
	}
	if _, err := os.Stat("/.dockerenv"); err != nil {
		t.Fatal("must never bind host NSS socket")
	}
	if os.Getenv("SSS_NSS_USE_MEMCACHE") != "NO" {
		t.Fatal("mmap fast-cache bypass is required")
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
	if tuple.ID == "" {
		t.Fatal("unrecognized isolated profile")
	}
	data, err = os.ReadFile("/frozen.json")
	if err != nil {
		t.Fatal(err)
	}
	var frozen struct {
		Binaries map[string]clientBinary `json:"binaries"`
		Controls []struct {
			Module, Case string
			Result       struct{ Errno int }
		} `json:"client_controls"`
	}
	if frozenErr := json.Unmarshal(data, &frozen); frozenErr != nil {
		t.Fatal(frozenErr)
	}
	controlFound, normalizesUnavailable := false, false
	for _, control := range frozen.Controls {
		if control.Module == "sss" && control.Case == "errno-5" {
			controlFound = true
			normalizesUnavailable = control.Result.Errno == 0
			if control.Result.Errno != 0 && control.Result.Errno != 5 {
				t.Fatal("unknown frozen NSS errno policy")
			}
		}
	}
	if !controlFound {
		t.Fatal("missing independent NSS errno control")
	}
	for _, name := range []string{"nss_sss", "idmap_helper", "libc"} {
		actual := tuple.Binaries[name]
		old := frozen.Binaries[name]
		if actual.Path != old.Path || actual.SHA256 != old.SHA256 || actual.ELFClass != old.ELFClass {
			t.Fatal("unfrozen official binary", name)
		}
		verifyDigest(t, actual.Path, actual.SHA256, actual.ELFClass)
	}
	verifyDigest(t, "/headers/sss_nss_idmap.h", tuple.PublicHeader.SHA256, 0)
	service, backend := querytest.New(t)
	querytest.ExpandEnumeration(backend)
	var failure atomic.Pointer[fixtureFailure]
	var borrows, rootPeers, userPeers atomic.Int64
	responder, err := NewWithEnumeration(id, func(ctx context.Context, read func(context.Context, *identityquery.Service) error) error {
		borrows.Add(1)
		peer, ok := server.QueryPeerFromContext(ctx)
		if !ok || peer.PID <= 0 {
			t.Error("SSSD lost kernel peer context")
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
	}, netutil.Limits{RequestTimeout: 250 * time.Millisecond}, true)
	if err != nil {
		t.Fatal(err)
	}
	var current atomic.Pointer[Responder]
	current.Store(responder)
	path := "/var/lib/sss/pipes/nss"
	prepareStockClientDirectories(t, true)
	endpoints, err := server.PrepareQueryEndpoints(nil, []server.QueryEndpoint{{
		Name: "sss", Kind: "sssd-nss", Profile: id, Path: path, Mode: 0o666,
		Adapter: server.QueryAdapter{ConnectionBytes: responder.ConnectionReservation(), Serve: func(ctx context.Context, conn net.Conn) error { return current.Load().Serve(ctx, conn) }},
	}},
		netutil.Limits{}, nil)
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
	run := func(uid uint32, proc *exec.Cmd) []byte {
		t.Helper()
		proc.Env = append(os.Environ(), "SSS_NSS_USE_MEMCACHE=NO")
		if uid != 0 {
			proc.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uid, Gid: uid}}
		}
		output, commandErr := proc.CombinedOutput()
		if commandErr != nil {
			t.Fatalf("official uid=%d %s %v: %v: %s", uid, proc.Path, proc.Args[1:], commandErr, output)
		}
		return output
	}
	type result struct {
		Status, Errno            int
		FirstStatus              int `json:"first_status"`
		FirstErrno               int `json:"first_errno"`
		Name, Gecos, Home, Shell string
		UID, GID                 uint32
		Groups                   []uint32
		Members                  []string
	}
	for _, command := range []*exec.Cmd{
		exec.CommandContext(ctx, "/lq03/nss-client", "sss", "pwnam", `EXAMPLE\alice`, "65536"),
		exec.CommandContext(ctx, "/lq03/nss-client", "sss", "pwnam", "alice", "1"),
		exec.CommandContext(ctx, "/lq03/nss-client", "sss", "pwuid", "20001", "65536"),
		exec.CommandContext(ctx, "/lq03/nss-client", "sss", "pwnam", "absent", "65536"),
		exec.CommandContext(ctx, "/lq03/nss-client", "sss", "grnam", "extra", "65536"),
		exec.CommandContext(ctx, "/lq03/nss-client", "sss", "grnam", "extra", "1"),
		exec.CommandContext(ctx, "/lq03/nss-client", "sss", "grgid", "21002", "65536"),
		exec.CommandContext(ctx, "/lq03/nss-client", "sss", "grnam", "absent", "65536"),
		exec.CommandContext(ctx, "/lq03/nss-client", "sss", "initgroups", "alice", "65536"),
	} {
		test := struct{ op, key, size string }{command.Args[2], command.Args[3], command.Args[4]}
		before := backend.Calls.Load()
		output := run(0, command)
		var value result
		if decodeErr := json.Unmarshal(output, &value); decodeErr != nil {
			t.Fatal(decodeErr)
		}
		t.Logf("official NSS %s %s buffer=%s: %s", test.op, test.key, test.size, output)
		if backend.Calls.Load() <= before {
			t.Fatal("NSS did not reach owned socket/provider; cache bypass unproved")
		}
		if test.key == "absent" {
			if value.Status != 0 {
				t.Fatal("absence was not NOTFOUND")
			}
			continue
		}
		if value.Status != 1 || value.Errno != 0 {
			t.Fatal("stock NSS rejected success")
		}
		if test.size == "1" && (value.FirstStatus != -2 || value.FirstErrno != 34) {
			t.Fatal("buffer retry did not preserve ERANGE")
		}
		switch test.op {
		case "pwnam", "pwuid":
			if value.Name != "alice@example.test" || value.UID != 20001 || value.GID != 21001 || value.Gecos != "Alice Example" || value.Home != "/home/alice" || value.Shell != "/bin/bash" {
				t.Fatal("misread passwd")
			}
		case "grnam", "grgid":
			if value.Name != "extra@example.test" || value.GID != 21002 || !reflect.DeepEqual(value.Members, []string{"alice@example.test", "bob@example.test"}) {
				t.Fatal("misread group")
			}
		case "initgroups":
			if !reflect.DeepEqual(value.Groups, []uint32{21001, 21002}) {
				t.Fatal("misread initgroups", value)
			}
		}
	}
	client := tuple.Binaries["idmap_helper"]
	// GCC expands the response file in place, preserving the verified library's
	// exact path as one linker operand rather than looking it up by name.
	libraryArg := "'" + strings.NewReplacer(`\`, `\\`, "'", `\'`).Replace(client.Path) + "'\n"
	if writeErr := os.WriteFile("/work/idmap-library.rsp", []byte(libraryArg), 0o600); writeErr != nil {
		t.Fatal(writeErr)
	}
	args := []string{"-fuse-ld=bfd", "-std=c11", "-D_GNU_SOURCE", "-DIPA_389DS_PLUGIN_HELPER_CALLS", "-Wall", "-Wextra", "-Werror", "-I/headers", "/sss-client.c", "@/work/idmap-library.rsp", "-o", "/work/sss-client"}
	if normalizesUnavailable {
		args = append(args, "-DSSSD_NORMALIZES_UNAVAIL")
	}
	profile, err := protocol.SSSDProfileByID(id)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := profile.Command(0x11a); ok {
		args = append(args, "-DHAVE_TYPED_ORIGINAL")
	}
	if _, ok := profile.Command(0x11c); ok {
		args = append(args, "-DHAVE_TYPED_SID_NAME")
	}
	if client.ELFClass == 1 {
		args = append(args, "-m32")
	}
	compile := exec.CommandContext(ctx, "/usr/bin/gcc", args...)
	compile.Env = append(os.Environ(), "TMPDIR=/work")
	if output, compileErr := compile.CombinedOutput(); compileErr != nil {
		t.Fatalf("compile official-header caller: %v: %s", compileErr, output)
	}
	executable, err := os.ReadFile("/work/sss-client")
	if err != nil || len(executable) < 5 || int(executable[4]) != client.ELFClass {
		t.Fatal("idmap caller has wrong ABI", err)
	}
	for _, uid := range []uint32{0, 65534} {
		t.Logf("official public API uid=%d: %s", uid, run(uid, exec.CommandContext(ctx, "/work/sss-client", "full")))
		before := borrows.Load()
		t.Logf("official cache-control refusal uid=%d: %s", uid, run(uid, exec.CommandContext(ctx, "/work/sss-client", "flags")))
		if borrows.Load() != before {
			t.Fatal("cache-control flags borrowed a generation")
		}
	}
	if rootPeers.Load() == 0 || userPeers.Load() == 0 {
		t.Fatal("root/non-root public query policies unproved")
	}
	enumArgs := []string{"-std=c11", "-Wall", "-Wextra", "-Werror", "-fuse-ld=bfd", "/enum-client.c", "-ldl", "-o", "/work/enum-client"}
	if tuple.Binaries["nss_sss"].ELFClass == 1 {
		enumArgs = append([]string{"-m32"}, enumArgs...)
	}
	if output, compileErr := exec.CommandContext(ctx, "/usr/bin/gcc", enumArgs...).CombinedOutput(); compileErr != nil {
		t.Fatalf("compile NSS enumeration oracle: %v: %s", compileErr, output)
	}
	t.Run("concurrent-enumerations", func(t *testing.T) {
		for range 3 {
			t.Run("client", func(t *testing.T) {
				t.Parallel()
				proc := exec.CommandContext(ctx, "/work/enum-client", "sss")
				proc.Env = append(os.Environ(), "SSS_NSS_USE_MEMCACHE=NO")
				output, commandErr := proc.CombinedOutput()
				if commandErr != nil {
					t.Fatalf("official complete enumeration: %v: %s", commandErr, output)
				}
				t.Logf("official complete enumeration: %s", output)
			})
		}
	})
	for _, test := range []struct {
		name        string
		fail        fixtureFailure
		want, idmap int
	}{
		{"denied", fixtureFailure{err: queryError(identityquery.Denied, "denied")}, 13, 2},
		{"unavailable", fixtureFailure{err: errors.New("unavailable")}, 5, 2},
		{"busy", fixtureFailure{err: queryError(identityquery.Busy, "busy")}, 11, 11},
		{"timeout", fixtureFailure{timeout: true}, 110, 2},
	} {
		failure.Store(&test.fail)
		run(0, exec.CommandContext(ctx, "/work/enum-client", "sss", "failure"))
		output := run(0, exec.CommandContext(ctx, "/work/sss-client", "errors"))
		var value struct{ Posix, IDMap int }
		if decodeErr := json.Unmarshal(output, &value); decodeErr != nil {
			t.Fatal(decodeErr)
		}
		t.Logf("official errors %s: %s", test.name, output)
		wantPosix := test.want
		if normalizesUnavailable && test.name != "busy" {
			wantPosix = 5
		}
		if value.Posix != wantPosix || value.IDMap != test.idmap {
			t.Fatalf("wrong stock error mapping: %+v", value)
		}
		output = run(0, exec.CommandContext(ctx, "/lq03/nss-client", "sss", "pwnam", "alice", "65536"))
		var nss result
		if decodeErr := json.Unmarshal(output, &nss); decodeErr != nil {
			t.Fatal(decodeErr)
		}
		wantErrno := test.want
		if test.name != "busy" && normalizesUnavailable {
			wantErrno = 0
		}
		wantStatus := -1
		if normalizesUnavailable {
			wantStatus = 0
		}
		if test.name == "busy" {
			wantStatus = -2
		}
		if nss.Status != wantStatus || nss.Errno != wantErrno {
			t.Fatalf("NSS failure mapping %s: %s", test.name, output)
		}
	}
	failure.Store(&fixtureFailure{err: queryError(identityquery.TooLarge, "enumeration source exceeds budget")})
	run(0, exec.CommandContext(ctx, "/work/enum-client", "sss", "failure"))
	failure.Store(nil)
	disabled, err := New(id, responder.borrow, responder.limits)
	if err != nil {
		t.Fatal(err)
	}
	current.Store(disabled)
	before := borrows.Load()
	run(0, exec.CommandContext(ctx, "/work/enum-client", "sss", "failure"))
	if borrows.Load() != before {
		t.Fatal("disabled enumeration borrowed a provider")
	}
}

func openQualificationRoot(t *testing.T, path string) *os.Root {
	t.Helper()
	root, err := os.OpenRoot(path)
	if err != nil {
		t.Fatal(err)
	}
	closeQualificationRoot(t, root)
	return root
}

// Qualification results must be writable by the harness and traversable by
// the unprivileged clients. Resolve the inventory path relative to the root.
func createQualificationResults(t *testing.T, path string) {
	t.Helper()
	container := openQualificationRoot(t, "/")
	if err := container.MkdirAll(strings.TrimPrefix(filepath.Clean(path), "/"), 0o755); err != nil {
		t.Fatal(err)
	}
}

// These mount points must remain accessible to the unprivileged stock clients.
func prepareStockClientDirectories(t *testing.T, includeWork bool) {
	t.Helper()
	container := openQualificationRoot(t, "/")
	dirs := []string{"var/lib/sss", "var/lib/sss/pipes"}
	if includeWork {
		dirs = append(dirs, "work")
	}
	for _, dir := range dirs {
		if err := container.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if includeWork {
			if err := container.Chmod(dir, 0o755); err != nil {
				t.Fatal(err)
			}
		}
	}
}

func closeQualificationRoot(t *testing.T, root *os.Root) {
	t.Helper()
	t.Cleanup(func() {
		if err := root.Close(); err != nil {
			t.Error(err)
		}
	})
}

// readFixtureFile lets the test select its fixture directory explicitly without
// letting the filename resolve outside that directory through a symlink.
func readFixtureFile(t testing.TB, path string) ([]byte, error) {
	t.Helper()
	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	defer func() {
		if closeErr := root.Close(); closeErr != nil {
			t.Error(closeErr)
		}
	}()
	return root.ReadFile(filepath.Base(path))
}
