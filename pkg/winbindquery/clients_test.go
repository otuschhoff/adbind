//go:build linux

package winbindquery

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
	SHA256   string `json:"sha256"`
	ELFClass int    `json:"elf_class"`
	HostPath string `json:"host_path"`
}

type clientInventory struct {
	Tuples []struct {
		ID       string                  `json:"id"`
		ImageID  string                  `json:"image_id"`
		Probes   map[string]clientBinary `json:"probes"`
		Binaries map[string]clientBinary `json:"binaries"`
	} `json:"tuples"`
}

func TestStockNativeQueryMatrix(t *testing.T) {
	path := os.Getenv("ADBIND_NATIVE_CLIENT_INVENTORY")
	if path == "" {
		t.Skip("requires restored, hash-pinned isolated stock clients")
	}
	data, err := readFixtureFile(t, path)
	if err != nil {
		t.Fatal(err)
	}
	var inventory clientInventory
	if decodeErr := json.Unmarshal(data, &inventory); decodeErr != nil {
		t.Fatal(decodeErr)
	}
	if len(inventory.Tuples) != len(protocol.NativeWinbindProfiles()) {
		t.Fatal("official-client inventory does not cover every frozen native profile")
	}
	work, err := os.MkdirTemp(".", ".winbind-stock-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if removeErr := os.RemoveAll(work); removeErr != nil {
			t.Error(removeErr)
		}
	})
	binary, err := filepath.Abs(filepath.Join(work, "native-query.test"))
	if err != nil {
		t.Fatal(err)
	}
	build := exec.CommandContext(t.Context(), "go", "test", "-c", "-o", "native-query.test", "..")
	build.Dir = work
	build.Env = append(os.Environ(), "CGO_ENABLED=0")
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build native query fixture: %v: %s", err, output)
	}
	for _, profile := range protocol.NativeWinbindProfiles() {
		t.Run(profile.ID(), func(t *testing.T) {
			found := -1
			for index, tuple := range inventory.Tuples {
				if tuple.ID == profile.ID() {
					if found >= 0 {
						t.Fatal("duplicate stock-client profile")
					}
					found = index
				}
			}
			if found < 0 {
				t.Fatal("missing stock-client profile")
			}
			tuple := inventory.Tuples[found]
			digest, err := hex.DecodeString(strings.TrimPrefix(tuple.ImageID, "sha256:"))
			if err != nil || len(digest) != 32 || !strings.HasPrefix(tuple.ImageID, "sha256:") {
				t.Fatal("mutable stock-client image reference")
			}
			probe := tuple.Probes["nss-client"]
			content, err := os.ReadFile(probe.HostPath)
			if err != nil {
				t.Fatal(err)
			}
			sum := sha256.Sum256(content)
			if hex.EncodeToString(sum[:]) != probe.SHA256 || !filepath.IsAbs(probe.HostPath) {
				t.Fatal("stock NSS harness differs from compiler receipt")
			}
			frozen, err := filepath.Abs(filepath.Join("../protocol/testdata/query_profiles", profile.ID()+".json"))
			if err != nil {
				t.Fatal(err)
			}
			source, err := filepath.Abs("testdata/wbc_native_client.c")
			if err != nil {
				t.Fatal(err)
			}
			enumSource, err := filepath.Abs("../../internal/querytest/testdata/nss_enumeration_client.c")
			if err != nil {
				t.Fatal(err)
			}
			sidSource, err := filepath.Abs("testdata/wbc_sid_batch_membership.c")
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
			defer cancel()
			command := exec.CommandContext(ctx, "sudo", "-n", "docker", "run", "--rm", "--network", "none")
			command.Args = append(command.Args, "--env", "ADBIND_NATIVE_QUERY_CONTAINER="+profile.ID())
			command.Args = appendStockBindMounts(t, command.Args,
				stockBindMount{source: binary, target: "/candidate"},
				stockBindMount{source: filepath.Dir(probe.HostPath), target: "/lq03"},
				stockBindMount{source: path, target: "/inventory.json"},
				stockBindMount{source: frozen, target: "/frozen.json"},
				stockBindMount{source: source, target: "/wbc-client.c"},
				stockBindMount{source: enumSource, target: "/enum-client.c"},
				stockBindMount{source: sidSource, target: "/wbc-sid-batch-membership.c"})
			command.Args = append(command.Args, "--",
				tuple.ImageID, "/candidate", "-test.run", "^TestStockNativeQueryContainer$", "-test.v", "-test.timeout=25s")
			output, err := command.CombinedOutput()
			t.Logf("immutable profile=%s image=%s\n%s", profile.ID(), tuple.ImageID, output)
			if err != nil {
				t.Fatalf("official native query client failed: %v", err)
			}
		})
	}
}

type stockBindMount struct{ source, target string }

func appendStockBindMounts(t *testing.T, args []string, mounts ...stockBindMount) []string {
	t.Helper()
	for _, bind := range mounts {
		if !filepath.IsAbs(bind.source) || strings.ContainsAny(bind.source, ",\"\r\n\x00") {
			t.Fatalf("invalid Docker bind source: %q", bind.source)
		}
		args = append(args, "--mount", "type=bind,src="+bind.source+",dst="+bind.target+",readonly")
	}
	return args
}

func verifyClient(t *testing.T, id string) clientBinary {
	t.Helper()
	if _, err := os.Stat("/.dockerenv"); err != nil {
		t.Fatal("stock query fixture must never bind host service paths")
	}
	data, err := os.ReadFile("/inventory.json")
	if err != nil {
		t.Fatal(err)
	}
	var inventory clientInventory
	if decodeErr := json.Unmarshal(data, &inventory); decodeErr != nil {
		t.Fatal(decodeErr)
	}
	data, err = os.ReadFile("/frozen.json")
	if err != nil {
		t.Fatal(err)
	}
	var frozen struct {
		Binaries map[string]clientBinary `json:"binaries"`
	}
	if err := json.Unmarshal(data, &frozen); err != nil {
		t.Fatal(err)
	}
	for _, tuple := range inventory.Tuples {
		if tuple.ID != id {
			continue
		}
		for _, name := range []string{"wbinfo", "libwbclient", "nss_winbind", "libc"} {
			binary, exists := tuple.Binaries[name]
			if !exists {
				t.Fatalf("missing official binary receipt: %s", name)
			}
			content, err := os.ReadFile(binary.Path)
			if err != nil {
				t.Fatal(err)
			}
			sum := sha256.Sum256(content)
			if hex.EncodeToString(sum[:]) != binary.SHA256 || len(content) < 5 ||
				string(content[:4]) != "\x7fELF" || int(content[4]) != binary.ELFClass {
				t.Fatalf("unqualified stock binary %s", name)
			}
			if old, exists := frozen.Binaries[name]; exists &&
				(old.SHA256 != binary.SHA256 || old.ELFClass != binary.ELFClass || old.Path != binary.Path) {
				t.Fatalf("stock binary differs from frozen tuple: %s", name)
			}
		}
		header, exists := tuple.Probes["wbclient-header"]
		if !exists {
			t.Fatal("stock public ABI header was not provisioned")
		}
		content, err := os.ReadFile(header.Path)
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(content)
		if hex.EncodeToString(sum[:]) != header.SHA256 {
			t.Fatal("stock public ABI header differs from frozen source receipt")
		}
		return tuple.Binaries["libwbclient"]
	}
	t.Fatal("unrecognized official-client profile")
	return clientBinary{}
}

func prepareNativeWinbindSocket(t *testing.T) string {
	t.Helper()
	const directory = "samba/winbindd"
	runtimeRoot, err := os.OpenRoot("/run")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := runtimeRoot.Close(); err != nil {
			t.Error(err)
		}
	})
	if err := runtimeRoot.MkdirAll(directory, 0o755); err != nil {
		t.Fatal(err)
	}
	return filepath.Join("/run", directory, "pipe")
}

func TestStockNativeQueryContainer(t *testing.T) {
	id := os.Getenv("ADBIND_NATIVE_QUERY_CONTAINER")
	if id == "" {
		t.Skip("isolated stock-client container helper")
	}
	client := verifyClient(t, id)
	service, backend := newFixture(t)
	querytest.ExpandEnumeration(backend)
	var failure atomic.Pointer[identityquery.Error]
	borrow := func(ctx context.Context, read func(context.Context, *identityquery.Service) error) error {
		if peer, ok := server.QueryPeerFromContext(ctx); !ok || peer.PID <= 0 {
			t.Error("official native query lost kernel peer context")
		}
		if err := failure.Load(); err != nil {
			return err
		}
		return read(ctx, service)
	}
	responder, err := NewWithEnumeration(id, borrow, netutil.Limits{}, true)
	if err != nil {
		t.Fatal(err)
	}
	var current atomic.Pointer[Responder]
	current.Store(responder)
	path := prepareNativeWinbindSocket(t)
	endpoints, err := server.PrepareQueryEndpoints(nil, []server.QueryEndpoint{{
		Name: "native", Kind: "winbind", Profile: id, Path: path, Mode: 0o666,
		Adapter: server.QueryAdapter{ConnectionBytes: responder.ConnectionReservation(), Serve: func(ctx context.Context, conn net.Conn) error {
			serveErr := current.Load().Serve(ctx, conn)
			if serveErr != nil {
				t.Logf("synthetic native transport failure: %v", serveErr)
			}
			return serveErr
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
		if doneErr := <-done; doneErr != nil {
			t.Error(doneErr)
		}
	}()
	type result struct {
		Status, Errno, FirstStatus, FirstErrno int
		Name                                   string
		Gecos, Home, Shell                     string
		UID, GID                               uint32
		Groups                                 []uint32
		Members                                []string
	}
	for _, command := range []*exec.Cmd{
		exec.CommandContext(ctx, "/lq03/nss-client", "winbind", "pwnam", `EXAMPLE\alice`, "65536"),
		exec.CommandContext(ctx, "/lq03/nss-client", "winbind", "pwnam", `EXAMPLE\alice`, "1"),
		exec.CommandContext(ctx, "/lq03/nss-client", "winbind", "pwuid", "20001", "65536"),
		exec.CommandContext(ctx, "/lq03/nss-client", "winbind", "pwnam", "absent", "65536"),
		exec.CommandContext(ctx, "/lq03/nss-client", "winbind", "grnam", `EXAMPLE\extra`, "65536"),
		exec.CommandContext(ctx, "/lq03/nss-client", "winbind", "grnam", `EXAMPLE\extra`, "1"),
		exec.CommandContext(ctx, "/lq03/nss-client", "winbind", "grgid", "21002", "65536"),
		exec.CommandContext(ctx, "/lq03/nss-client", "winbind", "grnam", "absent", "65536"),
		exec.CommandContext(ctx, "/lq03/nss-client", "winbind", "initgroups", `EXAMPLE\alice`, "65536"),
	} {
		test := struct{ op, key, size string }{command.Args[2], command.Args[3], command.Args[4]}
		output, commandErr := command.CombinedOutput()
		var value struct {
			result
			FirstStatus int `json:"first_status"`
			FirstErrno  int `json:"first_errno"`
		}
		if commandErr != nil || json.Unmarshal(output, &value) != nil {
			t.Fatalf("official NSS %s %s: %v: %s", test.op, test.key, commandErr, output)
		}
		t.Logf("official NSS %s %s buffer=%s: %s", test.op, test.key, test.size, output)
		if test.key == "absent" {
			if value.Status != 0 {
				t.Fatal("official NSS absence mapping is not NOTFOUND")
			}
			continue
		}
		if value.Status != 1 || value.Errno != 0 {
			t.Fatal("official NSS rejected native success")
		}
		if test.size == "1" && (value.FirstStatus != -2 || value.FirstErrno != 34) {
			t.Fatal("stock NSS buffer retry was not ERANGE/TRYAGAIN")
		}
		switch test.op {
		case "pwnam", "pwuid":
			if value.Name != "EXAMPLE\\alice" || value.UID != 20001 || value.GID != 21001 ||
				value.Gecos != "Alice Example" || value.Home != "/home/alice" || value.Shell != "/bin/bash" {
				t.Fatal("official NSS misread native passwd")
			}
		case "grnam", "grgid":
			if value.Name != "EXAMPLE\\extra" || value.GID != 21002 ||
				!reflect.DeepEqual(value.Members, []string{"EXAMPLE\\alice", "EXAMPLE\\bob"}) {
				t.Fatal("official NSS misread native group/members")
			}
		case "initgroups":
			if !reflect.DeepEqual(value.Groups, []uint32{21001, 21002}) {
				t.Fatal("official NSS misread native supplementary groups")
			}
		}
	}
	for _, command := range []*exec.Cmd{
		exec.CommandContext(ctx, "/usr/bin/wbinfo", "--ping"),
		exec.CommandContext(ctx, "/usr/bin/wbinfo", "--user-info", `EXAMPLE\alice`),
		exec.CommandContext(ctx, "/usr/bin/wbinfo", "--group-info", `EXAMPLE\extra`),
		exec.CommandContext(ctx, "/usr/bin/wbinfo", "--getdcname", "EXAMPLE"),
		exec.CommandContext(ctx, "/usr/bin/wbinfo", "--user-groups", `EXAMPLE\alice`),
		exec.CommandContext(ctx, "/usr/bin/wbinfo", "--name-to-sid", `EXAMPLE\alice`),
		exec.CommandContext(ctx, "/usr/bin/wbinfo", "--sid-to-name", fixtureSID+"-1000"),
		exec.CommandContext(ctx, "/usr/bin/wbinfo", "--uid-to-sid", "20001"),
		exec.CommandContext(ctx, "/usr/bin/wbinfo", "--gid-to-sid", "21002"),
		exec.CommandContext(ctx, "/usr/bin/wbinfo", "--sid-to-uid", fixtureSID+"-1000"),
		exec.CommandContext(ctx, "/usr/bin/wbinfo", "--sid-to-gid", fixtureSID+"-2001"),
		exec.CommandContext(ctx, "/usr/bin/wbinfo", "--sids-to-unix-ids", fixtureSID+"-1000,"+fixtureSID+"-9999,"+fixtureSID+"-2001"),
		exec.CommandContext(ctx, "/usr/bin/wbinfo", "--unix-ids-to-sids", "u20001,g21002,u29999,u20001"),
		exec.CommandContext(ctx, "/usr/bin/wbinfo", "--lookup-rids", "1000,9999,2001"),
		exec.CommandContext(ctx, "/usr/bin/wbinfo", "--user-sids", fixtureSID+"-1000"),
		exec.CommandContext(ctx, "/usr/bin/wbinfo", "--user-domgroups", fixtureSID+"-1000"),
	} {
		args := command.Args[1:]
		output, wbinfoErr := command.CombinedOutput()
		t.Logf("official wbinfo/libwbclient %v: %s", args, output)
		if wbinfoErr != nil {
			t.Fatalf("official libwbclient rejected query: %v", wbinfoErr)
		}
		assertOfficialOutput(t, args[0], strings.TrimSpace(string(output)))
	}
	if mkdirErr := os.Mkdir("/work", 0o700); mkdirErr != nil {
		t.Fatal(mkdirErr)
	}
	// LOOKUPSIDS uses the official C API: frozen wbinfo reads an unassigned
	// domain-count output, and 4.23+ additionally writes through a freed SID buffer.
	// Both calls link the same verified file, without searching by soname.
	if !filepath.IsAbs(client.Path) {
		t.Fatalf("stock libwbclient path is not absolute: %q", client.Path)
	}
	libraryArg := "'" + strings.NewReplacer(`\`, `\\`, "'", `\'`).Replace(client.Path) + "'\n"
	if writeErr := os.WriteFile("/work/wbclient-library.rsp", []byte(libraryArg), 0o600); writeErr != nil {
		t.Fatal(writeErr)
	}
	compileArgs := []string{
		"-Wall", "-Wextra", "-Werror", "-std=c11", "-fuse-ld=bfd",
		"-I/lq03/include", "/wbc-client.c", "@/work/wbclient-library.rsp", "-o", "/work/wbc-client",
	}
	if client.ELFClass == 1 {
		compileArgs = append([]string{"-m32"}, compileArgs...)
	}
	compile := exec.CommandContext(ctx, "/usr/bin/gcc", compileArgs...)
	compile.Env = append(os.Environ(), "TMPDIR=/work")
	if output, compileErr := compile.CombinedOutput(); compileErr != nil {
		t.Fatalf("compile real libwbclient caller: %v: %s", compileErr, output)
	}
	binary, err := os.ReadFile("/work/wbc-client")
	if err != nil || len(binary) < 5 || int(binary[4]) != client.ELFClass {
		t.Fatalf("libwbclient caller has wrong qualified ABI: %v", err)
	}
	output, err := exec.CommandContext(ctx, "/work/wbc-client").CombinedOutput()
	t.Logf("direct official libwbclient C caller: %s", output)
	if err != nil {
		t.Fatalf("direct official libwbclient C queries failed: %v", err)
	}
	sidArgs := []string{
		"-Wall", "-Wextra", "-Werror", "-std=c11", "-fuse-ld=bfd",
		"-I/lq03/include", "/wbc-sid-batch-membership.c", "@/work/wbclient-library.rsp", "-o", "/work/wbc-sid-batch-membership",
	}
	if client.ELFClass == 1 {
		sidArgs = append([]string{"-m32"}, sidArgs...)
	}
	if output, compileErr := exec.CommandContext(ctx, "/usr/bin/gcc", sidArgs...).CombinedOutput(); compileErr != nil {
		t.Fatalf("compile SID/membership oracle: %v: %s", compileErr, output)
	}
	if output, queryErr := exec.CommandContext(ctx, "/work/wbc-sid-batch-membership").CombinedOutput(); queryErr != nil {
		t.Fatalf("official SID/membership queries: %v: %s", queryErr, output)
	} else {
		t.Logf("official SID/membership queries: %s", output)
	}
	enumArgs := []string{"-std=c11", "-Wall", "-Wextra", "-Werror", "-fuse-ld=bfd", "/enum-client.c", "-ldl", "-o", "/work/enum-client"}
	if client.ELFClass == 1 {
		enumArgs = append([]string{"-m32"}, enumArgs...)
	}
	if output, compileErr := exec.CommandContext(ctx, "/usr/bin/gcc", enumArgs...).CombinedOutput(); compileErr != nil {
		t.Fatalf("compile NSS enumeration oracle: %v: %s", compileErr, output)
	}
	t.Run("concurrent-enumerations", func(t *testing.T) {
		for range 3 {
			t.Run("client", func(t *testing.T) {
				t.Parallel()
				output, commandErr := exec.CommandContext(ctx, "/work/enum-client", "winbind").CombinedOutput()
				if commandErr != nil {
					t.Fatalf("official complete enumeration: %v: %s", commandErr, output)
				}
				t.Logf("official complete enumeration: %s", output)
			})
		}
	})
	for _, code := range []identityquery.Code{identityquery.Unavailable, identityquery.Denied, identityquery.Busy, identityquery.TooLarge, identityquery.Deadline} {
		failure.Store(&identityquery.Error{Code: code, Cause: errors.New("synthetic enumeration failure")})
		output, commandErr := exec.CommandContext(ctx, "/work/enum-client", "winbind", "failure").CombinedOutput()
		if commandErr != nil {
			t.Fatalf("enumeration %s became EOF: %v: %s", code, commandErr, output)
		}
		t.Logf("official enumeration %s: %s", code, output)
	}
	failure.Store(nil)
	disabled, err := New(id, borrow, netutil.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	current.Store(disabled)
	if output, err := exec.CommandContext(ctx, "/work/enum-client", "winbind", "failure").CombinedOutput(); err != nil {
		t.Fatalf("disabled enumeration became EOF: %v: %s", err, output)
	}
}

func assertOfficialOutput(t *testing.T, operation, output string) {
	t.Helper()
	var want string
	switch operation {
	case "--getdcname":
		want = "dc.example.test"
	case "--ping":
		want = "Ping to winbindd succeeded"
	case "--user-info":
		want = "EXAMPLE\\alice:*:20001:21001:Alice Example:/home/alice:/bin/bash"
	case "--group-info":
		want = "EXAMPLE\\extra:*:21002:EXAMPLE\\alice,EXAMPLE\\bob"
	case "--user-groups":
		want = "21001\n21002"
	case "--name-to-sid":
		want = fixtureSID + "-1000 SID_USER (1)"
	case "--sid-to-name":
		want = "EXAMPLE\\alice 1"
	case "--uid-to-sid":
		want = fixtureSID + "-1000"
	case "--gid-to-sid":
		want = fixtureSID + "-2001"
	case "--sid-to-uid":
		want = "20001"
	case "--sid-to-gid":
		want = "21002"
	case "--sids-to-unix-ids":
		want = fixtureSID + "-1000 -> uid 20001\n" + fixtureSID + "-9999 -> unmapped\n" + fixtureSID + "-2001 -> gid 21002"
	case "--unix-ids-to-sids":
		want = fixtureSID + "-1000\n" + fixtureSID + "-2001\nNOT MAPPED\n" + fixtureSID + "-1000"
	case "--lookup-rids":
		want = "Domain: EXAMPLE\n1000: alice (SID_USER)\n9999:  (SID_UNKNOWN)\n2001: extra (SID_DOM_GROUP)"
		lines := strings.Split(output, "\n")
		for index := range lines {
			lines[index] = strings.TrimSpace(lines[index])
		}
		output = strings.Join(lines, "\n")
	case "--user-sids":
		want = fixtureSID + "-1000\n" + fixtureSID + "-2000\n" + fixtureSID + "-2001"
	case "--user-domgroups":
		want = fixtureSID + "-1000\n" + fixtureSID + "-2000\n" + fixtureSID + "-2001"
	default:
		t.Fatalf("official output assertion missing for %s", operation)
	}
	if output != want {
		t.Fatalf("official %s decoded incorrect shape/order/type:\n got: %q\nwant: %q", operation, output, want)
	}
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
