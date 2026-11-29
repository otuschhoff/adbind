//go:build linux

package sssdsudo

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/internal/querytest"
	"github.com/otuschhoff/adbind/pkg/identityquery"
	"github.com/otuschhoff/adbind/pkg/netutil"
	"github.com/otuschhoff/adbind/pkg/protocol"
	"github.com/otuschhoff/adbind/pkg/sudorules"
)

type sudoReceiptFile struct {
	Path        string `json:"path"`
	SHA256      string `json:"sha256"`
	GitBlobSHA1 string `json:"git_blob_sha1"`
}

type sudoStockReceipt struct {
	Profile   string            `json:"profile"`
	ImageID   string            `json:"image_id"`
	ELFClass  int               `json:"elf_class"`
	Module    string            `json:"module"`
	Libraries []sudoReceiptFile `json:"libraries"`
	Package   struct {
		URL      string `json:"url"`
		SHA256   string `json:"sha256"`
		Filename string `json:"filename"`
	} `json:"package"`
}

type sudoSourceReceipt struct {
	Schema  int `json:"schema"`
	Sources []struct {
		Commit   string            `json:"commit"`
		Version  string            `json:"version"`
		Profiles []string          `json:"profiles"`
		Files    []sudoReceiptFile `json:"files"`
	} `json:"sources"`
	Clients  []sudoStockReceipt `json:"stock_clients"`
	Oracle   sudoReceiptFile    `json:"oracle"`
	Consumer struct {
		Repository string            `json:"repository"`
		Commit     string            `json:"commit"`
		Release    string            `json:"release"`
		Files      []sudoReceiptFile `json:"files"`
	} `json:"sudo_consumer"`
}

func sudoReadReceipt(t *testing.T, path string) sudoSourceReceipt {
	t.Helper()
	data, err := readFixtureFile(t, path)
	if err != nil {
		t.Fatal(err)
	}
	var result sudoSourceReceipt
	if err := json.Unmarshal(data, &result); err != nil {
		t.Fatal(err)
	}
	return result
}

func TestSSSDSudoSourceReceipt(t *testing.T) {
	receipt := sudoReadReceipt(t, "../protocol/testdata/query_profiles/sssd_sudo_sources.json")
	data, err := os.ReadFile("../protocol/testdata/query_profiles/catalog.json")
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
	validHash := func(value string, size int) bool {
		raw, err := hex.DecodeString(value)
		return err == nil && len(raw) == size
	}
	seen, commits := map[string]bool{}, map[string]bool{}
	for _, source := range receipt.Sources {
		if !validHash(source.Commit, 20) || commits[source.Commit] {
			t.Fatal("invalid/duplicate frozen source commit")
		}
		commits[source.Commit] = true
		hashes := map[string]string{}
		for _, file := range source.Files {
			if !validHash(file.SHA256, 32) || !validHash(file.GitBlobSHA1, 20) || hashes[file.Path] != "" {
				t.Fatal("invalid/duplicate source digest")
			}
			hashes[file.Path] = file.SHA256
		}
		for _, path := range []string{
			"src/sss_client/sudo/sss_sudo.c", "src/sss_client/sudo/sss_sudo.h",
			"src/sss_client/sudo/sss_sudo_private.h", "src/sss_client/sudo/sss_sudo_response.c",
			"src/sss_client/sudo_testcli/sudo_testcli.c", "src/sss_client/sss_cli.h",
			"src/sss_client/common.c", "src/responder/sudo/sudosrv_cmd.c",
			"src/responder/sudo/sudosrv_get_sudorules.c", "src/responder/sudo/sudosrv_query.c",
			"src/responder/sudo/sudosrv_private.h", "src/db/sysdb_sudo.c",
			"src/responder/common/responder_cmd.c",
		} {
			if hashes[path] == "" {
				t.Fatal("missing independent sudo evidence", path)
			}
		}
		for _, id := range source.Profiles {
			matched := false
			for _, profile := range catalog.Profiles {
				if profile.ID == id {
					matched = source.Commit == profile.Source.Commit && source.Version == profile.Source.Version &&
						hashes["src/sss_client/sss_cli.h"] == profile.Source.HeaderSHA256
				}
			}
			if !matched || seen[id] {
				t.Fatal("source/catalog mismatch or duplicate", id)
			}
			seen[id] = true
		}
	}
	clients := map[string]bool{}
	for _, client := range receipt.Clients {
		if !seen[client.Profile] || clients[client.Profile] ||
			!validHash(strings.TrimPrefix(client.ImageID, "sha256:"), 32) ||
			!strings.HasPrefix(client.ImageID, "sha256:") ||
			(client.ELFClass != 1 && client.ELFClass != 2) ||
			(client.Profile == "debian12-i386") != (client.ELFClass == 1) {
			t.Fatal("invalid stock image or original ELF ABI", client.Profile)
		}
		paths := map[string]bool{}
		libc, loader := false, false
		for _, file := range client.Libraries {
			if !filepath.IsAbs(file.Path) || paths[file.Path] || !validHash(file.SHA256, 32) {
				t.Fatal("invalid/duplicate library receipt", file.Path)
			}
			paths[file.Path] = true
			libc = libc || filepath.Base(file.Path) == "libc.so.6"
			loader = loader || strings.Contains(filepath.Base(file.Path), "ld-linux")
		}
		if !paths[client.Module] || len(paths) < 3 || !libc || !loader {
			t.Fatal("incomplete original module/loader/libc closure")
		}
		if !validHash(client.Package.SHA256, 32) || !strings.HasPrefix(client.Package.URL, "https://") ||
			(!strings.HasSuffix(client.Package.Filename, ".deb") && !strings.HasSuffix(client.Package.Filename, ".rpm")) {
			t.Fatal("missing genuine distribution package receipt", client.Profile)
		}
		clients[client.Profile] = true
	}
	if receipt.Schema != 1 || len(commits) != 7 || len(seen) != len(protocol.SSSDProfiles()) ||
		len(clients) != len(seen) {
		t.Fatal("sudo receipts must cover seven frozen commits and eight genuine modules")
	}
	sudoCheckFile(t, sudoReceiptFile{Path: "testdata/sudo_oracle.c", SHA256: receipt.Oracle.SHA256}, 0)
	if receipt.Consumer.Repository != "https://github.com/sudo-project/sudo" ||
		receipt.Consumer.Release != "v1.9.17p2" || receipt.Consumer.Commit != "d1b48c651cec19fe37d1f0d3299d2283fb0f88e4" {
		t.Fatal("missing pinned released sudo consumer provenance")
	}
	consumerFiles := map[string]bool{}
	for _, file := range receipt.Consumer.Files {
		if !validHash(file.SHA256, 32) || !validHash(file.GitBlobSHA1, 20) || consumerFiles[file.Path] {
			t.Fatal("invalid/duplicate sudo consumer receipt")
		}
		consumerFiles[file.Path] = true
	}
	for _, path := range []string{"plugins/sudoers/sssd.c", "docs/schema.ActiveDirectory", "docs/schema.OpenLDAP"} {
		if !consumerFiles[path] {
			t.Fatal("missing sudo consumer/schema evidence", path)
		}
	}
}

func sudoCheckFile(t *testing.T, file sudoReceiptFile, class int) {
	t.Helper()
	data, err := os.ReadFile(file.Path)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(data)
	if hex.EncodeToString(digest[:]) != file.SHA256 {
		t.Fatal("runtime/source differs from pinned hash", file.Path)
	}
	if class != 0 && (len(data) < 5 || string(data[:4]) != "\x7fELF" || int(data[4]) != class) {
		t.Fatal("original module/caller ABI mismatch", file.Path)
	}
}

func TestStockSSSDSudoMatrix(t *testing.T) {
	path := os.Getenv("ADBIND_SSSD_SUDO_CLIENT_INVENTORY")
	if path == "" {
		t.Skip("set ADBIND_SSSD_SUDO_CLIENT_INVENTORY to the strict frozen eight-image inventory")
	}
	path, err := filepath.Abs(path)
	if err != nil {
		t.Fatal(err)
	}
	data, err := readFixtureFile(t, path)
	if err != nil {
		t.Fatal(err)
	}
	var inventory struct {
		Tuples []struct {
			ID      string `json:"id"`
			ImageID string `json:"image_id"`
		} `json:"tuples"`
	}
	if decodeErr := json.Unmarshal(data, &inventory); decodeErr != nil {
		t.Fatal(decodeErr)
	}
	receiptPath, err := filepath.Abs("../protocol/testdata/query_profiles/sssd_sudo_sources.json")
	if err != nil {
		t.Fatal(err)
	}
	receipt := sudoReadReceipt(t, receiptPath)
	if len(inventory.Tuples) != 8 || len(receipt.Clients) != 8 {
		t.Fatal("incomplete stock matrix")
	}
	root := os.Getenv("ADBIND_SSSD_SUDO_CLIENT_DIRECTORY")
	if root == "" {
		root = filepath.Join(filepath.Dir(path), "..", "lq065-clients")
	}
	root, err = filepath.Abs(root)
	if err != nil {
		t.Fatal(err)
	}
	oracle, err := filepath.Abs("testdata/sudo_oracle.c")
	if err != nil {
		t.Fatal(err)
	}
	work, err := os.MkdirTemp(".", ".sudo-stock-")
	if err != nil {
		t.Fatal(err)
	}
	defer func(dir string) {
		if removeErr := os.RemoveAll(dir); removeErr != nil {
			t.Errorf("remove sudo fixture directory: %v", removeErr)
		}
	}(work)
	work, err = filepath.Abs(work)
	if err != nil {
		t.Fatal(err)
	}
	binaryPath := filepath.Join(work, "sssd-sudo.test")
	buildArgs, cgo := []string{"test", "-c"}, "0"
	if os.Getenv("ADBIND_SSSD_SUDO_RACE") == "1" {
		buildArgs, cgo = append(buildArgs, "-race"), "1"
	}
	buildArgs = append(buildArgs, "-o", binaryPath, ".")
	build := exec.CommandContext(t.Context(), "go", buildArgs...)
	build.Env = append(os.Environ(), "CGO_ENABLED="+cgo, "GOTMPDIR="+work)
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build candidate sudo responder: %v: %s", err, output)
	}
	for _, client := range receipt.Clients {
		t.Run(client.Profile, func(t *testing.T) {
			matches := 0
			for _, tuple := range inventory.Tuples {
				if tuple.ID == client.Profile && tuple.ImageID == client.ImageID {
					matches++
				}
			}
			if matches != 1 {
				t.Fatal("original stock image missing, duplicated or mutable")
			}
			ctx, cancel := context.WithTimeout(t.Context(), 130*time.Second)
			defer cancel()
			command := exec.CommandContext(ctx, "sudo", "-n", "docker", "run", "--rm", "--network", "none", "--read-only")
			command.Args = append(command.Args,
				"--tmpfs", "/work:exec,mode=1777", "--tmpfs", "/var/lib/sss:mode=0755",
				"--env", "TMPDIR=/work", "--env", "ADBIND_SSSD_SUDO_CONTAINER="+client.Profile)
			for _, bind := range []struct{ source, target string }{
				{source: binaryPath, target: "/candidate"},
				{source: oracle, target: "/oracle.c"},
				{source: receiptPath, target: "/sudo-receipt.json"},
				{source: filepath.Join(root, client.Profile, "sss_sudo.h"), target: "/sss_sudo.h"},
				{source: filepath.Join(root, client.Profile, "root"), target: "/restored"},
			} {
				if !filepath.IsAbs(bind.source) || strings.ContainsAny(bind.source, ",\"\r\n\x00") {
					t.Fatalf("invalid Docker bind source: %q", bind.source)
				}
				command.Args = append(command.Args, "--mount", "type=bind,src="+bind.source+",dst="+bind.target+",readonly")
			}
			command.Args = append(command.Args, "--", client.ImageID, "/candidate", "-test.run", "^TestStockSSSDSudoContainer$", "-test.v", "-test.timeout=120s")
			output, err := command.CombinedOutput()
			t.Logf("profile=%s image=%s original-ELF=%d\n%s", client.Profile, client.ImageID, client.ELFClass, output)
			if err != nil {
				t.Fatalf("genuine sudo client qualification failed: %v", err)
			}
		})
	}
}

type sudoOracleAttribute struct {
	Name   string   `json:"name"`
	Values []string `json:"values"`
}

type sudoOracleRule struct {
	Attributes    []sudoOracleAttribute `json:"attributes"`
	MissingGetter int                   `json:"missing_getter"`
	CNGetter      int                   `json:"cn_getter"`
	CN            []string              `json:"cn"`
}

type sudoOracleResult struct {
	Ret         uint32           `json:"ret"`
	Error       uint32           `json:"error"`
	DomainNull  bool             `json:"domain_null"`
	ResultNull  bool             `json:"result_null"`
	UIDSize     int              `json:"uid_size"`
	PointerSize int              `json:"pointer_size"`
	Rules       []sudoOracleRule `json:"rules"`
}

type sudoStockRequest struct {
	command uint32
	uid     uint32
	name    string
}

type sudoObservedConn struct {
	net.Conn
	pending  []byte
	written  []byte
	observed chan<- sudoStockRequest
	largest  *atomic.Uint32
	t        *testing.T
}

func (conn *sudoObservedConn) Write(buffer []byte) (int, error) {
	conn.written = append(conn.written, buffer...)
	for len(conn.written) >= 16 {
		size := binary.LittleEndian.Uint32(conn.written)
		if size < 16 || size > 128<<10 {
			conn.t.Error("candidate emitted an invalid/over-limit sudo frame")
			break
		}
		if len(conn.written) < int(size) {
			break
		}
		command := binary.LittleEndian.Uint32(conn.written[4:])
		if (command == 193 || command == 194) && size >= 25 &&
			binary.LittleEndian.Uint32(conn.written[8:]) == 0 &&
			binary.LittleEndian.Uint32(conn.written[16:]) == 0 {
			for prior := conn.largest.Load(); size > prior; prior = conn.largest.Load() {
				if conn.largest.CompareAndSwap(prior, size) {
					break
				}
			}
		}
		conn.written = conn.written[size:]
	}
	return conn.Conn.Write(buffer)
}

func (conn *sudoObservedConn) Read(buffer []byte) (int, error) {
	n, err := conn.Conn.Read(buffer)
	conn.pending = append(conn.pending, buffer[:n]...)
	for len(conn.pending) >= 16 {
		size := binary.LittleEndian.Uint32(conn.pending)
		if size < 16 || size > 8<<20 {
			conn.t.Error("original client sent invalid frame length")
			break
		}
		if len(conn.pending) < int(size) {
			break
		}
		packet := conn.pending[:size]
		command := binary.LittleEndian.Uint32(packet[4:])
		body := packet[16:]
		switch command {
		case 1:
			if len(body) != 4 || binary.LittleEndian.Uint32(body) != 1 {
				conn.t.Error("original sudo version request differs from v1")
			}
		default:
			if (command != 193 && command != 194) || len(body) < 6 ||
				body[len(body)-1] != 0 || bytes.IndexByte(body[4:len(body)-1], 0) >= 0 {
				conn.t.Error("original sudo request is not u32 UID + NUL user")
			} else {
				conn.observed <- sudoStockRequest{command, binary.LittleEndian.Uint32(body), string(body[4 : len(body)-1])}
			}
		}
		conn.pending = conn.pending[size:]
	}
	return n, err
}

type sudoFakeReply struct {
	header uint32
	body   []byte
}

func sudoFakeServe(t testing.TB, conn net.Conn, reply *sudoFakeReply) {
	defer func() {
		if err := conn.Close(); err != nil && !errors.Is(err, net.ErrClosed) && !errors.Is(err, io.ErrClosedPipe) {
			t.Error(err)
		}
	}()
	for {
		var header [16]byte
		if _, err := io.ReadFull(conn, header[:]); err != nil {
			return
		}
		size := binary.LittleEndian.Uint32(header[:])
		if size < 16 || size > 8<<20 {
			return
		}
		if _, err := io.CopyN(io.Discard, conn, int64(size-16)); err != nil {
			return
		}
		code, body := reply.header, reply.body
		if binary.LittleEndian.Uint32(header[4:]) == 1 {
			code, body = 0, []byte{1, 0, 0, 0}
		}
		binary.LittleEndian.PutUint32(header[:], querytest.WireSize32(t, len(body), 16))
		binary.LittleEndian.PutUint32(header[8:], code)
		if _, err := conn.Write(append(header[:], body...)); err != nil {
			return
		}
	}
}

func sudoFixtureRules() []sudorules.Rule {
	attribute := func(name string, values ...string) sudorules.Attribute {
		return sudorules.Attribute{Name: name, Values: values}
	}
	rule := func(name, selector string, order string) sudorules.Rule {
		return sudorules.Rule{Name: name, Attributes: []sudorules.Attribute{
			attribute("sudoUser", selector), attribute("sudoHost", "ALL"),
			attribute("sudoCommand", "/usr/bin/id"), attribute("sudoOrder", order),
		}}
	}
	direct := rule("direct", "alice", "100")
	direct.Attributes = append(direct.Attributes, attribute("sudoOption", "!authenticate", "env_keep+=LANG LC_*"),
		attribute("sudoRunAsUser", "root", "#0"), attribute("sudoRunAsGroup", "wheel", "#0"),
		attribute("sudoNotBefore", "20000101000000Z"), attribute("sudoNotAfter", "20991231235959Z"))
	mixed := rule("mixed-negation", "bob", "1")
	mixed.Attributes[0].Values = []string{"bob", "!alice", "ALL"}
	return []sudorules.Rule{
		rule("all", "ALL", "10"), direct, rule("uid", "#20001", "1"),
		rule("group", "%extra", "1"), rule("netgroup", "+admins", "1"),
		mixed,
		rule("wildcard", "a*", "1"), rule("negative", "!alice", "1"),
		rule("nonunix", "%:directory-admins", "1"), rule("bob-only", "bob", "1"),
		rule("other-uid", "#20002", "1"),
		{Name: "defaults", Attributes: []sudorules.Attribute{attribute("sudoOption", "env_reset", "timestamp_timeout=5")}},
		{Name: "future", Attributes: []sudorules.Attribute{
			attribute("sudoUser", "ALL"), attribute("sudoHost", "ALL"), attribute("sudoCommand", "ALL"),
			attribute("sudoNotBefore", "20990101000000Z"),
		}},
		{Name: "expired", Attributes: []sudorules.Attribute{
			attribute("sudoUser", "ALL"), attribute("sudoHost", "ALL"), attribute("sudoCommand", "ALL"),
			attribute("sudoNotAfter", "20000101000000Z"),
		}},
	}
}

func sudoExpectedRules(source []sudorules.Rule, names []string) []sudoOracleRule {
	var result []sudoOracleRule
	for _, name := range names {
		for _, rule := range source {
			if rule.Name != name {
				continue
			}
			value := sudoOracleRule{MissingGetter: 2, CN: []string{name}}
			hasCN := false
			for _, attr := range rule.Attributes {
				value.Attributes = append(value.Attributes, sudoOracleAttribute{attr.Name, slices.Clone(attr.Values)})
				hasCN = hasCN || strings.EqualFold(attr.Name, "cn")
			}
			if !hasCN {
				value.Attributes = append(value.Attributes, sudoOracleAttribute{"cn", []string{name}})
			}
			result = append(result, value)
		}
	}
	return result
}

func sudoCheckRules(t *testing.T, got, want []sudoOracleRule) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("candidate count got=%d want=%d; got=%+v", len(got), len(want), got)
	}
	for index := range want {
		actual, expected := got[index], want[index]
		if actual.CNGetter != 0 || actual.MissingGetter != 2 || !reflect.DeepEqual(actual.CN, expected.CN) {
			t.Fatalf("rule order/case-insensitive ABI getter mismatch at %d: %+v want=%+v", index, actual, expected)
		}
		canonical := func(attrs []sudoOracleAttribute) map[string][]string {
			out := map[string][]string{}
			for _, attr := range attrs {
				name := strings.ToLower(attr.Name)
				if _, exists := out[name]; exists {
					t.Fatal("duplicate case-insensitive rule attribute", name)
				}
				out[name] = attr.Values
			}
			return out
		}
		if !reflect.DeepEqual(canonical(actual.Attributes), canonical(expected.Attributes)) {
			t.Fatalf("lossy/extra raw attributes: got=%+v want=%+v", actual.Attributes, expected.Attributes)
		}
	}
}

type sudoConcurrentGate struct {
	entered chan struct{}
	release chan struct{}
}

func sudoBoundaryRule() sudorules.Rule {
	// Exercise both the 256-value ceiling and the exact 128-KiB framed reply
	// ceiling, including the independently expected cn and frame header.
	rule := sudorules.Rule{Name: "boundary", Attributes: []sudorules.Attribute{
		{Name: "sudoUser", Values: []string{"ALL"}},
		{Name: "sudoHost", Values: []string{"ALL"}},
		{Name: "sudoCommand"},
	}}
	fixed := 16 + 9 + 4 + len("sudoUser") + 1 + 4 + len("ALL") + 1 +
		len("sudoHost") + 1 + 4 + len("ALL") + 1 + len("sudoCommand") + 1 + 4 +
		sudorules.MaxValues + len("cn") + 1 + 4 + len(rule.Name) + 1
	available := 128<<10 - fixed
	for index := 0; index < sudorules.MaxValues; index++ {
		length := available / sudorules.MaxValues
		if index < available%sudorules.MaxValues {
			length++
		}
		prefix := fmt.Sprintf("/usr/bin/command-%03d-", index)
		rule.Attributes[2].Values = append(rule.Attributes[2].Values, prefix+strings.Repeat("x", length-len(prefix)))
	}
	return rule
}

// This direct Serve fixture qualifies protocol only. Kernel peer UID policy
// belongs to the mandatory production listener, never to this synthetic socket.
func TestStockSSSDSudoContainer(t *testing.T) {
	id := os.Getenv("ADBIND_SSSD_SUDO_CONTAINER")
	if id == "" {
		t.Skip("isolated original-library ABI helper")
	}
	if _, err := os.Stat("/.dockerenv"); err != nil {
		t.Fatal("must never bind host sudo responder socket")
	}
	receipt := sudoReadReceipt(t, "/sudo-receipt.json")
	var client sudoStockReceipt
	for _, candidate := range receipt.Clients {
		if candidate.Profile == id {
			client = candidate
		}
	}
	if client.Profile == "" {
		t.Fatal("unknown original stock profile")
	}
	for _, file := range client.Libraries {
		class := 0
		if file.Path == client.Module {
			class = client.ELFClass
		}
		sudoCheckFile(t, file, class)
	}
	sudoCheckFile(t, sudoReceiptFile{Path: "/oracle.c", SHA256: receipt.Oracle.SHA256}, 0)
	for _, source := range receipt.Sources {
		if slices.Contains(source.Profiles, id) {
			for _, file := range source.Files {
				if file.Path == "src/sss_client/sudo/sss_sudo.h" {
					sudoCheckFile(t, sudoReceiptFile{Path: "/sss_sudo.h", SHA256: file.SHA256}, 0)
				}
			}
		}
	}
	compile := []string{"-std=c11", "-D_DEFAULT_SOURCE", "-Wall", "-Wextra", "-Werror", "-O2", "-fuse-ld=bfd", "-I/", "/oracle.c", "-ldl", "-o", "/work/sudo-oracle"}
	if client.ELFClass == 1 {
		compile = append([]string{"-m32"}, compile...)
	}
	if output, compileErr := exec.CommandContext(t.Context(), "gcc", compile...).CombinedOutput(); compileErr != nil {
		t.Fatalf("compile original ABI-only oracle: %v: %s", compileErr, output)
	}
	binaryData, err := os.ReadFile("/work/sudo-oracle")
	if err != nil || len(binaryData) < 5 || int(binaryData[4]) != client.ELFClass {
		t.Fatal("caller is not same genuine ELF ABI as original module", err)
	}
	module := "/usr/lib64/libsss_sudo.so"
	switch client.Module {
	case "/usr/lib64/libsss_sudo.so":
	case "/restored/usr/lib64/libsss_sudo.so":
		module = "/restored/usr/lib64/libsss_sudo.so"
	case "/restored/usr/lib/i386-linux-gnu/libsss_sudo.so":
		module = "/restored/usr/lib/i386-linux-gnu/libsss_sudo.so"
	case "/restored/usr/lib/x86_64-linux-gnu/libsss_sudo.so":
		module = "/restored/usr/lib/x86_64-linux-gnu/libsss_sudo.so"
	default:
		t.Fatalf("unsupported verified stock sudo module %q", client.Module)
	}
	invoke := func(kind, name string, uid uint32, domain string) (sudoOracleResult, error) {
		nameArg := ""
		switch name {
		case "":
		case "<NULL>":
			nameArg = "<NULL>"
		case "alice":
			nameArg = "alice"
		case "ALICE":
			nameArg = "ALICE"
		case "alice@example.test":
			nameArg = "alice@example.test"
		case `EXAMPLE\alice`:
			nameArg = `EXAMPLE\alice`
		case `EXAMPLE\ALICE`:
			nameArg = `EXAMPLE\ALICE`
		case "missing":
			nameArg = "missing"
		case "bob":
			nameArg = "bob"
		default:
			return sudoOracleResult{}, fmt.Errorf("unsupported stock sudo fixture user %q", name)
		}
		uidArg := "20001"
		switch uid {
		case 20001:
		case 20002:
			uidArg = "20002"
		case ^uint32(0):
			uidArg = "4294967295"
		default:
			return sudoOracleResult{}, fmt.Errorf("unsupported stock sudo fixture UID %d", uid)
		}
		domainArg := ""
		switch domain {
		case "":
		case "ignored.invalid":
			domainArg = "ignored.invalid"
		default:
			return sudoOracleResult{}, fmt.Errorf("unsupported stock sudo fixture domain %q", domain)
		}
		ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
		defer cancel()
		var command *exec.Cmd
		switch kind {
		case "rules":
			command = exec.CommandContext(ctx, "/work/sudo-oracle", module, "rules", uidArg, nameArg, domainArg)
		case "defaults":
			command = exec.CommandContext(ctx, "/work/sudo-oracle", module, "defaults", uidArg, nameArg, domainArg)
		default:
			return sudoOracleResult{}, fmt.Errorf("unsupported stock sudo fixture mode %q", kind)
		}
		output, commandErr := command.CombinedOutput()
		if commandErr != nil {
			return sudoOracleResult{}, fmt.Errorf("genuine %s ABI call failed: %w: %s", id, commandErr, output)
		}
		var result sudoOracleResult
		if decodeErr := json.Unmarshal(output, &result); decodeErr != nil {
			return result, fmt.Errorf("decode genuine ABI call: %w: %s", decodeErr, output)
		}
		pointerSize := 8
		if client.ELFClass == 1 {
			pointerSize = 4
		}
		if result.UIDSize != 4 || result.PointerSize != pointerSize || !result.DomainNull {
			return result, fmt.Errorf("native UID/pointer/deprecated domain ABI changed: %+v", result)
		}
		return result, nil
	}
	run := func(kind, name string, uid uint32, domain string) sudoOracleResult {
		t.Helper()
		result, invokeErr := invoke(kind, name, uid, domain)
		if invokeErr != nil {
			t.Fatal(invokeErr)
		}
		return result
	}
	for _, kind := range []string{"rules", "defaults"} {
		for _, name := range []string{"", "<NULL>"} {
			got := run(kind, name, 20001, "")
			if got.Ret != 22 || got.Error != ^uint32(0) || !got.ResultNull {
				t.Fatal("stock empty/null-user preflight does not reject without request", got)
			}
		}
	}
	noSocket := run("rules", "alice", 20001, "")
	if noSocket.Ret == 0 || !noSocket.ResultNull {
		t.Fatal("missing-socket control unexpectedly succeeds", noSocket)
	}
	t.Logf("original missing-socket API ret=%d payload-error=%d", noSocket.Ret, noSocket.Error)
	unused, backend := querytest.New(t)
	unused.Retire()
	var mode atomic.Int32
	var reads atomic.Int64
	var gate atomic.Pointer[sudoConcurrentGate]
	source := sudoFixtureRules()
	loadRules := func(ctx context.Context) ([]sudorules.Rule, error) {
		reads.Add(1)
		if barrier := gate.Load(); barrier != nil {
			select {
			case barrier.entered <- struct{}{}:
			case <-ctx.Done():
				return nil, ctx.Err()
			}
			select {
			case <-barrier.release:
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		switch mode.Load() {
		case 1:
			return nil, nil
		case 2:
			return nil, errors.New("directory source unavailable")
		case 3:
			return append(slices.Clone(source), sudorules.Rule{
				Name:       "unselected-invalid",
				Attributes: []sudorules.Attribute{{Name: "userPassword", Values: []string{"must-not-leak"}}},
			}), nil
		case 4:
			size := sudorules.MaxRecords + 1
			rules := make([]sudorules.Rule, size)
			for index := range rules {
				rules[index] = sudorules.Rule{Name: fmt.Sprintf("rule-%04d", index), Attributes: []sudorules.Attribute{
					{Name: "sudoUser", Values: []string{"ALL"}},
					{Name: "sudoHost", Values: []string{"ALL"}},
					{Name: "sudoCommand", Values: []string{"/usr/bin/id"}},
				}}
			}
			return rules, nil
		case 5, 6, 7:
			boundary := sudoBoundaryRule()
			if mode.Load() == 6 {
				boundary.Attributes[2].Values = append(boundary.Attributes[2].Values, "/usr/bin/extra")
			}
			if mode.Load() == 7 {
				boundary.Attributes[2].Values[0] += "x"
			}
			return []sudorules.Rule{boundary}, nil
		case 8, 9:
			rules := slices.Clone(source)
			for index := range rules {
				if rules[index].Name == "defaults" {
					rules[index].Attributes = slices.Clone(rules[index].Attributes)
					attr := sudorules.Attribute{Name: "sudoNotBefore", Values: []string{"20990101000000Z"}}
					if mode.Load() == 9 {
						attr = sudorules.Attribute{Name: "sudoUser", Values: []string{"bob"}}
					}
					rules[index].Attributes = append(rules[index].Attributes, attr)
				}
			}
			return rules, nil
		default:
			return source, nil
		}
	}
	makeService := func(enabled bool) *identityquery.Service {
		scope := identityquery.Scope{
			DNSName: "example.test", Aliases: []string{"EXAMPLE"}, Primary: true,
			Open: func(ctx context.Context) (identityquery.Backend, func() error) {
				view := *backend
				view.Context = ctx
				return &view, func() error { return ctx.Err() }
			},
			DatabaseCheckpoint: func(ctx context.Context) (func(context.Context) error, error) {
				return func(ctx context.Context) error { return ctx.Err() }, ctx.Err()
			},
		}
		if enabled {
			scope.Sudo = loadRules
		}
		service, serviceErr := identityquery.New([]identityquery.Scope{scope})
		if serviceErr != nil {
			t.Fatal(serviceErr)
		}
		t.Cleanup(service.Retire)
		return service
	}
	var current atomic.Pointer[identityquery.Service]
	current.Store(makeService(true))
	var borrowFailure atomic.Pointer[identityquery.Error]
	responder, err := New(id, func(ctx context.Context, read func(context.Context, *identityquery.Service) error) error {
		if failure := borrowFailure.Load(); failure != nil {
			return failure
		}
		return read(ctx, current.Load())
	}, netutil.Limits{RequestTimeout: 4 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if responder.ConnectionReservation() != 8<<20 {
		t.Fatal("unexpected sudo per-connection reservation")
	}
	stateRoot, openErr := os.OpenRoot("/var")
	if openErr != nil {
		t.Fatal(openErr)
	}
	t.Cleanup(func() {
		if closeErr := stateRoot.Close(); closeErr != nil {
			t.Error(closeErr)
		}
	})
	if mkdirErr := stateRoot.MkdirAll("lib/sss/pipes", 0o755); mkdirErr != nil {
		t.Fatal(mkdirErr)
	}
	listener, err := net.Listen("unix", "/var/lib/sss/pipes/sudo")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	observed := make(chan sudoStockRequest, 128)
	var fake atomic.Pointer[sudoFakeReply]
	var largestReply atomic.Uint32
	var serving sync.WaitGroup
	acceptDone := make(chan struct{})
	defer func() {
		cancel()
		_ = listener.Close()
		<-acceptDone
		serving.Wait()
	}()
	go func() {
		defer close(acceptDone)
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			serving.Add(1)
			go func() {
				defer serving.Done()
				wrapped := &sudoObservedConn{Conn: conn, observed: observed, largest: &largestReply, t: t}
				if reply := fake.Load(); reply != nil {
					sudoFakeServe(t, wrapped, reply)
				} else {
					_ = responder.Serve(ctx, wrapped)
				}
			}()
		}
	}()
	checkObserved := func(kind, name string, uid uint32) {
		t.Helper()
		command := uint32(193)
		if kind == "defaults" {
			command = 194
		}
		select {
		case request := <-observed:
			if request != (sudoStockRequest{command, uid, name}) {
				t.Fatalf("independently observed native request got=%+v want=%s/%s/%d", request, kind, name, uid)
			}
		case <-time.After(time.Second):
			t.Fatal("original module did not send expected sudo query")
		}
	}
	query := func(kind, name string, uid uint32, domain string, wantErr uint32, expected []sudoOracleRule) {
		t.Helper()
		got := run(kind, name, uid, domain)
		checkObserved(kind, name, uid)
		if got.Ret != 0 || got.Error != wantErr || got.ResultNull != (wantErr != 0) {
			t.Fatalf("original ABI must distinguish body errno and API errno: got=%+v want body=%d", got, wantErr)
		}
		if wantErr == 0 {
			sudoCheckRules(t, got.Rules, expected)
		} else if len(got.Rules) != 0 {
			t.Fatal("failed query leaked partial candidate rules")
		}
	}
	expectedNames := []string{"direct", "all", "group", "mixed-negation", "negative", "netgroup", "nonunix", "uid", "wildcard"}
	expected := sudoExpectedRules(source, expectedNames)
	for _, name := range []string{"alice", "ALICE", "alice@example.test", "EXAMPLE\\alice", "EXAMPLE\\ALICE"} {
		query("rules", name, 20001, "ignored.invalid", 0, expected)
		query("defaults", name, 20001, "", 0, sudoExpectedRules(source, []string{"defaults"}))
	}
	for _, kind := range []string{"rules", "defaults"} {
		query(kind, "missing", 20001, "", 2, nil)
		query(kind, "alice", 20002, "", 13, nil)
		query(kind, "alice", ^uint32(0), "", 22, nil)
	}
	query("rules", "bob", 20002, "", 0, sudoExpectedRules(source,
		[]string{"all", "bob-only", "group", "mixed-negation", "negative", "netgroup", "nonunix", "other-uid", "wildcard"}))
	mode.Store(1)
	for _, kind := range []string{"rules", "defaults"} {
		query(kind, "alice", 20001, "", 0, nil)
	}
	for _, control := range []struct {
		mode int32
		err  uint32
	}{{2, 5}, {3, 5}, {4, 90}, {6, 90}, {7, 90}, {9, 5}} {
		mode.Store(control.mode)
		for _, kind := range []string{"rules", "defaults"} {
			wantErr := control.err
			if control.mode == 7 && kind == "defaults" {
				wantErr = 0
			}
			query(kind, "alice", 20001, "", wantErr, nil)
		}
	}
	mode.Store(5)
	maximum := sudoExpectedRules([]sudorules.Rule{sudoBoundaryRule()}, []string{"boundary"})
	query("rules", "alice", 20001, "", 0, maximum)
	if largestReply.Load() != 128<<10 {
		t.Fatalf("maximum successful frame not independently observed: %d", largestReply.Load())
	}
	mode.Store(8)
	query("defaults", "alice", 20001, "", 0, nil)
	query("rules", "alice", 20001, "", 0, expected)
	mode.Store(0)
	current.Store(makeService(false))
	before := reads.Load()
	for _, kind := range []string{"rules", "defaults"} {
		query(kind, "alice", 20001, "", 95, nil)
	}
	if reads.Load() != before {
		t.Fatal("disabled capability still consulted sudo source")
	}
	current.Store(makeService(true))
	for _, control := range []struct {
		code identityquery.Code
		err  uint32
	}{
		{identityquery.Busy, 11},
		{identityquery.Denied, 13},
		{identityquery.Unavailable, 5},
		{identityquery.TooLarge, 90},
		{identityquery.Unsupported, 95},
	} {
		borrowFailure.Store(&identityquery.Error{Code: control.code, Cause: errors.New("injected owner outcome")})
		query("rules", "alice", 20001, "", control.err, nil)
	}
	borrowFailure.Store(nil)
	barrier := &sudoConcurrentGate{entered: make(chan struct{}, 2), release: make(chan struct{})}
	gate.Store(barrier)
	type completed struct {
		kind   string
		result sudoOracleResult
		err    error
	}
	finished := make(chan completed, 2)
	for _, kind := range []string{"rules", "defaults"} {
		go func() {
			result, err := invoke(kind, "alice", 20001, "")
			finished <- completed{kind, result, err}
		}()
	}
	for count := 0; count < 2; count++ {
		select {
		case <-barrier.entered:
		case <-time.After(3 * time.Second):
			close(barrier.release)
			t.Fatal("two real original-library processes did not concurrently reach provider")
		}
	}
	close(barrier.release)
	for count := 0; count < 2; count++ {
		got := <-finished
		if got.err != nil || got.result.Ret != 0 || got.result.Error != 0 || got.result.ResultNull {
			t.Fatal("concurrent stock process failed", got)
		}
		if got.kind == "rules" {
			sudoCheckRules(t, got.result.Rules, expected)
		} else {
			sudoCheckRules(t, got.result.Rules, sudoExpectedRules(source, []string{"defaults"}))
		}
	}
	gate.Store(nil)
	first, second := <-observed, <-observed
	if first.name != "alice" || second.name != "alice" || first.uid != 20001 || second.uid != 20001 ||
		first.command == second.command || first.command+second.command != 387 {
		t.Fatal("concurrent native requests lost identity/command isolation", first, second)
	}
	for _, number := range []uint32{2, 5, 11, 13, 22, 90, 95} {
		body := binary.LittleEndian.AppendUint32(nil, number)
		for _, kind := range []string{"rules", "defaults"} {
			fake.Store(&sudoFakeReply{body: body})
			query(kind, "alice", 20001, "", number, nil)
			fake.Store(&sudoFakeReply{header: number})
			got := run(kind, "alice", 20001, "")
			checkObserved(kind, "alice", 20001)
			wantRet, wantError := number, ^uint32(0)
			if id == "debian13-amd64" || id == "leap16-amd64" || id == "fedora44-amd64" {
				wantRet, wantError = 1, number
				if number == 11 {
					wantRet = 0
				}
			}
			if got.Ret != wantRet || got.Error != wantError || !got.ResultNull {
				t.Fatalf("header errno must be API failure, not body failure: errno=%d got=%+v", number, got)
			}
		}
	}
	fake.Store(&sudoFakeReply{body: []byte{0, 0, 0}})
	got := run("rules", "alice", 20001, "")
	checkObserved("rules", "alice", 20001)
	if got.Ret != 22 || got.Error != ^uint32(0) || !got.ResultNull {
		t.Fatal("original parser accepted truncated body or invented payload errno", got)
	}
	fake.Store(nil)
	t.Logf("qualified original module APIs, native uid_t=4 pointer=%d, source reads=%d, successful frame bytes=%d values=%d, barrier=2",
		noSocket.PointerSize, reads.Load(), 128<<10, sudorules.MaxValues)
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
