//go:build linux

package userdbquery

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"debug/buildinfo"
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
	"syscall"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/internal/querytest"
	"github.com/otuschhoff/adbind/pkg/identityquery"
	"github.com/otuschhoff/adbind/pkg/netutil"
	"github.com/otuschhoff/adbind/pkg/protocol"
)

const (
	userdbClientReceiptPath = "../protocol/testdata/query_profiles/userdb_clients.json"
	userdbNativeService     = "io.adbind.UserDatabase"
	userdbNativeSocket      = "/run/systemd/userdb/" + userdbNativeService
)

type userdbClientBinary struct {
	Path     string `json:"path"`
	SHA256   string `json:"sha256"`
	ELFClass int    `json:"elf_class"`
}

type userdbClientPackage struct {
	File   string `json:"file"`
	SHA256 string `json:"sha256"`
	URL    string `json:"url"`
}

type userdbClientTuple struct {
	ID          string              `json:"id"`
	ImageID     string              `json:"image_id"`
	Version     string              `json:"version"`
	ELFClass    int                 `json:"elf_class"`
	UserDBCTL   userdbClientBinary  `json:"userdbctl"`
	VarlinkCTL  *userdbClientBinary `json:"varlinkctl"`
	LibraryPath string              `json:"ld_library_path"`
	Libraries   []struct {
		Path, SHA256 string
	} `json:"libraries"`
	Packages        []userdbClientPackage `json:"packages"`
	MeasuredVersion string                `json:"measured_version"`
}

type userdbClientInventory struct {
	Schema            int                 `json:"schema"`
	EvidenceDirectory string              `json:"evidence_directory"`
	ResultsDirectory  string              `json:"results_directory"`
	Tuples            []userdbClientTuple `json:"tuples"`
	Unavailable       []struct {
		ID, Reason, Version string
		ImageID             string              `json:"image_id"`
		Package             userdbClientPackage `json:"package"`
		SourcePackage       userdbClientPackage `json:"source_package"`
		BuildProof          struct {
			Path, SHA256   string
			DisabledOption string `json:"disabled_option"`
		} `json:"build_proof"`
	} `json:"unavailable"`
}

type userdbSourceReceipt struct {
	Schema  int `json:"schema"`
	Sources []struct {
		Version, Repository, Commit string
		Profiles                    []string
		Files                       []struct {
			Path, URL, SHA256 string
			GitBlobSHA1       string `json:"git_blob_sha1"`
		}
	}
}

type userdbClientSummary struct {
	Profile                                                   string
	Race, Passed                                              bool
	ELFClass                                                  int
	Version                                                   string
	RootCalls, OrdinaryCalls, UserDBCTLCalls, VarlinkCTLCalls int64
	Borrows, Requests, Responses                              int64
	DurationMS                                                int64
}

func userdbClientReadJSON(t *testing.T, path string, value any) {
	t.Helper()
	data, err := readFixtureFile(t, path)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, value); err != nil {
		t.Fatal(err)
	}
}

func userdbClientHash(t *testing.T, path, expected string, elf int) []byte {
	t.Helper()
	data, err := readFixtureFile(t, path)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(data)
	if hex.EncodeToString(sum[:]) != expected {
		t.Fatalf("original userdb artifact digest mismatch: %s", path)
	}
	if elf != 0 && (len(data) < 5 || string(data[:4]) != "\x7fELF" || int(data[4]) != elf) {
		t.Fatalf("incorrect original userdb client ABI: %s", path)
	}
	return data
}

func TestUserDBOriginalClientReceipts(t *testing.T) {
	var inventory userdbClientInventory
	userdbClientReadJSON(t, userdbClientReceiptPath, &inventory)
	if inventory.Schema != 1 || len(inventory.Tuples) != 6 || len(inventory.Unavailable) != 2 {
		t.Fatal("six native vendor tuples and two explicit unavailable tuples required")
	}
	seen := map[string]bool{}
	validHash := func(value string, length int) bool {
		decoded, err := hex.DecodeString(value)
		return err == nil && len(decoded) == length
	}
	for _, tuple := range inventory.Tuples {
		if seen[tuple.ID] || tuple.Version == "" || tuple.MeasuredVersion == "" || len(tuple.Packages) == 0 ||
			!validHash(strings.TrimPrefix(tuple.ImageID, "sha256:"), 32) {
			t.Fatal("unpinned original userdb client", tuple.ID)
		}
		seen[tuple.ID] = true
		wantELF := 2
		if tuple.ID == "debian12-i386" {
			wantELF = 1
		}
		if tuple.ELFClass != wantELF || tuple.UserDBCTL.ELFClass != wantELF ||
			tuple.UserDBCTL.Path != "/usr/bin/userdbctl" || !validHash(tuple.UserDBCTL.SHA256, 32) {
			t.Fatal("incorrect original userdb binary/ABI", tuple.ID)
		}
		if tuple.VarlinkCTL != nil && (tuple.VarlinkCTL.Path != "/usr/bin/varlinkctl" ||
			tuple.VarlinkCTL.ELFClass != wantELF || !validHash(tuple.VarlinkCTL.SHA256, 32)) {
			t.Fatal("incorrect original varlinkctl binary/ABI", tuple.ID)
		}
		if (tuple.ID == "debian12-amd64" || tuple.ID == "debian12-i386") != (tuple.VarlinkCTL == nil) {
			t.Fatal("Debian252 has userdbctl, not varlinkctl; do not invent missing native tools")
		}
		for _, pkg := range tuple.Packages {
			if filepath.Base(pkg.File) != pkg.File || !strings.HasPrefix(pkg.URL, "https://") || !validHash(pkg.SHA256, 32) {
				t.Fatal("unpinned original userdb package", tuple.ID, pkg.File)
			}
		}
	}
	for _, tuple := range inventory.Unavailable {
		if seen[tuple.ID] || tuple.Reason == "" || tuple.Version == "" ||
			!validHash(tuple.Package.SHA256, 32) || !strings.HasPrefix(tuple.Package.URL, "https://") ||
			!validHash(tuple.SourcePackage.SHA256, 32) || !strings.HasPrefix(tuple.SourcePackage.URL, "https://") ||
			!validHash(tuple.BuildProof.SHA256, 32) || tuple.BuildProof.DisabledOption != "-Duserdb=false" {
			t.Fatal("unavailable vendor tuple must not be silently qualified", tuple.ID)
		}
		seen[tuple.ID] = true
	}
	for _, id := range []string{
		"ubuntu2204-amd64", "ubuntu2404-amd64", "debian12-amd64", "debian13-amd64",
		"debian12-i386", "rocky9-amd64", "leap16-amd64", "fedora44-amd64",
	} {
		if !seen[id] {
			t.Fatal("missing original-client availability decision", id)
		}
	}
	var sources userdbSourceReceipt
	userdbClientReadJSON(t, "../protocol/testdata/query_profiles/userdb_sources.json", &sources)
	if sources.Schema != 1 || len(sources.Sources) != 4 {
		t.Fatal("four immutable upstream systemd release source pins required")
	}
	covered := map[string]bool{}
	for _, source := range sources.Sources {
		if !validHash(source.Commit, 20) || len(source.Profiles) == 0 || len(source.Files) < 8 {
			t.Fatal("incomplete original systemd source pin", source.Version)
		}
		for _, file := range source.Files {
			if !validHash(file.SHA256, 32) || !validHash(file.GitBlobSHA1, 20) ||
				file.URL != "https://raw.githubusercontent.com/"+source.Repository+"/"+source.Commit+"/"+file.Path {
				t.Fatal("unpinned upstream source bytes", file.Path)
			}
		}
		for _, id := range source.Profiles {
			if covered[id] || !seen[id] {
				t.Fatal("incorrect systemd source/profile coverage", id)
			}
			covered[id] = true
			found := false
			for _, tuple := range inventory.Tuples {
				found = found || tuple.ID == id && strings.HasPrefix(tuple.Version, source.Version)
			}
			if !found {
				t.Fatal("source version does not cover actual vendor client", id)
			}
		}
	}
	if len(covered) != 6 {
		t.Fatal("all six obtained vendor tuples require source coverage")
	}
}

func TestStockUserDBClientMatrix(t *testing.T) {
	path := os.Getenv("ADBIND_USERDB_CLIENT_INVENTORY")
	if path == "" {
		t.Skip("requires isolated original systemd userdbctl/varlinkctl vendor fixtures")
	}
	path, err := filepath.Abs(path)
	if err != nil {
		t.Fatal(err)
	}
	var inventory, pinned userdbClientInventory
	userdbClientReadJSON(t, path, &inventory)
	userdbClientReadJSON(t, userdbClientReceiptPath, &pinned)
	if !reflect.DeepEqual(inventory, pinned) || !filepath.IsAbs(inventory.EvidenceDirectory) ||
		!filepath.IsAbs(inventory.ResultsDirectory) {
		t.Fatal("external userdb inventory differs from frozen original-client receipt")
	}
	for _, unavailable := range inventory.Unavailable {
		root := filepath.Join(inventory.EvidenceDirectory, unavailable.ID)
		for _, pkg := range []userdbClientPackage{unavailable.Package, unavailable.SourcePackage} {
			userdbClientHash(t, filepath.Join(root, pkg.File), pkg.SHA256, 0)
		}
		proof := filepath.Join(root, unavailable.BuildProof.Path)
		data := userdbClientHash(t, proof, unavailable.BuildProof.SHA256, 0)
		if !bytes.Contains(data, []byte("-Duserdb=false")) {
			t.Fatal("missing actual vendor userdb-disable proof", unavailable.ID)
		}
	}
	var sources userdbSourceReceipt
	userdbClientReadJSON(t, "../protocol/testdata/query_profiles/userdb_sources.json", &sources)
	gitWork, err := filepath.Abs(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, source := range sources.Sources {
		for _, file := range source.Files {
			sourcePath := filepath.Join(inventory.EvidenceDirectory, "source-"+source.Version, file.Path)
			data := userdbClientHash(t, sourcePath, file.SHA256, 0)
			// Compare Git's object ID only after the independent SHA-256 check.
			git := exec.CommandContext(t.Context(), "git", "hash-object", "--no-filters", "--stdin")
			git.Dir = gitWork
			git.Env = []string{
				"GIT_CEILING_DIRECTORIES=" + filepath.Dir(gitWork),
				"GIT_DEFAULT_HASH=sha1",
				"GIT_CONFIG_NOSYSTEM=1",
				"GIT_CONFIG_GLOBAL=/dev/null",
			}
			git.Stdin = bytes.NewReader(data)
			blob, hashErr := git.Output()
			if hashErr != nil {
				t.Fatalf("read Git blob ID for %s: %v", file.Path, hashErr)
			}
			if string(blob) != file.GitBlobSHA1+"\n" {
				t.Fatal("upstream git-tree/blob receipt mismatch", file.Path)
			}
		}
	}
	race := os.Getenv("ADBIND_USERDB_CLIENT_RACE") == "1"
	results := inventory.ResultsDirectory
	if race {
		results = filepath.Join(results, "race")
	}
	build := filepath.Join(results, "build")
	if mkdirErr := os.MkdirAll(build, 0o700); mkdirErr != nil {
		t.Fatal(mkdirErr)
	}
	outputRoot, openErr := os.OpenRoot(results)
	if openErr != nil {
		t.Fatal(openErr)
	}
	t.Cleanup(func() {
		if closeErr := outputRoot.Close(); closeErr != nil {
			t.Error(closeErr)
		}
	})
	stage, err := os.MkdirTemp(".", ".userdb-candidate-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if removeErr := os.RemoveAll(stage); removeErr != nil {
			t.Error(removeErr)
		}
	})
	candidate, err := filepath.Abs(filepath.Join(stage, "userdb-client.test"))
	if err != nil {
		t.Fatal(err)
	}
	cgo := "0"
	var compile *exec.Cmd
	if race {
		compile = exec.CommandContext(t.Context(), "go", "test", "-c", "-race", "-o", "userdb-client.test", "..")
		cgo = "1"
	} else {
		compile = exec.CommandContext(t.Context(), "go", "test", "-c", "-o", "userdb-client.test", "..")
	}
	compile.Dir = stage
	compile.Env = append(os.Environ(), "GOOS=linux", "GOARCH=amd64", "CGO_ENABLED="+cgo, "GOTMPDIR="+build, "TMPDIR="+build)
	if output, compileErr := compile.CombinedOutput(); compileErr != nil {
		t.Fatalf("compile nested userdb responder: %v\n%s", compileErr, output)
	}
	info, err := buildinfo.ReadFile(candidate)
	if err != nil {
		t.Fatal(err)
	}
	builtRace := false
	for _, setting := range info.Settings {
		if setting.Key == "-race" {
			builtRace = setting.Value == "true"
		}
	}
	if builtRace != race {
		t.Fatal("nested candidate race instrumentation mismatch")
	}
	stageRoot, err := os.OpenRoot(stage)
	if err != nil {
		t.Fatal(err)
	}
	binary, err := stageRoot.ReadFile("userdb-client.test")
	err = errors.Join(err, stageRoot.Close())
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(binary)
	type outcome struct {
		ID, ImageID, LogSHA256, WireSHA256, SummarySHA256 string
		ELFClass, DurationMS                              int
		Passed                                            bool
		Execution                                         userdbClientSummary
	}
	receipt := struct {
		Schema          int
		Race            bool
		CandidateSHA256 string
		Clients         []outcome
	}{Schema: 1, Race: race, CandidateSHA256: hex.EncodeToString(sum[:])}
	for _, tuple := range inventory.Tuples {
		t.Run(tuple.ID, func(t *testing.T) {
			root := filepath.Join(inventory.EvidenceDirectory, tuple.ID)
			userdbClientHash(t, filepath.Join(root, "root", tuple.UserDBCTL.Path), tuple.UserDBCTL.SHA256, tuple.ELFClass)
			if tuple.VarlinkCTL != nil {
				userdbClientHash(t, filepath.Join(root, "root", tuple.VarlinkCTL.Path), tuple.VarlinkCTL.SHA256, tuple.ELFClass)
			}
			for _, pkg := range tuple.Packages {
				userdbClientHash(t, filepath.Join(root, pkg.File), pkg.SHA256, 0)
			}
			for _, library := range tuple.Libraries {
				userdbClientHash(t, filepath.Join(root, "root", library.Path), library.SHA256, 0)
			}
			workName := tuple.ID + "-work"
			work := filepath.Join(results, workName)
			if mkdirErr := outputRoot.MkdirAll(workName, 0o755); mkdirErr != nil {
				t.Fatal(mkdirErr)
			}
			workRoot, workErr := outputRoot.OpenRoot(workName)
			if workErr != nil {
				t.Fatal(workErr)
			}
			t.Cleanup(func() {
				if closeErr := workRoot.Close(); closeErr != nil {
					t.Error(closeErr)
				}
			})
			ctx, cancel := context.WithTimeout(t.Context(), 180*time.Second)
			defer cancel()
			command := exec.CommandContext(ctx, "sudo", "-n", "docker", "run", "--rm", "--network", "none",
				"--read-only", "--tmpfs", "/run:mode=755")
			command.Args = append(command.Args,
				"--env", "ADBIND_USERDB_CLIENT_CONTAINER="+tuple.ID,
				"--env", "LD_LIBRARY_PATH="+tuple.LibraryPath,
				"--env", fmt.Sprintf("ADBIND_USERDB_NESTED_RACE=%t", race))
			for _, bind := range []struct {
				source, target string
				writable       bool
			}{
				{source: candidate, target: "/candidate"},
				{source: path, target: "/userdb-inventory.json"},
				{source: filepath.Join(root, "root"), target: "/original"},
				{source: work, target: "/work", writable: true},
			} {
				if !filepath.IsAbs(bind.source) || strings.ContainsAny(bind.source, ",\"\r\n\x00") {
					t.Fatalf("invalid Docker bind source: %q", bind.source)
				}
				mount := "type=bind,src=" + bind.source + ",dst=" + bind.target
				if !bind.writable {
					mount += ",readonly"
				}
				command.Args = append(command.Args, "--mount", mount)
			}
			command.Args = append(command.Args, "--",
				tuple.ImageID, "/candidate", "-test.run", "^TestStockUserDBClientContainer$", "-test.v", "-test.timeout=160s")
			started := time.Now()
			output, commandErr := command.CombinedOutput()
			duration := time.Since(started)
			t.Logf("native userdb profile=%s ELF=%d nested-race=%t\n%s", tuple.ID, tuple.ELFClass, race, output)
			if writeErr := outputRoot.WriteFile(tuple.ID+".log", output, 0o644); writeErr != nil {
				t.Fatal(writeErr)
			}
			digest := sha256.Sum256(output)
			readArtifact := func(name string) []byte {
				t.Helper()
				data, artifactErr := workRoot.ReadFile(name)
				if artifactErr != nil {
					t.Fatal(artifactErr)
				}
				return data
			}
			summaryData := readArtifact("summary.json")
			var summary userdbClientSummary
			if decodeErr := json.Unmarshal(summaryData, &summary); decodeErr != nil {
				t.Fatal(decodeErr)
			}
			wireHash, summaryHash := sha256.Sum256(readArtifact("wire.json")), sha256.Sum256(summaryData)
			receipt.Clients = append(receipt.Clients, outcome{
				ID: tuple.ID, ImageID: tuple.ImageID, LogSHA256: hex.EncodeToString(digest[:]),
				WireSHA256: hex.EncodeToString(wireHash[:]), SummarySHA256: hex.EncodeToString(summaryHash[:]),
				ELFClass: tuple.ELFClass, DurationMS: int(duration.Milliseconds()),
				Passed: commandErr == nil && summary.Passed, Execution: summary,
			})
			if commandErr != nil {
				t.Errorf("original userdb clients failed: %v", commandErr)
			}
		})
	}
	data, err := json.MarshalIndent(receipt, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if writeErr := outputRoot.WriteFile("receipt.json", append(data, '\n'), 0o644); writeErr != nil {
		t.Fatal(writeErr)
	}
}

type userdbClientTrace struct {
	mu    sync.Mutex
	Conns []*userdbClientTraceConn
}

type userdbClientTraceConn struct {
	net.Conn
	trace                   *userdbClientTrace
	ReadBytes, WrittenBytes []byte
}

func (c *userdbClientTraceConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.trace.mu.Lock()
	c.ReadBytes = append(c.ReadBytes, p[:n]...)
	c.trace.mu.Unlock()
	return n, err
}

func (c *userdbClientTraceConn) Write(p []byte) (int, error) {
	c.trace.mu.Lock()
	defer c.trace.mu.Unlock()
	n, err := c.Conn.Write(p)
	c.WrittenBytes = append(c.WrittenBytes, p[:n]...)
	return n, err
}

func (trace *userdbClientTrace) frames() ([]map[string]any, []map[string]any) {
	var requests, responses []map[string]any
	trace.mu.Lock()
	defer trace.mu.Unlock()
	for _, conn := range trace.Conns {
		for i, data := range [][]byte{conn.ReadBytes, conn.WrittenBytes} {
			for _, frame := range bytes.Split(data, []byte{0}) {
				var object map[string]any
				if len(frame) == 0 || json.Unmarshal(frame, &object) != nil {
					continue
				}
				if i == 0 {
					requests = append(requests, object)
				} else {
					responses = append(responses, object)
				}
			}
		}
	}
	return requests, responses
}

func userdbClientDecode(t *testing.T, data []byte) []map[string]any {
	t.Helper()
	var records []map[string]any
	// varlinkctl --more prints RFC 7464 JSON text sequences.
	decoder := json.NewDecoder(bytes.NewReader(bytes.ReplaceAll(data, []byte{0x1e}, nil)))
	for {
		var record map[string]any
		err := decoder.Decode(&record)
		if errors.Is(err, io.EOF) {
			return records
		}
		if err != nil {
			t.Fatalf("native client returned invalid JSON: %v: %s", err, data)
		}
		records = append(records, record)
	}
}

type userdbClientNullCase struct {
	method, parameter string
	parameters        map[string]any
	count             int
	more              bool
}

func userdbClientNullCases(profile string) []userdbClientNullCase {
	numericCount := 0
	if profile == "fedora44-amd64" {
		numericCount = 1
	}
	return []userdbClientNullCase{
		{"GetUserRecord", "uid", map[string]any{"uid": nil, "userName": "alice@example.test"}, numericCount, false},
		{"GetGroupRecord", "gid", map[string]any{"gid": nil, "groupName": "primary@example.test"}, numericCount, false},
		{"GetUserRecord", "uid", map[string]any{"uid": nil}, 2 * numericCount, true},
		{"GetGroupRecord", "gid", map[string]any{"gid": nil}, 2 * numericCount, true},
		{"GetUserRecord", "userName", map[string]any{"uid": 20001, "userName": nil}, 0, false},
		{"GetGroupRecord", "groupName", map[string]any{"gid": 21001, "groupName": nil}, 0, false},
		{"GetMemberships", "userName", map[string]any{"userName": nil, "groupName": "primary@example.test"}, 0, true},
		{"GetMemberships", "groupName", map[string]any{"userName": "alice@example.test", "groupName": nil}, 0, true},
	}
}

func userdbStockInvocation(ctx context.Context, binary string, args []string) (*exec.Cmd, error) {
	var cmd *exec.Cmd
	switch binary {
	case "/usr/bin/userdbctl":
		if len(args) < 8 || len(args) > 9 {
			return nil, errors.New("invalid userdbctl fixture argument count")
		}
		switch args[2] {
		case "--output=json", "--output=classic":
		default:
			return nil, fmt.Errorf("unexpected userdbctl output mode %q", args[2])
		}
		prefix := []string{
			"--no-pager", "--no-legend", args[2], "-N", "--with-dropin=no",
			"--multiplexer=no", "--service=" + userdbNativeService,
		}
		if !slices.Equal(args[:len(prefix)], prefix) {
			return nil, errors.New("invalid userdbctl fixture options")
		}
		switch args[len(prefix)] {
		case "user", "group", "groups-of-user", "users-in-group":
		default:
			return nil, fmt.Errorf("unexpected userdbctl fixture verb %q", args[len(prefix)])
		}
		cmd = exec.CommandContext(ctx, "/original/usr/bin/userdbctl")
		cmd.Args = append(cmd.Args, prefix...)
		cmd.Args = append(cmd.Args, "--")
		cmd.Args = append(cmd.Args, args[len(prefix):]...)
	case "/usr/bin/varlinkctl":
		if len(args) == 0 || args[0] != "--no-pager" {
			return nil, errors.New("invalid varlinkctl fixture options")
		}
		cmd = exec.CommandContext(ctx, "/original/usr/bin/varlinkctl", "--no-pager")
		operands := args[1:]
		if len(operands) > 0 && operands[0] == "--json=short" {
			cmd.Args = append(cmd.Args, "--json=short")
			operands = operands[1:]
		}
		if len(operands) > 0 && (operands[0] == "--more" || operands[0] == "--oneway") {
			cmd.Args = append(cmd.Args, operands[0])
			operands = operands[1:]
			if len(operands) == 0 || operands[0] != "call" {
				return nil, errors.New("Varlink message mode requires call")
			}
		}
		if !userdbStockVarlinkOperands(operands) {
			return nil, errors.New("invalid varlinkctl fixture operands")
		}
		cmd.Args = append(cmd.Args, "--")
		cmd.Args = append(cmd.Args, operands...)
	default:
		return nil, fmt.Errorf("unexpected stock client executable %q", binary)
	}
	return cmd, nil
}

func userdbStockVarlinkOperands(args []string) bool {
	if len(args) < 2 {
		return false
	}
	switch args[0] {
	case "info", "list-interfaces":
		return len(args) == 2 && args[1] == userdbNativeSocket
	case "introspect":
		return len(args) == 3 && args[1] == userdbNativeSocket &&
			(args[2] == "org.varlink.service" || args[2] == "io.systemd.UserDatabase")
	case "validate-idl":
		return len(args) == 2 &&
			(args[1] == "/work/org.varlink.service.varlink" || args[1] == "/work/io.systemd.UserDatabase.varlink")
	case "call":
		if len(args) != 4 || args[1] != userdbNativeSocket || !json.Valid([]byte(args[3])) {
			return false
		}
		switch args[2] {
		case "org.varlink.service.GetInterfaceDescription",
			"io.systemd.UserDatabase.GetUserRecord", "io.systemd.UserDatabase.GetGroupRecord",
			"io.systemd.UserDatabase.GetMemberships", "io.systemd.UserDatabase.UnknownMethod":
			return true
		}
	}
	return false
}

func TestStockUserDBInvocation(t *testing.T) {
	t.Parallel()
	const userdb = "/usr/bin/userdbctl"
	const varlink = "/usr/bin/varlinkctl"
	for _, test := range []struct {
		name, tool string
		args, tail []string
	}{
		{
			name: "user lookup", tool: userdb,
			args: []string{
				"--no-pager", "--no-legend", "--output=json", "-N", "--with-dropin=no",
				"--multiplexer=no", "--service=" + userdbNativeService, "user", "alice@example.test",
			},
			tail: []string{"--", "user", "alice@example.test"},
		},
		{
			name: "stream", tool: varlink,
			args: []string{
				"--no-pager", "--json=short", "--more", "call", userdbNativeSocket,
				"io.systemd.UserDatabase.GetUserRecord", "{}",
			},
			tail: []string{"--more", "--", "call", userdbNativeSocket, "io.systemd.UserDatabase.GetUserRecord", "{}"},
		},
		{name: "unknown tool", tool: "/usr/bin/other"},
		{name: "host socket", tool: varlink, args: []string{"--no-pager", "info", "/run/host.sock"}},
		{name: "unexpected option", tool: varlink, args: []string{"--no-pager", "--help"}},
		{name: "arbitrary IDL file", tool: varlink, args: []string{"--no-pager", "validate-idl", "/etc/passwd"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			cmd, err := userdbStockInvocation(t.Context(), test.tool, test.args)
			if test.tail == nil {
				if err == nil {
					t.Fatal("accepted out-of-scope fixture invocation")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if cmd.Path != "/original"+test.tool || !slices.Equal(cmd.Args[len(cmd.Args)-len(test.tail):], test.tail) {
				t.Fatal(cmd.Args)
			}
		})
	}
}

func TestStockUserDBClientContainer(t *testing.T) {
	id := os.Getenv("ADBIND_USERDB_CLIENT_CONTAINER")
	if id == "" {
		t.Skip("runs only inside disposable isolated original-client containers")
	}
	started := time.Now()
	if _, err := os.Stat("/.dockerenv"); err != nil {
		t.Fatal("refusing native socket fixture outside a disposable Docker container")
	}
	workRoot, workErr := os.OpenRoot("/work")
	if workErr != nil {
		t.Fatal(workErr)
	}
	t.Cleanup(func() {
		if closeErr := workRoot.Close(); closeErr != nil {
			t.Error(closeErr)
		}
	})
	var inventory userdbClientInventory
	userdbClientReadJSON(t, "/userdb-inventory.json", &inventory)
	var tuple userdbClientTuple
	for _, candidate := range inventory.Tuples {
		if candidate.ID == id {
			tuple = candidate
		}
	}
	if tuple.ID == "" {
		t.Fatal("unrecognized vendor tuple")
	}
	info, ok := buildinfo.ReadFile("/candidate")
	if ok != nil {
		t.Fatal(ok)
	}
	actualRace := false
	for _, setting := range info.Settings {
		if setting.Key == "-race" {
			actualRace = setting.Value == "true"
		}
	}
	if fmt.Sprint(actualRace) != os.Getenv("ADBIND_USERDB_NESTED_RACE") {
		t.Fatal("container candidate race mismatch")
	}
	service, backend := querytest.New(t)
	defer service.Retire()
	empty, emptyBackend := querytest.New(t)
	emptyBackend.Users, emptyBackend.Groups = nil, nil
	defer empty.Retire()
	other := *backend
	collision, err := identityquery.New([]identityquery.Scope{
		{DNSName: "example.test", Primary: true, Open: func(ctx context.Context) (identityquery.Backend, func() error) {
			view := *backend
			view.Context = ctx
			return &view, func() error { return ctx.Err() }
		}},
		{DNSName: "other.test", Open: func(ctx context.Context) (identityquery.Backend, func() error) {
			view := other
			view.Context = ctx
			return &view, func() error { return ctx.Err() }
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer collision.Retire()
	var mode atomic.Int32
	const (
		normal int32 = iota
		outage
		lateFailure
		emptyRecords
		collisions
		noEnumeration
	)
	const pathModeBase int32 = 100
	pathCases := []struct {
		name, home, shell, gecos string
		valid                    bool
	}{
		{"empty-home", "", "/bin/sh", "Alice Example", false},
		{"empty-shell", "/home/alice", "", "Alice Example", false},
		{"relative-home", "home/alice", "/bin/sh", "Alice Example", false},
		{"home-double-slash", "/home//alice", "/bin/sh", "Alice Example", false},
		{"home-dotdot", "/home/bob/../alice", "/bin/sh", "Alice Example", false},
		{"shell-double-slash", "/home/alice", "/bin//sh", "Alice Example", false},
		{"shell-dotdot", "/home/alice", "/bin/x/../sh", "Alice Example", false},
		{"colon-realName", "/home/alice", "/bin/sh", "Alice:Example", false},
		{"late-colon-realName", "/home/bob", "/bin/sh", "Bob:Example", false},
		{"comma-realName", "/home/alice", "/bin/sh", "Alice,Example", true},
		{"empty-realName", "/home/alice", "/bin/sh", "", true},
		{"shell-filename", "/home/alice", "bash", "Alice Example", true},
		{"relative-shell", "/home/alice", "bin/sh", "Alice Example", true},
		{"trailing-slashes", "/home/alice/", "/bin/sh/", "Alice Example", true},
		{"root-home", "/", "/bin/sh", "Alice Example", true},
	}
	pathServices := make(map[int32]*identityquery.Service)
	for i, variant := range pathCases {
		pathService, pathBackend := querytest.New(t)
		userIndex := 0
		if variant.name == "late-colon-realName" {
			userIndex = 1
		}
		user := *pathBackend.Users[userIndex]
		user.HomeDirectory, user.Shell, user.Gecos = variant.home, variant.shell, variant.gecos
		pathBackend.Users[userIndex] = &user
		pathServices[pathModeBase+int32(i)] = pathService
		defer pathService.Retire()
	}
	var borrows atomic.Int64
	var rootCalls, ordinaryCalls, userdbCalls, varlinkCalls atomic.Int64
	borrow := func(ctx context.Context, read func(context.Context, *identityquery.Service) error) error {
		borrows.Add(1)
		state := mode.Load()
		if state == outage {
			return errors.New("native-client fixture backend unavailable")
		}
		selected := service
		if state == emptyRecords {
			selected = empty
		} else if state == collisions {
			selected = collision
		} else if alternate := pathServices[state]; alternate != nil {
			selected = alternate
		}
		readErr := read(ctx, selected)
		if state == lateFailure {
			return errors.New("native-client fixture lost final checkpoint")
		}
		return readErr
	}
	responder, err := NewWithOptions(id, borrow, netutil.Limits{RequestTimeout: time.Second}, Options{Service: userdbNativeService, Enumeration: true})
	if err != nil {
		t.Fatal(err)
	}
	bounded, err := NewWithOptions(id, borrow, netutil.Limits{RequestTimeout: time.Second}, Options{Service: userdbNativeService})
	if err != nil {
		t.Fatal(err)
	}
	if responder.ConnectionReservation() <= 0 {
		t.Fatal("missing owned-provider connection reservation")
	}
	runtimeRoot, openErr := os.OpenRoot("/run")
	if openErr != nil {
		t.Fatal(openErr)
	}
	t.Cleanup(func() {
		if closeErr := runtimeRoot.Close(); closeErr != nil {
			t.Error(closeErr)
		}
	})
	if mkdirErr := runtimeRoot.MkdirAll("systemd/userdb", 0o755); mkdirErr != nil {
		t.Fatal(mkdirErr)
	}
	listener, err := net.Listen("unix", userdbNativeSocket)
	if err != nil {
		t.Fatal(err)
	}
	if chmodErr := runtimeRoot.Chmod(filepath.Join("systemd/userdb", userdbNativeService), 0o666); chmodErr != nil {
		t.Fatal(chmodErr)
	}
	ctx, cancel := context.WithCancel(t.Context())
	trace := &userdbClientTrace{}
	var handlers sync.WaitGroup
	accepted := make(chan struct{})
	go func() {
		defer close(accepted)
		for {
			conn, acceptErr := listener.Accept()
			if acceptErr != nil {
				return
			}
			recorded := &userdbClientTraceConn{Conn: conn, trace: trace}
			trace.mu.Lock()
			trace.Conns = append(trace.Conns, recorded)
			trace.mu.Unlock()
			handlers.Add(1)
			go func() {
				defer handlers.Done()
				defer func() {
					if closeErr := recorded.Close(); closeErr != nil && !errors.Is(closeErr, net.ErrClosed) {
						t.Errorf("close userdb fixture connection: %v", closeErr)
					}
				}()
				if mode.Load() == noEnumeration {
					_ = bounded.Serve(ctx, recorded)
				} else {
					_ = responder.Serve(ctx, recorded)
				}
			}()
		}
	}()
	var stopOnce sync.Once
	stop := func() {
		stopOnce.Do(func() {
			cancel()
			_ = listener.Close()
			<-accepted
			handlers.Wait()
		})
	}
	defer func() {
		stop()
		trace.mu.Lock()
		defer trace.mu.Unlock()
		artifact := make([]map[string]any, 0, len(trace.Conns))
		for i, conn := range trace.Conns {
			artifact = append(artifact, map[string]any{"connection": i, "requests": string(conn.ReadBytes), "responses": string(conn.WrittenBytes)})
		}
		data, marshalErr := json.MarshalIndent(artifact, "", "  ")
		if marshalErr != nil {
			t.Error(marshalErr)
		} else if writeErr := workRoot.WriteFile("wire.json", append(data, '\n'), 0o644); writeErr != nil {
			t.Error(writeErr)
		}
	}()
	run := func(t *testing.T, ordinary bool, binary string, args ...string) ([]byte, []byte, error) {
		t.Helper()
		if ordinary {
			ordinaryCalls.Add(1)
		} else {
			rootCalls.Add(1)
		}
		child, stop := context.WithTimeout(t.Context(), 8*time.Second)
		defer stop()
		cmd, invocationErr := userdbStockInvocation(child, binary, args)
		if invocationErr != nil {
			t.Fatal(invocationErr)
		}
		switch binary {
		case "/usr/bin/userdbctl":
			userdbCalls.Add(1)
		case "/usr/bin/varlinkctl":
			varlinkCalls.Add(1)
		}
		cmd.Env = append(os.Environ(), "SYSTEMD_ONLY_USERDB="+userdbNativeService, "SYSTEMD_BYPASS_USERDB=io.systemd.Multiplexer:io.systemd.NameServiceSwitch:io.systemd.DropIn",
			"SYSTEMD_COLORS=0", "SYSTEMD_LOG_LEVEL=debug", "SYSTEMD_PAGER=cat", "LC_ALL=C")
		if ordinary {
			cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 65534, Gid: 65534, Groups: []uint32{}}}
		}
		var stdout, stderr bytes.Buffer
		cmd.Stdout, cmd.Stderr = &stdout, &stderr
		runErr := cmd.Run()
		t.Logf("original client ordinary=%t %s %q exit=%v stdout=%s stderr=%s", ordinary, binary, args, runErr, stdout.Bytes(), stderr.Bytes())
		return stdout.Bytes(), stderr.Bytes(), runErr
	}
	userdb := func(t *testing.T, ordinary bool, args ...string) ([]map[string]any, error) {
		t.Helper()
		base := []string{"--no-pager", "--no-legend", "--output=json", "-N", "--with-dropin=no", "--multiplexer=no", "--service=" + userdbNativeService}
		out, _, runErr := run(t, ordinary, tuple.UserDBCTL.Path, append(base, args...)...)
		if len(bytes.TrimSpace(out)) == 0 {
			return nil, runErr
		}
		return userdbClientDecode(t, out), runErr
	}
	for _, ordinary := range []bool{false, true} {
		t.Run(fmt.Sprintf("ordinary-%t", ordinary), func(t *testing.T) {
			for _, query := range []struct {
				kind, selector, field, name string
				id                          float64
			}{
				{"user", "alice@example.test", "userName", "alice@example.test", 20001},
				{"user", "20001", "userName", "alice@example.test", 20001},
				{"group", "primary@example.test", "groupName", "primary@example.test", 21001},
				{"group", "21002", "groupName", "extra@example.test", 21002},
			} {
				records, queryErr := userdb(t, ordinary, query.kind, query.selector)
				if queryErr != nil || len(records) != 1 || records[0][query.field] != query.name ||
					records[0]["service"] != userdbNativeService || records[0]["realm"] != nil ||
					records[0]["privileged"] != nil || records[0]["secret"] != nil {
					t.Fatalf("canonical public-only native lookup mismatch: %v %v", records, queryErr)
				}
				idField := "uid"
				if query.kind == "group" {
					idField = "gid"
				}
				if records[0][idField] != query.id {
					t.Fatal("explicit numeric ID mapping changed", records)
				}
			}
			for _, kind := range []string{"user", "group"} {
				records, queryErr := userdb(t, ordinary, kind)
				if queryErr != nil || len(records) != 2 {
					t.Fatalf("native enumeration stream mismatch: %s %v %v", kind, records, queryErr)
				}
			}
			for _, query := range []struct {
				command, selector string
				edges             []string
			}{
				{"groups-of-user", "alice@example.test", []string{"alice@example.test/extra@example.test", "alice@example.test/primary@example.test"}},
				{"groups-of-user", "bob@example.test", []string{"bob@example.test/extra@example.test"}},
				{"users-in-group", "extra@example.test", []string{"alice@example.test/extra@example.test", "bob@example.test/extra@example.test"}},
				{"users-in-group", "primary@example.test", []string{"alice@example.test/primary@example.test"}},
				{"groups-of-user", "", []string{"alice@example.test/extra@example.test", "alice@example.test/primary@example.test", "bob@example.test/extra@example.test"}},
			} {
				args := []string{query.command}
				if query.selector != "" {
					args = append(args, query.selector)
				}
				records, queryErr := userdb(t, ordinary, args...)
				var edges []string
				for _, record := range records {
					edges = append(edges, fmt.Sprint(record["user"])+"/"+fmt.Sprint(record["group"]))
				}
				slices.Sort(edges)
				if queryErr != nil || !reflect.DeepEqual(edges, query.edges) {
					t.Fatalf("native authoritative memberships mismatch: %v want %v: %v", edges, query.edges, queryErr)
				}
			}
			for _, selector := range []string{"alice", "missing@example.test", "root", "nobody"} {
				records, queryErr := userdb(t, ordinary, "user", selector)
				if queryErr == nil || len(records) != 0 {
					t.Fatalf("NSS/synthesized/bare-name fallback must not claim owned namespace: %q %v %v", selector, records, queryErr)
				}
			}
		})
	}
	t.Run("native-filter-fallback", func(t *testing.T) {
		if !strings.HasPrefix(tuple.Version, "259.") {
			t.Skip("secondary Varlink filters added after this original client version")
		}
		beforeRequests, beforeResponses := trace.frames()
		records, filterErr := userdb(t, false, "--uid-min=20002", "--uid-max=20002", "user")
		if filterErr != nil || len(records) != 1 || records[0]["userName"] != "bob@example.test" {
			t.Fatalf("original client's unsupported-filter retry/local filter mismatch: %v %v", records, filterErr)
		}
		requests, responses := trace.frames()
		seenFilter, seenRetry, invalidParameter := false, false, false
		for _, request := range requests[len(beforeRequests):] {
			p, _ := request["parameters"].(map[string]any)
			if p["uidMin"] != nil || p["uidMax"] != nil {
				seenFilter = true
			} else {
				seenRetry = true
			}
		}
		for _, response := range responses[len(beforeResponses):] {
			invalidParameter = invalidParameter || response["error"] == "org.varlink.service.InvalidParameter"
		}
		if !seenFilter || !seenRetry || !invalidParameter {
			t.Fatal("native local filtering alone is not proof of Varlink unsupported-filter retry")
		}
	})
	t.Run("native-provider-failures", func(t *testing.T) {
		defer mode.Store(normal)
		for _, phase := range []int32{outage, lateFailure, collisions} {
			mode.Store(phase)
			records, queryErr := userdb(t, false, "user", "20001")
			if queryErr == nil || len(records) != 0 {
				t.Fatalf("unavailable/late-failure/ambiguous native lookup leaked records phase=%d: %v %v", phase, records, queryErr)
			}
		}
		mode.Store(emptyRecords)
		records, emptyErr := userdb(t, false, "user")
		if emptyErr != nil || len(records) != 0 {
			t.Fatalf("empty owned provider enumeration mismatch: %v %v", records, emptyErr)
		}
		mode.Store(noEnumeration)
		records, enumerationErr := userdb(t, false, "user")
		if enumerationErr == nil || len(records) != 0 {
			t.Fatalf("unsupported native enumeration must not become empty success: %v %v", records, enumerationErr)
		}
		records, membershipErr := userdb(t, false, "groups-of-user", "alice@example.test")
		if membershipErr != nil || len(records) != 2 {
			t.Fatalf("point memberships must not require global enumeration: %v %v", records, membershipErr)
		}
		mode.Store(normal)
	})
	t.Run("native-public-field-fidelity", func(t *testing.T) {
		defer mode.Store(normal)
		for _, ordinary := range []bool{false, true} {
			for i, variant := range pathCases {
				mode.Store(pathModeBase + int32(i))
				name := "alice@example.test"
				if variant.name == "late-colon-realName" {
					name = "bob@example.test"
				}
				records, queryErr := userdb(t, ordinary, "user", name)
				if variant.valid {
					if queryErr != nil || len(records) != 1 ||
						records[0]["homeDirectory"] != variant.home || records[0]["shell"] != variant.shell ||
						records[0]["realName"] != variant.gecos {
						t.Fatalf("native field fidelity %s ordinary=%t: %v %v", variant.name, ordinary, records, queryErr)
					}
				} else if queryErr == nil || len(records) != 0 {
					t.Fatalf("unrepresentable %s emitted positive record ordinary=%t: %v %v", variant.name, ordinary, records, queryErr)
				}
				base := []string{"--no-pager", "--no-legend", "--output=classic", "-N", "--with-dropin=no", "--multiplexer=no", "--service=" + userdbNativeService}
				out, stderr, runErr := run(t, ordinary, tuple.UserDBCTL.Path, append(base, "user", name)...)
				if variant.valid {
					want := fmt.Sprintf("alice@example.test:x:20001:21001:%s:%s:%s\n", variant.gecos, variant.home, variant.shell)
					if runErr != nil || string(out) != want {
						t.Fatalf("native effective passwd fidelity %s ordinary=%t: got=%q want=%q err=%v", variant.name, ordinary, out, want, runErr)
					}
				} else if runErr == nil || len(out) != 0 || !bytes.Contains(stderr, []byte("io.systemd.UserDatabase.ServiceNotAvailable")) {
					t.Fatalf("unrepresentable %s did not fail closed before native defaulting: out=%q stderr=%s err=%v", variant.name, out, stderr, runErr)
				}
				if !variant.valid && (!ordinary || variant.name == "colon-realName" || variant.name == "late-colon-realName") {
					_, before := trace.frames()
					records, queryErr := userdb(t, ordinary, "user")
					if queryErr == nil || len(records) != 0 {
						t.Fatalf("unrepresentable %s leaked partial enumeration: %v %v", variant.name, records, queryErr)
					}
					_, after := trace.frames()
					if len(after) != len(before)+1 || after[len(after)-1]["error"] != "io.systemd.UserDatabase.ServiceNotAvailable" ||
						after[len(after)-1]["continues"] != nil {
						t.Fatalf("unrepresentable %s enumeration emitted positive/partial wire data: %v", variant.name, after[len(before):])
					}
				}
			}
		}
	})
	discoveryRequests, _ := trace.frames()
	for _, request := range discoveryRequests {
		p, _ := request["parameters"].(map[string]any)
		if p["service"] != userdbNativeService {
			t.Fatal("original userdbctl discovery unexpectedly changed provider service", request)
		}
	}
	if tuple.VarlinkCTL == nil {
		t.Log("original varlinkctl absent on this vendor/version; remaining direct-Varlink checks are supplemental Go consumer evidence, NOT native-varlinkctl qualification")
	}
	varlink := func(t *testing.T, ordinary bool, method string, parameters map[string]any, flags ...string) ([]map[string]any, []byte, error) {
		t.Helper()
		if tuple.VarlinkCTL == nil {
			t.Skip("vendor has no original varlinkctl")
		}
		body, marshalErr := json.Marshal(parameters)
		if marshalErr != nil {
			t.Fatal(marshalErr)
		}
		args := append([]string{"--no-pager", "--json=short"}, flags...)
		args = append(args, "call", userdbNativeSocket, method, string(body))
		out, stderr, runErr := run(t, ordinary, tuple.VarlinkCTL.Path, args...)
		if len(bytes.TrimSpace(out)) == 0 {
			return nil, stderr, runErr
		}
		records := userdbClientDecode(t, out)
		if runErr != nil {
			// varlinkctl prints error parameters (often {}) on stdout too.
			for _, record := range records {
				if record["record"] != nil || record["userName"] != nil || record["groupName"] != nil {
					t.Fatal("failed original Varlink call leaked a successful record", records)
				}
			}
			return nil, stderr, runErr
		}
		return records, stderr, nil
	}
	t.Run("native-varlink-public-introspection", func(t *testing.T) {
		if tuple.VarlinkCTL == nil {
			t.Skip("original varlinkctl absent; core calls covered by labeled supplemental consumer")
		}
		before := borrows.Load()
		for _, ordinary := range []bool{false, true} {
			out, _, runErr := run(t, ordinary, tuple.VarlinkCTL.Path, "--no-pager", "--json=short", "info", userdbNativeSocket)
			info := userdbClientDecode(t, out)
			if runErr != nil || len(info) != 1 ||
				!reflect.DeepEqual(info[0]["interfaces"], []any{"io.systemd.UserDatabase", "org.varlink.service"}) {
				t.Fatalf("native core GetInfo mismatch: %v %v", info, runErr)
			}
			for _, field := range []string{"vendor", "product", "version", "url"} {
				if _, ok := info[0][field].(string); !ok {
					t.Fatal("core metadata must have bounded public string fields", info)
				}
			}
			out, _, err = run(t, ordinary, tuple.VarlinkCTL.Path, "--no-pager", "list-interfaces", userdbNativeSocket)
			interfaces := strings.Fields(string(out))
			slices.Sort(interfaces)
			if err != nil || !reflect.DeepEqual(interfaces, []string{"io.systemd.UserDatabase", "org.varlink.service"}) {
				t.Fatalf("native interface discovery mismatch: %v %v", interfaces, err)
			}
			for _, name := range []string{"org.varlink.service", "io.systemd.UserDatabase"} {
				out, _, introspectErr := run(t, ordinary, tuple.VarlinkCTL.Path, "--no-pager", "introspect", userdbNativeSocket, name)
				if introspectErr != nil || !bytes.Contains(out, []byte("interface "+name)) {
					t.Fatalf("native IDL introspection mismatch: %s %q %v", name, out, introspectErr)
				}
				methods := []string{"GetInfo", "GetInterfaceDescription"}
				if name == "io.systemd.UserDatabase" {
					methods = []string{"GetUserRecord", "GetGroupRecord", "GetMemberships"}
				}
				for _, method := range methods {
					if !bytes.Contains(out, []byte("method "+method+"(")) {
						t.Fatal("maintained public method missing from native IDL", name, method)
					}
				}
				filename := name + ".varlink"
				if writeErr := workRoot.WriteFile(filename, out, 0o644); writeErr != nil {
					t.Fatal(writeErr)
				}
				file := filepath.Join("/work", filename)
				if output, stderr, validateErr := run(t, ordinary, tuple.VarlinkCTL.Path, "--no-pager", "validate-idl", file); validateErr != nil {
					t.Fatalf("original IDL parser rejected public contract: %s %s %v", output, stderr, validateErr)
				}
			}
			for _, query := range []struct {
				method, errorID string
				parameters      map[string]any
			}{
				{"org.varlink.service.GetInterfaceDescription", "InterfaceNotFound", map[string]any{"interface": "no.such.Interface"}},
				{"org.varlink.service.GetInterfaceDescription", "InvalidParameter", map[string]any{}},
				{"org.varlink.service.UnknownMethod", "MethodNotFound", map[string]any{}},
			} {
				records, stderr, callErr := varlink(t, ordinary, query.method, query.parameters)
				if callErr == nil || len(records) != 0 || !bytes.Contains(stderr, []byte("org.varlink.service."+query.errorID)) {
					t.Fatalf("native core exact error mismatch: %v %s %v", records, stderr, callErr)
				}
			}
		}
		if borrows.Load() != before {
			t.Fatal("public core introspection must not borrow identity backend")
		}
	})
	t.Run("native-varlink-profile-null-selectors", func(t *testing.T) {
		if tuple.VarlinkCTL == nil {
			t.Skip("original varlinkctl absent; nullable wire checks explicitly supplemental")
		}
		for _, ordinary := range []bool{false, true} {
			for _, query := range userdbClientNullCases(id) {
				query.parameters["service"] = userdbNativeService
				var flags []string
				if query.more {
					flags = append(flags, "--more")
				}
				_, before := trace.frames()
				records, stderr, callErr := varlink(t, ordinary, "io.systemd.UserDatabase."+query.method, query.parameters, flags...)
				_, after := trace.frames()
				if query.count > 0 {
					if callErr != nil || len(records) != query.count || len(after)-len(before) != query.count {
						t.Fatalf("native numeric null must mean omitted only on Fedora259: %v %v %s %v", query, records, stderr, callErr)
					}
					continue
				}
				legacyExit := query.more && strings.HasPrefix(tuple.Version, "255.")
				if (callErr == nil) != legacyExit || len(after)-len(before) != 1 {
					t.Fatalf("native invalid null did not fail once: %v %v %s %v", query, records, stderr, err)
				}
				reply := after[len(after)-1]
				parameters, _ := reply["parameters"].(map[string]any)
				if reply["error"] != "org.varlink.service.InvalidParameter" ||
					parameters["parameter"] != query.parameter || reply["continues"] != nil {
					t.Fatalf("native null selector exact error mismatch: %v %v", query, reply)
				}
			}
		}
	})
	t.Run("native-varlink-selectors-errors-streams", func(t *testing.T) {
		defer mode.Store(normal)
		for _, ordinary := range []bool{false, true} {
			for _, query := range []struct {
				method string
				p      map[string]any
				count  int
			}{
				{"GetUserRecord", map[string]any{"userName": "alice@example.test", "uid": 20001}, 1},
				{"GetGroupRecord", map[string]any{"groupName": "extra@example.test", "gid": 21002}, 1},
				{"GetUserRecord", map[string]any{}, 2},
				{"GetGroupRecord", map[string]any{}, 2},
				{"GetMemberships", map[string]any{"userName": "alice@example.test"}, 2},
				{"GetMemberships", map[string]any{"groupName": "extra@example.test"}, 2},
				{"GetMemberships", map[string]any{"userName": "alice@example.test", "groupName": "primary@example.test"}, 1},
				{"GetMemberships", map[string]any{}, 3},
			} {
				query.p["service"] = userdbNativeService
				var flags []string
				if query.count > 1 {
					flags = append(flags, "--more")
				}
				records, _, callErr := varlink(t, ordinary, "io.systemd.UserDatabase."+query.method, query.p, flags...)
				if callErr != nil || len(records) != query.count {
					t.Fatalf("original varlinkctl stream mismatch %s %v: %v %v", query.method, query.p, records, callErr)
				}
				for _, record := range records {
					if query.method != "GetMemberships" && (record["incomplete"] != false || record["record"] == nil) {
						t.Fatal("public-only record wrapper incomplete must be false", record)
					}
				}
			}
			for _, query := range []struct {
				method, errorID string
				p               map[string]any
			}{
				{"GetUserRecord", "NoRecordFound", map[string]any{"userName": "missing@example.test"}},
				{"GetUserRecord", "NoRecordFound", map[string]any{"userName": "alice"}},
				{"GetUserRecord", "ConflictingRecordFound", map[string]any{"userName": "alice@example.test", "uid": 20002}},
				{"GetGroupRecord", "ConflictingRecordFound", map[string]any{"groupName": "extra@example.test", "gid": 21001}},
				{"GetMemberships", "NoRecordFound", map[string]any{"userName": "bob@example.test", "groupName": "primary@example.test"}},
				{"GetUserRecord", "BadService", map[string]any{"userName": "alice@example.test", "service": "io.systemd.Multiplexer"}},
				{"GetUserRecord", "BadService", map[string]any{"userName": "alice@example.test", "service": ""}},
				{"GetUserRecord", "org.varlink.service.InvalidParameter", map[string]any{"uid": -1}},
				{"GetUserRecord", "org.varlink.service.InvalidParameter", map[string]any{"uid": uint64(1) << 32}},
				{"GetUserRecord", "org.varlink.service.InvalidParameter", map[string]any{"uid": "20001"}},
				{"GetUserRecord", "org.varlink.service.InvalidParameter", map[string]any{"uidMin": 1}},
				{"GetGroupRecord", "org.varlink.service.InvalidParameter", map[string]any{"gidMax": 50000}},
				{"GetGroupRecord", "org.varlink.service.InvalidParameter", map[string]any{"fuzzyNames": []string{"extra"}}},
				{"UnknownMethod", "org.varlink.service.MethodNotFound", map[string]any{}},
			} {
				if query.p["service"] == nil {
					query.p["service"] = userdbNativeService
				}
				records, stderr, callErr := varlink(t, ordinary, "io.systemd.UserDatabase."+query.method, query.p)
				want := query.errorID
				if !strings.Contains(want, ".") {
					want = "io.systemd.UserDatabase." + want
				}
				if callErr == nil || len(records) != 0 || !bytes.Contains(stderr, []byte(want)) {
					t.Fatalf("native exact Varlink error mismatch want=%s records=%v stderr=%s err=%v", want, records, stderr, callErr)
				}
			}
		}
		for _, phase := range []int32{outage, lateFailure, collisions, noEnumeration} {
			mode.Store(phase)
			p := map[string]any{"service": userdbNativeService}
			want := "EnumerationNotSupported"
			if phase != noEnumeration {
				p["uid"], want = 20001, "ServiceNotAvailable"
			}
			if phase == collisions {
				want = "ConflictingRecordFound"
			}
			_, before := trace.frames()
			records, stderr, callErr := varlink(t, false, "io.systemd.UserDatabase.GetUserRecord", p, "--more")
			legacyExit := strings.HasPrefix(tuple.Version, "255.")
			validOutput := len(records) == 0
			if legacyExit {
				validOutput = len(records) == 1 && len(records[0]) == 0
			}
			if (callErr == nil) != legacyExit || !validOutput || !bytes.Contains(stderr, []byte("io.systemd.UserDatabase."+want)) {
				t.Fatalf("native availability/unsupported distinction mismatch: %v %s %v", records, stderr, callErr)
			}
			_, after := trace.frames()
			if len(after) != len(before)+1 || after[len(after)-1]["error"] != "io.systemd.UserDatabase."+want ||
				after[len(after)-1]["continues"] != nil {
				t.Fatal("native streaming error must be one exact terminal error, never empty success", after[len(before):])
			}
			if legacyExit {
				t.Log("original systemd255 varlinkctl --more logs terminal error but exits zero; source-pinned callback error is discarded, not provider success")
			}
		}
		mode.Store(normal)
		records, stderr, membershipErr := varlink(t, false, "io.systemd.UserDatabase.GetMemberships",
			map[string]any{"service": userdbNativeService})
		if membershipErr == nil || len(records) != 0 || !bytes.Contains(stderr, []byte("org.varlink.service.ExpectedMore")) {
			t.Fatalf("native non-stream membership enumeration must fail ExpectedMore: %v %s %v", records, stderr, membershipErr)
		}
		before, _ := trace.frames()
		records, _, onewayErr := varlink(t, false, "io.systemd.UserDatabase.GetUserRecord",
			map[string]any{"service": userdbNativeService, "userName": "alice@example.test"}, "--oneway")
		if onewayErr != nil || len(records) != 0 {
			t.Fatalf("native oneway emitted a response: %v %v", records, onewayErr)
		}
		requests, _ := trace.frames()
		for deadline := time.Now().Add(time.Second); len(requests) <= len(before) && time.Now().Before(deadline); {
			time.Sleep(time.Millisecond)
			requests, _ = trace.frames()
		}
		if len(requests) <= len(before) || requests[len(requests)-1]["oneway"] != true {
			t.Fatal("native oneway flag not observed on actual provider connection")
		}
	})
	t.Run("supplemental-same-connection-stream-framing", func(t *testing.T) {
		conn, dialErr := net.Dial("unix", userdbNativeSocket)
		if dialErr != nil {
			t.Fatal(dialErr)
		}
		defer func() {
			if closeErr := conn.Close(); closeErr != nil && !errors.Is(closeErr, net.ErrClosed) {
				t.Errorf("close userdb framing connection: %v", closeErr)
			}
		}()
		if deadlineErr := conn.SetDeadline(time.Now().Add(5 * time.Second)); deadlineErr != nil {
			t.Fatal(deadlineErr)
		}
		reader := bufio.NewReader(conn)
		call := func(method string, p map[string]any, more, oneway bool) []map[string]any {
			t.Helper()
			if !strings.Contains(method, ".") {
				method = "io.systemd.UserDatabase." + method
			}
			body, marshalErr := json.Marshal(map[string]any{"method": method, "parameters": p, "more": more, "oneway": oneway})
			if marshalErr != nil {
				t.Fatal(marshalErr)
			}
			if _, writeErr := conn.Write(append(body, 0)); writeErr != nil {
				t.Fatal(writeErr)
			}
			if oneway {
				return nil
			}
			var replies []map[string]any
			for {
				body, readErr := reader.ReadBytes(0)
				if readErr != nil {
					t.Fatal(readErr)
				}
				var response map[string]any
				if decodeErr := json.Unmarshal(body[:len(body)-1], &response); decodeErr != nil {
					t.Fatal(decodeErr)
				}
				replies = append(replies, response)
				if response["continues"] != true {
					return replies
				}
			}
		}
		before := borrows.Load()
		core := call("org.varlink.service.GetInfo", map[string]any{}, false, false)
		if len(core) != 1 || core[0]["error"] != nil {
			t.Fatal("supplemental core info reply", core)
		}
		parameters, _ := core[0]["parameters"].(map[string]any)
		if !reflect.DeepEqual(parameters["interfaces"], []any{"io.systemd.UserDatabase", "org.varlink.service"}) {
			t.Fatal("supplemental bounded public interface list", core)
		}
		for _, name := range []string{"org.varlink.service", "io.systemd.UserDatabase"} {
			core = call("org.varlink.service.GetInterfaceDescription", map[string]any{"interface": name}, false, false)
			if len(core) != 1 || core[0]["error"] != nil {
				t.Fatal("supplemental public IDL reply", core)
			}
			parameters, _ := core[0]["parameters"].(map[string]any)
			description, ok := parameters["description"].(string)
			if !ok || !strings.Contains(description, "interface "+name) {
				t.Fatal("supplemental public IDL missing interface", core)
			}
		}
		core = call("org.varlink.service.GetInterfaceDescription", map[string]any{"interface": "no.such.Interface"}, false, false)
		if len(core) != 1 || core[0]["error"] != "org.varlink.service.InterfaceNotFound" || borrows.Load() != before {
			t.Fatal("supplemental core error/backend isolation", core)
		}
		for _, query := range userdbClientNullCases(id) {
			query.parameters["service"] = userdbNativeService
			replies := call(query.method, query.parameters, query.more, false)
			if query.count > 0 {
				if len(replies) != query.count || replies[len(replies)-1]["error"] != nil {
					t.Fatal("supplemental profile numeric null-as-omitted mismatch", query, replies)
				}
				continue
			}
			if len(replies) != 1 || replies[0]["error"] != "org.varlink.service.InvalidParameter" {
				t.Fatal("supplemental invalid null selector error", query, replies)
			}
			parameters, _ := replies[0]["parameters"].(map[string]any)
			if parameters["parameter"] != query.parameter {
				t.Fatal("supplemental invalid null parameter", query, replies)
			}
		}
		p := map[string]any{"service": userdbNativeService, "userName": "alice@example.test"}
		call("GetUserRecord", p, false, true)
		replies := call("GetUserRecord", p, false, false)
		if len(replies) != 1 || replies[0]["error"] != nil {
			t.Fatal("oneway poisoned sequential original protocol connection", replies)
		}
		for _, query := range []struct {
			method string
			count  int
		}{{"GetUserRecord", 2}, {"GetGroupRecord", 2}, {"GetMemberships", 3}} {
			streamReplies := call(query.method, map[string]any{"service": userdbNativeService}, true, false)
			if len(streamReplies) != query.count {
				t.Fatal("stream result count", query.method, streamReplies)
			}
			for i, reply := range streamReplies {
				if reply["error"] != nil || reply["parameters"] == nil || (reply["continues"] == true) != (i < len(streamReplies)-1) {
					t.Fatal("last actual item must finalize stream without empty terminator", streamReplies)
				}
			}
		}
		replies = call("GetUserRecord", map[string]any{"service": userdbNativeService}, false, false)
		if len(replies) != 1 || replies[0]["error"] != "org.varlink.service.ExpectedMore" {
			t.Fatal("multi-result request without more must not truncate", replies)
		}
	})
	stop()
	requests, responses := trace.frames()
	if borrows.Load() == 0 || len(requests) == 0 || len(responses) == 0 {
		t.Fatal("original clients did not reach the owned provider")
	}
	summary := userdbClientSummary{
		Profile: id, Race: actualRace, Passed: !t.Failed(), ELFClass: tuple.ELFClass, Version: tuple.Version,
		RootCalls: rootCalls.Load(), OrdinaryCalls: ordinaryCalls.Load(),
		UserDBCTLCalls: userdbCalls.Load(), VarlinkCTLCalls: varlinkCalls.Load(),
		Borrows: borrows.Load(), Requests: int64(len(requests)), Responses: int64(len(responses)),
		DurationMS: time.Since(started).Milliseconds(),
	}
	data, err := json.MarshalIndent(summary, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := workRoot.WriteFile("summary.json", append(data, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Logf("qualified=%t owned-provider native profile=%s ELF=%d userdbctl=%s varlinkctl=%t root-calls=%d ordinary-calls=%d borrows=%d requests=%d responses=%d; unavailable tuples not qualified",
		!t.Failed(), id, tuple.ELFClass, tuple.UserDBCTL.SHA256, tuple.VarlinkCTL != nil, rootCalls.Load(), ordinaryCalls.Load(), borrows.Load(), len(requests), len(responses))
	if _, err := protocol.UserDBProfileByID(id); err != nil {
		t.Fatal(err)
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
