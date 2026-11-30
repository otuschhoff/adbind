//go:build linux

package sssdquery

import (
	"bytes"
	"context"
	"crypto/sha256"
	"debug/buildinfo"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/internal/querytest"
	"github.com/otuschhoff/adbind/internal/testcert"
	"github.com/otuschhoff/adbind/pkg/certmapping"
	"github.com/otuschhoff/adbind/pkg/identityquery"
	"github.com/otuschhoff/adbind/pkg/netutil"
	"github.com/otuschhoff/adbind/pkg/persist"
	"github.com/otuschhoff/adbind/pkg/protocol"
	"github.com/otuschhoff/adbind/pkg/server"
)

func qualificationBindArgument(t *testing.T, source, target string, writable bool) string {
	t.Helper()
	// Docker parses --mount as CSV, not as separate path arguments.
	if !filepath.IsAbs(source) || !strings.HasPrefix(target, "/") ||
		strings.ContainsAny(source, ",\"\r\n\x00") || strings.ContainsAny(target, ",\"\r\n\x00") {
		t.Fatalf("invalid Docker bind from %q to %q", source, target)
	}
	mount := "type=bind,src=" + source + ",dst=" + target
	if !writable {
		mount += ",readonly"
	}
	return mount
}

const certificateClientReceipt = "../protocol/testdata/query_profiles/sssd_certificate_clients.json"

type certificateClientTuple struct {
	ID, Profile      string
	ImageID          string `json:"image_id"`
	Status           string
	HeadersDirectory string `json:"headers_directory"`
	Library, Header  clientBinary
	Provenance       map[string]string
}

type certificateClientInventory struct {
	Schema           int
	ResultsDirectory string `json:"results_directory"`
	Tuples           []certificateClientTuple
}

func readCertificateInventory(t *testing.T, path string) certificateClientInventory {
	t.Helper()
	data, err := readFixtureFile(t, path)
	if err != nil {
		t.Fatal(err)
	}
	var inventory certificateClientInventory
	if err := json.Unmarshal(data, &inventory); err != nil {
		t.Fatal(err)
	}
	if inventory.Schema != 1 || len(inventory.Tuples) != len(protocol.SSSDProfiles())+1 {
		t.Fatal("certificate matrix requires eight inherited clients plus distinct native ELF32")
	}
	return inventory
}

func TestSSSDCertificateClientReceipt(t *testing.T) {
	inventory := readCertificateInventory(t, certificateClientReceipt)
	seen, profiles := map[string]bool{}, map[string]bool{}
	for _, tuple := range inventory.Tuples {
		if seen[tuple.ID] || tuple.Profile == "" {
			t.Fatal("invalid or duplicate certificate tuple", tuple.ID)
		}
		seen[tuple.ID] = true
		profiles[tuple.Profile] = true
		for _, digest := range []string{tuple.Library.SHA256, tuple.Header.SHA256, strings.TrimPrefix(tuple.ImageID, "sha256:")} {
			data, err := hex.DecodeString(digest)
			if err != nil || len(data) != 32 {
				t.Fatal("invalid frozen certificate digest", tuple.ID)
			}
		}
		want := 2
		if tuple.ID == "debian12-i386-native" {
			want = 1
			if tuple.Status != "signed-released-native-elf32" ||
				tuple.Provenance["package"] != "libsss-nss-idmap0_2.8.2-4+deb12u1_i386.deb" ||
				tuple.Provenance["package_sha256"] != "40395c3af1272a8b08d258d419ad151e3be9be8000441253c104afa0f8dd8904" {
				t.Fatal("native ELF32 must come from the authenticated original i386 archive")
			}
			for _, field := range []string{"signed_release_sha256", "signed_index_sha256", "evidence_sha256"} {
				data, err := hex.DecodeString(tuple.Provenance[field])
				if err != nil || len(data) != 32 {
					t.Fatal("incomplete ELF32 signature/index chain")
				}
			}
		} else if tuple.Status != "frozen-original-idmap" {
			t.Fatal("inherited client replaced by a synthetic library", tuple.ID)
		}
		if tuple.Library.ELFClass != want || tuple.Header.ELFClass != 0 ||
			tuple.Library.Path != "/stock/libsss_nss_idmap.so.0" || tuple.Header.Path != "/headers/sss_nss_idmap.h" {
			t.Fatal("incorrect certificate caller/header ABI", tuple.ID)
		}
	}
	for _, profile := range protocol.SSSDProfiles() {
		if !profiles[profile.ID()] || !seen[profile.ID()] {
			t.Fatal("missing inherited certificate profile", profile.ID())
		}
	}
	if !seen["debian12-i386-native"] {
		t.Fatal("missing additional genuine ELF32 idmap qualifier")
	}
}

func TestSSSDCertificateSourceReceipt(t *testing.T) {
	data, err := os.ReadFile("../protocol/testdata/query_profiles/sssd_certificate_sources.json")
	if err != nil {
		t.Fatal(err)
	}
	var receipt struct {
		Schema  int
		Sources []struct {
			Version, Commit string
			Profiles        []string
			Files           []struct{ Path, SHA256 string }
		}
		Contract struct {
			Name      uint32 `json:"GETNAMEBYCERT"`
			List      uint32 `json:"GETLISTBYCERT"`
			Base64Max int    `json:"base64_max_inclusive"`
			DERMax    int    `json:"der_max"`
			Ambiguous int    `json:"ambiguity_wire_errno"`
			Public    int    `json:"ambiguity_public_errno"`
		}
		SchemaSource struct {
			URL             string
			AttributeID     string `json:"attribute_id"`
			AttributeSyntax string `json:"attribute_syntax"`
			OMSyntax        int    `json:"om_syntax"`
			SingleValued    bool   `json:"single_valued"`
			EvidenceSHA256  string `json:"evidence_sha256"`
		} `json:"normative_schema"`
	}
	if decodeErr := json.Unmarshal(data, &receipt); decodeErr != nil {
		t.Fatal(decodeErr)
	}
	if receipt.Schema != 1 || receipt.Contract.Name != 0x116 || receipt.Contract.List != 0x117 ||
		receipt.Contract.Base64Max != 10240 || receipt.Contract.DERMax != 7680 ||
		receipt.Contract.Ambiguous != 17 || receipt.Contract.Public != 2 ||
		receipt.SchemaSource.AttributeID != "2.5.4.36" || receipt.SchemaSource.AttributeSyntax != "2.5.5.10" ||
		receipt.SchemaSource.OMSyntax != 4 || receipt.SchemaSource.SingleValued ||
		!strings.Contains(receipt.SchemaSource.URL, "/ms-ada3/") {
		t.Fatal("incorrect original wire or normative AD schema metadata")
	}
	schemaDigest, err := hex.DecodeString(receipt.SchemaSource.EvidenceSHA256)
	if err != nil || len(schemaDigest) != 32 {
		t.Fatal("missing preserved normative schema digest")
	}
	data, err = os.ReadFile("../protocol/testdata/query_profiles/catalog.json")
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
	seen := map[string]bool{}
	for _, source := range receipt.Sources {
		commit, err := hex.DecodeString(source.Commit)
		if err != nil || len(commit) != 20 {
			t.Fatal("unpinned certificate source")
		}
		files := map[string]bool{}
		for _, file := range source.Files {
			digest, err := hex.DecodeString(file.SHA256)
			if err != nil || len(digest) != 32 || files[file.Path] {
				t.Fatal("invalid or duplicate certificate source digest")
			}
			files[file.Path] = true
		}
		for _, path := range []string{
			"src/sss_client/sss_cli.h", "src/sss_client/common.c",
			"src/sss_client/idmap/sss_nss_idmap.c", "src/sss_client/idmap/sss_nss_idmap.h",
			"src/sss_client/idmap/sss_nss_idmap.exports", "src/responder/nss/nss_protocol_sid.c",
			"src/responder/common/cache_req/cache_req.c", "src/providers/ad/ad_opts.c",
		} {
			if !files[path] {
				t.Fatal("missing certificate transport/provider/client evidence", path)
			}
		}
		for _, id := range source.Profiles {
			if seen[id] {
				t.Fatal("duplicate certificate source profile")
			}
			matched := false
			for _, profile := range catalog.Profiles {
				if profile.ID != id {
					continue
				}
				matched = profile.Source.Commit == source.Commit && profile.Source.Version == source.Version
				for _, file := range source.Files {
					if file.Path == "src/sss_client/sss_cli.h" && file.SHA256 != profile.Source.HeaderSHA256 {
						t.Fatal("certificate command header differs from frozen catalog", id)
					}
				}
			}
			if !matched {
				t.Fatal("certificate source differs from frozen SSSD tuple", id)
			}
			seen[id] = true
		}
	}
	for _, profile := range protocol.SSSDProfiles() {
		if !seen[profile.ID()] {
			t.Fatal("missing certificate source profile", profile.ID())
		}
	}
}

func TestStockSSSDCertificateMatrix(t *testing.T) {
	if testing.Short() {
		t.Skip("external original certificate client matrix")
	}
	path := os.Getenv("ADBIND_SSSD_CERTIFICATE_INVENTORY")
	if path == "" {
		t.Skip("requires restored original certificate inventory")
	}
	path, err := filepath.Abs(path)
	if err != nil {
		t.Fatal(err)
	}
	inventory, pins := readCertificateInventory(t, path), readCertificateInventory(t, certificateClientReceipt)
	if !filepath.IsAbs(inventory.ResultsDirectory) {
		t.Fatal("certificate evidence directory must be absolute")
	}
	race := os.Getenv("ADBIND_SSSD_CERTIFICATE_RACE") == "1"
	results := inventory.ResultsDirectory
	cgo := "0"
	args := []string{"test", "-c"}
	if race {
		results, cgo = filepath.Join(results, "race"), "1"
		args = append(args, "-race")
	}
	createQualificationResults(t, results)
	outputRoot := openQualificationRoot(t, results)
	binaryPath := filepath.Join(results, "sssd-certificate.test")
	args = append(args, "-o", binaryPath, ".")
	build := exec.CommandContext(t.Context(), "go", args...)
	build.Env = append(os.Environ(), "GOOS=linux", "GOARCH=amd64", "CGO_ENABLED="+cgo)
	if out, buildErr := build.CombinedOutput(); buildErr != nil {
		t.Fatalf("build nested certificate fixture: %v: %s", buildErr, out)
	}
	info, err := buildinfo.ReadFile(binaryPath)
	if err != nil || subIDRaceSetting(info.Settings) != race {
		t.Fatal("nested certificate race instrumentation mismatch", err)
	}
	candidate, err := readFixtureFile(t, binaryPath)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(candidate)
	type measured struct {
		ID, Profile, ImageID, LogSHA256 string
		FrameSHA256                     string
		FrameCount                      int
		ELFClass                        int
		Passed                          bool
	}
	receipt := struct {
		Schema          int
		Race            bool
		CandidateSHA256 string
		Status          string
		Clients         []measured
	}{Schema: 1, Race: race, CandidateSHA256: hex.EncodeToString(sum[:])}
	t.Cleanup(func() {
		receipt.Status = "failed-or-incomplete"
		if !t.Failed() && len(receipt.Clients) == 9 {
			receipt.Status = "passed-original-client-fixture-not-live-ad"
		}
		data, err := json.MarshalIndent(receipt, "", "  ")
		if err == nil {
			err = outputRoot.WriteFile("qualification-receipt.json", append(data, '\n'), 0o644)
		}
		if err != nil {
			t.Error(err)
		}
	})
	seen := map[string]bool{}
	for _, tuple := range inventory.Tuples {
		t.Run(tuple.ID, func(t *testing.T) {
			index := slices.IndexFunc(pins.Tuples, func(p certificateClientTuple) bool { return p.ID == tuple.ID })
			if index < 0 || seen[tuple.ID] {
				t.Fatal("unknown or duplicate certificate client")
			}
			seen[tuple.ID] = true
			pin := pins.Tuples[index]
			if tuple.Profile != pin.Profile || tuple.ImageID != pin.ImageID || tuple.Status != pin.Status {
				t.Fatal("unfrozen certificate image/profile")
			}
			for _, pair := range [][2]clientBinary{{tuple.Library, pin.Library}, {tuple.Header, pin.Header}} {
				if pair[0].SHA256 != pair[1].SHA256 || pair[0].Path != pair[1].Path || pair[0].ELFClass != pair[1].ELFClass {
					t.Fatal("unfrozen original certificate binary/header")
				}
				verifyDigest(t, pair[0].HostPath, pair[1].SHA256, pair[1].ELFClass)
			}
			if tuple.Header.HostPath != filepath.Join(tuple.HeadersDirectory, "sss_nss_idmap.h") {
				t.Fatal("compiler does not use verified original header")
			}
			outputDir := filepath.Join(results, tuple.ID)
			if err := outputRoot.MkdirAll(tuple.ID, 0o755); err != nil {
				t.Fatal(err)
			}
			tupleRoot, err := outputRoot.OpenRoot(tuple.ID)
			if err != nil {
				t.Fatal(err)
			}
			closeQualificationRoot(t, tupleRoot)
			ctx, cancel := context.WithTimeout(t.Context(), 100*time.Second)
			defer cancel()
			command := exec.CommandContext(ctx, "sudo", "-n", "docker", "run", "--rm", "--network", "none", "--read-only")
			command.Args = append(command.Args,
				"--tmpfs", "/var/lib/sss:exec,mode=0755",
				"--env", "TMPDIR=/work", "--env", "GORACE=halt_on_error=1",
				"--env", "ADBIND_SSSD_CERTIFICATE_CONTAINER="+tuple.ID,
				"--env", fmt.Sprintf("ADBIND_SSSD_CERTIFICATE_RACE=%t", race),
				"--env", "SSS_NSS_USE_MEMCACHE=NO")
			for _, bind := range []struct {
				source, target string
				writable       bool
			}{
				{source: binaryPath, target: "/candidate"},
				{source: path, target: "/inventory.json"},
				{source: outputDir, target: "/work", writable: true},
				{source: tuple.HeadersDirectory, target: "/headers"},
				{source: tuple.Library.HostPath, target: tuple.Library.Path},
			} {
				mount := qualificationBindArgument(t, bind.source, bind.target, bind.writable)
				command.Args = append(command.Args, "--mount", mount)
			}
			command.Args = append(command.Args, "--", tuple.ImageID, "/candidate", "-test.run", "^TestStockSSSDCertificateContainer$", "-test.v", "-test.timeout=90s")
			out, err := command.CombinedOutput()
			t.Logf("original certificate client=%s profile=%s ELF=%d responder-race=%t\n%s",
				tuple.ID, tuple.Profile, tuple.Library.ELFClass, race, out)
			if writeErr := tupleRoot.WriteFile("qualification.log", out, 0o644); writeErr != nil {
				t.Error(writeErr)
			}
			sum := sha256.Sum256(out)
			row := measured{
				ID: tuple.ID, Profile: tuple.Profile, ImageID: tuple.ImageID,
				LogSHA256: hex.EncodeToString(sum[:]), ELFClass: tuple.Library.ELFClass, Passed: err == nil,
			}
			if err == nil {
				capture, readErr := tupleRoot.ReadFile("frames.json")
				var frames []certificateCapturedFrame
				if readErr != nil || json.Unmarshal(capture, &frames) != nil || len(frames) != 108 {
					t.Fatal("missing complete original-client byte captures", readErr)
				}
				frameDigest := sha256.Sum256(capture)
				row.FrameSHA256, row.FrameCount = hex.EncodeToString(frameDigest[:]), len(frames)
			}
			receipt.Clients = append(receipt.Clients, row)
			if err != nil {
				t.Fatalf("original certificate clients rejected candidate: %v", err)
			}
		})
	}
}

type certificateCapturedFrame struct {
	Request, Response []byte
}

type certificateWire struct {
	sync.Mutex
	frames []certificateCapturedFrame
}

type certificateObservedConn struct {
	net.Conn
	wire             *certificateWire
	in, out, request []byte
}

func (c *certificateObservedConn) Read(data []byte) (int, error) {
	n, err := c.Conn.Read(data)
	c.in = append(c.in, data[:n]...)
	for len(c.in) >= 16 {
		length := int(binary.LittleEndian.Uint32(c.in))
		if length < 16 || length > 1<<20 || len(c.in) < length {
			break
		}
		command := binary.LittleEndian.Uint32(c.in[4:])
		if command == 0x116 || command == 0x117 {
			c.request = bytes.Clone(c.in[:length])
		}
		c.in = c.in[length:]
	}
	return n, err
}

func (c *certificateObservedConn) Write(data []byte) (int, error) {
	n, err := c.Conn.Write(data)
	c.out = append(c.out, data[:n]...)
	for len(c.out) >= 16 {
		length := int(binary.LittleEndian.Uint32(c.out))
		if length < 16 || length > 1<<20 || len(c.out) < length {
			break
		}
		command := binary.LittleEndian.Uint32(c.out[4:])
		if command == 0x116 || command == 0x117 {
			c.wire.Lock()
			c.wire.frames = append(c.wire.frames, certificateCapturedFrame{c.request, bytes.Clone(c.out[:length])})
			c.wire.Unlock()
			c.request = nil
		}
		c.out = c.out[length:]
	}
	return n, err
}

func TestStockSSSDCertificateContainer(t *testing.T) {
	id := os.Getenv("ADBIND_SSSD_CERTIFICATE_CONTAINER")
	if id == "" {
		t.Skip("isolated original certificate client helper")
	}
	if _, err := os.Stat("/.dockerenv"); err != nil || os.Getenv("SSS_NSS_USE_MEMCACHE") != "NO" {
		t.Fatal("certificate helper requires isolated stock cache-disabled container", err)
	}
	info, ok := debug.ReadBuildInfo()
	if !ok || subIDRaceSetting(info.Settings) != (os.Getenv("ADBIND_SSSD_CERTIFICATE_RACE") == "true") {
		t.Fatal("running nested certificate responder has wrong race instrumentation")
	}
	inventory := readCertificateInventory(t, "/inventory.json")
	index := slices.IndexFunc(inventory.Tuples, func(p certificateClientTuple) bool { return p.ID == id })
	if index < 0 {
		t.Fatal("unknown certificate helper")
	}
	tuple := inventory.Tuples[index]
	verifyDigest(t, tuple.Library.Path, tuple.Library.SHA256, tuple.Library.ELFClass)
	verifyDigest(t, tuple.Header.Path, tuple.Header.SHA256, 0)
	prepareStockClientDirectories(t, false)
	workRoot := openQualificationRoot(t, "/work")
	if err := workRoot.WriteFile("certificate-client.c", []byte(stockCertificateClient), 0o600); err != nil {
		t.Fatal(err)
	}
	args := []string{
		"-pipe", "-std=c11", "-Wall", "-Wextra", "-Werror", "-fuse-ld=bfd",
		"-I/headers", "/work/certificate-client.c", "-ldl", "-o", "/work/certificate-client",
	}
	if tuple.Library.ELFClass == 1 {
		args = append([]string{"-m32"}, args...)
	}
	compile := exec.CommandContext(t.Context(), "/usr/bin/gcc", args...)
	compile.Env = append(os.Environ(), "TMPDIR=/work")
	if out, err := compile.CombinedOutput(); err != nil {
		t.Fatalf("compile original certificate header caller: %v: %s", err, out)
	}
	program, err := workRoot.ReadFile("certificate-client")
	if err != nil || len(program) < 5 || int(program[4]) != tuple.Library.ELFClass {
		t.Fatal("certificate caller ELF mismatch", err)
	}
	der, maximum := testcert.DER(t, 0), testcert.DER(t, 7680)
	if len(der) < 2 {
		t.Fatal("certificate fixture is too short for prefix check")
	}
	if len(base64.StdEncoding.EncodeToString(maximum)) != 10240 {
		t.Fatal("incorrect inclusive original request boundary")
	}
	var mode atomic.Int32
	var failure atomic.Pointer[fixtureFailure]
	var borrows, providers, canceled, roots, users atomic.Int64
	makeScope := func(domain string, second bool) identityquery.Scope {
		base, backend := querytest.New(t)
		base.Retire()
		if second {
			for _, user := range backend.Users {
				user.SID = ""
				user.UID += 10000
				user.GID += 10000
				user.DN = "CN=" + user.Username + ",DC=other,DC=test"
			}
			for _, group := range backend.Groups {
				group.SID, group.Members = "", nil
				group.GID += 10000
				group.DN = "CN=" + group.Name + ",DC=other,DC=test"
			}
		}
		checkpoint := func(context.Context) (func(context.Context) error, error) {
			return func(ctx context.Context) error { return ctx.Err() }, nil
		}
		return identityquery.Scope{
			DNSName: domain, Primary: !second,
			Checkpoint: checkpoint, DatabaseCheckpoint: checkpoint,
			Open: func(ctx context.Context) (identityquery.Backend, func() error) {
				scoped := *backend
				scoped.Context = ctx
				return &scoped, func() error { return ctx.Err() }
			},
			Certificates: func(ctx context.Context) ([]certmapping.Record, error) {
				providers.Add(1)
				if failed := failure.Load(); failed != nil && second {
					if failed.timeout {
						<-ctx.Done()
						canceled.Add(1)
						return nil, ctx.Err()
					}
					return nil, failed.err
				}
				m := mode.Load()
				if m == 8 || (!second && m == 2) || (second && (m == 0 || m == 5 || m == 7)) {
					return []certmapping.Record{}, nil
				}
				owner := "CN=alice,DC=example,DC=test"
				if second {
					owner = "CN=alice,DC=other,DC=test"
				}
				record := certmapping.Record{Name: "alice", OwnerDN: owner, Certificates: [][]byte{der, maximum}}
				if m == 5 {
					record.Certificates = [][]byte{der, der}
				}
				if m == 7 && !second {
					record.OwnerDN = "CN=outsider,DC=example,DC=test"
				}
				records := []certmapping.Record{record}
				if (m == 3 && !second) || (m == 4 && second) {
					bob := "CN=bob,DC=example,DC=test"
					if second {
						bob = "CN=bob,DC=other,DC=test"
					}
					records = append(records, certmapping.Record{Name: "bob", OwnerDN: bob, Certificates: [][]byte{der}})
				}
				return records, ctx.Err()
			},
		}
	}
	service, err := identityquery.New([]identityquery.Scope{makeScope("example.test", false), makeScope("other.test", true)})
	if err != nil {
		t.Fatal(err)
	}
	defer service.Retire()
	borrow := func(ctx context.Context, read func(context.Context, *identityquery.Service) error) error {
		borrows.Add(1)
		peer, ok := server.QueryPeerFromContext(ctx)
		if !ok || peer.PID <= 0 {
			t.Error("certificate query lost kernel peer context")
		}
		switch peer.UID {
		case 0:
			roots.Add(1)
		case 65534:
			users.Add(1)
		}
		return read(ctx, service)
	}
	limits := netutil.Limits{RequestTimeout: 150 * time.Millisecond}
	responder, err := NewWithOptions(tuple.Profile, borrow, limits, Options{Certificates: true})
	if err != nil {
		t.Fatal(err)
	}
	var current atomic.Pointer[Responder]
	current.Store(responder)
	wire := &certificateWire{}
	endpoints, err := server.PrepareQueryEndpoints(nil, []server.QueryEndpoint{{
		Name: "sss-certificate", Kind: "sssd-nss", Profile: tuple.Profile, Path: "/var/lib/sss/pipes/nss", Mode: 0o666,
		Adapter: server.QueryAdapter{ConnectionBytes: responder.ConnectionReservation(), Serve: func(ctx context.Context, conn net.Conn) error {
			return current.Load().Serve(ctx, &certificateObservedConn{Conn: conn, wire: wire})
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
	position := func() int { wire.Lock(); defer wire.Unlock(); return len(wire.frames) }
	verifyFrames := func(t *testing.T, start int, cert string, singleErr, listErr int, single string, names []string, count int) {
		t.Helper()
		deadline := time.Now().Add(2 * time.Second)
		for position() < start+count && time.Now().Before(deadline) {
			time.Sleep(time.Millisecond)
		}
		wire.Lock()
		defer wire.Unlock()
		frames := wire.frames[start:]
		if len(frames) != count {
			t.Fatalf("original APIs produced %d cert frames, want %d", len(frames), count)
		}
		for _, frame := range frames {
			request := frame.Request
			if len(request) != 17+len(cert) || binary.LittleEndian.Uint32(request) != querytest.WireSize32(t, len(request), 0) ||
				!bytes.Equal(request[8:16], make([]byte, 8)) || !bytes.Equal(request[16:], append([]byte(cert), 0)) {
				t.Fatal("original client did not send exact base64-NUL request")
			}
			command := binary.LittleEndian.Uint32(request[4:])
			expectedErr := listErr
			rows := names
			if command == 0x116 {
				expectedErr, rows = singleErr, []string{single}
			}
			if len(frame.Response) < 16 || binary.LittleEndian.Uint32(frame.Response[4:]) != command ||
				binary.LittleEndian.Uint32(frame.Response[12:]) != 0 {
				t.Fatal("invalid exact certificate response framing")
			}
			if expectedErr < 0 {
				if len(frame.Response) != 16 || binary.LittleEndian.Uint32(frame.Response[8:]) == 0 {
					t.Fatal("provider failure became certificate success/absence")
				}
				continue
			}
			want := []byte{}
			for _, value := range []uint32{16, command, querytest.WireSize32(t, expectedErr, 0), 0} {
				want = binary.LittleEndian.AppendUint32(want, value)
			}
			if expectedErr == 0 {
				if len(names) == 0 {
					rows = nil
				}
				want = binary.LittleEndian.AppendUint32(want, querytest.WireSize32(t, len(rows), 0))
				want = binary.LittleEndian.AppendUint32(want, 0)
				for _, name := range rows {
					want = binary.LittleEndian.AppendUint32(want, 1)
					want = append(want, append([]byte(name), 0)...)
				}
			}
			binary.LittleEndian.PutUint32(want, querytest.WireSize32(t, len(want), 0))
			if !bytes.Equal(frame.Response, want) {
				t.Fatalf("certificate response differs from original wire: got %x want %x", frame.Response, want)
			}
		}
	}
	run := func(t *testing.T, uid uint32, cert string, singleStatus, listStatus int, single string, names ...string) {
		t.Helper()
		fields := []string{cert, fmt.Sprint(singleStatus), fmt.Sprint(listStatus), single, fmt.Sprint(len(names))}
		fields = append(fields, names...)
		var input strings.Builder
		for _, field := range fields {
			if strings.ContainsRune(field, 0) {
				t.Fatal("NUL in certificate-client fixture field")
			}
			input.WriteString(field)
			input.WriteByte(0)
		}
		proc := exec.CommandContext(ctx, "/work/certificate-client")
		proc.Stdin = strings.NewReader(input.String())
		proc.Env = append(os.Environ(), "SSS_NSS_USE_MEMCACHE=NO")
		if uid != 0 {
			proc.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uid, Gid: uid}}
		}
		out, procErr := proc.CombinedOutput()
		t.Logf("original four certificate APIs uid=%d: %s", uid, out)
		if procErr != nil {
			t.Fatalf("original certificate client failed: %v", procErr)
		}
	}
	cert := base64.StdEncoding.EncodeToString(der)
	for _, uid := range []uint32{0, 65534} {
		start := position()
		run(t, uid, cert, 0, 0, "alice@example.test", "alice@example.test")
		verifyFrames(t, start, cert, 0, 0, "alice@example.test", []string{"alice@example.test"}, 4)
	}
	t.Run("concurrent-processes", func(t *testing.T) {
		start := position()
		t.Run("callers", func(t *testing.T) {
			for i := range 3 {
				t.Run(fmt.Sprint(i), func(t *testing.T) {
					t.Parallel()
					run(t, 65534, cert, 0, 0, "alice@example.test", "alice@example.test")
				})
			}
		})
		verifyFrames(t, start, cert, 0, 0, "alice@example.test", []string{"alice@example.test"}, 12)
	})
	differentDER := bytes.Clone(der)
	differentDER[len(differentDER)-1] ^= 1
	for _, test := range []struct {
		name         string
		mode         int32
		singleStatus int
		singleWire   int
		single       string
		names        []string
	}{
		{"cross-domain-same-DER", 1, 0, 0, "alice@example.test", []string{"alice@example.test", "alice@other.test"}},
		{"first-domain-with-matches", 2, 0, 0, "alice@other.test", []string{"alice@other.test"}},
		{"first-domain-ambiguous", 3, 2, 17, "", []string{"alice@example.test", "bob@example.test", "alice@other.test"}},
		{"later-domain-ambiguous", 4, 0, 0, "alice@example.test", []string{"alice@example.test", "alice@other.test", "bob@other.test"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			mode.Store(test.mode)
			singleStart := position()
			run(t, 65534, cert, test.singleStatus, 0, test.single, test.names...)
			verifyFrames(t, singleStart, cert, test.singleWire, 0, test.single, test.names, 4)
		})
	}
	mode.Store(0)
	maximumCertificate := base64.StdEncoding.EncodeToString(maximum)
	start := position()
	run(t, 65534, maximumCertificate, 0, 0, "alice@example.test", "alice@example.test")
	verifyFrames(t, start, maximumCertificate, 0, 0, "alice@example.test", []string{"alice@example.test"}, 4)
	for _, test := range []struct {
		name string
		cert string
		err  int
	}{
		{"same-subject-different-DER", base64.StdEncoding.EncodeToString(differentDER), 0},
		{"noncanonical-base64", cert + "\n", 22},
		{"invalid-base64", "!", 22},
		{"malformed-DER", "AA==", 22},
		{"DER-prefix", base64.StdEncoding.EncodeToString(der[:len(der)-1]), 22},
		{"DER-trailing-byte", base64.StdEncoding.EncodeToString(append(bytes.Clone(der), 0)), 22},
	} {
		t.Run(test.name, func(t *testing.T) {
			before, malformedStart := borrows.Load(), position()
			run(t, 65534, test.cert, 2, 2, "")
			verifyFrames(t, malformedStart, test.cert, test.err, test.err, "", nil, 4)
			if test.err != 0 && borrows.Load() != before {
				t.Fatal("malformed certificate borrowed provider")
			}
		})
	}
	mode.Store(8)
	start = position()
	run(t, 0, cert, 2, 2, "")
	verifyFrames(t, start, cert, 0, 0, "", nil, 4)
	mode.Store(0)
	for _, m := range []int32{5, 7} {
		mode.Store(m)
		modeStart := position()
		run(t, 0, cert, 2, 2, "")
		verifyFrames(t, modeStart, cert, -1, -1, "", nil, 4)
	}
	mode.Store(1)
	for _, test := range []struct {
		name   string
		fail   fixtureFailure
		status int
	}{
		{"later-provider-outage", fixtureFailure{err: errors.New("certificate provider outage")}, 2},
		{"later-denied", fixtureFailure{err: queryError(identityquery.Denied, "certificate denied")}, 2},
		{"later-busy", fixtureFailure{err: queryError(identityquery.Busy, "certificate busy")}, 11},
		{"later-limit", fixtureFailure{err: queryError(identityquery.TooLarge, "certificate inventory limit")}, 2},
		{"later-corrupt", fixtureFailure{err: persist.ErrCorrupt}, 2},
		{"later-timeout", fixtureFailure{timeout: true}, 2},
	} {
		t.Run(test.name, func(t *testing.T) {
			failure.Store(&test.fail)
			failureStart := position()
			run(t, 65534, cert, test.status, test.status, "")
			verifyFrames(t, failureStart, cert, -1, -1, "", nil, 4)
		})
	}
	failure.Store(nil)
	mode.Store(0)
	disabled, err := New(tuple.Profile, borrow, limits)
	if err != nil {
		t.Fatal(err)
	}
	current.Store(disabled)
	before, start := borrows.Load(), position()
	run(t, 0, cert, 2, 2, "")
	verifyFrames(t, start, cert, -1, -1, "", nil, 4)
	if borrows.Load() != before {
		t.Fatal("disabled certificate commands borrowed provider")
	}
	current.Store(responder)
	start = position()
	run(t, 65534, cert, 0, 0, "alice@example.test", "alice@example.test")
	verifyFrames(t, start, cert, 0, 0, "alice@example.test", []string{"alice@example.test"}, 4)
	if roots.Load() == 0 || users.Load() == 0 || providers.Load() == 0 || canceled.Load() == 0 {
		t.Fatal("missing kernel peer/provider/cancellation observations")
	}
	wire.Lock()
	capture, err := json.Marshal(wire.frames)
	wire.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if err := workRoot.WriteFile("frames.json", append(capture, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Logf("captured %d original certificate frames; root=%d user=%d providers=%d canceled=%d",
		position(), roots.Load(), users.Load(), providers.Load(), canceled.Load())
}
