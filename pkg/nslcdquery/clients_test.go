//go:build linux

package nslcdquery

import (
	"context"
	"crypto/sha256"
	"debug/buildinfo"
	_ "embed"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime/debug"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/internal/querytest"
	"github.com/otuschhoff/adbind/pkg/identityquery"
	"github.com/otuschhoff/adbind/pkg/netgroup"
	"github.com/otuschhoff/adbind/pkg/netutil"
	"github.com/otuschhoff/adbind/pkg/nssdb"
	"github.com/otuschhoff/adbind/pkg/persist"
)

const nslcdClientReceipt = "../protocol/testdata/query_profiles/nslcd_clients.json"

var nslcdClientFiles = map[string]string{
	"nsswitch.conf": "passwd: ldap [UNAVAIL=return] files\ngroup: ldap [UNAVAIL=return] files\nservices: ldap [UNAVAIL=return] files\nhosts: ldap [UNAVAIL=return] files\nnetworks: ldap [UNAVAIL=return] files\nnetgroup: ldap [UNAVAIL=return]\nshadow: files\n",
	"group":         "lq-files:x:900001:\nextra:x:900002:wrong-fallback-trap\n",
	"services":      "lq-files-service 49001/tcp\nlq-service 49002/tcp lq-service-alias\n",
	"hosts":         "203.0.113.201 lq-files-host\n203.0.113.202 lq-host lq-host-alias\n",
	"networks":      "lq-files-network 203.0.113.0\nlq-network 203.0.114.0 lq-net-alias\n",
}

//go:embed testdata/client-passwd
var nslcdPasswdFixture []byte

type nslcdClientTuple struct {
	ID            string `json:"id"`
	ImageID       string `json:"image_id"`
	Version       string `json:"version"`
	Libc          string `json:"libc"`
	ELFClass      int    `json:"elf_class"`
	ModulePath    string `json:"module_path"`
	ModuleSHA256  string `json:"module_sha256"`
	PackageSHA256 string `json:"package_sha256"`
	Origin        string `json:"origin"`
}

type nslcdClientInventory struct {
	Schema            int                `json:"schema"`
	EvidenceDirectory string             `json:"evidence_directory"`
	ResultsDirectory  string             `json:"results_directory"`
	Tuples            []nslcdClientTuple `json:"tuples"`
}

func nslcdReadClients(t *testing.T, path string) nslcdClientInventory {
	t.Helper()
	data, err := readFixtureFile(t, path)
	if err != nil {
		t.Fatal(err)
	}
	var receipt nslcdClientInventory
	if err := json.Unmarshal(data, &receipt); err != nil {
		t.Fatal(err)
	}
	if receipt.Schema != 1 || len(receipt.Tuples) != 5 {
		t.Fatal("nslcd original vendor inventory must contain exactly five obtained tuples")
	}
	return receipt
}

func nslcdHash(t *testing.T, path, hash string, elf int) {
	t.Helper()
	data, err := readFixtureFile(t, path)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(data)
	if hex.EncodeToString(sum[:]) != hash {
		t.Fatalf("original nslcd artifact digest mismatch: %s", path)
	}
	if elf != 0 && (len(data) < 5 || string(data[:4]) != "\x7fELF" || int(data[4]) != elf) {
		t.Fatalf("incorrect nslcd ELF ABI: %s", path)
	}
}

func nslcdHasRace(settings []debug.BuildSetting) bool {
	for _, setting := range settings {
		if setting.Key == "-race" {
			return setting.Value == "true"
		}
	}
	return false
}

func TestNSLCDOriginalClientReceipts(t *testing.T) {
	clients := nslcdReadClients(t, nslcdClientReceipt)
	seen := map[string]bool{}
	for _, tuple := range clients.Tuples {
		if seen[tuple.ID] || tuple.Version == "" || tuple.Libc == "" ||
			!strings.HasPrefix(tuple.Origin, "https://") || filepath.Base(tuple.ModulePath) != "libnss_ldap.so.2" {
			t.Fatal("invalid original nslcd tuple", tuple.ID)
		}
		seen[tuple.ID] = true
		for _, hash := range []string{strings.TrimPrefix(tuple.ImageID, "sha256:"), tuple.ModuleSHA256, tuple.PackageSHA256} {
			data, err := hex.DecodeString(hash)
			if err != nil || len(data) != 32 {
				t.Fatal("unpinned original nslcd client", tuple.ID)
			}
		}
		want := 2
		if tuple.ID == "debian12-i386" {
			want = 1
		}
		if tuple.ELFClass != want {
			t.Fatal("original nslcd ABI must not be inferred from the image name")
		}
	}
	for _, id := range []string{"ubuntu2204-amd64", "ubuntu2404-amd64", "debian12-amd64", "debian13-amd64", "debian12-i386"} {
		if !seen[id] {
			t.Fatal("missing native vendor nslcd profile", id)
		}
	}
	data, err := os.ReadFile("../protocol/testdata/query_profiles/nslcd_sources.json")
	if err != nil {
		t.Fatal(err)
	}
	var sources struct {
		Schema   int
		Protocol struct {
			Version               int
			ByteOrder             string `json:"byte_order"`
			RequestsPerConnection int    `json:"requests_per_connection"`
			ResultBegin           int    `json:"result_begin"`
			ResultEnd             int    `json:"result_end"`
		}
		Sources []struct {
			Version, Commit string
			Profiles        []string
		}
		Hashes    map[string]string `json:"identical_query_source_sha256"`
		Packaging []struct {
			Vendor, Version string
			DSC             string `json:"dsc_sha256"`
			Tar             string `json:"debian_tar_sha256"`
			Patches         []string
		}
	}
	if err := json.Unmarshal(data, &sources); err != nil {
		t.Fatal(err)
	}
	if sources.Schema != 1 || sources.Protocol.Version != 2 || sources.Protocol.ByteOrder != "network" ||
		sources.Protocol.RequestsPerConnection != 1 || sources.Protocol.ResultBegin != 1 || sources.Protocol.ResultEnd != 2 ||
		len(sources.Sources) != 2 || len(sources.Packaging) != 4 || len(sources.Hashes) != 10 {
		t.Fatal("incomplete original nslcd framing/source/packaging receipt")
	}
	covered := map[string]bool{}
	commits := map[string]string{
		"0.9.12": "0507f25a6237b72e4c19c8f2e8ad14a595b36fd5",
		"0.9.13": "5f4aacc4a96b452c11e7a1a5625e86d29cb38b1e",
	}
	for _, source := range sources.Sources {
		commit, err := hex.DecodeString(source.Commit)
		if err != nil || len(commit) != 20 || commits[source.Version] != source.Commit {
			t.Fatal("unpinned upstream nslcd version")
		}
		for _, id := range source.Profiles {
			if !seen[id] || covered[id] {
				t.Fatal("incorrect nslcd upstream source coverage", id)
			}
			for _, tuple := range clients.Tuples {
				if tuple.ID == id && !strings.HasPrefix(tuple.Version, source.Version+"-") {
					t.Fatal("original vendor package/upstream source version mismatch", id)
				}
			}
			covered[id] = true
		}
	}
	if len(covered) != 5 {
		t.Fatal("incomplete nslcd source profile coverage")
	}
	for _, path := range []string{
		"nslcd.h", "common/nslcd-prot.c", "common/nslcd-prot.h",
		"nss/common.h", "nss/passwd.c", "nss/group.c", "nss/services.c", "nss/hosts.c", "nss/networks.c", "nss/netgroup.c",
	} {
		if sources.Hashes[path] == "" {
			t.Fatal("missing original query client/protocol source", path)
		}
	}
	for _, hash := range sources.Hashes {
		b, err := hex.DecodeString(hash)
		if err != nil || len(b) != 32 {
			t.Fatal("unpinned original nslcd source")
		}
	}
	for _, pkg := range sources.Packaging {
		for _, hash := range []string{pkg.DSC, pkg.Tar} {
			b, err := hex.DecodeString(hash)
			if err != nil || len(b) != 32 {
				t.Fatal("unpinned vendor source packaging")
			}
		}
	}
}

func TestStockNSLCDClientMatrix(t *testing.T) {
	path := os.Getenv("ADBIND_NSLCD_CLIENT_INVENTORY")
	if path == "" {
		t.Skip("requires isolated original libnss-ldapd vendor fixtures")
	}
	path, err := filepath.Abs(path)
	if err != nil {
		t.Fatal(err)
	}
	inventory := nslcdReadClients(t, path)
	pins := nslcdReadClients(t, nslcdClientReceipt)
	if !reflect.DeepEqual(inventory, pins) || !filepath.IsAbs(inventory.EvidenceDirectory) || !filepath.IsAbs(inventory.ResultsDirectory) {
		t.Fatal("nslcd inventory differs from committed vendor/source receipts")
	}
	nslcdVerifySourceFixtures(t, inventory.EvidenceDirectory)
	race := os.Getenv("ADBIND_NSLCD_CLIENT_RACE") == "1"
	results, cgo := inventory.ResultsDirectory, "0"
	args := []string{"test", "-c"}
	if race {
		results, cgo = filepath.Join(results, "race"), "1"
		args = append(args, "-race")
	}
	work := filepath.Join(results, "build")
	if mkdirErr := os.MkdirAll(work, 0o700); mkdirErr != nil {
		t.Fatal(mkdirErr)
	}
	outputRoot, err := os.OpenRoot(results)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if closeErr := outputRoot.Close(); closeErr != nil {
			t.Error(closeErr)
		}
	})
	if writeErr := outputRoot.WriteFile("fixture-passwd", nslcdPasswdFixture, 0o644); writeErr != nil {
		t.Fatal(writeErr)
	}
	for name, contents := range nslcdClientFiles {
		if writeErr := outputRoot.WriteFile("fixture-"+name, []byte(contents), 0o644); writeErr != nil {
			t.Fatal(writeErr)
		}
	}
	candidate := filepath.Join(results, "nslcd-client.test")
	args = append(args, "-o", candidate, ".")
	compile := exec.CommandContext(t.Context(), "go", args...)
	compile.Env = append(os.Environ(), "GOOS=linux", "GOARCH=amd64", "CGO_ENABLED="+cgo, "GOTMPDIR="+work, "TMPDIR="+work)
	if output, compileErr := compile.CombinedOutput(); compileErr != nil {
		t.Fatalf("compile nested nslcd responder: %v\n%s", compileErr, output)
	}
	info, err := buildinfo.ReadFile(candidate)
	if err != nil || nslcdHasRace(info.Settings) != race {
		t.Fatal("nested nslcd candidate race setting mismatch", err)
	}
	data, err := outputRoot.ReadFile("nslcd-client.test")
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(data)
	type outcome struct {
		ID, ImageID, LogSHA256 string
		ELFClass               int
		Passed                 bool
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
			nslcdHash(t, filepath.Join(root, "root", tuple.ModulePath), tuple.ModuleSHA256, tuple.ELFClass)
			nslcdHash(t, filepath.Join(root, filepath.Base(tuple.Origin)), tuple.PackageSHA256, 0)
			clientWork := filepath.Join(results, tuple.ID+"-work")
			if mkdirErr := outputRoot.MkdirAll(tuple.ID+"-work", 0o755); mkdirErr != nil {
				t.Fatal(mkdirErr)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 150*time.Second)
			defer cancel()
			command := exec.CommandContext(ctx, "sudo", "-n", "docker", "run", "--rm", "--network", "none", "--read-only", "--tmpfs", "/run")
			command.Args = append(command.Args,
				"--env", "ADBIND_NSLCD_CLIENT_CONTAINER="+tuple.ID,
				"--env", fmt.Sprintf("ADBIND_NSLCD_NESTED_RACE=%t", race),
				"--env", "LD_LIBRARY_PATH=/original/"+filepath.Dir(tuple.ModulePath))
			for _, bind := range []struct {
				source, target string
				writable       bool
			}{
				{source: candidate, target: "/candidate"},
				{source: path, target: "/nslcd-inventory.json"},
				{source: filepath.Join(root, "root"), target: "/original"},
				{source: clientWork, target: "/work", writable: true},
				{source: filepath.Join(results, "fixture-nsswitch.conf"), target: "/etc/nsswitch.conf"},
				{source: filepath.Join(results, "fixture-passwd"), target: "/etc/passwd"},
				{source: filepath.Join(results, "fixture-group"), target: "/etc/group"},
				{source: filepath.Join(results, "fixture-services"), target: "/etc/services"},
				{source: filepath.Join(results, "fixture-hosts"), target: "/etc/hosts"},
				{source: filepath.Join(results, "fixture-networks"), target: "/etc/networks"},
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
				tuple.ImageID, "/candidate", "-test.run", "^TestStockNSLCDClientContainer$", "-test.v", "-test.timeout=130s")
			output, commandErr := command.CombinedOutput()
			t.Logf("native nslcd profile=%s ELF=%d nested-race=%t\n%s", tuple.ID, tuple.ELFClass, race, output)
			if writeErr := outputRoot.WriteFile(tuple.ID+".log", output, 0o644); writeErr != nil {
				t.Fatal(writeErr)
			}
			digest := sha256.Sum256(output)
			receipt.Clients = append(receipt.Clients, outcome{tuple.ID, tuple.ImageID, hex.EncodeToString(digest[:]), tuple.ELFClass, commandErr == nil})
			if commandErr != nil {
				t.Errorf("original nslcd public client failed: %v", commandErr)
			}
		})
	}
	data, err = json.MarshalIndent(receipt, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if writeErr := outputRoot.WriteFile("receipt.json", append(data, '\n'), 0o644); writeErr != nil {
		t.Fatal(writeErr)
	}
}

func nslcdVerifySourceFixtures(t *testing.T, root string) {
	t.Helper()
	evidence, openErr := os.OpenRoot(root)
	if openErr != nil {
		t.Fatal(openErr)
	}
	defer func() {
		if closeErr := evidence.Close(); closeErr != nil {
			t.Error(closeErr)
		}
	}()
	data, err := os.ReadFile("../protocol/testdata/query_profiles/nslcd_sources.json")
	if err != nil {
		t.Fatal(err)
	}
	var source struct {
		Sources   []struct{ Version string }
		Hashes    map[string]string `json:"identical_query_source_sha256"`
		Packaging []struct {
			Vendor, Version string
			DSC             string `json:"dsc_sha256"`
			Tar             string `json:"debian_tar_sha256"`
			Patches         []string
		}
	}
	if err := json.Unmarshal(data, &source); err != nil {
		t.Fatal(err)
	}
	for _, version := range source.Sources {
		for path, hash := range source.Hashes {
			nslcdHash(t, filepath.Join(root, "nss-pam-ldapd-"+version.Version, path), hash, 0)
		}
	}
	for _, pkg := range source.Packaging {
		dir := filepath.Join(root, "packaging", pkg.Vendor+"-"+pkg.Version)
		prefix := filepath.Join(dir, "nss-pam-ldapd_"+pkg.Version)
		nslcdHash(t, prefix+".dsc", pkg.DSC, 0)
		nslcdHash(t, prefix+".debian.tar.xz", pkg.Tar, 0)
		patches := filepath.Join("packaging", pkg.Vendor+"-"+pkg.Version, "debian/patches")
		series, err := evidence.ReadFile(filepath.Join(patches, "series"))
		if len(pkg.Patches) == 0 && errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil || !reflect.DeepEqual(strings.Fields(string(series)), pkg.Patches) {
			t.Fatal("vendor source patch receipt mismatch", pkg.Vendor, pkg.Version, err)
		}
		for _, patch := range pkg.Patches {
			data, err := evidence.ReadFile(filepath.Join(patches, patch))
			if err != nil || strings.Contains(string(data), "+++ b/nss/") || strings.Contains(string(data), "+++ b/common/") {
				t.Fatal("vendor patch changes frozen original NSS query contract", pkg.Vendor, pkg.Version, err)
			}
		}
	}
}

type nslcdClientConn struct {
	net.Conn
	readHeader []byte
	membership []byte
	requests   *sync.Map
	writes     *atomic.Int64
}

func (c *nslcdClientConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if len(c.readHeader) < 8 {
		need := min(8-len(c.readHeader), n)
		c.readHeader = append(c.readHeader, p[:need]...)
		if len(c.readHeader) == 8 {
			action := binary.BigEndian.Uint32(c.readHeader[4:])
			count, _ := c.requests.LoadOrStore(action, new(atomic.Int64))
			counter, ok := count.(*atomic.Int64)
			if !ok || counter == nil {
				return n, fmt.Errorf("nslcd fixture counter for action %#x has type %T", action, count)
			}
			counter.Add(1)
		}
	}
	return n, err
}

func (c *nslcdClientConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	c.writes.Add(int64(n))
	if len(c.readHeader) == 8 && binary.BigEndian.Uint32(c.readHeader[4:]) == 0x40006 {
		c.membership = append(c.membership, p[:n]...)
	}
	return n, err
}

func nslcdCheckMembership(data []byte) error {
	offset := 0
	word := func() (uint32, error) {
		if offset+4 > len(data) {
			return 0, errors.New("truncated membership word")
		}
		value := binary.BigEndian.Uint32(data[offset:])
		offset += 4
		return value, nil
	}
	str := func() error {
		n, err := word()
		if err != nil || int64(n) > int64(len(data)-offset) {
			return errors.New("truncated membership string")
		}
		offset += int(n)
		return nil
	}
	for _, want := range []uint32{2, 0x40006} {
		value, err := word()
		if err != nil || value != want {
			return errors.New("incorrect member group framing")
		}
	}
	seen := map[uint32]bool{}
	for {
		code, err := word()
		if err != nil {
			return err
		}
		if code == 2 {
			break
		}
		if code != 1 || str() != nil || str() != nil {
			return errors.New("missing member group name/password")
		}
		gid, err := word()
		if err != nil || (gid != 21001 && gid != 21002) || seen[gid] {
			return errors.New("member groups must include explicitly matched directory primary and extra without duplicates")
		}
		seen[gid] = true
		members, err := word()
		if err != nil || members != 0 {
			return errors.New("bymember result must have an empty members list")
		}
	}
	if len(seen) != 2 || offset != len(data) {
		return errors.New("member groups missing directory primary/extra or complete END")
	}
	return nil
}

func TestStockNSLCDClientContainer(t *testing.T) {
	id := os.Getenv("ADBIND_NSLCD_CLIENT_CONTAINER")
	if id == "" {
		t.Skip("isolated original nslcd public-libc helper")
	}
	if _, err := os.Stat("/.dockerenv"); err != nil {
		t.Fatal("never bind a host nslcd socket")
	}
	info, ok := debug.ReadBuildInfo()
	if !ok || nslcdHasRace(info.Settings) != (os.Getenv("ADBIND_NSLCD_NESTED_RACE") == "true") {
		t.Fatal("running nested responder is not the promised race build")
	}
	inventory := nslcdReadClients(t, "/nslcd-inventory.json")
	var tuple nslcdClientTuple
	for _, item := range inventory.Tuples {
		if item.ID == id {
			tuple = item
		}
	}
	if tuple.ID == "" {
		t.Fatal("unfrozen original nslcd profile")
	}
	nslcdHash(t, filepath.Join("/original", tuple.ModulePath), tuple.ModuleSHA256, tuple.ELFClass)
	if err := os.WriteFile("/work/client.c", []byte(nslcdPublicClient), 0o600); err != nil {
		t.Fatal(err)
	}
	args := []string{"-std=c11", "-Wall", "-Wextra", "-Werror", "-fuse-ld=bfd", "/work/client.c", "-o", "/work/client"}
	if tuple.ELFClass == 1 {
		args = append([]string{"-m32"}, args...)
	}
	command := exec.CommandContext(t.Context(), "/usr/bin/gcc", args...)
	command.Env = append(os.Environ(), "TMPDIR=/work")
	if out, err := command.CombinedOutput(); err != nil {
		t.Fatalf("compile public nslcd caller: %v\n%s", err, out)
	}
	data, err := os.ReadFile("/work/client")
	if err != nil || len(data) < 5 || int(data[4]) != tuple.ELFClass {
		t.Fatal("public nslcd caller ELF ABI mismatch", err)
	}
	unused, backend := querytest.New(t)
	unused.Retire()
	querytest.ExpandEnumeration(backend)
	var phase atomic.Int32
	const (
		normal int32 = iota
		outage
		denied
		busy
		corrupt
		tooLarge
		timedOut
		lateFailure
		invalid
		oversized
		lateMissing
		earlyNotFound
		lateEnumNotFound
		emptyEnum
	)
	failure := func(ctx context.Context) error {
		switch phase.Load() {
		case outage:
			return errors.New("original-client fixture provider unavailable")
		case denied:
			return &identityquery.Error{Code: identityquery.Denied, Cause: errors.New("denied")}
		case busy:
			return &identityquery.Error{Code: identityquery.Busy, Cause: errors.New("busy")}
		case corrupt:
			return persist.ErrCorrupt
		case tooLarge:
			return &identityquery.Error{Code: identityquery.TooLarge, Cause: errors.New("too large")}
		case timedOut:
			<-ctx.Done()
			return ctx.Err()
		case earlyNotFound:
			return &identityquery.Error{Code: identityquery.NotFound, Cause: errors.New("borrow unavailable before callback")}
		}
		return ctx.Err()
	}
	final := func(ctx context.Context) error {
		if phase.Load() == lateFailure {
			return errors.New("provider generation changed during query preflight")
		}
		return ctx.Err()
	}
	var enumSnapshots, enumLostChecks atomic.Int64
	checkpoint := func(ctx context.Context) (func(context.Context) error, error) {
		if phase.Load() == lateEnumNotFound {
			enumSnapshots.Add(1)
			var checks atomic.Int64
			return func(ctx context.Context) error {
				if checks.Add(1) > 1 {
					enumLostChecks.Add(1)
					return &identityquery.Error{Code: identityquery.NotFound, Cause: errors.New("durable enumeration checkpoint disappeared after complete snapshot")}
				}
				return ctx.Err()
			}, ctx.Err()
		}
		return final, ctx.Err()
	}
	providerName := func(name string) string {
		switch phase.Load() {
		case invalid:
			return "invalid\x00" + name
		case oversized:
			return strings.Repeat("x", 1<<20)
		}
		return name
	}
	service, err := identityquery.New([]identityquery.Scope{{
		DNSName: "example.test", Aliases: []string{"EXAMPLE"}, Primary: true, Checkpoint: checkpoint, DatabaseCheckpoint: checkpoint,
		Open: func(ctx context.Context) (identityquery.Backend, func() error) {
			view := *backend
			view.Context = ctx
			if phase.Load() == emptyEnum {
				view.Users = nil
				view.Groups = nil
			}
			return &view, func() error { return final(ctx) }
		},
		Services: func(ctx context.Context) ([]nssdb.Service, error) {
			return []nssdb.Service{
				{Name: providerName("lq-service"), Aliases: []string{"lq-service-alias"}, Port: 4242, Protocol: "tcp"},
				{Name: "lq-service", Aliases: []string{"lq-service-alias"}, Port: 4242, Protocol: "udp"},
				{Name: "lq-other-service", Port: 5353, Protocol: "udp"},
			}, ctx.Err()
		},
		Hosts: func(ctx context.Context) ([]nssdb.Host, error) {
			return []nssdb.Host{
				{Name: providerName("lq-host"), Aliases: []string{"lq-host-alias"}, Addresses: []netip.Addr{netip.MustParseAddr("192.0.2.17"), netip.MustParseAddr("2001:db8::17")}},
				{Name: "lq-ipv6-only", Addresses: []netip.Addr{netip.MustParseAddr("2001:db8::99")}},
				{Name: "lq-other-host", Addresses: []netip.Addr{netip.MustParseAddr("192.0.2.18")}},
			}, ctx.Err()
		},
		Networks: func(ctx context.Context) ([]nssdb.Network, error) {
			return []nssdb.Network{
				{Name: providerName("lq-network"), Aliases: []string{"lq-net-alias"}, Address: netip.MustParseAddr("192.0.2.0")},
				{Name: "lq-other-network", Address: netip.MustParseAddr("198.51.100.0")},
			}, ctx.Err()
		},
		Netgroups: func(ctx context.Context, name string) ([]netgroup.Triple, error) {
			triples := []netgroup.Triple{{Host: providerName("host1"), User: "alice", Domain: "example.test"}, {}, {Host: "-", User: "*", Domain: "-"}}
			switch name {
			case "normal":
				return triples, ctx.Err()
			case "strict":
				return triples[:1], ctx.Err()
			case "literal":
				return triples[2:], ctx.Err()
			case "nested":
				return append(triples, netgroup.Triple{Host: "nested-host", User: "bob", Domain: "nested.test"}), ctx.Err()
			case "empty":
				return []netgroup.Triple{}, ctx.Err()
			default:
				return nil, netgroup.ErrNotFound
			}
		},
	}})
	if err != nil {
		t.Fatal(err)
	}
	defer service.Retire()
	var borrows atomic.Int64
	borrow := func(ctx context.Context, read func(context.Context, *identityquery.Service) error) error {
		borrows.Add(1)
		if failureErr := failure(ctx); failureErr != nil {
			return failureErr
		}
		if readErr := read(ctx, service); readErr != nil {
			return readErr
		}
		if phase.Load() == lateMissing {
			return errors.New("borrow generation/request fence failed after semantic absence")
		}
		return final(ctx)
	}
	options := Options{Enumeration: true, Netgroups: true, Services: true, Hosts: true, Networks: true}
	responder, err := NewWithOptions(id, borrow, netutil.Limits{RequestTimeout: 150 * time.Millisecond}, options)
	if err != nil {
		t.Fatal(err)
	}
	if responder.ConnectionReservation() <= 0 {
		t.Fatal("unbounded nslcd connection reservation")
	}
	var current atomic.Pointer[Responder]
	current.Store(responder)
	runtimeRoot, openErr := os.OpenRoot("/run")
	if openErr != nil {
		t.Fatal(openErr)
	}
	t.Cleanup(func() {
		if closeErr := runtimeRoot.Close(); closeErr != nil {
			t.Error(closeErr)
		}
	})
	if mkdirErr := runtimeRoot.MkdirAll("nslcd", 0o755); mkdirErr != nil {
		t.Fatal(mkdirErr)
	}
	listener, err := net.Listen("unix", "/run/nslcd/socket")
	if err != nil {
		t.Fatal(err)
	}
	if chmodErr := runtimeRoot.Chmod("nslcd/socket", 0o666); chmodErr != nil {
		t.Fatal(chmodErr)
	}
	ctx, cancel := context.WithCancel(t.Context())
	var wg sync.WaitGroup
	var actions sync.Map
	var writes [14]atomic.Int64
	var connections [14]atomic.Int64
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			conn, acceptErr := listener.Accept()
			if acceptErr != nil {
				return
			}
			p := phase.Load()
			connections[p].Add(1)
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer func() {
					if closeErr := conn.Close(); closeErr != nil && !errors.Is(closeErr, net.ErrClosed) {
						t.Errorf("close nslcd fixture connection: %v", closeErr)
					}
				}()
				tracked := &nslcdClientConn{Conn: conn, requests: &actions, writes: &writes[p]}
				_ = current.Load().Serve(ctx, tracked)
				if len(tracked.membership) > 0 {
					if membershipErr := nslcdCheckMembership(tracked.membership); membershipErr != nil {
						t.Error(membershipErr)
					}
				}
			}()
		}
	}()
	defer func() { cancel(); _ = listener.Close(); <-done; wg.Wait() }()
	run := func(t *testing.T, uid uint32, mode string) {
		t.Helper()
		var command *exec.Cmd
		switch mode {
		case "alternate-primary":
			command = exec.CommandContext(ctx, "/work/client", "alternate-primary")
		case "full":
			command = exec.CommandContext(ctx, "/work/client", "full")
		case "failure":
			command = exec.CommandContext(ctx, "/work/client", "failure")
		case "missing-final-failure":
			command = exec.CommandContext(ctx, "/work/client", "missing-final-failure")
		case "enum-checkpoint-failure":
			command = exec.CommandContext(ctx, "/work/client", "enum-checkpoint-failure")
		case "empty-enum":
			command = exec.CommandContext(ctx, "/work/client", "empty-enum")
		case "optional-failure":
			command = exec.CommandContext(ctx, "/work/client", "optional-failure")
		default:
			t.Fatalf("unknown nslcd oracle mode %q", mode)
		}
		command.Env = append(os.Environ(), "ADBIND_NSLCD_EXPECT_LIBC="+tuple.Libc)
		if uid != 0 {
			command.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uid, Gid: uid}}
		}
		output, commandErr := command.CombinedOutput()
		t.Logf("profile=%s uid=%d mode=%s nested-race=%t\n%s", id, uid, mode, nslcdHasRace(info.Settings), output)
		if commandErr != nil {
			t.Fatalf("original public nslcd libc client: %v", commandErr)
		}
	}
	t.Run("alternate-caller-primary", func(t *testing.T) {
		for _, uid := range []uint32{0, 65534} {
			run(t, uid, "alternate-primary")
		}
	})
	for _, uid := range []uint32{0, 65534} {
		run(t, uid, "full")
	}
	t.Run("concurrent-public-callers", func(t *testing.T) {
		for range 3 {
			t.Run("client", func(t *testing.T) { t.Parallel(); run(t, 65534, "full") })
		}
	})
	for _, test := range []struct {
		name  string
		phase int32
	}{
		{"outage", outage}, {"denied", denied}, {"busy", busy}, {"corrupt", corrupt}, {"too-large", tooLarge}, {"timeout", timedOut}, {"late-preflight-failure", lateFailure}, {"early-borrow-notfound-is-unavailable", earlyNotFound},
	} {
		t.Run(test.name, func(t *testing.T) {
			phase.Store(test.phase)
			for _, uid := range []uint32{0, 65534} {
				run(t, uid, "failure")
			}
			wg.Wait()
			if connections[test.phase].Load() == 0 || writes[test.phase].Load() != 0 {
				t.Fatalf("failure must be EOF-only, not successful absence/partial enum: connections=%d bytes=%d", connections[test.phase].Load(), writes[test.phase].Load())
			}
		})
	}
	t.Run("missing-lookup-final-borrow-fence", func(t *testing.T) {
		phase.Store(lateMissing)
		for _, uid := range []uint32{0, 65534} {
			run(t, uid, "missing-final-failure")
		}
		wg.Wait()
		if connections[lateMissing].Load() != 24 || writes[lateMissing].Load() != 0 {
			t.Fatalf("missing lookup bypassed final borrow fence: connections=%d bytes=%d", connections[lateMissing].Load(), writes[lateMissing].Load())
		}
	})
	t.Run("late-enumeration-checkpoint-notfound-is-unavailable", func(t *testing.T) {
		phase.Store(lateEnumNotFound)
		for _, uid := range []uint32{0, 65534} {
			run(t, uid, "enum-checkpoint-failure")
		}
		wg.Wait()
		if connections[lateEnumNotFound].Load() != 4 || writes[lateEnumNotFound].Load() != 0 || enumSnapshots.Load() != 4 || enumLostChecks.Load() != 4 {
			t.Fatalf("late enum checkpoint failure became absence: connections=%d bytes=%d snapshots=%d page-check-failures=%d",
				connections[lateEnumNotFound].Load(), writes[lateEnumNotFound].Load(), enumSnapshots.Load(), enumLostChecks.Load())
		}
	})
	t.Run("genuine-empty-complete-enumeration-is-end", func(t *testing.T) {
		phase.Store(emptyEnum)
		for _, uid := range []uint32{0, 65534} {
			run(t, uid, "empty-enum")
		}
		wg.Wait()
		if connections[emptyEnum].Load() != 4 || writes[emptyEnum].Load() != 48 {
			t.Fatalf("complete empty inventory must emit four header+END replies: connections=%d bytes=%d", connections[emptyEnum].Load(), writes[emptyEnum].Load())
		}
	})
	for _, test := range []struct {
		name  string
		phase int32
	}{{"invalid-provider-string", invalid}, {"oversized-provider-string", oversized}} {
		t.Run(test.name, func(t *testing.T) {
			phase.Store(test.phase)
			run(t, 65534, "optional-failure")
			wg.Wait()
			if connections[test.phase].Load() == 0 || writes[test.phase].Load() != 0 {
				t.Fatal("invalid optional provider emitted a success prefix")
			}
		})
	}
	phase.Store(normal)
	disabled, err := New(id, borrow, netutil.Limits{RequestTimeout: 150 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	current.Store(disabled)
	before := borrows.Load()
	run(t, 65534, "optional-failure")
	wg.Wait()
	if borrows.Load() != before {
		t.Fatal("disabled nslcd optional families borrowed the provider")
	}
	restarted, err := NewWithOptions(id, borrow, netutil.Limits{RequestTimeout: 150 * time.Millisecond}, options)
	if err != nil {
		t.Fatal(err)
	}
	current.Store(restarted)
	run(t, 65534, "full")
	for _, action := range []uint32{0x80001, 0x80002, 0x80008, 0x40001, 0x40002, 0x40006, 0x40008, 0x50001, 0x50002, 0x50008, 0x60001, 0x70001, 0x70002, 0x70008, 0xb0001, 0xb0002, 0xb0008} {
		count, _ := actions.Load(action)
		counter, ok := count.(*atomic.Int64)
		if !ok || counter == nil || counter.Load() == 0 {
			t.Errorf("original public client did not issue action %#x", action)
		}
	}
	if borrows.Load() == 0 {
		t.Fatal("original clients never borrowed the configured provider")
	}
	t.Logf("all 17 original public actions observed; ELF=%d nested-race=%t; EOF-only failures and complete enum preflight verified", tuple.ELFClass, nslcdHasRace(info.Settings))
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
