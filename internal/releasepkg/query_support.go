package releasepkg

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path"
	"slices"

	"github.com/otuschhoff/adbind/pkg/protocol"
)

const (
	// QuerySupportFile names the generated offline client-support qualification document.
	QuerySupportFile   = "LINUX_QUERY_SUPPORT.json"
	queryReferenceRoot = "pkg/protocol/testdata/query_profiles/"
	querySupportStatus = "offline-original-client-query-support-not-live-certification"
)

type queryClient struct {
	Available bool   `json:"available"`
	Version   string `json:"version,omitempty"`
	SHA256    string `json:"sha256,omitempty"`
}

type queryTuple struct {
	ID               string            `json:"id"`
	Distro           string            `json:"distro"`
	ClientABI        string            `json:"client_abi"`
	Libc             string            `json:"libc"`
	Samba            string            `json:"samba"`
	SSSD             string            `json:"sssd"`
	WinbindInterface int               `json:"winbind_interface"`
	NSSErrorMode     string            `json:"nss_error_mode"`
	ReferenceSHA256  string            `json:"reference_sha256"`
	BinarySHA256     map[string]string `json:"binary_sha256"`
	NSLCD            queryClient       `json:"nslcd"`
	UserDB           queryClient       `json:"userdb"`
}

type querySupport struct {
	Schema              int            `json:"schema"`
	Status              string         `json:"status"`
	Server              string         `json:"server"`
	QueryOnly           bool           `json:"query_only"`
	BootedHostQualified bool           `json:"booted_host_qualified"`
	LiveADQualified     bool           `json:"live_ad_qualified"`
	NSCD                string         `json:"nscd"`
	CoreOperations      []string       `json:"core_operations"`
	Limits              map[string]int `json:"limits"`
	Tuples              []queryTuple   `json:"tuples"`
}

func queryLimits() map[string]int {
	return map[string]int{
		"winbind_max_request_extra_bytes": protocol.NativeWinbindMaxExtra,
		"sssd_max_packet_bytes":           protocol.SSSDMaxPacket,
		"nslcd_max_string_bytes":          protocol.NSLCDMaxString,
		"nslcd_max_response_bytes":        protocol.NSLCDMaxResponse,
		"userdb_max_request_bytes":        protocol.UserDBMaxRequest,
		"userdb_max_response_bytes":       protocol.UserDBMaxResponse,
	}
}

func queryReadJSON(root *os.Root, name string, value any) ([]byte, error) {
	body, err := read(root, name, maxOperatorBytes)
	if err != nil {
		return nil, err
	}
	if jsonErr := json.Unmarshal(body, value); jsonErr != nil {
		return nil, fmt.Errorf("%s: %w", name, jsonErr)
	}
	return body, nil
}

func queryClients(root *os.Root, kind string) (map[string]queryClient, error) {
	var inventory struct {
		Schema int `json:"schema"`
		Tuples []struct {
			ID, Version  string
			ModuleSHA256 string                  `json:"module_sha256"`
			UserDBCTL    struct{ SHA256 string } `json:"userdbctl"`
		} `json:"tuples"`
	}
	if _, err := queryReadJSON(root, queryReferenceRoot+kind+"_clients.json", &inventory); err != nil {
		return nil, err
	}
	expected := map[string]string{}
	if kind == "nslcd" {
		for _, profile := range protocol.NSLCDProfiles() {
			expected[profile.ID()] = profile.Version()
		}
	} else {
		for _, profile := range protocol.UserDBProfiles() {
			expected[profile.ID()] = profile.Version()
		}
	}
	if inventory.Schema != 1 || len(inventory.Tuples) != len(expected) {
		return nil, fmt.Errorf("incomplete %s original-client inventory", kind)
	}
	clients := make(map[string]queryClient, len(inventory.Tuples))
	for _, tuple := range inventory.Tuples {
		digest := tuple.ModuleSHA256
		if kind == "userdb" {
			digest = tuple.UserDBCTL.SHA256
		}
		if expected[tuple.ID] != tuple.Version || tuple.Version == "" || clients[tuple.ID].Available || !queryDigest(digest) {
			return nil, fmt.Errorf("invalid %s original-client tuple %s", kind, tuple.ID)
		}
		clients[tuple.ID] = queryClient{Available: true, Version: tuple.Version, SHA256: digest}
	}
	return clients, nil
}

func queryDigest(value string) bool {
	digest, err := hex.DecodeString(value)
	return err == nil && len(digest) == sha256.Size && hex.EncodeToString(digest) == value
}

// QuerySupport exports only public tuple metadata, never local evidence paths,
// raw traces, extracted package trees or caller-supplied qualification claims.
func QuerySupport(sourceDir string) ([]byte, error) {
	root, err := os.OpenRoot(sourceDir)
	if err != nil {
		return nil, fmt.Errorf("open source for query catalog generation: %w", err)
	}
	body, err := buildQuerySupport(root)
	return body, finishReleaseRoot(root, "query catalog source", err)
}

type queryReference struct {
	Libc, Samba, SSSD string
	Binaries          map[string]struct{ SHA256 string }
}

func queryBinaryNames() [6]string {
	return [6]string{"libc", "nss_sss", "nss_winbind", "sssd", "wbinfo", "winbindd"}
}

func readQueryReference(root *os.Root, id, artifact, digest string) (queryReference, map[string]string, error) {
	var reference queryReference
	body, err := queryReadJSON(root, queryReferenceRoot+artifact, &reference)
	if err != nil {
		return queryReference{}, nil, err
	}
	if digestHex(body) != digest {
		return queryReference{}, nil, fmt.Errorf("frozen query reference digest mismatch: %s", id)
	}
	names := queryBinaryNames()
	binaries := make(map[string]string, len(names))
	for _, name := range names {
		digest := reference.Binaries[name].SHA256
		if !queryDigest(digest) {
			return queryReference{}, nil, fmt.Errorf("missing original %s digest for %s", name, id)
		}
		binaries[name] = digest
	}
	return reference, binaries, nil
}

type queryCatalogProfile struct {
	ID, Distro, Artifact, SHA256 string
	ClientABI                    string `json:"client_abi"`
	ServerABI                    string `json:"server_abi"`
	NSSErrorMode                 string `json:"nss_error_mode"`
}

func buildQueryTuple(root *os.Root, entry queryCatalogProfile, seen map[string]bool, nslcd, userdb map[string]queryClient) (queryTuple, error) {
	profile, profileErr := protocol.NativeWinbindProfileByID(entry.ID)
	if profileErr != nil {
		return queryTuple{}, fmt.Errorf("resolve catalog winbind profile: %w", profileErr)
	}
	if seen[entry.ID] || entry.ClientABI != profile.ClientABI() || entry.ServerABI != "amd64" ||
		entry.Distro == "" || entry.Artifact != entry.ID+".json" || path.Base(entry.Artifact) != entry.Artifact ||
		!queryDigest(entry.SHA256) {
		return queryTuple{}, fmt.Errorf("invalid frozen query profile %s", entry.ID)
	}
	seen[entry.ID] = true
	reference, binaries, referenceErr := readQueryReference(root, entry.ID, entry.Artifact, entry.SHA256)
	if referenceErr != nil {
		return queryTuple{}, referenceErr
	}
	return queryTuple{
		ID: entry.ID, Distro: entry.Distro, ClientABI: entry.ClientABI,
		Libc: reference.Libc, Samba: reference.Samba, SSSD: reference.SSSD,
		WinbindInterface: profile.InterfaceVersion(), NSSErrorMode: entry.NSSErrorMode,
		ReferenceSHA256: entry.SHA256, BinarySHA256: binaries,
		NSLCD: nslcd[entry.ID], UserDB: userdb[entry.ID],
	}, nil
}

func buildQuerySupport(root *os.Root) ([]byte, error) {
	var catalog struct {
		Schema   int
		Status   string
		Profiles []queryCatalogProfile
	}
	if _, catalogErr := queryReadJSON(root, queryReferenceRoot+"catalog.json", &catalog); catalogErr != nil {
		return nil, catalogErr
	}
	if catalog.Schema != 1 || catalog.Status != "frozen-query-fixtures-not-runtime-support" ||
		len(catalog.Profiles) != len(protocol.NativeWinbindProfiles()) {
		return nil, errors.New("incomplete frozen query profile catalog")
	}
	nslcd, err := queryClients(root, "nslcd")
	if err != nil {
		return nil, err
	}
	userdb, err := queryClients(root, "userdb")
	if err != nil {
		return nil, err
	}
	result := querySupport{
		Schema: 1, Status: querySupportStatus, Server: "linux/amd64",
		QueryOnly: true, NSCD: "deferred", CoreOperations: []string{"passwd", "group", "membership"}, Limits: queryLimits(),
		Tuples: make([]queryTuple, 0, len(catalog.Profiles)),
	}
	seen := make(map[string]bool, len(catalog.Profiles))
	for _, entry := range catalog.Profiles {
		tuple, tupleErr := buildQueryTuple(root, entry, seen, nslcd, userdb)
		if tupleErr != nil {
			return nil, tupleErr
		}
		result.Tuples = append(result.Tuples, tuple)
	}
	slices.SortFunc(result.Tuples, func(a, b queryTuple) int { return cmp.Compare(a.ID, b.ID) })
	body, err := json.MarshalIndent(result, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("encode query support catalog: %w", err)
	}
	body = append(body, '\n')
	if err := validateQuerySupport(body); err != nil {
		return nil, err
	}
	return body, nil
}

func validateQuerySupport(body []byte) error {
	if err := safeText(body); err != nil {
		return err
	}
	var result querySupport
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&result); err != nil {
		return fmt.Errorf("decode query support catalog: %w", err)
	}
	var extra json.RawMessage
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		return errors.New("query support contains trailing records")
	}
	if result.Schema != 1 || result.Status != querySupportStatus || result.Server != "linux/amd64" ||
		!result.QueryOnly || result.BootedHostQualified || result.LiveADQualified || result.NSCD != "deferred" ||
		!slices.Equal(result.CoreOperations, []string{"passwd", "group", "membership"}) ||
		len(result.Tuples) != len(protocol.NativeWinbindProfiles()) {
		return errors.New("query support overclaims qualification or omits required profiles")
	}
	if !maps.Equal(queryLimits(), result.Limits) {
		return errors.New("query support limits differ from maintained protocol limits")
	}
	previous := ""
	for _, tuple := range result.Tuples {
		if err := validateQueryTuple(tuple, previous); err != nil {
			return err
		}
		previous = tuple.ID
	}
	canonical, err := json.MarshalIndent(result, "", "  ")
	if err != nil {
		return fmt.Errorf("encode canonical query support catalog: %w", err)
	}
	if !bytes.Equal(body, append(canonical, '\n')) {
		return errors.New("query support must be canonical JSON")
	}
	return nil
}

func validateQueryTuple(tuple queryTuple, previous string) error {
	profile, err := protocol.NativeWinbindProfileByID(tuple.ID)
	if err != nil {
		return fmt.Errorf("verify catalog winbind profile: %w", err)
	}
	sssd, err := protocol.SSSDProfileByID(tuple.ID)
	if err != nil {
		return fmt.Errorf("verify catalog SSSD profile: %w", err)
	}
	names := queryBinaryNames()
	if tuple.ID <= previous || tuple.ClientABI != profile.ClientABI() ||
		tuple.WinbindInterface != profile.InterfaceVersion() || tuple.SSSD != sssd.Version() ||
		(tuple.NSSErrorMode != "errno-preserving" && tuple.NSSErrorMode != "default-nss-plugin") ||
		tuple.Distro == "" || tuple.Libc == "" || tuple.Samba == "" || !queryDigest(tuple.ReferenceSHA256) ||
		len(tuple.BinarySHA256) != len(names) {
		return fmt.Errorf("invalid published query tuple %s", tuple.ID)
	}
	for _, name := range names {
		if !queryDigest(tuple.BinarySHA256[name]) {
			return fmt.Errorf("missing published artifact digest %s/%s", tuple.ID, name)
		}
	}
	nslcd, nslcdErr := protocol.NSLCDProfileByID(tuple.ID)
	userdb, userdbErr := protocol.UserDBProfileByID(tuple.ID)
	if !validQueryClient(tuple.NSLCD, nslcd.Version(), nslcdErr == nil) ||
		!validQueryClient(tuple.UserDB, userdb.Version(), userdbErr == nil) {
		return fmt.Errorf("incorrect extension qualification for %s", tuple.ID)
	}
	return nil
}

func validQueryClient(client queryClient, version string, known bool) bool {
	if !known {
		return client == (queryClient{})
	}
	return client.Available && client.Version == version && queryDigest(client.SHA256)
}

// VerifyQuerySupport checks that the generated client-support document matches the source tree.
func VerifyQuerySupport(sourceDir string) error {
	expected, err := QuerySupport(sourceDir)
	if err != nil {
		return err
	}
	root, err := os.OpenRoot(sourceDir)
	if err != nil {
		return fmt.Errorf("open source for query catalog verification: %w", err)
	}
	actual, err := read(root, QuerySupportFile, maxOperatorBytes)
	if err = finishReleaseRoot(root, "query catalog verification source", err); err != nil {
		return err
	}
	if !bytes.Equal(actual, expected) {
		return errors.New("query support is stale; regenerate with release-package -query-support")
	}
	return nil
}
