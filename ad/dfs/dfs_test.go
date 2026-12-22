package dfs_test

import (
	"context"
	"encoding/binary"
	"errors"
	"slices"
	"testing"
	"unicode/utf16"

	"github.com/otuschhoff/adbind/ad/dfs"
	"github.com/otuschhoff/adbind/ad/directory"
	adldap "github.com/otuschhoff/adbind/ad/ldap"
	"github.com/otuschhoff/adbind/ad/schema"
)

func TestTargetListDecodeEncodeRoundTrip(t *testing.T) {
	t.Parallel()

	input := []dfs.Target{
		{Path: `\\files.example.com\projects\team`, State: "online", PriorityClass: "sitecostnormal", PriorityRank: 1},
		{Path: `\\files2.example.com\projects\team`, State: "offline"},
	}
	encoded, err := dfs.EncodeTargetList(input)
	if err != nil {
		t.Fatalf("EncodeTargetList: %v", err)
	}
	got := dfs.DecodeTargetList(encoded)
	if len(got) != 2 {
		t.Fatalf("DecodeTargetList len = %d, want 2 (%#v)", len(got), got)
	}
	if got[0].Path != input[0].Path || got[0].Host != "files.example.com" || got[0].Share != "projects" || got[0].SubPath != "team" || got[0].State != "online" || got[0].PriorityRank != 1 {
		t.Fatalf("target[0] = %#v", got[0])
	}
	if got[1].Path != input[1].Path || got[1].State != "offline" {
		t.Fatalf("target[1] = %#v", got[1])
	}

	// Verify 8-byte header UTF-16LE XML blob (as seen in AD msDFS-TargetListv2).
	xmlStr := `<targets xmlns="http://schemas.microsoft.com/dfs/2007/03/dfsTargetList"><target>\\srv.example.com\share\sub</target></targets>`
	words := utf16.Encode([]rune(xmlStr))
	blob := make([]byte, 8+len(words)*2)
	for i, w := range words {
		binary.LittleEndian.PutUint16(blob[8+i*2:], w)
	}
	paths := dfs.DecodeTargetPaths(blob)
	if !slices.Equal(paths, []string{`\\srv.example.com\share\sub`}) {
		t.Fatalf("DecodeTargetPaths(8-byte header) = %#v", paths)
	}

	// Plain UNC string (remoteServerName).
	if plain := dfs.DecodeTargetPaths([]byte(`\\dc1.example.com\Projects`)); !slices.Equal(plain, []string{`\\dc1.example.com\Projects`}) {
		t.Fatalf("DecodeTargetPaths(plain) = %#v", plain)
	}

	// Reject non-UNC target on encode.
	if _, encErr := dfs.EncodeTargetList([]dfs.Target{{Path: "/not/unc"}}); !errors.Is(encErr, dfs.ErrMalformed) {
		t.Fatalf("expected ErrMalformed for non-UNC target, got %v", encErr)
	}
	// Reject control characters in State or PriorityClass.
	if _, encErr := dfs.EncodeTargetList([]dfs.Target{{Path: `\\srv\share`, State: "on\x00line"}}); !errors.Is(encErr, dfs.ErrMalformed) {
		t.Fatalf("expected ErrMalformed for control char in State, got %v", encErr)
	}
	if _, encErr := dfs.EncodeTargetList([]dfs.Target{{Path: `\\srv\share`, PriorityClass: "site\x07"}}); !errors.Is(encErr, dfs.ErrMalformed) {
		t.Fatalf("expected ErrMalformed for control char in PriorityClass, got %v", encErr)
	}
	// Reject oversized target list blobs without unbounded allocation.
	if oversized := dfs.DecodeTargetList(make([]byte, (1<<20)+1)); len(oversized) != 0 {
		t.Fatalf("expected nil/empty for oversized target list, got %d targets", len(oversized))
	}
	// Non-BMP Unicode characters round-trip through UTF-16LE surrogate pairs.
	nonBMP := []dfs.Target{{Path: `\\srv.example.com\share\📁docs`, State: "online"}}
	encNonBMP, err := dfs.EncodeTargetList(nonBMP)
	if err != nil {
		t.Fatalf("EncodeTargetList(non-BMP): %v", err)
	}
	if decNonBMP := dfs.DecodeTargetList(encNonBMP); len(decNonBMP) != 1 || decNonBMP[0].Path != nonBMP[0].Path {
		t.Fatalf("DecodeTargetList(non-BMP) = %#v, want %#v", decNonBMP, nonBMP)
	}
}

func TestPathAndDNHelpers(t *testing.T) {
	t.Parallel()

	if parts := dfs.SplitPath(`\Engineering/Team\`); !slices.Equal(parts, []string{"Engineering", "Team"}) {
		t.Fatalf("SplitPath = %#v", parts)
	}
	host, share, sub := dfs.SplitUNC(`\\files.example.com\projects\a\b`)
	if host != "files.example.com" || share != "projects" || sub != `a\b` {
		t.Fatalf("SplitUNC = (%q, %q, %q)", host, share, sub)
	}
	if ns := dfs.NamespaceFromLinkDN("CN=link-guid,CN=Projects,CN=Dfs-Configuration,CN=System,DC=example,DC=com"); ns != "Projects" {
		t.Fatalf("NamespaceFromLinkDN = %q", ns)
	}
}

type fakeLDAP struct {
	queries   []adldap.SearchRequest
	responses [][]adldap.Entry
	mutations []adldap.MutationRequest
}

func (f *fakeLDAP) Query(_ context.Context, req adldap.SearchRequest) ([]adldap.Entry, error) {
	idx := len(f.queries)
	f.queries = append(f.queries, req)
	if idx < len(f.responses) {
		return f.responses[idx], nil
	}
	return nil, nil
}

func (f *fakeLDAP) Mutate(_ context.Context, req adldap.MutationRequest) (adldap.MutationResult, error) {
	f.mutations = append(f.mutations, req)
	return adldap.MutationResult{Outcome: adldap.MutationApplied}, nil
}

func attr(name string, values ...[]byte) adldap.Attribute {
	return adldap.Attribute{Name: name, Values: values}
}

func TestLDAPListGetAndMutations(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	nsDN := "CN=Projects,CN=Dfs-Configuration,CN=System,DC=example,DC=com"
	linkDN := "CN=link-1,CN=Projects,CN=Dfs-Configuration,CN=System,DC=example,DC=com"
	targetBlob, err := dfs.EncodeTargetList([]dfs.Target{{Path: `\\files.example.com\projects\team`}})
	if err != nil {
		t.Fatalf("EncodeTargetList: %v", err)
	}

	nsEntry := adldap.Entry{
		DN: nsDN,
		Attributes: []adldap.Attribute{
			attr(schema.AttrObjectClass, []byte("top"), []byte(schema.ObjectClassMSDFSNamespaceV2)),
			attr(schema.AttrCN, []byte("Projects")),
			attr(schema.AttrRemoteServerName, []byte(`\\dc1.example.com\Projects`)),
			attr(schema.AttrMSDFSTTL, []byte("300")),
		},
	}
	linkEntry := adldap.Entry{
		DN: linkDN,
		Attributes: []adldap.Attribute{
			attr(schema.AttrObjectClass, []byte("top"), []byte(schema.ObjectClassMSDFSLinkV2)),
			attr(schema.AttrMSDFSLinkPathV2, []byte(`\Engineering\Team`)),
			attr(schema.AttrMSDFSTargetListV2, targetBlob),
			attr(schema.AttrMSDFSCommentV2, []byte("Team share")),
			attr(schema.AttrMSDFSTTL, []byte("1800")),
		},
	}

	fake := &fakeLDAP{
		responses: [][]adldap.Entry{
			{nsEntry},   // ListNamespaces
			{nsEntry},   // GetNamespace -> namespace
			{linkEntry}, // GetNamespace -> ListLinks
		},
	}

	list, err := dfs.ListNamespaces(ctx, fake, "DC=example,DC=com", "example.com")
	if err != nil || len(list) != 1 || list[0].Version != 2 || list[0].DFSPath != `\\example.com\Projects` {
		t.Fatalf("ListNamespaces = %#v, %v", list, err)
	}

	ns, err := dfs.GetNamespace(ctx, fake, "DC=example,DC=com", "example.com", "Projects")
	if err != nil || len(ns.Links) != 1 || ns.Links[0].DFSPath != `\\example.com\Projects\Engineering\Team` {
		t.Fatalf("GetNamespace = %#v, %v", ns, err)
	}
	if !slices.Equal(ns.Links[0].TargetPaths, []string{`\\files.example.com\projects\team`}) {
		t.Fatalf("Link.TargetPaths = %#v", ns.Links[0].TargetPaths)
	}

	if err := dfs.SetLinkTargets(ctx, fake, linkDN, []dfs.Target{{Path: `\\files2.example.com\projects\team`}}); err != nil {
		t.Fatalf("SetLinkTargets: %v", err)
	}
	if err := dfs.SetLinkComment(ctx, fake, linkDN, "Updated"); err != nil {
		t.Fatalf("SetLinkComment: %v", err)
	}
	if err := dfs.SetLinkTTL(ctx, fake, linkDN, 600); err != nil {
		t.Fatalf("SetLinkTTL: %v", err)
	}
	if err := dfs.DeleteLink(ctx, fake, linkDN); err != nil {
		t.Fatalf("DeleteLink: %v", err)
	}
	if len(fake.mutations) != 4 || fake.mutations[3].Operation != adldap.MutationDelete {
		t.Fatalf("mutations = %#v", fake.mutations)
	}

	empty := &fakeLDAP{}
	if _, err := dfs.GetNamespace(ctx, empty, "DC=example,DC=com", "example.com", "Missing"); !errors.Is(err, directory.ErrNotFound) {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}
}

func TestDecodeTargetListLeadingNULPrefix(t *testing.T) {
	t.Parallel()

	raw := append([]byte{0x00, 0x00, ' '}, []byte(`<targets><target state="2">\\files.example.com\share</target></targets>`)...)
	targets := dfs.DecodeTargetList(raw)
	if len(targets) != 1 || targets[0].Path != `\\files.example.com\share` {
		t.Fatalf("DecodeTargetList with leading NULs = %#v", targets)
	}

	entry := &adldap.Entry{
		DN: "CN=Projects,CN=Dfs-Configuration,CN=System,DC=example,DC=com",
		Attributes: []adldap.Attribute{
			{Name: schema.AttrCN, Values: [][]byte{[]byte("Projects")}},
		},
	}
	ns, err := dfs.DecodeNamespace(entry, `bad\domain`)
	if err != nil {
		t.Fatalf("DecodeNamespace: %v", err)
	}
	if ns.DFSPath != "" || ns.Domain != "" {
		t.Fatalf("expected sanitized empty domain/DFSPath for unsafe domain, got %+v", ns)
	}

	for _, bad := range []string{`\\`, `\\hostonly`, "\\\\host\\share\x00"} {
		if _, encErr := dfs.EncodeTargetList([]dfs.Target{{Path: bad}}); !errors.Is(encErr, dfs.ErrMalformed) {
			t.Fatalf("EncodeTargetList(%q) = %v, want ErrMalformed", bad, encErr)
		}
	}
}
