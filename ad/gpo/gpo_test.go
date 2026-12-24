package gpo_test

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io/fs"
	"strings"
	"testing"
	"testing/fstest"
	"unicode/utf16"

	"github.com/otuschhoff/adbind/ad/gpo"
)

func TestRegistryPOLStrictValidation(t *testing.T) {
	input := []gpo.RegistrySetting{{Key: `Software\A;B]C`, ValueName: "X;Y]Z", ValueData: "ok", Type: gpo.RegTypeSZ}}
	encoded, err := gpo.EncodeRegistryPOL(input)
	if err != nil {
		t.Fatal(err)
	}
	got, err := gpo.ParseRegistryPOLStrict(encoded, gpo.ScopeComputer)
	if err != nil || len(got) != 1 || got[0].Key != input[0].Key || got[0].ValueName != input[0].ValueName {
		t.Fatalf("round trip: %+v, %v", got, err)
	}
	for _, malformed := range [][]byte{encoded[:len(encoded)-2], encoded[:7], append(encoded, 1)} {
		if got, err := gpo.ParseRegistryPOLStrict(malformed, gpo.ScopeComputer); !errors.Is(err, gpo.ErrMalformed) || got != nil {
			t.Fatalf("malformed file returned %+v, %v", got, err)
		}
		var details gpo.SYSVOLDetails
		if _, err := gpo.ParseFile("Machine/Registry.pol", malformed, &details); !errors.Is(err, gpo.ErrMalformed) {
			t.Fatalf("ParseFile did not report malformed policy: %v", err)
		}
	}
}

func TestGPPXMLStructuralLimits(t *testing.T) {
	for _, tc := range []struct {
		name  string
		count int
		valid bool
	}{
		{"at limit", gpo.MaxGPPXMLElements - 1, true},
		{"over limit", gpo.MaxGPPXMLElements, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data := []byte("<Drives>" + strings.Repeat("<Drive/>", tc.count) + "</Drives>")
			drives, err := gpo.ParseDrivesXML(data, gpo.ScopeUser)
			if tc.valid && (err != nil || len(drives) != tc.count) {
				t.Fatalf("got %d drives, %v", len(drives), err)
			}
			if !tc.valid && (!errors.Is(err, gpo.ErrMalformed) || drives != nil) {
				t.Fatalf("over-limit result = %d drives, %v", len(drives), err)
			}
		})
	}
	if _, err := gpo.ParseDrivesXML(make([]byte, gpo.MaxGPPXMLBytes+1), gpo.ScopeUser); !errors.Is(err, gpo.ErrMalformed) {
		t.Fatalf("oversized XML: %v", err)
	}
	atLimit := []byte("<Drives" + strings.Repeat(" x='y'", gpo.MaxGPPXMLAttributes) + "/>")
	if _, err := gpo.ParseDrivesXML(atLimit, gpo.ScopeUser); err != nil {
		t.Fatalf("attributes at limit: %v", err)
	}
	attributes := []byte("<Drives" + strings.Repeat(" x='y'", gpo.MaxGPPXMLAttributes+1) + "/>")
	if _, err := gpo.ParseDrivesXML(attributes, gpo.ScopeUser); !errors.Is(err, gpo.ErrMalformed) {
		t.Fatalf("too many attributes: %v", err)
	}
	quoted := []byte("<Drives note='" + strings.Repeat("=", gpo.MaxGPPXMLAttributes+1) + "'/>")
	if _, err := gpo.ParseDrivesXML(quoted, gpo.ScopeUser); err != nil {
		t.Fatalf("equals signs in an attribute value counted as attributes: %v", err)
	}
	commented := []byte("<!--" + strings.Repeat("x=y ", gpo.MaxGPPXMLAttributes+1) + "--><Drives/>")
	if _, err := gpo.ParseDrivesXML(commented, gpo.ScopeUser); err != nil {
		t.Fatalf("equals signs in a comment counted as attributes: %v", err)
	}
}

type sysvolTestStore struct {
	readDir  func(context.Context, string) ([]gpo.DirEntry, error)
	readFile func(context.Context, string) ([]byte, error)
}

func (s sysvolTestStore) ReadDir(ctx context.Context, path string) ([]gpo.DirEntry, error) {
	return s.readDir(ctx, path)
}

func (s sysvolTestStore) ReadFile(ctx context.Context, path string) ([]byte, error) {
	return s.readFile(ctx, path)
}

func TestFetchSYSVOLCancellationAndDirectoryBudget(t *testing.T) {
	const guid = "{31B2F340-016D-11D2-945F-00C04FB984F9}"
	ctx, cancel := context.WithCancel(t.Context())
	store := sysvolTestStore{
		readDir: func(context.Context, string) ([]gpo.DirEntry, error) {
			return []gpo.DirEntry{{Name: "last.txt"}}, nil
		},
		readFile: func(context.Context, string) ([]byte, error) {
			cancel()
			return nil, context.Canceled
		},
	}
	if _, err := gpo.FetchSYSVOL(ctx, store, "example.com", guid); !errors.Is(err, context.Canceled) {
		t.Fatalf("lost cancellation: %v", err)
	}
	store.readDir = func(_ context.Context, path string) ([]gpo.DirEntry, error) {
		if strings.HasSuffix(path, guid) {
			return []gpo.DirEntry{{Name: "subdir", IsDir: true}}, nil
		}
		return nil, context.DeadlineExceeded
	}
	if _, err := gpo.FetchSYSVOL(t.Context(), store, "example.com", guid); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("lost subdirectory deadline: %v", err)
	}
	for _, tc := range []struct {
		count     int
		truncated bool
	}{{8192, false}, {8193, true}} {
		var reads int
		store.readDir = func(_ context.Context, path string) ([]gpo.DirEntry, error) {
			reads++
			if !strings.HasSuffix(path, guid) {
				return nil, nil
			}
			entries := make([]gpo.DirEntry, tc.count)
			for i := range entries {
				entries[i] = gpo.DirEntry{Name: fmt.Sprintf("dir%d", i), IsDir: true}
			}
			return entries, nil
		}
		details, err := gpo.FetchSYSVOL(t.Context(), store, "example.com", guid)
		if err != nil || details.Truncated != tc.truncated || reads != 8193 || (tc.truncated && len(details.Warnings) == 0) {
			t.Fatalf("directory budget %d: reads=%d details=%+v err=%v", tc.count, reads, details, err)
		}
	}
}

type readDirOnlyFS struct{ fstest.MapFS }

func (readDirOnlyFS) Open(string) (fs.File, error) { return nil, fs.ErrPermission }

type nilStatFS struct{}

func (nilStatFS) Open(string) (fs.File, error) { return nilStatFile{strings.NewReader("payload")}, nil }

type nilStatFile struct{ *strings.Reader }

func (nilStatFile) Stat() (fs.FileInfo, error) { return nil, nil }
func (nilStatFile) Close() error               { return nil }

func TestFSStoreBoundedDirectoryRead(t *testing.T) {
	store := gpo.FSStore(fstest.MapFS{
		"dir/a": &fstest.MapFile{Data: []byte("ok")},
		"dir/b": &fstest.MapFile{},
		"dir/c": &fstest.MapFile{},
	})
	bounded, ok := store.(gpo.BoundedDirectoryReader)
	if !ok {
		t.Fatal("FSStore does not support bounded directory reads")
	}
	entries, err := bounded.ReadDirLimit(t.Context(), "//dir", 2)
	if err != nil || len(entries) != 2 {
		t.Fatalf("bounded read = %+v, %v", entries, err)
	}
	if _, limitErr := bounded.ReadDirLimit(t.Context(), "dir", 0); !errors.Is(limitErr, gpo.ErrMalformed) {
		t.Fatalf("invalid limit: %v", limitErr)
	}
	if _, dirReadErr := store.ReadFile(t.Context(), "dir"); dirReadErr == nil || !strings.Contains(dirReadErr.Error(), "directory") {
		t.Fatalf("expected directory error from ReadFile, got %v", dirReadErr)
	}
	if _, pathErr := store.ReadFile(t.Context(), "../secret"); !errors.Is(pathErr, gpo.ErrInvalidPath) {
		t.Fatalf("expected ErrInvalidPath for traversal, got %v", pathErr)
	}
	nilStat := gpo.FSStore(nilStatFS{})
	if got, statErr := nilStat.ReadFile(t.Context(), "file.txt"); statErr != nil || string(got) != "payload" {
		t.Fatalf("nil Stat() ReadFile = %q, %v", got, statErr)
	}
	if pf, parseErr := gpo.ParseFile("Machine/Preferences/Drives/Drives.xml", []byte("<Drives><Drive name='Z:'/></Drives>"), nil); parseErr != nil || pf.Scope != gpo.ScopeComputer || len(pf.DriveMaps) != 1 {
		t.Fatalf("ParseFile with nil details = %+v, %v", pf, parseErr)
	}
	fallback := gpo.FSStore(readDirOnlyFS{fstest.MapFS{
		"dir/a": &fstest.MapFile{},
		"dir/b": &fstest.MapFile{},
	}})
	bounded, ok = fallback.(gpo.BoundedDirectoryReader)
	if !ok {
		t.Fatal("fallback store does not support bounded directory reads")
	}
	entries, err = bounded.ReadDirLimit(t.Context(), "dir", 1)
	if err != nil || len(entries) != 1 {
		t.Fatalf("fallback read = %+v, %v", entries, err)
	}
}

func TestMetadataHelpers(t *testing.T) {
	t.Parallel()

	guid, err := gpo.NormalizeGUID("31b2f340-016d-11d2-945f-00c04fb984f9")
	if err != nil || guid != "{31B2F340-016D-11D2-945F-00C04FB984F9}" {
		t.Fatalf("NormalizeGUID = %q, %v", guid, err)
	}
	if _, err := gpo.NormalizeGUID("not-a-guid"); err == nil {
		t.Fatal("expected error for invalid GUID")
	}

	gotDN := gpo.ExtractGUIDFromDN("CN={31b2f340-016d-11d2-945f-00c04fb984f9},CN=Policies,CN=System,DC=example,DC=com")
	if gotDN != "{31B2F340-016D-11D2-945F-00C04FB984F9}" {
		t.Fatalf("ExtractGUIDFromDN = %q", gotDN)
	}

	if got := gpo.ExtensionName("{35378eac-683f-11d2-a89a-00c04fbbbfa2}"); got != "" {
		t.Fatalf("unexpected name for unknown GUID: %q", got)
	}
	if got := gpo.ExtensionName("{35378eac-683f-11d2-a89a-00c04fbbcfa2}"); got != "Administrative Templates (Registry)" {
		t.Fatalf("ExtensionName = %q", got)
	}

	exts := gpo.ParseExtensionNames("[{35378EAC-683F-11D2-A89A-00C04FBBCFA2}{0F6B957E-509E-11D1-A7CC-0000F87571E3}][{23A86326-6202-4A6B-9E85-24249172084C}{00000000-0000-0000-0000-000000000000}]")
	if len(exts) != 2 || exts[0].Name != "Administrative Templates (Registry)" || exts[1].Name != "Drive Maps (GPP)" {
		t.Fatalf("ParseExtensionNames = %#v", exts)
	}

	ver := gpo.CombineVersion(4, 12)
	u, c := gpo.SplitVersion(ver)
	if u != 4 || c != 12 {
		t.Fatalf("SplitVersion(%d) = (%d, %d)", ver, u, c)
	}

	rawLinks := "[LDAP://CN={31B2F340-016D-11D2-945F-00C04FB984F9},CN=Policies,CN=System,DC=example,DC=com;0][LDAP://CN={6AC1786C-016F-11D2-945F-00C04FB984F9},CN=Policies,CN=System,DC=example,DC=com;2]"
	links := gpo.ParseGPLink(rawLinks)
	if len(links) != 2 || !links[0].Enabled || links[0].Enforced || !links[1].Enabled || !links[1].Enforced || links[1].Order != 2 {
		t.Fatalf("ParseGPLink = %#v", links)
	}
	if mixed := gpo.ParseGPLink(strings.Replace(rawLinks, "[LDAP://", "[LdAp://", 1)); len(mixed) != 2 {
		t.Fatalf("ParseGPLink mixed case = %#v", mixed)
	}
	if formatted := gpo.FormatGPLink(links); formatted != rawLinks {
		t.Fatalf("FormatGPLink = %q, want %q", formatted, rawLinks)
	}
}

func TestRegistryPOLRoundTrip(t *testing.T) {
	t.Parallel()

	input := []gpo.RegistrySetting{
		{Key: `Software\Policies\Example`, ValueName: "Banner", ValueData: "Welcome", Type: "REG_SZ"},
		{Key: `Software\Policies\Example`, ValueName: "Timeout", ValueData: "300", Type: "REG_DWORD"},
		{Key: `Software\Policies\Example`, ValueName: "Raw", ValueData: "deadbeef", Type: "REG_BINARY"},
		{Key: `Software\Policies\Example`, ValueName: "Big", ValueData: "4294967297", Type: "REG_QWORD"},
	}
	encoded, err := gpo.EncodeRegistryPOL(input)
	if err != nil {
		t.Fatalf("EncodeRegistryPOL: %v", err)
	}
	got := gpo.ParseRegistryPOL(encoded, gpo.ScopeComputer)
	if len(got) != len(input) {
		t.Fatalf("ParseRegistryPOL len = %d, want %d", len(got), len(input))
	}
	for i, want := range input {
		if got[i].Key != want.Key || got[i].ValueName != want.ValueName || got[i].ValueData != want.ValueData || got[i].Type != want.Type || got[i].Hive != "HKLM" {
			t.Fatalf("entry %d = %#v, want %#v", i, got[i], want)
		}
	}
}

func TestINIParsersAndFormatGPTINI(t *testing.T) {
	t.Parallel()

	gptRaw := gpo.FormatGPTINI(gpo.CoreEngine{
		Version:     "65538",
		DisplayName: "Default Domain Policy",
		Flags:       "0",
	})
	core := gpo.ParseGPTINI(string(gptRaw))
	if core.Version != "65538" || core.DisplayName != "Default Domain Policy" || core.Flags != "0" {
		t.Fatalf("ParseGPTINI = %#v", core)
	}

	sec := gpo.ParseGptTmplINF("[System Access]\nMinimumPasswordLength = 12\n; comment\n")
	if len(sec) != 1 || sec[0].Section != "System Access" || sec[0].Key != "MinimumPasswordLength" || sec[0].Value != "12" {
		t.Fatalf("ParseGptTmplINF = %#v", sec)
	}

	scripts := gpo.ParseScriptsINI("[Logon]\n0CmdLine=login.bat\n0Parameters=/quiet\n", gpo.ScopeUser)
	if len(scripts) != 1 || scripts[0].Type != "Logon" || scripts[0].CmdLine != "login.bat" || scripts[0].Parameters != "/quiet" {
		t.Fatalf("ParseScriptsINI = %#v", scripts)
	}

	fr := gpo.ParseFolderRedirectionINI("[General]\nDocuments=\\\\files\\home\\%USERNAME%\n")
	if len(fr) != 1 || fr[0].Folder != "Documents" || fr[0].TargetPath != `\\files\home\%USERNAME%` {
		t.Fatalf("ParseFolderRedirectionINI = %#v", fr)
	}
}

func TestFetchSYSVOLWithFSStore(t *testing.T) {
	t.Parallel()

	guid := "{31B2F340-016D-11D2-945F-00C04FB984F9}"
	polBytes, err := gpo.EncodeRegistryPOL([]gpo.RegistrySetting{
		{Key: `Software\Policies\Corp`, ValueName: "Enabled", ValueData: "1", Type: "REG_DWORD"},
	})
	if err != nil {
		t.Fatalf("EncodeRegistryPOL: %v", err)
	}

	fsys := fstest.MapFS{
		"example.com/Policies/" + guid + "/GPT.INI": &fstest.MapFile{
			Data: []byte("[General]\r\nVersion=65537\r\ndisplayName=Corp Policy\r\n"),
		},
		"example.com/Policies/" + guid + "/Machine/Registry.pol": &fstest.MapFile{
			Data: polBytes,
		},
		"example.com/Policies/" + guid + "/User/Preferences/Drives/Drives.xml": &fstest.MapFile{
			Data: []byte(`<?xml version="1.0" encoding="utf-8"?><Drives><Drive name="H:" disabled="0"><Properties action="U" letter="H" path="\\files.example.com\home" label="Home" persistent="1"/><Filters><FilterGroup name="EXAMPLE\Staff"/></Filters></Drive></Drives>`),
		},
	}

	details, err := gpo.FetchSYSVOL(context.Background(), gpo.FSStore(fsys), "example.com", guid)
	if err != nil {
		t.Fatalf("FetchSYSVOL: %v", err)
	}
	if details.CoreEngine == nil || details.CoreEngine.Version != "65537" {
		t.Fatalf("CoreEngine = %#v", details.CoreEngine)
	}
	if len(details.RegistrySettings) != 1 || details.RegistrySettings[0].ValueName != "Enabled" {
		t.Fatalf("RegistrySettings = %#v", details.RegistrySettings)
	}
	if len(details.DriveMaps) != 1 || details.DriveMaps[0].Letter != "H:" || details.DriveMaps[0].FilterGroup != `EXAMPLE\Staff` {
		t.Fatalf("DriveMaps = %#v", details.DriveMaps)
	}
	if len(details.Files) != 3 {
		t.Fatalf("Files len = %d, want 3", len(details.Files))
	}
}

func TestUTF16BOMAndGPLinkCaseAndMultiSZ(t *testing.T) {
	t.Parallel()

	// UTF-16LE with BOM GptTmpl.inf (as produced by Windows SecEdit).
	infText := "[System Access]\r\nMinimumPasswordLength = 14\r\n"
	utf16BOM := make([]byte, 2+len(infText)*2)
	utf16BOM[0], utf16BOM[1] = 0xFF, 0xFE
	for i := range len(infText) {
		utf16BOM[2+i*2] = infText[i]
	}
	var details gpo.SYSVOLDetails
	file, err := gpo.ParseFile("Machine/Microsoft/Windows NT/SecEdit/GptTmpl.inf", utf16BOM, &details)
	if err != nil {
		t.Fatalf("ParseFile UTF-16LE BOM: %v", err)
	}
	if file.RawXML != "" {
		t.Fatalf("expected empty RawXML for INF file, got %q", file.RawXML)
	}
	if len(details.SecuritySettings) != 1 || details.SecuritySettings[0].Value != "14" {
		t.Fatalf("SecuritySettings = %#v", details.SecuritySettings)
	}

	// Case-insensitive [ldap://...] gPLink parsing.
	links := gpo.ParseGPLink("[ldap://CN={31B2F340-016D-11D2-945F-00C04FB984F9},CN=Policies,CN=System,DC=example,DC=com;2]")
	if len(links) != 1 || !links[0].Enforced || !links[0].Enabled {
		t.Fatalf("ParseGPLink lowercase prefix = %#v", links)
	}

	// REG_MULTI_SZ round-trip through EncodeRegistryPOL / ParseRegistryPOL.
	encoded, err := gpo.EncodeRegistryPOL([]gpo.RegistrySetting{
		{Key: `Software\Corp`, ValueName: "Servers", ValueData: "dc01\ndc02", Type: gpo.RegTypeMultiSZ},
	})
	if err != nil {
		t.Fatalf("EncodeRegistryPOL REG_MULTI_SZ: %v", err)
	}
	decoded := gpo.ParseRegistryPOL(encoded, gpo.ScopeComputer)
	if len(decoded) != 1 || decoded[0].Type != gpo.RegTypeMultiSZ || decoded[0].ValueData != "dc01\ndc02" {
		t.Fatalf("ParseRegistryPOL REG_MULTI_SZ = %#v", decoded)
	}

	// Section names containing ':' in scripts.ini.
	scripts := gpo.ParseScriptsINI("[Logon:Corp]\n0CmdLine=map.cmd\n0Parameters=/quiet\n", gpo.ScopeUser)
	if len(scripts) != 1 || scripts[0].Type != "Logon:Corp" || scripts[0].Parameters != "/quiet" {
		t.Fatalf("ParseScriptsINI colon section = %#v", scripts)
	}

	// FormatGPTINI strips CR/LF and control characters to prevent INI injection.
	formatted := string(gpo.FormatGPTINI(gpo.CoreEngine{
		Version:     "1",
		DisplayName: "Safe\r\n[Injected]\nKey=Val\x00",
	}))
	if parsed := gpo.ParseGPTINI(formatted); parsed.DisplayName != "Safe[Injected]Key=Val" {
		t.Fatalf("FormatGPTINI sanitized DisplayName = %q", parsed.DisplayName)
	}
}

func TestUTF16GPPXMLAndSYSVOLGuards(t *testing.T) {
	t.Parallel()

	// UTF-16LE GPP XML with BOM and encoding="utf-16" declaration must parse cleanly.
	xmlText := `<?xml version="1.0" encoding="utf-16"?><Drives><Drive name="Home"><Properties letter="H" path="\\files.example.com\home" action="U"/></Drive></Drives>`
	units := utf16.Encode([]rune(xmlText))
	utf16Bytes := make([]byte, 2+len(units)*2)
	utf16Bytes[0], utf16Bytes[1] = 0xFF, 0xFE
	for i, u := range units {
		binary.LittleEndian.PutUint16(utf16Bytes[2+i*2:], u)
	}
	var details gpo.SYSVOLDetails
	pf, err := gpo.ParseFile("User/Preferences/Drives/Drives.xml", utf16Bytes, &details)
	if err != nil {
		t.Fatalf("ParseFile(UTF-16LE Drives.xml): %v", err)
	}
	if pf.Format != gpo.FormatXML || len(details.DriveMaps) != 1 || details.DriveMaps[0].Letter != "H:" {
		t.Fatalf("unexpected UTF-16LE Drives.xml result: pf=%+v maps=%+v", pf, details.DriveMaps)
	}

	// Control characters in domain rejected by PolicyPath.
	if _, pathErr := gpo.PolicyPath("example.com\x00", "{31B2F340-016D-11D2-945F-00C04FB984F9}"); !errors.Is(pathErr, gpo.ErrInvalidPath) {
		t.Fatalf("PolicyPath(control char) err = %v, want ErrInvalidPath", pathErr)
	}

	// FSStore guards nil fs.FS and nil ctx safely.
	nilStore := gpo.FSStore(nil)
	if _, readErr := nilStore.ReadDir(t.Context(), "."); !errors.Is(readErr, gpo.ErrMalformed) {
		t.Fatalf("FSStore(nil).ReadDir err = %v, want ErrMalformed", readErr)
	}
	var nilCtx context.Context
	if _, readErr := gpo.FSStore(fstest.MapFS{}).ReadFile(nilCtx, "a"); !errors.Is(readErr, gpo.ErrMalformed) {
		t.Fatalf("FSStore.ReadFile(nil ctx) err = %v, want ErrMalformed", readErr)
	}
}
