package gpo

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"
	"slices"
	"strings"
	"unicode"
	"unicode/utf16"
)

const (
	// MaxSYSVOLFileBytes is the maximum size of a single SYSVOL file read or
	// written by this package and its transport subpackages (32 MiB).
	MaxSYSVOLFileBytes = 32 << 20

	maxSYSVOLWalkDepth  = 32
	maxSYSVOLFiles      = 4096
	maxSYSVOLEntries    = 8192
	maxSYSVOLTotalBytes = 128 << 20
	maxFSReadPrealloc   = 1 << 20

	machineRelPrefix  = "machine/"
	computerRelPrefix = "computer/"
	userRelPrefix     = "user/"
)

// PolicyPath validates domain and gpoGUID and returns the canonical relative
// SYSVOL path "<domain>/Policies/{GUID}" using forward slashes.
func PolicyPath(domain, gpoGUID string) (string, error) {
	domain = strings.TrimSpace(domain)
	if domain == "" || domain == "." || domain == ".." ||
		strings.ContainsAny(domain, `/\`) || strings.ContainsFunc(domain, unicode.IsControl) {
		return "", fmt.Errorf("%w: invalid domain %q", ErrInvalidPath, domain)
	}
	normalizedGUID, err := NormalizeGUID(gpoGUID)
	if err != nil {
		return "", err
	}
	return path.Join(domain, "Policies", normalizedGUID), nil
}

type sysvolWalkState struct {
	basePolicyPath string
	files          int
	entries        int
	totalBytes     int64
	details        *SYSVOLDetails
}

// FetchSYSVOL walks all policy files under "<domain>/Policies/{GUID}" in store,
// parses each recognized file, and populates a [SYSVOLDetails] aggregate.
// Subdirectory read failures, per-file read/parse failures, and walk budget
// truncation are recorded in [SYSVOLDetails.Warnings] and [SYSVOLDetails.Truncated].
func FetchSYSVOL(ctx context.Context, store FileStore, domain, gpoGUID string) (SYSVOLDetails, error) {
	if ctx == nil || store == nil {
		return SYSVOLDetails{}, fmt.Errorf("%w: context and file store required", ErrMalformed)
	}
	if err := ctx.Err(); err != nil {
		return SYSVOLDetails{}, fmt.Errorf("fetch SYSVOL: %w", err)
	}
	policyPath, err := PolicyPath(domain, gpoGUID)
	if err != nil {
		return SYSVOLDetails{}, err
	}
	details := SYSVOLDetails{
		GPOGUID: gpoGUID,
		Domain:  strings.TrimSpace(domain),
	}
	state := &sysvolWalkState{
		basePolicyPath: policyPath,
		details:        &details,
	}
	if err := walkSYSVOL(ctx, store, policyPath, 0, state); err != nil {
		return details, err
	}
	return details, nil
}

func walkSYSVOL(ctx context.Context, store FileStore, currentPath string, depth int, state *sysvolWalkState) error {
	if state.details.Truncated {
		return nil
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("walk SYSVOL %s: %w", currentPath, err)
	}
	if depth > maxSYSVOLWalkDepth {
		state.details.Truncated = true
		state.details.Warnings = append(state.details.Warnings, fmt.Sprintf("skipped %s: max directory depth %d exceeded", currentPath, maxSYSVOLWalkDepth))
		return nil
	}
	var entries []DirEntry
	var err error
	if bounded, ok := store.(BoundedDirectoryReader); ok {
		entries, err = bounded.ReadDirLimit(ctx, currentPath, maxSYSVOLEntries-state.entries+1)
	} else {
		entries, err = store.ReadDir(ctx, currentPath)
	}
	if err != nil {
		if ctx.Err() != nil {
			return fmt.Errorf("read SYSVOL directory %s: %w", currentPath, ctx.Err())
		}
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return fmt.Errorf("read SYSVOL directory %s: %w", currentPath, err)
		}
		if currentPath == state.basePolicyPath {
			return fmt.Errorf("read SYSVOL policy directory %s: %w", currentPath, err)
		}
		state.details.Warnings = append(state.details.Warnings, fmt.Sprintf("read dir %s: %v", currentPath, err))
		return nil
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("read SYSVOL directory %s: %w", currentPath, err)
	}
	for _, entry := range entries {
		if err := walkSYSVOLEntry(ctx, store, currentPath, entry, depth, state); err != nil {
			return err
		}
		if state.details.Truncated {
			return nil
		}
	}
	return nil
}

func walkSYSVOLEntry(ctx context.Context, store FileStore, currentPath string, entry DirEntry, depth int, state *sysvolWalkState) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("walk SYSVOL %s: %w", currentPath, err)
	}
	if state.entries >= maxSYSVOLEntries {
		state.details.Truncated = true
		state.details.Warnings = append(state.details.Warnings, fmt.Sprintf("skipped entries in %s: max entry count %d exceeded", currentPath, maxSYSVOLEntries))
		return nil
	}
	state.entries++
	if entry.Name == "" || entry.Name == "." || entry.Name == ".." || strings.ContainsAny(entry.Name, `/\`) {
		return nil
	}
	entryPath := path.Join(currentPath, entry.Name)
	if entry.IsDir {
		return walkSYSVOL(ctx, store, entryPath, depth+1, state)
	}
	if state.files >= maxSYSVOLFiles {
		state.details.Truncated = true
		return nil
	}
	state.files++
	return loadSYSVOLFile(ctx, store, entryPath, state)
}

func loadSYSVOLFile(ctx context.Context, store FileStore, entryPath string, state *sysvolWalkState) error {
	relPath := strings.TrimPrefix(entryPath, state.basePolicyPath+"/")
	data, err := store.ReadFile(ctx, entryPath)
	if err != nil {
		if ctx.Err() != nil {
			return fmt.Errorf("read SYSVOL file %s: %w", relPath, ctx.Err())
		}
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return fmt.Errorf("read SYSVOL file %s: %w", relPath, err)
		}
		state.details.Warnings = append(state.details.Warnings, fmt.Sprintf("read %s: %v", relPath, err))
		return nil
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("read SYSVOL file %s: %w", relPath, err)
	}
	if len(data) > MaxSYSVOLFileBytes || state.totalBytes+int64(len(data)) > maxSYSVOLTotalBytes {
		state.details.Truncated = true
		state.details.Warnings = append(state.details.Warnings, fmt.Sprintf("skipped %s: SYSVOL size budget exceeded", relPath))
		return nil
	}
	state.totalBytes += int64(len(data))
	prefFile, parseErr := ParseFile(relPath, data, state.details)
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("parse SYSVOL file %s: %w", relPath, err)
	}
	if parseErr != nil {
		state.details.Warnings = append(state.details.Warnings, fmt.Sprintf("parse %s: %v", relPath, parseErr))
	}
	state.details.Files = append(state.details.Files, prefFile)
	return nil
}

// ParseFile categorizes and parses a single SYSVOL policy file into details,
// returning the [PolicyFile] metadata and any structured XML parse error.
func ParseFile(relPath string, data []byte, details *SYSVOLDetails) (PolicyFile, error) {
	scope := scopeFromRelativePath(relPath)
	baseName := path.Base(relPath)
	lowerBase := strings.ToLower(baseName)

	// Handle binary policy formats first without converting raw bytes into RawXML.
	if lowerBase == "registry.pol" {
		file := PolicyFile{
			Path:      relPath,
			Scope:     scope,
			Extension: "Administrative Templates (Registry)",
			Format:    FormatPOL,
			Content:   fmt.Sprintf("[Binary Registry Policy File (%d bytes)]", len(data)),
		}
		reg, err := ParseRegistryPOLStrict(data, scope)
		if err == nil && len(reg) > 0 && details != nil {
			details.RegistrySettings = append(details.RegistrySettings, reg...)
		}
		return file, err
	}
	if strings.HasSuffix(lowerBase, ".aas") {
		return PolicyFile{
			Path:      relPath,
			Scope:     scope,
			Extension: "Software Installation",
			Format:    FormatBinary,
			Content:   fmt.Sprintf("[Software Installation Script (%d bytes)]", len(data)),
		}, nil
	}

	text, transcoded := decodeSYSVOLText(data)
	file := PolicyFile{
		Path:      relPath,
		Scope:     scope,
		Extension: baseName,
		Format:    FormatText,
		Content:   text,
	}

	if parseTextSYSVOLFile(lowerBase, scope, text, &file, details) {
		return file, nil
	}
	xmlData := data
	if transcoded {
		xmlData = []byte(stripUTF16XMLDeclaration(text))
	}
	return parseXMLSYSVOLFile(baseName, lowerBase, scope, xmlData, text, file, details)
}

func stripUTF16XMLDeclaration(text string) string {
	trimmed := strings.TrimLeft(text, " \t\r\n")
	if !strings.HasPrefix(trimmed, "<?xml") {
		return text
	}
	end := strings.Index(trimmed, "?>")
	if end < 0 {
		return text
	}
	return trimmed[end+2:]
}

func decodeSYSVOLText(data []byte) (string, bool) {
	switch {
	case len(data) >= 2 && data[0] == 0xFF && data[1] == 0xFE:
		return decodeUTF16WithOrder(data[2:], binary.LittleEndian), true
	case len(data) >= 2 && data[0] == 0xFE && data[1] == 0xFF:
		return decodeUTF16WithOrder(data[2:], binary.BigEndian), true
	case bytes.HasPrefix(data, []byte{0xEF, 0xBB, 0xBF}):
		return string(data[3:]), true
	default:
		return string(data), false
	}
}

func decodeUTF16WithOrder(b []byte, order binary.ByteOrder) string {
	n := len(b) / polUTF16UnitSize
	for n > 0 && order.Uint16(b[(n-1)*polUTF16UnitSize:n*polUTF16UnitSize]) == 0 {
		n--
	}
	if n == 0 {
		return ""
	}
	var out strings.Builder
	out.Grow(n)
	for i := 0; i < n; i++ {
		w := order.Uint16(b[i*polUTF16UnitSize : (i+1)*polUTF16UnitSize])
		if utf16.IsSurrogate(rune(w)) && i+1 < n {
			w2 := order.Uint16(b[(i+1)*polUTF16UnitSize : (i+2)*polUTF16UnitSize])
			if r := utf16.DecodeRune(rune(w), rune(w2)); r != unicode.ReplacementChar {
				out.WriteRune(r)
				i++
				continue
			}
		}
		out.WriteRune(rune(w))
	}
	return out.String()
}

func scopeFromRelativePath(relPath string) string {
	switch {
	case len(relPath) >= len(machineRelPrefix) && strings.EqualFold(relPath[:len(machineRelPrefix)], machineRelPrefix),
		len(relPath) >= len(computerRelPrefix) && strings.EqualFold(relPath[:len(computerRelPrefix)], computerRelPrefix):
		return ScopeComputer
	case len(relPath) >= len(userRelPrefix) && strings.EqualFold(relPath[:len(userRelPrefix)], userRelPrefix):
		return ScopeUser
	default:
		return ScopeRoot
	}
}

func parseTextSYSVOLFile(lowerBase, scope, text string, file *PolicyFile, details *SYSVOLDetails) bool {
	switch lowerBase {
	case "gpt.ini":
		file.Extension, file.Format = "Core Group Policy Engine", FormatINI
		if core := ParseGPTINI(text); core != nil && details != nil {
			details.CoreEngine = core
		}
	case "gpttmpl.inf":
		file.Extension, file.Format = "Security Settings", FormatINF
		if sec := ParseGptTmplINF(text); len(sec) > 0 && details != nil {
			details.SecuritySettings = append(details.SecuritySettings, sec...)
		}
	case "scripts.ini":
		file.Extension, file.Format = "Scripts (Logon/Startup)", FormatINI
		if sc := ParseScriptsINI(text, scope); len(sc) > 0 && details != nil {
			details.Scripts = append(details.Scripts, sc...)
		}
	case "fdeploy.ini":
		file.Extension, file.Format = "Folder Redirection", FormatINI
		if fr := ParseFolderRedirectionINI(text); len(fr) > 0 && details != nil {
			details.FolderRedirections = append(details.FolderRedirections, fr...)
		}
	default:
		return false
	}
	return true
}

type xmlKind uint8

const (
	xmlKindUnknown xmlKind = iota
	xmlKindDrives
	xmlKindPrinters
	xmlKindShortcuts
	xmlKindRegistry
	xmlKindEnvVars
	xmlKindTasks
	xmlKindGroups
)

func detectXMLKind(lowerBase, text string) xmlKind {
	switch lowerBase {
	case "drives.xml", "drivemaps.xml":
		return xmlKindDrives
	case "printers.xml":
		return xmlKindPrinters
	case "shortcuts.xml":
		return xmlKindShortcuts
	case "registry.xml":
		return xmlKindRegistry
	case "environmentvariables.xml":
		return xmlKindEnvVars
	case "scheduledtasks.xml":
		return xmlKindTasks
	case "groups.xml":
		return xmlKindGroups
	}
	switch {
	case strings.Contains(text, "<Drives"):
		return xmlKindDrives
	case strings.Contains(text, "<Printers"):
		return xmlKindPrinters
	case strings.Contains(text, "<Shortcuts"):
		return xmlKindShortcuts
	case strings.Contains(text, "<Registry"):
		return xmlKindRegistry
	case strings.Contains(text, "<EnvironmentVariables"):
		return xmlKindEnvVars
	case strings.Contains(text, "<ScheduledTasks"):
		return xmlKindTasks
	case strings.Contains(text, "<Groups"):
		return xmlKindGroups
	default:
		return xmlKindUnknown
	}
}

func parseAndAppendXML[T any](
	data []byte,
	scope string,
	parse func([]byte, string) ([]T, error),
	dest *[]T,
) error {
	items, err := parse(data, scope)
	if err == nil && dest != nil {
		*dest = append(*dest, items...)
	}
	return err
}

func applyKnownXML(kind xmlKind, data []byte, scope string, file *PolicyFile, details *SYSVOLDetails) error {
	if kind == xmlKindUnknown {
		return nil
	}
	if details == nil {
		// Callers such as ParseFile(path, data, nil) may omit an aggregate sink;
		// bind a local scratch target so each branch appends directly without
		// per-type selector closures.
		details = &SYSVOLDetails{}
	}
	switch kind {
	case xmlKindUnknown:
		return nil
	case xmlKindDrives:
		file.Extension = "Drive Maps (GPP)"
		dm, err := ParseDrivesXML(data, scope)
		if err != nil {
			return err
		}
		file.DriveMaps = dm
		details.DriveMaps = append(details.DriveMaps, dm...)
		return nil
	case xmlKindPrinters:
		file.Extension = "Printers (GPP)"
		return parseAndAppendXML(data, scope, ParsePrintersXML, &details.Printers)
	case xmlKindShortcuts:
		file.Extension = "Shortcuts (GPP)"
		return parseAndAppendXML(data, scope, ParseShortcutsXML, &details.Shortcuts)
	case xmlKindRegistry:
		file.Extension = "Registry Settings (GPP)"
		return parseAndAppendXML(data, scope, ParseRegistryXML, &details.RegistrySettings)
	case xmlKindEnvVars:
		file.Extension = "Environment Variables (GPP)"
		return parseAndAppendXML(data, scope, ParseEnvironmentVarsXML, &details.EnvironmentVars)
	case xmlKindTasks:
		file.Extension = "Scheduled Tasks (GPP)"
		return parseAndAppendXML(data, scope, ParseScheduledTasksXML, &details.ScheduledTasks)
	case xmlKindGroups:
		file.Extension = "Local Users & Groups (GPP)"
		return parseAndAppendXML(data, scope, ParseLocalUsersGroupsXML, &details.LocalUsersGroups)
	}
	return nil
}

func parseXMLSYSVOLFile(baseName, lowerBase, scope string, data []byte, text string, file PolicyFile, details *SYSVOLDetails) (PolicyFile, error) {
	kind := detectXMLKind(lowerBase, text)
	if kind == xmlKindUnknown {
		if strings.HasSuffix(lowerBase, ".xml") {
			file.Extension = "GPP Preferences (" + baseName + ")"
			file.Format = FormatXML
			file.RawXML = text
		}
		return file, nil
	}
	file.Format = FormatXML
	file.RawXML = text
	err := applyKnownXML(kind, data, scope, &file, details)
	return file, err
}

// FSStore wraps an [io/fs.FS] (such as [os.DirFS] or [testing/fstest.MapFS])
// as a read-only [FileStore].
//
//nolint:ireturn // Preserve the published adapter returning FileStore.
func FSStore(fsys fs.FS) FileStore {
	return fsFileStore{fsys: fsys}
}

type fsFileStore struct {
	fsys fs.FS
}

func cleanFSPath(name string) (string, error) {
	trimmed := strings.TrimLeft(name, "/")
	if trimmed == "" {
		trimmed = "."
	}
	if !fs.ValidPath(trimmed) {
		return "", fmt.Errorf("%w: invalid path %q", ErrInvalidPath, name)
	}
	return trimmed, nil
}

func (s fsFileStore) ReadDir(ctx context.Context, name string) ([]DirEntry, error) {
	if ctx == nil || s.fsys == nil {
		return nil, fmt.Errorf("%w: context and filesystem required", ErrMalformed)
	}
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("read dir %s: %w", name, err)
	}
	clean, err := cleanFSPath(name)
	if err != nil {
		return nil, err
	}
	raw, err := fs.ReadDir(s.fsys, clean)
	if err != nil {
		return nil, fmt.Errorf("read dir %s: %w", name, err)
	}
	out := make([]DirEntry, 0, len(raw))
	for _, entry := range raw {
		out = append(out, DirEntry{Name: entry.Name(), IsDir: entry.IsDir()})
	}
	return out, nil
}

// ReadDirLimit reads at most limit immediate entries where the filesystem
// supports incremental directory reads.
func (s fsFileStore) ReadDirLimit(ctx context.Context, name string, limit int) ([]DirEntry, error) {
	if ctx == nil || s.fsys == nil || limit <= 0 {
		return nil, fmt.Errorf("%w: context, filesystem, and positive directory limit required", ErrMalformed)
	}
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("read dir %s: %w", name, err)
	}
	clean, err := cleanFSPath(name)
	if err != nil {
		return nil, err
	}
	f, err := s.fsys.Open(clean)
	if err != nil {
		if _, ok := s.fsys.(fs.ReadDirFS); !ok {
			return nil, fmt.Errorf("read dir %s: %w", name, err)
		}
		return s.readDirFallback(ctx, name, limit)
	}
	defer func() { _ = f.Close() }()
	dir, ok := f.(fs.ReadDirFile)
	if !ok {
		return s.readDirFallback(ctx, name, limit)
	}
	raw, readErr := dir.ReadDir(limit)
	if readErr != nil && !errors.Is(readErr, io.EOF) {
		return nil, fmt.Errorf("read dir %s: %w", name, readErr)
	}
	out := make([]DirEntry, 0, len(raw))
	for _, entry := range raw {
		out = append(out, DirEntry{Name: entry.Name(), IsDir: entry.IsDir()})
	}
	slices.SortFunc(out, func(a, b DirEntry) int { return strings.Compare(a.Name, b.Name) })
	return out, nil
}

func (s fsFileStore) readDirFallback(ctx context.Context, name string, limit int) ([]DirEntry, error) {
	// Some fs.FS implementations offer only fs.ReadDirFS.
	entries, readErr := s.ReadDir(ctx, name)
	if len(entries) > limit {
		entries = entries[:limit]
	}
	return entries, readErr
}

func (s fsFileStore) ReadFile(ctx context.Context, name string) ([]byte, error) {
	if ctx == nil || s.fsys == nil {
		return nil, fmt.Errorf("%w: context and filesystem required", ErrMalformed)
	}
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("read file %s: %w", name, err)
	}
	clean, err := cleanFSPath(name)
	if err != nil {
		return nil, err
	}
	f, err := s.fsys.Open(clean)
	if err != nil {
		return nil, fmt.Errorf("read file %s: %w", name, err)
	}
	defer func() { _ = f.Close() }()

	var buf bytes.Buffer
	if info, statErr := f.Stat(); statErr == nil && info != nil {
		if info.IsDir() {
			return nil, fmt.Errorf("read file %s: path is a directory", name)
		}
		if info.Size() > MaxSYSVOLFileBytes {
			return nil, fmt.Errorf("read file %s: exceeds %d-byte limit", name, MaxSYSVOLFileBytes)
		}
		if info.Size() > 0 {
			buf.Grow(max(int(min(info.Size()+1, maxFSReadPrealloc)), bytes.MinRead))
		}
	}
	if _, err := io.Copy(&buf, io.LimitReader(f, MaxSYSVOLFileBytes+1)); err != nil {
		return nil, fmt.Errorf("read file %s: %w", name, err)
	}
	if buf.Len() > MaxSYSVOLFileBytes {
		return nil, fmt.Errorf("read file %s: exceeds %d-byte limit", name, MaxSYSVOLFileBytes)
	}
	return buf.Bytes(), nil
}
