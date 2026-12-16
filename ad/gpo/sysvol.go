package gpo

import (
	"context"
	"fmt"
	"io/fs"
	"path"
	"strings"
)

const (
	maxSYSVOLWalkDepth  = 32
	maxSYSVOLFiles      = 4096
	maxSYSVOLFileBytes  = 32 << 20
	maxSYSVOLTotalBytes = 128 << 20
)

// PolicyPath validates domain and gpoGUID and returns the canonical relative
// SYSVOL path "<domain>/Policies/{GUID}" using forward slashes.
func PolicyPath(domain, gpoGUID string) (string, error) {
	domain = strings.TrimSpace(domain)
	if domain == "" || domain == "." || domain == ".." || strings.ContainsAny(domain, `/\`) {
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
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("walk SYSVOL %s: %w", currentPath, err)
	}
	if depth > maxSYSVOLWalkDepth {
		state.details.Truncated = true
		state.details.Warnings = append(state.details.Warnings, fmt.Sprintf("skipped %s: max directory depth %d exceeded", currentPath, maxSYSVOLWalkDepth))
		return nil
	}
	entries, err := store.ReadDir(ctx, currentPath)
	if err != nil {
		if currentPath == state.basePolicyPath {
			return fmt.Errorf("read SYSVOL policy directory %s: %w", currentPath, err)
		}
		state.details.Warnings = append(state.details.Warnings, fmt.Sprintf("read dir %s: %v", currentPath, err))
		return nil
	}
	for _, entry := range entries {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("walk SYSVOL %s: %w", currentPath, err)
		}
		if entry.Name == "" || entry.Name == "." || entry.Name == ".." || strings.ContainsAny(entry.Name, `/\`) {
			continue
		}
		entryPath := path.Join(currentPath, entry.Name)
		if entry.IsDir {
			if err := walkSYSVOL(ctx, store, entryPath, depth+1, state); err != nil {
				return err
			}
			continue
		}
		if state.files >= maxSYSVOLFiles {
			state.details.Truncated = true
			return nil
		}
		state.files++
		loadSYSVOLFile(ctx, store, entryPath, state)
		if state.details.Truncated {
			return nil
		}
	}
	return nil
}

func loadSYSVOLFile(ctx context.Context, store FileStore, entryPath string, state *sysvolWalkState) {
	relPath := strings.TrimPrefix(entryPath, state.basePolicyPath+"/")
	data, err := store.ReadFile(ctx, entryPath)
	if err != nil {
		state.details.Warnings = append(state.details.Warnings, fmt.Sprintf("read %s: %v", relPath, err))
		return
	}
	if len(data) > maxSYSVOLFileBytes || state.totalBytes+int64(len(data)) > maxSYSVOLTotalBytes {
		state.details.Truncated = true
		state.details.Warnings = append(state.details.Warnings, fmt.Sprintf("skipped %s: SYSVOL size budget exceeded", relPath))
		return
	}
	state.totalBytes += int64(len(data))
	prefFile, parseErr := ParseFile(relPath, data, state.details)
	if parseErr != nil {
		state.details.Warnings = append(state.details.Warnings, fmt.Sprintf("parse %s: %v", relPath, parseErr))
	}
	state.details.Files = append(state.details.Files, prefFile)
}

// ParseFile categorizes and parses a single SYSVOL policy file into details,
// returning the [PolicyFile] metadata and any structured XML parse error.
func ParseFile(relPath string, data []byte, details *SYSVOLDetails) (PolicyFile, error) {
	scope := scopeFromRelativePath(relPath)
	baseName := path.Base(relPath)
	lowerBase := strings.ToLower(baseName)

	// Handle binary policy formats first without converting raw bytes into RawXML.
	if lowerBase == "registry.pol" {
		if reg := ParseRegistryPOL(data, scope); len(reg) > 0 && details != nil {
			details.RegistrySettings = append(details.RegistrySettings, reg...)
		}
		return PolicyFile{
			Path:      relPath,
			Scope:     scope,
			Extension: "Administrative Templates (Registry)",
			Format:    FormatPOL,
			Content:   fmt.Sprintf("[Binary Registry Policy File (%d bytes)]", len(data)),
		}, nil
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

	text := string(data)
	file := PolicyFile{
		Path:      relPath,
		Scope:     scope,
		Extension: baseName,
		Format:    FormatText,
		Content:   text,
		RawXML:    text,
	}

	if parseTextSYSVOLFile(lowerBase, scope, text, &file, details) {
		return file, nil
	}
	return parseXMLSYSVOLFile(baseName, lowerBase, scope, data, text, file, details)
}

func scopeFromRelativePath(relPath string) string {
	lowerRel := strings.ToLower(relPath)
	if strings.HasPrefix(lowerRel, "machine/") || strings.HasPrefix(lowerRel, "computer/") {
		return ScopeComputer
	}
	if strings.HasPrefix(lowerRel, "user/") {
		return ScopeUser
	}
	return ScopeRoot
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

func detectXMLKind(lowerBase, text string) string {
	switch lowerBase {
	case "drives.xml", "drivemaps.xml":
		return "drives"
	case "printers.xml":
		return "printers"
	case "shortcuts.xml":
		return "shortcuts"
	case "registry.xml":
		return "registry"
	case "environmentvariables.xml":
		return "envvars"
	case "scheduledtasks.xml":
		return "tasks"
	case "groups.xml":
		return "groups"
	}
	switch {
	case strings.Contains(text, "<Drives"):
		return "drives"
	case strings.Contains(text, "<Printers"):
		return "printers"
	case strings.Contains(text, "<Shortcuts"):
		return "shortcuts"
	case strings.Contains(text, "<Registry"):
		return "registry"
	case strings.Contains(text, "<EnvironmentVariables"):
		return "envvars"
	case strings.Contains(text, "<ScheduledTasks"):
		return "tasks"
	case strings.Contains(text, "<Groups"):
		return "groups"
	default:
		return ""
	}
}

func parseXMLSYSVOLFile(baseName, lowerBase, scope string, data []byte, text string, file PolicyFile, details *SYSVOLDetails) (PolicyFile, error) {
	kind := detectXMLKind(lowerBase, text)
	if kind == "" {
		if strings.HasSuffix(lowerBase, ".xml") {
			file.Extension = "GPP Preferences (" + baseName + ")"
			file.Format = FormatXML
		}
		return file, nil
	}
	file.Format = FormatXML
	var err error
	switch kind {
	case "drives":
		file.Extension = "Drive Maps (GPP)"
		var dm []DriveMap
		dm, err = ParseDrivesXML(data, scope)
		if err == nil {
			file.DriveMaps = dm
			if details != nil {
				details.DriveMaps = append(details.DriveMaps, dm...)
			}
		}
	case "printers":
		file.Extension = "Printers (GPP)"
		var pr []Printer
		pr, err = ParsePrintersXML(data, scope)
		if err == nil && details != nil {
			details.Printers = append(details.Printers, pr...)
		}
	case "shortcuts":
		file.Extension = "Shortcuts (GPP)"
		var sc []Shortcut
		sc, err = ParseShortcutsXML(data, scope)
		if err == nil && details != nil {
			details.Shortcuts = append(details.Shortcuts, sc...)
		}
	case "registry":
		file.Extension = "Registry Settings (GPP)"
		var reg []RegistrySetting
		reg, err = ParseRegistryXML(data, scope)
		if err == nil && details != nil {
			details.RegistrySettings = append(details.RegistrySettings, reg...)
		}
	case "envvars":
		file.Extension = "Environment Variables (GPP)"
		var env []EnvVar
		env, err = ParseEnvironmentVarsXML(data, scope)
		if err == nil && details != nil {
			details.EnvironmentVars = append(details.EnvironmentVars, env...)
		}
	case "tasks":
		file.Extension = "Scheduled Tasks (GPP)"
		var st []ScheduledTask
		st, err = ParseScheduledTasksXML(data, scope)
		if err == nil && details != nil {
			details.ScheduledTasks = append(details.ScheduledTasks, st...)
		}
	case "groups":
		file.Extension = "Local Users & Groups (GPP)"
		var lg []LocalGroup
		lg, err = ParseLocalUsersGroupsXML(data, scope)
		if err == nil && details != nil {
			details.LocalUsersGroups = append(details.LocalUsersGroups, lg...)
		}
	}
	return file, err
}

// FSStore wraps an [io/fs.FS] (such as [os.DirFS] or [testing/fstest.MapFS])
// as a read-only [FileStore].
func FSStore(fsys fs.FS) FileStore {
	return fsFileStore{fsys: fsys}
}

type fsFileStore struct {
	fsys fs.FS
}

func (s fsFileStore) ReadDir(ctx context.Context, name string) ([]DirEntry, error) {
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("read dir %s: %w", name, err)
	}
	raw, err := fs.ReadDir(s.fsys, strings.TrimPrefix(name, "/"))
	if err != nil {
		return nil, fmt.Errorf("read dir %s: %w", name, err)
	}
	out := make([]DirEntry, 0, len(raw))
	for _, entry := range raw {
		out = append(out, DirEntry{Name: entry.Name(), IsDir: entry.IsDir()})
	}
	return out, nil
}

func (s fsFileStore) ReadFile(ctx context.Context, name string) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("read file %s: %w", name, err)
	}
	data, err := fs.ReadFile(s.fsys, strings.TrimPrefix(name, "/"))
	if err != nil {
		return nil, fmt.Errorf("read file %s: %w", name, err)
	}
	return data, nil
}
