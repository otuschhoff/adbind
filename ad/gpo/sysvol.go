package gpo

import (
	"context"
	"fmt"
	"io/fs"
	"path"
	"strings"
)

const (
	maxSYSVOLWalkDepth = 32
	maxSYSVOLFiles     = 4096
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

// FetchSYSVOL walks all policy files under "<domain>/Policies/{GUID}" in store,
// parses each recognized file, and populates a [SYSVOLDetails] aggregate.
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
	count := 0
	if err := walkSYSVOL(ctx, store, policyPath, policyPath, 0, &count, &details); err != nil {
		return details, err
	}
	return details, nil
}

func walkSYSVOL(
	ctx context.Context,
	store FileStore,
	currentPath string,
	basePolicyPath string,
	depth int,
	count *int,
	details *SYSVOLDetails,
) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("walk SYSVOL %s: %w", currentPath, err)
	}
	if depth > maxSYSVOLWalkDepth {
		return nil
	}
	entries, err := store.ReadDir(ctx, currentPath)
	if err != nil {
		if currentPath == basePolicyPath {
			return fmt.Errorf("read SYSVOL policy directory %s: %w", currentPath, err)
		}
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
			if err := walkSYSVOL(ctx, store, entryPath, basePolicyPath, depth+1, count, details); err != nil {
				return err
			}
			continue
		}
		if *count >= maxSYSVOLFiles {
			return nil
		}
		*count++
		data, readErr := store.ReadFile(ctx, entryPath)
		if readErr != nil {
			continue
		}
		relPath := strings.TrimPrefix(entryPath, basePolicyPath+"/")
		prefFile, _ := ParseFile(relPath, data, details)
		details.Files = append(details.Files, prefFile)
	}
	return nil
}

// ParseFile categorizes and parses a single SYSVOL policy file into details,
// returning the [PolicyFile] metadata and any structured XML parse error.
func ParseFile(relPath string, data []byte, details *SYSVOLDetails) (PolicyFile, error) {
	scope := scopeFromRelativePath(relPath)
	baseName := path.Base(relPath)
	lowerBase := strings.ToLower(baseName)

	file := PolicyFile{
		Path:      relPath,
		Scope:     scope,
		Extension: baseName,
		Format:    "Text",
		Content:   string(data),
		RawXML:    string(data),
	}

	if handled := parseNonXMLSYSVOLFile(lowerBase, scope, data, &file, details); handled {
		return file, nil
	}
	return parseXMLSYSVOLFile(baseName, lowerBase, scope, data, file, details)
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

func parseNonXMLSYSVOLFile(lowerBase, scope string, data []byte, file *PolicyFile, details *SYSVOLDetails) bool {
	switch {
	case lowerBase == "gpt.ini":
		file.Extension = "Core Group Policy Engine"
		file.Format = "INI"
		if core := ParseGPTINI(string(data)); core != nil && details != nil {
			details.CoreEngine = core
		}
		return true
	case lowerBase == "registry.pol":
		file.Extension = "Administrative Templates (Registry)"
		file.Format = "POL"
		file.Content = fmt.Sprintf("[Binary Registry Policy File (%d bytes)]", len(data))
		if reg := ParseRegistryPOL(data, scope); len(reg) > 0 && details != nil {
			details.RegistrySettings = append(details.RegistrySettings, reg...)
		}
		return true
	case lowerBase == "gpttmpl.inf":
		file.Extension = "Security Settings"
		file.Format = "INF"
		if sec := ParseGptTmplINF(string(data)); len(sec) > 0 && details != nil {
			details.SecuritySettings = append(details.SecuritySettings, sec...)
		}
		return true
	case lowerBase == "scripts.ini":
		file.Extension = "Scripts (Logon/Startup)"
		file.Format = "INI"
		if sc := ParseScriptsINI(string(data), scope); len(sc) > 0 && details != nil {
			details.Scripts = append(details.Scripts, sc...)
		}
		return true
	case lowerBase == "fdeploy.ini":
		file.Extension = "Folder Redirection"
		file.Format = "INI"
		if fr := ParseFolderRedirectionINI(string(data)); len(fr) > 0 && details != nil {
			details.FolderRedirections = append(details.FolderRedirections, fr...)
		}
		return true
	case strings.HasSuffix(lowerBase, ".aas"):
		file.Extension = "Software Installation"
		file.Format = "Binary"
		file.Content = fmt.Sprintf("[Software Installation Script (%d bytes)]", len(data))
		return true
	default:
		return false
	}
}

type xmlSYSVOLHandler struct {
	extension string
	files     []string
	tag       string
	apply     func(data []byte, scope string, file *PolicyFile, details *SYSVOLDetails) error
}

func (h xmlSYSVOLHandler) matches(lowerBase, text string) bool {
	for _, f := range h.files {
		if lowerBase == f {
			return true
		}
	}
	return strings.Contains(text, h.tag)
}

func applyDrivesXML(data []byte, scope string, file *PolicyFile, details *SYSVOLDetails) error {
	dm, err := ParseDrivesXML(data, scope)
	if err != nil {
		return err
	}
	file.DriveMaps = dm
	if details != nil {
		details.DriveMaps = append(details.DriveMaps, dm...)
	}
	return nil
}

func applyPrintersXML(data []byte, scope string, _ *PolicyFile, details *SYSVOLDetails) error {
	pr, err := ParsePrintersXML(data, scope)
	if err != nil {
		return err
	}
	if details != nil {
		details.Printers = append(details.Printers, pr...)
	}
	return nil
}

func applyShortcutsXML(data []byte, scope string, _ *PolicyFile, details *SYSVOLDetails) error {
	sc, err := ParseShortcutsXML(data, scope)
	if err != nil {
		return err
	}
	if details != nil {
		details.Shortcuts = append(details.Shortcuts, sc...)
	}
	return nil
}

func applyRegistryXML(data []byte, scope string, _ *PolicyFile, details *SYSVOLDetails) error {
	reg, err := ParseRegistryXML(data, scope)
	if err != nil {
		return err
	}
	if details != nil {
		details.RegistrySettings = append(details.RegistrySettings, reg...)
	}
	return nil
}

func applyEnvVarsXML(data []byte, scope string, _ *PolicyFile, details *SYSVOLDetails) error {
	env, err := ParseEnvironmentVarsXML(data, scope)
	if err != nil {
		return err
	}
	if details != nil {
		details.EnvironmentVars = append(details.EnvironmentVars, env...)
	}
	return nil
}

func applyTasksXML(data []byte, scope string, _ *PolicyFile, details *SYSVOLDetails) error {
	st, err := ParseScheduledTasksXML(data, scope)
	if err != nil {
		return err
	}
	if details != nil {
		details.ScheduledTasks = append(details.ScheduledTasks, st...)
	}
	return nil
}

func applyGroupsXML(data []byte, scope string, _ *PolicyFile, details *SYSVOLDetails) error {
	lg, err := ParseLocalUsersGroupsXML(data, scope)
	if err != nil {
		return err
	}
	if details != nil {
		details.LocalUsersGroups = append(details.LocalUsersGroups, lg...)
	}
	return nil
}

func xmlSYSVOLHandlers() []xmlSYSVOLHandler {
	return []xmlSYSVOLHandler{
		{extension: "Drive Maps (GPP)", files: []string{"drives.xml", "drivemaps.xml"}, tag: "<Drives", apply: applyDrivesXML},
		{extension: "Printers (GPP)", files: []string{"printers.xml"}, tag: "<Printers", apply: applyPrintersXML},
		{extension: "Shortcuts (GPP)", files: []string{"shortcuts.xml"}, tag: "<Shortcuts", apply: applyShortcutsXML},
		{extension: "Registry Settings (GPP)", files: []string{"registry.xml"}, tag: "<Registry", apply: applyRegistryXML},
		{extension: "Environment Variables (GPP)", files: []string{"environmentvariables.xml"}, tag: "<EnvironmentVariables", apply: applyEnvVarsXML},
		{extension: "Scheduled Tasks (GPP)", files: []string{"scheduledtasks.xml"}, tag: "<ScheduledTasks", apply: applyTasksXML},
		{extension: "Local Users & Groups (GPP)", files: []string{"groups.xml"}, tag: "<Groups", apply: applyGroupsXML},
	}
}

func parseXMLSYSVOLFile(baseName, lowerBase, scope string, data []byte, file PolicyFile, details *SYSVOLDetails) (PolicyFile, error) {
	text := string(data)
	for _, handler := range xmlSYSVOLHandlers() {
		if handler.matches(lowerBase, text) {
			file.Extension = handler.extension
			file.Format = "XML"
			if err := handler.apply(data, scope, &file, details); err != nil {
				return file, err
			}
			return file, nil
		}
	}
	if strings.HasSuffix(lowerBase, ".xml") {
		file.Extension = "GPP Preferences (" + baseName + ")"
		file.Format = "XML"
	}
	return file, nil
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
