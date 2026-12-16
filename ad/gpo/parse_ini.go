package gpo

import (
	"cmp"
	"slices"
	"strings"
)

// ParseGptTmplINF parses an INI-formatted Security Settings template (GptTmpl.inf).
func ParseGptTmplINF(content string) []SecuritySetting {
	lines := strings.Split(content, "\n")
	var settings []SecuritySetting
	currentSection := "General"
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, ";") || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			currentSection = strings.TrimSpace(line[1 : len(line)-1])
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		if k == "" {
			continue
		}
		settings = append(settings, SecuritySetting{
			Section: currentSection,
			Key:     k,
			Value:   strings.TrimSpace(v),
		})
	}
	return settings
}

// ParseScriptsINI parses a Group Policy scripts.ini file for the given scope.
func ParseScriptsINI(content, scope string) []ScriptSetting {
	lines := strings.Split(content, "\n")
	currentSection := "Scripts"
	cmdLines := make(map[string]string)
	parameters := make(map[string]string)

	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			currentSection = strings.TrimSpace(line[1 : len(line)-1])
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		lowerKey := strings.ToLower(strings.TrimSpace(k))
		v = strings.TrimSpace(v)
		if idx := strings.Index(lowerKey, "cmdline"); idx >= 0 {
			cmdLines[currentSection+":"+lowerKey[:idx]] = v
		} else if idx := strings.Index(lowerKey, "parameters"); idx >= 0 {
			parameters[currentSection+":"+lowerKey[:idx]] = v
		}
	}

	scripts := make([]ScriptSetting, 0, len(cmdLines))
	for keyID, cmd := range cmdLines {
		scriptType, _, _ := strings.Cut(keyID, ":")
		scripts = append(scripts, ScriptSetting{
			Type:       scriptType,
			CmdLine:    cmd,
			Parameters: parameters[keyID],
			Scope:      scope,
		})
	}
	slices.SortFunc(scripts, func(a, b ScriptSetting) int {
		return cmp.Or(cmp.Compare(a.Type, b.Type), cmp.Compare(a.CmdLine, b.CmdLine))
	})
	return scripts
}

// ParseFolderRedirectionINI parses a Group Policy Folder Redirection fdeploy.ini file.
func ParseFolderRedirectionINI(content string) []FolderRedirection {
	lines := strings.Split(content, "\n")
	var items []FolderRedirection
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, ";") || strings.HasPrefix(line, "[") {
			continue
		}
		folder, target, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		folder = strings.TrimSpace(folder)
		if folder == "" {
			continue
		}
		items = append(items, FolderRedirection{
			Folder:     folder,
			TargetPath: strings.TrimSpace(target),
			Scope:      ScopeUser,
		})
	}
	return items
}

// ParseGPTINI parses a GPO's root GPT.INI file into a [CoreEngine] summary.
func ParseGPTINI(content string) *CoreEngine {
	lines := strings.Split(content, "\n")
	engine := &CoreEngine{}
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, ";") || strings.HasPrefix(line, "[") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		switch strings.ToLower(strings.TrimSpace(k)) {
		case "version":
			engine.Version = v
		case "displayname":
			engine.DisplayName = v
		case "gpcfilesyspath":
			engine.GPCFileSysPath = v
		case "flags":
			engine.Flags = v
		}
	}
	return engine
}

// FormatGPTINI serializes a [CoreEngine] metadata struct into Windows CRLF
// GPT.INI syntax suitable for writing back to SYSVOL.
func FormatGPTINI(engine CoreEngine) []byte {
	var b strings.Builder
	b.WriteString("[General]\r\n")
	if engine.Version != "" {
		b.WriteString("Version=")
		b.WriteString(engine.Version)
		b.WriteString("\r\n")
	}
	if engine.DisplayName != "" {
		b.WriteString("displayName=")
		b.WriteString(engine.DisplayName)
		b.WriteString("\r\n")
	}
	if engine.GPCFileSysPath != "" {
		b.WriteString("gPCFileSysPath=")
		b.WriteString(engine.GPCFileSysPath)
		b.WriteString("\r\n")
	}
	if engine.Flags != "" {
		b.WriteString("flags=")
		b.WriteString(engine.Flags)
		b.WriteString("\r\n")
	}
	return []byte(b.String())
}
