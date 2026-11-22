// Package sshconfig renders OpenSSH Kerberos settings and rejects unowned writes.
package sshconfig

import (
	"strings"
)

func renderSSHDConfig(input string) (string, bool) {
	desired := map[string]string{
		"KerberosAuthentication":   "yes",
		"KerberosTicketCleanup":    "no",
		"GSSAPIAuthentication":     "yes",
		"GSSAPICleanupCredentials": "no",
		"GSSAPIKeyExchange":        "yes",
	}

	lines := splitLinesPreserve(input)
	changed := false
	seen := make(map[string]bool, len(desired))

	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}

		// If line is commented, allow rewriting to active directive.
		active := trimmed
		if strings.HasPrefix(active, "#") {
			active = strings.TrimSpace(strings.TrimPrefix(active, "#"))
		}

		key, _, ok := splitKeyValue(active)
		if !ok {
			continue
		}
		for wantKey, wantVal := range desired {
			if !strings.EqualFold(key, wantKey) {
				continue
			}
			seen[wantKey] = true
			newLine := wantKey + " " + wantVal
			if line != newLine {
				lines[i] = newLine
				changed = true
			}
			break
		}
	}

	// Append missing directives.
	missing := make([]string, 0, len(desired))
	for wantKey, wantVal := range desired {
		if !seen[wantKey] {
			missing = append(missing, wantKey+" "+wantVal)
		}
	}
	if len(missing) > 0 {
		if len(lines) > 0 && strings.TrimSpace(lines[len(lines)-1]) != "" {
			lines = append(lines, "")
		}
		lines = append(lines, missing...)
		changed = true
	}

	return joinLinesEnsureTrailingNewline(lines), changed
}

func renderSSHConfig(input string) (string, bool) {
	want := map[string]string{
		"GSSAPIAuthentication":      "yes",
		"GSSAPIDelegateCredentials": "yes",
		"GSSAPITrustDns":            "yes",
	}

	lines := splitLinesPreserve(input)
	changed := false

	hostLineIdx := -1
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.EqualFold(trimmed, "Host *") {
			hostLineIdx = i
			break
		}
	}

	if hostLineIdx == -1 {
		// Append a Host * section.
		if len(lines) > 0 && strings.TrimSpace(lines[len(lines)-1]) != "" {
			lines = append(lines, "")
		}
		lines = append(lines, "Host *")
		for k, v := range want {
			lines = append(lines, "    "+k+" "+v)
		}
		changed = true
		return joinLinesEnsureTrailingNewline(lines), changed
	}

	// Find end of Host * block.
	blockStart := hostLineIdx + 1
	blockEnd := len(lines)
	for i := blockStart; i < len(lines); i++ {
		trimmed := strings.TrimSpace(lines[i])
		if strings.HasPrefix(strings.ToLower(trimmed), "host ") {
			blockEnd = i
			break
		}
	}

	seen := make(map[string]bool, len(want))
	for i := blockStart; i < blockEnd; i++ {
		line := lines[i]
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}

		active := trimmed
		if strings.HasPrefix(active, "#") {
			active = strings.TrimSpace(strings.TrimPrefix(active, "#"))
		}
		key, _, ok := splitKeyValue(active)
		if !ok {
			continue
		}

		for wantKey, wantVal := range want {
			if !strings.EqualFold(key, wantKey) {
				continue
			}
			seen[wantKey] = true
			newLine := "    " + wantKey + " " + wantVal
			if line != newLine {
				lines[i] = newLine
				changed = true
			}
			break
		}
	}

	missing := make([]string, 0, len(want))
	for wantKey, wantVal := range want {
		if !seen[wantKey] {
			missing = append(missing, "    "+wantKey+" "+wantVal)
		}
	}
	if len(missing) > 0 {
		// Insert missing directives at end of Host * block.
		before := append([]string(nil), lines[:blockEnd]...)
		after := append([]string(nil), lines[blockEnd:]...)
		lines = append(before, missing...)
		lines = append(lines, after...)
		changed = true
	}

	return joinLinesEnsureTrailingNewline(lines), changed
}

func splitKeyValue(line string) (key string, value string, ok bool) {
	fields := strings.Fields(line)
	if len(fields) < 2 {
		return "", "", false
	}
	return fields[0], strings.Join(fields[1:], " "), true
}

func splitLinesPreserve(input string) []string {
	input = strings.ReplaceAll(input, "\r\n", "\n")
	input = strings.ReplaceAll(input, "\r", "\n")
	if input == "" {
		return []string{}
	}
	// Keep last empty line as a trailing empty string if file ended with newline.
	if strings.HasSuffix(input, "\n") {
		return strings.Split(input[:len(input)-1], "\n")
	}
	return strings.Split(input, "\n")
}

func joinLinesEnsureTrailingNewline(lines []string) string {
	if len(lines) == 0 {
		return "\n"
	}
	return strings.Join(lines, "\n") + "\n"
}
