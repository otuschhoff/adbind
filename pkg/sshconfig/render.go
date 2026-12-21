// Package sshconfig renders OpenSSH Kerberos settings and rejects unowned writes.
package sshconfig

import (
	"slices"
	"strings"
)

type sshDirective struct {
	key, value string
}

//nolint:gochecknoglobals // Immutable ordered OpenSSH server directive table.
var sshdDirectives = [...]sshDirective{
	{"KerberosAuthentication", "yes"},
	{"KerberosTicketCleanup", "no"},
	{"GSSAPIAuthentication", "yes"},
	{"GSSAPICleanupCredentials", "no"},
	{"GSSAPIKeyExchange", "yes"},
}

//nolint:gochecknoglobals // Immutable ordered OpenSSH client directive table.
var sshClientDirectives = [...]sshDirective{
	{"GSSAPIAuthentication", "yes"},
	{"GSSAPIDelegateCredentials", "yes"},
	{"GSSAPITrustDns", "yes"},
}

func renderSSHDConfig(input string) (string, bool) {
	lines := splitLinesPreserve(input)
	seen := make(map[string]bool, len(sshdDirectives))
	changed := rewriteDirectives(lines, sshdDirectives[:], seen, "")

	// Append missing directives in deterministic order.
	missing := make([]string, 0, len(sshdDirectives))
	for _, directive := range sshdDirectives {
		if !seen[directive.key] {
			missing = append(missing, directive.key+" "+directive.value)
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
	lines := splitLinesPreserve(input)
	hostLineIdx := -1
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.EqualFold(trimmed, "Host *") {
			hostLineIdx = i
			break
		}
	}

	if hostLineIdx == -1 {
		// Append a Host * section in deterministic order.
		if len(lines) > 0 && strings.TrimSpace(lines[len(lines)-1]) != "" {
			lines = append(lines, "")
		}
		lines = append(lines, "Host *")
		for _, directive := range sshClientDirectives {
			lines = append(lines, "    "+directive.key+" "+directive.value)
		}
		return joinLinesEnsureTrailingNewline(lines), true
	}

	// Find end of Host * block.
	blockStart := hostLineIdx + 1
	blockEnd := blockStart + hostBlockLength(lines[blockStart:])

	seen := make(map[string]bool, len(sshClientDirectives))
	changed := rewriteDirectives(lines[blockStart:blockEnd], sshClientDirectives[:], seen, "    ")

	missing := make([]string, 0, len(sshClientDirectives))
	for _, directive := range sshClientDirectives {
		if !seen[directive.key] {
			missing = append(missing, "    "+directive.key+" "+directive.value)
		}
	}
	if len(missing) > 0 {
		// Insert missing directives at end of Host * block.
		lines = slices.Insert(lines, blockEnd, missing...)
		changed = true
	}

	return joinLinesEnsureTrailingNewline(lines), changed
}

func hostBlockLength(lines []string) int {
	for i, line := range lines {
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(line)), "host ") {
			return i
		}
	}
	return len(lines)
}

func rewriteDirectives(lines []string, desired []sshDirective, seen map[string]bool, indent string) bool {
	changed := false
	for i, line := range lines {
		key := directiveKey(line)
		if key == "" {
			continue
		}
		for _, directive := range desired {
			if !strings.EqualFold(key, directive.key) {
				continue
			}
			seen[directive.key] = true
			newLine := indent + directive.key + " " + directive.value
			if line != newLine {
				lines[i] = newLine
				changed = true
			}
			break
		}
	}
	return changed
}

func directiveKey(line string) string {
	// A commented directive is eligible for rewriting too.
	active := strings.TrimPrefix(strings.TrimSpace(line), "#")
	fields := strings.Fields(active)
	if len(fields) < 2 {
		return ""
	}
	return fields[0]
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
