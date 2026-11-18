package main

import (
	"strings"

	"github.com/otuschhoff/adbind/pkg/protocol"
)

func (r *reportOutput) printInvocation(label string, args []string) {
	r.printf("%s invocation: [arguments redacted; %d arguments]\n", label, len(args))
}

func replayComparisonNote(packet comparePacket, note string) string {
	if packet.redact || sensitiveCommand(packet.cmd, packet.cmdName) {
		return "allowed compatibility variation; details redacted"
	}
	return note
}

func sensitiveCommand(cmd uint32, name string) bool {
	if sensitivePacket(name) || wbinfoInvocationHasCompatCmd13PamAuth() {
		return true
	}
	// Diagnostic traces mix legacy and native numbering. An ambiguous wire
	// command must not expose credentials merely because a display alias wins.
	for _, version := range []int{31, 32, 33} {
		if command, found := protocol.NativeCommand(version, cmd); found && sensitivePacket(command.Name) {
			return true
		}
	}
	return false
}

func sensitivePacket(name string) bool {
	name = strings.ToUpper(name)
	return name == "" || strings.Contains(name, "UNKNOWN") ||
		strings.Contains(name, "PAM_") || strings.Contains(name, "AUTH") ||
		strings.Contains(name, "CCACHE") || strings.Contains(name, "MACHACC") ||
		strings.Contains(name, "DUAL_")
}
