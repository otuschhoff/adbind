package stracedecode

import (
	"strings"

	"github.com/otuschhoff/adbind/pkg/protocol"
)

func (r *reportOutput) printInvocation(label string, args []string) {
	r.printf("%s invocation: [arguments redacted; %d arguments]\n", label, len(args))
}

func replayComparisonNote(packet comparePacket, note string) string {
	if packet.redact || sensitiveCommand(packet.meta, packet.cmd, packet.cmdName) {
		return "allowed compatibility variation; details redacted"
	}
	return note
}

const (
	winbindProtocolV31 = 31
	winbindProtocolV32 = 32
	winbindProtocolV33 = 33
)

func sensitiveCommand(meta traceMetadata, cmd uint32, name string) bool {
	if sensitivePacket(name) || meta.pamAuth {
		return true
	}
	// Diagnostic traces mix legacy and native numbering. An ambiguous wire
	// command must not expose credentials merely because a display alias wins.
	for _, version := range [...]int{winbindProtocolV31, winbindProtocolV32, winbindProtocolV33} {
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
