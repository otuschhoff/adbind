package winbindquery

import (
	"fmt"

	"github.com/otuschhoff/adbind/pkg/protocol"
)

// CommandPolicy describes whether a source-profiled command is exposed and why.
type CommandPolicy struct {
	Number    uint32
	Name      string
	Supported bool
	Reason    string
}

func commandPolicy(name string) (bool, string) {
	switch name {
	case protocol.CmdNameInterfaceVersion, protocol.CmdNameInfo, protocol.CmdNamePing,
		protocol.CmdNameGetPWName, protocol.CmdNameGetPWUID, protocol.CmdNameGetPWSID, protocol.CmdNameGetGRName, protocol.CmdNameGetGRGID, protocol.CmdNameGetGroups,
		protocol.CmdNameLookupName, protocol.CmdNameLookupSID, protocol.CmdNameSIDsToXIDs, protocol.CmdNameXIDsToSIDs, protocol.CmdNameLookupRIDs, protocol.CmdNameLookupSIDs,
		protocol.CmdNameGetUserSIDs, protocol.CmdNameGetUserDomGroups, protocol.CmdNameGetSIDAliases, protocol.CmdNameDomainName, protocol.CmdNameNetBIOSName, protocol.CmdNameDomainInfo,
		protocol.CmdNameGetDCName, protocol.CmdNameDSGetDCName, protocol.CmdNameWINSByName, protocol.CmdNameWINSByIP:
		return true, "read-only public query; requested facts and flags must be available"
	case protocol.CmdNameSetPWEnt, protocol.CmdNameGetPWEnt, protocol.CmdNameEndPWEnt, protocol.CmdNameSetGREnt, protocol.CmdNameGetGREnt, protocol.CmdNameEndGREnt, protocol.CmdNameGetGRLst:
		return true, "bounded source-fenced per-connection enumeration"
	case protocol.CmdNamePingDC, "DC_INFO":
		return false, "matching active DC status/inventory provider is unavailable"
	default:
		return false, "no implemented public read-only contract; authentication, private/internal and mutating dispatch is forbidden"
	}
}

// CommandPolicies enumerates every source enum, independently of legacy
// CommandInfo.Supported and replay command aliases.
func CommandPolicies(profileID string) ([]CommandPolicy, error) {
	profile, err := protocol.NativeWinbindProfileByID(profileID)
	if err != nil {
		return nil, fmt.Errorf("load winbind caller policy profile: %w", err)
	}
	commands, err := protocol.NativeCommands(profile.InterfaceVersion())
	if err != nil {
		return nil, fmt.Errorf("load winbind caller policy commands: %w", err)
	}
	result := make([]CommandPolicy, 0, len(commands))
	for _, command := range commands {
		supported, reason := commandPolicy(command.Name)
		result = append(result, CommandPolicy{Number: command.Wire, Name: command.Name, Supported: supported, Reason: reason})
	}
	return result, nil
}

// Capabilities returns supported commands with optional features disabled.
func Capabilities(profileID string) ([]string, error) {
	return EnabledCapabilities(profileID, false)
}

// EnabledCapabilities returns supported commands with enumeration controlled by enabled.
func EnabledCapabilities(profileID string, enumeration bool) ([]string, error) {
	return OptionsCapabilities(profileID, Options{Enumeration: enumeration})
}

// OptionsCapabilities returns commands enabled by the responder options.
func OptionsCapabilities(profileID string, options Options) ([]string, error) {
	policies, err := CommandPolicies(profileID)
	if err != nil {
		return nil, err
	}
	var result []string
	for _, policy := range policies {
		switch policy.Name {
		case protocol.CmdNameSetPWEnt, protocol.CmdNameGetPWEnt, protocol.CmdNameEndPWEnt, protocol.CmdNameSetGREnt, protocol.CmdNameGetGREnt, protocol.CmdNameEndGREnt, protocol.CmdNameGetGRLst:
			if !options.Enumeration {
				continue
			}
		case protocol.CmdNameWINSByName, protocol.CmdNameWINSByIP:
			if options.WINS == nil {
				continue
			}
		}
		if policy.Supported {
			result = append(result, policy.Name)
		}
	}
	return result, nil
}
