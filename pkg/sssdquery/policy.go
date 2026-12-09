package sssdquery

import (
	"fmt"

	"github.com/otuschhoff/adbind/pkg/protocol"
)

// Capabilities returns the public SSSD commands enabled for the default options.
func Capabilities(profileID string) ([]string, error) {
	return EnabledCapabilities(profileID, false)
}

// EnabledCapabilities returns public SSSD commands with optional enumeration.
func EnabledCapabilities(profileID string, enumeration bool) ([]string, error) {
	return OptionsCapabilities(profileID, Options{Enumeration: enumeration})
}

// OptionsCapabilities returns public SSSD commands enabled by options.
func OptionsCapabilities(profileID string, options Options) ([]string, error) {
	profile, err := protocol.SSSDProfileByID(profileID)
	if err != nil {
		return nil, fmt.Errorf("load SSSD caller policy profile: %w", err)
	}
	if err := validateSubIDProfile(profileID, options.SubIDs); err != nil {
		return nil, err
	}
	var result []string
	for raw := uint32(0); raw <= 0x130; raw++ {
		command, known := profile.Command(raw)
		if !known {
			continue
		}
		if !capabilityEnabled(command, options) {
			continue
		}
		switch command {
		case cmdGetPWNameEx, cmdGetPWUIDEx, cmdGetGRNameEx, cmdGetGRGIDEx, cmdInitGREx:
			command += "(flags=0)"
		}
		result = append(result, command)
	}
	return result, nil
}

func capabilityEnabled(command string, options Options) bool {
	switch command {
	case cmdGetNameByCert, cmdGetListByCert:
		return options.Certificates
	case cmdGetSubIDRanges:
		return options.SubIDs
	case cmdGetServByName, cmdGetServByPort, cmdSetServEnt, cmdGetServEnt, cmdEndServEnt:
		return options.Services
	case cmdGetHostByName2, cmdGetHostByAddr, cmdSetHostEnt, cmdGetHostEnt, cmdEndHostEnt:
		return options.Hosts
	case cmdGetNetByName, cmdGetNetByAddr, cmdSetNetEnt, cmdGetNetEnt, cmdEndNetEnt:
		return options.Networks
	case cmdSetPWEnt, cmdGetPWEnt, cmdEndPWEnt, cmdSetGREnt, cmdGetGREnt, cmdEndGREnt:
		return options.Enumeration
	case cmdSetNetGREnt:
		return options.Netgroups
	case cmdGetVersion, cmdGetPWName, cmdGetPWUID, cmdGetGRName, cmdGetGRGID, cmdInitGR,
		cmdGetSIDByName, cmdGetSIDByID, cmdGetSIDByUID, cmdGetSIDByGID,
		cmdGetNameBySID, cmdGetIDBySID, cmdGetOrigByName,
		cmdGetOrigByUsername, cmdGetOrigByGroupname, cmdGetSIDByUsername, cmdGetSIDByGroupname,
		cmdGetPWNameEx, cmdGetPWUIDEx, cmdGetGRNameEx, cmdGetGRGIDEx, cmdInitGREx:
		return true
	default:
		return false
	}
}
