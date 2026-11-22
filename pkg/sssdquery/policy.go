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
		switch command {
		case "GETNAMEBYCERT", "GETLISTBYCERT":
			if options.Certificates {
				result = append(result, command)
			}
		case "GET_SUBID_RANGES":
			if options.SubIDs {
				result = append(result, command)
			}
		case "GETSERVBYNAME", "GETSERVBYPORT", "SETSERVENT", "GETSERVENT", "ENDSERVENT":
			if options.Services {
				result = append(result, command)
			}
		case "GETHOSTBYNAME2", "GETHOSTBYADDR", "SETHOSTENT", "GETHOSTENT", "ENDHOSTENT":
			if options.Hosts {
				result = append(result, command)
			}
		case "GETNETBYNAME", "GETNETBYADDR", "SETNETENT", "GETNETENT", "ENDNETENT":
			if options.Networks {
				result = append(result, command)
			}
		case "GET_VERSION", "GETPWNAM", "GETPWUID", "GETGRNAM", "GETGRGID", "INITGR",
			"GETSIDBYNAME", "GETSIDBYID", "GETSIDBYUID", "GETSIDBYGID",
			"GETNAMEBYSID", "GETIDBYSID", "GETORIGBYNAME",
			"GETORIGBYUSERNAME", "GETORIGBYGROUPNAME", "GETSIDBYUSERNAME", "GETSIDBYGROUPNAME":
			result = append(result, command)
		case "SETPWENT", "GETPWENT", "ENDPWENT", "SETGRENT", "GETGRENT", "ENDGRENT":
			if options.Enumeration {
				result = append(result, command)
			}
		case "SETNETGRENT":
			if options.Netgroups {
				result = append(result, command)
			}
		case "GETPWNAM_EX", "GETPWUID_EX", "GETGRNAM_EX", "GETGRGID_EX", "INITGR_EX":
			result = append(result, command+"(flags=0)")
		}
	}
	return result, nil
}
