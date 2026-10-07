package ldappolicy

import (
	"slices"
	"strings"
)

func AttributeName(name string) bool {
	for index, char := range name {
		if !((char >= 'a' && char <= 'z') || (index > 0 && ((char >= '0' && char <= '9') || char == '-'))) {
			return false
		}
	}
	return name != ""
}

func SensitiveAttribute(name string) bool {
	name = strings.ToLower(strings.SplitN(name, ";", 2)[0])
	if strings.HasPrefix(name, "mslaps-") && strings.Contains(name, "password") {
		return true
	}
	return slices.Contains([]string{
		"unicodepwd", "userpassword", "supplementalcredentials", "dbcspwd", "ntpwdhistory", "lmpwdhistory",
		"ms-mcs-admpwd", "mslaps-password", "mslaps-encryptedpassword", "mslaps-encrypteddsrmpassword",
		"mslaps-encryptedpasswordhistory", "msds-managedpassword", "msds-managedpasswordid",
		"msfve-recoverypassword", "msfve-keypackage", "ntsecuritydescriptor", "mspkiaccountcredentials",
	}, name)
}
