package credential

import "github.com/otuschhoff/gokrb5/v9/credentials"

// EraseCredentialExport overwrites sensitive bytes in an owned cache snapshot.
func EraseCredentialExport(snapshot *credentials.CCache) {
	if snapshot == nil {
		return
	}
	for _, credential := range snapshot.Credentials {
		if credential == nil {
			continue
		}
		for _, secret := range [][]byte{credential.Key.KeyValue, credential.Ticket, credential.SecondTicket} {
			for index := range secret {
				secret[index] = 0
			}
		}
		for _, auth := range credential.AuthData {
			for index := range auth.ADData {
				auth.ADData[index] = 0
			}
		}
	}
}
