package krb5

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/otuschhoff/gokrb5/v8/client"
	"github.com/otuschhoff/gokrb5/v8/credentials"
	"github.com/otuschhoff/gokrb5/v8/messages"
)

// TicketInfo describes a cached ticket without exposing its encoded bytes or key.
type TicketInfo struct {
	SPN     string    `json:"SPN"`
	Realm   string    `json:"Realm"`
	EndTime time.Time `json:"EndTime"`
	EType   int       `json:"EType"`
	KVNO    int       `json:"KVNO"`
}

// readTicketMetadata reports cached ticket information and the client identity.
func readTicketMetadata(value *client.Client) ([]TicketInfo, string, error) {
	if value == nil {
		return nil, "", errors.New("kerberos client is nil")
	}
	snapshot, err := value.CCache()
	if err != nil {
		return nil, "", errors.New("kerberos metadata unavailable")
	}
	defer eraseCredentialExport(snapshot)
	entries := make([]TicketInfo, 0, len(snapshot.GetEntries()))
	identity := ""
	for _, credential := range snapshot.GetEntries() {
		if credential.EndTime.IsZero() || len(credential.Ticket) == 0 {
			continue
		}
		var ticket messages.Ticket
		if err := ticket.Unmarshal(credential.Ticket); err != nil {
			return nil, "", errors.New("invalid exported Kerberos ticket metadata")
		}
		parts := credential.Server.PrincipalName.NameString
		realm := credential.Server.Realm
		if len(parts) == 2 && parts[0] == "krbtgt" {
			realm = parts[1]
			if realm == snapshot.GetClientRealm() {
				encoded, _ := json.Marshal(struct {
					Principal []string
					Realm     string
					Ticket    [32]byte
				}{snapshot.GetClientPrincipalName().NameString, realm, sha256.Sum256(credential.Ticket)})
				identity = fmt.Sprintf("%x", sha256.Sum256(encoded))
			}
		}
		entries = append(entries, TicketInfo{SPN: strings.Join(parts, "/"), Realm: realm, EndTime: credential.EndTime.UTC(), EType: int(ticket.EncPart.EType), KVNO: ticket.EncPart.KVNO})
	}
	return entries, identity, nil
}

// eraseCredentialExport overwrites sensitive bytes in an owned cache snapshot.
func eraseCredentialExport(snapshot *credentials.CCache) {
	if snapshot == nil {
		return
	}
	for _, credential := range snapshot.GetEntries() {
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
