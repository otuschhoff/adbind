package credential

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/otuschhoff/gokrb5/v8/client"
	"github.com/otuschhoff/gokrb5/v8/messages"
	"github.com/otuschhoff/gokrb5/v8/types"
)

// ServiceTicketDetails holds validity times when the selected ticket can be matched to its cache entry.
type ServiceTicketDetails struct {
	Available                                bool
	AuthTime, StartTime, EndTime, RenewUntil time.Time
}

func selectedTicketDetails(value *client.Client, ticket []byte, key types.EncryptionKey) ServiceTicketDetails {
	snapshot, err := value.CCache()
	if err != nil {
		return ServiceTicketDetails{}
	}
	defer EraseCredentialExport(snapshot)
	for _, entry := range snapshot.GetEntries() {
		if bytes.Equal(entry.Ticket, ticket) && entry.Key.KeyType == key.KeyType && bytes.Equal(entry.Key.KeyValue, key.KeyValue) {
			return ServiceTicketDetails{
				Available: true, AuthTime: entry.AuthTime.UTC(), StartTime: entry.StartTime.UTC(),
				EndTime: entry.EndTime.UTC(), RenewUntil: entry.RenewTill.UTC(),
			}
		}
	}
	return ServiceTicketDetails{}
}

// TicketInfo describes a cached ticket without exposing its encoded bytes or key.
type TicketInfo struct {
	SPN     string    `json:"SPN"`
	Realm   string    `json:"Realm"`
	EndTime time.Time `json:"EndTime"`
	EType   int       `json:"EType"`
	KVNO    int       `json:"KVNO"`
}

// Metadata reports cached ticket information and the client identity.
func Metadata(value *client.Client) ([]TicketInfo, string, error) {
	if value == nil {
		return nil, "", fmt.Errorf("kerberos client is nil")
	}
	snapshot, err := value.CCache()
	if err != nil {
		return nil, "", fmt.Errorf("kerberos metadata unavailable")
	}
	defer EraseCredentialExport(snapshot)
	entries := make([]TicketInfo, 0, len(snapshot.GetEntries()))
	identity := ""
	for _, credential := range snapshot.GetEntries() {
		if credential.EndTime.IsZero() || len(credential.Ticket) == 0 {
			continue
		}
		var ticket messages.Ticket
		if err := ticket.Unmarshal(credential.Ticket); err != nil {
			return nil, "", fmt.Errorf("invalid exported Kerberos ticket metadata")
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
