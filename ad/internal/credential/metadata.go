package credential

import (
	"bytes"
	"time"

	"github.com/otuschhoff/gokrb5/v8/client"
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
