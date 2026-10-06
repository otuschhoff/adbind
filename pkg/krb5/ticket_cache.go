package krb5

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/otuschhoff/adbind/pkg/persist"
	"github.com/otuschhoff/gokrb5/v8/client"
	"github.com/otuschhoff/gokrb5/v8/credentials"
	"github.com/otuschhoff/gokrb5/v8/messages"
)

const krbDisplayPrefix = "krb5:display:v2:"

type persistedKrbExpiry struct {
	Version      int        `json:"version"`
	CredentialID string     `json:"credential_id"`
	StoredAt     time.Time  `json:"stored_at"`
	ExpiresAt    time.Time  `json:"expires_at"`
	Ticket       TicketInfo `json:"ticket"`
}

type ticketCacheImpl struct{}

func NewTicketCache() TicketCache                 { return &ticketCacheImpl{} }
func (tc *ticketCacheImpl) SetDebug(enabled bool) {}

func (tc *ticketCacheImpl) GetTicketExpiry(value *client.Client, spn string) (time.Time, bool) {
	if value == nil {
		return time.Time{}, false
	}
	entries, identity, err := ticketMetadataSnapshot(value)
	if err != nil {
		return time.Time{}, false
	}
	request, realm := splitSPNRealm(spn)
	for _, entry := range entries {
		if strings.EqualFold(entry.SPN, request) && (realm == "" || strings.EqualFold(entry.Realm, realm)) && time.Now().Before(entry.EndTime) {
			persistDisplayExpiry(persist.Global(), identity, entry)
			return entry.EndTime, true
		}
	}
	return time.Time{}, false
}

func (tc *ticketCacheImpl) GetTGTExpiry(value *client.Client, realm string) (time.Time, bool) {
	if value == nil {
		return time.Time{}, false
	}
	entries, identity, err := ticketMetadataSnapshot(value)
	if err != nil {
		return time.Time{}, false
	}
	for _, entry := range entries {
		if strings.HasPrefix(entry.SPN, "krbtgt/") && strings.EqualFold(entry.Realm, realm) && time.Now().Before(entry.EndTime) {
			persistDisplayExpiry(persist.Global(), identity, entry)
			return entry.EndTime, true
		}
	}
	return time.Time{}, false
}

func displayExpiryKey(identity, spn, realm string) string {
	encoded, _ := json.Marshal([]string{spn, realm})
	return krbDisplayPrefix + identity + ":" + fmt.Sprintf("%x", sha256.Sum256(encoded))
}

func persistDisplayExpiry(store *persist.Store, identity string, entry TicketInfo) {
	if store == nil || len(identity) != 64 || entry.SPN == "" || len(entry.SPN) > 1024 || entry.Realm == "" || len(entry.Realm) > 254 {
		return
	}
	now := time.Now().UTC()
	if !now.Before(entry.EndTime) || entry.EndTime.Sub(now) > 24*time.Hour {
		return
	}
	record := persistedKrbExpiry{Version: 2, CredentialID: identity, StoredAt: now, ExpiresAt: entry.EndTime, Ticket: entry}
	_ = store.SetJSONBounded(displayExpiryKey(identity, entry.SPN, entry.Realm), krbDisplayPrefix, record, entry.EndTime, 512, 2048)
}

func getDisplayExpiry(store *persist.Store, identity, spn, realm string) (time.Time, bool) {
	if store == nil || len(identity) != 64 {
		return time.Time{}, false
	}
	var record persistedKrbExpiry
	found, err := store.GetJSON(displayExpiryKey(identity, spn, realm), &record)
	now := time.Now().UTC()
	if err != nil || !found || record.Version != 2 || record.CredentialID != identity || record.Ticket.SPN != spn || record.Ticket.Realm != realm || record.StoredAt.IsZero() || record.StoredAt.After(now) || !record.ExpiresAt.Equal(record.Ticket.EndTime) || !now.Before(record.ExpiresAt) || record.ExpiresAt.Sub(record.StoredAt) <= 0 || record.ExpiresAt.Sub(record.StoredAt) > 24*time.Hour {
		return time.Time{}, false
	}
	return record.ExpiresAt, true
}

func (tc *ticketCacheImpl) GetCacheJSON(value *client.Client) (string, error) {
	if value == nil {
		return "", nil
	}
	return getKrbCacheJSON(value)
}

func (tc *ticketCacheImpl) FormatExpiry(expiry time.Time) string {
	if expiry.IsZero() {
		return "unknown"
	}
	return expiry.UTC().Format(time.RFC3339)
}

func getKrbCacheJSON(value *client.Client) (string, error) {
	entries, err := ticketMetadata(value)
	if err != nil {
		return "", err
	}
	encoded, err := json.Marshal(entries)
	return string(encoded), err
}

func getKrbSessionsJSON(value *client.Client) (string, error) {
	entries, err := ticketMetadata(value)
	if err != nil {
		return "", err
	}
	var sessions []TicketInfo
	for _, entry := range entries {
		if strings.HasPrefix(entry.SPN, "krbtgt/") {
			sessions = append(sessions, entry)
		}
	}
	encoded, err := json.Marshal(sessions)
	return string(encoded), err
}

func ticketMetadata(value *client.Client) ([]TicketInfo, error) {
	entries, _, err := ticketMetadataSnapshot(value)
	return entries, err
}

func ticketMetadataSnapshot(value *client.Client) ([]TicketInfo, string, error) {
	if value == nil {
		return nil, "", fmt.Errorf("Kerberos client is nil")
	}
	snapshot, err := value.CCache()
	if err != nil {
		return nil, "", fmt.Errorf("Kerberos metadata unavailable")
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
