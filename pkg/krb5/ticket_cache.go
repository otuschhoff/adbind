package krb5

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	credential "github.com/otuschhoff/adbind/ad/compat/credential"
	"github.com/otuschhoff/adbind/pkg/persist"
	"github.com/otuschhoff/gokrb5/v8/client"
	"github.com/otuschhoff/gokrb5/v8/credentials"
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

// NewTicketCache creates the Kerberos ticket metadata cache.
func NewTicketCache() TicketCache { return &ticketCacheImpl{} }

// SetDebug is retained for the ticket-cache interface; diagnostics are external.
func (tc *ticketCacheImpl) SetDebug(_ bool) {}

// GetTicketExpiry returns the unexpired service-ticket expiry for spn.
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

// GetTGTExpiry returns the unexpired ticket-granting-ticket expiry for realm.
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

// GetCacheJSON serializes the client's cached ticket metadata.
func (tc *ticketCacheImpl) GetCacheJSON(value *client.Client) (string, error) {
	if value == nil {
		return "", nil
	}
	return getKrbCacheJSON(value)
}

// FormatExpiry formats a ticket expiry for diagnostics.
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
	entries, realm, err := credential.Metadata(value)
	if err != nil {
		return entries, realm, fmt.Errorf("read Kerberos ticket metadata: %w", err)
	}
	return entries, realm, nil
}

func eraseCredentialExport(snapshot *credentials.CCache) {
	credential.EraseCredentialExport(snapshot)
}
