package krb5

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/otuschhoff/adbind/pkg/persist"
	"github.com/otuschhoff/gokrb5/v9/client"
)

const (
	krbDisplayPrefix       = "krb5:display:v2:"
	displayExpiryVersion   = 2
	credentialIDHexLen     = 64
	maxSPNLen              = 1024
	maxRealmLen            = 254
	maxDisplayExpiryTTL    = 24 * time.Hour
	displayCacheMaxEntries = 512
	displayCacheMaxBytes   = 2048
)

type persistedKrbExpiry struct {
	Version      int        `json:"version"`
	CredentialID string     `json:"credential_id"`
	StoredAt     time.Time  `json:"stored_at"`
	ExpiresAt    time.Time  `json:"expires_at"`
	Ticket       TicketInfo `json:"ticket"`
}

// TicketMetadataCache reads ticket expiration metadata from Kerberos clients.
type TicketMetadataCache struct{ stores *persist.Owner }

// NewTicketCache creates the Kerberos ticket metadata cache.
func NewTicketCache() *TicketMetadataCache { return &TicketMetadataCache{} }

// SetDebug is retained for the ticket-cache interface; diagnostics are external.
func (tc *TicketMetadataCache) SetDebug(_ bool) {}

func (tc *TicketMetadataCache) activeStore() *persist.Store {
	if tc == nil {
		return nil
	}
	return tc.stores.Active()
}

// GetTicketExpiry returns the unexpired service-ticket expiry for spn.
func (tc *TicketMetadataCache) GetTicketExpiry(value *client.Client, spn string) (time.Time, bool) {
	if value == nil {
		return time.Time{}, false
	}
	entries, identity, err := ticketMetadataSnapshot(value)
	if err != nil {
		return time.Time{}, false
	}
	now := time.Now()
	request, realm := splitSPNRealm(spn)
	for _, entry := range entries {
		if strings.EqualFold(entry.SPN, request) && (realm == "" || strings.EqualFold(entry.Realm, realm)) && now.Before(entry.EndTime) {
			persistDisplayExpiry(tc.activeStore(), identity, entry)
			return entry.EndTime, true
		}
	}
	return time.Time{}, false
}

// GetTGTExpiry returns the unexpired ticket-granting-ticket expiry for realm.
func (tc *TicketMetadataCache) GetTGTExpiry(value *client.Client, realm string) (time.Time, bool) {
	if value == nil {
		return time.Time{}, false
	}
	entries, identity, err := ticketMetadataSnapshot(value)
	if err != nil {
		return time.Time{}, false
	}
	now := time.Now()
	for _, entry := range entries {
		if strings.HasPrefix(entry.SPN, "krbtgt/") && strings.EqualFold(entry.Realm, realm) && now.Before(entry.EndTime) {
			persistDisplayExpiry(tc.activeStore(), identity, entry)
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
	if store == nil || len(identity) != credentialIDHexLen || entry.SPN == "" || len(entry.SPN) > maxSPNLen || entry.Realm == "" || len(entry.Realm) > maxRealmLen {
		return
	}
	now := time.Now().UTC()
	if !now.Before(entry.EndTime) || entry.EndTime.Sub(now) > maxDisplayExpiryTTL {
		return
	}
	record := persistedKrbExpiry{Version: displayExpiryVersion, CredentialID: identity, StoredAt: now, ExpiresAt: entry.EndTime, Ticket: entry}
	_ = store.SetCBORBounded(displayExpiryKey(identity, entry.SPN, entry.Realm), krbDisplayPrefix, record, entry.EndTime, displayCacheMaxEntries, displayCacheMaxBytes)
}

func getDisplayExpiry(store *persist.Store, identity, spn, realm string) bool {
	if store == nil || len(identity) != credentialIDHexLen {
		return false
	}
	var record persistedKrbExpiry
	found, err := store.GetCBOR(displayExpiryKey(identity, spn, realm), &record)
	now := time.Now().UTC()
	if err != nil || !found || record.Version != displayExpiryVersion || record.CredentialID != identity || record.Ticket.SPN != spn || record.Ticket.Realm != realm || record.StoredAt.IsZero() || record.StoredAt.After(now) || !record.ExpiresAt.Equal(record.Ticket.EndTime) || !now.Before(record.ExpiresAt) || record.ExpiresAt.Sub(record.StoredAt) <= 0 || record.ExpiresAt.Sub(record.StoredAt) > maxDisplayExpiryTTL {
		return false
	}
	return true
}

// GetCacheJSON serializes the client's cached ticket metadata.
func (tc *TicketMetadataCache) GetCacheJSON(value *client.Client) (string, error) {
	if value == nil {
		return "", nil
	}
	return getKrbCacheJSON(value)
}

// FormatExpiry formats a ticket expiry for diagnostics.
func (tc *TicketMetadataCache) FormatExpiry(expiry time.Time) string {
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

func ticketMetadata(value *client.Client) ([]TicketInfo, error) {
	entries, _, err := ticketMetadataSnapshot(value)
	return entries, err
}

func ticketMetadataSnapshot(value *client.Client) ([]TicketInfo, string, error) {
	entries, realm, err := readTicketMetadata(value)
	if err != nil {
		return entries, realm, fmt.Errorf("read Kerberos ticket metadata: %w", err)
	}
	return entries, realm, nil
}
