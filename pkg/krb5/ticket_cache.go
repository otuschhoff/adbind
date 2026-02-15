package krb5

import (
	"encoding/json"
	"github.com/otuschhoff/adbind/pkg/logging"
	"strings"
	"time"

	"github.com/jcmturner/gokrb5/v8/client"
)

// ticketCacheImpl implements TicketCache for managing Kerberos ticket information.
type ticketCacheImpl struct {
	debug bool
}

// NewTicketCache creates a new ticket cache manager.
func NewTicketCache() TicketCache {
	return &ticketCacheImpl{}
}

// GetTicketExpiry retrieves the expiry time for a cached ticket SPN.
// Returns (expiry, found).
func (tc *ticketCacheImpl) GetTicketExpiry(krbClient *client.Client, spn string) (time.Time, bool) {
	if krbClient == nil {
		return time.Time{}, false
	}

	jsonStr, err := tc.GetCacheJSON(krbClient)
	if err != nil || jsonStr == "" {
		return time.Time{}, false
	}

	var entries []TicketInfo
	if err := json.Unmarshal([]byte(jsonStr), &entries); err != nil {
		if tc.debug {
			logging.Infof("[TICKET-CACHE] Failed to parse cache JSON: %v", err)
		}
		return time.Time{}, false
	}

	for _, entry := range entries {
		if strings.EqualFold(entry.SPN, spn) {
			if tc.debug {
				logging.Infof("[TICKET-CACHE] Found expiry for %s: %v", spn, entry.EndTime)
			}
			return entry.EndTime, true
		}
	}

	if tc.debug {
		logging.Infof("[TICKET-CACHE] No expiry found for SPN: %s", spn)
	}
	return time.Time{}, false
}

// GetCacheJSON returns cached ticket information as JSON.
// This extracts credentials from the Kerberos client's internal state.
func (tc *ticketCacheImpl) GetCacheJSON(krbClient *client.Client) (string, error) {
	if krbClient == nil {
		return "", nil
	}

	// For Phase 2, return empty cache as gokrb5's credentials interface varies
	// This will be fully implemented in Phase 2 integration
	return "[]", nil
}

// GetTGTExpiry retrieves the expiry time for the Kerberos TGT (Ticket Granting Ticket).
// The TGT is typically cached for the given realm.
// Returns (expiry, found).
func (tc *ticketCacheImpl) GetTGTExpiry(krbClient *client.Client, realm string) (time.Time, bool) {
	if krbClient == nil {
		return time.Time{}, false
	}

	// For Phase 2, return no TGT as gokrb5's credentials interface varies
	// This will be fully implemented in Phase 2 integration
	if tc.debug {
		logging.Infof("[TICKET-CACHE] TGT lookup for realm: %s (not yet implemented)", realm)
	}
	return time.Time{}, false
}

// FormatExpiry formats a ticket expiry time for logging.
// Returns "unknown" for zero-valued times.
func (tc *ticketCacheImpl) FormatExpiry(expiry time.Time) string {
	if expiry.IsZero() {
		return "unknown"
	}
	return expiry.UTC().Format(time.RFC3339)
}

// SetDebug enables/disables debug logging for ticket cache operations.
func (tc *ticketCacheImpl) SetDebug(enabled bool) {
	tc.debug = enabled
	if enabled {
		logging.Info("[TICKET-CACHE] Debug logging enabled")
	}
}
