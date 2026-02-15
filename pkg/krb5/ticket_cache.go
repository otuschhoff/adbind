package krb5

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"time"
	"unsafe"

	"github.com/jcmturner/gokrb5/v8/client"
	"github.com/otuschhoff/adbind/pkg/logging"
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
	return getKrbCacheJSON(krbClient)
}

// GetTGTExpiry retrieves the expiry time for the Kerberos TGT (Ticket Granting Ticket).
// The TGT is typically cached for the given realm.
// Returns (expiry, found).
func (tc *ticketCacheImpl) GetTGTExpiry(krbClient *client.Client, realm string) (time.Time, bool) {
	if krbClient == nil {
		return time.Time{}, false
	}
	jsonStr, err := getKrbSessionsJSON(krbClient)
	if err != nil || jsonStr == "" {
		return time.Time{}, false
	}
	var sessions []struct {
		Realm   string    `json:"Realm"`
		EndTime time.Time `json:"EndTime"`
	}
	if err := json.Unmarshal([]byte(jsonStr), &sessions); err != nil {
		return time.Time{}, false
	}
	for _, sess := range sessions {
		if strings.EqualFold(sess.Realm, realm) {
			return sess.EndTime, true
		}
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

func getKrbSessionsJSON(cl *client.Client) (string, error) {
	if cl == nil {
		return "", fmt.Errorf("kerberos client is nil")
	}
	clientVal := reflect.ValueOf(cl)
	if clientVal.Kind() != reflect.Pointer || clientVal.IsNil() {
		return "", fmt.Errorf("kerberos client is invalid")
	}
	clientVal = clientVal.Elem()
	sessionsVal := clientVal.FieldByName("sessions")
	if !sessionsVal.IsValid() || sessionsVal.IsNil() {
		return "", fmt.Errorf("kerberos sessions not available")
	}
	if !sessionsVal.CanAddr() {
		return "", fmt.Errorf("kerberos sessions address unavailable")
	}
	sessionsVal = reflect.NewAt(sessionsVal.Type(), unsafe.Pointer(sessionsVal.UnsafeAddr())).Elem()
	method := sessionsVal.MethodByName("JSON")
	if !method.IsValid() {
		return "", fmt.Errorf("kerberos sessions JSON method not found")
	}
	results := method.Call(nil)
	if len(results) != 2 {
		return "", fmt.Errorf("kerberos sessions JSON returned unexpected results")
	}
	if !results[1].IsNil() {
		if err, ok := results[1].Interface().(error); ok {
			return "", err
		}
		return "", fmt.Errorf("kerberos sessions JSON returned error")
	}
	jsonStr, ok := results[0].Interface().(string)
	if !ok {
		return "", fmt.Errorf("kerberos sessions JSON returned non-string")
	}
	return jsonStr, nil
}

func getKrbCacheJSON(cl *client.Client) (string, error) {
	if cl == nil {
		return "", fmt.Errorf("kerberos client is nil")
	}
	clientVal := reflect.ValueOf(cl)
	if clientVal.Kind() != reflect.Pointer || clientVal.IsNil() {
		return "", fmt.Errorf("kerberos client is invalid")
	}
	clientVal = clientVal.Elem()
	cacheVal := clientVal.FieldByName("cache")
	if !cacheVal.IsValid() || cacheVal.IsNil() {
		return "", fmt.Errorf("kerberos cache not available")
	}
	if !cacheVal.CanAddr() {
		return "", fmt.Errorf("kerberos cache address unavailable")
	}
	cacheVal = reflect.NewAt(cacheVal.Type(), unsafe.Pointer(cacheVal.UnsafeAddr())).Elem()
	method := cacheVal.MethodByName("JSON")
	if !method.IsValid() {
		return "", fmt.Errorf("kerberos cache JSON method not found")
	}
	results := method.Call(nil)
	if len(results) != 2 {
		return "", fmt.Errorf("kerberos cache JSON returned unexpected results")
	}
	if !results[1].IsNil() {
		if err, ok := results[1].Interface().(error); ok {
			return "", err
		}
		return "", fmt.Errorf("kerberos cache JSON returned error")
	}
	jsonStr, ok := results[0].Interface().(string)
	if !ok {
		return "", fmt.Errorf("kerberos cache JSON returned non-string")
	}
	return jsonStr, nil
}
