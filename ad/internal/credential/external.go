package credential

import (
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/otuschhoff/gokrb5/v8/client"
	krbconfig "github.com/otuschhoff/gokrb5/v8/config"
	"github.com/otuschhoff/gokrb5/v8/credentials"
	"github.com/otuschhoff/gokrb5/v8/crypto"
	"github.com/otuschhoff/gokrb5/v8/messages"
)

// CacheExpiry bounds a borrowed snapshot by the longest usable ticket. A
// service-only cache is valid, but cannot obtain uncached services without a TGT.
func CacheExpiry(snapshot *credentials.CCache, now time.Time) (time.Time, error) {
	principal := snapshot.GetClientPrincipalName()
	realm := snapshot.GetClientRealm()
	if realm == "" || len(principal.NameString) == 0 {
		return time.Time{}, fmt.Errorf("external ccache has no default principal")
	}
	var expiry time.Time
	seen := make(map[string]bool)
	for _, entry := range snapshot.GetEntries() {
		name := strings.Join(entry.Server.PrincipalName.NameString, "/") + "@" + entry.Server.Realm
		if seen[name] || !entry.Client.PrincipalName.Equal(principal) || entry.Client.Realm != realm ||
			len(entry.Key.KeyValue) == 0 || len(entry.Ticket) == 0 {
			return time.Time{}, fmt.Errorf("external ccache has duplicate, mismatched or incomplete ticket entries")
		}
		seen[name] = true
		etype, err := crypto.GetEtype(entry.Key.KeyType)
		if err != nil || len(entry.Key.KeyValue) != etype.GetKeyByteSize() {
			return time.Time{}, fmt.Errorf("external ccache has an invalid session key")
		}
		var ticket messages.Ticket
		if err := ticket.Unmarshal(entry.Ticket); err != nil || ticket.Realm != entry.Server.Realm ||
			!ticket.SName.Equal(entry.Server.PrincipalName) {
			return time.Time{}, fmt.Errorf("external ccache ticket and server metadata disagree")
		}
		if entry.StartTime.After(now) {
			return time.Time{}, fmt.Errorf("external ccache has a not-yet-valid ticket")
		}
		if entry.EndTime.After(expiry) {
			expiry = entry.EndTime
		}
	}
	if !expiry.After(now) {
		return time.Time{}, ErrClientExpired
	}
	return expiry, nil
}

// FromExternal consumes an owned in-memory copy, never the application's file.
// Unlike keytab login, this performs no AS exchange and starts no renewal work.
func FromExternal(snapshot *credentials.CCache, config *krbconfig.Config, transport KDCTransport) (*client.Client, *Control, error) {
	defer transport.ClearContext()
	expiry, err := CacheExpiry(snapshot, time.Now())
	if err != nil {
		return nil, nil, err
	}
	recorded := &recordedTransport{KDCTransport: transport}
	value, err := client.NewFromCCache(snapshot, config, client.DisablePAReqEncPARep(true), client.KKDCPClient(&http.Client{Transport: recorded}))
	if err != nil {
		if value != nil {
			value.Destroy()
		}
		return nil, nil, fmt.Errorf("external Kerberos snapshot invalid: %w", err)
	}
	return value, &Control{Transport: recorded, Snapshot: snapshot, Expires: expiry}, nil
}
