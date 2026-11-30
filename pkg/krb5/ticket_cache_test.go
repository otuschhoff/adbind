package krb5

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/pkg/persist"
	"github.com/otuschhoff/gokrb5/v8/client"
	krbconfig "github.com/otuschhoff/gokrb5/v8/config"
	"github.com/otuschhoff/gokrb5/v8/credentials"
	"github.com/otuschhoff/gokrb5/v8/messages"
	"github.com/otuschhoff/gokrb5/v8/types"
)

func testCredentialClient(t *testing.T, user string, expiry time.Time) (*client.Client, *credentials.CCache) {
	t.Helper()
	principal := types.PrincipalName{NameType: 1, NameString: []string{user}}
	snapshot := credentials.NewCCache(principal, "EXAMPLE.TEST")
	for _, parts := range [][]string{{"krbtgt", "EXAMPLE.TEST"}, {"krbtgt", "TRUST.TEST"}, {"ldap", "dc.example.test"}} {
		name := types.PrincipalName{NameType: 2, NameString: parts}
		ticket := messages.Ticket{TktVNO: 5, Realm: "EXAMPLE.TEST", SName: name, EncPart: types.EncryptedData{EType: 18, KVNO: 263, Cipher: []byte("synthetic-ticket-" + user)}}
		encoded, err := ticket.Marshal()
		if err != nil {
			t.Fatal(err)
		}
		snapshot.AddCredential(&credentials.Credential{Client: credentials.Principal{Realm: "EXAMPLE.TEST", PrincipalName: principal}, Server: credentials.Principal{Realm: "EXAMPLE.TEST", PrincipalName: name}, Key: types.EncryptionKey{KeyType: 18, KeyValue: bytes.Repeat([]byte{42}, 32)}, AuthTime: time.Now().Add(-time.Minute), StartTime: time.Now().Add(-time.Minute), EndTime: expiry, Ticket: encoded, SecondTicket: []byte("synthetic-second-ticket"), AuthData: []types.AuthorizationDataEntry{{ADType: 1, ADData: []byte("synthetic-auth-data")}}})
	}
	value, err := client.NewFromCCache(snapshot, krbconfig.New())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { value.Destroy(); eraseCredentialExport(snapshot) })
	return value, snapshot
}

func TestTicketMetadataSchemaIsolationAndErasure(t *testing.T) {
	expiry := time.Now().Add(time.Hour).Truncate(time.Second)
	value, _ := testCredentialClient(t, "machine$", expiry)
	manager := NewTicketCache()
	encoded, err := manager.GetCacheJSON(value)
	if err != nil {
		t.Fatal(err)
	}
	var records []map[string]json.RawMessage
	if unmarshalErr := json.Unmarshal([]byte(encoded), &records); unmarshalErr != nil {
		t.Fatal(unmarshalErr)
	}
	if len(records) != 3 {
		t.Fatalf("metadata entries=%d", len(records))
	}
	for _, record := range records {
		if len(record) != 5 {
			t.Fatal("non-whitelisted metadata fields", record)
		}
		for _, field := range []string{"SPN", "Realm", "EndTime", "EType", "KVNO"} {
			if _, ok := record[field]; !ok {
				t.Fatal("missing metadata field", field)
			}
		}
	}
	for _, secret := range []string{"synthetic-ticket", "synthetic-second-ticket", "synthetic-auth-data", "KeyValue", "Cipher", "Credentials"} {
		if strings.Contains(encoded, secret) {
			t.Fatal("exported credentials reached JSON")
		}
	}
	if got, ok := manager.GetTGTExpiry(value, "TRUST.TEST"); !ok || !got.Equal(expiry) {
		t.Fatal("cross-realm TGT metadata", got, ok)
	}
	if got, ok := manager.GetTicketExpiry(value, "ldap/dc.example.test@EXAMPLE.TEST"); !ok || !got.Equal(expiry) {
		t.Fatal("service expiry", got, ok)
	}
	snapshot, err := value.CCache()
	if err != nil {
		t.Fatal(err)
	}
	eraseCredentialExport(snapshot)
	for _, credential := range snapshot.GetEntries() {
		for _, secret := range [][]byte{credential.Key.KeyValue, credential.Ticket, credential.SecondTicket} {
			for _, value := range secret {
				if value != 0 {
					t.Fatal("export copy not erased")
				}
			}
		}
	}
	if _, err := manager.GetCacheJSON(value); err != nil {
		t.Fatal("export erasure corrupted live credentials", err)
	}
	if _, ok := manager.GetTicketExpiry(nil, "ldap/dc.example.test"); ok {
		t.Fatal("metadata became authoritative")
	}
	if _, ok := manager.GetTGTExpiry(nil, "EXAMPLE.TEST"); ok {
		t.Fatal("persisted TGT became authoritative")
	}
}

func TestTicketDisplayMetadataVersionIdentityAndBounds(t *testing.T) {
	store, err := persist.Open(nil, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if closeErr := store.Close(); closeErr != nil {
			t.Errorf("close: %v", closeErr)
		}
	}()
	first, _ := testCredentialClient(t, "first", time.Now().Add(time.Hour))
	second, _ := testCredentialClient(t, "second", time.Now().Add(time.Hour))
	entries, identity, err := ticketMetadataSnapshot(first)
	if err != nil {
		t.Fatal(err)
	}
	_, other, err := ticketMetadataSnapshot(second)
	if err != nil || identity == other {
		t.Fatal("credential metadata identities collided")
	}
	entry := entries[0]
	persistDisplayExpiry(store, identity, entry)
	if !getDisplayExpiry(store, identity, entry.SPN, entry.Realm) {
		t.Fatal("valid display record rejected")
	}
	if getDisplayExpiry(store, other, entry.SPN, entry.Realm) {
		t.Fatal("cross-credential display hit")
	}
	key := displayExpiryKey(identity, entry.SPN, entry.Realm)
	for _, kind := range []string{"version", "identity", "future", "expiry", "spn"} {
		record := persistedKrbExpiry{Version: 2, CredentialID: identity, StoredAt: time.Now(), ExpiresAt: entry.EndTime, Ticket: entry}
		switch kind {
		case "version":
			record.Version = 1
		case "identity":
			record.CredentialID = other
		case "future":
			record.StoredAt = time.Now().Add(time.Hour)
		case "expiry":
			record.ExpiresAt = record.ExpiresAt.Add(time.Second)
		case "spn":
			record.Ticket.SPN = "ldap/other"
		}
		if err := store.SetJSONWithExpiry(key, record, entry.EndTime); err != nil {
			t.Fatal(err)
		}
		if getDisplayExpiry(store, identity, entry.SPN, entry.Realm) {
			t.Fatal("corrupt display record accepted", kind)
		}
	}
	for index := range 520 {
		entry.SPN = fmt.Sprintf("ldap/server-%d", index)
		persistDisplayExpiry(store, identity, entry)
	}
	if count, err := store.CountPrefix(krbDisplayPrefix); err != nil || count > 512 {
		t.Fatal("unbounded display metadata", count, err)
	}
}

func TestServiceTicketsStayCredentialScopedAndIndependent(t *testing.T) {
	cache := NewMemoryClientCache()
	if cache == nil {
		t.Fatal("create memory client cache")
	}
	defer func() {
		if err := cache.Close(context.Background()); err != nil {
			t.Errorf("close: %v", err)
		}
	}()
	service := &Service{cache: cache}
	first, _ := testCredentialClient(t, "first", time.Now().Add(time.Hour))
	second, _ := testCredentialClient(t, "second", time.Now().Add(time.Hour))
	for _, fixture := range []struct {
		identity string
		value    *client.Client
	}{{"first", first}, {"second", second}} {
		lease, _, err := cache.Acquire(context.Background(), fixture.identity, func(context.Context) (*client.Client, error) { return fixture.value, nil })
		if err != nil || lease == nil {
			t.Fatalf("acquire fixture lease: %v", err)
		}
		ticket, key, hit, err := service.serviceTicket(context.Background(), lease, "ldap/dc.example.test@EXAMPLE.TEST")
		if err != nil || !hit {
			t.Fatal("cached scoped ticket", err)
		}
		if !bytes.Contains(ticket.EncPart.Cipher, []byte(fixture.identity)) {
			t.Fatal("ticket crossed credentials")
		}
		key.KeyValue[0] = 0
		ticket.EncPart.Cipher[0] = 0
		again, nextKey, _, err := service.serviceTicket(context.Background(), lease, "ldap/dc.example.test@EXAMPLE.TEST")
		if err != nil || nextKey.KeyValue[0] != 42 || again.EncPart.Cipher[0] == 0 {
			t.Fatal("caller mutated managed ticket", err)
		}
		if _, _, _, err := service.serviceTicket(context.Background(), lease, "ldap/dc.example.test@WRONG.TEST"); err == nil {
			t.Fatal("wrong-realm cached ticket accepted")
		}
		lease.Release()
	}
}
