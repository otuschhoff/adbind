package credential

import (
	"bytes"
	"testing"
	"time"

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
	t.Cleanup(func() { value.Destroy(); EraseCredentialExport(snapshot) })
	return value, snapshot
}
