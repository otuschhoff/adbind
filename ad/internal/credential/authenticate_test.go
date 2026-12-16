package credential

import (
	"bytes"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/otuschhoff/gokrb5/v9/client"
	krbconfig "github.com/otuschhoff/gokrb5/v9/config"
	"github.com/otuschhoff/gokrb5/v9/keytab"
	"github.com/otuschhoff/gokrb5/v9/messages"
	"github.com/otuschhoff/gokrb5/v9/types"
)

func TestTGTSnapshotPreservesOwnedProtocolFields(t *testing.T) {
	login, err := client.NewWithPassword("MACHINE$", "EXAMPLE.TEST", []byte("synthetic"), krbconfig.New())
	if err != nil {
		t.Fatal(err)
	}
	defer login.Destroy()
	now := time.Unix(1700000000, 0).UTC()
	flags := types.NewKrbFlags()
	flags.Bytes[0] = 0x40
	reply := messages.ASRep{
		KDCRepFields: messages.KDCRepFields{Ticket: messages.Ticket{
			TktVNO: 5, Realm: "EXAMPLE.TEST",
			SName:   types.PrincipalName{NameType: 2, NameString: []string{"krbtgt", "EXAMPLE.TEST"}},
			EncPart: types.EncryptedData{EType: 18, KVNO: 1, Cipher: []byte("synthetic-ticket")},
		}},
	}
	reply.DecryptedEncPart = messages.EncKDCRepPart{
		Key:      types.EncryptionKey{KeyType: 18, KeyValue: bytes.Repeat([]byte{42}, 32)},
		AuthTime: now, StartTime: now, EndTime: now.Add(time.Hour), RenewTill: now.Add(2 * time.Hour),
		Flags: flags, CAddr: []types.HostAddress{{AddrType: 2, Address: []byte{127, 0, 0, 1}}},
	}
	snapshot, err := tgtSnapshot(login, reply)
	if err != nil {
		t.Fatal(err)
	}
	defer EraseCredentialExport(snapshot)
	entries := snapshot.GetEntries()
	if len(entries) != 1 {
		t.Fatal("unexpected snapshot entries", len(entries))
	}
	entry := entries[0]
	if snapshot.GetClientRealm() != "EXAMPLE.TEST" || snapshot.GetClientPrincipalName().PrincipalNameString() != "MACHINE$" ||
		entry.Server.PrincipalName.PrincipalNameString() != "krbtgt/EXAMPLE.TEST" ||
		entry.AuthTime != now || entry.StartTime != now || entry.EndTime != now.Add(time.Hour) ||
		entry.RenewTill != now.Add(2*time.Hour) || !bytes.Equal(entry.TicketFlags.Bytes, flags.Bytes) ||
		!bytes.Equal(entry.Addresses[0].Address, []byte{127, 0, 0, 1}) {
		t.Fatal("authenticated protocol metadata changed", entry)
	}
	clear(reply.DecryptedEncPart.Key.KeyValue)
	clear(reply.DecryptedEncPart.Flags.Bytes)
	clear(reply.DecryptedEncPart.CAddr[0].Address)
	reply.Ticket.SName.NameString[0] = "changed"
	login.Destroy()
	if !bytes.Equal(entry.Key.KeyValue, bytes.Repeat([]byte{42}, 32)) ||
		entry.TicketFlags.Bytes[0] != 0x40 || entry.Addresses[0].Address[0] != 127 ||
		entry.Server.PrincipalName.NameString[0] != "krbtgt" ||
		snapshot.GetClientPrincipalName().PrincipalNameString() != "MACHINE$" {
		t.Fatal("temporary login or reply aliases the owned snapshot")
	}
	value, err := client.NewFromCCache(snapshot, krbconfig.New())
	if err != nil {
		t.Fatal(err)
	}
	value.Destroy()
	reply.Ticket.SName.NameString = []string{"ldap", "dc.example.test"}
	if snapshot, err := tgtSnapshot(login, reply); err == nil || snapshot != nil {
		t.Fatal("non-TGT AS reply accepted")
	}
}

func TestLoginSnapshotRejectsUnsupportedKeytabETypesBeforeExchange(t *testing.T) {
	kt := keytab.New()
	if err := kt.AddEntry("MACHINE$", "EXAMPLE.TEST", []byte("synthetic"), time.Unix(1, 0), 1, 18); err != nil {
		t.Fatal(err)
	}
	defer func() {
		for index := range kt.Entries {
			clear(kt.Entries[index].Key.KeyValue)
		}
	}()
	config := krbconfig.New()
	config.LibDefaults.DNSLookupKDC = false
	config.LibDefaults.DefaultTktEnctypeIDs = []int32{17}
	config.Realms = []krbconfig.Realm{{Realm: "EXAMPLE.TEST", KDC: []string{"127.0.0.1:1"}}}
	login, err := client.NewWithKeytab("MACHINE$", "EXAMPLE.TEST", kt, config)
	if err != nil {
		t.Fatal(err)
	}
	defer login.Destroy()
	if snapshot, err := loginSnapshot(login); err == nil || snapshot != nil ||
		!strings.Contains(err.Error(), "no supported encryption types") {
		t.Fatal("unsupported keytab encryption policy admitted an AS exchange", err)
	}
	if !slices.Equal(config.LibDefaults.DefaultTktEnctypeIDs, []int32{17}) {
		t.Fatal("request filtering mutated caller configuration")
	}
}
