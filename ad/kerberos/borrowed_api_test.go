package kerberos_test

import (
	"bytes"
	"context"
	"net"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/ad/kerberos"
	"github.com/otuschhoff/gokrb5/v8/credentials"
	"github.com/otuschhoff/gokrb5/v8/messages"
	"github.com/otuschhoff/gokrb5/v8/spnego"
	"github.com/otuschhoff/gokrb5/v8/types"
)

func TestPublicBorrowedServiceOnlyCacheSurvivesCallerErasure(t *testing.T) {
	const service = "ldap/dc.example.test"
	key := types.EncryptionKey{KeyType: 18, KeyValue: bytes.Repeat([]byte{27}, 32)}
	defer clear(key.KeyValue)
	ticket := messages.Ticket{
		TktVNO: 5, Realm: "EXAMPLE.TEST", SName: types.NewPrincipalName(2, service),
		EncPart: types.EncryptedData{EType: 18, KVNO: 1, Cipher: bytes.Repeat([]byte{29}, 48)},
	}
	body, err := ticket.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	identity := credentials.Principal{Realm: "EXAMPLE.TEST", PrincipalName: types.NewPrincipalName(1, "reader")}
	snapshot := &credentials.CCache{Version: 4, DefaultPrincipal: identity, Credentials: []*credentials.Credential{{
		Client: identity, Server: credentials.Principal{Realm: "EXAMPLE.TEST", PrincipalName: ticket.SName},
		Key:      types.EncryptionKey{KeyType: 18, KeyValue: append([]byte(nil), key.KeyValue...)},
		AuthTime: time.Now().Add(-time.Minute), StartTime: time.Now().Add(-time.Minute), EndTime: time.Now().Add(time.Hour),
		TicketFlags: types.NewKrbFlags(), Ticket: body,
	}}}
	value, err := kerberos.NewBorrowedSecurityContext(t.Context(), kerberos.BorrowedOptions{
		Cache: snapshot, Principal: "reader@EXAMPLE.TEST", Realm: "EXAMPLE.TEST",
		KDCProvider: kerberos.KDCProviderFunc(func(context.Context, string) ([]string, error) {
			t.Error("cached service consulted discovery")
			return nil, nil
		}),
		DialContext: func(context.Context, string, string) (net.Conn, error) {
			t.Error("cached service dialed the network")
			return nil, nil
		},
	}, service+"@EXAMPLE.TEST", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if deleteErr := value.DeleteSecContext(); deleteErr != nil {
			t.Error(deleteErr)
		}
	}()
	clear(snapshot.Credentials[0].Key.KeyValue)
	clear(body)
	token, more, err := value.InitSecContext(service+"@EXAMPLE.TEST", nil)
	if err != nil || !more {
		t.Fatal(more, err)
	}
	var request spnego.KRB5Token
	if err := request.Unmarshal(token); err != nil {
		t.Fatal(err)
	}
	if err := request.APReq.DecryptAuthenticator(key); err != nil {
		t.Fatal("returned context did not retain an independent key", err)
	}
	if request.APReq.Authenticator.CName.PrincipalNameString() != "reader" {
		t.Fatal("wrong authenticated identity")
	}
	if err := value.DeleteSecContext(); err != nil {
		t.Fatal(err)
	}
}
