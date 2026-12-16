package gssapi

import (
	"testing"
	"time"

	"github.com/otuschhoff/gokrb5/v9/client"
	krbconfig "github.com/otuschhoff/gokrb5/v9/config"
	"github.com/otuschhoff/gokrb5/v9/keytab"
	"github.com/otuschhoff/gokrb5/v9/messages"
	"github.com/otuschhoff/gokrb5/v9/types"
)

func TestGSSAPIAcceptorInitiatorRoundTrip(t *testing.T) {
	t.Parallel()

	now := time.Now().UTC()
	kt := keytab.New()
	if err := kt.AddEntry("smtp/mail.example.test", "EXAMPLE.TEST", []byte("service-secret-fixture"), now, 1, 18); err != nil {
		t.Fatal(err)
	}
	defer func() {
		for i := range kt.Entries {
			clear(kt.Entries[i].Key.KeyValue)
		}
	}()

	ticket, sessionKey, err := messages.NewTicket(
		types.PrincipalName{NameType: 1, NameString: []string{"alice"}},
		"EXAMPLE.TEST",
		types.PrincipalName{NameType: 2, NameString: []string{"smtp", "mail.example.test"}},
		"EXAMPLE.TEST",
		types.NewKrbFlags(),
		kt,
		18,
		1,
		now.Add(-time.Minute),
		now.Add(-time.Minute),
		now.Add(time.Hour),
		now.Add(2*time.Hour),
	)
	if err != nil {
		t.Fatalf("NewTicket: %v", err)
	}

	krbClient, err := client.NewWithKeytab("alice", "EXAMPLE.TEST", keytab.New(), krbconfig.New())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(krbClient.Destroy)

	initiator := NewInitiator(krbClient, ticket, sessionKey, nil)
	t.Cleanup(func() { _ = initiator.DeleteSecContext() })

	acceptor, err := NewAcceptor(kt, "smtp/mail.example.test", 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = acceptor.Close() })

	// Step 1: Initiator -> AP-REQ -> Acceptor -> AP-REP.
	apReq, more, err := initiator.InitSecContext("smtp/mail.example.test", nil)
	if err != nil || !more {
		t.Fatalf("InitSecContext(start) = (more=%v, err=%v)", more, err)
	}
	apRep, established, err := acceptor.Accept(apReq)
	if err != nil || !established || len(apRep) == 0 {
		t.Fatalf("Acceptor.Accept = (established=%v, len=%d, err=%v)", established, len(apRep), err)
	}

	// Step 2: Initiator verifies AP-REP.
	cont, more, err := initiator.InitSecContext("smtp/mail.example.test", apRep)
	if err != nil || more || len(cont) != 0 {
		t.Fatalf("InitSecContext(reply) = (len=%d, more=%v, err=%v)", len(cont), more, err)
	}

	// Step 3: Acceptor sends RFC 4752 SASL offer -> Initiator responds -> Acceptor verifies.
	offer, _, _, err := acceptor.NegotiateSASL(nil)
	if err != nil || len(offer) == 0 {
		t.Fatalf("Acceptor.NegotiateSASL(offer) = (len=%d, err=%v)", len(offer), err)
	}
	clientResp, err := initiator.NegotiateSaslAuth(offer, "")
	if err != nil || len(clientResp) == 0 {
		t.Fatalf("Initiator.NegotiateSaslAuth = (len=%d, err=%v)", len(clientResp), err)
	}
	out, principal, realm, err := acceptor.NegotiateSASL(clientResp)
	if err != nil || len(out) != 0 || principal != "alice@EXAMPLE.TEST" || realm != "EXAMPLE.TEST" {
		t.Fatalf("Acceptor.NegotiateSASL(verify) = (len=%d, %q, %q, %v)", len(out), principal, realm, err)
	}

	// SPN mismatch is rejected.
	wrongSPN, err := NewAcceptor(kt, "http/other.example.test", 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = wrongSPN.Close() })
	if _, _, mismatchErr := wrongSPN.Accept(apReq); mismatchErr == nil {
		t.Fatal("expected SPN mismatch to fail Accept")
	}

	// Non-empty authzid in SASL response is rejected.
	init2 := NewInitiator(krbClient, ticket, sessionKey, nil)
	t.Cleanup(func() { _ = init2.DeleteSecContext() })
	acc2, err := NewAcceptor(kt, "smtp/mail.example.test", 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = acc2.Close() })
	apReq2, _, err := init2.InitSecContext("smtp/mail.example.test", nil)
	if err != nil {
		t.Fatal(err)
	}
	apRep2, _, err := acc2.Accept(apReq2)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, initErr := init2.InitSecContext("smtp/mail.example.test", apRep2); initErr != nil {
		t.Fatal(initErr)
	}
	offer2, _, _, err := acc2.NegotiateSASL(nil)
	if err != nil {
		t.Fatal(err)
	}
	authzResp, err := init2.NegotiateSaslAuth(offer2, "bob")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, authzErr := acc2.NegotiateSASL(authzResp); authzErr == nil {
		t.Fatal("expected non-empty SASL authzid to be rejected")
	}
}
