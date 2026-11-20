package ldapclient

import (
	"context"
	"net"
	"slices"
	"testing"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"
	"github.com/go-ldap/ldap/v3"
	"github.com/otuschhoff/adbind/pkg/ldapcache"
	"github.com/otuschhoff/adbind/pkg/persist"
)

const (
	persistentTestDN    = "CN=live,DC=example,DC=test"
	persistentTestSAM   = "sAMAccountName"
	persistentTestClass = "objectClass"
	persistentTestUser  = "user"
)

func TestSuccessfulLiveSearchSurvivesCacheWriteFailure(t *testing.T) {
	const closedCode = "closed"
	store := openPersistentTestStore(t)
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	var before uint64
	for _, row := range persist.Health().Failures {
		if row.Area == "ldap_object" && row.Operation == "write" && row.ErrorCode == closedCode {
			before = row.Failures
		}
	}
	runPersistentTestSearch(t, nil)
	for _, row := range persist.Health().Failures {
		if row.Area == "ldap_object" && row.Operation == "write" && row.ErrorCode == closedCode && row.Failures == before+1 {
			return
		}
	}
	t.Fatal("valid live response survived without reporting its lost durability")
}

func TestPersistentSearcherCacheAdmissionWithSearchReferences(t *testing.T) {
	for _, tt := range []struct {
		name      string
		referrals []string
		wantCache bool
	}{
		{name: "complete", referrals: []string{}, wantCache: true},
		{name: "referred", referrals: []string{"ldap://other.example.test"}, wantCache: false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			openPersistentTestStore(t)

			runPersistentTestSearch(t, tt.referrals)
			_, cached, err := ldapcache.LoadObjectRecordByDN(persistentTestDN)
			if err != nil {
				t.Fatal(err)
			}
			if cached != tt.wantCache {
				t.Errorf("entry cached = %t, want %t", cached, tt.wantCache)
			}
		})
	}
}

func openPersistentTestStore(t *testing.T) *persist.Store {
	t.Helper()
	if err := persist.CloseGlobal(); err != nil {
		t.Fatal(err)
	}
	store, err := persist.InitializeGlobal(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := persist.CloseGlobal(); err != nil {
			t.Error(err)
		}
	})
	return store
}

func runPersistentTestSearch(t *testing.T, referrals []string) {
	t.Helper()
	left, right := net.Pipe()
	connection := ldap.NewConn(left, false)
	connection.Start()
	defer connection.Close()
	defer right.Close()
	if err := right.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	serverDone := make(chan error, 1)
	go func() {
		serverDone <- servePersistentTestSearch(right, referrals)
	}()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	searcher := newPersistentSearcher(connection, "dc.example.test", false)
	request := ldap.NewSearchRequest(
		"DC=example,DC=test",
		ldap.ScopeWholeSubtree,
		ldap.NeverDerefAliases,
		0,
		0,
		false,
		"(objectClass=user)",
		nil,
		nil,
	)
	result, err := searcher.SearchContext(ctx, request)
	if err != nil || result == nil || len(result.Entries) != 1 {
		t.Fatalf("live result = %+v, error = %v; want one live entry", result, err)
	}
	if name := result.Entries[0].GetAttributeValue(persistentTestSAM); name != "live" {
		t.Errorf("live entry name = %q, want live", name)
	}
	if !slices.Equal(result.Referrals, referrals) {
		t.Errorf("referrals = %v, want %v", result.Referrals, referrals)
	}
	if err := <-serverDone; err != nil {
		t.Fatal(err)
	}
}

func servePersistentTestSearch(conn net.Conn, referrals []string) error {
	request, err := ber.ReadPacket(conn)
	if err != nil {
		return err
	}
	messageID := request.Children[0].Value.(int64)
	if _, err := conn.Write(persistentTestReply(messageID, persistentTestEntry())); err != nil {
		return err
	}
	for _, url := range referrals {
		reference := ber.Encode(
			ber.ClassApplication, ber.TypeConstructed, ldap.ApplicationSearchResultReference, nil, "SearchResultReference",
		)
		reference.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, url, "uri"))
		if _, err := conn.Write(persistentTestReply(messageID, reference)); err != nil {
			return err
		}
	}
	writeTestLDAPResult(conn, messageID, ldap.ApplicationSearchResultDone, ldap.LDAPResultSuccess)
	return nil
}

func persistentTestReply(messageID int64, operation *ber.Packet) []byte {
	response := ber.NewSequence("LDAPMessage")
	response.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, messageID, "messageID"))
	response.AppendChild(operation)
	return response.Bytes()
}

func persistentTestEntry() *ber.Packet {
	entry := ber.Encode(
		ber.ClassApplication, ber.TypeConstructed, ldap.ApplicationSearchResultEntry, nil, "SearchResultEntry",
	)
	entry.AppendChild(ber.NewString(
		ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, persistentTestDN, "objectName",
	))
	attributes := ber.NewSequence("attributes")
	for name, value := range map[string]string{persistentTestClass: persistentTestUser, persistentTestSAM: "live"} {
		attribute := ber.NewSequence("attribute")
		attribute.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, name, "name"))
		values := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSet, nil, "values")
		values.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, value, "value"))
		attribute.AppendChild(values)
		attributes.AppendChild(attribute)
	}
	entry.AppendChild(attributes)
	return entry
}
