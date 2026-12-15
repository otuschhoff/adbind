package ldapclient

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"testing"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"

	"github.com/otuschhoff/adbind/pkg/ldapcache"
	"github.com/otuschhoff/adbind/pkg/persist"
	"github.com/otuschhoff/ldap/v3"
)

const (
	persistentTestDN    = "CN=live,DC=example,DC=test"
	persistentTestSAM   = "sAMAccountName"
	persistentTestClass = "objectClass"
	persistentTestUser  = "user"
)

func TestSuccessfulLiveSearchSurvivesCacheWriteFailure(t *testing.T) {
	const closedCode = "closed"
	health := new(persist.HealthTracker)
	state := openPersistentTestStore(t, persist.WithHealth(health))
	if err := state.ActiveStore().Close(); err != nil {
		t.Fatal(err)
	}
	var before uint64
	for _, row := range health.Snapshot(true).Failures {
		if row.Area == "ldap_object" && row.Operation == "write" && row.ErrorCode == closedCode {
			before = row.Failures
		}
	}
	runPersistentTestSearch(t, state, nil, nil)
	for _, row := range health.Snapshot(true).Failures {
		if row.Area == "ldap_object" && row.Operation == "write" && row.ErrorCode == closedCode && row.Failures == before+1 {
			return
		}
	}
	t.Fatal("valid live response survived without reporting its lost durability")
}

func TestPersistentSearcherCacheAdmission(t *testing.T) {
	for _, tt := range []struct {
		name        string
		referrals   []string
		memberNames []string
		wantCache   bool
	}{
		{name: "complete", referrals: nil, memberNames: nil, wantCache: true},
		{name: "referred", referrals: []string{"ldap://other.example.test"}, memberNames: nil, wantCache: false},
		{name: "repeated membership", referrals: nil, memberNames: []string{"memberOf", "MEMBEROF"}, wantCache: false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			state := openPersistentTestStore(t)

			runPersistentTestSearch(t, state, tt.referrals, tt.memberNames)
			_, cached, err := state.LoadObjectRecordByDN(persistentTestDN)
			if err != nil {
				t.Fatal(err)
			}
			if cached != tt.wantCache {
				t.Errorf("entry cached = %t, want %t", cached, tt.wantCache)
			}
		})
	}
}

func openPersistentTestStore(t *testing.T, opts ...persist.OpenOption) *ldapcache.State {
	t.Helper()
	stores := persist.NewOwner(nil)
	_, err := stores.Open(t.TempDir(), opts...)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := stores.Close(); err != nil {
			t.Error(err)
		}
	})
	return ldapcache.NewState(nil, stores)
}

func runPersistentTestSearch(t *testing.T, state *ldapcache.State, referrals, memberNames []string) {
	t.Helper()
	left, right := net.Pipe()
	connection := ldap.NewConn(left, false)
	connection.Start()
	defer func() {
		if err := connection.Close(); err != nil {
			t.Errorf("close LDAP connection: %v", err)
		}
	}()
	defer func() {
		if err := right.Close(); err != nil {
			t.Errorf("close fixture pipe: %v", err)
		}
	}()
	if err := right.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	serverDone := make(chan error, 1)
	go func() {
		serverDone <- servePersistentTestSearch(right, referrals, memberNames)
	}()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	searcher := newPersistentSearcher(nil, connection, "dc.example.test", false, nil, ldapcache.Writer{State: state})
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
	checkPersistentTestResult(t, result, referrals, memberNames)
	if err := connection.Close(); err != nil {
		t.Fatal(err)
	}
	if err := <-serverDone; err != nil {
		t.Fatal(err)
	}
}

func checkPersistentTestResult(t *testing.T, result *ldap.SearchResult, referrals, memberNames []string) {
	t.Helper()
	if name := result.Entries[0].GetAttributeValue(persistentTestSAM); name != "live" {
		t.Errorf("live entry name = %q, want live", name)
	}
	if !slices.Equal(result.Referrals, referrals) {
		t.Errorf("referrals = %v, want %v", result.Referrals, referrals)
	}
	var gotMemberNames []string
	for _, attribute := range result.Entries[0].Attributes {
		if slices.Contains(memberNames, attribute.Name) {
			gotMemberNames = append(gotMemberNames, attribute.Name)
		}
	}
	if !slices.Equal(gotMemberNames, memberNames) {
		t.Errorf("live membership descriptions = %v, want %v", gotMemberNames, memberNames)
	}
}

func servePersistentTestSearch(conn net.Conn, referrals, memberNames []string) error {
	request, err := ber.ReadPacket(conn)
	if err != nil {
		return err
	}
	messageID, ok := request.Children[0].Value.(int64)
	if !ok {
		return fmt.Errorf("invalid LDAP message ID type")
	}
	if _, err := conn.Write(persistentTestReply(messageID, persistentTestEntry(memberNames))); err != nil {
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
	if err := writeTestLDAPResult(conn, messageID, ldap.ApplicationSearchResultDone, ldap.LDAPResultSuccess); err != nil {
		return err
	}
	if _, err := ber.ReadPacket(conn); errors.Is(err, io.EOF) {
		return nil
	} else if err != nil {
		return err
	}
	return errors.New("unexpected second LDAP request")
}

func persistentTestReply(messageID int64, operation *ber.Packet) []byte {
	response := ber.NewSequence("LDAPMessage")
	response.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, messageID, "messageID"))
	response.AppendChild(operation)
	return response.Bytes()
}

func persistentTestEntry(memberNames []string) *ber.Packet {
	entry := ber.Encode(
		ber.ClassApplication, ber.TypeConstructed, ldap.ApplicationSearchResultEntry, nil, "SearchResultEntry",
	)
	entry.AppendChild(ber.NewString(
		ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, persistentTestDN, "objectName",
	))
	attributes := ber.NewSequence("attributes")
	names := append([]string{persistentTestClass, persistentTestSAM}, memberNames...)
	for _, name := range names {
		value := "live"
		switch name {
		case persistentTestClass:
			value = persistentTestUser
		case persistentTestSAM:
		default:
			value = "CN=group,DC=example,DC=test"
		}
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
