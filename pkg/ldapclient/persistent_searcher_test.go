package ldapclient

import (
	"context"
	"net"
	"testing"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"
	"github.com/go-ldap/ldap/v3"
	"github.com/otuschhoff/adbind/pkg/persist"
)

func TestSuccessfulLiveSearchSurvivesCacheWriteFailure(t *testing.T) {
	persist.CloseGlobal()
	store, err := persist.InitializeGlobal(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { persist.CloseGlobal() })
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	left, right := net.Pipe()
	connection := ldap.NewConn(left, false)
	connection.Start()
	defer connection.Close()
	defer right.Close()
	right.SetDeadline(time.Now().Add(5 * time.Second))
	serverDone := make(chan error, 1)
	go func() {
		request, err := ber.ReadPacket(right)
		if err != nil {
			serverDone <- err
			return
		}
		response := ber.NewSequence("LDAPMessage")
		response.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, request.Children[0].Value, "messageID"))
		entry := ber.Encode(ber.ClassApplication, ber.TypeConstructed, ldap.ApplicationSearchResultEntry, nil, "SearchResultEntry")
		entry.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "CN=live,DC=example,DC=test", "objectName"))
		attributes := ber.NewSequence("attributes")
		for name, value := range map[string]string{"objectClass": "user", "sAMAccountName": "live"} {
			attribute := ber.NewSequence("attribute")
			attribute.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, name, "name"))
			values := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSet, nil, "values")
			values.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, value, "value"))
			attribute.AppendChild(values)
			attributes.AppendChild(attribute)
		}
		entry.AppendChild(attributes)
		response.AppendChild(entry)
		if _, err := right.Write(response.Bytes()); err != nil {
			serverDone <- err
			return
		}
		writeTestLDAPResult(right, request.Children[0].Value.(int64), ldap.ApplicationSearchResultDone, 0)
		serverDone <- nil
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	searcher := newPersistentSearcher(connection, "dc.example.test", false)
	var before uint64
	for _, row := range persist.Health().Failures {
		if row.Area == "ldap_object" && row.Operation == "write" && row.ErrorCode == "closed" {
			before = row.Failures
		}
	}
	result, err := searcher.SearchContext(ctx, ldap.NewSearchRequest("DC=example,DC=test", ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false, "(objectClass=user)", nil, nil))
	if err != nil || result == nil || len(result.Entries) != 1 || result.Entries[0].GetAttributeValue("sAMAccountName") != "live" {
		t.Fatalf("valid live result lost to optional durability: %+v %v", result, err)
	}
	if err := <-serverDone; err != nil {
		t.Fatal(err)
	}
	for _, row := range persist.Health().Failures {
		if row.Area == "ldap_object" && row.Operation == "write" && row.ErrorCode == "closed" && row.Failures == before+1 {
			return
		}
	}
	t.Fatal("valid live response survived without reporting its lost durability")
}
