package directory

import (
	"context"
	"reflect"
	"sync/atomic"
	"testing"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"

	"github.com/otuschhoff/adbind/ad/internal/testldap"
	adldap "github.com/otuschhoff/adbind/ad/ldap"
	"github.com/otuschhoff/adbind/ad/observe"
	"github.com/otuschhoff/ldap/v3"
)

func TestRootDSEUnpagedProtectedSearch(t *testing.T) {
	var calls atomic.Int32
	peer := testldap.New(t, func(request *ber.Packet) ([][]byte, error) {
		id, err := testldap.RequestID(request)
		if err != nil {
			return nil, err
		}
		call := calls.Add(1)
		query := request.Children[1]
		baseObject := query.Children[1].Value == int64(ldap.ScopeBaseObject)
		paging := false
		nonPaging := 0
		if len(request.Children) == 3 {
			for _, packet := range request.Children[2].Children {
				control, err := ldap.DecodeControl(packet)
				if err != nil {
					return nil, err
				}
				paging = paging || control.GetControlType() == ldap.ControlTypePaging
				if control.GetControlType() != ldap.ControlTypePaging {
					nonPaging++
				}
			}
		}
		if paging == baseObject {
			t.Error("paging control did not follow search scope")
		}
		if call == 2 && nonPaging != 1 {
			t.Error("ordinary base read lost caller non-paging control")
		}
		if baseObject {
			if query.Children[0].Data.String() == "" {
				return [][]byte{
					testldap.Entry(id, "", map[string][]string{"defaultNamingContext": {"DC=example,DC=test"}}),
					testldap.Done(id, 0, nil),
				}, nil
			}
			return [][]byte{
				testldap.Entry(id, "CN=alice,DC=example,DC=test", map[string][]string{"mail": {"alice@example.test"}}),
				testldap.Done(id, 0, nil),
			}, nil
		}
		controls := ber.Encode(ber.ClassContext, ber.TypeConstructed, 0, nil, "controls")
		page := ldap.NewControlPaging(2)
		if call == 3 {
			page.SetCookie([]byte("next"))
		}
		controls.AppendChild(page.Encode())
		if call == 4 {
			return [][]byte{testldap.Done(id, 0, controls)}, nil
		}
		return [][]byte{
			testldap.Entry(id, "CN=alice,DC=example,DC=test", map[string][]string{"proxyAddresses": {"SMTP:alice@example.test"}}),
			testldap.Done(id, 0, controls),
		}, nil
	})
	trust, err := adldap.NewTrustFromPEM(adldap.TrustPolicy{}, peer.CA)
	if err != nil {
		t.Fatal(err)
	}
	var exchanges []observe.ExchangeEvent
	var operations []observe.Event
	client, err := adldap.New(adldap.Options{
		Endpoint: "ldaps://dc.example.test:636", Trust: trust, Dialer: peer,
		Hooks: observe.Hooks{
			Exchange: func(_ context.Context, event observe.ExchangeEvent) { exchanges = append(exchanges, event) },
			Observe:  func(_ context.Context, event observe.Event) { operations = append(operations, event) },
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if closeErr := client.Close(ctx); closeErr != nil {
			t.Error(closeErr)
		}
	})
	root, err := RootDSE(t.Context(), client)
	if len(exchanges) != 2 || exchanges[1].Request != "search" || exchanges[1].Outcome != observe.Success ||
		exchanges[1].Server != "dc.example.test:636" || exchanges[1].Address == "" {
		t.Fatal("completed protected wire exchange or peer attribution lost", exchanges)
	}
	if err != nil || root == nil || root.DN != "" {
		t.Fatal("valid unpaged RootDSE rejected after completed wire exchange", root, err, operations)
	}
	if base, valueErr := SingleValue(root, "defaultNamingContext"); valueErr != nil || base != "DC=example,DC=test" {
		t.Fatal("RootDSE naming context lost", base, valueErr)
	}
	request := ldap.NewSearchRequest("CN=alice,DC=example,DC=test", ldap.ScopeBaseObject, ldap.NeverDerefAliases, 7, 0, false,
		"(objectClass=*)", []string{"mail"}, []ldap.Control{ldap.NewControlManageDsaIT(false)})
	expected := *request
	expected.Attributes = append([]string(nil), request.Attributes...)
	expected.Controls = []ldap.Control{ldap.NewControlManageDsaIT(false)}
	rows, err := client.Search(t.Context(), request)
	if err != nil || len(rows) != 1 || rows[0].DN != request.BaseDN || !reflect.DeepEqual(*request, expected) {
		t.Fatal("ordinary base read failed or mutated caller request", rows, err)
	}
	selector, err := UserBySAM("alice")
	if err != nil {
		t.Fatal(err)
	}
	user, err := FindUnique(t.Context(), client, "DC=example,DC=test", selector, []string{"proxyAddresses"})
	if err != nil {
		t.Fatal("subsequent paged unique lookup failed", err)
	}
	if mail, mailErr := CanonicalMail(user); mailErr != nil || mail != "alice@example.test" {
		t.Fatal("canonical mail lookup failed", mail, mailErr)
	}
	if _, rootErr := RootDSE(t.Context(), client); rootErr != nil {
		t.Fatal("reused RootDSE session failed", rootErr)
	}
	metadata, err := ReadRootDSE(t.Context(), client)
	if err != nil || metadata.DefaultNamingContext != "DC=example,DC=test" {
		t.Fatal("typed RootDSE on existing protected session failed", metadata, err)
	}
	connects, searches := 0, 0
	for _, event := range exchanges {
		if event.Outcome != observe.Success || event.Server != "dc.example.test:636" || event.Address == "" {
			t.Fatal("protected exchange diagnostics lost", event)
		}
		switch event.Request {
		case "connect":
			connects++
		case "search":
			searches++
		}
	}
	if connects != 1 || searches != 6 || calls.Load() != 6 || len(operations) != 5 {
		t.Fatal("paging or protected session reuse lost", connects, searches, calls.Load(), operations)
	}
	for _, event := range operations {
		if event.Outcome != observe.Success {
			t.Fatal("validated search reported failure", event)
		}
	}
}
