package adclient

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"

	"github.com/otuschhoff/adbind/ad/directory"
	"github.com/otuschhoff/adbind/ad/internal/testldap"
	adldap "github.com/otuschhoff/adbind/ad/ldap"
	"github.com/otuschhoff/ldap/v3"
)

var (
	_ directory.Searcher     = (*Client)(nil)
	_ directory.Searcher     = (*SearchView)(nil)
	_ directory.UniqueFinder = (*SearchView)(nil)
)

type malformedDomainControl struct{}

func (malformedDomainControl) GetControlType() string { return domainScopeOID }
func (malformedDomainControl) Encode() *ber.Packet    { return nil }
func (malformedDomainControl) String() string         { return "synthetic malformed control" }

func TestSingleNamingContextRequestPolicy(t *testing.T) {
	for _, scenario := range []string{"new", "equivalent", "duplicate", "noncritical", "value", "malformed", "nil", "typed-nil", "paging", "empty-base", "invalid-base", "scope"} {
		t.Run(scenario, func(t *testing.T) {
			compatible := ldap.NewControlManageDsaIT(false)
			equivalent := ldap.NewControlString(domainScopeOID, true, "")
			request := ldap.NewSearchRequest("DC=example,DC=test", ldap.ScopeWholeSubtree, ldap.NeverDerefAliases,
				2, 1, false, "(cn=alice)", []string{"mail"}, []ldap.Control{compatible})
			switch scenario {
			case "equivalent":
				request.Controls = append(request.Controls, equivalent)
			case "duplicate":
				request.Controls = append(request.Controls, equivalent, equivalent)
			case "noncritical":
				request.Controls = append(request.Controls, ldap.NewControlString(domainScopeOID, false, ""))
			case "value":
				request.Controls = append(request.Controls, ldap.NewControlString(domainScopeOID, true, "not-empty"))
			case "malformed":
				request.Controls = append(request.Controls, malformedDomainControl{})
			case "nil":
				request.Controls = append(request.Controls, nil)
			case "typed-nil":
				var control *ldap.ControlString
				request.Controls = append(request.Controls, control)
			case "paging":
				request.Controls = append(request.Controls, ldap.NewControlPaging(2))
			case "empty-base":
				request.BaseDN = ""
			case "invalid-base":
				request.BaseDN = "invalid"
			case "scope":
				request.Scope = 99
			}
			expected := *request
			expected.Attributes = append([]string(nil), request.Attributes...)
			expected.Controls = append([]ldap.Control(nil), request.Controls...)
			result, err := searchRequest(request, SearchOptions{SingleNamingContext: true})
			if !reflect.DeepEqual(*request, expected) || equivalent.ControlValue != "" || !equivalent.Criticality {
				t.Fatal("policy changed caller request or controls")
			}
			if scenario != "new" && scenario != "equivalent" {
				if err == nil || result != nil {
					t.Fatal("conflicting policy accepted", result, err)
				}
				if scenario != "nil" && scenario != "typed-nil" && scenario != "paging" && !errors.Is(err, ErrSearchPolicy) {
					t.Fatal("policy classification lost", err)
				}
				return
			}
			if err != nil || len(result.Controls) != 2 || result.Controls[0] != compatible {
				t.Fatal("compatible control not preserved or domain scope duplicated", result, err)
			}
			packet := result.Controls[1].Encode()
			want := []byte{0x30, 0x1c, 0x04, 0x17}
			want = append(want, []byte(domainScopeOID)...)
			want = append(want, 0x01, 0x01, 0x01)
			if !reflect.DeepEqual(packet.Bytes(), want) {
				t.Fatalf("domain scope is not exactly critical and value-less: %x", packet.Bytes())
			}
			result.Attributes[0] = "changed"
			result.Controls[0] = equivalent
			if !reflect.DeepEqual(*request, expected) {
				t.Fatal("private slices alias caller state")
			}
		})
	}
}

func TestSearchViewCopiesOptionsAndRejectsPolicyBeforeDiscovery(t *testing.T) {
	options, resolver := borrowedOptions(t)
	client, err := New(options)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if closeErr := client.Close(t.Context()); closeErr != nil {
			t.Error(closeErr)
		}
	}()
	policy := SearchOptions{SingleNamingContext: true}
	view := client.WithSearchOptions(policy)
	policy.SingleNamingContext = false
	request := ldap.NewSearchRequest("", ldap.ScopeBaseObject, ldap.NeverDerefAliases, 2, 0, false, "(objectClass=*)", nil, nil)
	if _, err := view.Search(t.Context(), request); !errors.Is(err, ErrSearchPolicy) || resolver.calls.Load() != 0 {
		t.Fatal("policy not copied or invalid scoped root reached discovery", err)
	}
	if _, err := client.Search(t.Context(), request); !errors.Is(err, resolver.cause) {
		t.Fatal("ordinary search acquired view policy", err)
	}
}

func TestScopedPolicySearcherRetainsByteCapacity(t *testing.T) {
	for _, size := range []int{600, 2048} {
		t.Run(fmt.Sprint(size), func(t *testing.T) {
			peer := testldap.New(t, func(request *ber.Packet) ([][]byte, error) {
				id, err := testldap.RequestID(request)
				if err != nil {
					return nil, err
				}
				if len(request.Children) != 3 || len(request.Children[2].Children) != 2 {
					t.Error("policy or SDK paging control missing")
				}
				controls := ber.Encode(ber.ClassContext, ber.TypeConstructed, 0, nil, "controls")
				controls.AppendChild(ldap.NewControlPaging(0).Encode())
				return [][]byte{
					testldap.Entry(id, "CN=alice,DC=example,DC=test", map[string][]string{"mail": {strings.Repeat("x", size)}}),
					testldap.Done(id, 0, controls),
				}, nil
			})
			trust, err := adldap.NewTrustFromPEM(adldap.TrustPolicy{}, peer.CA)
			if err != nil {
				t.Fatal(err)
			}
			client, err := adldap.New(adldap.Options{
				Endpoint: "ldaps://dc.example.test:636", Trust: trust, Dialer: peer, MaxBytes: 1024,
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
			search := policySearcher{search: client, options: SearchOptions{SingleNamingContext: true}}
			rows, err := search.Search(t.Context(), ldap.NewSearchRequest("DC=example,DC=test", ldap.ScopeWholeSubtree,
				ldap.NeverDerefAliases, 2, 0, false, "(cn=alice)", []string{"mail"}, nil))
			if rows != nil || !errors.Is(err, adldap.ErrCapacity) {
				t.Fatal("scoped bounded/aggregate byte capacity lost", rows, err)
			}
		})
	}
}
