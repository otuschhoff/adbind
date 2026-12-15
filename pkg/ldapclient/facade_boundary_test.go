package ldapclient

import (
	"errors"
	"slices"
	"sync/atomic"
	"testing"

	ber "github.com/go-asn1-ber/asn1-ber"

	"github.com/otuschhoff/adbind/pkg/ldapattr"
	"github.com/otuschhoff/ldap/v3"
)

func TestADClientMalformedSearchPreservesCallerAndSharedSession(t *testing.T) {
	contractHostTrust(t)
	for _, operation := range []struct {
		name    string
		call    func(*ADClient, *ldap.SearchRequest) (bool, error)
		nilCode uint16
	}{
		{"search", func(client *ADClient, request *ldap.SearchRequest) (bool, error) {
			result, err := client.Search(request)
			return result != nil, err
		}, ldap.LDAPResultProtocolError},
		{"paging", func(client *ADClient, request *ldap.SearchRequest) (bool, error) {
			result, err := client.SearchWithPaging(request)
			return result != nil, err
		}, 0},
	} {
		t.Run(operation.name, func(t *testing.T) {
			var searches atomic.Int32
			client := contractReadClient(t, func(packet *ber.Packet) []byte {
				searches.Add(1)
				return contractReadResponse(t, packet)
			})
			scoped := client.WithContext(t.Context())
			result, err := operation.call(scoped, nil)
			if result || err == nil {
				t.Fatalf("nil request returned a result or succeeded: %t %v", result, err)
			}
			if operation.nilCode != 0 && !ldap.IsErrorWithCode(err, operation.nilCode) ||
				operation.nilCode == 0 && !errors.Is(err, ldapattr.ErrInvalidMapping) {
				t.Fatalf("nil request lost its public failure classification: %v", err)
			}
			request := contractRequest()
			request.Filter = "(objectClass"
			control := ldap.NewControlString("1.2.840.113556.1.4.417", true, "")
			request.Controls = []ldap.Control{control}
			result, err = operation.call(scoped, request)
			if result || !ldap.IsErrorWithCode(err, ldap.ErrorFilterCompile) {
				t.Fatalf("malformed filter returned results or lost failure: %t %v", result, err)
			}
			if searches.Load() != 0 || client.conn.IsClosing() {
				t.Fatal("malformed input reached the peer or closed the shared session")
			}
			if request.Filter != "(objectClass" || !slices.Equal(request.Attributes, []string{"cn"}) ||
				len(request.Controls) != 1 || request.Controls[0] != control {
				t.Fatal("search mutated the caller's malformed request")
			}
			if result, err := operation.call(client.WithContext(t.Context()), contractRequest()); !result || err != nil || searches.Load() != 1 {
				t.Fatalf("valid shared-session control failed: %t %v calls=%d", result, err, searches.Load())
			}
		})
	}
}
