package identityquery

import (
	"context"
	"fmt"
	"testing"

	"github.com/otuschhoff/adbind/internal/testcert"
	"github.com/otuschhoff/adbind/pkg/certmapping"
	"github.com/otuschhoff/adbind/pkg/ldapattr"
)

func TestCertificateExactMatchCountLimit(t *testing.T) {
	der := testcert.DER(t, 0)
	for _, count := range []int{certmapping.MaxMatches, certmapping.MaxMatches + 1} {
		backend := fixtureBackend()
		backend.users = nil
		var records []certmapping.Record
		for i := range count {
			name := fmt.Sprintf("user-%03d", i)
			dn := "CN=" + name + ",DC=a,DC=test"
			backend.users = append(backend.users, &ldapattr.UserInfo{
				Username: name, UID: uint32(1000 + i), GID: 2001, DN: dn, SID: fmt.Sprintf("S-1-5-21-5-7-6-%d", 1000+i),
			})
			records = append(records, certmapping.Record{Name: name, OwnerDN: dn, Certificates: [][]byte{der}})
		}
		scope := certificateScope(der, backend, "a.test")
		scope.Certificates = func(context.Context) ([]certmapping.Record, error) { return records, nil }
		s, err := New([]Scope{scope})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(s.Retire)
		result, err := s.CertificateUsers(t.Context(), der)
		if count == certmapping.MaxMatches {
			if err != nil || len(result) != count {
				t.Fatal("exact match-count ceiling refused", len(result), err)
			}
		} else if CodeOf(err) != TooLarge || result != nil {
			t.Fatal("match-count ceiling+1 published", len(result), err)
		}
	}
}
