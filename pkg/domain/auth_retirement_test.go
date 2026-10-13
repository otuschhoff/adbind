package domain

import (
	"context"
	"testing"

	"github.com/otuschhoff/adbind/pkg/ldapclient"
)

func TestAuthenticationOwnsBorrowUntilRetiredAttemptCompletes(t *testing.T) {
	d, err := newFailoverDomain()
	if err != nil {
		t.Fatal(err)
	}
	client := &ldapclient.ADClient{}
	d.dcClients["dc.test"] = client
	err = d.authenticateLDAPOnce(t.Context(), func(_ context.Context, current *ldapclient.ADClient) error {
		d.mu.RLock()
		borrowers := d.ldapBorrowers[current]
		d.mu.RUnlock()
		if current != client || borrowers != 1 {
			t.Fatalf("authentication has no client lease: current=%p borrowers=%d", current, borrowers)
		}
		d.retireLDAPCandidate(ldapClientCandidate{fqdn: "dc.test", client: current})
		d.mu.RLock()
		retired, borrowed := d.ldapRetired[current], d.ldapBorrowers[current]
		d.mu.RUnlock()
		if !retired || borrowed != 1 {
			t.Fatal("topology retirement prematurely released the authentication session")
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	d.mu.RLock()
	defer d.mu.RUnlock()
	if len(d.ldapBorrowers) != 0 || len(d.ldapRetired) != 0 {
		t.Fatal("completed authentication retained retired client ownership")
	}
}
