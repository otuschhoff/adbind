package domain

import (
	"testing"

	"github.com/otuschhoff/adbind/pkg/ldapclient"
	"github.com/otuschhoff/ldap/v3"
)

func TestMachineReadBorrowRejectsLegacyAndUnavailablePools(t *testing.T) {
	if session, err := (*Domain)(nil).BorrowMachineReadSession(); session != nil || !ldap.IsErrorWithCode(err, ldap.LDAPResultUnavailable) {
		t.Fatal("nil domain provided a machine read lease", err)
	}
	d, err := newFailoverDomain()
	if err != nil {
		t.Fatal(err)
	}
	defer closeDomainFixture(t, d)
	d.dcClients["dc.test"] = &ldapclient.ADClient{}
	for _, enabled := range []bool{false, true} {
		d.cfg.LDAPProxyReads = enabled
		if session, err := d.BorrowMachineReadSession(); session != nil || !ldap.IsErrorWithCode(err, ldap.LDAPResultUnavailable) || len(d.ldapBorrowers) != 0 {
			t.Fatal("uncapped or unbound machine session borrowed", enabled, err)
		}
	}
}

func closeDomainFixture(t *testing.T, d *Domain) {
	t.Helper()
	if closeErr := d.Close(); closeErr != nil {
		t.Errorf("close fixture domain: %v", closeErr)
	}
}

func TestReadSessionCloseIsIdempotentAndFencesCurrent(t *testing.T) {
	closed := 0
	session := &ProxyReadSession{release: func() { closed++ }}
	session.Close()
	session.Close()
	if closed != 1 || session.Current() {
		t.Fatal("closed lease remained current or released twice")
	}
}
