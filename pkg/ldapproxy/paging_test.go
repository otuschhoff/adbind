package ldapproxy

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"testing"

	"github.com/go-ldap/ldap/v3"

	"github.com/otuschhoff/adbind/pkg/netutil"
)

func TestPagingExpiryAdmissionAndCreditOwnership(t *testing.T) {
	q := backendQuery()
	q.Page = &PageRequest{Size: 1}
	for _, limit := range []int{1, 16} {
		work := netutil.NewWork(netutil.Limits{MaxWorkers: 32, MaxBytes: int64(limit * pageCredit)})
		c := &connection{work: work, pages: make(map[[32]byte]*pagePin)}
		session := &fixtureSession{dc: "dc1", machine: true, search: func(_ context.Context, request *ldap.SearchRequest) (*ldap.SearchResult, error) {
			page := ldap.FindControl(request.Controls, ldap.ControlTypePaging).(*ldap.ControlPaging)
			if page.PagingSize != 0 || string(page.Cookie) != "cursor" {
				t.Error("expiry did not abandon its owning cursor")
			}
			return &ldap.SearchResult{}, nil
		}}
		for range limit {
			page := ldap.NewControlPaging(1)
			page.SetCookie([]byte("cursor"))
			read := &readResult{
				query: q, result: &ldap.SearchResult{Entries: successfulEntry("one").Entries, Controls: []ldap.Control{page}},
				lease: &readLease{readSession: session, release: session.Close},
			}
			if _, err := c.pinPageLocked(q, read, 0); err != nil {
				t.Fatal(err)
			}
		}
		_, workers, bytes := work.Snapshot()
		if workers != limit || bytes != int64(limit*pageCredit) {
			t.Fatal("pin state was uncharged", workers, bytes)
		}
		read := &readResult{query: q, result: &ldap.SearchResult{Controls: []ldap.Control{ldap.NewControlPaging(1)}}}
		read.result.Controls[0].(*ldap.ControlPaging).SetCookie([]byte("cursor"))
		if _, err := c.pinPageLocked(q, read, 0); err == nil {
			t.Fatal("pin admission exceeded worker/byte or count ceiling")
		}
		for token, pin := range c.pages {
			if len(pin.result.result.Entries) != 0 {
				t.Fatal("pin retained uncharged completed result entries")
			}
			pin.timer.Stop()
			c.expirePage(token, pin)
			c.expirePage(token, pin)
		}
		_, workers, bytes = work.Snapshot()
		if workers != 0 || bytes != 0 || session.calls.Load() != int32(limit) || session.releases.Load() != int32(limit) {
			t.Fatal("expiry leaked/double-released cursor or credit", workers, bytes, session.calls.Load(), session.releases.Load())
		}
		if err := work.Wait(); err != nil {
			t.Fatal(err)
		}
	}
}

func TestWireExplicitAbandonAndStartTLSInvalidatePaging(t *testing.T) {
	for _, startTLS := range []bool{false, true} {
		server := prepare(t, "127.0.0.1", true)
		session := &fixtureSession{dc: "dc1", machine: true, search: func(_ context.Context, request *ldap.SearchRequest) (*ldap.SearchResult, error) {
			page := ldap.NewControlPaging(1)
			if ldap.FindControl(request.Controls, ldap.ControlTypePaging).(*ldap.ControlPaging).PagingSize != 0 {
				page.SetCookie([]byte("cursor"))
			}
			return &ldap.SearchResult{Controls: []ldap.Control{page}}, nil
		}}
		server.backend = backendFixture(session)
		client := dial(t, fixture(t, server))
		request := search("DC=example,DC=test", "(cn=*)", "cn")
		page := ldap.NewControlPaging(1)
		request.Controls = []ldap.Control{page}
		result, err := client.Search(request)
		if err != nil {
			t.Fatal(err)
		}
		page.SetCookie(ldap.FindControl(result.Controls, ldap.ControlTypePaging).(*ldap.ControlPaging).Cookie)
		if startTLS {
			certificate, certificateErr := server.tls.GetCertificate(&tls.ClientHelloInfo{})
			if certificateErr != nil {
				t.Fatal(certificateErr)
			}
			roots := x509.NewCertPool()
			roots.AddCert(certificate.Leaf)
			if tlsErr := client.StartTLS(&tls.Config{RootCAs: roots, ServerName: "localhost", MinVersion: tls.VersionTLS12}); tlsErr != nil {
				t.Fatal(tlsErr)
			}
			_, err = client.Search(request)
			assertCode(t, err, 53)
		} else {
			page.PagingSize = 0
			result, err = client.Search(request)
			if err != nil || len(result.Entries) != 0 || len(ldap.FindControl(result.Controls, ldap.ControlTypePaging).(*ldap.ControlPaging).Cookie) != 0 {
				t.Fatal("explicit paging abandonment failed", result, err)
			}
			_, err = client.Search(request)
			assertCode(t, err, 53)
		}
		waitCache(t, func() bool { return session.releases.Load() != 0 })
		if session.calls.Load() != 2 || session.releases.Load() != 1 {
			t.Fatal("abandon/StartTLS retained state or changed owner", session.calls.Load(), session.releases.Load())
		}
	}
}
