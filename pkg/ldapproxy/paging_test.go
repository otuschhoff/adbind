package ldapproxy

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"testing"

	"github.com/otuschhoff/adbind/pkg/netutil"
	"github.com/otuschhoff/ldap/v3"
)

func fixturePagingControl(controls []ldap.Control) (*ldap.ControlPaging, error) {
	control := ldap.FindControl(controls, ldap.ControlTypePaging)
	page, ok := control.(*ldap.ControlPaging)
	if !ok || page == nil {
		return nil, fmt.Errorf("expected paging control, got %T", control)
	}
	return page, nil
}

func requireFixturePagingControl(t *testing.T, controls []ldap.Control) *ldap.ControlPaging {
	t.Helper()
	page, err := fixturePagingControl(controls)
	if err != nil {
		t.Fatal(err)
	}
	return page
}

func TestFixturePagingControl(t *testing.T) {
	for _, controls := range [][]ldap.Control{
		nil,
		{ldap.NewControlString(ldap.ControlTypePaging, false, "unexpected")},
	} {
		if _, err := fixturePagingControl(controls); err == nil {
			t.Fatal("invalid paging control was accepted")
		}
	}
	want := ldap.NewControlPaging(2)
	got, err := fixturePagingControl([]ldap.Control{want})
	if err != nil || got != want {
		t.Fatal("valid paging control was not preserved", got, err)
	}
}

func TestSearchResultRejectsNonPagingControl(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name    string
		control ldap.Control
	}{
		{name: "wrong type", control: ldap.NewControlString(ldap.ControlTypePaging, false, "fixture")},
		{name: "typed nil", control: (*ldap.ControlPaging)(nil)},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			result := &ldap.SearchResult{Controls: []ldap.Control{tt.control}}
			wire, err := searchResult(1, result, nil)
			if code, _ := proxyError(err); code != 12 || len(wire) != 0 {
				t.Fatal("invalid control did not map to a control refusal", code, err)
			}
		})
	}
}

func TestPagingExpiryAdmissionAndCreditOwnership(t *testing.T) {
	q := backendQuery()
	q.Page = &PageRequest{Size: 1}
	for _, limit := range []int32{1, 16} {
		work := netutil.NewWork(netutil.Limits{MaxWorkers: 32, MaxBytes: int64(limit) * pageCredit})
		c := &connection{work: work, pages: make(map[[32]byte]*pagePin)}
		session := &fixtureSession{dc: "dc1", machine: true, search: func(_ context.Context, request *ldap.SearchRequest) (*ldap.SearchResult, error) {
			page, err := fixturePagingControl(request.Controls)
			if err != nil {
				t.Error(err)
				return nil, err
			}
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
		if workers != int(limit) || bytes != int64(limit)*pageCredit {
			t.Fatal("pin state was uncharged", workers, bytes)
		}
		page := ldap.NewControlPaging(1)
		page.SetCookie([]byte("cursor"))
		read := &readResult{query: q, result: &ldap.SearchResult{Controls: []ldap.Control{page}}}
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
		if workers != 0 || bytes != 0 || session.calls.Load() != limit || session.releases.Load() != limit {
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
			requestPage, err := fixturePagingControl(request.Controls)
			if err != nil {
				t.Error(err)
				return nil, err
			}
			if requestPage.PagingSize != 0 {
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
		page.SetCookie(requireFixturePagingControl(t, result.Controls).Cookie)
		if startTLS {
			startPagingFixtureTLS(t, client, server)
		} else {
			page.PagingSize = 0
			result, err = client.Search(request)
			if err != nil || len(result.Entries) != 0 {
				t.Fatal("explicit paging abandonment failed", result, err)
			}
			if len(requireFixturePagingControl(t, result.Controls).Cookie) != 0 {
				t.Fatal("explicit paging abandonment returned a cookie")
			}
		}
		_, err = client.Search(request)
		assertCode(t, err, 53)
		waitCache(t, func() bool { return session.releases.Load() != 0 })
		if session.calls.Load() != 2 || session.releases.Load() != 1 {
			t.Fatal("abandon/StartTLS retained state or changed owner", session.calls.Load(), session.releases.Load())
		}
	}
}

func startPagingFixtureTLS(t *testing.T, client *ldap.Conn, server *Server) {
	t.Helper()
	certificate, err := server.tls.GetCertificate(&tls.ClientHelloInfo{})
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(certificate.Leaf)
	if tlsErr := client.StartTLS(&tls.Config{RootCAs: roots, ServerName: "localhost", MinVersion: tls.VersionTLS12}); tlsErr != nil {
		t.Fatal(tlsErr)
	}
}
