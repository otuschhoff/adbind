//go:build linux

package automount

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/otuschhoff/adbind/pkg/automountmap"
	"github.com/otuschhoff/adbind/pkg/config"
	"github.com/otuschhoff/ldap/v3"
)

type queryFixture struct {
	*sessionFixture
	t *testing.T
}

func (s queryFixture) SearchBounded(ctx context.Context, request *ldap.SearchRequest, limit int) (*ldap.SearchResult, error) {
	if limit != automountmap.MaxBytes {
		s.t.Fatal("query transport bound", limit)
	}
	return s.Search(ctx, request)
}

func queryReader(t *testing.T, s *sessionFixture, schema string) *QueryReader {
	t.Helper()
	cfg := readerConfig(t, "")
	cfg.AutomountSync = nil
	cfg.IdentityQueries = &config.IdentityQueriesConfig{Automount: config.QueryAutomountConfig{
		Enabled: true, BaseDN: fixtureBase, Schema: schema, MasterMap: "auto.master",
	}}
	r, err := NewQueryReader(cfg, func(context.Context) (QuerySession, error) { return queryFixture{s, t}, nil })
	if err != nil {
		t.Fatal(err)
	}
	if cfg.AutomountSyncEnabled() || r.reader.policy.Enabled {
		t.Fatal("query enabled synchronization")
	}
	return r
}

func TestQueryCompleteBoundedProtectedReader(t *testing.T) {
	for _, schema := range []string{"rfc2307bis", "sun", "nis"} {
		t.Run(schema, func(t *testing.T) {
			s := fixtureSession(1030)
			s.root, s.entries = hierarchy(schema, fixtureBase, 1030)
			r := queryReader(t, s, schema)
			maps, err := r.Read(t.Context())
			if err != nil || len(maps) != 2 || len(maps[0].Entries) != 1030 || s.scans != 2 || s.closed.Load() != 1 {
				t.Fatal("incomplete protected query", len(maps), err, s.scans)
			}
			for _, request := range s.requests {
				if request.Scope == ldap.ScopeWholeSubtree {
					page, pageErr := fixturePage(request.Controls)
					if pageErr != nil || request.SizeLimit != automountmap.MaxObjects+1 || page.PagingSize != 128 {
						t.Fatal("query limits lost", request, pageErr)
					}
				}
			}
		})
	}
}

func TestQueryRejectsInvalidScopeTextCoverageAndBounds(t *testing.T) {
	for _, test := range []string{"retired", "user", "missing-master", "child-domain", "bad-text", "byte-bound", "object-bound", "referral"} {
		t.Run(test, func(t *testing.T) {
			s := fixtureSession(2)
			r := queryReader(t, s, "rfc2307bis")
			switch test {
			case "retired":
				s.current.Store(false)
			case "user":
				s.machine = false
			case "missing-master":
				s.entries = s.entries[1:]
			case "child-domain":
				for _, entry := range s.entries {
					entry.DN = strings.Replace(entry.DN, fixtureBase, "OU=Maps,DC=child,DC=example,DC=test", 1)
				}

			case "bad-text":
				for _, entry := range s.entries {
					for _, attr := range entry.Attributes {
						if strings.EqualFold(attr.Name, "automountInformation") {
							attr.Values = []string{`"unclosed`}
							attr.ByteValues = nil
						}
					}
				}
			case "byte-bound":
				r.reader.maxBytes = 16
			case "object-bound":
				r.reader.maxObjects = 1
			case "referral":
				s.hook = func(_ context.Context, _ *ldap.SearchRequest, result *ldap.SearchResult) (*ldap.SearchResult, error) {
					result.Referrals = []string{"ldap://other"}
					return result, nil
				}
			}
			maps, err := r.Read(t.Context())
			if err == nil || maps != nil || s.closed.Load() != 1 {
				t.Fatal("invalid source became successful query", maps, err)
			}
		})
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if maps, err := queryReader(t, fixtureSession(1), "rfc2307bis").Read(ctx); maps != nil || !errors.Is(err, context.Canceled) {
		t.Fatal("cancellation lost", maps, err)
	}
}

func TestQueryReaderBorrowErrorsAndPartialLeaseCleanup(t *testing.T) {
	cfg := readerConfig(t, "")
	cfg.AutomountSync = nil
	cfg.IdentityQueries = &config.IdentityQueriesConfig{Automount: config.QueryAutomountConfig{
		Enabled: true, BaseDN: fixtureBase, Schema: "nis", MasterMap: "auto.master",
	}}
	outage := errors.New("machine source unavailable")
	for _, mode := range []string{"nil", "partial", "missing"} {
		t.Run(mode, func(t *testing.T) {
			s := fixtureSession(1)
			reader, err := NewQueryReader(cfg, func(context.Context) (QuerySession, error) {
				switch mode {
				case "nil":
					return nil, outage
				case "partial":
					return queryFixture{s, t}, outage
				default:
					return nil, nil
				}
			})
			if err != nil {
				t.Fatal(err)
			}
			if maps, err := reader.Read(t.Context()); maps != nil || err == nil || mode != "missing" && !errors.Is(err, outage) {
				t.Fatal("borrow failure not surfaced", maps, err)
			}
			want := int32(0)
			if mode == "partial" {
				want = 1
			}
			if s.closed.Load() != want {
				t.Fatal("partial borrow lease leaked", s.closed.Load())
			}
		})
	}
}
