package netgroup

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/otuschhoff/adbind/pkg/directoryquery"
	"github.com/otuschhoff/adbind/pkg/ldapattr"
	"github.com/otuschhoff/ldap/v3"
)

const sourceBase = "OU=Netgroups,DC=example,DC=test"

type fixtureSession struct {
	search  func(*ldap.SearchRequest) (*ldap.SearchResult, error)
	retired bool
	calls   int
	schema  func() *ldap.SearchResult
}

func (s *fixtureSession) DC() string       { return "dc.example.test" }
func (s *fixtureSession) Identity() string { return "MACHINE$@EXAMPLE.TEST" }
func (s *fixtureSession) IsMachine() bool  { return true }
func (s *fixtureSession) Current() bool    { return !s.retired }
func (s *fixtureSession) SearchBounded(ctx context.Context, request *ldap.SearchRequest, bytes int) (*ldap.SearchResult, error) {
	s.calls++
	if bytes != MaxBytes {
		return nil, errors.New("wrong per-frame byte bound")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if request.BaseDN == "" {
		return &ldap.SearchResult{Entries: []*ldap.Entry{ldap.NewEntry("", map[string][]string{
			"schemaNamingContext": {"CN=Schema,CN=Configuration,DC=example,DC=test"},
		})}}, nil
	}
	if request.BaseDN == "CN=Schema,CN=Configuration,DC=example,DC=test" {
		if s.schema != nil {
			return s.schema(), nil
		}
		return schemaEntries(), nil
	}
	if request.Scope == ldap.ScopeBaseObject {
		return &ldap.SearchResult{Entries: []*ldap.Entry{ldap.NewEntry(sourceBase, map[string][]string{"objectClass": {"organizationalUnit"}})}}, nil
	}
	return s.search(request)
}

func sourceRecord(name string, id byte, triples, members []string) *ldap.Entry {
	entry := ldap.NewEntry("CN="+name+","+sourceBase, map[string][]string{
		"objectClass": {"top", "nisNetgroup"}, "cn": {name},
		"uSNChanged": {"1"}, "nisNetgroupTriple": triples, "memberNisNetgroup": members,
	})
	guid := make([]byte, 16)
	guid[0] = id
	entry.Attributes = append(entry.Attributes, &ldap.EntryAttribute{Name: "objectGUID", Values: []string{string(guid)}, ByteValues: [][]byte{guid}})
	return entry
}

func terminal(entries ...*ldap.Entry) *ldap.SearchResult {
	return &ldap.SearchResult{Entries: entries, Controls: []ldap.Control{pagingWithCookie(nil)}}
}

func pagingWithCookie(cookie []byte) *ldap.ControlPaging {
	control := ldap.NewControlPaging(PageSize)
	control.Cookie = cookie
	return control
}

func TestProtectedReadRequiresCompleteStableInventories(t *testing.T) {
	for _, name := range []string{"root", "empty", "absent"} {
		t.Run(name, func(t *testing.T) {
			scans := 0
			session := &fixtureSession{search: func(request *ldap.SearchRequest) (*ldap.SearchResult, error) {
				scans++
				if request.Filter != "(objectClass=nisNetgroup)" || request.BaseDN != sourceBase ||
					request.DerefAliases != ldap.NeverDerefAliases {
					t.Fatal("source scope changed", request)
				}
				return terminal(sourceRecord("root", 1, []string{"(,,)"}, []string{"child"}),
					sourceRecord("child", 2, []string{"(HOST,-,*)", "(,,)"}, nil),
					sourceRecord("empty", 3, nil, nil)), nil
			}}
			got, err := Read(t.Context(), nil, session, sourceBase, name)
			if name == "absent" {
				if got != nil || !errors.Is(err, ErrNotFound) {
					t.Fatal("absence was not authoritative", got, err)
				}
			} else if err != nil || name == "root" && len(got) != 2 || name == "empty" && len(got) != 0 {
				t.Fatal("incomplete/incorrect projection", got, err)
			}
			if scans != 2 || session.calls != 5 {
				t.Fatal("read did not use complete consecutive scans", scans, session.calls)
			}
		})
	}
}

func TestReadRejectsIncompleteCorruptAndRetiredSources(t *testing.T) {
	for _, mode := range []string{
		"denied", "outage", "referral", "nil-result", "no-control", "stalled", "repeated",
		"oversized-cookie", "wrong-class", "missing-cn", "missing-guid", "missing-usn", "outside-base",
		"duplicate-guid", "duplicate-cn", "range", "duplicate-attribute", "broken-triple", "missing-member", "foreign-child",
		"cycle", "retired", "unstable", "bytes", "nil-entry", "nil-attribute",
	} {
		t.Run(mode, func(t *testing.T) {
			var iteration byte
			session := &fixtureSession{}
			session.search = func(_ *ldap.SearchRequest) (*ldap.SearchResult, error) {
				iteration++
				entry := sourceRecord("root", 1, []string{"(host,user,domain)"}, nil)
				result := terminal(entry)
				switch mode {
				case "denied":
					return nil, ldap.NewError(ldap.LDAPResultInsufficientAccessRights, errors.New("denied"))
				case "outage":
					return nil, ldap.NewError(ldap.ErrorNetwork, errors.New("offline"))
				case "referral":
					result.Referrals = []string{"ldap://foreign.test"}
				case "nil-result":
					return nil, nil
				case "no-control":
					result.Controls = nil
				case "stalled":
					result.Entries = nil
					result.Controls = []ldap.Control{pagingWithCookie([]byte("pending"))}
				case "repeated":
					entry = sourceRecord(fmt.Sprintf("root%d", iteration), iteration, nil, nil)
					result.Entries = []*ldap.Entry{entry}
					result.Controls = []ldap.Control{pagingWithCookie([]byte("same-cookie"))}
				case "oversized-cookie":
					result.Controls = []ldap.Control{pagingWithCookie(make([]byte, 4097))}
				case "wrong-class":
					entry.GetAttributeValues("objectClass")[1] = "user"
				case "missing-cn":
					entry.GetAttributeValues("cn")[0] = ""
				case "missing-guid":
					entry.GetRawAttributeValues("objectGUID")[0] = nil
				case "missing-usn":
					entry.GetAttributeValues("uSNChanged")[0] = ""
				case "outside-base":
					entry.DN = "CN=root,DC=other,DC=test"
				case "foreign-child":
					entry.DN = "CN=root,DC=child," + sourceBase
				case "duplicate-guid":
					second := sourceRecord("other", 1, nil, nil)
					result.Entries = append(result.Entries, second)
				case "duplicate-cn":
					second := sourceRecord("other", 2, nil, nil)
					second.GetAttributeValues("cn")[0] = "ROOT"
					result.Entries = append(result.Entries, second)
				case "range":
					entry.Attributes = append(entry.Attributes, &ldap.EntryAttribute{Name: "memberNisNetgroup;range=0-1", Values: []string{"child"}})
				case "duplicate-attribute":
					entry.Attributes = append(entry.Attributes, &ldap.EntryAttribute{Name: "CN", Values: []string{"hidden"}})
				case "broken-triple":
					entry.GetAttributeValues("nisNetgroupTriple")[0] = "(broken)"
				case "missing-member":
					entry.Attributes = append(entry.Attributes, &ldap.EntryAttribute{Name: "memberNisNetgroup", Values: []string{"missing"}})
				case "cycle":
					entry.Attributes = append(entry.Attributes, &ldap.EntryAttribute{Name: "memberNisNetgroup", Values: []string{"root"}})
				case "retired":
					session.retired = true
				case "unstable":
					entry.GetAttributeValues("uSNChanged")[0] = fmt.Sprint(iteration)
				case "bytes":
					entry.GetAttributeValues("nisNetgroupTriple")[0] = strings.Repeat("x", MaxBytes)
				case "nil-entry":
					result.Entries = []*ldap.Entry{nil}
				case "nil-attribute":
					entry.Attributes = append(entry.Attributes, nil)
				}
				return result, nil
			}
			if got, err := Read(t.Context(), nil, session, sourceBase, "root"); got != nil || err == nil || errors.Is(err, ErrNotFound) {
				t.Fatal("source failure became absence/partial success", got, err)
			}
			if iteration > 4 {
				t.Fatal("unbounded scan retry", iteration)
			}
		})
	}
}

func TestReadCancellationAndInvalidRequests(t *testing.T) {
	session := &fixtureSession{search: func(*ldap.SearchRequest) (*ldap.SearchResult, error) { return terminal(), nil }}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if got, err := Read(ctx, nil, session, sourceBase, "root"); got != nil || err == nil {
		t.Fatal("cancelled source returned success", got, err)
	}

	if session.calls != 0 {
		t.Fatal("cancelled source borrowed LDAP work")
	}
	//lint:ignore SA1012 Verify explicit nil-context refusal at the source boundary.
	if _, err := Read(nil, nil, session, sourceBase, "root"); !errors.Is(err, ldapattr.ErrInvalidMapping) { //nolint:staticcheck // SA1012: intentionally test nil-context refusal.
		t.Fatal(err)
	}
	if _, err := Read(t.Context(), nil, nil, sourceBase, "root"); err == nil {
		t.Fatal("missing session accepted")
	}
}

func TestSourceEntriesStayWithinExactDomainAuthority(t *testing.T) {
	for _, test := range []struct {
		base, entry string
		valid       bool
	}{
		{"DC=example,DC=test", "CN=root,OU=Netgroups,DC=example,DC=test", true},
		{"DC=example,DC=test", "CN=root,OU=Netgroups,DC=child,DC=example,DC=test", false},
		{"DC=child,DC=example,DC=test", "CN=root,OU=Netgroups,DC=child,DC=example,DC=test", true},
		{"DC=child,DC=example,DC=test", "CN=root,OU=Netgroups,DC=example,DC=test", false},
	} {
		base, err := ldap.ParseDN(test.base)
		if err != nil {
			t.Fatal(err)
		}
		entry := sourceRecord("root", 1, []string{"(,,)"}, nil)
		entry.DN = test.entry
		records, err := parseEntries([]*ldap.Entry{entry}, base, sourceProfile())
		if test.valid {
			if err != nil || len(records) != 1 {
				t.Fatal("owned source rejected", test, records, err)
			}
		} else if len(records) != 0 || !errors.Is(err, ldapattr.ErrInvalidMapping) {
			t.Fatal("foreign domain returned records or absence", test, records, err)
		}
	}
}

type sourceEntry struct {
	Definition
	DN, GUID, USN string
}

func parseEntries(entries []*ldap.Entry, base *ldap.DN, profile directoryquery.Profile) ([]sourceEntry, error) {
	result := make([]sourceEntry, 0, len(entries))
	dns := make(map[string]bool, len(entries))
	guids := make(map[string]bool, len(entries))
	for _, entry := range entries {
		id, err := directoryquery.ValidateEntry(entry, base, profile)
		if err != nil {
			return nil, fmt.Errorf("validate netgroup source identity: %w", err)
		}
		if dns[id.DN] || guids[id.GUID] {
			return nil, invalid("duplicate netgroup source identity")
		}
		dns[id.DN], guids[id.GUID] = true, true
		definition, err := projectDefinition(entry)
		if err != nil {
			return nil, err
		}
		result = append(result, sourceEntry{Definition: definition, DN: id.DN, GUID: id.GUID, USN: id.USN})
	}
	slices.SortFunc(result, func(a, b sourceEntry) int { return strings.Compare(a.DN, b.DN) })
	return result, nil
}

func TestReadPreFlightGuardsAndProjectDefinitionBounds(t *testing.T) {
	retired := &fixtureSession{
		retired: true,
		search:  func(*ldap.SearchRequest) (*ldap.SearchResult, error) { return terminal(), nil },
	}
	if _, err := Read(t.Context(), nil, retired, sourceBase, "root"); err == nil || retired.calls != 0 {
		t.Fatalf("retired session should fail pre-flight without LDAP calls: err=%v calls=%d", err, retired.calls)
	}
	live := &fixtureSession{
		search: func(*ldap.SearchRequest) (*ldap.SearchResult, error) { return terminal(), nil },
	}
	if _, err := Read(t.Context(), nil, live, "OU=Netgroups\x1b,DC=example,DC=test", "root"); !errors.Is(err, ldapattr.ErrInvalidMapping) || live.calls != 0 {
		t.Fatalf("control char baseDN should fail pre-flight: err=%v calls=%d", err, live.calls)
	}

	if _, err := projectDefinition(nil); !errors.Is(err, ldapattr.ErrInvalidMapping) {
		t.Fatalf("projectDefinition(nil) = %v, want ErrInvalidMapping", err)
	}
	tooManyTriples := make([]string, MaxBytes/tripleOverheadBytes+1)
	for i := range tooManyTriples {
		tooManyTriples[i] = "(,,)"
	}
	if _, err := projectDefinition(sourceRecord("root", 1, tooManyTriples, nil)); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("projectDefinition(oversized triples) = %v, want ErrTooLarge", err)
	}
	tooManyMembers := make([]string, MaxBytes/memberOverheadBytes+1)
	for i := range tooManyMembers {
		tooManyMembers[i] = "child"
	}
	if _, err := projectDefinition(sourceRecord("root", 1, nil, tooManyMembers)); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("projectDefinition(oversized members) = %v, want ErrTooLarge", err)
	}
}
