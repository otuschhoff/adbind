package directoryquery

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strconv"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/otuschhoff/adbind/pkg/ldapattr"
	"github.com/otuschhoff/ldap/v3"
)

const (
	censusBase = "OU=Services,DC=example,DC=test"
	schemaBase = "CN=Schema,CN=Configuration,DC=example,DC=test"
)

func censusProfile() Profile {
	return Profile{
		Class: "ipService", ClassOID: "1.3.6.1.1.1.2.3",
		Attributes: map[string]string{"ipServicePort": "1.3.6.1.1.1.1.15"},
		Types: map[string]AttributeType{
			"ipServicePort": {Syntax: "2.5.5.16", OMSyntax: "65", Single: true},
		},
	}
}

type censusStep struct {
	base, filter, cookie string
	scope, size          int
	attrs                []string
	reply                *ldap.SearchResult
	err                  error
}

func TestBoundedSearchPreservesPartialResultAndLDAPCode(t *testing.T) {
	t.Parallel()
	partial := &ldap.SearchResult{Entries: []*ldap.Entry{{DN: "CN=svc," + censusBase}}}
	cause := errors.New("fixture result limit")
	ldapErr := ldap.NewError(ldap.LDAPResultSizeLimitExceeded, cause)
	request := ldap.NewSearchRequest(censusBase, ldap.ScopeBaseObject, ldap.NeverDerefAliases,
		1, 0, false, "(objectClass=*)", nil, nil)
	session := newCensusFixture(t, []censusStep{{
		base: censusBase, filter: request.Filter, scope: ldap.ScopeBaseObject, size: 1,
		reply: partial, err: ldapErr,
	}})
	result, err := (searcher{ctx: t.Context(), session: session}).Search(request)
	if result != partial || !ldap.IsErrorWithCode(err, ldap.LDAPResultSizeLimitExceeded) || !errors.Is(err, cause) {
		t.Fatalf("search result = %v, error = %v; want partial result and LDAP size limit cause", result, err)
	}
}

type censusFixture struct {
	t                *testing.T
	steps            []censusStep
	calls            int
	dc, identity     string
	machine, current bool
	onSearch         func(context.Context)
}

func newCensusFixture(t *testing.T, steps []censusStep) *censusFixture {
	t.Helper()
	f := &censusFixture{t: t, steps: steps, dc: "dc1.example.test", identity: "generation-1", machine: true, current: true}
	t.Cleanup(func() {
		if f.calls != len(steps) {
			t.Errorf("searches = %d, want %d", f.calls, len(steps))
		}
	})
	return f
}

func (f *censusFixture) DC() string       { return f.dc }
func (f *censusFixture) Identity() string { return f.identity }
func (f *censusFixture) IsMachine() bool  { return f.machine }
func (f *censusFixture) Current() bool    { return f.current }

func (f *censusFixture) SearchBounded(ctx context.Context, req *ldap.SearchRequest, maxBytes int) (*ldap.SearchResult, error) {
	f.t.Helper()
	i := f.calls
	f.calls++
	if i >= len(f.steps) {
		f.t.Fatalf("unexpected search %d: %s %s", i+1, req.BaseDN, req.Filter)
	}
	want := f.steps[i]
	if req.BaseDN != want.base || req.Filter != want.filter || req.Scope != want.scope || req.SizeLimit != want.size ||
		req.TimeLimit != 0 || req.TypesOnly || req.DerefAliases != ldap.NeverDerefAliases || !slices.Equal(req.Attributes, want.attrs) ||
		maxBytes != 512<<10 {
		f.t.Fatalf("search %d = %+v (byte bound %d), want %+v", i+1, req, maxBytes, want)
	}
	if want.size != 0 {
		if len(req.Controls) != 0 {
			f.t.Fatalf("unpaged search %d has controls %v", i+1, req.Controls)
		}
	} else {
		f.checkPage(req.Controls, want.cookie)
	}
	if f.onSearch != nil {
		f.onSearch(ctx)
	}
	return want.reply, want.err
}

func (f *censusFixture) checkPage(controls []ldap.Control, cookie string) {
	f.t.Helper()
	if len(controls) != 1 {
		f.t.Fatalf("search %d has controls %v", f.calls, controls)
	}
	page, ok := controls[0].(*ldap.ControlPaging)
	if !ok || page == nil || page.PagingSize != 128 || string(page.Cookie) != cookie {
		f.t.Fatalf("search %d has control %v, want 128 rows and cookie %q", f.calls, controls[0], cookie)
	}
}

func censusAdmission() []censusStep {
	return []censusStep{
		{
			filter: "(objectClass=*)", size: 1, attrs: []string{"schemaNamingContext"},
			reply: &ldap.SearchResult{Entries: []*ldap.Entry{
				ldap.NewEntry("", map[string][]string{"schemaNamingContext": {schemaBase}}),
			}},
		},
		{
			base: schemaBase, scope: ldap.ScopeWholeSubtree, size: 2,
			filter: "(|(&(objectClass=classSchema)(lDAPDisplayName=ipService))" +
				"(&(objectClass=attributeSchema)(lDAPDisplayName=ipServicePort)))",
			attrs: []string{
				"objectClass", "lDAPDisplayName", "governsID", "attributeID",
				"attributeSyntax", "oMSyntax", "oMObjectClass", "isSingleValued",
			},
			reply: &ldap.SearchResult{Entries: []*ldap.Entry{
				ldap.NewEntry("CN=service,"+schemaBase, map[string][]string{
					"objectClass": {"classSchema"}, "lDAPDisplayName": {"ipService"}, "governsID": {"1.3.6.1.1.1.2.3"},
				}),
				ldap.NewEntry("CN=port,"+schemaBase, map[string][]string{
					"objectClass": {"attributeSchema"}, "lDAPDisplayName": {"ipServicePort"}, "attributeID": {"1.3.6.1.1.1.1.15"},
					"attributeSyntax": {"2.5.5.16"}, "oMSyntax": {"65"}, "isSingleValued": {"TRUE"},
				}),
			}},
		},
		{
			base: censusBase, filter: "(objectClass=*)", size: 1, attrs: []string{"objectClass"},
			reply: &ldap.SearchResult{Entries: []*ldap.Entry{
				ldap.NewEntry(strings.ToLower(censusBase), map[string][]string{"objectClass": {"organizationalUnit"}}),
			}},
		},
	}
}

func censusPage(in, out string, rows ...*ldap.Entry) censusStep {
	return censusStep{
		base: censusBase, filter: "(objectClass=ipService)", scope: ldap.ScopeWholeSubtree, cookie: in,
		attrs: []string{"cn", "ipServicePort", "objectClass", "objectGUID", "uSNChanged"},
		reply: &ldap.SearchResult{Entries: rows, Controls: []ldap.Control{&ldap.ControlPaging{Cookie: []byte(out)}}},
	}
}

func censusEntry(name, guid, usn, port string) *ldap.Entry {
	return ldap.NewEntry("CN="+name+","+censusBase, map[string][]string{
		"cn": {name}, "objectClass": {"top", "ipService"}, "objectGUID": {guid}, "uSNChanged": {usn}, "ipServicePort": {port},
	})
}

func projectPort(entry *ldap.Entry) (string, error) {
	return entry.GetEqualFoldAttributeValue("ipServicePort"), nil
}

func TestReadRejectsFailedAdmission(t *testing.T) {
	t.Parallel()

	denied := ldap.NewError(ldap.LDAPResultInsufficientAccessRights, errors.New("fixture ACL"))
	for _, tc := range []struct {
		name, text string
		stage      int
		edit       func(*censusStep)
		want       error
	}{
		{name: "root denial", stage: 1, edit: func(s *censusStep) { s.err = denied }, want: denied},
		{name: "root referral", stage: 1, edit: func(s *censusStep) {
			s.reply.Referrals = []string{"ldap://other.invalid"}
		}, want: ErrSchema},
		{name: "wrong class OID", stage: 2, edit: func(s *censusStep) {
			s.reply.Entries[0].GetEqualFoldAttributeValues("governsID")[0] = "1.2.3"
		}, want: ErrSchema},
		{name: "wrong attribute storage type", stage: 2, edit: func(s *censusStep) {
			s.reply.Entries[1].GetEqualFoldAttributeValues("oMSyntax")[0] = "2"
		}, want: ErrSchema},
		{name: "duplicate schema row", stage: 2, edit: func(s *censusStep) {
			s.reply.Entries[1] = s.reply.Entries[0]
		}, want: ErrSchema},
		{name: "schema row outside naming context", stage: 2, edit: func(s *censusStep) {
			s.reply.Entries[1].DN = "CN=port,DC=example,DC=test"
		}, want: ErrSchema},
		{name: "missing base", stage: 3, edit: func(s *censusStep) {
			s.reply.Entries = nil
		}, text: "base coverage unavailable"},
		{name: "different base", stage: 3, edit: func(s *censusStep) {
			s.reply.Entries[0].DN = "DC=example,DC=test"
		}, text: "base coverage invalid"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			steps := censusAdmission()[:tc.stage]
			tc.edit(&steps[tc.stage-1])
			f := newCensusFixture(t, steps)
			checkCensusFailure(t.Context(), t, f, tc.want, tc.text)
		})
	}
}

func TestReadRejectsUnavailableSessionBeforeSearch(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name string
		edit func(*censusFixture)
	}{
		{name: "not machine", edit: func(f *censusFixture) { f.machine = false }},
		{name: "retired", edit: func(f *censusFixture) { f.current = false }},
		{name: "missing DC", edit: func(f *censusFixture) { f.dc = "" }},
		{name: "missing identity", edit: func(f *censusFixture) { f.identity = "" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newCensusFixture(t, nil)
			tc.edit(f)
			checkCensusFailure(t.Context(), t, f, nil, "session unavailable")
		})
	}
	t.Run("pre-canceled", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		checkCensusFailure(ctx, t, newCensusFixture(t, nil), context.Canceled, "")
	})
}

func checkCensusFailure(ctx context.Context, t *testing.T, f *censusFixture, want error, text string) {
	t.Helper()
	got, err := Read(ctx, nil, f, censusBase, censusProfile(), func(*ldap.Entry) (string, error) {
		t.Fatal("incomplete inventory reached projector")
		return "", nil
	})
	if got != nil || err == nil || (want != nil && !errors.Is(err, want)) || !strings.Contains(err.Error(), text) {
		t.Fatalf("Read = %v, %v; want nil and error %v containing %q", got, err, want, text)
	}
}

func TestReadEnforcesCumulativeByteBound(t *testing.T) {
	t.Parallel()

	// Each fixture row charges the DN, attribute names, and both raw and
	// decoded values, plus fixed overhead for the entry, five attributes,
	// and six values. A one-byte extension charges two bytes in this fixture.
	const fixed = 128 + 5*96 + 12*32 + len("CN=alpha,"+censusBase) +
		len("cnobjectClassobjectGUIDuSNChangedipServicePort") + 2*len("alphatopipService0123456789abcdef1")
	const padding = ((512 << 10) - 2*fixed) / 2
	for _, tc := range []struct {
		name  string
		extra int
	}{
		{name: "exact budget"},
		{name: "over budget", extra: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			alpha := censusEntry("alpha", "0123456789abcdef", "1", strings.Repeat("x", padding/2))
			bravo := censusEntry("bravo", "fedcba9876543210", "2", strings.Repeat("x", padding-padding/2+tc.extra))
			steps := append(censusAdmission(), censusPage("", "first", alpha), censusPage("first", "", bravo))
			if tc.extra == 0 {
				steps = append(steps, censusPage("", "", bravo, alpha))
			}
			f := newCensusFixture(t, steps)
			projectCalls := 0
			got, err := Read(t.Context(), nil, f, censusBase, censusProfile(), func(e *ldap.Entry) (string, error) {
				projectCalls++
				return e.GetEqualFoldAttributeValue("cn"), nil
			})
			if tc.extra == 0 {
				if err != nil || !slices.Equal(got, []string{"alpha", "bravo"}) || projectCalls != 4 {
					t.Fatalf("Read = %v, %v; projection calls = %d, want both rows after four calls", got, err, projectCalls)
				}
				return
			}
			status, ok := errors.AsType[*ldap.Error](err)
			if got != nil || !ok || status.ResultCode != ldap.LDAPResultAdminLimitExceeded || projectCalls != 0 {
				t.Fatalf("Read = %v, %v; projection calls = %d, want no rows and LDAP admin limit", got, err, projectCalls)
			}
		})
	}
}

func TestReadConsecutiveCompleteInventories(t *testing.T) {
	t.Parallel()

	alpha := censusEntry("alpha", "0123456789abcdef", "1", "443")
	bravo := censusEntry("bravo", "fedcba9876543210", "2", "80")
	changedUSN := censusEntry("alpha", "0123456789abcdef", "3", "443")
	changedGUID := censusEntry("alpha", "1123456789abcdef", "1", "443")
	changedValue := censusEntry("alpha", "0123456789abcdef", "1", "8080")
	for _, tc := range []struct {
		name  string
		pages []censusStep
		want  []string
	}{
		{
			name: "page and row order change without changing inventory",
			pages: []censusStep{
				censusPage("", "scan-one", bravo), censusPage("scan-one", "", alpha),
				censusPage("", "", alpha, bravo),
			},
			want: []string{"443", "80"},
		},
		{
			name:  "empty snapshot requires two receipts",
			pages: []censusStep{censusPage("", ""), censusPage("", "")}, want: []string{},
		},
		{
			name:  "USN-only drift prevents early publication",
			pages: []censusStep{censusPage("", "", alpha), censusPage("", "", changedUSN), censusPage("", "", changedUSN)},
			want:  []string{"443"},
		},
		{
			name:  "GUID-only drift prevents early publication",
			pages: []censusStep{censusPage("", "", alpha), censusPage("", "", changedGUID), censusPage("", "", changedGUID)},
			want:  []string{"443"},
		},
		{
			name:  "projected drift prevents early publication",
			pages: []censusStep{censusPage("", "", alpha), censusPage("", "", changedValue), censusPage("", "", changedValue)},
			want:  []string{"8080"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newCensusFixture(t, append(censusAdmission(), tc.pages...))
			got, err := Read(t.Context(), nil, f, censusBase, censusProfile(), projectPort)
			if err != nil || got == nil || !slices.Equal(got, tc.want) {
				t.Fatalf("Read = %v, %v; want non-nil %v", got, err, tc.want)
			}
		})
	}
}

func TestReadUsesBinaryPublishedAttribute(t *testing.T) {
	t.Parallel()

	// Reuse the synthetic schema fixture; exercise only the common reader's
	// binary projection, not a feature-specific AD schema.
	profile := censusProfile()
	profile.PublishedAttribute = "ipServicePort"
	profile.BinaryAttributes = map[string]bool{"ipserviceport": true}
	const payload = "\x00\xff"
	for _, duplicate := range []bool{false, true} {
		name := "static auxiliary class may be absent"
		if duplicate {
			name = "binary and bare spellings cannot coexist"
		}
		t.Run(name, func(t *testing.T) {
			entry := ldap.NewEntry("CN=alpha,"+censusBase, map[string][]string{
				"objectClass": {"device"}, "objectGUID": {"0123456789abcdef"}, "uSNChanged": {"1"},
				"ipServicePort;binary": {payload},
			})
			if duplicate {
				entry.Attributes = append(entry.Attributes, &ldap.EntryAttribute{Name: "ipServicePort", Values: []string{payload}})
			}
			page := censusPage("", "", entry)
			page.filter = "(ipServicePort=*)"
			page.attrs = []string{"cn", "ipServicePort;binary", "objectClass", "objectGUID", "uSNChanged"}
			steps := append(censusAdmission(), page)
			if !duplicate {
				steps = append(steps, page)
			}
			f := newCensusFixture(t, steps)
			got, err := Read(t.Context(), nil, f, censusBase, profile, func(e *ldap.Entry) ([]byte, error) {
				if duplicate {
					t.Fatal("duplicate attribute reached projector")
				}
				return bytes.Clone(e.GetEqualFoldRawAttributeValue("ipServicePort;binary")), nil
			})
			if duplicate {
				if got != nil || !errors.Is(err, ldapattr.ErrInvalidMapping) {
					t.Fatalf("Read = %q, %v; want duplicate attribute refusal", got, err)
				}
				return
			}
			if err != nil || len(got) != 1 || !bytes.Equal(got[0], []byte(payload)) {
				t.Fatalf("Read = %q, %v; want exact binary attribute", got, err)
			}
		})
	}
}

func TestReadRefusesIncompleteInventory(t *testing.T) {
	t.Parallel()

	alpha := censusEntry("alpha", "0123456789abcdef", "1", "443")
	denied := ldap.NewError(ldap.LDAPResultInsufficientAccessRights, errors.New("fixture ACL"))
	projectionError := errors.New("fixture projection refused")
	for _, tc := range []struct {
		name      string
		pages     []censusStep
		change    func(*censusStep)
		want      error
		text      string
		projected int
	}{
		{
			name:   "late page denial keeps typed cause",
			pages:  []censusStep{censusPage("", "one", alpha), censusPage("one", "")},
			change: func(s *censusStep) { s.err = denied }, want: denied,
		},
		{
			name:   "late referral is not followed",
			pages:  []censusStep{censusPage("", "one", alpha), censusPage("one", "")},
			change: func(s *censusStep) { s.reply.Referrals = []string{"ldap://other.invalid"} }, text: "referral",
		},
		{
			name:   "receipt is required even on final page",
			pages:  []censusStep{censusPage("", "one", alpha), censusPage("one", "")},
			change: func(s *censusStep) { s.reply.Controls = nil }, text: "omitted paging receipt",
		},
		{
			name:  "cookie cannot repeat",
			pages: []censusStep{censusPage("", "one", alpha), censusPage("one", "one", alpha)},
			text:  "repeated paging progress",
		},
		{
			name: "duplicate GUID across pages",
			pages: []censusStep{
				censusPage("", "one", alpha),
				censusPage("one", "", censusEntry("bravo", "0123456789abcdef", "2", "80")),
			},
			text: "duplicate directory query source identity", projected: 1,
		},
		{
			name:  "duplicate case folded DN",
			pages: []censusStep{censusPage("", "", alpha, censusEntry("ALPHA", "fedcba9876543210", "2", "80"))},
			text:  "duplicate directory query source identity", projected: 1,
		},
		{
			name:  "invalid source metadata after valid row",
			pages: []censusStep{censusPage("", "", alpha, censusEntry("bravo", "short", "2", "80"))},
			want:  ldapattr.ErrInvalidMapping, projected: 1,
		},
		{
			name:  "projection fails on second scan",
			pages: []censusStep{censusPage("", "", alpha), censusPage("", "", alpha)},
			want:  projectionError, projected: 2,
		},
		{
			name: "nonconsecutive matches cannot certify",
			pages: []censusStep{
				censusPage("", "", alpha), censusPage("", ""), censusPage("", "", alpha), censusPage("", ""),
			},
			want: ErrUnstable, projected: 2,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.change != nil {
				tc.change(&tc.pages[len(tc.pages)-1])
			}
			f := newCensusFixture(t, append(censusAdmission(), tc.pages...))
			projected := 0
			got, err := Read(t.Context(), nil, f, censusBase, censusProfile(), func(e *ldap.Entry) (string, error) {
				projected++
				if errors.Is(tc.want, projectionError) && projected == 2 {
					return "", projectionError
				}
				return projectPort(e)
			})
			if got != nil || err == nil || (tc.want != nil && !errors.Is(err, tc.want)) || !strings.Contains(err.Error(), tc.text) {
				t.Fatalf("Read = %v, %v; want nil and error %v containing %q", got, err, tc.want, tc.text)
			}
			if projected != tc.projected {
				t.Errorf("projected %d rows, want %d", projected, tc.projected)
			}
		})
	}
}

func TestReadCancellationOrSourceChangeAtScanBoundary(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name, text string
		scans      int
		cancel     bool
		change     func(*censusFixture)
	}{
		{name: "cancel matching scan", scans: 2, cancel: true},
		{name: "cancel last unstable scan", scans: 4, cancel: true},
		{
			name: "retire matching scan", scans: 2, change: func(f *censusFixture) { f.current = false },
			text: "source retired during scan",
		},
		{
			name: "change DC on last unstable scan", scans: 4, change: func(f *censusFixture) { f.dc = "dc2.example.test" },
			text: "source retired during scan",
		},
		{
			name: "change identity on matching scan", scans: 2, change: func(f *censusFixture) { f.identity = "generation-2" },
			text: "source retired during scan",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			steps := censusAdmission()
			for i := range tc.scans {
				usn := "1"
				if tc.scans == 4 {
					usn = strconv.Itoa(i + 1)
				}

				steps = append(steps, censusPage("", "", censusEntry("alpha", "0123456789abcdef", usn, "443")))
			}
			f := newCensusFixture(t, steps)
			got, err := Read(ctx, nil, f, censusBase, censusProfile(), func(e *ldap.Entry) (string, error) {
				if f.calls == len(steps) {
					if tc.cancel {
						cancel()
					} else {
						tc.change(f)
					}
				}
				return projectPort(e)
			})
			if got != nil || err == nil || errors.Is(err, ErrUnstable) ||
				(tc.cancel && !errors.Is(err, context.Canceled)) || !strings.Contains(err.Error(), tc.text) {
				t.Fatalf("Read = %v, %v; want cancellation or source retirement (%q)", got, err, tc.text)
			}
		})
	}
}

func TestReadCallerDeadlineDuringContinuation(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		alpha := censusEntry("alpha", "0123456789abcdef", "1", "443")
		steps := append(censusAdmission(), censusPage("", "first", alpha), censusPage("first", "unused", alpha))
		f := newCensusFixture(t, steps)
		f.onSearch = func(searchCtx context.Context) {
			deadline, ok := searchCtx.Deadline()
			want, _ := ctx.Deadline()
			if !ok || !deadline.Equal(want) {
				t.Fatalf("search deadline = %v, %v; want caller deadline %v", deadline, ok, want)
			}
			if f.calls == len(steps) {
				<-searchCtx.Done()
			}
		}
		got, err := Read(ctx, nil, f, censusBase, censusProfile(), func(*ldap.Entry) (string, error) {
			t.Fatal("incomplete inventory reached projector")
			return "", nil
		})
		if got != nil || !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("Read = %v, %v; want nil and deadline exceeded", got, err)
		}
	})
}

func TestReadProjectionMustBeSerializable(t *testing.T) {
	t.Parallel()

	alpha := censusEntry("alpha", "0123456789abcdef", "1", "443")
	f := newCensusFixture(t, append(censusAdmission(), censusPage("", "", alpha)))
	got, err := Read(t.Context(), nil, f, censusBase, censusProfile(), func(*ldap.Entry) (chan int, error) {
		return make(chan int), nil
	})
	if _, ok := errors.AsType[*json.UnsupportedTypeError](err); !ok || got != nil {
		t.Fatalf("Read = %v, %v; want nil and JSON unsupported type error", got, err)
	}
}
