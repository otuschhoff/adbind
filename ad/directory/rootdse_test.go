package directory_test

import (
	"context"
	"errors"
	"reflect"
	"testing"

	"github.com/otuschhoff/adbind/ad/directory"
	adldap "github.com/otuschhoff/adbind/ad/ldap"
	"github.com/otuschhoff/ldap/v3"
)

func rootAttribute(name string, values ...string) adldap.Attribute {
	attr := adldap.Attribute{Name: name, Values: make([][]byte, len(values))}
	for i, value := range values {
		attr.Values[i] = []byte(value)
	}
	return attr
}

func rootEntry(extra ...adldap.Attribute) adldap.Entry {
	return adldap.Entry{DN: "", Attributes: append([]adldap.Attribute{
		rootAttribute("DEFAULTnamingContext", "DC=example,DC=test"),
	}, extra...)}
}

func TestDecodeRootDSEOwnsMetadata(t *testing.T) {
	t.Parallel()

	entry := rootEntry(
		rootAttribute("configurationNamingContext", "CN=Configuration,DC=example,DC=test"),
		rootAttribute("rootDomainNamingContext", "DC=forest,DC=test"),
		rootAttribute("schemaNamingContext", "CN=Schema,CN=Configuration,DC=example,DC=test"),
		rootAttribute("dnsHostName", "DC.Example.Test."),
		rootAttribute("serverName", "CN=DC01,CN=Servers,CN=Default-First-Site-Name,CN=Sites,CN=Configuration,DC=example,DC=test"),
		rootAttribute("domainFunctionality", "7"),
		rootAttribute("forestFunctionality", "7"),
		rootAttribute("domainControllerFunctionality", "7"),
		rootAttribute("isGlobalCatalogReady", "TRUE"),
		rootAttribute("supportedControl", "1.2.840.113556.1.4.319", "1.2.3.0"),
		rootAttribute("ignored", "\xff"),
	)
	want := directory.RootDSEMetadata{
		DefaultNamingContext:          "DC=example,DC=test",
		ConfigurationNamingContext:    "CN=Configuration,DC=example,DC=test",
		RootDomainNamingContext:       "DC=forest,DC=test",
		SchemaNamingContext:           "CN=Schema,CN=Configuration,DC=example,DC=test",
		DNSHostName:                   "DC.Example.Test.",
		ServerName:                    "CN=DC01,CN=Servers,CN=Default-First-Site-Name,CN=Sites,CN=Configuration,DC=example,DC=test",
		Site:                          "Default-First-Site-Name",
		DomainFunctionality:           "7",
		ForestFunctionality:           "7",
		DomainControllerFunctionality: "7",
		IsGlobalCatalogReady:          true,
		SupportedControls:             []string{"1.2.840.113556.1.4.319", "1.2.3.0"},
	}
	got, err := directory.DecodeRootDSE(&entry)
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("DecodeRootDSE = %+v, %v; want %+v", got, err, want)
	}
	other, err := directory.DecodeRootDSE(&entry)
	if err != nil {
		t.Fatal(err)
	}
	for _, attr := range entry.Attributes {
		for _, value := range attr.Values {
			clear(value)
		}
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("metadata aliases input: %+v", got)
	}
	got.SupportedControls[0] = "9.9"
	if !reflect.DeepEqual(other, want) {
		t.Fatalf("metadata aliases input or another result: %+v", other)
	}
}

func TestDecodeRootDSERejectsInvalidMetadata(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		name string
		row  adldap.Entry
		want error
	}{
		{name: "not root", row: adldap.Entry{DN: "DC=example", Attributes: nil}, want: directory.ErrMalformed},
		{name: "missing default", row: adldap.Entry{DN: "", Attributes: nil}, want: directory.ErrMissingAttribute},
		{
			name: "empty default",
			row:  adldap.Entry{DN: "", Attributes: []adldap.Attribute{rootAttribute("defaultNamingContext", "")}},
			want: directory.ErrMissingAttribute,
		},
		{name: "empty optional", row: rootEntry(rootAttribute("dnsHostName")), want: directory.ErrMissingAttribute},
		{name: "empty control set", row: rootEntry(rootAttribute("supportedControl")), want: directory.ErrMissingAttribute},
		{
			name: "duplicate scalar blocks", row: rootEntry(rootAttribute("defaultNamingContext", "DC=example")),
			want: directory.ErrAmbiguousAttribute,
		},
		{
			name: "multiple scalar values", row: rootEntry(rootAttribute("dnsHostName", "dc.test", "dc.test")),
			want: directory.ErrAmbiguousAttribute,
		},
		{
			name: "duplicate control blocks",
			row:  rootEntry(rootAttribute("supportedControl", "1.2"), rootAttribute("SupportedControl", "1.3")),
			want: directory.ErrAmbiguousAttribute,
		},
		{
			name: "duplicate control value", row: rootEntry(rootAttribute("supportedControl", "1.2", "1.2")),
			want: directory.ErrAmbiguousAttribute,
		},
		{
			name: "optioned scalar", row: rootEntry(rootAttribute("dnshostname;binary", "dc.test")),
			want: directory.ErrIncompleteAttribute,
		},
		{
			name: "ranged control", row: rootEntry(rootAttribute("supportedControl;range=0-1", "1.2", "1.3")),
			want: directory.ErrIncompleteAttribute,
		},
		{
			name: "invalid dn", row: rootEntry(rootAttribute("configurationNamingContext", "not a dn")),
			want: directory.ErrMalformed,
		},
		{
			name: "root dn as context", row: rootEntry(rootAttribute("rootDomainNamingContext", " ")),
			want: directory.ErrMalformed,
		},
		{name: "invalid utf8", row: rootEntry(rootAttribute("dnsHostName", "\xff")), want: directory.ErrMalformed},
		{name: "space in host", row: rootEntry(rootAttribute("dnsHostName", "dc test")), want: directory.ErrMalformed},
		{name: "control in host", row: rootEntry(rootAttribute("dnsHostName", "dc\x00.test")), want: directory.ErrMalformed},
		{name: "invalid oid", row: rootEntry(rootAttribute("supportedControl", "1.01")), want: directory.ErrMalformed},
		{name: "empty oid arc", row: rootEntry(rootAttribute("supportedControl", "1..2")), want: directory.ErrMalformed},
		{name: "non-numeric oid arc", row: rootEntry(rootAttribute("supportedControl", "1.a")), want: directory.ErrMalformed},
		{name: "single oid arc", row: rootEntry(rootAttribute("supportedControl", "1")), want: directory.ErrMalformed},
		{name: "invalid gc bool", row: rootEntry(rootAttribute("isGlobalCatalogReady", "yes")), want: directory.ErrMalformed},
		{name: "invalid schema dn", row: rootEntry(rootAttribute("schemaNamingContext", "not a dn")), want: directory.ErrMalformed},
		{name: "invalid server dn", row: rootEntry(rootAttribute("serverName", "not a dn")), want: directory.ErrMalformed},
		{name: "non-numeric domainFunctionality", row: rootEntry(rootAttribute("domainFunctionality", "not-a-number")), want: directory.ErrMalformed},
		{name: "negative forestFunctionality", row: rootEntry(rootAttribute("forestFunctionality", "-1")), want: directory.ErrMalformed},
		{name: "non-numeric dcFunctionality", row: rootEntry(rootAttribute("domainControllerFunctionality", "7a")), want: directory.ErrMalformed},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got, err := directory.DecodeRootDSE(&tt.row)
			var zero directory.RootDSEMetadata
			if !errors.Is(err, tt.want) || !reflect.DeepEqual(got, zero) {
				t.Fatalf("DecodeRootDSE = %+v, %v; want zero result and %v", got, err, tt.want)
			}
		})
	}
	if _, err := directory.DecodeRootDSE(nil); !errors.Is(err, directory.ErrMalformed) {
		t.Fatalf("nil entry: %v", err)
	}
}

type rootSearcher func(context.Context, *ldap.SearchRequest) ([]adldap.Entry, error)

func (f rootSearcher) Search(ctx context.Context, req *ldap.SearchRequest) ([]adldap.Entry, error) {
	return f(ctx, req)
}

func TestReadRootDSESearchBoundary(t *testing.T) {
	t.Parallel()

	const cancelDuringSearch = "during"
	ldapErr := ldap.NewError(ldap.LDAPResultInsufficientAccessRights, errors.New("fixture denial"))
	valid := rootEntry()
	for _, tt := range []struct {
		name      string
		rows      []adldap.Entry
		searchErr error
		cancelAt  string
		wantErr   error
		wantCalls int
	}{
		{name: "one search", rows: []adldap.Entry{valid}, searchErr: nil, cancelAt: "", wantErr: nil, wantCalls: 1},
		{name: "no entry", rows: nil, searchErr: nil, cancelAt: "", wantErr: directory.ErrMalformed, wantCalls: 1},
		{
			name: "two entries", rows: []adldap.Entry{valid, valid}, searchErr: nil, cancelAt: "",
			wantErr: directory.ErrMalformed, wantCalls: 1,
		},
		{
			name: "denial with entry", rows: []adldap.Entry{valid}, searchErr: ldapErr, cancelAt: "",
			wantErr: ldapErr, wantCalls: 1,
		},
		{name: "pre-canceled", rows: nil, searchErr: nil, cancelAt: "before", wantErr: context.Canceled, wantCalls: 0},
		{
			name: "canceled with successful reply", rows: []adldap.Entry{valid}, searchErr: nil, cancelAt: cancelDuringSearch,
			wantErr: context.Canceled, wantCalls: 1,
		},
		{
			name: "preserve search deadline", rows: nil, searchErr: context.DeadlineExceeded, cancelAt: "",
			wantErr: context.DeadlineExceeded, wantCalls: 1,
		},
		{
			name: "search error wins over cancellation", rows: []adldap.Entry{valid}, searchErr: ldapErr,
			cancelAt: cancelDuringSearch, wantErr: ldapErr, wantCalls: 1,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if tt.cancelAt == "before" {
				cancel()
			}
			calls := 0
			search := rootSearcher(func(callCtx context.Context, req *ldap.SearchRequest) ([]adldap.Entry, error) {
				calls++
				checkRootDSERequest(ctx, callCtx, t, req)
				if tt.cancelAt == cancelDuringSearch {
					cancel()
				}
				return tt.rows, tt.searchErr
			})
			got, err := directory.ReadRootDSE(ctx, search)
			var want directory.RootDSEMetadata
			if tt.wantErr == nil {
				want.DefaultNamingContext = "DC=example,DC=test"
			}
			if calls != tt.wantCalls || !errors.Is(err, tt.wantErr) || !reflect.DeepEqual(got, want) {
				t.Fatalf("ReadRootDSE = %+v, %v after %d calls; want %+v, %v after %d",
					got, err, calls, want, tt.wantErr, tt.wantCalls)
			}
			if errors.Is(tt.searchErr, ldapErr) {
				checkRootDSELDAPError(t, err)
			}
		})
	}
	if _, err := directory.ReadRootDSE(t.Context(), nil); !errors.Is(err, directory.ErrMalformed) {
		t.Fatalf("nil searcher: %v", err)
	}
}

func checkRootDSERequest(ctx, callCtx context.Context, t *testing.T, req *ldap.SearchRequest) {
	t.Helper()
	want := ldap.NewSearchRequest(
		"", ldap.ScopeBaseObject, ldap.NeverDerefAliases, 2, 0, false, "(objectClass=*)",
		[]string{
			"defaultNamingContext", "configurationNamingContext", "rootDomainNamingContext",
			"schemaNamingContext", "dnsHostName", "serverName",
			"domainFunctionality", "forestFunctionality", "domainControllerFunctionality",
			"isGlobalCatalogReady", "supportedControl",
		}, nil,
	)
	if callCtx != ctx || !reflect.DeepEqual(req, want) {
		t.Fatalf("search changed context or request: %+v", req)
	}
}

func TestSiteFromServerDN(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		dn   string
		want string
	}{
		{dn: "CN=DC01,CN=Servers,CN=Default-First-Site-Name,CN=Sites,CN=Configuration,DC=example,DC=test", want: "Default-First-Site-Name"},
		{dn: `CN=NTDS Settings,CN=DC01,CN=Servers,CN=HQ\, West,CN=Sites,CN=Configuration,DC=example,DC=test`, want: "HQ, West"},
		{dn: "CN=DC01,OU=Domain Controllers,DC=example,DC=test", want: ""},
		{dn: "not-a-dn", want: ""},
		{dn: "", want: ""},
	} {
		if got := directory.SiteFromServerDN(tc.dn); got != tc.want {
			t.Errorf("SiteFromServerDN(%q) = %q, want %q", tc.dn, got, tc.want)
		}
	}
}

func checkRootDSELDAPError(t *testing.T, err error) {
	t.Helper()
	typed, ok := errors.AsType[*ldap.Error](err)
	if !ok || typed.ResultCode != ldap.LDAPResultInsufficientAccessRights {
		t.Fatalf("LDAP result code lost: %v", err)
	}
}
