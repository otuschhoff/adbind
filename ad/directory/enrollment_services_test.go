package directory_test

import (
	"bytes"
	"context"
	"errors"
	"reflect"
	"testing"

	"github.com/otuschhoff/adbind/ad/directory"
	adldap "github.com/otuschhoff/adbind/ad/ldap"
	"github.com/otuschhoff/adbind/ad/schema"
	"github.com/otuschhoff/ldap/v3"
)

func enrollmentAttr(name string, values ...[]byte) adldap.Attribute {
	return adldap.Attribute{Name: name, Values: values}
}

func enrollmentTextAttr(name string, values ...string) adldap.Attribute {
	raw := make([][]byte, len(values))
	for i, value := range values {
		raw[i] = []byte(value)
	}
	return adldap.Attribute{Name: name, Values: raw}
}

func fullEnrollmentEntry() adldap.Entry {
	return adldap.Entry{
		DN: "CN=Example Issuing CA,CN=Enrollment Services,CN=Public Key Services,CN=Services,CN=Configuration,DC=example,DC=test",
		Attributes: []adldap.Attribute{
			enrollmentTextAttr("CN", "Example Issuing CA"),
			enrollmentTextAttr("displayName", "Example Enterprise Issuing CA"),
			enrollmentTextAttr("DNSHostName", "pki01.example.test"),
			enrollmentTextAttr("cACertificateDN", "CN=Example Issuing CA, DC=example, DC=test"),
			enrollmentTextAttr("certificateTemplates", "User", "Machine", "WebServer"),
			enrollmentAttr("cACertificate", []byte{0x30, 0x82, 0x01, 0x0a, 0xff, 0x00}),
			enrollmentTextAttr("flags", "10"),
			enrollmentTextAttr("ignoredAttribute", "\xff"),
		},
	}
}

func minimalEnrollmentEntry(cn, host string) adldap.Entry {
	return adldap.Entry{
		DN: "CN=" + cn + ",CN=Enrollment Services,CN=Public Key Services,CN=Services,CN=Configuration,DC=example,DC=test",
		Attributes: []adldap.Attribute{
			enrollmentTextAttr("cn", cn),
			enrollmentTextAttr("dNSHostName", host),
		},
	}
}

func TestDecodeEnrollmentServiceFullAndDefensiveCopies(t *testing.T) {
	t.Parallel()

	entry := fullEnrollmentEntry()
	want := directory.EnrollmentService{
		DN:                   entry.DN,
		Name:                 "Example Issuing CA",
		DisplayName:          "Example Enterprise Issuing CA",
		DNSHostName:          "pki01.example.test",
		CACertificateDN:      "CN=Example Issuing CA, DC=example, DC=test",
		CertificateTemplates: []string{"User", "Machine", "WebServer"},
		CACertificateDER:     []byte{0x30, 0x82, 0x01, 0x0a, 0xff, 0x00},
		Flags:                10,
	}

	got, err := directory.DecodeEnrollmentService(&entry)
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("DecodeEnrollmentService = %+v, %v; want %+v", got, err, want)
	}
	other, err := directory.DecodeEnrollmentService(&entry)
	if err != nil {
		t.Fatal(err)
	}

	// Mutating source entry bytes must not affect decoded results.
	for _, attr := range entry.Attributes {
		for _, value := range attr.Values {
			clear(value)
		}
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("decoded service aliases input entry: %+v", got)
	}

	// Mutating one decoded result must not affect another.
	got.CertificateTemplates[0] = "Mutated"
	got.CACertificateDER[0] = 0x00
	if !reflect.DeepEqual(other, want) {
		t.Fatalf("decoded service aliases another result: %+v", other)
	}
}

func TestDecodeEnrollmentServiceMinimalAndNegativeFlags(t *testing.T) {
	t.Parallel()

	entry := minimalEnrollmentEntry("Corp-CA", "ca01.example.test")
	got, err := directory.DecodeEnrollmentService(&entry)
	if err != nil {
		t.Fatalf("DecodeEnrollmentService minimal: %v", err)
	}
	want := directory.EnrollmentService{
		DN:          entry.DN,
		Name:        "Corp-CA",
		DNSHostName: "ca01.example.test",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("DecodeEnrollmentService minimal = %+v; want %+v", got, want)
	}

	entry.Attributes = append(entry.Attributes, enrollmentTextAttr("flags", "-1"))
	got, err = directory.DecodeEnrollmentService(&entry)
	if err != nil || got.Flags != -1 {
		t.Fatalf("DecodeEnrollmentService negative flags = %+v, %v; want Flags=-1", got, err)
	}
}

func TestDecodeEnrollmentServiceRejectsInvalidEntries(t *testing.T) {
	t.Parallel()

	validDN := "CN=CA,CN=Enrollment Services,CN=Public Key Services,CN=Services,CN=Configuration,DC=example,DC=test"
	withExtra := func(extra ...adldap.Attribute) adldap.Entry {
		entry := minimalEnrollmentEntry("CA", "pki01.example.test")
		entry.Attributes = append(entry.Attributes, extra...)
		return entry
	}

	for _, tt := range []struct {
		name string
		row  adldap.Entry
		want error
	}{
		{name: "empty dn", row: adldap.Entry{DN: "", Attributes: nil}, want: directory.ErrMalformed},
		{name: "invalid dn", row: adldap.Entry{DN: "not a dn", Attributes: nil}, want: directory.ErrMalformed},
		{
			name: "missing cn",
			row:  adldap.Entry{DN: validDN, Attributes: []adldap.Attribute{enrollmentTextAttr("dNSHostName", "pki01.example.test")}},
			want: directory.ErrMissingAttribute,
		},
		{
			name: "empty cn",
			row:  adldap.Entry{DN: validDN, Attributes: []adldap.Attribute{enrollmentTextAttr("cn", ""), enrollmentTextAttr("dNSHostName", "pki01.example.test")}},
			want: directory.ErrMissingAttribute,
		},
		{
			name: "missing dNSHostName",
			row:  adldap.Entry{DN: validDN, Attributes: []adldap.Attribute{enrollmentTextAttr("cn", "CA")}},
			want: directory.ErrMissingAttribute,
		},
		{
			name: "empty dNSHostName",
			row:  adldap.Entry{DN: validDN, Attributes: []adldap.Attribute{enrollmentTextAttr("cn", "CA"), enrollmentTextAttr("dNSHostName", "")}},
			want: directory.ErrMissingAttribute,
		},
		{
			name: "multi-valued cn",
			row:  adldap.Entry{DN: validDN, Attributes: []adldap.Attribute{enrollmentTextAttr("cn", "CA1", "CA2"), enrollmentTextAttr("dNSHostName", "pki01.example.test")}},
			want: directory.ErrAmbiguousAttribute,
		},
		{
			name: "duplicate dNSHostName block",
			row:  withExtra(enrollmentTextAttr("DNSHOSTNAME", "pki02.example.test")),
			want: directory.ErrAmbiguousAttribute,
		},
		{
			name: "multi-valued displayName",
			row:  withExtra(enrollmentTextAttr("displayName", "One", "Two")),
			want: directory.ErrAmbiguousAttribute,
		},
		{
			name: "multi-valued cACertificate",
			row:  withExtra(enrollmentAttr("cACertificate", []byte{0x30}, []byte{0x31})),
			want: directory.ErrAmbiguousAttribute,
		},
		{
			name: "multi-valued flags",
			row:  withExtra(enrollmentTextAttr("flags", "1", "2")),
			want: directory.ErrAmbiguousAttribute,
		},
		{
			name: "malformed flags non-numeric",
			row:  withExtra(enrollmentTextAttr("flags", "abc")),
			want: directory.ErrMalformed,
		},
		{
			name: "malformed flags overflow",
			row:  withExtra(enrollmentTextAttr("flags", "9999999999999")),
			want: directory.ErrMalformed,
		},
		{
			name: "whitespace in dNSHostName",
			row:  adldap.Entry{DN: validDN, Attributes: []adldap.Attribute{enrollmentTextAttr("cn", "CA"), enrollmentTextAttr("dNSHostName", "pki 01.example.test")}},
			want: directory.ErrMalformed,
		},
		{
			name: "control char in cn",
			row:  adldap.Entry{DN: validDN, Attributes: []adldap.Attribute{enrollmentTextAttr("cn", "CA\x00"), enrollmentTextAttr("dNSHostName", "pki01.example.test")}},
			want: directory.ErrMalformed,
		},
		{
			name: "invalid utf8 in displayName",
			row:  withExtra(enrollmentTextAttr("displayName", "\xff")),
			want: directory.ErrMalformed,
		},
		{
			name: "empty template name",
			row:  withExtra(enrollmentTextAttr("certificateTemplates", "User", "")),
			want: directory.ErrMalformed,
		},
		{
			name: "empty certificateTemplates block",
			row:  withExtra(enrollmentTextAttr("certificateTemplates")),
			want: directory.ErrMissingAttribute,
		},
		{
			name: "empty cACertificate value",
			row:  withExtra(enrollmentAttr("cACertificate", []byte{})),
			want: directory.ErrMissingAttribute,
		},
		{
			name: "ranged certificateTemplates",
			row:  withExtra(enrollmentTextAttr("certificateTemplates;range=0-1", "User", "Machine")),
			want: directory.ErrIncompleteAttribute,
		},
		{
			name: "optioned cACertificate",
			row:  withExtra(enrollmentAttr("cACertificate;binary", []byte{0x30, 0x00})),
			want: directory.ErrIncompleteAttribute,
		},
		{
			name: "optioned cn",
			row:  adldap.Entry{DN: validDN, Attributes: []adldap.Attribute{enrollmentTextAttr("cn;lang-en", "CA"), enrollmentTextAttr("dNSHostName", "pki01.example.test")}},
			want: directory.ErrIncompleteAttribute,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := directory.DecodeEnrollmentService(&tt.row)
			var zero directory.EnrollmentService
			if !errors.Is(err, tt.want) || !reflect.DeepEqual(got, zero) {
				t.Fatalf("DecodeEnrollmentService = %+v, %v; want zero and %v", got, err, tt.want)
			}
		})
	}

	if _, err := directory.DecodeEnrollmentService(nil); !errors.Is(err, directory.ErrMalformed) {
		t.Fatalf("nil entry err = %v; want ErrMalformed", err)
	}
}

func TestEnrollmentServicesBaseDN(t *testing.T) {
	t.Parallel()

	got, err := directory.EnrollmentServicesBaseDN("CN=Configuration,DC=example,DC=test")
	want := "CN=Enrollment Services,CN=Public Key Services,CN=Services,CN=Configuration,DC=example,DC=test"
	if err != nil || got != want {
		t.Fatalf("EnrollmentServicesBaseDN = %q, %v; want %q", got, err, want)
	}

	for _, bad := range []string{"", " ", "not a dn", "CN=Configuration\x00,DC=example,DC=test"} {
		if _, err := directory.EnrollmentServicesBaseDN(bad); !errors.Is(err, directory.ErrMalformed) {
			t.Fatalf("EnrollmentServicesBaseDN(%q) err = %v; want ErrMalformed", bad, err)
		}
	}
}

func TestListEnrollmentServicesExplicitConfigNC(t *testing.T) {
	t.Parallel()

	const configNC = "CN=Configuration,DC=example,DC=test"
	wantBase := "CN=Enrollment Services,CN=Public Key Services,CN=Services," + configNC
	wantAttrs := []string{
		schema.AttrCN,
		schema.AttrDisplayName,
		schema.AttrDNSHostName,
		schema.AttrCACertificateDN,
		schema.AttrCertificateTemplates,
		schema.AttrCACertificate,
		schema.AttrFlags,
	}

	var calls int
	searcher := rootSearcher(func(_ context.Context, req *ldap.SearchRequest) ([]adldap.Entry, error) {
		calls++
		if req.BaseDN != wantBase {
			t.Fatalf("BaseDN = %q, want %q", req.BaseDN, wantBase)
		}
		if req.Scope != ldap.ScopeSingleLevel {
			t.Fatalf("Scope = %d, want ScopeSingleLevel", req.Scope)
		}
		if req.Filter != "(objectClass=pKIEnrollmentService)" {
			t.Fatalf("Filter = %q, want (objectClass=pKIEnrollmentService)", req.Filter)
		}
		if !reflect.DeepEqual(req.Attributes, wantAttrs) {
			t.Fatalf("Attributes = %v, want %v", req.Attributes, wantAttrs)
		}
		// Return out of order to verify deterministic sorting.
		return []adldap.Entry{
			minimalEnrollmentEntry("Zeta-CA", "pki02.example.test"),
			minimalEnrollmentEntry("Alpha-CA", "pki02.example.test"),
			minimalEnrollmentEntry("alpha-ca", "pki01.example.test"),
		}, nil
	})

	got, err := directory.ListEnrollmentServices(t.Context(), searcher, configNC)
	if err != nil {
		t.Fatalf("ListEnrollmentServices: %v", err)
	}
	if calls != 1 {
		t.Fatalf("search calls = %d, want 1", calls)
	}
	if len(got) != 3 {
		t.Fatalf("len(got) = %d, want 3", len(got))
	}
	// Deterministic order: Name case-insensitive, then exact Name ("Alpha-CA" < "alpha-ca"), then DNSHostName.
	if got[0].Name != "Alpha-CA" || got[1].Name != "alpha-ca" || got[2].Name != "Zeta-CA" {
		t.Fatalf("unexpected sort order: %+v", got)
	}
}

func TestListEnrollmentServicesRootDSEAutoDiscovery(t *testing.T) {
	t.Parallel()

	const configNC = "CN=Configuration,DC=example,DC=test"
	var calls int
	searcher := rootSearcher(func(_ context.Context, req *ldap.SearchRequest) ([]adldap.Entry, error) {
		calls++
		if calls == 1 {
			if req.BaseDN != "" || req.Scope != ldap.ScopeBaseObject {
				t.Fatalf("first call expected RootDSE search, got base=%q scope=%d", req.BaseDN, req.Scope)
			}
			return []adldap.Entry{
				rootEntry(rootAttribute(schema.RootDSEConfigurationNamingContext, configNC)),
			}, nil
		}
		wantBase := "CN=Enrollment Services,CN=Public Key Services,CN=Services," + configNC
		if req.BaseDN != wantBase {
			t.Fatalf("second call BaseDN = %q, want %q", req.BaseDN, wantBase)
		}
		return []adldap.Entry{fullEnrollmentEntry()}, nil
	})

	got, err := directory.ListEnrollmentServices(t.Context(), searcher, "")
	if err != nil {
		t.Fatalf("ListEnrollmentServices auto-discovery: %v", err)
	}
	if calls != 2 || len(got) != 1 || got[0].Name != "Example Issuing CA" {
		t.Fatalf("calls=%d got=%+v", calls, got)
	}
}

func TestListEnrollmentServicesErrorsAndEdgeCases(t *testing.T) {
	t.Parallel()

	t.Run("missing configurationNamingContext in RootDSE", func(t *testing.T) {
		t.Parallel()
		searcher := rootSearcher(func(_ context.Context, _ *ldap.SearchRequest) ([]adldap.Entry, error) {
			return []adldap.Entry{rootEntry()}, nil
		})
		if _, err := directory.ListEnrollmentServices(t.Context(), searcher, ""); !errors.Is(err, directory.ErrMissingAttribute) {
			t.Fatalf("err = %v; want ErrMissingAttribute", err)
		}
	})

	t.Run("missing Enrollment Services container returns empty", func(t *testing.T) {
		t.Parallel()
		searcher := rootSearcher(func(_ context.Context, _ *ldap.SearchRequest) ([]adldap.Entry, error) {
			return nil, ldap.NewError(ldap.LDAPResultNoSuchObject, errors.New("no such object"))
		})
		got, err := directory.ListEnrollmentServices(t.Context(), searcher, "CN=Configuration,DC=example,DC=test")
		if err != nil || len(got) != 0 {
			t.Fatalf("got = %+v, %v; want empty, nil", got, err)
		}
	})

	t.Run("search error propagated", func(t *testing.T) {
		t.Parallel()
		ldapErr := ldap.NewError(ldap.LDAPResultInsufficientAccessRights, errors.New("denied"))
		searcher := rootSearcher(func(_ context.Context, _ *ldap.SearchRequest) ([]adldap.Entry, error) {
			return nil, ldapErr
		})
		_, err := directory.ListEnrollmentServices(t.Context(), searcher, "CN=Configuration,DC=example,DC=test")
		if !adldap.IsResultCode(err, adldap.ResultInsufficientAccessRights) {
			t.Fatalf("err = %v; want ResultInsufficientAccessRights", err)
		}
	})

	t.Run("cancelled before search", func(t *testing.T) {
		t.Parallel()
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		called := false
		searcher := rootSearcher(func(_ context.Context, _ *ldap.SearchRequest) ([]adldap.Entry, error) {
			called = true
			return nil, nil
		})
		_, err := directory.ListEnrollmentServices(ctx, searcher, "CN=Configuration,DC=example,DC=test")
		if !errors.Is(err, context.Canceled) || called {
			t.Fatalf("err = %v, called = %v; want context.Canceled, false", err, called)
		}
	})

	t.Run("cancelled during search overrides NoSuchObject", func(t *testing.T) {
		t.Parallel()
		ctx, cancel := context.WithCancel(t.Context())
		searcher := rootSearcher(func(_ context.Context, _ *ldap.SearchRequest) ([]adldap.Entry, error) {
			cancel()
			return nil, ldap.NewError(ldap.LDAPResultNoSuchObject, errors.New("no such object"))
		})
		_, err := directory.ListEnrollmentServices(ctx, searcher, "CN=Configuration,DC=example,DC=test")
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("err = %v; want context.Canceled", err)
		}
	})

	t.Run("nil context or searcher", func(t *testing.T) {
		t.Parallel()
		searcher := rootSearcher(func(_ context.Context, _ *ldap.SearchRequest) ([]adldap.Entry, error) {
			return nil, nil
		})
		if _, err := directory.ListEnrollmentServices(t.Context(), nil, "CN=Configuration,DC=example,DC=test"); !errors.Is(err, directory.ErrMalformed) {
			t.Fatalf("nil searcher err = %v; want ErrMalformed", err)
		}
		var nilCtx context.Context
		if _, err := directory.ListEnrollmentServices(nilCtx, searcher, "CN=Configuration,DC=example,DC=test"); !errors.Is(err, directory.ErrMalformed) {
			t.Fatalf("nil ctx err = %v; want ErrMalformed", err)
		}
	})
}

func TestFindAndFilterEnrollmentServicesByHost(t *testing.T) {
	t.Parallel()

	const configNC = "CN=Configuration,DC=example,DC=test"
	entries := []adldap.Entry{
		minimalEnrollmentEntry("CA-1", "pki01.example.test"),
		minimalEnrollmentEntry("CA-2", "PKI02.EXAMPLE.TEST."),
		minimalEnrollmentEntry("CA-10", "pki010.example.test"),
		minimalEnrollmentEntry("CA-Short", "pki01"),
	}
	searcher := rootSearcher(func(_ context.Context, _ *ldap.SearchRequest) ([]adldap.Entry, error) {
		return entries, nil
	})

	for _, tt := range []struct {
		name      string
		host      string
		wantNames []string
	}{
		{name: "exact fqdn case-insensitive", host: "PKI01.Example.Test", wantNames: []string{"CA-1"}},
		{name: "fqdn with trailing dot", host: "pki01.example.test.", wantNames: []string{"CA-1"}},
		{name: "service with trailing dot", host: "pki02.example.test", wantNames: []string{"CA-2"}},
		{name: "shortname matches first label and bare host", host: "pki01", wantNames: []string{"CA-1", "CA-Short"}},
		{name: "shortname with trailing dot", host: "PKI02.", wantNames: []string{"CA-2"}},
		{name: "different domain fqdn does not match", host: "pki01.other.test", wantNames: nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := directory.FindEnrollmentServicesByHost(t.Context(), searcher, configNC, tt.host)
			if err != nil {
				t.Fatalf("FindEnrollmentServicesByHost(%q): %v", tt.host, err)
			}
			var names []string
			for _, svc := range got {
				names = append(names, svc.Name)
			}
			if !reflect.DeepEqual(names, tt.wantNames) {
				t.Fatalf("FindEnrollmentServicesByHost(%q) names = %v; want %v", tt.host, names, tt.wantNames)
			}
		})
	}

	t.Run("invalid host rejected before search", func(t *testing.T) {
		t.Parallel()
		called := false
		guard := rootSearcher(func(_ context.Context, _ *ldap.SearchRequest) ([]adldap.Entry, error) {
			called = true
			return nil, nil
		})
		for _, bad := range []string{"", ".", "pki 01.example.test", "pki01\x00.example.test"} {
			if _, err := directory.FindEnrollmentServicesByHost(t.Context(), guard, configNC, bad); !errors.Is(err, directory.ErrMalformed) {
				t.Fatalf("FindEnrollmentServicesByHost(%q) err = %v; want ErrMalformed", bad, err)
			}
		}
		if called {
			t.Fatal("searcher should not be called for invalid host")
		}
	})

	t.Run("FilterEnrollmentServicesByHost returns defensive copies", func(t *testing.T) {
		t.Parallel()
		src := []directory.EnrollmentService{{
			Name:                 "CA-1",
			DNSHostName:          "pki01.example.test",
			CertificateTemplates: []string{"User"},
			CACertificateDER:     []byte{0x30, 0x82},
		}}
		filtered := directory.FilterEnrollmentServicesByHost(src, "pki01")
		if len(filtered) != 1 {
			t.Fatalf("len(filtered) = %d, want 1", len(filtered))
		}
		filtered[0].CertificateTemplates[0] = "Mutated"
		filtered[0].CACertificateDER[0] = 0x00
		if src[0].CertificateTemplates[0] != "User" || !bytes.Equal(src[0].CACertificateDER, []byte{0x30, 0x82}) {
			t.Fatalf("FilterEnrollmentServicesByHost aliased source slices: %+v", src[0])
		}
	})
}
