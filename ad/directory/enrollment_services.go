package directory

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/go-ldap/ldap/v3"

	adldap "github.com/otuschhoff/adbind/ad/ldap"
	"github.com/otuschhoff/adbind/ad/schema"
)

const (
	enrollmentServicesRDNPrefix = "CN=Enrollment Services,CN=Public Key Services,CN=Services,"
	maxEnrollmentDNBytes        = 2048
	maxEnrollmentHostBytes      = 255
)

// EnrollmentService is a caller-owned projection of an ADCS
// pKIEnrollmentService object from Active Directory's Configuration naming
// context. Name is the CA common name (cn) used as pwszAuthority in MS-WCCE
// and MS-ICPR. Optional fields are zero/nil when absent. Slice fields are
// caller-owned defensive copies.
type EnrollmentService struct {
	DN                   string
	Name                 string   // cn (the CA name used as pwszAuthority in MS-WCCE/MS-ICPR)
	DisplayName          string   // displayName (optional)
	DNSHostName          string   // dNSHostName (CA server FQDN)
	CACertificateDN      string   // cACertificateDN (optional)
	CertificateTemplates []string // certificateTemplates (names of published templates)
	CACertificateDER     []byte   // cACertificate (optional raw DER bytes)
	Flags                int32    // flags (optional, e.g. pKIEnrollmentService flags)
}

// EnrollmentServicesBaseDN validates configNamingContext as a non-root LDAP DN
// and returns the ADCS Enrollment Services container DN:
// CN=Enrollment Services,CN=Public Key Services,CN=Services,<configNamingContext>.
func EnrollmentServicesBaseDN(configNamingContext string) (string, error) {
	if err := validateEnrollmentDN(configNamingContext); err != nil {
		return "", fmt.Errorf("enrollment services configuration naming context: %w", err)
	}
	return enrollmentServicesRDNPrefix + configNamingContext, nil
}

// DecodeEnrollmentService validates and projects one complete
// pKIEnrollmentService entry without I/O. It requires a non-root DN, a
// single-valued nonempty cn (UTF-8 without control characters), and a
// single-valued nonempty dNSHostName (UTF-8 without whitespace or control
// characters). Optional attributes (displayName, cACertificateDN,
// certificateTemplates, cACertificate, flags) may be omitted; if present they
// must be complete and well-formed. Unknown attributes are ignored. Returned
// slices are defensive copies. Errors match [ErrMissingAttribute],
// [ErrAmbiguousAttribute], [ErrIncompleteAttribute], or [ErrMalformed]; no
// partial result is returned.
func DecodeEnrollmentService(entry *adldap.Entry) (EnrollmentService, error) {
	if entry == nil {
		return EnrollmentService{}, fmt.Errorf("enrollment service decode: %w: entry required", ErrMalformed)
	}
	if err := validateEnrollmentDN(entry.DN); err != nil {
		return EnrollmentService{}, fmt.Errorf("enrollment service dn: %w", err)
	}

	name, err := enrollmentStringScalar(entry, schema.AttrCN, true, false)
	if err != nil {
		return EnrollmentService{}, fmt.Errorf("enrollment service %s: %w", schema.AttrCN, err)
	}
	dnsHostName, err := enrollmentStringScalar(entry, schema.AttrDNSHostName, true, true)
	if err != nil {
		return EnrollmentService{}, fmt.Errorf("enrollment service %s: %w", schema.AttrDNSHostName, err)
	}
	displayName, err := enrollmentStringScalar(entry, schema.AttrDisplayName, false, false)
	if err != nil {
		return EnrollmentService{}, fmt.Errorf("enrollment service %s: %w", schema.AttrDisplayName, err)
	}
	caCertDN, err := enrollmentStringScalar(entry, schema.AttrCACertificateDN, false, false)
	if err != nil {
		return EnrollmentService{}, fmt.Errorf("enrollment service %s: %w", schema.AttrCACertificateDN, err)
	}
	templates, err := enrollmentStringList(entry, schema.AttrCertificateTemplates)
	if err != nil {
		return EnrollmentService{}, fmt.Errorf("enrollment service %s: %w", schema.AttrCertificateTemplates, err)
	}
	caCertDER, err := enrollmentBinaryScalar(entry, schema.AttrCACertificate)
	if err != nil {
		return EnrollmentService{}, fmt.Errorf("enrollment service %s: %w", schema.AttrCACertificate, err)
	}
	flags, err := enrollmentInt32Scalar(entry, schema.AttrFlags)
	if err != nil {
		return EnrollmentService{}, fmt.Errorf("enrollment service %s: %w", schema.AttrFlags, err)
	}

	return EnrollmentService{
		DN:                   entry.DN,
		Name:                 name,
		DisplayName:          displayName,
		DNSHostName:          dnsHostName,
		CACertificateDN:      caCertDN,
		CertificateTemplates: templates,
		CACertificateDER:     caCertDER,
		Flags:                flags,
	}, nil
}

// ListEnrollmentServices queries Active Directory's Enrollment Services
// container for pKIEnrollmentService objects and returns them sorted
// deterministically by Name, then DNSHostName, then DN.
//
// If configNamingContext is empty, ListEnrollmentServices reads RootDSE via
// [ReadRootDSE] to obtain configurationNamingContext (returning
// [ErrMissingAttribute] if absent). If the Enrollment Services container does
// not exist (LDAPResultNoSuchObject, e.g. a forest without ADCS deployed),
// ListEnrollmentServices returns a nil slice and nil error.
//
// The caller owns transport protection, endpoint selection, and deadlines.
// Cancellation observed before dispatch or before returning precludes success.
func ListEnrollmentServices(ctx context.Context, searcher Searcher, configNamingContext string) ([]EnrollmentService, error) {
	if ctx == nil || searcher == nil {
		return nil, fmt.Errorf("enrollment services list: %w: context and searcher required", ErrMalformed)
	}
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("start enrollment services list: %w", err)
	}

	configNC, err := resolveConfigNamingContext(ctx, searcher, configNamingContext)
	if err != nil {
		return nil, err
	}
	baseDN, err := EnrollmentServicesBaseDN(configNC)
	if err != nil {
		return nil, err
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		return nil, fmt.Errorf("start enrollment services search: %w", ctxErr)
	}

	entries, err := searcher.Search(ctx, enrollmentServicesRequest(baseDN))
	if err != nil {
		return nil, classifyEnrollmentSearchError(ctx, err)
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		return nil, fmt.Errorf("finish enrollment services search: %w", ctxErr)
	}

	services, err := decodeEnrollmentServices(entries)
	if err != nil {
		return nil, err
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		return nil, fmt.Errorf("finish enrollment services list: %w", ctxErr)
	}
	return services, nil
}

func classifyEnrollmentSearchError(ctx context.Context, err error) error {
	if ctxErr := ctx.Err(); ctxErr != nil {
		return fmt.Errorf("finish enrollment services search: %w", ctxErr)
	}
	if adldap.IsResultCode(err, adldap.ResultNoSuchObject) {
		return nil
	}
	return fmt.Errorf("search enrollment services: %w", err)
}

func decodeEnrollmentServices(entries []adldap.Entry) ([]EnrollmentService, error) {
	services := make([]EnrollmentService, 0, len(entries))
	for index := range entries {
		svc, err := DecodeEnrollmentService(&entries[index])
		if err != nil {
			return nil, fmt.Errorf("decode enrollment service %q: %w", entries[index].DN, err)
		}
		services = append(services, svc)
	}
	slices.SortFunc(services, compareEnrollmentServices)
	return services, nil
}

// FindEnrollmentServicesByHost discovers ADCS enrollment services via
// [ListEnrollmentServices] and returns those matching host. Host matching is
// case-insensitive, ignores a trailing DNS root dot, and matches a single-label
// shortname against the first DNS label of dNSHostName.
func FindEnrollmentServicesByHost(ctx context.Context, searcher Searcher, configNamingContext, host string) ([]EnrollmentService, error) {
	if !validEnrollmentHost(host) {
		return nil, fmt.Errorf("enrollment services host filter: %w", ErrMalformed)
	}
	services, err := ListEnrollmentServices(ctx, searcher, configNamingContext)
	if err != nil {
		return nil, err
	}
	return FilterEnrollmentServicesByHost(services, host), nil
}

// FilterEnrollmentServicesByHost returns caller-owned copies of services whose
// DNSHostName matches host. Matching is case-insensitive, ignores a trailing
// DNS root dot on either side, and matches a single-label shortname query
// against the first DNS label of DNSHostName. An invalid or empty host returns
// nil.
func FilterEnrollmentServicesByHost(services []EnrollmentService, host string) []EnrollmentService {
	if !validEnrollmentHost(host) || len(services) == 0 {
		return nil
	}
	query := strings.TrimSuffix(host, ".")
	if query == "" {
		return nil
	}
	var matched []EnrollmentService
	for index := range services {
		if matchEnrollmentHost(services[index].DNSHostName, query) {
			matched = append(matched, cloneEnrollmentService(services[index]))
		}
	}
	return matched
}

func resolveConfigNamingContext(ctx context.Context, searcher Searcher, configNamingContext string) (string, error) {
	if configNamingContext != "" {
		return configNamingContext, nil
	}
	meta, err := ReadRootDSE(ctx, searcher)
	if err != nil {
		return "", fmt.Errorf("read root dse for enrollment services: %w", err)
	}
	if meta.ConfigurationNamingContext == "" {
		return "", fmt.Errorf("enrollment services root dse %s: %w", schema.RootDSEConfigurationNamingContext, ErrMissingAttribute)
	}
	return meta.ConfigurationNamingContext, nil
}

func enrollmentServicesRequest(baseDN string) *ldap.SearchRequest {
	return ldap.NewSearchRequest(
		baseDN,
		ldap.ScopeSingleLevel,
		ldap.NeverDerefAliases,
		0,
		0,
		false,
		"("+schema.AttrObjectClass+"="+schema.ObjectClassPKIEnrollmentService+")",
		[]string{
			schema.AttrCN,
			schema.AttrDisplayName,
			schema.AttrDNSHostName,
			schema.AttrCACertificateDN,
			schema.AttrCertificateTemplates,
			schema.AttrCACertificate,
			schema.AttrFlags,
		},
		nil,
	)
}

func enrollmentStringScalar(entry *adldap.Entry, name string, required, forbidSpace bool) (string, error) {
	values, err := attributeValues(entry, name)
	if err != nil {
		return "", err
	}
	if values == nil && !required {
		return "", nil
	}
	switch {
	case len(values) > 1:
		return "", ErrAmbiguousAttribute
	case len(values) == 0 || values[0] == "":
		return "", ErrMissingAttribute
	}
	value := values[0]
	if !utf8.ValidString(value) || strings.ContainsFunc(value, unicode.IsControl) {
		return "", ErrMalformed
	}
	if forbidSpace && strings.ContainsFunc(value, unicode.IsSpace) {
		return "", ErrMalformed
	}
	return value, nil
}

func enrollmentStringList(entry *adldap.Entry, name string) ([]string, error) {
	values, err := attributeValues(entry, name)
	if err != nil || values == nil {
		return nil, err
	}
	if len(values) == 0 {
		return nil, ErrMissingAttribute
	}
	for _, value := range values {
		if value == "" || !utf8.ValidString(value) || strings.ContainsFunc(value, unicode.IsControl) {
			return nil, ErrMalformed
		}
	}
	return values, nil
}

func enrollmentBinaryScalar(entry *adldap.Entry, name string) ([]byte, error) {
	attr, err := findAttribute(entry, name)
	if err != nil || attr == nil {
		return nil, err
	}
	switch {
	case len(attr.Values) > 1:
		return nil, ErrAmbiguousAttribute
	case len(attr.Values) == 0 || len(attr.Values[0]) == 0:
		return nil, ErrMissingAttribute
	}
	return append([]byte(nil), attr.Values[0]...), nil
}

func enrollmentInt32Scalar(entry *adldap.Entry, name string) (int32, error) {
	raw, err := enrollmentStringScalar(entry, name, false, true)
	if err != nil || raw == "" {
		return 0, err
	}
	parsed, err := strconv.ParseInt(raw, 10, 32)
	if err != nil {
		return 0, ErrMalformed
	}
	return int32(parsed), nil
}

func validateEnrollmentDN(value string) error {
	if len(value) > maxEnrollmentDNBytes || !utf8.ValidString(value) || strings.ContainsFunc(value, unicode.IsControl) {
		return ErrMalformed
	}
	dn, err := ldap.ParseDN(value)
	if err != nil || len(dn.RDNs) == 0 {
		return fmt.Errorf("expected a non-root ldap dn: %w", ErrMalformed)
	}
	return nil
}

func validEnrollmentHost(host string) bool {
	if host == "" || len(host) > maxEnrollmentHostBytes || !utf8.ValidString(host) ||
		strings.ContainsFunc(host, unicode.IsControl) || strings.ContainsFunc(host, unicode.IsSpace) {
		return false
	}
	return strings.TrimSuffix(host, ".") != ""
}

func matchEnrollmentHost(serviceHost, normalizedQuery string) bool {
	candidate := strings.TrimSuffix(serviceHost, ".")
	if candidate == "" {
		return false
	}
	if strings.EqualFold(candidate, normalizedQuery) {
		return true
	}
	if !strings.Contains(normalizedQuery, ".") {
		label, _, _ := strings.Cut(candidate, ".")
		return strings.EqualFold(label, normalizedQuery)
	}
	return false
}

func compareEnrollmentServices(a, b EnrollmentService) int {
	if diff := cmp.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)); diff != 0 {
		return diff
	}
	if diff := cmp.Compare(a.Name, b.Name); diff != 0 {
		return diff
	}
	if diff := cmp.Compare(strings.ToLower(a.DNSHostName), strings.ToLower(b.DNSHostName)); diff != 0 {
		return diff
	}
	if diff := cmp.Compare(a.DNSHostName, b.DNSHostName); diff != 0 {
		return diff
	}
	return cmp.Compare(a.DN, b.DN)
}

func cloneEnrollmentService(svc EnrollmentService) EnrollmentService {
	svc.CertificateTemplates = slices.Clone(svc.CertificateTemplates)
	svc.CACertificateDER = slices.Clone(svc.CACertificateDER)
	return svc
}
