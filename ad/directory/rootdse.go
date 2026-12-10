package directory

import (
	"context"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/go-ldap/ldap/v3"

	adldap "github.com/otuschhoff/adbind/ad/ldap"
	"github.com/otuschhoff/adbind/ad/schema"
)

// RootDSEMetadata is a caller-owned projection of an AD server's root entry,
// not proof of the server's identity or authority. Names retain their wire
// spelling. Optional fields are empty (nil for SupportedControls) if absent.
type RootDSEMetadata struct {
	DefaultNamingContext       string
	ConfigurationNamingContext string
	RootDomainNamingContext    string
	DNSHostName                string
	SupportedControls          []string
}

// ReadRootDSE makes one unpaged base search through searcher using the same
// projection as [RootDSE]. The caller supplies the context and a Searcher that
// enforces its own transport, deadline and complete-result policy. This helper
// does not open a connection, acquire credentials, or retry. A search error
// takes precedence over returned entries. Cancellation observed before dispatch
// or before returning a decoded result precludes success.
func ReadRootDSE(ctx context.Context, searcher Searcher) (RootDSEMetadata, error) {
	if ctx == nil || searcher == nil {
		return RootDSEMetadata{}, fmt.Errorf("root dse read: %w: context and searcher required", ErrMalformed)
	}
	if err := ctx.Err(); err != nil {
		return RootDSEMetadata{}, fmt.Errorf("start root dse read: %w", err)
	}
	entries, err := searcher.Search(ctx, rootDSERequest())
	if err != nil {
		return RootDSEMetadata{}, fmt.Errorf("search root dse: %w", err)
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		return RootDSEMetadata{}, fmt.Errorf("finish root dse search: %w", ctxErr)
	}
	if len(entries) != 1 {
		return RootDSEMetadata{}, fmt.Errorf("root dse read: %w: expected exactly one entry", ErrMalformed)
	}
	result, err := DecodeRootDSE(&entries[0])
	if ctxErr := ctx.Err(); ctxErr != nil {
		return RootDSEMetadata{}, fmt.Errorf("finish root dse read: %w", ctxErr)
	}
	return result, err
}

// ReadRootDSEQuery performs the same single unpaged base search as
// [ReadRootDSE] using a go-ldap-free [Querier].
func ReadRootDSEQuery(ctx context.Context, querier Querier) (RootDSEMetadata, error) {
	if ctx == nil || querier == nil {
		return RootDSEMetadata{}, fmt.Errorf("root dse read: %w: context and querier required", ErrMalformed)
	}
	if err := ctx.Err(); err != nil {
		return RootDSEMetadata{}, fmt.Errorf("start root dse read: %w", err)
	}
	entries, err := querier.Query(ctx, rootDSEQueryRequest())
	if err != nil {
		return RootDSEMetadata{}, fmt.Errorf("search root dse: %w", err)
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		return RootDSEMetadata{}, fmt.Errorf("finish root dse search: %w", ctxErr)
	}
	if len(entries) != 1 {
		return RootDSEMetadata{}, fmt.Errorf("root dse read: %w: expected exactly one entry", ErrMalformed)
	}
	result, err := DecodeRootDSE(&entries[0])
	if ctxErr := ctx.Err(); ctxErr != nil {
		return RootDSEMetadata{}, fmt.Errorf("finish root dse read: %w", ctxErr)
	}
	return result, err
}

// DecodeRootDSE projects a complete empty-DN root entry without I/O. It
// requires a default naming context; other projected attributes may be
// omitted. Present scalars must have exactly one nonempty value. Naming
// contexts must be nonempty LDAP DNs, dnsHostName must be nonempty UTF-8
// without whitespace or controls, and supportedControl must contain distinct
// numeric LDAP OIDs (returned in wire order). Unknown attributes are ignored.
// Errors match [ErrMissingAttribute], [ErrAmbiguousAttribute],
// [ErrIncompleteAttribute] or [ErrMalformed]; no partial metadata is returned.
// Callers must verify any expected DC/domain identity separately.
func DecodeRootDSE(entry *adldap.Entry) (RootDSEMetadata, error) {
	if entry == nil || entry.DN != "" {
		return RootDSEMetadata{}, fmt.Errorf("root dse decode: %w: expected empty entry dn", ErrMalformed)
	}
	var result RootDSEMetadata
	for _, field := range []struct {
		name string
		dest *string
	}{
		{name: schema.RootDSEDefaultNamingContext, dest: &result.DefaultNamingContext},
		{name: schema.RootDSEConfigurationNamingContext, dest: &result.ConfigurationNamingContext},
		{name: schema.RootDSERootDomainNamingContext, dest: &result.RootDomainNamingContext},
		{name: schema.RootDSEDNSHostName, dest: &result.DNSHostName},
	} {
		value, err := rootDSEScalar(entry, field.name)
		if err != nil {
			return RootDSEMetadata{}, fmt.Errorf("root dse %s: %w", field.name, err)
		}
		*field.dest = value
	}

	controls, err := rootDSEControls(entry)
	if err != nil {
		return RootDSEMetadata{}, fmt.Errorf("root dse %s: %w", schema.RootDSESupportedControl, err)
	}
	result.SupportedControls = controls
	return result, nil
}

func rootDSEScalar(entry *adldap.Entry, name string) (string, error) {
	values, err := attributeValues(entry, name)
	if err != nil {
		return "", err
	}
	if values == nil && name != schema.RootDSEDefaultNamingContext {
		return "", nil
	}
	switch {
	case len(values) > 1:
		return "", ErrAmbiguousAttribute
	case len(values) == 0 || values[0] == "":
		return "", ErrMissingAttribute
	}
	value := values[0]
	if err := validateRootDSEScalar(name, value); err != nil {
		return "", err
	}
	return value, nil
}

func validateRootDSEScalar(name, value string) error {
	if !utf8.ValidString(value) || strings.ContainsFunc(value, unicode.IsControl) {
		return ErrMalformed
	}
	if name == schema.RootDSEDNSHostName {
		if strings.ContainsFunc(value, unicode.IsSpace) {
			return ErrMalformed
		}
		return nil
	}
	dn, err := ldap.ParseDN(value)
	if err != nil || len(dn.RDNs) == 0 {
		return ErrMalformed
	}
	return nil
}

func rootDSEControls(entry *adldap.Entry) ([]string, error) {
	values, err := attributeValues(entry, schema.RootDSESupportedControl)
	if err != nil || values == nil {
		return nil, err
	}
	if len(values) == 0 {
		return nil, ErrMissingAttribute
	}
	seen := make(map[string]struct{}, len(values))
	for _, value := range values {
		if !ldapNumericOID(value) {
			return nil, ErrMalformed
		}
		if _, duplicate := seen[value]; duplicate {
			return nil, ErrAmbiguousAttribute
		}
		seen[value] = struct{}{}
	}
	return values, nil
}

func ldapNumericOID(value string) bool {
	if !strings.Contains(value, ".") {
		return false
	}
	for arc := range strings.SplitSeq(value, ".") {
		if arc == "" || len(arc) > 1 && arc[0] == '0' {
			return false
		}
		for i := range len(arc) {
			if arc[i] < '0' || arc[i] > '9' {
				return false
			}
		}
	}
	return true
}
