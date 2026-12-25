// Package directoryquery implements bounded, schema-certified machine reads.
package directoryquery

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/otuschhoff/adbind/ad/schema"
	"github.com/otuschhoff/adbind/pkg/ldapattr"
	"github.com/otuschhoff/adbind/pkg/ldapcache"
	"github.com/otuschhoff/adbind/pkg/ldapquery"
	"github.com/otuschhoff/adbind/pkg/logging"
	"github.com/otuschhoff/adbind/pkg/stats"
	"github.com/otuschhoff/ldap/v3"
)

const (
	// MaxRecords bounds the number of entries accepted from one query.
	MaxRecords = 4096
	// MaxBytes bounds the encoded result data retained by one query.
	MaxBytes = 512 << 10
	// PageSize is the maximum LDAP page size used for bounded enumeration.
	PageSize = 128
	// MaxScans bounds the consecutive snapshots used to certify query stability.
	MaxScans = 4
	// MaxDNBytes bounds directory names accepted from LDAP responses and configuration.
	MaxDNBytes = 4096

	guidByteLen = 16
)

var (
	// ErrSchema reports that the server schema does not match the certified profile.
	ErrSchema = errors.New("configured directory query schema could not be certified")
	// ErrUnstable reports that a directory changed between certification scans.
	ErrUnstable = errors.New("directory query source changed during consecutive scans")
)

// Session provides bounded searches on one stable, authenticated directory session.
type Session interface {
	DC() string
	Identity() string
	IsMachine() bool
	Current() bool
	SearchBounded(context.Context, *ldap.SearchRequest, int) (*ldap.SearchResult, error)
}

// Profile declares the class, attributes, and optional storage types certified for a query.
type Profile struct {
	Class      string
	ClassOID   string
	Attributes map[string]string
	Types      map[string]AttributeType
	// BinaryAttributes permits ;binary only for declared lowercase base names.
	BinaryAttributes map[string]bool
	// AD statically linked auxiliary classes need not appear on instances.
	PublishedAttribute string
}

// AttributeType optionally certifies the AD storage representation as well as
// its OID. LargeInteger, not AD Integer, preserves high-bit subordinate IDs.
type AttributeType struct {
	Syntax      string
	OMSyntax    string
	ObjectClass []byte
	Single      bool
}

type searcher struct {
	ctx     context.Context
	session Session
}

func (s searcher) DCName() string { return s.session.DC() }

func (s searcher) Metrics() *stats.Collector {
	if session, ok := s.session.(interface{ Metrics() *stats.Collector }); ok {
		return session.Metrics()
	}
	return nil
}

func (s searcher) Search(request *ldap.SearchRequest) (*ldap.SearchResult, error) {
	return s.SearchContext(s.ctx, request)
}

func (s searcher) SearchContext(ctx context.Context, request *ldap.SearchRequest) (*ldap.SearchResult, error) {
	if ctx == nil || s.session == nil {
		return nil, errors.New("directory query search requires context and session")
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		return nil, fmt.Errorf("start directory query search: %w", ctxErr)
	}
	if !s.session.Current() {
		return nil, errors.New("protected directory query session retired")
	}
	result, err := s.session.SearchBounded(ctx, request, MaxBytes)
	if err != nil {
		return result, fmt.Errorf("read bounded directory search: %w", err)
	}
	return result, nil
}

// ValidateBase verifies that baseDN is a bounded LDAP DN inside the configured AD domain.
func ValidateBase(baseDN, domain string) error {
	if len(baseDN) > MaxDNBytes || strings.ContainsFunc(baseDN, unicode.IsControl) {
		return errors.New("directory query base_dn must be an explicit bounded LDAP DN")
	}
	base, err := ldap.ParseDN(baseDN)
	if err != nil || len(base.RDNs) == 0 {
		return errors.New("directory query base_dn must be an explicit bounded LDAP DN")
	}
	domain = strings.TrimSuffix(strings.TrimSpace(domain), ".")
	var rootBuilder strings.Builder
	for label := range strings.SplitSeq(domain, ".") {
		if label == "" {
			return errors.New("directory query provider requires a DNS domain")
		}
		if rootBuilder.Len() > 0 {
			rootBuilder.WriteByte(',')
		}
		rootBuilder.WriteString("DC=")
		rootBuilder.WriteString(ldap.EscapeDN(label))
	}
	root, err := ldap.ParseDN(rootBuilder.String())
	if err != nil || !root.EqualFold(base) && !root.AncestorOfFold(base) || !strings.EqualFold(ldapcache.DomainForDN(baseDN), domain) {
		return errors.New("directory query base_dn must belong to the configured AD domain")
	}
	return nil
}

func readSchemaNamingContext(search searcher) (string, *ldap.DN, error) {
	root, err := search.Search(ldap.NewSearchRequest("", ldap.ScopeBaseObject, ldap.NeverDerefAliases,
		1, 0, false, "(objectClass=*)", []string{"schemaNamingContext"}, nil))
	if err != nil {
		return "", nil, err
	}
	if root == nil || len(root.Entries) != 1 || root.Entries[0] == nil || root.Entries[0].DN != "" || len(root.Referrals) != 0 {
		return "", nil, ErrSchema
	}
	namingContext, err := ldapattr.SingleAttribute(root.Entries[0], "schemaNamingContext")
	if err != nil || len(namingContext) > MaxDNBytes || strings.ContainsFunc(namingContext, unicode.IsControl) {
		return "", nil, ErrSchema
	}
	base, err := ldap.ParseDN(namingContext)
	if err != nil || len(base.RDNs) == 0 {
		return "", nil, ErrSchema
	}
	return namingContext, base, nil
}

// VerifySchema certifies that the directory schema matches profile before a query runs.
func VerifySchema(ctx context.Context, session Session, profile Profile) error {
	if ctx == nil || session == nil || profile.Class == "" || profile.ClassOID == "" {
		return ErrSchema
	}
	search := searcher{ctx, session}
	namingContext, base, err := readSchemaNamingContext(search)
	if err != nil {
		return err
	}
	var filter strings.Builder
	filter.WriteString("(|(&(objectClass=classSchema)(lDAPDisplayName=" + ldap.EscapeFilter(profile.Class) + "))")
	for name := range profile.Attributes {
		filter.WriteString("(&(objectClass=attributeSchema)(lDAPDisplayName=" + ldap.EscapeFilter(name) + "))")
	}
	filter.WriteByte(')')
	schemaAttributes := []string{"objectClass", "lDAPDisplayName", "governsID", "attributeID"}
	if len(profile.Types) != 0 {
		schemaAttributes = append(schemaAttributes, "attributeSyntax", "oMSyntax", "oMObjectClass", "isSingleValued")
	}
	result, err := search.Search(ldap.NewSearchRequest(namingContext, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases,
		len(profile.Attributes)+1, 0, false, filter.String(), schemaAttributes, nil))
	if err != nil {
		return err
	}
	if result == nil || len(result.Entries) != len(profile.Attributes)+1 || len(result.Referrals) != 0 {
		return ErrSchema
	}
	expected, expectedTypes := schemaExpectations(profile)
	return verifySchemaEntries(result.Entries, base, profile.Class, schemaAttributes, expected, expectedTypes)
}

func schemaExpectations(profile Profile) (map[string]string, map[string]AttributeType) {
	expected := map[string]string{strings.ToLower(profile.Class): profile.ClassOID}
	expectedTypes := make(map[string]AttributeType, len(profile.Types))
	for name, value := range profile.Types {
		expectedTypes[strings.ToLower(name)] = value
	}
	for name, oid := range profile.Attributes {
		expected[strings.ToLower(name)] = oid
	}
	return expected, expectedTypes
}

func verifySchemaEntries(entries []*ldap.Entry, base *ldap.DN, className string, schemaAttributes []string, expected map[string]string, expectedTypes map[string]AttributeType) error {
	seen := make(map[string]bool, len(entries))
	for _, entry := range entries {
		if !validSchemaEntryLocation(entry, base, schemaAttributes) {
			return ErrSchema
		}
		name, err := ldapattr.SingleAttribute(entry, "lDAPDisplayName")
		key := strings.ToLower(name)
		oid, known := expected[key]
		if err != nil || !known || seen[key] {
			return ErrSchema
		}
		if !matchesSchemaOID(entry, strings.EqualFold(name, className), oid) {
			return ErrSchema
		}
		if expected, ok := expectedTypes[key]; ok && !matchesAttributeType(entry, expected) {
			return ErrSchema
		}
		seen[key] = true
	}
	return nil
}

func matchesSchemaOID(entry *ldap.Entry, classEntry bool, oid string) bool {
	class, attribute := "attributeSchema", "attributeID"
	if classEntry {
		class, attribute = "classSchema", "governsID"
	}
	if !slices.ContainsFunc(entry.GetEqualFoldAttributeValues("objectClass"), func(value string) bool { return strings.EqualFold(value, class) }) {
		return false
	}
	value, err := ldapattr.SingleAttribute(entry, attribute)
	return err == nil && value == oid
}

func validSchemaEntryLocation(entry *ldap.Entry, base *ldap.DN, schemaAttributes []string) bool {
	if entry == nil || len(entry.DN) > MaxDNBytes {
		return false
	}
	attributes := make(map[string]bool, len(entry.Attributes))
	for _, attribute := range entry.Attributes {
		if attribute == nil {
			return false
		}
		key := strings.ToLower(attribute.Name)
		if attributes[key] || !slices.ContainsFunc(schemaAttributes, func(name string) bool { return strings.EqualFold(name, key) }) {
			return false
		}
		attributes[key] = true
	}
	actual, err := ldap.ParseDN(entry.DN)
	return err == nil && base.AncestorOfFold(actual)
}

func matchesAttributeType(entry *ldap.Entry, expected AttributeType) bool {
	checks := [...]struct {
		field, want string
	}{
		{"attributeSyntax", expected.Syntax},
		{"oMSyntax", expected.OMSyntax},
		{"isSingleValued", strings.ToUpper(strconv.FormatBool(expected.Single))},
	}
	for _, check := range checks {
		if value, err := ldapattr.SingleAttribute(entry, check.field); err != nil || value != check.want {
			return false
		}
	}
	if len(expected.ObjectClass) == 0 {
		return true
	}
	values := entry.GetEqualFoldRawAttributeValues("oMObjectClass")
	return len(values) == 1 && bytes.Equal(values[0], expected.ObjectClass)
}

// Identity is the minimal stable identity extracted from a certified directory entry.
type Identity struct {
	DN, GUID, USN string
	key           string
}

// ValidateEntry certifies an LDAP entry and extracts its stable identity and scan key.
func ValidateEntry(entry *ldap.Entry, base *ldap.DN, profile Profile) (Identity, error) {
	if base == nil || len(base.RDNs) == 0 {
		return Identity{}, &ldapattr.MappingError{Attribute: "directory query source", Kind: ldapattr.ErrInvalidMapping}
	}
	return validateEntryWith(entry, base, ldapcache.DomainForDN(base.String()), profile, profileAllowedAttributes(profile))
}

func profileAllowedAttributes(profile Profile) map[string]bool {
	allowed := make(map[string]bool, 4+len(profile.Attributes))
	allowed["objectclass"] = true
	allowed["objectguid"] = true
	allowed["usnchanged"] = true
	allowed["cn"] = true
	for name := range profile.Attributes {
		allowed[strings.ToLower(name)] = true
	}
	return allowed
}

func validateEntryWith(entry *ldap.Entry, base *ldap.DN, baseDomain string, profile Profile, allowed map[string]bool) (Identity, error) {
	invalid := func() (Identity, error) {
		return Identity{}, &ldapattr.MappingError{Attribute: "directory query source", Kind: ldapattr.ErrInvalidMapping}
	}
	if entry == nil || base == nil || len(base.RDNs) == 0 || len(entry.DN) > MaxDNBytes {
		return invalid()
	}
	dn, err := ldap.ParseDN(entry.DN)
	if err != nil || !base.EqualFold(dn) && !base.AncestorOfFold(dn) || ldapcache.DomainForDN(entry.DN) != baseDomain {
		return invalid()
	}
	if !matchesEntryProfile(entry, profile, allowed) {
		return invalid()
	}
	guid := entry.GetEqualFoldRawAttributeValues(schema.AttrObjectGUID)
	var zeroGUID [guidByteLen]byte
	if len(guid) != 1 || len(guid[0]) != guidByteLen || bytes.Equal(guid[0], zeroGUID[:]) {
		return invalid()
	}
	usn, err := ldapattr.SingleAttribute(entry, "uSNChanged")
	if err != nil {
		return Identity{}, fmt.Errorf("read directory entry identity attribute: %w", err)
	}
	if number, err := strconv.ParseUint(usn, 10, 64); err != nil || number == 0 {
		return invalid()
	}
	return Identity{DN: strings.ToLower(dn.String()), GUID: hex.EncodeToString(guid[0]), USN: usn, key: ldapcache.CanonicalDNKey(dn)}, nil
}

func matchesEntryProfile(entry *ldap.Entry, profile Profile, allowed map[string]bool) bool {
	seen := make(map[string]bool, len(entry.Attributes))
	for _, attribute := range entry.Attributes {
		if attribute == nil {
			return false
		}
		key := strings.ToLower(attribute.Name)
		if base, found := strings.CutSuffix(key, ";binary"); found && profile.BinaryAttributes[base] {
			key = base
		}
		if !allowed[key] || seen[key] {
			return false
		}
		seen[key] = true
	}
	classes := entry.GetEqualFoldAttributeValues("objectClass")
	if profile.PublishedAttribute != "" {
		published := entry.GetEqualFoldAttributeValues(profile.PublishedAttribute)
		if len(published) == 0 && profile.BinaryAttributes[strings.ToLower(profile.PublishedAttribute)] {
			published = entry.GetEqualFoldAttributeValues(profile.PublishedAttribute + ";binary")
		}
		return len(classes) != 0 && len(published) != 0
	}
	return slices.ContainsFunc(classes, func(value string) bool { return strings.EqualFold(value, profile.Class) })
}

type record[T any] struct {
	Identity
	Value T
}

// Read certifies two equal complete inventories on one protected session.
// The projector must detach and canonically order its public fields and return
// a JSON-serializable value. ErrUnstable means the scan limit was reached
// without a match on a session that remained current at the scan boundaries.
func Read[T any](ctx context.Context, appLogger *logging.Logger, session Session, baseDN string, profile Profile, project func(*ldap.Entry) (T, error)) ([]T, error) {
	result, err := readCensus(ctx, appLogger, session, baseDN, profile, project)
	if err != nil {
		return nil, fmt.Errorf("%s complete directory census: %w", profile.Class, err)
	}
	return result, nil
}

func readCensus[T any](ctx context.Context, appLogger *logging.Logger, session Session, baseDN string, profile Profile, project func(*ldap.Entry) (T, error)) ([]T, error) {
	if ctx == nil || session == nil || project == nil {
		return nil, errors.New("directory query requires context, session and projection")
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		return nil, fmt.Errorf("start directory census: %w", ctxErr)
	}
	dc, identity := session.DC(), session.Identity()
	current := func() bool {
		return ctx.Err() == nil && session.IsMachine() && session.Current() && dc != "" && identity != "" && session.DC() == dc && session.Identity() == identity
	}
	if !current() {
		return nil, errors.New("protected directory query session unavailable")
	}
	if len(baseDN) > MaxDNBytes {
		return nil, errors.New("directory query base_dn exceeds byte bound")
	}
	base, err := ldap.ParseDN(baseDN)
	if err != nil || len(base.RDNs) == 0 {
		return nil, errors.New("invalid directory query base_dn")
	}
	if schemaErr := VerifySchema(ctx, session, profile); schemaErr != nil {
		return nil, schemaErr
	}
	search := searcher{ctx, session}
	if err := verifyCensusBase(search, baseDN, base); err != nil {
		return nil, err
	}
	request := censusRequest(baseDN, profile)
	executor := ldapquery.NewQueryExecutor(appLogger, search, baseDN, PageSize).WithContext(ctx).WithInventoryBounds(MaxRecords, MaxBytes).WithStrictPaging()
	return scanCensus(ctx, current, func() ([]*ldap.Entry, error) {
		return executor.SearchWithPaging(request())
	}, base, profile, project)
}

func verifyCensusBase(search searcher, baseDN string, base *ldap.DN) error {
	probe, err := search.Search(ldap.NewSearchRequest(baseDN, ldap.ScopeBaseObject, ldap.NeverDerefAliases, 1, 0, false,
		"(objectClass=*)", []string{"objectClass"}, nil))
	if err != nil {
		return err
	}
	if probe == nil || len(probe.Entries) != 1 || probe.Entries[0] == nil || len(probe.Referrals) != 0 || len(probe.Entries[0].DN) > MaxDNBytes {
		return errors.New("directory query base coverage unavailable")
	}
	probeDN, err := ldap.ParseDN(probe.Entries[0].DN)
	if err != nil || !base.EqualFold(probeDN) || len(probe.Entries[0].GetEqualFoldAttributeValues("objectClass")) == 0 {
		return errors.New("directory query base coverage invalid")
	}
	return nil
}

func censusRequest(baseDN string, profile Profile) func() *ldap.SearchRequest {
	attributes := []string{"objectClass", schema.AttrObjectGUID, "uSNChanged", "cn"}
	for name := range profile.Attributes {
		if profile.BinaryAttributes[strings.ToLower(name)] {
			name += ";binary"
		}
		if !slices.ContainsFunc(attributes, func(existing string) bool { return strings.EqualFold(existing, name) }) {
			attributes = append(attributes, name)
		}
	}
	slices.Sort(attributes)
	filter := "(objectClass=" + ldap.EscapeFilter(profile.Class) + ")"
	if profile.PublishedAttribute != "" {
		filter = "(" + ldap.EscapeFilter(profile.PublishedAttribute) + "=*)"
	}
	return func() *ldap.SearchRequest {
		return ldap.NewSearchRequest(baseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false, filter, attributes, nil)
	}
}

func scanCensus[T any](ctx context.Context, current func() bool, search func() ([]*ldap.Entry, error), base *ldap.DN, profile Profile, project func(*ldap.Entry) (T, error)) ([]T, error) {
	baseDomain := ldapcache.DomainForDN(base.String())
	allowed := profileAllowedAttributes(profile)
	var previous [sha256.Size]byte
	for scan := range MaxScans {
		if err := ctx.Err(); err != nil {
			return nil, fmt.Errorf("start directory census scan: %w", err)
		}
		if !current() {
			return nil, errors.New("directory query source changed before scan")
		}
		records, hash, err := readCensusPass(ctx, search, base, baseDomain, profile, allowed, project)
		if err != nil {
			return nil, err
		}
		if err := ctx.Err(); err != nil {
			return nil, fmt.Errorf("finish directory census scan: %w", err)
		}
		if !current() {
			return nil, errors.New("directory query source retired during scan")
		}
		if scan > 0 && previous == hash {
			return censusValues(records), nil
		}
		previous = hash
	}
	return nil, ErrUnstable
}

func readCensusPass[T any](ctx context.Context, search func() ([]*ldap.Entry, error), base *ldap.DN, baseDomain string, profile Profile, allowed map[string]bool, project func(*ldap.Entry) (T, error)) ([]record[T], [sha256.Size]byte, error) {
	entries, err := search()
	if err != nil {
		return nil, [sha256.Size]byte{}, fmt.Errorf("read directory census pages: %w", err)
	}
	records, err := projectCensus(ctx, entries, base, baseDomain, profile, allowed, project)
	if err != nil {
		return nil, [sha256.Size]byte{}, err
	}
	hash, err := censusHash(records)
	return records, hash, err
}

func censusHash[T any](records []record[T]) ([sha256.Size]byte, error) {
	slices.SortFunc(records, func(a, b record[T]) int { return strings.Compare(a.DN, b.DN) })
	// Stream JSON directly into SHA-256 to avoid materializing a large
	// contiguous JSON buffer solely for scan-stability comparison.
	hasher := sha256.New()
	if err := json.NewEncoder(hasher).Encode(records); err != nil {
		return [sha256.Size]byte{}, fmt.Errorf("encode directory census record: %w", err)
	}
	var sum [sha256.Size]byte
	hasher.Sum(sum[:0])
	return sum, nil
}

func censusValues[T any](records []record[T]) []T {
	values := make([]T, len(records))
	for i := range records {
		values[i] = records[i].Value
	}
	return values
}

func projectCensus[T any](ctx context.Context, entries []*ldap.Entry, base *ldap.DN, baseDomain string, profile Profile, allowed map[string]bool, project func(*ldap.Entry) (T, error)) ([]record[T], error) {
	records := make([]record[T], 0, len(entries))
	dns := make(map[string]bool, len(entries))
	guids := make(map[string]bool, len(entries))
	for _, entry := range entries {
		if err := ctx.Err(); err != nil {
			return nil, fmt.Errorf("project directory census canceled: %w", err)
		}
		id, err := validateEntryWith(entry, base, baseDomain, profile, allowed)
		if err != nil {
			return nil, err
		}
		if dns[id.key] || guids[id.GUID] {
			return nil, errors.New("duplicate directory query source identity")
		}
		dns[id.key], guids[id.GUID] = true, true
		value, err := project(entry)
		if err != nil {
			return nil, err
		}
		records = append(records, record[T]{id, value})
	}
	return records, nil
}
