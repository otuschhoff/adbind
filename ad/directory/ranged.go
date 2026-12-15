package directory

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	adldap "github.com/otuschhoff/adbind/ad/ldap"
	"github.com/otuschhoff/adbind/ad/schema"
	"github.com/otuschhoff/adbind/ad/secdesc"
	"github.com/otuschhoff/ldap/v3"
)

const (
	defaultRangedMaxPages  = 100
	defaultRangedMaxValues = 100_000
	maxRangedAttrNameLen   = 256
	rangedGUIDByteLen      = 16
	rangedRangePrefix      = "range="
	decimalBase            = 10
)

var (
	// ErrRangedLimitExceeded indicates ranged retrieval hit MaxPages or MaxValues.
	ErrRangedLimitExceeded = errors.New("ranged directory attribute retrieval exceeded limit")
	// ErrRangedObjectDrift indicates objectGUID changed between ranged pages.
	ErrRangedObjectDrift = fmt.Errorf("%w: objectGUID changed during ranged attribute retrieval", ErrMalformed)
)

// RangedOptions bounds iterative ranged multivalued attribute retrieval.
// Zero fields use safe defaults (100 continuation pages, 100,000 values).
type RangedOptions struct {
	MaxPages  int
	MaxValues int
}

type rangedChunk struct {
	present  bool
	ranged   bool
	low      int
	high     int
	complete bool
	values   [][]byte
}

// RangedChunk represents one decoded page of an AD ranged (or unranged)
// multivalued attribute returned by [ExtractRangedChunk].
type RangedChunk struct {
	Present  bool
	Ranged   bool
	Low      int
	High     int
	Complete bool
	Values   [][]byte
}

// ExtractRangedChunk extracts and validates a single page of attrName from
// entry, handling Active Directory's empty unqualified placeholder alongside
// attrName;range=low-high / attrName;range=low-* options. When expectedStart > 0,
// the attribute must be ranged and start at expectedStart.
func ExtractRangedChunk(entry *adldap.Entry, attrName string, expectedStart int) (RangedChunk, error) {
	if entry == nil || attrName == "" || len(attrName) > maxRangedAttrNameLen || strings.ContainsAny(attrName, ";\x00\r\n ()") || expectedStart < 0 {
		return RangedChunk{}, fmt.Errorf("extract ranged chunk: %w", ErrMalformed)
	}
	chunk, err := extractRangedChunk(entry, attrName)
	if err != nil {
		return RangedChunk{}, err
	}
	if !chunk.present {
		if expectedStart == 0 {
			return RangedChunk{Complete: true}, nil
		}
		return RangedChunk{}, fmt.Errorf("%w: missing continuation range for %s at offset %d", ErrIncompleteAttribute, attrName, expectedStart)
	}
	if expectedStart > 0 && (!chunk.ranged || chunk.low != expectedStart) {
		return RangedChunk{}, fmt.Errorf("%w: unexpected continuation range for %s at offset %d", ErrIncompleteAttribute, attrName, expectedStart)
	}
	if expectedStart == 0 && chunk.ranged && chunk.low != 0 {
		return RangedChunk{}, fmt.Errorf("%w: initial ranged %s starts at %d", ErrIncompleteAttribute, attrName, chunk.low)
	}
	if chunk.ranged && !chunk.complete && chunk.high != chunk.low+len(chunk.values)-1 {
		return RangedChunk{}, fmt.Errorf("%w: range %d-%d length mismatch (%d values) for %s", ErrIncompleteAttribute, chunk.low, chunk.high, len(chunk.values), attrName)
	}
	return RangedChunk{
		Present:  chunk.present,
		Ranged:   chunk.ranged,
		Low:      chunk.low,
		High:     chunk.high,
		Complete: chunk.complete,
		Values:   chunk.values,
	}, nil
}

// ReadRangedValues reads all string values of a multivalued attribute (such as
// member or memberOf) starting from an already-fetched entry. If AD returned
// the attribute via ranged retrieval (attr;range=0-N), ReadRangedValues
// iteratively fetches attr;range=<next>-* using ScopeBaseObject until the final
// attr;range=<next>-* page is received.
//
// When continuation pages are required, entry must contain a 16-byte objectGUID
// and every continuation page is verified against that GUID (returning
// [ErrRangedObjectDrift] on mismatch). If the attribute is absent or empty on
// entry, ReadRangedValues returns (nil, nil). Search errors (such as
// LDAP insufficientAccessRights) are wrapped so callers can inspect them with
// [adldap.IsResultCode].
func ReadRangedValues(
	ctx context.Context,
	searcher Searcher,
	entry *adldap.Entry,
	attrName string,
	opts RangedOptions,
) ([]string, error) {
	maxPages, maxValues, err := validateRangedInputs(ctx, searcher, entry, attrName, opts)
	if err != nil {
		return nil, err
	}
	chunk, err := extractRangedChunk(entry, attrName)
	if err != nil {
		return nil, err
	}
	if !chunk.present {
		return nil, nil
	}
	if chunk.ranged && chunk.low != 0 {
		return nil, fmt.Errorf("%w: initial ranged %s starts at %d", ErrIncompleteAttribute, attrName, chunk.low)
	}
	values, err := appendRangedStrings(nil, chunk.values, maxValues)
	if err != nil {
		return nil, err
	}
	if chunk.complete {
		return values, nil
	}
	expectedGUID, err := extractEntryGUID(entry)
	if err != nil {
		return nil, err
	}
	return fetchRangedLoop(ctx, searcher, entry.DN, expectedGUID, attrName, chunk.high+1, maxPages, maxValues, values, appendRangedStrings)
}

// ReadRangedBytes reads all raw binary values of a multivalued attribute (such
// as tokenGroups) starting from an already-fetched entry, following AD ranged
// continuation pages with objectGUID and DN verification.
func ReadRangedBytes(
	ctx context.Context,
	searcher Searcher,
	entry *adldap.Entry,
	attrName string,
	opts RangedOptions,
) ([][]byte, error) {
	maxPages, maxValues, err := validateRangedInputs(ctx, searcher, entry, attrName, opts)
	if err != nil {
		return nil, err
	}
	chunk, err := extractRangedChunk(entry, attrName)
	if err != nil {
		return nil, err
	}
	if !chunk.present {
		return nil, nil
	}
	if chunk.ranged && chunk.low != 0 {
		return nil, fmt.Errorf("%w: initial ranged %s starts at %d", ErrIncompleteAttribute, attrName, chunk.low)
	}
	values, err := appendRangedBytes(nil, chunk.values, maxValues)
	if err != nil {
		return nil, err
	}
	if chunk.complete {
		return values, nil
	}
	expectedGUID, err := extractEntryGUID(entry)
	if err != nil {
		return nil, err
	}
	return fetchRangedLoop(ctx, searcher, entry.DN, expectedGUID, attrName, chunk.high+1, maxPages, maxValues, values, appendRangedBytes)
}

// ReadRangedBytesQuery is the [Querier] variant of [ReadRangedBytes].
func ReadRangedBytesQuery(
	ctx context.Context,
	q Querier,
	entry *adldap.Entry,
	attrName string,
	opts RangedOptions,
) ([][]byte, error) {
	if isNilInterface(q) {
		return nil, fmt.Errorf("ranged read inputs required: %w", ErrMalformed)
	}
	return ReadRangedBytes(ctx, querierSearcher{querier: q}, entry, attrName, opts)
}

// ReadRangedDNsQuery reads all ranged DN values of attrName starting from
// entry (optionally injecting fallbackGUID when entry omits objectGUID),
// validates each value as a non-empty unique LDAP DN, and returns them sorted
// in canonical form.
//
//nolint:revive // DNs is the plural of DN (Distinguished Name), not DNS.
func ReadRangedDNsQuery(
	ctx context.Context,
	q Querier,
	entry *adldap.Entry,
	fallbackGUID, attrName string,
	opts RangedOptions,
) ([]string, error) {
	if entry == nil {
		return nil, fmt.Errorf("ranged dn read inputs required: %w", ErrMalformed)
	}
	target := *entry
	if _, ok := target.GUID(); !ok && fallbackGUID != "" {
		if parsed, err := secdesc.ParseGUID(fallbackGUID); err == nil {
			attrs := make([]adldap.Attribute, len(target.Attributes), len(target.Attributes)+1)
			copy(attrs, target.Attributes)
			attrs = append(attrs, adldap.Attribute{Name: schema.AttrObjectGUID, Values: [][]byte{parsed.Bytes()}})
			target.Attributes = attrs
		}
	}
	raw, err := ReadRangedValuesQuery(ctx, q, &target, attrName, opts)
	if err != nil {
		return nil, err
	}
	if len(raw) == 0 {
		return nil, nil
	}
	links := make([]string, 0, len(raw))
	seen := make(map[string]bool, len(raw))
	for _, v := range raw {
		link, parseErr := adldap.ParseDN(v)
		if parseErr != nil || len(link.RDNs()) == 0 {
			return nil, fmt.Errorf("ranged dn %q: %w", v, ErrMalformed)
		}
		canon := link.String()
		key := strings.ToLower(canon)
		if seen[key] {
			return nil, fmt.Errorf("duplicate ranged dn %q: %w", canon, ErrMalformed)
		}
		seen[key] = true
		links = append(links, canon)
	}
	slices.Sort(links)
	return links, nil
}

func validateRangedInputs(
	ctx context.Context,
	searcher Searcher,
	entry *adldap.Entry,
	attrName string,
	opts RangedOptions,
) (int, int, error) {
	if ctx == nil || isNilInterface(searcher) || entry == nil {
		return 0, 0, fmt.Errorf("ranged read inputs required: %w", ErrMalformed)
	}
	if err := validateDirectoryDN(entry.DN); err != nil {
		return 0, 0, fmt.Errorf("ranged read entry dn: %w", err)
	}
	if attrName == "" || len(attrName) > maxRangedAttrNameLen || strings.ContainsAny(attrName, ";\x00\r\n ()") {
		return 0, 0, fmt.Errorf("invalid ranged attribute name %q: %w", attrName, ErrMalformed)
	}
	if opts.MaxPages < 0 || opts.MaxValues < 0 {
		return 0, 0, fmt.Errorf("ranged limits must be non-negative: %w", ErrMalformed)
	}
	if err := ctx.Err(); err != nil {
		return 0, 0, fmt.Errorf("start ranged read %s: %w", attrName, err)
	}
	maxPages := opts.MaxPages
	if maxPages == 0 {
		maxPages = defaultRangedMaxPages
	}
	maxValues := opts.MaxValues
	if maxValues == 0 {
		maxValues = defaultRangedMaxValues
	}
	return maxPages, maxValues, nil
}

func fetchRangedLoop[T any](
	ctx context.Context,
	searcher Searcher,
	dn string,
	expectedGUID []byte,
	attrName string,
	nextStart, maxPages, maxValues int,
	values []T,
	appendFn func([]T, [][]byte, int) ([]T, error),
) ([]T, error) {
	for page := 1; ; page++ {
		if page > maxPages {
			return nil, fmt.Errorf("%w: %s exceeded %d continuation pages", ErrRangedLimitExceeded, attrName, maxPages)
		}
		if err := ctx.Err(); err != nil {
			return nil, fmt.Errorf("ranged read %s page %d: %w", attrName, page, err)
		}
		chunk, err := fetchOneRangedPage(ctx, searcher, dn, expectedGUID, attrName, nextStart, page)
		if err != nil {
			return nil, err
		}
		values, err = appendFn(values, chunk.values, maxValues)
		if err != nil {
			return nil, err
		}
		if chunk.complete {
			return values, nil
		}
		if chunk.high < nextStart {
			return nil, fmt.Errorf("%w: non-advancing range %d-%d for %s", ErrIncompleteAttribute, chunk.low, chunk.high, attrName)
		}
		nextStart = chunk.high + 1
	}
}

func fetchOneRangedPage(
	ctx context.Context,
	searcher Searcher,
	dn string,
	expectedGUID []byte,
	attrName string,
	nextStart, page int,
) (rangedChunk, error) {
	req := ldap.NewSearchRequest(
		dn,
		ldap.ScopeBaseObject,
		ldap.NeverDerefAliases,
		uniqueSearchSizeLimit,
		0,
		false,
		filterAllObjects,
		[]string{schema.AttrObjectGUID, fmt.Sprintf("%s;range=%d-*", attrName, nextStart)},
		nil,
	)
	rows, err := searcher.Search(ctx, req)
	if err != nil {
		return rangedChunk{}, fmt.Errorf("read ranged %s page %d: %w", attrName, page, err)
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		return rangedChunk{}, fmt.Errorf("finish ranged %s page %d: %w", attrName, page, ctxErr)
	}
	if len(rows) == 0 {
		return rangedChunk{}, fmt.Errorf("ranged %s page %d: %w", attrName, page, ErrNotFound)
	}
	if len(rows) != 1 {
		return rangedChunk{}, fmt.Errorf("ranged %s page %d expected 1 entry, got %d: %w", attrName, page, len(rows), ErrMalformed)
	}
	wantKey, wantErr := canonicalDNKey(dn)
	gotKey, gotErr := canonicalDNKey(rows[0].DN)
	if wantErr != nil || gotErr != nil || wantKey != gotKey {
		return rangedChunk{}, fmt.Errorf("ranged %s page %d DN drift: %w", attrName, page, ErrRangedObjectDrift)
	}
	pageGUID, err := extractEntryGUID(&rows[0])
	if err != nil {
		return rangedChunk{}, fmt.Errorf("ranged %s page %d: %w", attrName, page, err)
	}
	if !bytes.Equal(pageGUID, expectedGUID) {
		return rangedChunk{}, fmt.Errorf("ranged %s page %d: %w", attrName, page, ErrRangedObjectDrift)
	}
	chunk, err := extractRangedChunk(&rows[0], attrName)
	if err != nil {
		return rangedChunk{}, err
	}
	if !chunk.present || !chunk.ranged || chunk.low != nextStart {
		return rangedChunk{}, fmt.Errorf("%w: unexpected continuation range for %s at offset %d", ErrIncompleteAttribute, attrName, nextStart)
	}
	return chunk, nil
}

func extractEntryGUID(entry *adldap.Entry) ([]byte, error) {
	attr, err := findAttribute(entry, schema.AttrObjectGUID)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", schema.AttrObjectGUID, err)
	}
	if attr == nil || len(attr.Values) == 0 {
		return nil, fmt.Errorf("%s: %w", schema.AttrObjectGUID, ErrMissingAttribute)
	}
	if len(attr.Values) != 1 {
		return nil, fmt.Errorf("%s: %w", schema.AttrObjectGUID, ErrAmbiguousAttribute)
	}
	if len(attr.Values[0]) != rangedGUIDByteLen {
		return nil, fmt.Errorf("%s: %w", schema.AttrObjectGUID, ErrMalformed)
	}
	return attr.Values[0], nil
}

func extractRangedChunk(entry *adldap.Entry, attrName string) (rangedChunk, error) {
	var plain *adldap.Attribute
	var ranged rangedChunk

	for i := range entry.Attributes {
		attr := &entry.Attributes[i]
		base, opt, hasOpt := strings.Cut(attr.Name, ";")
		if !strings.EqualFold(base, attrName) {
			continue
		}
		if !hasOpt {
			if plain != nil {
				return rangedChunk{}, ErrAmbiguousAttribute
			}
			plain = attr
			continue
		}
		if err := recordRangedAttribute(&ranged, attr, opt); err != nil {
			return rangedChunk{}, err
		}
	}

	return resolveRangedChunk(plain, ranged)
}

func resolveRangedChunk(plain *adldap.Attribute, ranged rangedChunk) (rangedChunk, error) {
	if ranged.ranged {
		// Active Directory frequently emits an empty plain attribute alongside
		// the ranged block; reject only if the plain block also carries values.
		if plain != nil && len(plain.Values) > 0 {
			return rangedChunk{}, ErrAmbiguousAttribute
		}
		return ranged, nil
	}
	if plain == nil || len(plain.Values) == 0 {
		return rangedChunk{}, nil
	}
	return rangedChunk{present: true, complete: true, values: plain.Values}, nil
}

func recordRangedAttribute(dst *rangedChunk, attr *adldap.Attribute, opt string) error {
	l, h, done, ok := parseRangeOption(opt)
	if !ok {
		return fmt.Errorf("%w: %s", ErrIncompleteAttribute, attr.Name)
	}
	if dst.ranged {
		return ErrAmbiguousAttribute
	}
	*dst = rangedChunk{
		present:  true,
		ranged:   true,
		low:      l,
		high:     h,
		complete: done,
		values:   attr.Values,
	}
	return nil
}

func parseRangeOption(opt string) (int, int, bool, bool) {
	if len(opt) <= len(rangedRangePrefix) || !strings.EqualFold(opt[:len(rangedRangePrefix)], rangedRangePrefix) {
		return 0, 0, false, false
	}
	lowStr, highStr, ok := strings.Cut(opt[len(rangedRangePrefix):], "-")
	if !ok || lowStr == "" || highStr == "" {
		return 0, 0, false, false
	}
	low, err := strconv.Atoi(lowStr)
	if err != nil || low < 0 {
		return 0, 0, false, false
	}
	if highStr == "*" {
		return low, low, true, true
	}
	high, err := strconv.Atoi(highStr)
	if err != nil || high < low {
		return 0, 0, false, false
	}
	return low, high, false, true
}

func appendRangedBytes(dst, raw [][]byte, maxValues int) ([][]byte, error) {
	if len(dst)+len(raw) > maxValues {
		return nil, fmt.Errorf("%w: value count exceeds cap %d", ErrRangedLimitExceeded, maxValues)
	}
	dst = slices.Grow(dst, len(raw))
	for _, value := range raw {
		dst = append(dst, bytes.Clone(value))
	}
	return dst, nil
}

func appendRangedStrings(dst []string, raw [][]byte, maxValues int) ([]string, error) {
	dst = slices.Grow(dst, len(raw))
	if len(dst)+len(raw) > maxValues {
		return nil, fmt.Errorf("%w: value count exceeds cap %d", ErrRangedLimitExceeded, maxValues)
	}
	for _, value := range raw {
		s := string(value)
		if !utf8.ValidString(s) || strings.ContainsAny(s, "\x00\r\n") {
			return nil, ErrMalformed
		}
		dst = append(dst, s)
	}
	return dst, nil
}
