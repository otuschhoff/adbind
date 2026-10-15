package netgroup

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"strconv"
	"strings"

	"github.com/go-ldap/ldap/v3"
	"github.com/otuschhoff/adbind/pkg/ldapattr"
	"github.com/otuschhoff/adbind/pkg/ldapcache"
	"github.com/otuschhoff/adbind/pkg/ldapquery"
)

type Session interface {
	DC() string
	Identity() string
	IsMachine() bool
	Current() bool
	SearchBounded(context.Context, *ldap.SearchRequest, int) (*ldap.SearchResult, error)
}

type sourceEntry struct {
	Definition
	DN, GUID, USN string
}

type searcher struct {
	ctx     context.Context
	session Session
}

func (s searcher) Search(request *ldap.SearchRequest) (*ldap.SearchResult, error) {
	return s.SearchContext(s.ctx, request)
}

func (s searcher) SearchContext(ctx context.Context, request *ldap.SearchRequest) (*ldap.SearchResult, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !s.session.Current() {
		return nil, errors.New("netgroup protected session retired")
	}
	return s.session.SearchBounded(ctx, request, MaxBytes)
}

// Read performs consecutive complete scans on one protected session. No
// snapshot or negative answer is retained in a protocol-specific cache.
func Read(ctx context.Context, session Session, baseDN, name string) ([]Triple, error) {
	if ctx == nil || session == nil || !ValidName(name) {
		return nil, invalid("netgroup source request")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	dc, identity := session.DC(), session.Identity()
	current := func() bool {
		return ctx.Err() == nil && session.IsMachine() && session.Current() &&
			dc != "" && identity != "" && session.DC() == dc && session.Identity() == identity
	}
	if !current() {
		return nil, sourceError(errors.New("protected netgroup session unavailable"))
	}
	base, err := ldap.ParseDN(baseDN)
	if err != nil || len(base.RDNs) == 0 {
		return nil, invalid("netgroup base_dn")
	}
	search := searcher{ctx, session}
	if err := verifySchema(search); err != nil {
		return nil, err
	}
	probe, err := search.Search(ldap.NewSearchRequest(baseDN, ldap.ScopeBaseObject, ldap.NeverDerefAliases,
		1, 0, false, "(objectClass=*)", []string{"objectClass"}, nil))
	if err != nil {
		return nil, sourceError(err)
	}
	if probe == nil || len(probe.Entries) != 1 || len(probe.Referrals) != 0 || probe.Entries[0] == nil {
		return nil, sourceError(errors.New("netgroup base coverage is unavailable"))
	}
	probeDN, err := ldap.ParseDN(probe.Entries[0].DN)
	if err != nil || !base.EqualFold(probeDN) || len(probe.Entries[0].GetEqualFoldAttributeValues("objectClass")) == 0 {
		return nil, invalid("netgroup source base")
	}
	executor := ldapquery.NewQueryExecutor(search, baseDN, PageSize).WithContext(ctx).
		WithInventoryBounds(MaxDefinitions, MaxBytes).WithStrictPaging()
	var previous [32]byte
	for scan := 0; scan < 4; scan++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if !current() {
			return nil, sourceError(errors.New("netgroup source changed before scan"))
		}
		entries, err := executor.SearchWithPaging(ldap.NewSearchRequest(baseDN, ldap.ScopeWholeSubtree,
			ldap.NeverDerefAliases, 0, 0, false, "(objectClass=nisNetgroup)",
			[]string{"objectClass", "objectGUID", "uSNChanged", "cn", "nisNetgroupTriple", "memberNisNetgroup"}, nil))
		if err != nil {
			return nil, sourceError(err)
		}
		records, err := parseEntries(entries, base)
		if err != nil {
			return nil, err
		}
		body, err := json.Marshal(records)
		if err != nil {
			return nil, sourceError(err)
		}
		hash := sha256.Sum256(body)
		if scan > 0 && previous == hash {
			definitions := make([]Definition, len(records))
			for i := range records {
				definitions[i] = records[i].Definition
			}
			result, err := Resolve(definitions, name)
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			if !current() {
				return nil, sourceError(errors.New("netgroup source retired during scan"))
			}
			return result, err
		}
		previous = hash
	}
	return nil, ErrUnstable
}

func parseEntries(entries []*ldap.Entry, base *ldap.DN) ([]sourceEntry, error) {
	result := make([]sourceEntry, 0, len(entries))
	dns, guids := map[string]bool{}, map[string]bool{}
	domain := ldapcache.DomainForDN(base.String())
	for _, entry := range entries {
		if entry == nil {
			return nil, invalid("netgroup entry")
		}
		dn, err := ldap.ParseDN(entry.DN)
		if err != nil || !base.EqualFold(dn) && !base.AncestorOfFold(dn) ||
			ldapcache.DomainForDN(entry.DN) != domain {
			return nil, invalid("netgroup entry DN")
		}
		attributes := map[string]bool{}
		for _, attribute := range entry.Attributes {
			if attribute == nil {
				return nil, invalid("netgroup attribute")
			}
			key := strings.ToLower(attribute.Name)
			if attributes[key] || !slices.Contains([]string{"objectclass", "objectguid", "usnchanged", "cn", "nisnetgrouptriple", "membernisnetgroup"}, key) {
				return nil, invalid("netgroup ranged/partial attribute")
			}
			attributes[key] = true
		}
		name, err := ldapattr.SingleAttribute(entry, "cn")
		if err != nil {
			return nil, err
		}
		classes := entry.GetEqualFoldAttributeValues("objectClass")
		if !slices.ContainsFunc(classes, func(class string) bool { return strings.EqualFold(class, "nisNetgroup") }) {
			return nil, invalid("netgroup objectClass")
		}
		guid := entry.GetEqualFoldRawAttributeValues("objectGUID")
		if len(guid) != 1 || len(guid[0]) != 16 || bytes.Equal(guid[0], make([]byte, 16)) {
			return nil, invalid("netgroup objectGUID")
		}
		usn, err := ldapattr.SingleAttribute(entry, "uSNChanged")
		if err != nil {
			return nil, err
		}
		if value, err := strconv.ParseUint(usn, 10, 64); err != nil || value == 0 {
			return nil, invalid("netgroup uSNChanged")
		}
		dnKey, guidKey := strings.ToLower(dn.String()), string(guid[0])
		if dns[dnKey] || guids[guidKey] {
			return nil, invalid("duplicate netgroup source identity")
		}
		dns[dnKey], guids[guidKey] = true, true
		record := sourceEntry{Definition: Definition{Name: name}, DN: dnKey, GUID: hex.EncodeToString(guid[0]), USN: usn}
		for _, value := range entry.GetEqualFoldAttributeValues("nisNetgroupTriple") {
			triple, err := ParseTriple(value)
			if err != nil {
				return nil, err
			}
			record.Triples = append(record.Triples, triple)
		}
		record.Members = slices.Clone(entry.GetEqualFoldAttributeValues("memberNisNetgroup"))
		slices.Sort(record.Members)
		slices.SortFunc(record.Triples, func(a, b Triple) int {
			return strings.Compare(a.Host+"\x00"+a.User+"\x00"+a.Domain, b.Host+"\x00"+b.User+"\x00"+b.Domain)
		})
		result = append(result, record)
	}
	slices.SortFunc(result, func(a, b sourceEntry) int { return strings.Compare(a.DN, b.DN) })
	return result, nil
}
