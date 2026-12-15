package netgroup

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/otuschhoff/adbind/pkg/directoryquery"
	"github.com/otuschhoff/adbind/pkg/ldapattr"
	"github.com/otuschhoff/adbind/pkg/logging"
	"github.com/otuschhoff/ldap/v3"
)

// Session exposes the protected directory lifecycle needed for a netgroup census.
type Session = directoryquery.Session

type sourceEntry struct {
	Definition
	DN, GUID, USN string
}

// Read shares the protected complete census with other directory query families.
// It never retains a protocol-specific object or negative cache.
func Read(ctx context.Context, appLogger *logging.Logger, session Session, baseDN, name string) ([]Triple, error) {
	if ctx == nil || session == nil || !ValidName(name) || len(baseDN) > directoryquery.MaxDNBytes {
		return nil, invalid("netgroup source request")
	}
	base, err := ldap.ParseDN(baseDN)
	if err != nil || len(base.RDNs) == 0 {
		return nil, invalid("netgroup base_dn")
	}
	dc, identity := session.DC(), session.Identity()
	profile := sourceProfile()
	records, err := directoryquery.Read(ctx, appLogger, session, baseDN, profile, func(entry *ldap.Entry) (sourceEntry, error) {
		records, parseErr := parseEntries([]*ldap.Entry{entry}, base, profile)
		if parseErr != nil {
			return sourceEntry{}, parseErr
		}
		return records[0], nil
	})
	if err != nil {
		return nil, sourceError(err)
	}
	definitions := make([]Definition, len(records))
	for i := range records {
		definitions[i] = records[i].Definition
	}
	result, err := Resolve(definitions, name)
	if ctxErr := ctx.Err(); ctxErr != nil {
		return nil, fmt.Errorf("complete netgroup projection: %w", ctxErr)
	}
	if !session.Current() || !session.IsMachine() || session.DC() != dc || session.Identity() != identity {
		return nil, sourceError(errors.New("netgroup source retired during projection"))
	}
	return result, err
}

func parseEntries(entries []*ldap.Entry, base *ldap.DN, profile directoryquery.Profile) ([]sourceEntry, error) {
	result := make([]sourceEntry, 0, len(entries))
	dns, guids := map[string]bool{}, map[string]bool{}
	for _, entry := range entries {
		id, err := directoryquery.ValidateEntry(entry, base, profile)
		if err != nil {
			return nil, fmt.Errorf("validate netgroup source identity: %w", err)
		}
		if dns[id.DN] || guids[id.GUID] {
			return nil, invalid("duplicate netgroup source identity")
		}
		dns[id.DN], guids[id.GUID] = true, true
		name, err := ldapattr.SingleAttribute(entry, "cn")
		if err != nil {
			return nil, fmt.Errorf("read netgroup name: %w", err)
		}
		record := sourceEntry{Definition: Definition{Name: name}, DN: id.DN, GUID: id.GUID, USN: id.USN}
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
