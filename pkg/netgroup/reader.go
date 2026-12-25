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
	records, err := directoryquery.Read(ctx, appLogger, session, baseDN, profile, projectDefinition)
	if err != nil {
		return nil, sourceError(err)
	}
	result, err := Resolve(records, name)
	if ctxErr := ctx.Err(); ctxErr != nil {
		return nil, fmt.Errorf("complete netgroup projection: %w", ctxErr)
	}
	if !session.Current() || !session.IsMachine() || session.DC() != dc || session.Identity() != identity {
		return nil, sourceError(errors.New("netgroup source retired during projection"))
	}
	return result, err
}

func projectDefinition(entry *ldap.Entry) (Definition, error) {
	if entry == nil {
		return Definition{}, invalid("netgroup entry")
	}
	name, err := ldapattr.SingleAttribute(entry, "cn")
	if err != nil {
		return Definition{}, fmt.Errorf("read netgroup name: %w", err)
	}
	rawTriples := entry.GetEqualFoldAttributeValues("nisNetgroupTriple")
	definition := Definition{
		Name:    name,
		Triples: make([]Triple, 0, len(rawTriples)),
		Members: slices.Clone(entry.GetEqualFoldAttributeValues("memberNisNetgroup")),
	}
	for _, value := range rawTriples {
		triple, err := ParseTriple(value)
		if err != nil {
			return Definition{}, err
		}
		definition.Triples = append(definition.Triples, triple)
	}
	slices.Sort(definition.Members)
	slices.SortFunc(definition.Triples, compareTriple)
	return definition, nil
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
