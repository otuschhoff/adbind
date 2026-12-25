package netgroup

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"unicode"

	"github.com/otuschhoff/adbind/pkg/directoryquery"
	"github.com/otuschhoff/adbind/pkg/ldapattr"
	"github.com/otuschhoff/adbind/pkg/logging"
	"github.com/otuschhoff/ldap/v3"
)

const (
	attrCN             = "cn"
	attrNetgroupTriple = "nisNetgroupTriple"
	attrMemberNetgroup = "memberNisNetgroup"
)

// Session exposes the protected directory lifecycle needed for a netgroup census.
type Session = directoryquery.Session

// Read shares the protected complete census with other directory query families.
// It never retains a protocol-specific object or negative cache.
func Read(ctx context.Context, appLogger *logging.Logger, session Session, baseDN, name string) ([]Triple, error) {
	if ctx == nil || session == nil || !ValidName(name) ||
		len(baseDN) > directoryquery.MaxDNBytes || strings.ContainsFunc(baseDN, unicode.IsControl) {
		return nil, invalid("netgroup source request")
	}
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("start netgroup projection: %w", err)
	}
	base, err := ldap.ParseDN(baseDN)
	if err != nil || len(base.RDNs) == 0 {
		return nil, invalid("netgroup base_dn")
	}
	dc, identity := session.DC(), session.Identity()
	if !session.Current() || !session.IsMachine() || dc == "" || identity == "" {
		return nil, sourceError(errors.New("netgroup source requires a current protected machine session"))
	}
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
	name, err := ldapattr.SingleAttribute(entry, attrCN)
	if err != nil {
		return Definition{}, fmt.Errorf("read netgroup name: %w", err)
	}
	rawTriples := entry.GetEqualFoldAttributeValues(attrNetgroupTriple)
	if len(rawTriples) > MaxBytes/tripleOverheadBytes {
		return Definition{}, ErrTooLarge
	}
	rawMembers := entry.GetEqualFoldAttributeValues(attrMemberNetgroup)
	if len(rawMembers) > MaxBytes/memberOverheadBytes {
		return Definition{}, ErrTooLarge
	}
	// Resolve deduplicates and sorts the final flattened closure, so per-entry
	// sorting is unnecessary here.
	definition := Definition{
		Name:    name,
		Triples: make([]Triple, 0, len(rawTriples)),
		Members: slices.Clone(rawMembers),
	}
	for _, value := range rawTriples {
		triple, parseErr := ParseTriple(value)
		if parseErr != nil {
			return Definition{}, parseErr
		}
		definition.Triples = append(definition.Triples, triple)
	}
	return definition, nil
}
