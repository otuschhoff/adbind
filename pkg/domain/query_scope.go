package domain

import (
	"context"
	"fmt"
	"strings"
	"time"

	adldap "github.com/otuschhoff/adbind/ad/ldap"
	"github.com/otuschhoff/adbind/ad/schema"
	"github.com/otuschhoff/adbind/pkg/ldapattr"
	"github.com/otuschhoff/adbind/pkg/ldapcache"
	"github.com/otuschhoff/adbind/pkg/ldapclient"
	"github.com/otuschhoff/ldap/v3"
)

// QueryFence detects store replacement, writes and cache-policy changes across
// a composed read. It never holds a persistence transaction during client I/O.
func (d *Domain) QueryFence() func() error {
	check, err := d.QueryCheckpoint(d.queryContext())
	return func() error {
		if err != nil {
			return err
		}
		return check(d.queryContext())
	}
}

// QueryCheckpoint outlives a single request without retaining its context.
// Validation uses the context passed to the returned check and preserves both
// its cancellation status and cause.
func (d *Domain) QueryCheckpoint(ctx context.Context) (func(context.Context) error, error) {
	owner := d.domainState
	store := d.identityStore()
	revision, policy := store.Revision(), owner.LDAPCacheState().QueryRevision()
	snapshot, err := d.identitySnapshot(ctx)
	if err != nil {
		return nil, err
	}
	if snapshot == nil {
		return nil, identityChanged()
	}
	expires := snapshot.expires
	return func(ctx context.Context) error {
		if err := ldapContextError(ctx); err != nil {
			return err
		}
		if store != owner.identityStore() || revision%2 != 0 || revision != store.Revision() || policy != owner.LDAPCacheState().QueryRevision() {
			return fmt.Errorf("%w: %w", ldapattr.ErrIdentityChanged, ldapattr.ErrInvalidMapping)
		}
		if !time.Now().Before(expires) {
			return identityChanged()
		}
		return nil
	}, nil
}

// ResolveMemberName is the strict public-query alternative to the best-effort
// DN hint API. Nested groups and unresolved/foreign members are not dropped.
func (d *Domain) ResolveMemberName(dn string) (string, error) {
	ctx := d.queryContext()
	if contextErr := ldapContextError(ctx); contextErr != nil {
		return "", contextErr
	}
	parsed, err := adldap.ParseDN(dn)
	if err != nil || len(parsed.RDNs()) == 0 || !strings.EqualFold(ldapcache.DomainForDN(dn), d.dnsDomain) {
		return "", &ldapattr.MappingError{Attribute: attrMember, Kind: ldapattr.ErrInvalidMapping}
	}
	record, found, err := d.LDAPCacheState().LoadObjectRecordByDNFromStoreContext(ctx, d.identityStore(), dn, d.cfg.Metrics)
	if err != nil {
		return "", fmt.Errorf("member record: %w", withIdentityStoreContextCause(ctx, err))
	}
	if found {
		return validatedMemberName(ctx, parsed, recordToEntry(record))
	}
	read, readErr := withLDAPFailoverTimed(d, "member name lookup", "", func(client *ldapclient.ADClient) (string, error) {
		result, err := client.Search(ldap.NewSearchRequest(dn, ldap.ScopeBaseObject, ldap.NeverDerefAliases,
			0, 0, false, "(objectClass=*)", []string{attrObjectClass, schema.AttrSAMAccountName}, nil))
		if err != nil {
			return "", fmt.Errorf("query group member by DN: %w", err)
		}
		entry, err := ldapattr.EntryFromResult(result, attrMember)
		if err != nil {
			return "", fmt.Errorf("select group member from DN lookup: %w", err)
		}
		return validatedMemberName(ctx, parsed, entry)
	})
	return read.value, readErr
}

func validatedMemberName(ctx context.Context, parsed *adldap.DN, entry *ldap.Entry) (string, error) {
	if err := ldapContextError(ctx); err != nil {
		return "", err
	}
	if entry == nil {
		return "", &ldapattr.MappingError{Attribute: attrMember, Kind: ldapattr.ErrInvalidMapping}
	}
	actual, err := adldap.ParseDN(entry.DN)
	if err != nil || !actual.EqualFold(parsed) ||
		!containsFold(entry.GetEqualFoldAttributeValues(attrObjectClass), objectClassUser) ||
		containsFold(entry.GetEqualFoldAttributeValues(attrObjectClass), "computer") {
		return "", &ldapattr.MappingError{Attribute: attrMember, Kind: ldapattr.ErrInvalidMapping}
	}
	name, err := ldapattr.SingleAttribute(entry, schema.AttrSAMAccountName)
	if err != nil {
		return "", fmt.Errorf("read member account name: %w", err)
	}
	if strings.TrimSpace(name) == "" {
		return "", &ldapattr.MappingError{Attribute: schema.AttrSAMAccountName, Kind: ldapattr.ErrInvalidMapping}
	}
	name = strings.ToLower(name)
	if err := ldapContextError(ctx); err != nil {
		return "", err
	}
	return name, nil
}
