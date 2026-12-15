package domain

import (
	"context"
	"fmt"
	"strconv"
	"strings"

	"github.com/otuschhoff/adbind/ad/schema"
	"github.com/otuschhoff/adbind/pkg/domaininfo"
	"github.com/otuschhoff/adbind/pkg/identityquery"
	"github.com/otuschhoff/adbind/pkg/ldapattr"
	"github.com/otuschhoff/ldap/v3"
)

const (
	maxNativeMembershipSIDs = 4096
	nativeMembershipSeconds = 20
)

// NativeUserSIDs reads a computed AD token, not memberOf (which omits the
// primary group and nested memberships). Expanded mode additionally proves
// aliases in this AD domain; no host-local SAM/builtin memberships are invented.
// The legacy SID handler retains its separate provider and projection.
func (d *Domain) NativeUserSIDs(sid string, domainGroupsOnly bool) ([]string, error) {
	if err := d.queryContext().Err(); err != nil {
		return nil, fmt.Errorf("start native user membership lookup: %w", err)
	}
	canonical, err := ldapattr.CanonicalSID(sid)
	if err != nil {
		return nil, fmt.Errorf("validate user SID for membership lookup: %w", err)
	}
	session, err := d.BorrowMachineReadSession()
	if err != nil {
		return nil, err
	}
	defer session.Close()
	search := func(request *ldap.SearchRequest) (*ldap.SearchResult, error) {
		return session.Search(d.queryContext(), request)
	}
	result, err := readNativeUserMembership(d.queryContext(), domaininfo.DomainToBaseDN(d.dnsDomain), canonical, domainGroupsOnly, search)
	if !session.Current() {
		return nil, identityChanged()
	}
	if err != nil {
		return nil, err
	}
	return result, nil
}

func readNativeUserMembership(ctx context.Context, base, sid string, domainOnly bool, search nativeMembershipSearch) ([]string, error) {
	token, err := readNativeUserToken(ctx, base, sid, search)
	if err != nil || domainOnly {
		return token, err
	}
	aliases, err := readNativeAliases(ctx, base, sid[:strings.LastIndexByte(sid, '-')], token, search)
	if err != nil {
		return nil, err
	}
	seen := make(map[string]bool, len(token))
	for _, sid := range token {
		seen[sid] = true
	}
	for _, alias := range aliases {
		if !seen[alias] {
			if len(token) == maxNativeMembershipSIDs {
				return nil, membershipTooLarge()
			}
			seen[alias] = true
			token = append(token, alias)
		}
	}
	if err := ctx.Err(); err != nil {
		return token, fmt.Errorf("finish native token SID lookup: %w", err)
	}
	return token, nil
}

func readNativeUserToken(ctx context.Context, base, sid string, search func(*ldap.SearchRequest) (*ldap.SearchResult, error)) ([]string, error) {
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("read native user membership: %w", err)
	}
	result, err := search(ldap.NewSearchRequest(base, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases,
		2, nativeMembershipSeconds, false, "(&(objectClass=user)(!(objectClass=computer))(objectSid="+ldap.EscapeFilter(sid)+"))",
		[]string{schema.AttrObjectSID, attrObjectClass}, nil))
	if err != nil {
		return nil, err
	}
	user, err := ldapattr.EntryFromResult(result, schema.AttrObjectSID)
	if err != nil {
		return nil, fmt.Errorf("select user for token lookup: %w", err)
	}
	if identityErr := nativeTokenIdentity(user, sid, base); identityErr != nil {
		return nil, identityErr
	}
	if contextErr := ctx.Err(); contextErr != nil {
		return nil, fmt.Errorf("validate native membership read: %w", contextErr)
	}
	result, err = search(ldap.NewSearchRequest(user.DN, ldap.ScopeBaseObject, ldap.NeverDerefAliases,
		2, nativeMembershipSeconds, false, "(objectClass=*)",
		[]string{schema.AttrObjectSID, attrObjectClass, attrPrimaryGroupID, "tokenGroups"}, nil))
	if err != nil {
		return nil, err
	}
	token, err := ldapattr.EntryFromResult(result, "tokenGroups")
	if err != nil {
		return nil, fmt.Errorf("select user token entry: %w", err)
	}
	if identityErr := nativeTokenIdentity(token, sid, base); identityErr != nil {
		return nil, identityErr
	}
	expected, _ := ldap.ParseDN(user.DN)
	actual, _ := ldap.ParseDN(token.DN)
	if !expected.EqualFold(actual) {
		return nil, &ldapattr.MappingError{Attribute: attrDistinguishedName, Kind: ldapattr.ErrInvalidMapping}
	}
	sids, err := decodeNativeUserToken(token, sid)
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("resolve native membership SID: %w", err)
	}
	return sids, nil
}

func nativeTokenPrimarySID(token *ldap.Entry, sid string) (string, error) {
	if rangeErr := ldapattr.RejectRangedAttributes(token, "tokenGroups", attrPrimaryGroupID); rangeErr != nil {
		return "", fmt.Errorf("check membership token completeness: %w", rangeErr)
	}
	primary, err := ldapattr.SingleAttribute(token, attrPrimaryGroupID)
	if err != nil {
		return "", fmt.Errorf("read primary group from user token: %w", err)
	}
	for _, ch := range primary {
		if ch < '0' || ch > '9' {
			return "", &ldapattr.MappingError{Attribute: attrPrimaryGroupID, Kind: ldapattr.ErrInvalidMapping}
		}
	}
	rid, err := strconv.ParseUint(primary, 10, 32)
	if err != nil || rid == 0 {
		return "", &ldapattr.MappingError{Attribute: attrPrimaryGroupID, Kind: ldapattr.ErrInvalidMapping}
	}
	primarySID, err := ldapattr.CanonicalSID(sid[:strings.LastIndexByte(sid, '-')+1] + strconv.FormatUint(rid, 10))
	if err != nil || primarySID == sid {
		return "", &ldapattr.MappingError{Attribute: attrPrimaryGroupID, Kind: ldapattr.ErrInvalidMapping}
	}
	return primarySID, nil
}

func decodeNativeUserToken(token *ldap.Entry, sid string) ([]string, error) {
	primarySID, err := nativeTokenPrimarySID(token, sid)
	if err != nil {
		return nil, err
	}
	// A missing computed attribute can indicate unavailable GC expansion. It is
	// not proof that the user has no supplementary memberships.
	attribute, err := membershipAttribute(token, "tokenGroups")
	if err != nil {
		return nil, err
	}
	if attribute == nil {
		return nil, &ldapattr.MappingError{Attribute: "tokenGroups", Kind: ldapattr.ErrMissingMapping}
	}
	values := attribute.Values
	if raw := attribute.ByteValues; len(raw) != 0 {
		values = make([]string, len(raw))
		for i, value := range raw {
			values[i] = string(value)
		}
	}
	if len(values) > maxNativeMembershipSIDs-2 {
		return nil, &identityquery.Error{Code: identityquery.TooLarge, Cause: ldapattr.ErrInvalidMapping}
	}
	sids := []string{sid, primarySID}
	seen := map[string]bool{sid: true, primarySID: true}
	for _, value := range values {
		canonical, err := ldapattr.CanonicalSID(value)
		if err != nil {
			return nil, fmt.Errorf("decode group SID in user token: %w", err)
		}
		if !seen[canonical] {
			seen[canonical] = true
			sids = append(sids, canonical)
		}
	}
	return sids, nil
}

func nativeTokenIdentity(entry *ldap.Entry, sid, base string) error {
	if _, err := membershipAttribute(entry, attrObjectClass); err != nil {
		return err
	}
	actualSID, err := ldapattr.EntrySID(entry)
	if err != nil {
		return fmt.Errorf("verify token owner's SID: %w", err)
	}
	dn, dnErr := ldap.ParseDN(entry.DN)
	owner, ownerErr := ldap.ParseDN(base)
	if actualSID != sid || dnErr != nil || ownerErr != nil || !owner.AncestorOfFold(dn) ||
		!containsFold(entry.GetEqualFoldAttributeValues(attrObjectClass), objectClassUser) ||
		containsFold(entry.GetEqualFoldAttributeValues(attrObjectClass), "computer") {
		return &ldapattr.MappingError{Attribute: schema.AttrObjectSID, Kind: ldapattr.ErrInvalidMapping}
	}
	return nil
}
