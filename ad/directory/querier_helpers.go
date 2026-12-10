package directory

import (
	"context"
	"fmt"

	adldap "github.com/otuschhoff/adbind/ad/ldap"
	"github.com/otuschhoff/adbind/ad/secdesc"
)

// ReadDomainMetadataQuery is the [Querier] equivalent of [ReadDomainMetadata].
func ReadDomainMetadataQuery(ctx context.Context, q Querier, rootDSE RootDSEMetadata) (DomainMetadata, error) {
	if isNilInterface(q) {
		return DomainMetadata{}, fmt.Errorf("domain metadata read: %w: querier required", ErrMalformed)
	}
	return ReadDomainMetadata(ctx, querierSearcher{querier: q}, rootDSE)
}

// ListDomainControllersQuery is the [Querier] equivalent of [ListDomainControllers].
func ListDomainControllersQuery(ctx context.Context, q Querier, domainBase string) ([]DomainController, error) {
	if isNilInterface(q) {
		return nil, fmt.Errorf("domain controller list: %w: querier required", ErrMalformed)
	}
	return ListDomainControllers(ctx, querierSearcher{querier: q}, domainBase)
}

// ListDomainControllersWithSitesQuery is the [Querier] equivalent of
// [ListDomainControllersWithSites].
func ListDomainControllersWithSitesQuery(
	ctx context.Context,
	q Querier,
	domainBase, configNamingContext string,
) ([]DomainController, error) {
	if isNilInterface(q) {
		return nil, fmt.Errorf("domain controller list: %w: querier required", ErrMalformed)
	}
	return ListDomainControllersWithSites(ctx, querierSearcher{querier: q}, domainBase, configNamingContext)
}

// EffectiveGroupUsersQuery is the [Querier] equivalent of [EffectiveGroupUsers].
func EffectiveGroupUsersQuery(
	ctx context.Context,
	q Querier,
	domainBase, groupDN string,
	groupSID secdesc.SID,
	opts MembershipOptions,
) ([]*adldap.Entry, bool, error) {
	if isNilInterface(q) {
		return nil, false, fmt.Errorf("effective group users: %w: querier required", ErrMalformed)
	}
	return EffectiveGroupUsers(ctx, querierSearcher{querier: q}, domainBase, groupDN, groupSID, opts)
}

// EffectiveUserGroupsQuery is the [Querier] equivalent of [EffectiveUserGroups].
func EffectiveUserGroupsQuery(
	ctx context.Context,
	q Querier,
	domainBase, userDN string,
	userSID secdesc.SID,
	primaryGroupID uint32,
	opts MembershipOptions,
) ([]*adldap.Entry, bool, error) {
	if isNilInterface(q) {
		return nil, false, fmt.Errorf("effective user groups: %w: querier required", ErrMalformed)
	}
	return EffectiveUserGroups(ctx, querierSearcher{querier: q}, domainBase, userDN, userSID, primaryGroupID, opts)
}

// ReadTokenGroupsQuery is the [Querier] equivalent of [ReadTokenGroups].
func ReadTokenGroupsQuery(ctx context.Context, q Querier, dn string) ([]secdesc.SID, error) {
	if isNilInterface(q) {
		return nil, fmt.Errorf("read tokenGroups: %w: querier required", ErrMalformed)
	}
	return ReadTokenGroups(ctx, querierSearcher{querier: q}, dn)
}

// ResolveSIDsQuery is the [Querier] equivalent of [ResolveSIDs].
func ResolveSIDsQuery(
	ctx context.Context,
	q Querier,
	domainBase string,
	sids []secdesc.SID,
	attrs []string,
) (map[string]*adldap.Entry, error) {
	if isNilInterface(q) {
		return nil, fmt.Errorf("resolve sids: %w: querier required", ErrMalformed)
	}
	return ResolveSIDs(ctx, querierSearcher{querier: q}, domainBase, sids, attrs)
}

// ReadSecurityDescriptorQuery is the [Querier] equivalent of
// [ReadSecurityDescriptor].
func ReadSecurityDescriptorQuery(
	ctx context.Context,
	q Querier,
	dn string,
	sdFlags int32,
) (secdesc.SecurityDescriptor, error) {
	if isNilInterface(q) {
		return secdesc.SecurityDescriptor{}, fmt.Errorf("read security descriptor: %w: querier required", ErrMalformed)
	}
	return ReadSecurityDescriptor(ctx, querierSearcher{querier: q}, dn, sdFlags)
}

// ReadRangedValuesQuery is the [Querier] equivalent of [ReadRangedValues].
func ReadRangedValuesQuery(
	ctx context.Context,
	q Querier,
	entry *adldap.Entry,
	attrName string,
	opts RangedOptions,
) ([]string, error) {
	if isNilInterface(q) {
		return nil, fmt.Errorf("ranged read inputs required: %w", ErrMalformed)
	}
	return ReadRangedValues(ctx, querierSearcher{querier: q}, entry, attrName, opts)
}
