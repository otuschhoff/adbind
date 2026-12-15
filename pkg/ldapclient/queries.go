package ldapclient

import (
	"context"
	"errors"
	"fmt"
	"net"

	"github.com/otuschhoff/adbind/pkg/domaininfo"
	"github.com/otuschhoff/adbind/pkg/ldapattr"
	"github.com/otuschhoff/adbind/pkg/ldapquery"
	"github.com/otuschhoff/ldap/v3"
)

// GetUserByName retrieves user information from Active Directory by username.
// It searches for the user and returns POSIX attributes, generating defaults if needed.
func (c *ADClient) GetUserByName(username string) (*UserInfo, error) {
	user, err := c.queryExecutor.GetUserByName(username)
	if err != nil {
		return user, fmt.Errorf("look up user by name: %w", err)
	}
	return user, nil
}

// GetUserByUID retrieves user information from Active Directory by POSIX UID.
// Returns user details including username, home directory, and group memberships.
func (c *ADClient) GetUserByUID(uid uint32) (*UserInfo, error) {
	user, err := c.queryExecutor.GetUserByUID(uid)
	if err != nil {
		return user, fmt.Errorf("look up user by UID: %w", err)
	}
	return user, nil
}

// GetGroupByName retrieves group information from Active Directory by group name.
// Returns group details including GID, SID, and member list.
func (c *ADClient) GetGroupByName(groupname string) (*GroupInfo, error) {
	group, err := c.queryExecutor.GetGroupByName(groupname)
	if err != nil {
		return group, fmt.Errorf("look up group by name: %w", err)
	}
	return group, nil
}

// GetGroupByGID retrieves group information from Active Directory by POSIX GID.
// Returns group details including name, SID, and member DNs.
func (c *ADClient) GetGroupByGID(gid uint32) (*GroupInfo, error) {
	group, err := c.queryExecutor.GetGroupByGID(gid)
	if err != nil {
		return group, fmt.Errorf("look up group by GID: %w", err)
	}
	return group, nil
}

// ListUsers retrieves all user accounts from Active Directory.
// Returns a slice of UserInfo for all person objects with user class.
func (c *ADClient) ListUsers() ([]*UserInfo, error) {
	users, err := c.queryExecutor.ListUsers()
	if err != nil {
		return users, fmt.Errorf("list directory users: %w", err)
	}
	return users, nil
}

// ListGroups retrieves all group objects from Active Directory.
// Returns a slice of GroupInfo with name, GID, and member information.
func (c *ADClient) ListGroups() ([]*GroupInfo, error) {
	groups, err := c.queryExecutor.ListGroups()
	if err != nil {
		return groups, fmt.Errorf("list directory groups: %w", err)
	}
	return groups, nil
}

// CompletePOSIXUsers enumerates POSIX users under the supplied record and byte
// bounds without updating persistent object hints during the census.
func (c *ADClient) CompletePOSIXUsers(maxRecords, maxBytes int) ([]*UserInfo, error) {
	users, err := c.completeInventoryExecutor(maxRecords, maxBytes).ListUsers()
	if err != nil {
		return users, fmt.Errorf("enumerate bounded POSIX user inventory: %w", err)
	}
	return users, nil
}

// CompletePOSIXGroups enumerates POSIX groups under the supplied record and
// byte bounds without updating persistent object hints during the census.
func (c *ADClient) CompletePOSIXGroups(maxRecords, maxBytes int) ([]*GroupInfo, error) {
	groups, err := c.completeInventoryExecutor(maxRecords, maxBytes).ListGroups()
	if err != nil {
		return groups, fmt.Errorf("enumerate bounded POSIX group inventory: %w", err)
	}
	return groups, nil
}

func (c *ADClient) completeInventoryExecutor(maxRecords, maxBytes int) *ldapquery.QueryExecutor {
	searcher := newPersistentSearcher(c.logger, c.conn, c.serverHost, c.debugLDAP, c.metrics, c.cacheWriter)
	// A census must not invalidate its own source checkpoint on every page.
	// Point reads still populate and validate the existing identity cache.
	searcher.noCacheWrites = true
	return c.queryExecutor.WithSearcher(searcher).WithContext(c.ctx).WithInventoryBounds(maxRecords, maxBytes)
}

func (c *ADClient) searchWithPaging(searchRequest *ldap.SearchRequest) ([]*ldap.Entry, error) {
	entries, err := c.queryExecutor.SearchWithPaging(searchRequest)
	if err != nil {
		return entries, fmt.Errorf("page through directory search results: %w", err)
	}
	return entries, nil
}

// SearchWithPaging collects LDAP entries using the configured page size
// under one operation timeout for the entire search.
func (c *ADClient) SearchWithPaging(searchRequest *ldap.SearchRequest) ([]*ldap.Entry, error) {
	return c.searchWithPaging(searchRequest)
}

func (c *ADClient) entryToUserInfo(entry *ldap.Entry) (*UserInfo, error) {
	user, err := ldapattr.EntryToUserInfo(entry)
	if err != nil {
		return user, fmt.Errorf("decode directory user entry: %w", err)
	}
	return user, nil
}

func (c *ADClient) entryToGroupInfo(entry *ldap.Entry) (*GroupInfo, error) {
	group, err := ldapattr.EntryToGroupInfo(entry)
	if err != nil {
		return group, fmt.Errorf("decode directory group entry: %w", err)
	}
	return group, nil
}

// GetNetbiosName retrieves the NetBIOS domain name from AD configuration.
func (c *ADClient) GetNetbiosName() (string, error) {
	name, err := c.domainInfo.GetNetBIOSName()
	if err != nil {
		return name, fmt.Errorf("read ldap netbios domain name: %w", err)
	}
	return name, nil
}

// GetDomainGUID retrieves the domain object GUID for the provided DNS domain.
// If dnsDomain is empty, it defaults to the client's base DN domain.
func (c *ADClient) GetDomainGUID(dnsDomain string) (string, error) {
	baseDN := c.baseDN
	if dnsDomain != "" {
		baseDN = domaininfo.DomainToBaseDN(dnsDomain)
	}
	guid, err := c.domainInfo.GetDomainGUID(baseDN)
	if err != nil {
		return guid, fmt.Errorf("read ldap domain guid: %w", err)
	}
	return guid, nil
}

// GetForestName retrieves the forest root DNS name via rootDSE.
func (c *ADClient) GetForestName() (string, error) {
	name, err := c.domainInfo.GetForestName()
	if err != nil {
		return name, fmt.Errorf("read ldap forest name: %w", err)
	}
	return name, nil
}

// ListSites returns the Active Directory site names from the configuration partition.
func (c *ADClient) ListSites() ([]string, error) {
	sites, err := c.siteQuery.ListSites()
	if err != nil {
		return sites, fmt.Errorf("list ldap site names: %w", err)
	}
	return sites, nil
}

// ListSiteSubnets returns all AD site subnet mappings.
func (c *ADClient) ListSiteSubnets() ([]SiteSubnet, error) {
	subnets, err := c.siteQuery.ListSiteSubnets()
	if err != nil {
		return subnets, fmt.Errorf("list ldap site subnets: %w", err)
	}
	return subnets, nil
}

// DetectClientSiteBySubnet determines the client site by matching the IP to known subnets.
func (c *ADClient) DetectClientSiteBySubnet(ip net.IP) (string, error) {
	site, err := c.siteQuery.DetectClientSiteBySubnet(ip)
	if err != nil {
		return site, fmt.Errorf("match client subnet to ldap site: %w", err)
	}
	return site, nil
}

// GetClientSiteName retrieves the client's site name via rootDSE.
func (c *ADClient) GetClientSiteName() (string, error) {
	site, err := c.siteQuery.GetClientSiteName()
	if err != nil {
		return site, fmt.Errorf("read client site from ldap rootdse: %w", err)
	}
	return site, nil
}

// GetClientSiteWithFallback attempts to detect the client's site using multiple methods:
// 1. CLDAP ping to the connected DC (UDP-based, fastest, least invasive)
// 2. LDAP rootDSE query (TCP-based, more reliable but slower)
//
// The CLDAP method sends a NETLOGON ping which tells the DC to identify the client's
// site based on the client's source IP address. This is how Windows clients typically
// detect their site.
//
// The LDAP fallback queries the msDS-SiteName attribute which represents where this
// AD client connection endpoint is located (not necessarily the client's actual site).
// clientAddr optionally binds a local source IP; caller cancellation is terminal,
// while a CLDAP-only timeout may still fall back to LDAP.
func (c *ADClient) GetClientSiteWithFallback(clientAddr string) (string, string, error) {
	ping := func(ctx context.Context, dcAddr, clientAddr string) (*NetlogonResponse, error) {
		return CLDAPPingWithResolver(ctx, c.logger, dcAddr, clientAddr, c.resolver)
	}
	return c.getClientSiteWithFallback(clientAddr, ping)
}

func (c *ADClient) getClientSiteWithFallback(clientAddr string, ping func(context.Context, string, string) (*NetlogonResponse, error)) (string, string, error) {
	if c == nil {
		return "", "", errors.New("site detection requires an AD client")
	}
	ctx := c.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return "", "", fmt.Errorf("start client site detection: %w", err)
	}
	var cldapErr error
	// Try CLDAP via the parent ADClient's connection to the server
	if c.serverHost != "" {
		response, err := ping(ctx, c.serverHost, clientAddr)
		if canceled := ctx.Err(); canceled != nil {
			return "", "", fmt.Errorf("detect client site through CLDAP: %w", canceled)
		}
		site := ""
		if err == nil {
			site, err = cldapClientSite(response)
		}
		if err == nil && site != "" {
			return "CLDAP", site, nil
		}
		cldapErr = err
		// Log CLDAP attempt but continue to LDAP fallback
		c.logger.Infof("CLDAP site detection failed: %v, falling back to LDAP", err)
	}

	// Fallback to LDAP via sitequery package
	if c.siteQuery == nil {
		return "", "", errors.Join(cldapErr, errors.New("LDAP site query unavailable"))
	}
	method, site, err := c.siteQuery.GetClientSiteWithFallback(c.serverHost, clientAddr)
	if canceled := ctx.Err(); canceled != nil {
		return "", "", fmt.Errorf("detect client site through LDAP: %w", canceled)
	}
	if err != nil {
		return "", "", errors.Join(cldapErr, err)
	}
	return method, site, nil
}

// GetDomainSID retrieves the domain SID from the base DN entry.
func (c *ADClient) GetDomainSID() (string, error) {
	sid, err := c.domainSID.GetDomainSID()
	if err != nil {
		return sid, fmt.Errorf("read ldap domain sid: %w", err)
	}
	return sid, nil
}

// GetComputerSID retrieves the SID for the joined computer account.
func (c *ADClient) GetComputerSID(hostname string) (string, error) {
	sid, err := c.domainSID.GetComputerSID(hostname)
	if err != nil {
		return sid, fmt.Errorf("read ldap computer account sid: %w", err)
	}
	return sid, nil
}

// extractSID converts binary SID to string representation
func (c *ADClient) extractSID(sidBytes string) string {
	return ldapattr.ExtractSID(sidBytes)
}

// GetUserGroups returns all groups that a user is a member of.
// It queries the memberOf attribute and returns GIDs for POSIX-enabled groups only.
func (c *ADClient) GetUserGroups(username string) ([]uint32, error) {
	groups, err := c.sidLookup.GetUserGroups(username)
	if err != nil {
		return groups, fmt.Errorf("look up user group memberships: %w", err)
	}
	return groups, nil
}

// GetUserBySID looks up user information by Windows SID.
func (c *ADClient) GetUserBySID(sid string) (*UserInfo, error) {
	userInfo, err := c.sidLookup.GetUserBySID(sid)
	if err != nil {
		return nil, fmt.Errorf("lookup directory user by sid: %w", err)
	}
	return userInfo, nil
}

// GetUserSIDsBySID returns full SID membership for a user SID (user SID + token group SIDs).
func (c *ADClient) GetUserSIDsBySID(sid string) ([]string, error) {
	sids, err := c.sidLookup.GetUserSIDsBySID(sid)
	if err != nil {
		return sids, fmt.Errorf("look up user SID memberships: %w", err)
	}
	return sids, nil
}

// GetUserAliasSIDsBySID returns only alias SID memberships for a user SID.
func (c *ADClient) GetUserAliasSIDsBySID(sid string) ([]string, error) {
	sids, err := c.sidLookup.GetUserAliasSIDsBySID(sid)
	if err != nil {
		return sids, fmt.Errorf("look up user alias SID memberships: %w", err)
	}
	return sids, nil
}

// LookupSID converts a Windows SID string to a name.
// Returns the account name and type (1=user, 2=group).
func (c *ADClient) LookupSID(sid string) (string, int, error) {
	name, accountType, err := c.sidLookup.LookupSID(sid)
	if err != nil {
		return name, accountType, fmt.Errorf("look up account by SID: %w", err)
	}
	return name, accountType, nil
}

// LookupName converts an account name to a Windows SID string.
// Searches for both users and groups.
func (c *ADClient) LookupName(name string) (string, int, error) {
	sid, accountType, err := c.sidLookup.LookupName(name)
	if err != nil {
		return sid, accountType, fmt.Errorf("resolve account name to SID: %w", err)
	}
	return sid, accountType, nil
}

// SIDToUID converts a Windows SID to a Unix UID.
// Requires an explicit, unique uidNumber attribute.
func (c *ADClient) SIDToUID(sid string) (uint32, error) {
	uid, err := c.sidMapper.SIDToUID(sid)
	if err != nil {
		return uid, fmt.Errorf("map SID to UID: %w", err)
	}
	return uid, nil
}

// SIDToGID converts a Windows SID to a Unix GID.
// Requires an explicit, unique gidNumber attribute.
func (c *ADClient) SIDToGID(sid string) (uint32, error) {
	gid, err := c.sidMapper.SIDToGID(sid)
	if err != nil {
		return gid, fmt.Errorf("map SID to GID: %w", err)
	}
	return gid, nil
}

// UIDToSID converts a Unix UID to a Windows SID.
// This looks up the user by uidNumber and returns their objectSid.
func (c *ADClient) UIDToSID(uid uint32) (string, error) {
	sid, err := c.sidMapper.UIDToSID(uid)
	if err != nil {
		return sid, fmt.Errorf("map UID to SID: %w", err)
	}
	return sid, nil
}

// GIDToSID converts a Unix GID to a Windows SID.
// This looks up the group by gidNumber and returns their objectSid.
func (c *ADClient) GIDToSID(gid uint32) (string, error) {
	sid, err := c.sidMapper.GIDToSID(gid)
	if err != nil {
		return sid, fmt.Errorf("map GID to SID: %w", err)
	}
	return sid, nil
}

// ListTrustedDomains returns trusted domain details from Active Directory.
func (c *ADClient) ListTrustedDomains() ([]TrustedDomainInfo, error) {
	trustedDomains, err := c.trustDomain.ListTrustedDomains()
	if err != nil {
		return nil, fmt.Errorf("read directory trusts for domain inventory: %w", err)
	}
	// Convert trustdomain.TrustedDomainInfo to ldapclient.TrustedDomainInfo
	result := make([]TrustedDomainInfo, len(trustedDomains))
	for i, td := range trustedDomains {
		result[i] = TrustedDomainInfo{
			Domain:    td.Domain,
			DNSDomain: td.DNSDomain,
			SID:       td.SID,
			TrustType: td.TrustType,
			Inbound:   td.Inbound,
			Outbound:  td.Outbound,
			Forest:    td.Forest,
			Online:    td.Online,
		}
	}
	return result, nil
}
