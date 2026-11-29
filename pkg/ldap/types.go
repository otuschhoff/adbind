// Package ldap provides Active Directory LDAP query functionality.
// It abstracts go-ldap operations and integrates DNS and Kerberos subsystems.
package ldap

import (
	"net"
	"time"

	"github.com/go-ldap/ldap/v3"

	"github.com/otuschhoff/adbind/pkg/ldapattr"
)

// Searcher handles basic LDAP search operations on a borrowed connection.
type Searcher interface {
	// Search executes a single search with a 30-second budget.
	Search(req *ldap.SearchRequest) ([]*ldap.Entry, error)

	// SearchWithContext sets the response wait budget for a single search.
	// A nonpositive timeout expires before dispatch. The timeout does not
	// change the borrowed connection's socket deadlines or abort its writes.
	SearchWithContext(req *ldap.SearchRequest, timeout time.Duration) ([]*ldap.Entry, error)
}

// UserSearcher handles user-specific LDAP operations.
type UserSearcher interface {
	// GetUserByName finds a unique sAMAccountName and verifies its POSIX UID
	// mapping before returning the user.
	GetUserByName(username string) (*UserInfo, error)

	// GetUserByUID finds a unique uidNumber and verifies its inverse SID
	// mapping when the entry supplies a SID.
	GetUserByUID(uid uint32) (*UserInfo, error)

	// GetUserBySID accepts a binary or canonical textual SID and verifies the
	// unique user's POSIX UID mapping before returning it.
	GetUserBySID(sid string) (*UserInfo, error)

	// ListUsers returns POSIX users from a single unpaged search. Non-person
	// entries and users without a primary GID are omitted. Success with no
	// eligible rows returns a non-nil empty slice; failures return no partial list.
	ListUsers() ([]*UserInfo, error)

	// Authenticate verifies a user's credentials with a bind attempt.
	Authenticate(username, password string) error
}

// GroupSearcher handles group-specific LDAP operations.
type GroupSearcher interface {
	// GetGroupByName finds a unique sAMAccountName and verifies its POSIX GID
	// mapping before returning the group.
	GetGroupByName(groupname string) (*GroupInfo, error)

	// GetGroupByGID finds a unique gidNumber and verifies its inverse SID
	// mapping when the entry supplies a SID.
	GetGroupByGID(gid uint32) (*GroupInfo, error)

	// ListGroups returns POSIX groups from a single unpaged search. An empty
	// successful search returns a non-nil empty slice; failures, including
	// incomplete ranged membership, return no partial list.
	ListGroups() ([]*GroupInfo, error)

	// GetUserGroups returns validated POSIX GIDs for direct security-group
	// memberships reported by memberOf. It does not expand nested or primary
	// groups. Search or mapping failures return no partial list.
	GetUserGroups(username string) ([]uint32, error)
}

// SIDResolver handles SID/UID/GID conversions and lookups.
type SIDResolver interface {
	accountSIDLookup
	unixSIDMapping
}

type accountSIDLookup interface {
	// LookupSID finds the name and type of a SID.
	// Returns (name, accountType, error). Search errors retain their causes.
	LookupSID(sid string) (string, int, error)

	// LookupName finds the SID and type of an object by name.
	// Returns (sid, accountType, error). Search errors retain their causes.
	LookupName(name string) (string, int, error)
}

type unixSIDMapping interface {
	// SIDToUID converts a SID to a Unix UID.
	SIDToUID(sid string) (uint32, error)

	// SIDToGID converts a SID to a Unix GID.
	SIDToGID(sid string) (uint32, error)

	// UIDToSID converts a Unix UID to a SID.
	UIDToSID(uid uint32) (string, error)

	// GIDToSID converts a Unix GID to a SID.
	GIDToSID(gid uint32) (string, error)
}

// ForestQuerier handles forest and domain topology queries.
type ForestQuerier interface {
	forestIdentity
	trustedDomainTopology
}

type forestIdentity interface {
	// GetForestName returns the forest root domain name.
	GetForestName() (string, error)

	// GetDomainGUID returns the GUID of a domain.
	GetDomainGUID(dnsDomain string) (string, error)

	// GetDomainSID returns the SID of the root domain.
	GetDomainSID() (string, error)

	// GetNetbiosName returns the NetBIOS name of the domain.
	GetNetbiosName() (string, error)
}

type trustedDomainTopology interface {
	// ListTrustedDomains returns information about trusted domains.
	ListTrustedDomains() ([]TrustedDomainInfo, error)

	// GetTrustedDomainGUID returns the GUID of a trusted domain.
	GetTrustedDomainGUID(dnsDomain string) (string, error)

	// GetTrustedDomainSites returns sites available in a trusted domain.
	GetTrustedDomainSites(dnsDomain string) ([]string, error)
}

// SiteQuerier handles site topology queries.
type SiteQuerier interface {
	// ListSites returns all sites in the domain.
	ListSites() ([]string, error)

	// ListSiteSubnets returns subnet to site mappings.
	ListSiteSubnets() ([]SiteSubnet, error)

	// DetectClientSiteBySubnet finds the site a client IP belongs to.
	DetectClientSiteBySubnet(ip net.IP) (string, error)

	// GetClientSiteName returns the local computer's site.
	GetClientSiteName() (string, error)

	// GetClientSiteWithFallback finds the client's site with fallback logic.
	// Returns (site, fallback_source, error).
	GetClientSiteWithFallback(clientAddr string) (string, string, error)
}

// ComputerQuerier handles computer/host queries in the directory.
type ComputerQuerier interface {
	// GetComputerSID returns the SID of a computer.
	GetComputerSID(hostname string) (string, error)
}

// EntryConverter converts LDAP entries to domain objects (internal use).
type EntryConverter interface {
	// EntryToUserInfo converts an LDAP entry to UserInfo.
	EntryToUserInfo(entry *ldap.Entry) (*UserInfo, error)

	// EntryToGroupInfo converts an LDAP entry to GroupInfo.
	EntryToGroupInfo(entry *ldap.Entry) (*GroupInfo, error)
}

// SIDExtractor handles SID byte extraction and conversion (internal use).
type SIDExtractor interface {
	// ExtractSID converts binary SID bytes to string representation.
	ExtractSID(sidBytes string) string
}

// Client is the main LDAP client interface combining all subsystem interfaces.
type Client interface {
	directoryQueries
	connectionNames

	// Close closes the underlying LDAP connection.
	Close() error

	// SetDebug enables/disables debug logging for all components.
	SetDebug(enabled bool)
}

type directoryQueries interface {
	Searcher
	UserSearcher
	GroupSearcher
	SIDResolver
}

type connectionNames interface {
	// GetBaseDN returns the configured base DN for searches.
	GetBaseDN() string

	// GetDomain returns the configured domain name.
	GetDomain() string

	// GetDNSDomain returns the configured DNS domain.
	GetDNSDomain() string
}

// UserInfo contains Active Directory user information including POSIX attributes.
type UserInfo = ldapattr.UserInfo

// GroupInfo contains Active Directory group information including members.
type GroupInfo = ldapattr.GroupInfo

// TrustedDomainInfo describes a trusted domain entry.
type TrustedDomainInfo struct {
	Domain    string
	DNSDomain string
	SID       string
	TrustType string
	Inbound   bool
	Outbound  bool
	Forest    bool
	Online    bool
}

// SiteSubnet describes an AD site subnet mapping.
type SiteSubnet struct {
	Site   string
	Subnet *net.IPNet
}

// ConnProvider provides an LDAP connection. Used for dependency injection.
type ConnProvider interface {
	connectionNames

	// GetConn returns the underlying LDAP connection.
	GetConn() *ldap.Conn

	// GetPageSize returns the page size for paging searches.
	GetPageSize() int
}

// DomainInfo provides configuration information about the connected domain.
type DomainInfo struct {
	BaseDN    string // LDAP base DN (e.g., "dc=example,dc=com")
	Domain    string // NetBIOS domain name (e.g., "EXAMPLE")
	DNSDomain string // DNS domain name (e.g., "example.com")
	PageSize  int    // Page size for LDAP paging
}
