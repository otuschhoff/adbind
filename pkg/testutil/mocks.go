package testutil

import (
	"context"
	"net"
	"sort"
	"strings"
	"sync"
	"time"

	goaldap "github.com/go-ldap/ldap/v3"

	"github.com/otuschhoff/adbind/pkg/ldap"
	"github.com/otuschhoff/adbind/pkg/ldapclient"
	gokrb5 "github.com/otuschhoff/gokrb5/v8/client"
)

// MockDNSResolver implements dns.Resolver for testing
type MockDNSResolver struct {
	Records map[string][]*net.SRV
	mu      sync.RWMutex
}

// NewMockDNSResolver starts with no SRV records; seed responses with SetRecords.
func NewMockDNSResolver() *MockDNSResolver {
	return &MockDNSResolver{
		Records: make(map[string][]*net.SRV),
	}
}

// LookupSRV returns the stored slice for the exact service key without copying
// it. An unseeded key returns a not-found net.DNSError.
func (m *MockDNSResolver) LookupSRV(ctx context.Context, service string) ([]*net.SRV, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if records, ok := m.Records[service]; ok {
		return records, nil
	}
	return nil, &net.DNSError{Err: "mock: no such host", Name: service, IsNotFound: true}
}

// SetRecords replaces the response for service, storing the slice as supplied.
func (m *MockDNSResolver) SetRecords(service string, records []*net.SRV) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.Records[service] = records
}

// MockDNSCache implements dns.Cache for testing
type MockDNSCache struct {
	Cache map[string]interface{}
	mu    sync.RWMutex
}

// NewMockDNSCache creates an empty cache whose entries do not expire.
func NewMockDNSCache() *MockDNSCache {
	return &MockDNSCache{
		Cache: make(map[string]interface{}),
	}
}

// Get returns the stored value and reports whether key is present, even if
// the value is nil.
func (m *MockDNSCache) Get(key string) (interface{}, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	val, ok := m.Cache[key]
	return val, ok
}

// Set replaces the value for key and ignores ttl; entries do not expire.
func (m *MockDNSCache) Set(key string, value interface{}, ttl time.Duration) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.Cache[key] = value
}

// MockKrb5Client implements krb5.Client for testing
type MockKrb5Client struct {
	ClientPrincipal string
	Realm           string
	ShouldFail      bool
	mu              sync.RWMutex
}

// NewMockKrb5Client uses the testuser principal in EXAMPLE.COM and starts
// with failure injection disabled.
func NewMockKrb5Client() *MockKrb5Client {
	return &MockKrb5Client{
		ClientPrincipal: "testuser@EXAMPLE.COM",
		Realm:           "EXAMPLE.COM",
	}
}

// GetCachedClient returns no real Kerberos client. It ignores the password
// and returns a Krb5Error only when ShouldFail is set.
func (m *MockKrb5Client) GetCachedClient(ctx context.Context, password string) (*gokrb5.Client, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.ShouldFail {
		return nil, Krb5Error{Msg: "mock: authentication failed"}
	}
	return nil, nil
}

// GetServiceTicket returns the fixed bytes "mock-ticket" regardless of
// client or SPN, or a Krb5Error when ShouldFail is set.
func (m *MockKrb5Client) GetServiceTicket(ctx context.Context, krb5Client *gokrb5.Client, spn string) ([]byte, error) {
	if m.ShouldFail {
		return nil, Krb5Error{Msg: "mock: ticket generation failed"}
	}
	return []byte("mock-ticket"), nil
}

// SetShouldFail controls failure injection for client and ticket requests.
// Set it before making concurrent calls; GetServiceTicket reads it without locking.
func (m *MockKrb5Client) SetShouldFail(fail bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.ShouldFail = fail
}

// MockLDAPSearcher implements ldap.Searcher for testing
type MockLDAPSearcher struct {
	Results map[string][]*goaldap.Entry
	mu      sync.RWMutex
}

// NewMockLDAPSearcher creates a searcher with no responses seeded by base DN.
func NewMockLDAPSearcher() *MockLDAPSearcher {
	return &MockLDAPSearcher{
		Results: make(map[string][]*goaldap.Entry),
	}
}

// SearchWithContext selects a response by exact base DN only, ignoring filters
// and cancellation. It returns an empty result without error for unseeded DNs.
func (m *MockLDAPSearcher) SearchWithContext(ctx context.Context, req *goaldap.SearchRequest) (*goaldap.SearchResult, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	key := req.BaseDN
	if entries, ok := m.Results[key]; ok {
		return &goaldap.SearchResult{Entries: entries}, nil
	}
	return &goaldap.SearchResult{Entries: []*goaldap.Entry{}}, nil
}

// SetResults replaces the response for baseDN without copying the entries.
func (m *MockLDAPSearcher) SetResults(baseDN string, entries []*goaldap.Entry) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.Results[baseDN] = entries
}

// MockLDAPUserSearcher implements ldap.UserSearcher for testing
type MockLDAPUserSearcher struct {
	Users map[string]*ldap.UserInfo
	mu    sync.RWMutex
}

// NewMockLDAPUserSearcher starts with no users; seed them with SetUser.
func NewMockLDAPUserSearcher() *MockLDAPUserSearcher {
	return &MockLDAPUserSearcher{
		Users: make(map[string]*ldap.UserInfo),
	}
}

// GetUserByName uses an exact username key and returns the stored pointer,
// or ErrNotFound if the key is absent.
func (m *MockLDAPUserSearcher) GetUserByName(ctx context.Context, username string) (*ldap.UserInfo, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if user, ok := m.Users[username]; ok {
		return user, nil
	}
	return nil, ErrNotFound
}

// GetUserByUID scans the seeded users for uid and returns ErrNotFound on a miss.
// If multiple users have uid, the selected user is unspecified.
func (m *MockLDAPUserSearcher) GetUserByUID(ctx context.Context, uid uint32) (*ldap.UserInfo, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, user := range m.Users {
		if user.UID == uid {
			return user, nil
		}
	}
	return nil, ErrNotFound
}

// GetUserBySID scans seeded users for an exact SID match or returns ErrNotFound.
// If multiple users have sid, the selected user is unspecified.
func (m *MockLDAPUserSearcher) GetUserBySID(ctx context.Context, sid string) (*ldap.UserInfo, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, user := range m.Users {
		if user.SID == sid {
			return user, nil
		}
	}
	return nil, ErrNotFound
}

// Authenticate ignores the password and succeeds if the exact username key
// is seeded. An absent key returns ErrNotFound.
func (m *MockLDAPUserSearcher) Authenticate(ctx context.Context, username, password string) (*ldap.UserInfo, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if user, ok := m.Users[username]; ok {
		return user, nil
	}
	return nil, ErrNotFound
}

// SetUser stores user without copying it under username, which need not
// match the record's Username field.
func (m *MockLDAPUserSearcher) SetUser(username string, user *ldap.UserInfo) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.Users[username] = user
}

// MockLDAPGroupSearcher implements ldap.GroupSearcher for testing
type MockLDAPGroupSearcher struct {
	Groups map[string]*ldap.GroupInfo
	mu     sync.RWMutex
}

// NewMockLDAPGroupSearcher starts with no groups; seed them with SetGroup.
func NewMockLDAPGroupSearcher() *MockLDAPGroupSearcher {
	return &MockLDAPGroupSearcher{
		Groups: make(map[string]*ldap.GroupInfo),
	}
}

// GetGroupByName uses an exact group name key and returns the stored pointer,
// or ErrNotFound if the key is absent.
func (m *MockLDAPGroupSearcher) GetGroupByName(ctx context.Context, groupname string) (*ldap.GroupInfo, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if group, ok := m.Groups[groupname]; ok {
		return group, nil
	}
	return nil, ErrNotFound
}

// GetGroupByGID scans the seeded groups for gid and returns ErrNotFound on a miss.
// If multiple groups have gid, the selected group is unspecified.
func (m *MockLDAPGroupSearcher) GetGroupByGID(ctx context.Context, gid uint32) (*ldap.GroupInfo, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, group := range m.Groups {
		if group.GID == gid {
			return group, nil
		}
	}
	return nil, ErrNotFound
}

// SetGroup stores group without copying it under groupname, which need not
// match the record's Name field.
func (m *MockLDAPGroupSearcher) SetGroup(groupname string, group *ldap.GroupInfo) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.Groups[groupname] = group
}

// MockLDAPSIDResolver implements ldap.SIDResolver for testing
type MockLDAPSIDResolver struct {
	SIDToNameMap map[string]string
	NameToSIDMap map[string]string
	UIDToSIDMap  map[uint32]string
	GIDToSIDMap  map[uint32]string
	SIDToUIDMap  map[string]uint32
	SIDToGIDMap  map[string]uint32
	mu           sync.RWMutex
}

// NewMockLDAPSIDResolver initializes empty lookup tables for SIDs, account
// names, UIDs, and GIDs in both directions.
func NewMockLDAPSIDResolver() *MockLDAPSIDResolver {
	return &MockLDAPSIDResolver{
		SIDToNameMap: make(map[string]string),
		NameToSIDMap: make(map[string]string),
		UIDToSIDMap:  make(map[uint32]string),
		GIDToSIDMap:  make(map[uint32]string),
		SIDToUIDMap:  make(map[string]uint32),
		SIDToGIDMap:  make(map[string]uint32),
	}
}

// LookupSID returns the seeded name for an exact SID key, or ErrNotFound.
func (m *MockLDAPSIDResolver) LookupSID(ctx context.Context, sid string) (string, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if name, ok := m.SIDToNameMap[sid]; ok {
		return name, nil
	}
	return "", ErrNotFound
}

// LookupName returns the seeded SID for an exact name key, or ErrNotFound.
func (m *MockLDAPSIDResolver) LookupName(ctx context.Context, name string) (string, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if sid, ok := m.NameToSIDMap[name]; ok {
		return sid, nil
	}
	return "", ErrNotFound
}

// SIDToUID consults only the user ID mapping for sid and returns ErrNotFound
// even if sid has a name or a GID but no UID.
func (m *MockLDAPSIDResolver) SIDToUID(ctx context.Context, sid string) (uint32, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if uid, ok := m.SIDToUIDMap[sid]; ok {
		return uid, nil
	}
	return 0, ErrNotFound
}

// SIDToGID consults only the group ID mapping for sid and returns ErrNotFound
// even if sid has a name or a UID but no GID.
func (m *MockLDAPSIDResolver) SIDToGID(ctx context.Context, sid string) (uint32, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if gid, ok := m.SIDToGIDMap[sid]; ok {
		return gid, nil
	}
	return 0, ErrNotFound
}

// UIDToSID returns the explicitly seeded SID for uid, or ErrNotFound; it
// does not derive a SID from the numeric ID.
func (m *MockLDAPSIDResolver) UIDToSID(ctx context.Context, uid uint32) (string, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if sid, ok := m.UIDToSIDMap[uid]; ok {
		return sid, nil
	}
	return "", ErrNotFound
}

// GIDToSID returns the explicitly seeded SID for gid, or ErrNotFound; it
// does not derive a SID from the numeric ID.
func (m *MockLDAPSIDResolver) GIDToSID(ctx context.Context, gid uint32) (string, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if sid, ok := m.GIDToSIDMap[gid]; ok {
		return sid, nil
	}
	return "", ErrNotFound
}

// SetSIDMapping records sid and name in both lookup directions without
// removing older entries under other keys.
func (m *MockLDAPSIDResolver) SetSIDMapping(sid, name string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.SIDToNameMap[sid] = name
	m.NameToSIDMap[name] = sid
}

// SetUIDMapping records the UID and SID pair in both directions without
// removing older entries under other keys.
func (m *MockLDAPSIDResolver) SetUIDMapping(uid uint32, sid string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.UIDToSIDMap[uid] = sid
	m.SIDToUIDMap[sid] = uid
}

// SetGIDMapping records the GID and SID pair in both directions without
// removing older entries under other keys.
func (m *MockLDAPSIDResolver) SetGIDMapping(gid uint32, sid string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.GIDToSIDMap[gid] = sid
	m.SIDToGIDMap[sid] = gid
}

// MockADClient implements ldapclient.ADClient for testing
type MockADClient struct {
	Domain              string
	Forest              string
	DomainSID           string
	NetbiosName         string
	Users               map[string]*ldapclient.UserInfo
	Groups              map[string]*ldapclient.GroupInfo
	AuthShouldFail      bool
	GetPwNameShouldFail bool
	GetGrNameShouldFail bool
	mu                  sync.RWMutex
}

// NewMockADClient seeds example.com domain and forest metadata with empty
// user and group maps and no forced failures.
func NewMockADClient() *MockADClient {
	return &MockADClient{
		Domain:      "example.com",
		Forest:      "example.com",
		DomainSID:   "S-1-5-21-921433537-112512025-969971156",
		NetbiosName: "EXAMPLE",
		Users:       make(map[string]*ldapclient.UserInfo),
		Groups:      make(map[string]*ldapclient.GroupInfo),
	}
}

// GetPwNam looks up the exact username key. It returns ErrNotFound if the
// key is absent or GetPwNameShouldFail is set.
func (m *MockADClient) GetPwNam(username string) (*ldapclient.UserInfo, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.GetPwNameShouldFail {
		return nil, ErrNotFound
	}
	if user, ok := m.Users[username]; ok {
		return user, nil
	}
	return nil, ErrNotFound
}

// GetPwUid scans user records for uid, independently of GetPwNameShouldFail,
// and returns ErrNotFound if none match.
func (m *MockADClient) GetPwUid(uid uint32) (*ldapclient.UserInfo, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, user := range m.Users {
		if user.UID == uid {
			return user, nil
		}
	}
	return nil, ErrNotFound
}

// GetGrNam looks up the exact group name key. It returns ErrNotFound if the
// key is absent or GetGrNameShouldFail is set.
func (m *MockADClient) GetGrNam(groupname string) (*ldapclient.GroupInfo, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.GetGrNameShouldFail {
		return nil, ErrNotFound
	}
	if group, ok := m.Groups[groupname]; ok {
		return group, nil
	}
	return nil, ErrNotFound
}

// GetGrGid scans group records for gid, independently of GetGrNameShouldFail,
// and returns ErrNotFound if none match.
func (m *MockADClient) GetGrGid(gid uint32) (*ldapclient.GroupInfo, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, group := range m.Groups {
		if group.GID == gid {
			return group, nil
		}
	}
	return nil, ErrNotFound
}

// Authenticate ignores the password. It returns ErrInvalidCredentials when
// AuthShouldFail is set; otherwise it returns the user for the exact username
// key or ErrNotFound.
func (m *MockADClient) Authenticate(username, password string) (*ldapclient.UserInfo, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.AuthShouldFail {
		return nil, ErrInvalidCredentials
	}
	if user, ok := m.Users[username]; ok {
		return user, nil
	}
	return nil, ErrNotFound
}

// SetUser stores the user pointer under the exact key used by name lookups
// and authentication.
func (m *MockADClient) SetUser(username string, user *ldapclient.UserInfo) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.Users[username] = user
}

// SetGroup stores the group pointer under the exact key used by name lookups.
func (m *MockADClient) SetGroup(groupname string, group *ldapclient.GroupInfo) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.Groups[groupname] = group
}

// SetAuthShouldFail controls whether Authenticate returns ErrInvalidCredentials
// before looking up the user.
func (m *MockADClient) SetAuthShouldFail(fail bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.AuthShouldFail = fail
}

// MockLDAPClient implements ldap.Client for testing
type MockLDAPClient struct {
	UserSearcher  *MockLDAPUserSearcher
	GroupSearcher *MockLDAPGroupSearcher
	SIDResolver   *MockLDAPSIDResolver
	mu            sync.RWMutex
}

// NewMockLDAPClient wires together empty user and group searchers and an empty
// SID resolver. Seed those components to customize lookup results.
func NewMockLDAPClient() *MockLDAPClient {
	return &MockLDAPClient{
		UserSearcher:  NewMockLDAPUserSearcher(),
		GroupSearcher: NewMockLDAPGroupSearcher(),
		SIDResolver:   NewMockLDAPSIDResolver(),
	}
}

// GetUserByName delegates to UserSearcher
func (m *MockLDAPClient) GetUserByName(username string) (*ldap.UserInfo, error) {
	userInfo, err := m.UserSearcher.GetUserByName(context.Background(), username)
	return userInfo, err
}

// GetUserByUID delegates to UserSearcher
func (m *MockLDAPClient) GetUserByUID(uid uint32) (*ldap.UserInfo, error) {
	userInfo, err := m.UserSearcher.GetUserByUID(context.Background(), uid)
	return userInfo, err
}

// GetUserBySID delegates to UserSearcher
func (m *MockLDAPClient) GetUserBySID(sid string) (*ldap.UserInfo, error) {
	userInfo, err := m.UserSearcher.GetUserBySID(context.Background(), sid)
	return userInfo, err
}

// Authenticate delegates to UserSearcher
func (m *MockLDAPClient) Authenticate(username, password string) error {
	_, err := m.UserSearcher.Authenticate(context.Background(), username, password)
	return err
}

// GetGroupByName delegates to GroupSearcher
func (m *MockLDAPClient) GetGroupByName(groupname string) (*ldap.GroupInfo, error) {
	groupInfo, err := m.GroupSearcher.GetGroupByName(context.Background(), groupname)
	return groupInfo, err
}

// GetGroupByGID delegates to GroupSearcher
func (m *MockLDAPClient) GetGroupByGID(gid uint32) (*ldap.GroupInfo, error) {
	groupInfo, err := m.GroupSearcher.GetGroupByGID(context.Background(), gid)
	return groupInfo, err
}

// GetUserGroups derives gids from seeded group memberships.
func (m *MockLDAPClient) GetUserGroups(userDN string) ([]uint32, error) {
	m.GroupSearcher.mu.RLock()
	defer m.GroupSearcher.mu.RUnlock()

	userDN = strings.TrimSpace(userDN)
	if userDN == "" {
		return []uint32{}, nil
	}

	gids := make([]uint32, 0, len(m.GroupSearcher.Groups))
	for _, group := range m.GroupSearcher.Groups {
		if group == nil {
			continue
		}
		for _, member := range group.Members {
			if strings.EqualFold(strings.TrimSpace(member), userDN) {
				gids = append(gids, group.GID)
				break
			}
		}
	}
	if len(gids) == 0 {
		return []uint32{}, nil
	}
	sort.Slice(gids, func(i, j int) bool { return gids[i] < gids[j] })
	return gids, nil
}

// ListUsers returns empty list (stub for now)
func (m *MockLDAPClient) ListUsers() ([]*ldap.UserInfo, error) {
	m.UserSearcher.mu.RLock()
	defer m.UserSearcher.mu.RUnlock()
	result := make([]*ldap.UserInfo, 0, len(m.UserSearcher.Users))
	for _, user := range m.UserSearcher.Users {
		result = append(result, user)
	}
	return result, nil
}

// ListGroups returns empty list (stub for now)
func (m *MockLDAPClient) ListGroups() ([]*ldap.GroupInfo, error) {
	m.GroupSearcher.mu.RLock()
	defer m.GroupSearcher.mu.RUnlock()
	result := make([]*ldap.GroupInfo, 0, len(m.GroupSearcher.Groups))
	for _, group := range m.GroupSearcher.Groups {
		result = append(result, group)
	}
	return result, nil
}

// LookupSID delegates to SIDResolver
func (m *MockLDAPClient) LookupSID(sid string) (string, int, error) {
	name, err := m.SIDResolver.LookupSID(context.Background(), sid)
	return name, 0, err
}

// LookupName delegates to SIDResolver
func (m *MockLDAPClient) LookupName(name string) (string, int, error) {
	sid, err := m.SIDResolver.LookupName(context.Background(), name)
	return sid, 0, err
}

// SIDToUID delegates to SIDResolver
func (m *MockLDAPClient) SIDToUID(sid string) (uint32, error) {
	return m.SIDResolver.SIDToUID(context.Background(), sid)
}

// SIDToGID delegates to SIDResolver
func (m *MockLDAPClient) SIDToGID(sid string) (uint32, error) {
	return m.SIDResolver.SIDToGID(context.Background(), sid)
}

// UIDToSID delegates to SIDResolver
func (m *MockLDAPClient) UIDToSID(uid uint32) (string, error) {
	return m.SIDResolver.UIDToSID(context.Background(), uid)
}

// GIDToSID delegates to SIDResolver
func (m *MockLDAPClient) GIDToSID(gid uint32) (string, error) {
	return m.SIDResolver.GIDToSID(context.Background(), gid)
}

// Close closes the connection (stub for testing)
func (m *MockLDAPClient) Close() error {
	return nil
}

// GetBaseDN returns the base DN
func (m *MockLDAPClient) GetBaseDN() string {
	return "dc=example,dc=com"
}

// GetDomain returns the domain name
func (m *MockLDAPClient) GetDomain() string {
	return "EXAMPLE"
}

// GetDNSDomain returns the DNS domain
func (m *MockLDAPClient) GetDNSDomain() string {
	return "example.com"
}

// SetDebug enables/disables debug logging
func (m *MockLDAPClient) SetDebug(enabled bool) {
	// stub
}

// Search executes a search request (stub)
func (m *MockLDAPClient) Search(req *goaldap.SearchRequest) ([]*goaldap.Entry, error) {
	return []*goaldap.Entry{}, nil
}

// SearchWithContext executes a search with context (stub)
func (m *MockLDAPClient) SearchWithContext(req *goaldap.SearchRequest, timeout time.Duration) ([]*goaldap.Entry, error) {
	return []*goaldap.Entry{}, nil
}

// GetForestName returns the fixed forest DNS name example.com.
func (m *MockLDAPClient) GetForestName() (string, error) {
	return "example.com", nil
}

// GetDomainGUID returns the same fixture GUID for any domain name.
func (m *MockLDAPClient) GetDomainGUID(dnsDomain string) (string, error) {
	return "12345678-1234-1234-1234-123456789012", nil
}

// GetDomainSID returns the fixed SID prefix used by the default identity builders.
func (m *MockLDAPClient) GetDomainSID() (string, error) {
	return "S-1-5-21-921433537-112512025-969971156", nil
}

// GetNetbiosName returns the fixed short domain name EXAMPLE.
func (m *MockLDAPClient) GetNetbiosName() (string, error) {
	return "EXAMPLE", nil
}

// ListTrustedDomains always returns an empty list without error.
func (m *MockLDAPClient) ListTrustedDomains() ([]ldap.TrustedDomainInfo, error) {
	return []ldap.TrustedDomainInfo{}, nil
}

// GetTrustedDomainGUID returns the same fixture GUID as GetDomainGUID, even
// for domains not listed as trusted.
func (m *MockLDAPClient) GetTrustedDomainGUID(dnsDomain string) (string, error) {
	return "12345678-1234-1234-1234-123456789012", nil
}

// GetTrustedDomainSites returns an empty site list for any domain name.
func (m *MockLDAPClient) GetTrustedDomainSites(dnsDomain string) ([]string, error) {
	return []string{}, nil
}

// ListSites always returns an empty list; the fixed client site is not enumerated.
func (m *MockLDAPClient) ListSites() ([]string, error) {
	return []string{}, nil
}

// ListSiteSubnets always returns an empty list without error.
func (m *MockLDAPClient) ListSiteSubnets() ([]ldap.SiteSubnet, error) {
	return []ldap.SiteSubnet{}, nil
}

// DetectClientSiteBySubnet reports no match (an empty name and nil error)
// for every IP address.
func (m *MockLDAPClient) DetectClientSiteBySubnet(ip net.IP) (string, error) {
	return "", nil
}

// GetClientSiteName always returns Default-First-Site-Name without discovery.
func (m *MockLDAPClient) GetClientSiteName() (string, error) {
	return "Default-First-Site-Name", nil
}

// GetClientSiteWithFallback ignores the address and always returns
// Default-First-Site-Name with the source "default".
func (m *MockLDAPClient) GetClientSiteWithFallback(clientAddr string) (string, string, error) {
	return "Default-First-Site-Name", "default", nil
}

// GetComputerSID returns a fixed fixture SID regardless of the hostname.
func (m *MockLDAPClient) GetComputerSID(hostname string) (string, error) {
	return "S-1-5-21-921433537-112512025-969971156-1001", nil
}
