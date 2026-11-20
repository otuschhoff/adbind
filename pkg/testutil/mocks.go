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

func NewMockDNSResolver() *MockDNSResolver {
	return &MockDNSResolver{
		Records: make(map[string][]*net.SRV),
	}
}

func (m *MockDNSResolver) LookupSRV(ctx context.Context, service string) ([]*net.SRV, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if records, ok := m.Records[service]; ok {
		return records, nil
	}
	return nil, &net.DNSError{Err: "mock: no such host", Name: service, IsNotFound: true}
}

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

func NewMockDNSCache() *MockDNSCache {
	return &MockDNSCache{
		Cache: make(map[string]interface{}),
	}
}

func (m *MockDNSCache) Get(key string) (interface{}, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	val, ok := m.Cache[key]
	return val, ok
}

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

func NewMockKrb5Client() *MockKrb5Client {
	return &MockKrb5Client{
		ClientPrincipal: "testuser@EXAMPLE.COM",
		Realm:           "EXAMPLE.COM",
	}
}

func (m *MockKrb5Client) GetCachedClient(ctx context.Context, password string) (*gokrb5.Client, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.ShouldFail {
		return nil, Krb5Error{Msg: "mock: authentication failed"}
	}
	return nil, nil
}

func (m *MockKrb5Client) GetServiceTicket(ctx context.Context, krb5Client *gokrb5.Client, spn string) ([]byte, error) {
	if m.ShouldFail {
		return nil, Krb5Error{Msg: "mock: ticket generation failed"}
	}
	return []byte("mock-ticket"), nil
}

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

func NewMockLDAPSearcher() *MockLDAPSearcher {
	return &MockLDAPSearcher{
		Results: make(map[string][]*goaldap.Entry),
	}
}

func (m *MockLDAPSearcher) SearchWithContext(ctx context.Context, req *goaldap.SearchRequest) (*goaldap.SearchResult, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	key := req.BaseDN
	if entries, ok := m.Results[key]; ok {
		return &goaldap.SearchResult{Entries: entries}, nil
	}
	return &goaldap.SearchResult{Entries: []*goaldap.Entry{}}, nil
}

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

func NewMockLDAPUserSearcher() *MockLDAPUserSearcher {
	return &MockLDAPUserSearcher{
		Users: make(map[string]*ldap.UserInfo),
	}
}

func (m *MockLDAPUserSearcher) GetUserByName(ctx context.Context, username string) (*ldap.UserInfo, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if user, ok := m.Users[username]; ok {
		return user, nil
	}
	return nil, ErrNotFound
}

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

func (m *MockLDAPUserSearcher) Authenticate(ctx context.Context, username, password string) (*ldap.UserInfo, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if user, ok := m.Users[username]; ok {
		return user, nil
	}
	return nil, ErrNotFound
}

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

func NewMockLDAPGroupSearcher() *MockLDAPGroupSearcher {
	return &MockLDAPGroupSearcher{
		Groups: make(map[string]*ldap.GroupInfo),
	}
}

func (m *MockLDAPGroupSearcher) GetGroupByName(ctx context.Context, groupname string) (*ldap.GroupInfo, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if group, ok := m.Groups[groupname]; ok {
		return group, nil
	}
	return nil, ErrNotFound
}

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

func (m *MockLDAPSIDResolver) LookupSID(ctx context.Context, sid string) (string, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if name, ok := m.SIDToNameMap[sid]; ok {
		return name, nil
	}
	return "", ErrNotFound
}

func (m *MockLDAPSIDResolver) LookupName(ctx context.Context, name string) (string, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if sid, ok := m.NameToSIDMap[name]; ok {
		return sid, nil
	}
	return "", ErrNotFound
}

func (m *MockLDAPSIDResolver) SIDToUID(ctx context.Context, sid string) (uint32, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if uid, ok := m.SIDToUIDMap[sid]; ok {
		return uid, nil
	}
	return 0, ErrNotFound
}

func (m *MockLDAPSIDResolver) SIDToGID(ctx context.Context, sid string) (uint32, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if gid, ok := m.SIDToGIDMap[sid]; ok {
		return gid, nil
	}
	return 0, ErrNotFound
}

func (m *MockLDAPSIDResolver) UIDToSID(ctx context.Context, uid uint32) (string, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if sid, ok := m.UIDToSIDMap[uid]; ok {
		return sid, nil
	}
	return "", ErrNotFound
}

func (m *MockLDAPSIDResolver) GIDToSID(ctx context.Context, gid uint32) (string, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if sid, ok := m.GIDToSIDMap[gid]; ok {
		return sid, nil
	}
	return "", ErrNotFound
}

func (m *MockLDAPSIDResolver) SetSIDMapping(sid, name string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.SIDToNameMap[sid] = name
	m.NameToSIDMap[name] = sid
}

func (m *MockLDAPSIDResolver) SetUIDMapping(uid uint32, sid string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.UIDToSIDMap[uid] = sid
	m.SIDToUIDMap[sid] = uid
}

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

func (m *MockADClient) SetUser(username string, user *ldapclient.UserInfo) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.Users[username] = user
}

func (m *MockADClient) SetGroup(groupname string, group *ldapclient.GroupInfo) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.Groups[groupname] = group
}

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

// ForestQuerier methods
func (m *MockLDAPClient) GetForestName() (string, error) {
	return "example.com", nil
}

func (m *MockLDAPClient) GetDomainGUID(dnsDomain string) (string, error) {
	return "12345678-1234-1234-1234-123456789012", nil
}

func (m *MockLDAPClient) GetDomainSID() (string, error) {
	return "S-1-5-21-921433537-112512025-969971156", nil
}

func (m *MockLDAPClient) GetNetbiosName() (string, error) {
	return "EXAMPLE", nil
}

func (m *MockLDAPClient) ListTrustedDomains() ([]ldap.TrustedDomainInfo, error) {
	return []ldap.TrustedDomainInfo{}, nil
}

func (m *MockLDAPClient) GetTrustedDomainGUID(dnsDomain string) (string, error) {
	return "12345678-1234-1234-1234-123456789012", nil
}

func (m *MockLDAPClient) GetTrustedDomainSites(dnsDomain string) ([]string, error) {
	return []string{}, nil
}

// SiteQuerier methods
func (m *MockLDAPClient) ListSites() ([]string, error) {
	return []string{}, nil
}

func (m *MockLDAPClient) ListSiteSubnets() ([]ldap.SiteSubnet, error) {
	return []ldap.SiteSubnet{}, nil
}

func (m *MockLDAPClient) DetectClientSiteBySubnet(ip net.IP) (string, error) {
	return "", nil
}

func (m *MockLDAPClient) GetClientSiteName() (string, error) {
	return "Default-First-Site-Name", nil
}

func (m *MockLDAPClient) GetClientSiteWithFallback(clientAddr string) (string, string, error) {
	return "Default-First-Site-Name", "default", nil
}

// ComputerQuerier methods
func (m *MockLDAPClient) GetComputerSID(hostname string) (string, error) {
	return "S-1-5-21-921433537-112512025-969971156-1001", nil
}
