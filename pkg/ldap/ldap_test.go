package ldap

import (
	"net"
	"strings"
	"testing"

	"github.com/go-ldap/ldap/v3"
)

func TestUserSearcherAuthenticationFailsClosed(t *testing.T) {
	err := (&userSearcher{}).Authenticate("alice", "synthetic-secret")
	if err == nil || !strings.Contains(err.Error(), "verified TLS backend") {
		t.Fatalf("unconfigured facade must refuse password authentication before any lookup or connection: %v", err)
	}
}

// mockConnProvider provides a mock LDAP connection for testing.
type mockConnProvider struct {
	baseDN    string
	domain    string
	dnsDomain string
	pageSize  int
	conn      *ldap.Conn
}

func (m *mockConnProvider) GetConn() *ldap.Conn {
	return m.conn
}

func (m *mockConnProvider) GetBaseDN() string {
	return m.baseDN
}

func (m *mockConnProvider) GetDomain() string {
	return m.domain
}

func (m *mockConnProvider) GetDNSDomain() string {
	return m.dnsDomain
}

func (m *mockConnProvider) GetPageSize() int {
	return m.pageSize
}

// Helper function to create a mock connection provider
func newMockConnProvider() ConnProvider {
	return &mockConnProvider{
		baseDN:    "dc=example,dc=com",
		domain:    "EXAMPLE",
		dnsDomain: "example.com",
		pageSize:  1000,
		conn:      nil, // No actual connection for unit tests
	}
}

// Test NewSearcher
func TestNewSearcher(t *testing.T) {
	conn := newMockConnProvider()
	searcher := NewSearcher(conn)

	if searcher == nil {
		t.Error("Expected searcher to be created, got nil")
	}
}

// Test NewUserSearcher
func TestNewUserSearcher(t *testing.T) {
	conn := newMockConnProvider()
	searcher := NewSearcher(conn)
	userSearcher := NewUserSearcher(conn, searcher)

	if userSearcher == nil {
		t.Error("Expected user searcher to be created, got nil")
	}
}

// Test NewGroupSearcher
func TestNewGroupSearcher(t *testing.T) {
	conn := newMockConnProvider()
	searcher := NewSearcher(conn)
	groupSearcher := NewGroupSearcher(conn, searcher)

	if groupSearcher == nil {
		t.Error("Expected group searcher to be created, got nil")
	}
}

// Test NewSIDResolver
func TestNewSIDResolver(t *testing.T) {
	conn := newMockConnProvider()
	searcher := NewSearcher(conn)
	resolver := NewSIDResolver(conn, searcher)

	if resolver == nil {
		t.Error("Expected SID resolver to be created, got nil")
	}
}

// Test NewClient
func TestNewClient(t *testing.T) {
	conn := newMockConnProvider()
	client := NewClient(conn)

	if client == nil {
		t.Error("Expected client to be created, got nil")
	}

	if client.GetBaseDN() != "dc=example,dc=com" {
		t.Errorf("Expected BaseDN 'dc=example,dc=com', got %s", client.GetBaseDN())
	}

	if client.GetDomain() != "EXAMPLE" {
		t.Errorf("Expected Domain 'EXAMPLE', got %s", client.GetDomain())
	}

	if client.GetDNSDomain() != "example.com" {
		t.Errorf("Expected DNSDomain 'example.com', got %s", client.GetDNSDomain())
	}
}

// Test UserInfo structure
func TestUserInfo(t *testing.T) {
	user := &UserInfo{
		Username:      "testuser",
		UID:           1000,
		GID:           1000,
		Gecos:         "Test User",
		HomeDirectory: "/home/testuser",
		Shell:         "/bin/bash",
		SID:           "S-1-5-21-3056770888-2586380019-87212792-1000",
		DN:            "cn=testuser,cn=users,dc=example,dc=com",
	}

	if user.Username != "testuser" {
		t.Errorf("Expected username 'testuser', got %s", user.Username)
	}

	if user.UID != 1000 {
		t.Errorf("Expected UID 1000, got %d", user.UID)
	}

	if user.Shell == "" {
		t.Error("Expected shell to be set")
	}
}

// Test GroupInfo structure
func TestGroupInfo(t *testing.T) {
	group := &GroupInfo{
		Name:    "testgroup",
		GID:     1000,
		SID:     "S-1-5-21-3056770888-2586380019-87212792-1001",
		Members: []string{"cn=user1,cn=users,dc=example,dc=com"},
		DN:      "cn=testgroup,cn=groups,dc=example,dc=com",
	}

	if group.Name != "testgroup" {
		t.Errorf("Expected group name 'testgroup', got %s", group.Name)
	}

	if group.GID != 1000 {
		t.Errorf("Expected GID 1000, got %d", group.GID)
	}

	if len(group.Members) != 1 {
		t.Errorf("Expected 1 member, got %d", len(group.Members))
	}
}

// Test SiteSubnet
func TestSiteSubnet(t *testing.T) {
	_, subnet, _ := net.ParseCIDR("192.168.1.0/24")
	site := SiteSubnet{
		Site:   "Site1",
		Subnet: subnet,
	}

	if site.Site != "Site1" {
		t.Errorf("Expected site 'Site1', got %s", site.Site)
	}

	if site.Subnet == nil {
		t.Error("Expected subnet to be set")
	}
}

// Test TrustedDomainInfo
func TestTrustedDomainInfo(t *testing.T) {
	domain := TrustedDomainInfo{
		Domain:    "child.example.com",
		DNSDomain: "child.example.com",
		SID:       "S-1-5-21-3056770888-2586380019-87212792",
		TrustType: "TRANSITIVE",
		Inbound:   true,
		Outbound:  true,
		Forest:    true,
		Online:    true,
	}

	if domain.Domain != "child.example.com" {
		t.Errorf("Expected domain 'child.example.com', got %s", domain.Domain)
	}

	if !domain.Online {
		t.Error("Expected domain to be online")
	}
}

// Test DomainInfo
func TestDomainInfo(t *testing.T) {
	info := DomainInfo{
		BaseDN:    "dc=example,dc=com",
		Domain:    "EXAMPLE",
		DNSDomain: "example.com",
		PageSize:  1000,
	}

	if info.BaseDN != "dc=example,dc=com" {
		t.Errorf("Expected BaseDN 'dc=example,dc=com', got %s", info.BaseDN)
	}

	if info.PageSize != 1000 {
		t.Errorf("Expected PageSize 1000, got %d", info.PageSize)
	}
}

// Test SetDebug enables debug mode
func TestSetDebug(t *testing.T) {
	conn := newMockConnProvider()
	client := NewClient(conn)

	// Should not panic when enabling debug
	client.SetDebug(true)

	// Should not panic when disabling debug
	client.SetDebug(false)
}

// Test ExtractSID with various inputs
func TestExtractSID(t *testing.T) {
	tests := []struct {
		input    string
		expected string
	}{
		{
			input:    "\xe8\x03\x00\x00", // RID 1000 in little-endian
			expected: "RID-1000",
		},
		{
			input:    "",
			expected: "",
		},
	}

	for i, test := range tests {
		result := extractSID(test.input)
		if result != test.expected {
			t.Errorf("Test %d: Expected %s, got %s", i+1, test.expected, result)
		}
	}
}

// Test RIDToUID extracts UID from binary SID
func TestRIDToUID(t *testing.T) {
	// Binary representation of RID 1000 (little-endian: 0xE8 0x03 0x00 0x00)
	sidBytes := "\xe8\x03\x00\x00"
	result := ridToUID(sidBytes)

	if result != 1000 {
		t.Errorf("Expected UID 1000, got %d", result)
	}
}

// Test RIDToGID extracts GID from binary SID
func TestRIDToGID(t *testing.T) {
	// Binary representation of RID 1000 (little-endian: 0xE8 0x03 0x00 0x00)
	sidBytes := "\xe8\x03\x00\x00"
	result := ridToGID(sidBytes)

	if result != 1000 {
		t.Errorf("Expected GID 1000, got %d", result)
	}
}

// Test DomainInfo initialization
func TestDomainInfoInit(t *testing.T) {
	conn := newMockConnProvider()
	if conn == nil {
		t.Fatal("Failed to create mock connection provider")
	}

	info := DomainInfo{
		BaseDN:    conn.GetBaseDN(),
		Domain:    conn.GetDomain(),
		DNSDomain: conn.GetDNSDomain(),
		PageSize:  conn.GetPageSize(),
	}

	if info.BaseDN != "dc=example,dc=com" {
		t.Error("BaseDN not correctly initialized")
	}

	if info.Domain != "EXAMPLE" {
		t.Error("Domain not correctly initialized")
	}

	if info.DNSDomain != "example.com" {
		t.Error("DNSDomain not correctly initialized")
	}

	if info.PageSize != 1000 {
		t.Error("PageSize not correctly initialized")
	}
}

// Benchmark NewClient creation
func BenchmarkNewClient(b *testing.B) {
	conn := newMockConnProvider()
	for i := 0; i < b.N; i++ {
		_ = NewClient(conn)
	}
}

// Benchmark NewUserSearcher creation
func BenchmarkNewUserSearcher(b *testing.B) {
	conn := newMockConnProvider()
	searcher := NewSearcher(conn)
	for i := 0; i < b.N; i++ {
		_ = NewUserSearcher(conn, searcher)
	}
}

// Benchmark SetDebug
func BenchmarkSetDebug(b *testing.B) {
	conn := newMockConnProvider()
	client := NewClient(conn)
	for i := 0; i < b.N; i++ {
		client.SetDebug(i%2 == 0)
	}
}
