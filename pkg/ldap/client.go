package ldap

import (
	"time"

	"github.com/go-ldap/ldap/v3"

	"github.com/otuschhoff/adbind/pkg/logging"
)

// client is the main LDAP client implementing the Client interface.
type client struct {
	conn ConnProvider

	searcher      Searcher
	userSearcher  UserSearcher
	groupSearcher GroupSearcher
	sidResolver   SIDResolver

	debug bool
}

// NewClient creates a new LDAP client with all components initialized.
func NewClient(conn ConnProvider) Client {
	searcher := NewSearcher(conn)
	userSearcher := NewUserSearcher(conn, searcher)
	groupSearcher := NewGroupSearcher(conn, searcher)
	sidResolver := NewSIDResolver(conn, searcher)

	return &client{
		conn:          conn,
		searcher:      searcher,
		userSearcher:  userSearcher,
		groupSearcher: groupSearcher,
		sidResolver:   sidResolver,
	}
}

// Searcher interface methods
func (c *client) Search(req *ldap.SearchRequest) ([]*ldap.Entry, error) {
	return c.searcher.Search(req)
}

func (c *client) SearchWithContext(req *ldap.SearchRequest, timeout time.Duration) ([]*ldap.Entry, error) {
	return c.searcher.SearchWithContext(req, timeout)
}

// UserSearcher interface methods
func (c *client) GetUserByName(username string) (*UserInfo, error) {
	return c.userSearcher.GetUserByName(username)
}

func (c *client) GetUserByUID(uid uint32) (*UserInfo, error) {
	return c.userSearcher.GetUserByUID(uid)
}

func (c *client) GetUserBySID(sid string) (*UserInfo, error) {
	return c.userSearcher.GetUserBySID(sid)
}

func (c *client) ListUsers() ([]*UserInfo, error) {
	return c.userSearcher.ListUsers()
}

func (c *client) Authenticate(username, password string) error {
	return c.userSearcher.Authenticate(username, password)
}

// GroupSearcher interface methods
func (c *client) GetGroupByName(groupname string) (*GroupInfo, error) {
	return c.groupSearcher.GetGroupByName(groupname)
}

func (c *client) GetGroupByGID(gid uint32) (*GroupInfo, error) {
	return c.groupSearcher.GetGroupByGID(gid)
}

func (c *client) ListGroups() ([]*GroupInfo, error) {
	return c.groupSearcher.ListGroups()
}

func (c *client) GetUserGroups(username string) ([]uint32, error) {
	return c.groupSearcher.GetUserGroups(username)
}

// SIDResolver interface methods
func (c *client) LookupSID(sid string) (string, int, error) {
	return c.sidResolver.LookupSID(sid)
}

func (c *client) LookupName(name string) (string, int, error) {
	return c.sidResolver.LookupName(name)
}

func (c *client) SIDToUID(sid string) (uint32, error) {
	return c.sidResolver.SIDToUID(sid)
}

func (c *client) SIDToGID(sid string) (uint32, error) {
	return c.sidResolver.SIDToGID(sid)
}

func (c *client) UIDToSID(uid uint32) (string, error) {
	return c.sidResolver.UIDToSID(uid)
}

func (c *client) GIDToSID(gid uint32) (string, error) {
	return c.sidResolver.GIDToSID(gid)
}

// Client-specific methods
func (c *client) Close() error {
	if c.conn.GetConn() != nil {
		c.conn.GetConn().Close()
		return nil
	}
	return nil
}

func (c *client) GetBaseDN() string {
	return c.conn.GetBaseDN()
}

func (c *client) GetDomain() string {
	return c.conn.GetDomain()
}

func (c *client) GetDNSDomain() string {
	return c.conn.GetDNSDomain()
}

// SetDebug enables/disables debug logging for all components.
func (c *client) SetDebug(enabled bool) {
	c.debug = enabled
	if searcher, ok := c.searcher.(*searcher); ok {
		searcher.SetDebug(enabled)
	}
	if userSearcher, ok := c.userSearcher.(*userSearcher); ok {
		userSearcher.SetDebug(enabled)
	}
	if groupSearcher, ok := c.groupSearcher.(*groupSearcher); ok {
		groupSearcher.SetDebug(enabled)
	}
	if sidResolver, ok := c.sidResolver.(*sidResolver); ok {
		sidResolver.SetDebug(enabled)
	}
	if enabled {
		logging.Info("[LDAP-CLIENT] Debug logging enabled")
	}
}
