package ldap

import (
	"fmt"

	"github.com/otuschhoff/adbind/pkg/logging"
)

// client is the main LDAP client implementing the Client interface.
type client struct {
	conn ConnProvider

	// Embed the narrow interfaces rather than their implementations: only
	// the methods of the public facade should be promoted.
	Searcher
	UserSearcher
	GroupSearcher
	SIDResolver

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
		Searcher:      searcher,
		UserSearcher:  userSearcher,
		GroupSearcher: groupSearcher,
		SIDResolver:   sidResolver,
	}
}

func (c *client) Close() error {
	conn := c.conn.GetConn()
	if conn == nil {
		return nil
	}
	if err := conn.Close(); err != nil {
		return fmt.Errorf("close ldap connection: %w", err)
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
	if searcher, ok := c.Searcher.(*searcher); ok {
		searcher.SetDebug(enabled)
	}
	if userSearcher, ok := c.UserSearcher.(*userSearcher); ok {
		userSearcher.SetDebug(enabled)
	}
	if groupSearcher, ok := c.GroupSearcher.(*groupSearcher); ok {
		groupSearcher.SetDebug(enabled)
	}
	if sidResolver, ok := c.SIDResolver.(*sidResolver); ok {
		sidResolver.SetDebug(enabled)
	}
	if enabled {
		logging.Info("[LDAP-CLIENT] Debug logging enabled")
	}
}
