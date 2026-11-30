package ldap

import (
	"fmt"

	"github.com/otuschhoff/adbind/pkg/logging"
	"github.com/otuschhoff/adbind/pkg/stats"
)

// ManagedClient is the main LDAP client implementing the Client interface.
type ManagedClient struct {
	logger *logging.Logger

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
func NewClient(appLogger *logging.Logger, conn ConnProvider, metrics ...*stats.Collector) *ManagedClient {
	searcher := NewSearcher(appLogger, conn, metrics...)
	userSearcher := NewUserSearcher(appLogger, conn, searcher)
	groupSearcher := NewGroupSearcher(appLogger, conn, searcher)
	sidResolver := NewSIDResolver(appLogger, conn, searcher)

	return &ManagedClient{
		logger:        appLogger,
		conn:          conn,
		Searcher:      searcher,
		UserSearcher:  userSearcher,
		GroupSearcher: groupSearcher,
		SIDResolver:   sidResolver,
	}
}

// Close closes the provider's current connection, if any.
func (c *ManagedClient) Close() error {
	conn := c.conn.GetConn()
	if conn == nil {
		return nil
	}
	if err := conn.Close(); err != nil {
		return fmt.Errorf("close ldap connection: %w", err)
	}
	return nil
}

// GetBaseDN returns the provider's search base.
func (c *ManagedClient) GetBaseDN() string {
	return c.conn.GetBaseDN()
}

// GetDomain returns the provider's domain name.
func (c *ManagedClient) GetDomain() string {
	return c.conn.GetDomain()
}

// GetDNSDomain returns the provider's DNS domain name.
func (c *ManagedClient) GetDNSDomain() string {
	return c.conn.GetDNSDomain()
}

// SetDebug enables/disables debug logging for all components.
func (c *ManagedClient) SetDebug(enabled bool) {
	c.debug = enabled
	if searcher, ok := c.Searcher.(*DirectorySearcher); ok {
		searcher.SetDebug(enabled)
	}
	if userSearcher, ok := c.UserSearcher.(*DirectoryUserSearcher); ok {
		userSearcher.SetDebug(enabled)
	}
	if groupSearcher, ok := c.GroupSearcher.(*DirectoryGroupSearcher); ok {
		groupSearcher.SetDebug(enabled)
	}
	if sidResolver, ok := c.SIDResolver.(*DirectorySIDResolver); ok {
		sidResolver.SetDebug(enabled)
	}
	if enabled {
		c.logger.Info("[LDAP-CLIENT] Debug logging enabled")
	}
}
