package automount

import (
	"context"
	"fmt"

	"github.com/otuschhoff/adbind/pkg/domain"
)

// DomainSessions uses shared machine credentials/discovery without requiring
// an LDAP proxy listener, a user bind, caching, hedging or a new transport.
func DomainSessions(d *domain.Domain) BorrowSession {
	return func(ctx context.Context) (Session, error) {
		if err := ctx.Err(); err != nil {
			return nil, fmt.Errorf("begin borrowing automount directory session: %w", err)
		}
		session, err := d.BorrowMachineReadSession()
		if err != nil {
			return nil, fmt.Errorf("borrow automount machine read session: %w", err)
		}
		return session, nil
	}
}
