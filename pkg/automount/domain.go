package automount

import (
	"context"

	"github.com/otuschhoff/adbind/pkg/domain"
)

// DomainSessions uses shared machine credentials/discovery without requiring
// an LDAP proxy listener, a user bind, caching, hedging or a new transport.
func DomainSessions(d *domain.Domain) BorrowSession {
	return func(ctx context.Context) (Session, error) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		session, err := d.BorrowMachineReadSession()
		if err != nil {
			return nil, err
		}
		return session, nil
	}
}
