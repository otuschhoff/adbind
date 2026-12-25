package sssdquery

import (
	"context"
	"fmt"

	"github.com/otuschhoff/adbind/pkg/identityquery"
	"github.com/otuschhoff/adbind/pkg/netgroup"
)

// Stock NSS keeps iteration state and ERANGE retries in its local netgrent.
// SETNETGRENT must therefore return the complete answer, never a server page.
func (r *Responder) netgroup(ctx context.Context, name string) ([]byte, error) {
	if !r.netgroups {
		return nil, queryError(identityquery.Unsupported, "SSSD netgroup provider is disabled")
	}
	var body []byte
	called := false
	err := r.borrow(ctx, func(ctx context.Context, service *identityquery.Service) error {
		called = true
		if service == nil {
			return queryError(identityquery.Unavailable, "netgroup query service is not ready")
		}
		triples, err := service.Netgroup(ctx, name)
		if err != nil {
			return fmt.Errorf("resolve SSSD netgroup: %w", err)
		}
		if len(triples) > netgroup.MaxTriples {
			return queryError(identityquery.TooLarge, "netgroup triple count exceeds snapshot policy")
		}
		var e encoder
		e.count(len(triples) + 1) // Includes the upstream "group found" marker.
		e.word(0)
		for _, triple := range triples {
			e.word(1)
			e.text(triple.Host)
			e.text(triple.User)
			e.text(triple.Domain)
		}
		body = e.body
		return e.err
	})
	if err == nil && !called {
		err = queryError(identityquery.Unavailable, "netgroup generation borrow did not execute")
	}
	if canceled := ctx.Err(); canceled != nil {
		return body, fmt.Errorf("SSSD netgroup query canceled: %w", canceled)
	}
	return body, err
}
