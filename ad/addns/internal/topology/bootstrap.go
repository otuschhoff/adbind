package topology

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/otuschhoff/adbind/ad/dns"
)

// BootstrapMethod identifies a source of control-plane routing hints.
type BootstrapMethod string

// Sources supported by the bootstrap owner.
const (
	BootstrapExplicit BootstrapMethod = "explicit"
	BootstrapOS       BootstrapMethod = "os"
)

func bootstrapMethods(methods []BootstrapMethod) ([]BootstrapMethod, error) {
	if methods == nil {
		methods = []BootstrapMethod{BootstrapExplicit, BootstrapOS}
	}
	seen := make(map[BootstrapMethod]bool)
	for _, method := range methods {
		if (method != BootstrapExplicit && method != BootstrapOS) || seen[method] {
			return nil, fmt.Errorf("%w: invalid or duplicate bootstrap method", dns.ErrInvalidOptions)
		}
		seen[method] = true
	}
	return slices.Clone(methods), nil
}

// Bootstrap methods select routing hints, not authenticated data servers.
// A chosen hint set is raced and AD-qualified by the existing control plane.
func (owner *Owner) bootstrap(ctx context.Context) ([]Issue, error) {
	var issues []Issue
	var causes []error
	for _, method := range owner.options.BootstrapMethods {
		if err := ctx.Err(); err != nil {
			return issues, fmt.Errorf("select dns bootstrap: %w", err)
		}
		servers := owner.options.Bootstrap
		var err error
		if method == BootstrapOS {
			servers, err = owner.options.SystemServers(ctx)
		} else if len(servers) == 0 {
			continue
		}
		if err == nil {
			err = owner.configureControl(servers)
		}
		if err == nil {
			return issues, nil
		}
		err = fmt.Errorf("%s DNS bootstrap: %w", method, err)
		issues = append(issues, Issue{Stage: "bootstrap", Cause: err})
		causes = append(causes, err)
	}
	err := errors.Join(append([]error{fmt.Errorf("%w: no enabled bootstrap method supplied servers", dns.ErrUnavailable)}, causes...)...)
	if len(issues) == 0 {
		issues = append(issues, Issue{Stage: "bootstrap", Cause: err})
	}
	return issues, err
}
