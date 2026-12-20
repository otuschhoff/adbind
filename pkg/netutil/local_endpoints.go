package netutil

import (
	"fmt"
	"net"
	"net/netip"
	"slices"
	"sync"
	"syscall"
)

// LoopGuard tracks the local proxy endpoints of one runtime. Its zero value
// is ready to use; a nil guard has no registrations.
type LoopGuard struct {
	mu   sync.RWMutex
	refs map[netip.AddrPort]int
}

// Register returns an idempotent release function. The caller must wait for
// its listeners and detached workers to drain before releasing the endpoints.
func (g *LoopGuard) Register(endpoints []netip.AddrPort) func() {
	if g == nil || len(endpoints) == 0 {
		return func() {}
	}
	endpoints = slices.Clone(endpoints)
	g.mu.Lock()
	if g.refs == nil {
		g.refs = make(map[netip.AddrPort]int)
	}
	for _, endpoint := range endpoints {
		g.refs[endpoint]++
	}
	g.mu.Unlock()
	return sync.OnceFunc(func() {
		g.mu.Lock()
		defer g.mu.Unlock()
		for _, endpoint := range endpoints {
			g.refs[endpoint]--
			if g.refs[endpoint] == 0 {
				delete(g.refs, endpoint)
			}
		}
	})
}

// Control checks a resolved target before connecting, including when used as
// net.Dialer.Control.
func (g *LoopGuard) Control(_, address string, _ syscall.RawConn) error {
	target, err := netip.ParseAddrPort(address)
	if err != nil {
		return fmt.Errorf("invalid resolved upstream endpoint: %w", err)
	}
	if g == nil {
		return nil
	}
	target = netip.AddrPortFrom(target.Addr().Unmap(), target.Port())
	matched, checkUnspecified := g.matchRegistered(target)
	if matched {
		return fmt.Errorf("upstream %s would recurse through a configured local proxy", target)
	}
	if !checkUnspecified {
		return nil
	}
	local, err := isLocalAddress(target.Addr())
	if err != nil {
		return err
	}
	if local {
		return fmt.Errorf("upstream %s would recurse through a configured local proxy", target)
	}
	return nil
}

func (g *LoopGuard) matchRegistered(target netip.AddrPort) (bool, bool) {
	var checkUnspecified bool
	g.mu.RLock()
	defer g.mu.RUnlock()
	for endpoint := range g.refs {
		if endpoint.Port() != target.Port() || endpoint.Addr().Is4() != target.Addr().Is4() {
			continue
		}
		if endpoint.Addr().IsUnspecified() {
			checkUnspecified = true
			continue
		}
		if endpoint.Addr() == target.Addr() {
			return true, false
		}
	}
	return false, checkUnspecified
}

func isLocalAddress(target netip.Addr) (bool, error) {
	if target.IsLoopback() {
		return true, nil
	}
	addresses, err := net.InterfaceAddrs()
	if err != nil {
		return false, fmt.Errorf("check local upstream exclusion: %w", err)
	}
	for _, address := range addresses {
		prefix, parseErr := netip.ParsePrefix(address.String())
		if parseErr == nil && prefix.Addr().Unmap() == target {
			return true, nil
		}
	}
	return false, nil
}
