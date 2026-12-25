package netutil

import (
	"fmt"
	"net"
	"net/netip"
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
	// Normalize IPv4-mapped IPv6 addresses (e.g. [::ffff:127.0.0.1]:88) at
	// registration time so they always match Unmap()ped targets in Control().
	normalized := make([]netip.AddrPort, len(endpoints))
	for i, endpoint := range endpoints {
		normalized[i] = netip.AddrPortFrom(endpoint.Addr().Unmap(), endpoint.Port())
	}
	g.mu.Lock()
	if g.refs == nil {
		g.refs = make(map[netip.AddrPort]int)
	}
	for _, endpoint := range normalized {
		g.refs[endpoint]++
	}
	g.mu.Unlock()
	return sync.OnceFunc(func() {
		g.mu.Lock()
		defer g.mu.Unlock()
		for _, endpoint := range normalized {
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
	g.mu.RLock()
	defer g.mu.RUnlock()
	if len(g.refs) == 0 {
		return false, false
	}
	if g.refs[target] > 0 {
		return true, false
	}
	port := target.Port()
	if target.Addr().Is4() {
		return false, g.refs[netip.AddrPortFrom(netip.AddrFrom4([4]byte{}), port)] > 0
	}
	return false, g.refs[netip.AddrPortFrom(netip.IPv6Unspecified(), port)] > 0
}

func isLocalAddress(target netip.Addr) (bool, error) {
	if target.IsLoopback() || target.IsUnspecified() {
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
