package netutil

import (
	"fmt"
	"net"
	"net/netip"
	"slices"
	"sync"
	"syscall"
)

var localEndpoints = struct {
	sync.RWMutex
	refs map[netip.AddrPort]int
}{refs: make(map[netip.AddrPort]int)}

// RegisterLocalEndpoints protects discovery and forwarding, including workers
// detached from request cancellation, until all owned listeners have drained.
func RegisterLocalEndpoints(endpoints []netip.AddrPort) func() {
	endpoints = slices.Clone(endpoints)
	localEndpoints.Lock()
	for _, endpoint := range endpoints {
		localEndpoints.refs[endpoint]++
	}
	localEndpoints.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() {
			localEndpoints.Lock()
			defer localEndpoints.Unlock()
			for _, endpoint := range endpoints {
				localEndpoints.refs[endpoint]--
				if localEndpoints.refs[endpoint] == 0 {
					delete(localEndpoints.refs, endpoint)
				}
			}
		})
	}
}

// GuardLocalProxyDial runs after hostname resolution but before connecting.
func GuardLocalProxyDial(_, address string, _ syscall.RawConn) error {
	target, err := netip.ParseAddrPort(address)
	if err != nil {
		return fmt.Errorf("invalid resolved upstream endpoint: %w", err)
	}
	target = netip.AddrPortFrom(target.Addr().Unmap(), target.Port())
	localEndpoints.RLock()
	defer localEndpoints.RUnlock()
	for endpoint := range localEndpoints.refs {
		if endpoint.Port() != target.Port() || endpoint.Addr().Is4() != target.Addr().Is4() {
			continue
		}
		local, err := sameLocalAddress(endpoint.Addr(), target.Addr())
		if err != nil {
			return err
		}
		if local {
			return fmt.Errorf("upstream %s would recurse through a configured local proxy", target)
		}
	}
	return nil
}

func sameLocalAddress(listener, target netip.Addr) (bool, error) {
	if !listener.IsUnspecified() {
		return listener == target, nil
	}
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
