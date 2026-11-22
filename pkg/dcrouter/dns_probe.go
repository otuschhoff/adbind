// Package dcrouter discovers domain controllers and routes operations across them.
package dcrouter

import (
	"context"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/otuschhoff/adbind/pkg/dns"
	"github.com/otuschhoff/adbind/pkg/logging"
)

func probeDNSCapability(ctx context.Context, r *Router, host string, dc *DC) {
	if dc == nil || len(dc.IPs) == 0 || dc.FQDN == "" {
		return
	}
	if !dns.IsResolverInitialized() {
		logging.Debugf("%s DNS capability probe deferred: global resolver is not initialized", r.LogPrefix())
		return
	}

	debugEnabled := r.DebugEnabled()
	key := fmt.Sprintf("rolecheck|dns|%s", strings.ToLower(host))
	result, _, shared := r.RoleCheck(ctx, key, func(work context.Context) (any, error) {
		if debugEnabled {
			logging.Debugf("%s Starting DNS capability test for %s (IPs: %v)", r.LogPrefix(), dc.FQDN, dc.IPs)
		}

		// Use first available IP for testing
		dcIP := dc.IPs[0]

		// Create a direct resolver to the DC's IP
		directResolver := &net.Resolver{
			PreferGo: true,
			Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
				d := net.Dialer{Timeout: 2 * time.Second}
				return d.DialContext(ctx, network, net.JoinHostPort(dcIP.String(), "53"))
			},
		}

		// Query the DC's FQDN via the direct resolver
		directCtx, directCancel := context.WithTimeout(work, 3*time.Second)
		defer directCancel()
		directAddrs, err := directResolver.LookupHost(directCtx, dc.FQDN)
		if err != nil {
			if debugEnabled {
				logging.Debugf("%s DNS capability test failed for %s (direct query to %s): %v", r.LogPrefix(), dc.FQDN, dcIP.String(), err)
			}
			return false, nil
		}

		// Query the same FQDN via the DNS service singleton
		singletonResolver := dns.GetResolver()
		singletonCtx, singletonCancel := context.WithTimeout(work, 3*time.Second)
		defer singletonCancel()
		singletonAddrs, err := singletonResolver.LookupHost(singletonCtx, dc.FQDN)
		if err != nil {
			if debugEnabled {
				logging.Debugf("%s DNS capability test failed for %s (singleton query): %v", r.LogPrefix(), dc.FQDN, err)
			}
			return false, nil
		}

		// Compare results - if they have at least one address in common, DC is likely DNS-capable
		for _, daddr := range directAddrs {
			for _, saddr := range singletonAddrs {
				if daddr == saddr {
					return true, nil
				}
			}
		}

		if debugEnabled {
			logging.Debugf("%s DNS capability test inconclusive for %s - direct results %v != singleton results %v",
				r.LogPrefix(), dc.FQDN, directAddrs, singletonAddrs)
		}

		return false, nil
	})

	dnsCapable, _ := result.(bool)
	if debugEnabled && shared {
		logging.Debugf("%s Reused in-flight DNS role check for %s", r.LogPrefix(), host)
	}
	if dnsCapable {
		r.MarkRole(host, DCRoleDNS)
		logging.Infof("%s DNS capability test passed for %s - marked as DNS-capable", r.LogPrefix(), dc.FQDN)
	}
}
