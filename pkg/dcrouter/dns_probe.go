// Package dcrouter discovers domain controllers and routes operations across them.
package dcrouter

import (
	"context"
	"fmt"
	"net"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/otuschhoff/adbind/internal/serviceport"
	"github.com/otuschhoff/adbind/pkg/logging"
)

type hostResolver interface {
	LookupHost(context.Context, string) ([]string, error)
}

// UpdateDomainSRV updates controller addresses and starts probes using the
// caller's resolver, without storing it on the registry router.
func UpdateDomainSRV(appLogger *logging.Logger, r *Router, records []*net.SRV, resolve func(string) ([]string, error), resolver hostResolver) {
	known := dnsProbeBaseline(r)
	r.UpdateDomainSRV(records, resolve)
	probeNewDNSControllers(appLogger, r, records, known, resolver)
}

func dnsProbeBaseline(r *Router) map[string]bool {
	known := make(map[string]bool)
	for _, entry := range r.State().DCs {
		known[strings.ToLower(entry.DC.FQDN)] = len(entry.DC.IPs) > 0 || entry.LocalSite
	}
	return known
}

func probeNewDNSControllers(appLogger *logging.Logger, r *Router, records []*net.SRV, known map[string]bool, resolver hostResolver) {
	if resolver == nil {
		return
	}
	targets := make(map[string]bool, len(records))
	for _, record := range records {
		if record != nil {
			targets[strings.ToLower(strings.TrimSuffix(record.Target, "."))] = true
		}
	}
	for _, entry := range r.State().DCs {
		dc := entry.DC
		host := strings.ToLower(dc.FQDN)
		if targets[host] && !known[host] && len(dc.IPs) != 0 {
			// A detached waiter lets the router track and drain the keyed work.
			go probeDNSCapability(appLogger, r, dc, resolver)
		}
	}
}

func probeDNSCapability(appLogger *logging.Logger, r *Router, dc DC, resolver hostResolver) {
	host := dc.FQDN
	debugEnabled := r.DebugEnabled()
	key := fmt.Sprintf("rolecheck|dns|%s", strings.ToLower(host))
	_, _, shared := r.RoleCheck(context.Background(), key, func(work context.Context) (any, error) {
		if dnsCapabilityMatches(work, appLogger, r, &dc, debugEnabled, resolver) && work.Err() == nil {
			r.MarkRole(host, DCRoleDNS)
			appLogger.Infof("%s DNS capability test passed for %s - marked as DNS-capable", r.LogPrefix(), dc.FQDN)
		}
		return nil, nil
	})

	if debugEnabled && shared {
		appLogger.Debugf("%s Reused in-flight DNS role check for %s", r.LogPrefix(), host)
	}
}

func dnsCapabilityMatches(ctx context.Context, appLogger *logging.Logger, r *Router, dc *DC, debugEnabled bool, resolver hostResolver) bool {
	if debugEnabled {
		appLogger.Debugf("%s Starting DNS capability test for %s (IPs: %v)", r.LogPrefix(), dc.FQDN, dc.IPs)
	}

	dcIP := dc.IPs[0]
	directResolver := &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			d := net.Dialer{Timeout: 2 * time.Second}
			return d.DialContext(ctx, network, net.JoinHostPort(dcIP.String(), strconv.Itoa(serviceport.DNS)))
		},
	}
	directCtx, directCancel := context.WithTimeout(ctx, 3*time.Second)
	defer directCancel()
	directAddrs, err := directResolver.LookupHost(directCtx, dc.FQDN)
	if err != nil {
		if debugEnabled {
			appLogger.Debugf("%s DNS capability test failed for %s (direct query to %s): %v", r.LogPrefix(), dc.FQDN, dcIP.String(), err)
		}
		return false
	}

	resolverCtx, resolverCancel := context.WithTimeout(ctx, 3*time.Second)
	defer resolverCancel()
	resolverAddrs, err := resolver.LookupHost(resolverCtx, dc.FQDN)
	if err != nil {
		if debugEnabled {
			appLogger.Debugf("%s DNS capability test failed for %s (reference query): %v", r.LogPrefix(), dc.FQDN, err)
		}
		return false
	}

	for _, addr := range directAddrs {
		if slices.Contains(resolverAddrs, addr) {
			return true
		}
	}
	if debugEnabled {
		appLogger.Debugf("%s DNS capability test inconclusive for %s - direct results %v != reference results %v",
			r.LogPrefix(), dc.FQDN, directAddrs, resolverAddrs)
	}
	return false
}
