// Package dcrouter discovers domain controllers and routes operations across them.
package dcrouter

import (
	"context"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/otuschhoff/adbind/internal/serviceport"
	"github.com/otuschhoff/adbind/pkg/logging"
	"github.com/otuschhoff/adbind/pkg/netutil"
)

const (
	dnsProbeDialTimeout    = 2 * time.Second
	dnsProbeLookupTimeout  = 3 * time.Second
	maxConcurrentDNSProbes = 8
	dnsRoleCheckKeyPrefix  = "rolecheck|dns|"
)

type hostResolver interface {
	LookupHost(context.Context, string) ([]string, error)
}

// UpdateDomainSRV updates controller addresses and starts probes using the
// caller's resolver, without storing it on the registry router.
func UpdateDomainSRV(appLogger *logging.Logger, r *Router, records []*net.SRV, resolve func(string) ([]string, error), resolver hostResolver) {
	updateDomainSRVWithGuard(appLogger, r, records, resolve, resolver, nil)
}

func updateDomainSRVWithGuard(appLogger *logging.Logger, r *Router, records []*net.SRV, resolve func(string) ([]string, error), resolver hostResolver, guard *netutil.LoopGuard) {
	if r == nil {
		return
	}
	known := dnsProbeBaseline(r)
	r.UpdateDomainSRV(records, resolve)
	probeNewDNSControllers(appLogger, r, records, known, resolver, guard)
}

func dnsProbeBaseline(r *Router) map[string]bool {
	known := make(map[string]bool)
	if r == nil {
		return known
	}
	for _, entry := range r.State().DCs {
		known[strings.ToLower(entry.DC.FQDN)] = len(entry.DC.IPs) > 0 || entry.LocalSite
	}
	return known
}

func collectNewDNSControllers(r *Router, records []*net.SRV, known map[string]bool) []DC {
	targets := make(map[string]bool, len(records))
	for _, record := range records {
		if record != nil {
			targets[strings.ToLower(strings.TrimSuffix(record.Target, "."))] = true
		}
	}
	var toProbe []DC
	for _, entry := range r.State().DCs {
		dc := entry.DC
		host := strings.ToLower(dc.FQDN)
		if targets[host] && !known[host] && len(dc.IPs) != 0 {
			toProbe = append(toProbe, dc)
		}
	}
	return toProbe
}

func probeNewDNSControllers(appLogger *logging.Logger, r *Router, records []*net.SRV, known map[string]bool, resolver hostResolver, guard *netutil.LoopGuard) {
	if r == nil || resolver == nil {
		return
	}
	toProbe := collectNewDNSControllers(r, records, known)
	if len(toProbe) == 0 {
		return
	}
	// Bound concurrent DNS capability probes and run them inside the router's
	// lifecycle-managed worker group so Router.Close cancels and drains them.
	var next atomic.Int64
	total := int64(len(toProbe))
	for range min(len(toProbe), maxConcurrentDNSProbes) {
		r.RunAsync(func(ctx context.Context) {
			for ctx.Err() == nil {
				idx := next.Add(1) - 1
				if idx < 0 || idx >= total {
					return
				}
				probeDNSCapability(ctx, appLogger, r, toProbe[idx], resolver, guard)
			}
		})
	}
}

func probeDNSCapability(ctx context.Context, appLogger *logging.Logger, r *Router, dc DC, resolver hostResolver, guard *netutil.LoopGuard) {
	defer func() {
		if recovered := recover(); recovered != nil && appLogger != nil {
			appLogger.Warnf("%s DNS capability probe panicked for %s: %v", r.LogPrefix(), dc.FQDN, recovered)
		}
	}()
	host := dc.FQDN
	debugEnabled := r.DebugEnabled()
	key := dnsRoleCheckKeyPrefix + strings.ToLower(host)
	_, _, shared := r.RoleCheck(ctx, key, func(work context.Context) (any, error) {
		if dnsCapabilityMatches(work, appLogger, r, &dc, debugEnabled, resolver, guard) && work.Err() == nil {
			r.MarkRole(host, DCRoleDNS)
			if appLogger != nil {
				appLogger.Infof("%s DNS capability test passed for %s - marked as DNS-capable", r.LogPrefix(), dc.FQDN)
			}
		}
		return struct{}{}, nil
	})

	if debugEnabled && shared && appLogger != nil {
		appLogger.Debugf("%s Reused in-flight DNS role check for %s", r.LogPrefix(), host)
	}
}

func dnsCapabilityMatches(ctx context.Context, appLogger *logging.Logger, r *Router, dc *DC, debugEnabled bool, resolver hostResolver, guard *netutil.LoopGuard) bool {
	if r == nil || dc == nil || len(dc.IPs) == 0 || resolver == nil {
		return false
	}
	logDebug := debugEnabled && appLogger != nil
	if logDebug {
		appLogger.Debugf("%s Starting DNS capability test for %s (IPs: %v)", r.LogPrefix(), dc.FQDN, dc.IPs)
	}

	dcIPPort := net.JoinHostPort(dc.IPs[0].String(), strconv.Itoa(serviceport.DNS))
	var control func(string, string, syscall.RawConn) error
	if guard != nil {
		control = guard.Control
	}
	directResolver := &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			d := net.Dialer{Timeout: dnsProbeDialTimeout, Control: control}
			return d.DialContext(ctx, network, dcIPPort)
		},
	}
	directCtx, directCancel := context.WithTimeout(ctx, dnsProbeLookupTimeout)
	defer directCancel()
	directAddrs, err := directResolver.LookupHost(directCtx, dc.FQDN)
	if err != nil {
		if logDebug {
			appLogger.Debugf("%s DNS capability test failed for %s (direct query to %s): %v", r.LogPrefix(), dc.FQDN, dc.IPs[0].String(), err)
		}
		return false
	}

	resolverCtx, resolverCancel := context.WithTimeout(ctx, dnsProbeLookupTimeout)
	defer resolverCancel()
	resolverAddrs, err := resolver.LookupHost(resolverCtx, dc.FQDN)
	if err != nil {
		if logDebug {
			appLogger.Debugf("%s DNS capability test failed for %s (reference query): %v", r.LogPrefix(), dc.FQDN, err)
		}
		return false
	}

	for _, addr := range directAddrs {
		if slices.Contains(resolverAddrs, addr) {
			return true
		}
	}
	if logDebug {
		appLogger.Debugf("%s DNS capability test inconclusive for %s - direct results %v != reference results %v",
			r.LogPrefix(), dc.FQDN, directAddrs, resolverAddrs)
	}
	return false
}
