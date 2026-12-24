package domain

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/otuschhoff/adbind/internal/serviceport"
	"github.com/otuschhoff/adbind/pkg/dcrouter"
	"github.com/otuschhoff/adbind/pkg/ldapclient"
	"github.com/otuschhoff/adbind/pkg/ldaptransport"
	"github.com/otuschhoff/adbind/pkg/ldaputil"
	"github.com/otuschhoff/adbind/pkg/logging"
	"github.com/otuschhoff/adbind/pkg/netutil"
	"github.com/otuschhoff/ldap/v3"
)

const maxRetiredLDAPClients = 16

func (d *Domain) infof(format string, args ...any) {
	if d != nil && d.logger != nil {
		d.logger.Infof(format, args...)
	}
}

func (d *Domain) debugf(format string, args ...any) {
	if d != nil && d.logger != nil {
		d.logger.Debugf(format, args...)
	}
}

func (d *Domain) warnf(format string, args ...any) {
	if d != nil && d.logger != nil {
		d.logger.Warnf(format, args...)
	}
}

func (d *Domain) errorf(format string, args ...any) {
	if d != nil && d.logger != nil {
		d.logger.Errorf(format, args...)
	}
}

type ldapClientCandidate struct {
	fqdn   string
	client *ldapclient.ADClient
}

type ldapQueryResult[T any] struct {
	fqdn   string
	client *ldapclient.ADClient
	result T
	err    error
}

func (d *Domain) connectLDAPDC(cfg Config, dc AdDC) {
	d.connectLDAPDCContext(context.Background(), cfg, dc)
}

func (d *Domain) connectLDAPDCContext(ctx context.Context, cfg Config, dc AdDC) {
	if ctx == nil {
		ctx = context.Background()
	}
	ctx, cancel := context.WithTimeout(ctx, ldaputil.OperationTimeout)
	defer cancel()
	if d.lifecycleCtx != nil {
		stop := context.AfterFunc(d.lifecycleCtx, cancel)
		defer stop()
	}
	fqdn := strings.ToLower(strings.TrimSpace(dc.FQDN))
	if fqdn == "" {
		return
	}

	previous, pending, generation := d.reserveLDAPConnection(ctx, fqdn, dc)
	if pending == nil {
		return
	}
	defer d.wg.Done()
	defer func() {
		d.mu.Lock()
		delete(d.ldapConnecting, fqdn)
		delete(d.ldapPendingEndpoints, fqdn)
		close(pending)
		d.mu.Unlock()
	}()
	attempt, admitted := d.router.BeginAttempt(fqdn, dcrouter.DCRoleLDAP)
	if !admitted {
		return
	}
	d.connectLDAPAttempt(ctx, cfg, dc, fqdn, generation, previous, attempt)
}

func (d *Domain) connectLDAPAttempt(ctx context.Context, cfg Config, dc AdDC, fqdn string, generation uint64, previous *ldapclient.ADClient, attempt dcrouter.Attempt) {
	var client *ldapclient.ADClient
	attemptFinished := false
	installed := false
	defer func() {
		if recovered := recover(); recovered != nil {
			d.errorf("[DOMAIN] LDAP connect panicked domain=%s dc=%s: %v", d.dnsDomain, fqdn, recovered)
		}
		if client != nil && !installed {
			client.Close()
		}
		if !attemptFinished {
			d.router.FinishAttempt(attempt, context.Canceled)
		}
	}()

	var err error
	client, err = d.openLDAPConnection(ctx, cfg, dc, fqdn)
	if err == nil && client.LDAPConn() != nil {
		_, err = client.WithContext(ctx).Search(ldap.NewSearchRequest("", ldap.ScopeBaseObject, ldap.NeverDerefAliases, 1, 0, false, "(objectClass=*)", []string{attrHighestCommittedUSN}, nil))
	}
	feedback := d.ldapConnectionFeedback(ctx, fqdn, generation, previous, err)
	if err != nil {
		attemptFinished = true
		d.router.FinishAttempt(attempt, feedback)
		d.debugf("[DOMAIN] LDAP connect failed domain=%s dc=%s: %v", d.dnsDomain, fqdn, err)
		return
	}
	if !d.installLDAPConnection(ctx, fqdn, dc, generation, previous, client) {
		attemptFinished = true
		d.router.FinishAttempt(attempt, context.Canceled)
		return
	}
	installed = true
	attemptFinished = true
	d.router.FinishAttempt(attempt, nil)
	d.ldapConnectionReady(client, fqdn)
}

func (d *Domain) ldapConnectionFeedback(ctx context.Context, fqdn string, generation uint64, previous *ldapclient.ADClient, err error) error {
	feedback := err
	if previous != nil && err != nil {
		feedback = context.Canceled
	}
	d.mu.RLock()
	current := generation == d.ldapGeneration[fqdn]
	d.mu.RUnlock()
	if ctx.Err() != nil || !current {
		feedback = context.Canceled
	}
	return feedback
}

func (d *Domain) reserveLDAPConnection(ctx context.Context, fqdn string, dc AdDC) (*ldapclient.ADClient, chan struct{}, uint64) {
	sig := endpointSignature(dc)
	d.mu.Lock()
	select {
	case <-d.stopCh:
		d.mu.Unlock()
		return nil, nil, 0
	default:
	}
	previous := d.dcClients[fqdn]
	if len(d.ldapRetired) >= maxRetiredLDAPClients {
		d.mu.Unlock()
		return nil, nil, 0
	}
	if previous != nil && d.ldapEndpoints[fqdn] == sig {
		d.mu.Unlock()
		return nil, nil, 0
	}
	if pending := d.ldapConnecting[fqdn]; pending != nil {
		d.mu.Unlock()
		select {
		case <-pending:
		case <-ctx.Done():
		}
		return nil, nil, 0
	}
	if d.ldapConnecting == nil {
		d.ldapConnecting = make(map[string]chan struct{})
	}
	if d.ldapGeneration == nil {
		d.ldapGeneration = make(map[string]uint64)
	}
	if d.ldapPendingEndpoints == nil {
		d.ldapPendingEndpoints = make(map[string]string)
	}
	pending := make(chan struct{})
	d.ldapConnecting[fqdn] = pending
	d.wg.Add(1)
	d.ldapPendingEndpoints[fqdn] = sig
	generation := d.ldapGeneration[fqdn]
	d.mu.Unlock()
	return previous, pending, generation
}

func (d *Domain) openLDAPConnection(ctx context.Context, cfg Config, dc AdDC, fqdn string) (*ldapclient.ADClient, error) {
	server := "ldap://" + net.JoinHostPort(fqdn, strconv.Itoa(serviceport.LDAP))
	if endpoint, err := ldaptransport.Endpoint(cfg.LDAPServer); cfg.LDAPServer != "" && err == nil &&
		strings.EqualFold(strings.TrimSuffix(endpoint.Hostname(), "."), fqdn) {
		server = cfg.LDAPServer
	}
	factory := d.newLDAPClient
	if factory == nil {
		factory = func(ctx context.Context, cfg ldapclient.Config) (*ldapclient.ADClient, error) {
			return ldapclient.NewADClientContext(ctx, d.logger, cfg)
		}
	}
	client, err := factory(ctx, ldapclient.Config{
		Routing:                   cfg.Routing,
		LoopGuard:                 cfg.Routing.LoopGuard(),
		Metrics:                   cfg.Metrics,
		CacheWriter:               cfg.CacheWriter,
		Dialer:                    DirectoryDialer{dc: dc, guard: cfg.Routing.LoopGuard()},
		MachineService:            d.machineService,
		KerberosOwner:             cfg.KerberosOwner,
		Resolver:                  d.cfg.Resolver,
		Server:                    server,
		ProxySearch:               cfg.LDAPProxyReads,
		BaseDN:                    d.baseDN,
		HomeDirBasePath:           cfg.HomeDirBasePath,
		UseTLS:                    cfg.UseTLS,
		TLSCAFile:                 cfg.TLSCAFile,
		TLSRevocation:             cfg.TLSRevocation,
		Protection:                cfg.Protection,
		Trust:                     cfg.LDAPTrust,
		Isolated:                  cfg.IsolatedKerberos,
		Domain:                    "",
		DNSDomain:                 d.dnsDomain,
		PageSize:                  cfg.LDAPPageSize,
		KerberosKeytab:            cfg.KerberosKeytab,
		CredentialBackend:         cfg.CredentialBackend,
		KerberosPrincipal:         cfg.KerberosPrincipal,
		JoinIdentity:              cfg.JoinIdentity,
		KerberosServiceSPN:        cfg.KerberosServiceSPN,
		KerberosKDCOverride:       cfg.KerberosKDCOverride,
		KerberosKrbtgtKDCOverride: cfg.KerberosKrbtgtKDCOverride,
		DebugLDAP:                 cfg.DebugLDAP,
		Records:                   cfg.Records,
		DebugKrb5:                 cfg.DebugKrb5,
		DebugKrb5Cache:            cfg.DebugKrb5Cache,
		DebugGSSAPI:               cfg.DebugGSSAPI,
		DebugGSSAPISPNCandidates:  cfg.DebugGSSAPISPN,
	})
	if client == nil && err == nil {
		err = errors.New("LDAP factory returned no client")
	}
	return client, err
}

func (d *Domain) installLDAPConnection(ctx context.Context, fqdn string, dc AdDC, generation uint64, previous, client *ldapclient.ADClient) bool {
	d.mu.Lock()
	stopped := false
	select {
	case <-d.stopCh:
		stopped = true
	default:
	}
	if existing := d.dcClients[fqdn]; existing != previous || stopped || ctx.Err() != nil || generation != d.ldapGeneration[fqdn] {
		d.mu.Unlock()
		return false
	}
	d.dcClients[fqdn] = client
	if d.ldapEndpoints == nil {
		d.ldapEndpoints = make(map[string]string)
	}
	d.ldapEndpoints[fqdn] = endpointSignature(dc)
	closePrevious := previous != client && d.retireLDAPClientLocked(previous)
	d.mu.Unlock()
	if closePrevious {
		d.closeRetiredLDAPClient(previous)
	}
	return true
}

func (d *Domain) ldapConnectionReady(client *ldapclient.ADClient, fqdn string) {
	d.infof("[DOMAIN] Connected LDAP DC domain=%s dc=%s", d.dnsDomain, fqdn)
	if client.LDAPConn() == nil {
		return
	}
	d.triggerJoinedDomainWarmup(client, fqdn)
	d.triggerDomainDNSOptimization(client, fqdn)
	d.setState(StateLDAPOnline)
	d.setState(StateOnline)

	// Proactively refresh watched objects only when auto-refresh is enabled.
	if !d.cfg.DisableLDAPAutoRefresh {
		d.refreshWatchedObjectsForDC(fqdn)
	}
}

func (d *Domain) triggerJoinedDomainWarmup(client *ldapclient.ADClient, dcFQDN string) {
	if client == nil || d.cfg.IsolatedKerberos {
		return
	}
	d.joinedWarmup.Do(func() {
		d.infof("[DOMAIN] Starting joined-domain LDAP ticket warmup (dc=%s)", dcFQDN)
		client.WarmupJoinedDomainLDAPTickets()
	})
}

func (d *Domain) triggerDomainDNSOptimization(client *ldapclient.ADClient, dcFQDN string) {
	if client == nil || d.cfg.IsolatedKerberos {
		return
	}
	d.dnsOptimize.Do(func() {
		if err := client.OptimizeDNSServersForDomain(); err != nil {
			d.warnf("[DOMAIN] DNS optimization skipped for %s via %s: %v", d.dnsDomain, dcFQDN, err)
			return
		}
		d.infof("[DOMAIN] DNS optimization applied for %s via %s", d.dnsDomain, dcFQDN)
	})
}

func (d *Domain) pickClient() (*ldapclient.ADClient, func()) {
	clients := d.orderedLDAPClients()
	for _, candidate := range clients {
		if release, ok := d.borrowLDAPClient(candidate); ok {
			return candidate.client.WithContext(d.queryContext()), release
		}
	}
	return nil, func() {}
}

func (d *Domain) orderedLDAPClients() []ldapClientCandidate {
	d.mu.RLock()
	defer d.mu.RUnlock()
	if len(d.dcClients) == 0 {
		return nil
	}

	type rankedLDAPClient struct {
		candidate ldapClientCandidate
		rank      int
	}
	ranked := make([]rankedLDAPClient, 0, len(d.dcClients))
	seen := make(map[string]struct{}, len(d.dcClients))

	for _, dc := range d.router.GetAllDCsWithRole(dcrouter.DCRoleLDAP) {
		fqdn := strings.ToLower(strings.TrimSpace(dc.FQDN))
		if fqdn != "" {
			if c := d.dcClients[fqdn]; c != nil {
				ranked = append(ranked, rankedLDAPClient{
					candidate: ldapClientCandidate{fqdn: fqdn, client: c},
					rank:      healthRank(d.router.Health(fqdn, dcrouter.DCRoleLDAP).Status),
				})
				seen[fqdn] = struct{}{}
			}
		}
	}

	keys := make([]string, 0, len(d.dcClients))
	for fqdn, client := range d.dcClients {
		if client == nil {
			continue
		}
		if _, ok := seen[fqdn]; ok {
			continue
		}
		keys = append(keys, fqdn)
	}
	slices.Sort(keys)
	for _, fqdn := range keys {
		ranked = append(ranked, rankedLDAPClient{
			candidate: ldapClientCandidate{fqdn: fqdn, client: d.dcClients[fqdn]},
			rank:      healthRank(d.router.Health(fqdn, dcrouter.DCRoleLDAP).Status),
		})
	}
	slices.SortStableFunc(ranked, func(first, second rankedLDAPClient) int {
		return cmp.Compare(first.rank, second.rank)
	})

	ordered := make([]ldapClientCandidate, len(ranked))
	for i, item := range ranked {
		ordered[i] = item.candidate
	}
	return ordered
}

func healthRank(status dcrouter.HealthStatus) int {
	switch status {
	case dcrouter.HealthHealthy:
		return 0
	case dcrouter.HealthUnknown:
		return 1
	case dcrouter.HealthDegraded, dcrouter.HealthUnavailable, dcrouter.HealthStopped:
		return 2
	}
	return 2
}

func isRetryableLDAPError(err error) bool {
	return dcrouter.Retryable(err)
}

func logLDAPQueryFailure(appLogger *logging.Logger, d *Domain, opName string, target string, fqdn string, err error) {
	appLogger.Warnf("[DOMAIN] %s failed domain=%s target=%s dc=%s kind=%s err=%v", opName, d.dnsDomain, target, fqdn, dcrouter.ClassifyError(err), err)
}

type timedLDAPRead[T any] struct {
	value   T
	elapsed time.Duration
}

func withLDAPFailoverTimed[T any](d *Domain, opName string, target string, fn func(*ldapclient.ADClient) (T, error)) (timedLDAPRead[T], error) {
	return withLDAPFailoverTimedContext(
		d.queryContext(), d, opName, target,
		func(ctx context.Context, client *ldapclient.ADClient) (T, error) { return fn(client.WithContext(ctx)) },
	)
}

func ldapContextError(ctx context.Context) error {
	status := ctx.Err()
	if status == nil {
		return nil
	}
	cause := context.Cause(ctx)
	if !errors.Is(status, cause) {
		status = errors.Join(status, cause)
	}
	return fmt.Errorf("LDAP read context: %w", status)
}

func (d *Domain) reserveLDAPAttempt(candidate ldapClientCandidate) (dcrouter.Attempt, func()) {
	var zero dcrouter.Attempt
	release, borrowed := d.borrowLDAPClient(candidate)
	if !borrowed {
		return zero, nil
	}
	attempt, ok := d.router.BeginAttempt(candidate.fqdn, dcrouter.DCRoleLDAP)
	if !ok {
		release()
		return zero, nil
	}
	return attempt, release
}

func hedgeLDAPReads[T any](
	ctx context.Context,
	next func() (func(context.Context) (T, error), func()),
	delay time.Duration,
) (netutil.HedgeResult[T], error) {
	checks := []func(){}
	admit := func() (func(context.Context) (T, error), bool) {
		run, abandon := next()
		if run == nil {
			return nil, false
		}
		started := false
		checks = append(checks, func() {
			if !started {
				abandon()
			}
		})
		return func(ctx context.Context) (T, error) {
			started = true
			return run(ctx)
		}, true
	}
	result, err := netutil.Hedge(ctx, admit, delay, isRetryableLDAPError, nil)
	// The runner joins workers before we inspect which reservations were claimed.
	for _, cleanup := range checks {
		cleanup()
	}
	if err != nil {
		return result, fmt.Errorf("hedged LDAP read: %w", err)
	}
	return result, nil
}

func withLDAPFailoverTimedContext[T any](ctx context.Context, d *Domain, opName string, target string, fn func(context.Context, *ldapclient.ADClient) (T, error)) (timedLDAPRead[T], error) {
	ctx, cancel := context.WithTimeout(ctx, ldaputil.OperationTimeout)
	defer cancel()
	select {
	case <-d.stopCh:
		return timedLDAPRead[T]{}, ErrStopped
	default:
	}
	if d.lifecycleCtx != nil {
		stop := context.AfterFunc(d.lifecycleCtx, cancel)
		defer stop()
	}
	if err := ldapContextError(ctx); err != nil {
		return timedLDAPRead[T]{}, err
	}
	clients := d.orderedLDAPClients()
	if len(clients) == 0 {
		d.recoverLDAPContext(ctx)
		clients = d.orderedLDAPClients()
	}
	if err := ldapContextError(ctx); err != nil {
		return timedLDAPRead[T]{}, err
	}
	if len(clients) == 0 {
		return timedLDAPRead[T]{}, fmt.Errorf("%s failed: no LDAP DC connection available for domain %s", opName, d.dnsDomain)
	}

	start := time.Now()
	admit := ldapReadAdmission(d, clients, opName, target, fn)
	delay := ldapReadHedgeDelay
	if d.cfg.DisableLDAPReadHedge {
		delay = -1
	}
	result, err := hedgeLDAPReads(ctx, admit, delay)
	if canceled := ldapContextError(ctx); canceled != nil {
		return timedLDAPRead[T]{elapsed: time.Since(start)}, errors.Join(err, canceled)
	}
	if err == nil {
		return timedLDAPRead[T]{value: result.Value.result, elapsed: time.Since(start)}, nil
	}
	if result.Attempts == 0 && ctx.Err() == nil {
		err = ldap.NewError(ldap.LDAPResultUnavailable, errors.New("all LDAP candidates are in backoff"))
	}
	return timedLDAPRead[T]{elapsed: time.Since(start)}, fmt.Errorf("%s failed across %d LDAP DCs for %s: %w", opName, result.Attempts, target, err)
}

func ldapReadAdmission[T any](
	d *Domain,
	clients []ldapClientCandidate,
	opName, target string,
	fn func(context.Context, *ldapclient.ADClient) (T, error),
) func() (func(context.Context) (ldapQueryResult[T], error), func()) {
	next := 0
	return func() (func(context.Context) (ldapQueryResult[T], error), func()) {
		for next < len(clients) {
			candidate := clients[next]
			next++
			attempt, release := d.reserveLDAPAttempt(candidate)
			if release == nil {
				continue
			}
			return func(ctx context.Context) (ldapQueryResult[T], error) {
					defer release()
					attemptCtx, cancel := context.WithTimeout(ctx, ldapAttemptTimeout)
					defer cancel()
					result, err := fn(attemptCtx, candidate.client)
					d.finishLDAPReadAttempt(ctx, candidate, attempt, opName, target, err)
					reply := ldapQueryResult[T]{fqdn: candidate.fqdn, client: candidate.client, result: result, err: err}
					if err != nil {
						return reply, fmt.Errorf("%s: %w", candidate.fqdn, err)
					}
					return reply, nil
				}, func() {
					d.router.FinishAttempt(attempt, context.Canceled)
					release()
				}
		}
		return nil, nil
	}
}

func (d *Domain) finishLDAPReadAttempt(
	ctx context.Context,
	candidate ldapClientCandidate,
	attempt dcrouter.Attempt,
	opName, target string,
	err error,
) {
	d.mu.RLock()
	current := d.dcClients[candidate.fqdn] == candidate.client
	d.mu.RUnlock()
	feedback := err
	if ctx.Err() != nil || !current {
		feedback = context.Canceled
	}
	d.router.FinishAttempt(attempt, feedback)
	if err != nil && ctx.Err() == nil {
		logLDAPQueryFailure(d.logger, d, opName, target, candidate.fqdn, err)
		if dcrouter.ClassifyError(err) == dcrouter.FailureTransport {
			d.retireLDAPCandidate(candidate)
		}
	}
}
