package domain

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/otuschhoff/adbind/pkg/dcrouter"
	"github.com/otuschhoff/adbind/pkg/dns"
	"github.com/otuschhoff/adbind/pkg/domain/discovery"
	"github.com/otuschhoff/adbind/pkg/domaininfo"
	"github.com/otuschhoff/adbind/pkg/krb5"
	"github.com/otuschhoff/adbind/pkg/ldapcache"
	"github.com/otuschhoff/adbind/pkg/ldapclient"
	"github.com/otuschhoff/adbind/pkg/ldaputil"
	"github.com/otuschhoff/adbind/pkg/logging"
	"github.com/otuschhoff/adbind/pkg/netutil"
	"github.com/otuschhoff/adbind/pkg/persist"
	"github.com/otuschhoff/adbind/pkg/sshconfig"
)

type Config struct {
	ServiceLimits   netutil.Limits
	DNSDomain       string
	HomeDirBasePath string

	KerberosKeytab    string
	KerberosPrincipal string
	UseTLS            bool

	DebugLDAP bool

	NegativeDNSCacheTTL  time.Duration
	DNSFallbackWait      time.Duration
	DNSBootstrapFallback string
	DebugKrb5            bool
	DebugKrb5Cache       bool
	DebugGSSAPI          bool
	DebugGSSAPISPN       bool
	DebugDNSCache        bool
	DebugDNSLookups      bool
	DebugDNSMgr          bool

	PollInterval time.Duration

	TrustDomainRescanInterval time.Duration
	DCRescanInterval          time.Duration
	SiteRescanInterval        time.Duration
	EnableCLDAP               bool
	DisableLDAPAutoRefresh    bool
}

type Domain struct {
	*domainState
	requestCtx context.Context
}

type domainState struct {
	dnsDomain string
	baseDN    string
	cfg       Config

	router *dcrouter.Router

	dnsEnsureMu sync.Mutex
	krbEnsureMu sync.Mutex

	mu        sync.RWMutex
	dcClients map[string]*ldapclient.ADClient // fqdn(lower) -> client
	lastUSN   map[string]uint64               // fqdn(lower) -> highestCommittedUSN
	watchedDN map[string]struct{}             // dn(lower) -> watched

	stateMu       sync.RWMutex
	state         State
	stateAt       time.Time
	stateStopped  bool
	stateDCRouter bool
	stateDNS      bool
	stateDiscover bool
	stateKRB      bool
	stateLDAP     bool
	nextHookID    uint64
	stateHooks    map[State]map[uint64]func(StateSnapshot)
	targetHooks   map[Target]map[uint64]func(TargetSnapshot)
	targetWaiters map[Target][]chan struct{}

	stopOnce sync.Once
	stopCh   chan struct{}
	wg       sync.WaitGroup

	unsubLDAP func()
	unsubKRB  func()

	dnsResolverSvc *dns.ResolverService
	krbProxySvc    *krb5.ProxyService
	sshOnce        sync.Once
	joinedWarmup   sync.Once
	dnsOptimize    sync.Once
	trustScanOnce  sync.Once

	trustCacheMu       sync.RWMutex
	trustDomainCache   []ldapclient.TrustedDomainInfo
	trustDomainAt      time.Time
	trustDomainScanMu  sync.Mutex
	trustDomainCond    *sync.Cond
	trustDomainBusy    bool
	trustedWarmups     sync.Map
	dcScanOnce         sync.Once
	dcCacheMu          sync.RWMutex
	dcCache            map[string][]CachedDC
	dcCacheAt          time.Time
	dnSAMVerifyMu      sync.Mutex
	dnSAMVerifyPending map[string]struct{}
	dnSAMVerifyLast    map[string]time.Time
	domainInfoScanOnce sync.Once
	domainInfoCacheMu  sync.RWMutex
	domainInfoCache    map[string]*DomainInfo
	listGroupsWarmMu   sync.Mutex
	listGroupsWarmed   bool
	domainMetaMu       sync.RWMutex
	cachedNetbiosName  string
	cachedDomainSID    SID

	idx *index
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

func New(cfg Config) (*Domain, error) {
	dnsDomain := normalizeDomain(cfg.DNSDomain)
	if dnsDomain == "" {
		return nil, fmt.Errorf("domain dns name is required")
	}
	if cfg.KerberosKeytab == "" || cfg.KerberosPrincipal == "" {
		return nil, fmt.Errorf("kerberos keytab/principal required")
	}
	baseDN := domaininfo.DomainToBaseDN(dnsDomain)
	if baseDN == "" {
		return nil, fmt.Errorf("failed to derive base DN for %s", dnsDomain)
	}

	d := &Domain{domainState: &domainState{
		dnsDomain:          dnsDomain,
		baseDN:             baseDN,
		cfg:                cfg,
		router:             dcrouter.GetDomainRouter(dnsDomain),
		dcClients:          make(map[string]*ldapclient.ADClient),
		lastUSN:            make(map[string]uint64),
		watchedDN:          make(map[string]struct{}),
		state:              StateCreated,
		stateAt:            time.Now().UTC(),
		stateHooks:         make(map[State]map[uint64]func(StateSnapshot)),
		targetHooks:        make(map[Target]map[uint64]func(TargetSnapshot)),
		targetWaiters:      make(map[Target][]chan struct{}),
		stopCh:             make(chan struct{}),
		dcCache:            make(map[string][]CachedDC),
		dnSAMVerifyPending: make(map[string]struct{}),
		dnSAMVerifyLast:    make(map[string]time.Time),
		domainInfoCache:    make(map[string]*DomainInfo),
		idx:                newIndex(dnsDomain, persist.Global()),
	}}
	d.trustDomainCond = sync.NewCond(&d.trustDomainScanMu)
	return d, nil
}

func (d *Domain) DNSDomain() string { return d.dnsDomain }

func (d *Domain) WithContext(ctx context.Context) *Domain {
	return &Domain{domainState: d.domainState, requestCtx: ctx}
}

func (d *Domain) queryContext() context.Context {
	if d.requestCtx != nil {
		return d.requestCtx
	}
	return context.Background()
}

// Router exposes the underlying dcrouter for transitional callers.
// Prefer Domain DC getters for new code paths.
func (d *Domain) Router() *dcrouter.Router { return d.router }

func (d *Domain) Start(ctx context.Context, cfg Config) error {
	if ctx == nil {
		ctx = context.Background()
	}
	interval := cfg.PollInterval
	if interval <= 0 {
		interval = 1 * time.Minute
	}

	if err := d.startDCRouter(cfg); err != nil {
		return err
	}
	d.startDNSAMVerificationLoop()
	// Warm persisted indexes early so cache-first lookups are fast before LDAP comes online.
	d.rebuildIndexesFromCache()
	if err := d.startDiscoveryAndBindings(cfg); err != nil {
		return err
	}
	if err := d.startCacheRefresh(interval); err != nil {
		return err
	}
	d.startManagedScanners(cfg)
	return nil
}

func (d *Domain) startManagedScanners(cfg Config) {
	d.StartTrustDomainScanner(cfg.TrustDomainRescanInterval)
	d.StartDomainDCScanner(cfg.DCRescanInterval)
	d.StartDomainInfoScanner(DomainInfoScannerOptions{
		SiteRefreshInterval: cfg.SiteRescanInterval,
		EnableCLDAP:         cfg.EnableCLDAP,
	})
}

func (d *Domain) startDCRouter(cfg Config) error {
	_ = cfg
	dns.SetTopologyDNSProvider(dcrouter.DNSProvider())
	d.setState(StateDCRouterReady)
	return nil
}

func (d *Domain) startDiscoveryAndBindings(cfg Config) error {
	if err := d.startDNSInfrastructure(cfg); err != nil {
		return err
	}
	if err := d.startKRBInfrastructure(cfg); err != nil {
		return err
	}
	if err := d.startDiscovery(); err != nil {
		return err
	}
	if err := d.startLDAPPool(cfg); err != nil {
		return err
	}
	return nil
}

func (d *Domain) startDiscovery() error {
	// Ensure domain discovery has run at least once.
	if err := discovery.EnsureDomainDiscovered(d.dnsDomain); err != nil {
		logging.Debugf("[DOMAIN] DiscoverDomain(%s) failed: %v", d.dnsDomain, err)
	}
	d.setState(StateDiscovered)
	return nil
}

// EnsureDNS ensures DNS resolver infrastructure is online for this domain.
// It is safe to call repeatedly.
func (d *Domain) EnsureDNS(ctx context.Context) error {
	if d.DNSOnline() {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	d.dnsEnsureMu.Lock()
	defer d.dnsEnsureMu.Unlock()

	if d.DNSOnline() {
		return nil
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	if err := d.startDNSInfrastructure(d.cfg); err != nil {
		return err
	}
	if !d.DNSOnline() {
		return fmt.Errorf("dns resolver service unavailable")
	}
	return d.WaitFor(ctx, TargetDNSOnline)
}

// EnsureKRB ensures KRB infrastructure is online for this domain.
// It is safe to call repeatedly.
func (d *Domain) EnsureKRB(ctx context.Context) error {
	if d.KRBOnline() {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	d.krbEnsureMu.Lock()
	defer d.krbEnsureMu.Unlock()

	if d.KRBOnline() {
		return nil
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	if err := d.startKRBInfrastructure(d.cfg); err != nil {
		return err
	}
	if !d.KRBOnline() {
		return fmt.Errorf("krb infrastructure unavailable")
	}
	return d.WaitFor(ctx, TargetKRBOnline)
}

func (d *Domain) startDNSInfrastructure(cfg Config) error {
	dns.InitializeGlobalResolver(dns.ResolverOptions{
		NegativeTTL:          cfg.NegativeDNSCacheTTL,
		FallbackWait:         cfg.DNSFallbackWait,
		DebugCache:           cfg.DebugDNSCache,
		DebugLookups:         cfg.DebugDNSLookups,
		DebugManager:         cfg.DebugDNSMgr,
		PrimaryDomain:        d.dnsDomain,
		BootstrapFallbackDNS: cfg.DNSBootstrapFallback,
	})

	svc, err := dns.StartLocalResolverServiceWithLimits("127.0.0.1:53", cfg.ServiceLimits)
	if err != nil {
		logging.Infof("[DOMAIN] DNS resolver service disabled: %v", err)
		return nil
	}
	d.dnsResolverSvc = svc
	logging.Infof("[DOMAIN] DNS resolver service enabled on localhost:53 (UDP/TCP)")
	if err := dns.SyncLocalResolvConfForResolver(d.dnsDomain); err != nil {
		logging.Warnf("[DOMAIN] DNS resolver resolv.conf sync skipped: %v", err)
	}
	d.setState(StateDNSReady)
	return nil
}

func (d *Domain) startKRBInfrastructure(cfg Config) error {
	_ = cfg
	if d.router != nil && d.unsubKRB == nil {
		d.unsubKRB = d.router.AddOnDcRoleAddKRB(func(host string, dc *dcrouter.DC) {
			_ = host
			_ = dc
			d.setState(StateKRBOnline)
			d.enableSSHKerberosOnce("KRB-role callback")
		})
	}

	if d.hasKRBRoleDCs() {
		d.setState(StateKRBOnline)
	}

	if d.krbProxySvc != nil {
		d.enableSSHKerberosOnce("KRB proxy service")
		return nil
	}

	svc, err := krb5.StartProxyServiceWithLimits("127.0.0.1:88", cfg.ServiceLimits)
	if err != nil {
		logging.Infof("[DOMAIN] KRB5 proxy service disabled: %v", err)
		d.enableSSHKerberosOnce("KRB proxy service unavailable")
		return nil
	}
	d.krbProxySvc = svc
	logging.Infof("[DOMAIN] KRB5 proxy service enabled on :88 (UDP/TCP)")
	if err := krb5.SyncLocalKrb5ConfForProxy(d.dnsDomain); err != nil {
		logging.Warnf("[DOMAIN] KRB5 proxy krb5.conf sync skipped: %v", err)
	}
	d.enableSSHKerberosOnce("KRB proxy service")
	return nil
}

func (d *Domain) hasKRBRoleDCs() bool {
	dcs, _ := d.GetKrbDCs()
	return len(dcs) > 0
}

func (d *Domain) startLDAPPool(cfg Config) error {
	// Connect to already-known LDAP DCs.
	dcs, _ := d.GetLdapDCs()
	for _, dc := range dcs {
		d.connectLDAPDC(cfg, dc)
	}

	// Subscribe to future LDAP DC discoveries.
	d.unsubLDAP = d.router.AddOnDcRoleAddLDAP(func(host string, dc *dcrouter.DC) {
		_ = host
		if dc == nil {
			return
		}
		d.connectLDAPDC(cfg, toAdDC(*dc, ""))
	})
	return nil
}

func (d *Domain) startCacheRefresh(interval time.Duration) error {
	if d.cfg.DisableLDAPAutoRefresh {
		logging.Infof("[DOMAIN] LDAP auto-refresh disabled by configuration")
		return nil
	}

	// Delay cache refresh startup until LDAP is available.
	d.wg.Add(1)
	go func() {
		defer d.wg.Done()

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		go func() {
			select {
			case <-d.stopCh:
				cancel()
			case <-ctx.Done():
			}
		}()

		if err := d.WaitFor(ctx, TargetLDAPOnline); err != nil {
			return
		}

		// Best-effort rebuild of username/group indexes from existing persisted cache.
		d.rebuildIndexesFromCache()

		// Start USN poller after LDAP readiness target is reached.
		d.pollUSNLoop(interval)
	}()
	return nil
}

func (d *Domain) Close() error {
	d.stopOnce.Do(func() {
		d.setState(StateStopped)
		close(d.stopCh)
		if d.unsubLDAP != nil {
			d.unsubLDAP()
		}
		if d.unsubKRB != nil {
			d.unsubKRB()
		}
	})
	d.wg.Wait()

	d.mu.Lock()
	defer d.mu.Unlock()
	if d.dnsResolverSvc != nil {
		_ = d.dnsResolverSvc.Close()
		if err := dns.RemoveProxyNameserverFromResolvConf(); err != nil {
			logging.Warnf("[DOMAIN] DNS resolver shutdown resolv.conf cleanup skipped: %v", err)
		}
		d.dnsResolverSvc = nil
	}
	if d.krbProxySvc != nil {
		_ = d.krbProxySvc.Close()
		if err := krb5.RestoreLocalKrb5ConfAfterProxy(d.dnsDomain); err != nil {
			logging.Warnf("[DOMAIN] KRB5 proxy shutdown krb5.conf restore skipped: %v", err)
		}
		d.krbProxySvc = nil
	}
	for fqdn, c := range d.dcClients {
		if c != nil {
			c.Close()
		}
		delete(d.dcClients, fqdn)
	}
	return nil
}

func (d *Domain) enableSSHKerberosOnce(trigger string) {
	if d.dnsDomain == "" {
		return
	}
	dcs, _ := d.GetKrbDCs()
	if len(dcs) == 0 {
		return
	}
	d.sshOnce.Do(func() {
		logging.Infof("[DOMAIN] Enabling SSH Kerberos/GSSAPI config (trigger=%s krbDCs=%d)", trigger, len(dcs))
		if err := sshconfig.ConfigureKerberosGSSAPI(); err != nil {
			logging.Warnf("[DOMAIN] SSH Kerberos/GSSAPI config skipped: %v", err)
		}
	})
}

func (d *Domain) connectLDAPDC(cfg Config, dc AdDC) {
	d.connectLDAPDCContext(context.Background(), cfg, dc)
}

func (d *Domain) connectLDAPDCContext(ctx context.Context, cfg Config, dc AdDC) {
	fqdn := strings.ToLower(strings.TrimSpace(dc.FQDN))
	if fqdn == "" {
		return
	}

	d.mu.RLock()
	_, ok := d.dcClients[fqdn]
	d.mu.RUnlock()
	if ok {
		return
	}

	server := fmt.Sprintf("ldap://%s:389", fqdn)
	client, err := ldapclient.NewADClientContext(ctx, ldapclient.Config{
		Server:            server,
		BaseDN:            d.baseDN,
		HomeDirBasePath:   cfg.HomeDirBasePath,
		UseTLS:            cfg.UseTLS,
		Domain:            "",
		DNSDomain:         d.dnsDomain,
		PageSize:          1000,
		KerberosKeytab:    cfg.KerberosKeytab,
		KerberosPrincipal: cfg.KerberosPrincipal,
		DebugLDAP:         cfg.DebugLDAP,
	})
	if err != nil {
		logging.Debugf("[DOMAIN] LDAP connect failed domain=%s dc=%s: %v", d.dnsDomain, fqdn, err)
		return
	}

	d.mu.Lock()
	if existing := d.dcClients[fqdn]; existing != nil {
		client.Close()
		d.mu.Unlock()
		return
	}
	d.dcClients[fqdn] = client
	d.mu.Unlock()

	logging.Infof("[DOMAIN] Connected LDAP DC domain=%s dc=%s", d.dnsDomain, fqdn)
	d.triggerJoinedDomainWarmup(client, fqdn)
	d.triggerDomainDNSOptimization(client, fqdn)
	d.setState(StateLDAPOnline)
	d.setState(StateOnline)

	// Initial USN snapshot.
	if usn, err := readHighestCommittedUSN(client); err == nil {
		d.mu.Lock()
		d.lastUSN[fqdn] = usn
		d.mu.Unlock()
	}

	// Proactively refresh watched objects only when auto-refresh is enabled.
	if !d.cfg.DisableLDAPAutoRefresh {
		d.refreshWatchedObjectsForDC(fqdn)
	}
}

func (d *Domain) triggerJoinedDomainWarmup(client *ldapclient.ADClient, dcFQDN string) {
	if client == nil {
		return
	}
	d.joinedWarmup.Do(func() {
		logging.Infof("[DOMAIN] Starting joined-domain LDAP ticket warmup (dc=%s)", dcFQDN)
		client.WarmupJoinedDomainLDAPTickets()
	})
}

func (d *Domain) triggerDomainDNSOptimization(client *ldapclient.ADClient, dcFQDN string) {
	if client == nil {
		return
	}
	d.dnsOptimize.Do(func() {
		if err := client.OptimizeDNSServersForDomain(); err != nil {
			logging.Warnf("[DOMAIN] DNS optimization skipped for %s via %s: %v", d.dnsDomain, dcFQDN, err)
			return
		}
		logging.Infof("[DOMAIN] DNS optimization applied for %s via %s", d.dnsDomain, dcFQDN)
	})
}

func (d *Domain) pickClient() *ldapclient.ADClient {
	clients := d.orderedLDAPClients()
	if len(clients) == 0 {
		return nil
	}
	return clients[0].client.WithContext(d.queryContext())
}

func (d *Domain) orderedLDAPClients() []ldapClientCandidate {
	d.mu.RLock()
	defer d.mu.RUnlock()
	if len(d.dcClients) == 0 {
		return nil
	}

	ordered := make([]ldapClientCandidate, 0, len(d.dcClients))
	seen := make(map[string]struct{}, len(d.dcClients))

	if dc, ok := d.router.GetLocalSiteDcWithRole(dcrouter.DCRoleLDAP); ok {
		fqdn := strings.ToLower(strings.TrimSpace(dc.FQDN))
		if fqdn != "" {
			if c := d.dcClients[fqdn]; c != nil {
				ordered = append(ordered, ldapClientCandidate{fqdn: fqdn, client: c})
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
	sort.Strings(keys)
	for _, fqdn := range keys {
		ordered = append(ordered, ldapClientCandidate{fqdn: fqdn, client: d.dcClients[fqdn]})
	}

	return ordered
}

func isRetryableLDAPError(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "connection closed") ||
		strings.Contains(msg, "network error") ||
		strings.Contains(msg, "closed network connection") ||
		strings.Contains(msg, "broken pipe") ||
		strings.Contains(msg, "connection reset by peer") ||
		strings.Contains(msg, "eof")
}

func (d *Domain) retireLDAPClient(fqdn string, err error) {
	fqdn = strings.ToLower(strings.TrimSpace(fqdn))
	if fqdn == "" {
		return
	}

	d.mu.Lock()
	client := d.dcClients[fqdn]
	if client != nil {
		delete(d.dcClients, fqdn)
		delete(d.lastUSN, fqdn)
	}
	d.mu.Unlock()

	if client != nil {
		client.Close()
		logging.Warnf("[DOMAIN] Retired LDAP DC domain=%s dc=%s after retryable network error: %v", d.dnsDomain, fqdn, err)
	}

	if discoveryErr := d.ensureDomainRediscovered(); discoveryErr != nil {
		logging.Debugf("[DOMAIN] Rediscovery after LDAP client retirement failed for %s: %v", d.dnsDomain, discoveryErr)
	}
	if dc, ok := d.router.GetDCWithRole(dcrouter.DCRoleLDAP); ok {
		d.connectLDAPDC(d.cfg, toAdDC(dc, ""))
	}
	if localDC, ok := d.router.GetLocalSiteDcWithRole(dcrouter.DCRoleLDAP); ok {
		d.connectLDAPDC(d.cfg, toAdDC(localDC, ""))
	}
	if cachedDCs, getErr := d.GetLdapDCs(); getErr == nil {
		for _, cached := range cachedDCs {
			d.connectLDAPDC(d.cfg, cached)
		}
	}
}

func (d *Domain) ensureDomainRediscovered() (err error) {
	if !dns.IsResolverInitialized() {
		return fmt.Errorf("rediscovery unavailable: DNS resolver not initialized")
	}
	defer func() {
		if recovered := recover(); recovered != nil {
			err = fmt.Errorf("rediscovery unavailable: %v", recovered)
		}
	}()
	return discovery.EnsureDomainDiscovered(d.dnsDomain)
}

func logLDAPQueryFailure(d *Domain, opName string, target string, fqdn string, err error) {
	logging.Warnf("[DOMAIN] %s failed domain=%s target=%s dc=%s err=%v while querying LDAP DCs in parallel", opName, d.dnsDomain, target, fqdn, err)
}

func handleLDAPQueryFailure[T any](d *Domain, opName string, target string, res ldapQueryResult[T]) {
	if res.err == nil {
		return
	}
	if isRetryableLDAPError(res.err) {
		d.retireLDAPClient(res.fqdn, res.err)
	}
	logLDAPQueryFailure(d, opName, target, res.fqdn, res.err)
}

func withLDAPFailover[T any](d *Domain, opName string, target string, fn func(*ldapclient.ADClient) (T, error)) (T, error) {
	result, _, err := withLDAPFailoverTimed(d, opName, target, fn)
	return result, err
}

func withLDAPFailoverTimed[T any](d *Domain, opName string, target string, fn func(*ldapclient.ADClient) (T, error)) (T, time.Duration, error) {
	return withLDAPFailoverTimedContext(d.queryContext(), d, opName, target, func(ctx context.Context, client *ldapclient.ADClient) (T, error) { return fn(client.WithContext(ctx)) })
}

func withLDAPFailoverTimedContext[T any](ctx context.Context, d *Domain, opName string, target string, fn func(context.Context, *ldapclient.ADClient) (T, error)) (T, time.Duration, error) {
	ctx, cancel := context.WithTimeout(ctx, ldaputil.OperationTimeout)
	defer cancel()
	var zero T
	if err := ctx.Err(); err != nil {
		return zero, 0, err
	}
	clients := d.orderedLDAPClients()
	if len(clients) == 0 {
		return zero, 0, fmt.Errorf("%s failed: no LDAP DC connection available for domain %s", opName, d.dnsDomain)
	}

	results := make(chan ldapQueryResult[T])
	jobs := make(chan ldapClientCandidate, len(clients))
	for _, candidate := range clients {
		jobs <- candidate
	}
	close(jobs)
	start := time.Now()
	var workers sync.WaitGroup
	defer workers.Wait()
	defer cancel()
	count := len(clients)
	if count > 4 {
		count = 4
	}
	for worker := 0; worker < count; worker++ {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for candidate := range jobs {
				if ctx.Err() != nil {
					return
				}
				result, err := fn(ctx, candidate.client)
				select {
				case results <- ldapQueryResult[T]{fqdn: candidate.fqdn, client: candidate.client, result: result, err: err}:
				case <-ctx.Done():
					return
				}
			}
		}()
	}

	failures := make([]string, 0, len(clients))
	for idx := 0; idx < len(clients); idx++ {
		var res ldapQueryResult[T]
		select {
		case <-ctx.Done():
			return zero, time.Since(start), ctx.Err()
		case res = <-results:
		}
		if res.err == nil {
			ldapDur := time.Since(start)
			if len(failures) == 0 {
				if len(clients) > 1 {
					logging.Infof("[DOMAIN] %s succeeded via LDAP DC domain=%s target=%s dc=%s after querying %d LDAP DCs in parallel", opName, d.dnsDomain, target, res.fqdn, len(clients))
				}
			} else {
				logging.Infof("[DOMAIN] %s succeeded via LDAP DC domain=%s target=%s dc=%s after failures from: %s", opName, d.dnsDomain, target, res.fqdn, strings.Join(failures, "; "))
			}
			return res.result, ldapDur, nil
		}

		logLDAPQueryFailure(d, opName, target, res.fqdn, res.err)
		if ctx.Err() == nil && isRetryableLDAPError(res.err) {
			d.mu.Lock()
			failed := d.dcClients[res.fqdn]
			if failed == res.client {
				delete(d.dcClients, res.fqdn)
				delete(d.lastUSN, res.fqdn)
			} else {
				failed = nil
			}
			d.mu.Unlock()
			if failed != nil {
				failed.Close()
			}
			d.connectLDAPDCContext(ctx, d.cfg, AdDC{FQDN: res.fqdn})
		}
		failures = append(failures, fmt.Sprintf("%s: %v", res.fqdn, res.err))
	}

	return zero, time.Since(start), fmt.Errorf("%s failed across %d LDAP DCs for %s: %s", opName, len(clients), target, strings.Join(failures, "; "))
}

func (d *Domain) watchDN(dn string) {
	dn = strings.ToLower(strings.TrimSpace(dn))
	if dn == "" {
		return
	}
	d.mu.Lock()
	d.watchedDN[dn] = struct{}{}
	d.mu.Unlock()
}

func (d *Domain) rebuildIndexesFromCache() {
	// Index rebuild is best-effort and only depends on persisted records.
	_ = ldapcache.IterateObjectRecords(func(rec ldapcache.ObjectRecord) error {
		if rec.DN == "" {
			return nil
		}
		d.idx.MaybeIndexRecord(rec)
		return nil
	})
}

func normalizeDomain(domain string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), "."))
}
